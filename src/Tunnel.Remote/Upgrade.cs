using System.Security.Cryptography;
using Tunnel.Shared;

namespace Tunnel.Remote;

/// <summary>
/// Receives an upgrade package from the local console in chunks, then hands it to SelfUpgrade for self-test, swap and rollback.
/// </summary>
public sealed class UpgradeManager
{
    public const long MaxPackageBytes = 300L * 1024 * 1024;
    private const string EntryAssembly = "Tunnel.Remote.dll";

    private readonly RemoteRuntime _rt;
    private readonly object _gate = new();
    private Upload? _upload;
    private string _stagedVersion = "";
    private int _applying;

    public SelfUpgrade Files { get; }
    public bool Requested { get; private set; }
    public event Action? RestartRequested;

    private sealed class Upload
    {
        public required string Id;
        public required string Path;
        public required long Size;
        public required string Sha256;
        public required FileStream Stream;
        public long Received;
    }

    public UpgradeManager(RemoteRuntime rt)
    {
        _rt = rt;
        Files = ForDataDirectory(rt.DataDir);
    }

    public static SelfUpgrade ForDataDirectory(string dataDir) => new(Path.Combine(Path.GetFullPath(dataDir), "upgrade"), EntryAssembly);

    public object Status() => new
    {
        nodeId = _rt.NodeId,
        leader = _rt.Consensus.Leader,
        version = C.Version,
        mode = Mode(_rt.Options),
        platform = SelfUpgrade.Platform(),
        staged = _stagedVersion,
        last = Files.LastResult()
    };

    public static string Mode(RemoteOptions o) => SelfUpgrade.IsServiceMode(o.UpgradeMode) ? "service" : "self";

    public string Begin(long size, string sha256)
    {
        if (size <= 0 || size > MaxPackageBytes) throw new ArgumentException($"升级包大小应在 1 字节到 {MaxPackageBytes / 1024 / 1024} MB 之间");
        if (sha256.Length != 64) throw new ArgumentException("升级包 SHA-256 无效");
        lock (_gate)
        {
            if (Volatile.Read(ref _applying) != 0) throw new InvalidOperationException("远端正在升级");
            CloseUpload();
            Directory.CreateDirectory(Files.Root);
            var path = Path.Combine(Files.Root, "incoming.zip");
            _upload = new Upload
            {
                Id = C.Id(8),
                Path = path,
                Size = size,
                Sha256 = sha256.ToLowerInvariant(),
                Stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None)
            };
            _stagedVersion = "";
            return _upload.Id;
        }
    }

    public long Chunk(string id, long offset, byte[] data)
    {
        lock (_gate)
        {
            var u = _upload ?? throw new InvalidOperationException("没有正在进行的上传");
            if (u.Id != id) throw new InvalidOperationException("上传已被新的上传替换");
            if (offset != u.Received) throw new InvalidOperationException($"上传偏移不连续：期望 {u.Received}，收到 {offset}");
            if (u.Received + data.Length > u.Size) throw new InvalidOperationException("上传内容超过声明的大小");
            u.Stream.Write(data);
            u.Received += data.Length;
            return u.Received;
        }
    }

    public string Commit(string id)
    {
        Upload u;
        lock (_gate)
        {
            u = _upload ?? throw new InvalidOperationException("没有正在进行的上传");
            if (u.Id != id) throw new InvalidOperationException("上传已被新的上传替换");
            _upload = null;
            u.Stream.Dispose();
        }
        try
        {
            if (u.Received != u.Size) throw new InvalidOperationException($"升级包不完整：{u.Received}/{u.Size} 字节");
            using (var fs = File.OpenRead(u.Path))
            {
                var hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                if (hash != u.Sha256) throw new InvalidOperationException("升级包 SHA-256 校验失败");
            }
            var version = Files.Stage(u.Path);
            lock (_gate) _stagedVersion = version;
            _rt.Log.Info("升级", $"已接收升级包，版本 {version}，当前版本 {C.Version}");
            return version;
        }
        finally
        {
            try { File.Delete(u.Path); } catch { }
        }
    }

    public object Apply()
    {
        string version;
        lock (_gate)
        {
            if (string.IsNullOrEmpty(_stagedVersion)) throw new InvalidOperationException("请先上传升级包");
            if (Interlocked.Exchange(ref _applying, 1) != 0) throw new InvalidOperationException("远端正在升级");
            version = _stagedVersion;
        }
        if (RestartRequested == null)
        {
            Volatile.Write(ref _applying, 0);
            throw new InvalidOperationException("当前运行方式不支持远端升级");
        }
        _rt.Log.Audit($"开始升级远端：{C.Version} → {version}，重启方式 {Mode(_rt.Options)}");
        Requested = true;
        _ = Task.Run(async () =>
        {
            await Task.Delay(500);
            RestartRequested?.Invoke();
        });
        return new { from = C.Version, to = version, mode = Mode(_rt.Options) };
    }

    private void CloseUpload()
    {
        if (_upload == null) return;
        try { _upload.Stream.Dispose(); } catch { }
        try { File.Delete(_upload.Path); } catch { }
        _upload = null;
    }

    // Runs after the runtime has released every port; returns the process exit code.
    public Task<int> RunAsync(RemoteOptions o)
    {
        var scheme = string.IsNullOrEmpty(o.ControlCertificatePath) ? "http" : "https";
        return Files.RunAsync(_stagedVersion, Mode(o) == "service", $"{scheme}://{SelfUpgrade.LoopbackHost(o.BindAddress)}:{o.ControlPort}/healthz");
    }

    public async Task ConfirmStartupAsync(CancellationToken ct)
    {
        if (await Files.ConfirmStartupAsync(ct)) _rt.Log.Info("升级", $"已升级到 {C.Version}");
    }
}
