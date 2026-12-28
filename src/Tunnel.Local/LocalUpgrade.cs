using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace Tunnel.Local;

public sealed class UpgradeNodeState
{
    public string NodeId { get; set; } = "";
    public string State { get; set; } = "waiting";
    public int Progress { get; set; }
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    public string Message { get; set; } = "";
}

public sealed class UpgradeJob
{
    public string RemoteId { get; set; } = "";
    public bool Running { get; set; }
    public DateTimeOffset Started { get; set; } = DateTimeOffset.Now;
    public DateTimeOffset? Finished { get; set; }
    public List<UpgradeNodeState> Nodes { get; set; } = [];
}

public sealed class UpgradePackageInfo
{
    public string FileName { get; set; } = "";
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
    public DateTimeOffset UploadedAt { get; set; } = DateTimeOffset.Now;
}

public sealed partial class LocalRuntime
{
    public const long MaxUpgradePackageBytes = 300L * 1024 * 1024;
    private const int UpgradeChunkBytes = 512 * 1024;
    private readonly ConcurrentDictionary<string, UpgradeJob> _upgradeJobs = new();
    private readonly SemaphoreSlim _upgradePackageLock = new(1, 1);
    private UpgradePackageInfo? _upgradePackage;

    private string UpgradePackagePath => Path.Combine(DataDir, "upgrade", "remote-package.zip");

    public async Task<UpgradePackageInfo> SaveUpgradePackageAsync(Stream body, string fileName, CancellationToken ct)
    {
        if (_upgradeJobs.Values.Any(j => j.Running)) throw new InvalidOperationException("有远端正在升级，请等待完成后再上传");
        await _upgradePackageLock.WaitAsync(ct);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(UpgradePackagePath)!);
            var temp = UpgradePackagePath + ".tmp";
            long size = 0;
            using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                await using (var fs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    var buffer = new byte[81920];
                    int n;
                    while ((n = await body.ReadAsync(buffer, ct)) > 0)
                    {
                        size += n;
                        if (size > MaxUpgradePackageBytes)
                            throw new ArgumentException($"升级包不能超过 {MaxUpgradePackageBytes / 1024 / 1024} MB");
                        sha.AppendData(buffer, 0, n);
                        await fs.WriteAsync(buffer.AsMemory(0, n), ct);
                    }
                }
                if (size == 0) throw new ArgumentException("升级包为空");
                try
                {
                    using var zip = ZipFile.OpenRead(temp);
                    if (!zip.Entries.Any(e => e.Name.Equals("Tunnel.Remote.dll", StringComparison.OrdinalIgnoreCase)))
                        throw new ArgumentException("不是远端发布包：压缩包中没有 Tunnel.Remote.dll");
                }
                catch (InvalidDataException) { throw new ArgumentException("升级包不是有效的 zip 文件"); }
                File.Move(temp, UpgradePackagePath, true);
                _upgradePackage = new UpgradePackageInfo
                {
                    FileName = Path.GetFileName(fileName),
                    Size = size,
                    Sha256 = Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant()
                };
            }
            Log.Audit($"上传远端升级包 {_upgradePackage.FileName}（{size} 字节）");
            return _upgradePackage;
        }
        catch
        {
            try { File.Delete(UpgradePackagePath + ".tmp"); } catch { }
            throw;
        }
        finally { _upgradePackageLock.Release(); }
    }

    public async Task<object> UpgradeViewAsync(string remoteId)
    {
        var links = _links.Values.Where(l => l.RemoteId == remoteId).OrderBy(l => l.Endpoint.NodeId).ToList();
        var nodes = await Task.WhenAll(links.Select(async l =>
        {
            var mux = l.Mux;
            if (mux is not { IsClosed: false }) return (object)new { nodeId = l.Endpoint.NodeId, online = false };
            try
            {
                var s = await mux.CallAsync("upgrade.status", null, 5);
                return new { nodeId = l.Endpoint.NodeId, online = true, status = s };
            }
            catch (Exception ex) { return new { nodeId = l.Endpoint.NodeId, online = true, error = ex.Message }; }
        }));
        return new
        {
            package = _upgradePackage,
            job = _upgradeJobs.GetValueOrDefault(remoteId),
            nodes
        };
    }

    public UpgradeJob StartUpgrade(string remoteId, string? nodeId)
    {
        var device = Get<RemoteDevice>("remote", remoteId) ?? throw new ArgumentException("远端设备不存在");
        var package = _upgradePackage ?? throw new InvalidOperationException("请先上传升级包");
        if (!File.Exists(UpgradePackagePath)) throw new InvalidOperationException("升级包文件已丢失，请重新上传");
        if (_upgradeJobs.TryGetValue(remoteId, out var running) && running.Running) throw new InvalidOperationException("该远端正在升级");

        var nodeIds = _links.Values.Where(l => l.RemoteId == remoteId).Select(l => l.Endpoint.NodeId).Distinct().ToList();
        if (!string.IsNullOrEmpty(nodeId))
        {
            if (!nodeIds.Contains(nodeId)) throw new ArgumentException("远端节点不存在：" + nodeId);
            nodeIds = [nodeId];
        }
        if (nodeIds.Count == 0) throw new InvalidOperationException("远端没有可升级的节点");

        var job = new UpgradeJob
        {
            RemoteId = remoteId,
            Running = true,
            Nodes = nodeIds.Select(n => new UpgradeNodeState { NodeId = n }).ToList()
        };
        _upgradeJobs[remoteId] = job;
        Log.Audit($"开始升级远端 {device.Name}：{string.Join("、", nodeIds)}");
        _ = Task.Run(() => RunUpgradeAsync(device, job, package));
        return job;
    }

    private async Task RunUpgradeAsync(RemoteDevice device, UpgradeJob job, UpgradePackageInfo package)
    {
        try
        {
            await OrderLeaderLastAsync(job);
            var failed = false;
            foreach (var n in job.Nodes)
            {
                if (failed || _cts.IsCancellationRequested)
                {
                    n.State = "skipped";
                    n.Message = "前一个节点升级失败，已停止";
                    continue;
                }
                try
                {
                    await UpgradeNodeAsync(device, n, package);
                    n.State = "done";
                    Log.Info("升级", $"远端 {device.Name} / {n.NodeId} 已升级到 {n.To}");
                }
                catch (Exception ex)
                {
                    n.State = "failed";
                    n.Message = ex.Message;
                    failed = true;
                    Log.Warn("升级", $"远端 {device.Name} / {n.NodeId} 升级失败：{ex.Message}");
                }
            }
        }
        finally
        {
            job.Running = false;
            job.Finished = DateTimeOffset.Now;
        }
    }

    private async Task OrderLeaderLastAsync(UpgradeJob job)
    {
        if (job.Nodes.Count < 2) return;
        var leader = "";
        foreach (var n in job.Nodes)
        {
            var mux = LinkFor(job.RemoteId, n.NodeId);
            if (mux == null) continue;
            try
            {
                var s = await mux.CallAsync("upgrade.status", null, 5);
                leader = s.TryGetProperty("leader", out var l) ? l.GetString() ?? "" : "";
                if (leader != "") break;
            }
            catch { }
        }
        job.Nodes = [.. job.Nodes.OrderBy(n => n.NodeId == leader)];
    }

    private async Task UpgradeNodeAsync(RemoteDevice device, UpgradeNodeState n, UpgradePackageInfo package)
    {
        var mux = LinkFor(device.DeviceId, n.NodeId) ?? throw new InvalidOperationException("节点不在线");
        var ct = _cts.Token;

        n.State = "uploading";
        n.Message = "正在上传升级包";
        var begin = await mux.CallAsync("upgrade.begin", new { size = package.Size, sha256 = package.Sha256 }, 30, ct);
        var id = begin.GetProperty("id").GetString() ?? "";
        await using (var fs = File.OpenRead(UpgradePackagePath))
        {
            var buffer = new byte[UpgradeChunkBytes];
            long offset = 0;
            int read;
            while ((read = await fs.ReadAsync(buffer, ct)) > 0)
            {
                await mux.CallAsync("upgrade.chunk", new { id, offset, data = Convert.ToBase64String(buffer, 0, read) }, 60, ct);
                offset += read;
                n.Progress = (int)(offset * 100 / package.Size);
            }
        }
        n.Message = "正在校验升级包";
        var commit = await mux.CallAsync("upgrade.commit", new { id }, 120, ct);
        n.To = commit.GetProperty("version").GetString() ?? "";
        n.From = commit.GetProperty("current").GetString() ?? "";

        n.State = "restarting";
        n.Message = $"正在升级 {n.From} → {n.To}，等待远端重启";
        await mux.CallAsync("upgrade.apply", null, 30, ct);

        var deadline = DateTime.UtcNow.AddMinutes(3);
        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(2000, ct);
            var current = LinkFor(device.DeviceId, n.NodeId);
            if (current == null || ReferenceEquals(current, mux)) continue;
            JsonElement status;
            try { status = await current.CallAsync("upgrade.status", null, 10, ct); }
            catch { continue; }
            var version = status.GetProperty("version").GetString() ?? "";
            if (version == n.To)
            {
                n.Message = $"已从 {n.From} 升级到 {n.To}";
                return;
            }
            if (status.TryGetProperty("last", out var last) && last.ValueKind == JsonValueKind.Object &&
                !last.GetProperty("success").GetBoolean())
                throw new InvalidOperationException(last.GetProperty("message").GetString() ?? "升级失败");
        }
        throw new TimeoutException("等待远端重启超时（3 分钟）");
    }
}
