using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tunnel.Shared;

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
    public string Version { get; set; } = "";
    public bool Running { get; set; }
    public DateTimeOffset Started { get; set; } = DateTimeOffset.Now;
    public DateTimeOffset? Finished { get; set; }
    public List<UpgradeNodeState> Nodes { get; set; } = [];
}

public sealed class LocalUpgradeJob
{
    public string Version { get; set; } = "";
    public string State { get; set; } = "downloading";
    public int Progress { get; set; }
    public string Message { get; set; } = "";
    public bool Running => State is "downloading" or "checking" or "restarting";
}

public sealed class ReleaseInfo
{
    public string Version { get; set; } = "";
    public Dictionary<string, string> Assets { get; set; } = [];
}

/// <summary>
/// A release download location laid out like GitHub Releases:
/// {base}/latest/download/SHA256SUMS.txt and {base}/download/v{version}/{asset}.
/// </summary>
public sealed partial class ReleaseSource(string baseUrl, string cacheDir)
{
    public const string DefaultUrl = "https://github.com/mccj/ferry-tunnel/releases";
    public const long MaxPackageBytes = 300L * 1024 * 1024;

    private static readonly HttpClient Http = CreateClient();
    private readonly SemaphoreSlim _downloadLock = new(1, 1);

    public string BaseUrl { get; } = (string.IsNullOrWhiteSpace(baseUrl) ? DefaultUrl : baseUrl.Trim()).TrimEnd('/');

    public string? ReleasePage(string version) =>
        Uri.TryCreate(BaseUrl, UriKind.Absolute, out var u) && u.Host == "github.com" ? $"{BaseUrl}/tag/v{version}" : null;

    public static string PackageName(string role, string version, string platform) => $"ferry-{role}-{version}-{platform}.zip";

    private static HttpClient CreateClient()
    {
        var client = new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All }) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"ferry-tunnel/{C.Version.Split('-')[0]}");
        return client;
    }

    public Task<ReleaseInfo> LatestAsync(CancellationToken ct) => ReadSumsAsync($"{BaseUrl}/latest/download/SHA256SUMS.txt", null, ct);

    public Task<ReleaseInfo> GetAsync(string version, CancellationToken ct) => ReadSumsAsync($"{BaseUrl}/download/v{version}/SHA256SUMS.txt", version, ct);

    [GeneratedRegex(@"^ferry-(?:remote|local)-(?<v>.+)-(?:portable|(?:win|linux|osx)-[a-z0-9]+)\.zip$")]
    private static partial Regex AssetName();

    private static async Task<ReleaseInfo> ReadSumsAsync(string url, string? version, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        string text;
        try
        {
            using var response = await Http.GetAsync(url, timeout.Token);
            if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"无法读取 {url}：HTTP {(int)response.StatusCode}");
            text = await response.Content.ReadAsStringAsync(timeout.Token);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new InvalidOperationException($"无法连接升级来源 {url}：{ex.Message}");
        }

        var info = new ReleaseInfo { Version = version ?? "" };
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length != 2 || parts[0].Length != 64) continue;
            var name = parts[1].TrimStart('*');
            var m = AssetName().Match(name);
            if (!m.Success) continue;
            if (info.Version == "") info.Version = m.Groups["v"].Value;
            if (m.Groups["v"].Value == info.Version) info.Assets[name] = parts[0].ToLowerInvariant();
        }
        if (info.Assets.Count == 0) throw new InvalidOperationException($"{url} 中没有 ferry-tunnel 发布包");
        return info;
    }

    /// <summary>Downloads an asset into the cache, or reuses a cached copy, after checking it against SHA256SUMS.</summary>
    public async Task<string> DownloadAsync(ReleaseInfo release, string name, Action<int>? progress, CancellationToken ct)
    {
        if (!release.Assets.TryGetValue(name, out var expected)) throw new InvalidOperationException($"版本 {release.Version} 中没有 {name}");
        await _downloadLock.WaitAsync(ct);
        try
        {
            Directory.CreateDirectory(cacheDir);
            var path = Path.Combine(cacheDir, name);
            if (File.Exists(path))
            {
                await using var cached = File.OpenRead(path);
                if (Convert.ToHexString(await SHA256.HashDataAsync(cached, ct)).ToLowerInvariant() == expected) return path;
            }

            var url = $"{BaseUrl}/download/v{release.Version}/{name}";
            var temp = path + ".part";
            try
            {
                using var response = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"下载 {url} 失败：HTTP {(int)response.StatusCode}");
                var total = response.Content.Headers.ContentLength ?? 0;
                if (total > MaxPackageBytes) throw new InvalidOperationException($"升级包超过 {MaxPackageBytes / 1024 / 1024} MB");
                using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var body = await response.Content.ReadAsStreamAsync(ct))
                await using (var fs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    var buffer = new byte[81920];
                    long received = 0;
                    int n;
                    while ((n = await body.ReadAsync(buffer, ct)) > 0)
                    {
                        received += n;
                        if (received > MaxPackageBytes) throw new InvalidOperationException($"升级包超过 {MaxPackageBytes / 1024 / 1024} MB");
                        sha.AppendData(buffer, 0, n);
                        await fs.WriteAsync(buffer.AsMemory(0, n), ct);
                        if (total > 0) progress?.Invoke((int)(received * 100 / total));
                    }
                }
                if (Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant() != expected)
                    throw new InvalidOperationException($"{name} 的 SHA-256 与 SHA256SUMS.txt 不一致");
                File.Move(temp, path, true);
            }
            catch (HttpRequestException ex) { throw new InvalidOperationException($"下载 {url} 失败：{ex.Message}"); }
            finally
            {
                try { File.Delete(temp); } catch { }
            }

            foreach (var old in Directory.GetFiles(cacheDir).Where(f => !Path.GetFileName(f).Contains($"-{release.Version}-")))
                try { File.Delete(old); } catch { }
            return path;
        }
        finally { _downloadLock.Release(); }
    }
}

public sealed partial class LocalRuntime
{
    private const int UpgradeChunkBytes = 512 * 1024;
    private static readonly TimeSpan ReleaseCheckInterval = TimeSpan.FromMinutes(10);
    private readonly ConcurrentDictionary<string, UpgradeJob> _upgradeJobs = new();
    private ReleaseSource? _release;
    private (ReleaseInfo? Info, string? Error, DateTimeOffset At)? _latest;
    private LocalUpgradeJob? _selfJob;
    private SelfUpgrade? _selfFiles;

    private ReleaseSource Release => _release ??= new ReleaseSource(Options.UpgradeSource, Path.Combine(DataDir, "upgrade", "packages"));
    public SelfUpgrade SelfFiles => _selfFiles ??= SelfUpgradeFiles(DataDir);
    public static SelfUpgrade SelfUpgradeFiles(string dataDir) => new(Path.Combine(Path.GetFullPath(dataDir), "upgrade", "self"), "Tunnel.Local.dll");

    public bool SelfUpgradeRequested { get; private set; }
    public string SelfUpgradeVersion { get; private set; } = "";
    public event Action? SelfRestartRequested;

    /// <summary>Latest release from the configured source; cached for a few minutes unless refreshed.</summary>
    public async Task<object> ReleaseCheckAsync(bool refresh)
    {
        var cached = _latest;
        if (refresh || cached == null || DateTimeOffset.Now - cached.Value.At > ReleaseCheckInterval)
        {
            try { _latest = (await Release.LatestAsync(_cts.Token), null, DateTimeOffset.Now); }
            catch (Exception ex) { _latest = (cached?.Info, ex.Message, DateTimeOffset.Now); }
            cached = _latest;
        }
        var latest = cached!.Value.Info?.Version;
        return new
        {
            source = Release.BaseUrl,
            latest,
            releasePage = latest == null ? null : Release.ReleasePage(latest),
            error = cached.Value.Error,
            checkedAt = cached.Value.At
        };
    }

    public async Task<object> LocalUpgradeViewAsync(bool refresh) => new
    {
        release = await ReleaseCheckAsync(refresh),
        version = C.Version,
        platform = SelfUpgrade.Platform(),
        mode = SelfUpgrade.IsServiceMode(Options.UpgradeMode) ? "service" : "self",
        supported = SelfRestartRequested != null,
        last = SelfFiles.LastResult(),
        job = _selfJob
    };

    public void StartSelfUpgrade(string version)
    {
        if (string.IsNullOrWhiteSpace(version)) throw new ArgumentException("请指定要升级的版本");
        if (SelfRestartRequested == null) throw new InvalidOperationException("当前运行方式不支持在线升级");
        if (_selfJob is { Running: true }) throw new InvalidOperationException("本节点正在升级");
        if (SelfUpgrade.CompareVersions(version, C.Version) <= 0) throw new InvalidOperationException($"当前已是 {C.Version}，不需要升级到 {version}");
        var job = new LocalUpgradeJob { Version = version, Message = "正在下载升级包" };
        _selfJob = job;
        Log.Audit($"开始升级本地节点：{C.Version} → {version}");
        _ = Task.Run(() => RunSelfUpgradeAsync(job));
    }

    private async Task RunSelfUpgradeAsync(LocalUpgradeJob job)
    {
        try
        {
            var release = await Release.GetAsync(job.Version, _cts.Token);
            var platform = SelfUpgrade.Platform();
            var name = ReleaseSource.PackageName("local", release.Version, platform);
            if (!release.Assets.ContainsKey(name)) throw new InvalidOperationException($"版本 {release.Version} 没有 {platform} 平台的本地程序包");
            var path = await Release.DownloadAsync(release, name, p => job.Progress = p, _cts.Token);

            job.State = "checking";
            job.Message = "正在校验并试运行新版本";
            var version = await Task.Run(() => SelfFiles.Stage(path));

            job.State = "restarting";
            job.Message = $"正在重启到 {version}";
            SelfUpgradeVersion = version;
            SelfUpgradeRequested = true;
            Log.Info("升级", $"本地节点即将从 {C.Version} 升级到 {version}");
            await Task.Delay(1500);
            SelfRestartRequested?.Invoke();
        }
        catch (Exception ex)
        {
            job.State = "failed";
            job.Message = ex.Message;
            Log.Warn("升级", $"本地节点升级失败：{ex.Message}");
        }
    }

    public async Task<object> UpgradeViewAsync(string remoteId, bool refresh)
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
            release = await ReleaseCheckAsync(refresh),
            job = _upgradeJobs.GetValueOrDefault(remoteId),
            nodes
        };
    }

    /// <param name="fallbackPlatform">Package platform for nodes too old to report their own.</param>
    public UpgradeJob StartUpgrade(string remoteId, string? nodeId, string version, string? fallbackPlatform)
    {
        var device = Get<RemoteDevice>("remote", remoteId) ?? throw new ArgumentException("远端集群不存在");
        if (string.IsNullOrWhiteSpace(version)) throw new ArgumentException("请指定要升级的版本");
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
            Version = version,
            Running = true,
            Nodes = nodeIds.Select(n => new UpgradeNodeState { NodeId = n }).ToList()
        };
        _upgradeJobs[remoteId] = job;
        Log.Audit($"开始升级远端 {device.Name} 到 {version}：{string.Join("、", nodeIds)}");
        _ = Task.Run(() => RunUpgradeAsync(device, job, fallbackPlatform ?? ""));
        return job;
    }

    private async Task RunUpgradeAsync(RemoteDevice device, UpgradeJob job, string fallbackPlatform)
    {
        try
        {
            ReleaseInfo release;
            try { release = await Release.GetAsync(job.Version, _cts.Token); }
            catch (Exception ex)
            {
                foreach (var n in job.Nodes)
                {
                    n.State = "failed";
                    n.Message = ex.Message;
                }
                Log.Warn("升级", $"远端 {device.Name} 升级失败：{ex.Message}");
                return;
            }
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
                    await UpgradeNodeAsync(device, n, release, fallbackPlatform);
                    n.State = "done";
                    Log.Info("升级", $"远端 {device.Name} / {n.NodeId}：{n.Message}");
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

    private async Task UpgradeNodeAsync(RemoteDevice device, UpgradeNodeState n, ReleaseInfo release, string fallbackPlatform)
    {
        var mux = LinkFor(device.DeviceId, n.NodeId) ?? throw new InvalidOperationException("节点不在线");
        var ct = _cts.Token;

        var status = await mux.CallAsync("upgrade.status", null, 10, ct);
        n.From = status.GetProperty("version").GetString() ?? "";
        n.To = release.Version;
        if (SelfUpgrade.CompareVersions(n.From, release.Version) >= 0)
        {
            n.Message = $"当前已是 {n.From}，无需升级";
            return;
        }
        var platform = status.TryGetProperty("platform", out var p) ? p.GetString() ?? "" : "";
        if (platform == "") platform = fallbackPlatform;
        if (platform == "") throw new InvalidOperationException("该远端版本较旧，未上报运行平台，请在对话框中选择远端平台");
        var name = ReleaseSource.PackageName("remote", release.Version, platform);
        if (!release.Assets.ContainsKey(name)) throw new InvalidOperationException($"版本 {release.Version} 没有 {platform} 平台的远端程序包");

        n.State = "downloading";
        n.Message = "正在下载 " + name;
        n.Progress = 0;
        var path = await Release.DownloadAsync(release, name, v => n.Progress = v, ct);
        var size = new FileInfo(path).Length;

        n.State = "uploading";
        n.Message = "正在上传升级包";
        n.Progress = 0;
        var begin = await mux.CallAsync("upgrade.begin", new { size, sha256 = release.Assets[name] }, 30, ct);
        var id = begin.GetProperty("id").GetString() ?? "";
        await using (var fs = File.OpenRead(path))
        {
            var buffer = new byte[UpgradeChunkBytes];
            long offset = 0;
            int read;
            while ((read = await fs.ReadAsync(buffer, ct)) > 0)
            {
                await mux.CallAsync("upgrade.chunk", new { id, offset, data = Convert.ToBase64String(buffer, 0, read) }, 60, ct);
                offset += read;
                n.Progress = (int)(offset * 100 / size);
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
            JsonElement s;
            try { s = await current.CallAsync("upgrade.status", null, 10, ct); }
            catch { continue; }
            var version = s.GetProperty("version").GetString() ?? "";
            if (version == n.To)
            {
                n.Message = $"已从 {n.From} 升级到 {n.To}";
                return;
            }
            if (s.TryGetProperty("last", out var last) && last.ValueKind == JsonValueKind.Object &&
                !last.GetProperty("success").GetBoolean())
                throw new InvalidOperationException(last.GetProperty("message").GetString() ?? "升级失败");
        }
        throw new TimeoutException("等待远端重启超时（3 分钟）");
    }
}
