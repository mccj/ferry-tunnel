using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Tunnel.Shared;

namespace Tunnel.Local;

/// <summary>
/// The control connection to one node of a remote device; reconnected in the background.
/// </summary>
public sealed class RemoteLink
{
    public required string RemoteId { get; init; }
    public required EndpointInfo Endpoint { get; set; }
    public Mux? Mux { get; set; }
    public string Error { get; set; } = "";
    public double LatencyMs { get; set; }
    public CancellationTokenSource Cts { get; } = new();
    public string Key => RemoteId + "/" + Endpoint.NodeId;
}

/// <summary>
/// The local node: owns configuration records, keeps remotes connected and configured, serves forwarded connections and talks to other local nodes.
/// </summary>
public sealed partial class LocalRuntime : IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _pushLock = new(1, 1);
    private readonly ConcurrentDictionary<string, RemoteLink> _links = new();
    private LocalState _state;
    private readonly string _statePath;
    private static readonly HttpClient AlertClient = new() { Timeout = TimeSpan.FromSeconds(5) };
    private long _lastAlert;

    public LocalOptions Options { get; }
    public string DataDir { get; }
    public Tunnel.Shared.EventLog Log { get; } = new();
    public UdpHub Udp { get; }
    public string? InitialPassword { get; private set; }
    public DateTimeOffset StartedAt { get; } = DateTimeOffset.Now;
    public ConcurrentDictionary<string, List<bool>> Health { get; } = new();
    public ConcurrentDictionary<string, string> PublishErrors { get; } = new();
    private int _activeForwarding;

    public LocalRuntime(LocalOptions options)
    {
        Options = options;
        DataDir = Path.GetFullPath(options.DataDirectory);
        Directory.CreateDirectory(DataDir);
        Log.Init(DataDir);
        _statePath = Path.Combine(DataDir, "local-v2.json");
        _state = Store.Load<LocalState>(_statePath);

        if (string.IsNullOrEmpty(_state.NodeId))
        {
            _state.NodeId = C.Id(8);
            _state.NodeName = string.IsNullOrWhiteSpace(options.NodeName) ? Environment.MachineName : options.NodeName;
            _state.ClusterId = string.IsNullOrWhiteSpace(options.ClusterId) ? C.Id(12) : options.ClusterId;
            _state.ClusterName = options.ClusterName;
            _state.ClusterSecret = string.IsNullOrWhiteSpace(options.ClusterSecret) ? C.Id(32) : options.ClusterSecret;
            _state.EnableP2P = !options.DisableP2P;
            _state.AllowedTargets = [.. options.AllowedTargets];
        }
        if (!string.IsNullOrEmpty(options.AdminPassword))
        {
            if (!C.VerifyPassword(options.AdminPassword, _state.AdminPasswordHash))
            {
                // Configuration password is applied only when it differs from the last applied configuration value.
                var marker = Path.Combine(DataDir, "configured-password-v2");
                var fingerprint = C.Mac(_state.ClusterSecret, options.AdminPassword);
                if (!File.Exists(marker) || File.ReadAllText(marker) != fingerprint || string.IsNullOrEmpty(_state.AdminPasswordHash))
                {
                    _state.AdminPasswordHash = C.HashPassword(options.AdminPassword);
                    File.WriteAllText(marker, fingerprint);
                }
            }
        }
        if (string.IsNullOrEmpty(_state.AdminPasswordHash))
        {
            InitialPassword = C.Code();
            _state.AdminPasswordHash = C.HashPassword(InitialPassword);
        }
        foreach (var r in _state.Records.Values.Where(r => r.Kind == "mapping" && !r.Deleted).ToList())
        {
            var item = J.D<LocalMapping>(r.Json);
            if (FillLegacyPort(item.Mapping)) PutLocked("mapping", r.Id, item);
        }
        Udp = new UdpHub(options.P2PPort) { DisableDirect = options.DisableP2P };
        SaveLocked();
    }

    // Web mappings created before per-mapping ports used the remote-wide HTTP / HTTPS ports.
    private static bool FillLegacyPort(Mapping m)
    {
        if (m.PublicPort != 0 || !Validate.IsWeb(m)) return false;
        m.PublicPort = m.Type == "http" ? 19080 : 19443;
        return true;
    }

    public string NodeId { get { lock (_gate) return _state.NodeId; } }
    public string ClusterId { get { lock (_gate) return _state.ClusterId; } }
    private string ClusterSecret { get { lock (_gate) return _state.ClusterSecret; } }

    public void Start()
    {
        RegisterSelf();
        Log.OnAlert = async e =>
        {
            string url;
            lock (_gate) url = _state.WebhookUrl;
            if (string.IsNullOrWhiteSpace(url)) return;
            var now = Environment.TickCount64;
            if (now - Interlocked.Read(ref _lastAlert) < 10000) return;
            Interlocked.Exchange(ref _lastAlert, now);
            using var content = new StringContent(J.S(new { source = "local", nodeId = NodeId, time = e.Time, level = e.Level, category = e.Category, message = e.Message }), Encoding.UTF8, "application/json");
            using var response = await AlertClient.PostAsync(url, content);
        };
        _ = Task.Run(MainLoop);
        _ = Task.Run(HealthLoop);
        _ = Task.Run(SyncLoop);
        Log.Info("启动", $"本地节点 {NodeId} 已启动");
    }

    private void SaveLocked() => Store.Save(_statePath, _state);

    public T Read<T>(Func<LocalState, T> fn)
    {
        lock (_gate) return fn(_state);
    }

    public List<T> List<T>(string kind)
    {
        lock (_gate)
            return _state.Records.Values.Where(r => r.Kind == kind && !r.Deleted)
                .OrderBy(r => r.Id, StringComparer.Ordinal)
                .Select(r => J.D<T>(r.Json)).ToList();
    }

    public T? Get<T>(string kind, string id)
    {
        lock (_gate)
            return _state.Records.TryGetValue(kind + "/" + id, out var r) && !r.Deleted ? J.D<T>(r.Json) : default;
    }

    private void PutLocked<T>(string kind, string id, T value)
    {
        var clock = Math.Max(_state.Clock + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
        _state.Clock = clock;
        var r = new SyncRecord { Kind = kind, Id = id, Clock = clock, Writer = _state.NodeId, Json = J.S(value) };
        _state.Records[r.Key] = r;
    }

    private void DeleteLocked(string kind, string id)
    {
        var key = kind + "/" + id;
        var clock = Math.Max(_state.Clock + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
        _state.Clock = clock;
        _state.Records[key] = new SyncRecord { Kind = kind, Id = id, Clock = clock, Writer = _state.NodeId, Deleted = true };
    }

    private static bool IsBusiness(SyncRecord r) => r.Kind is "remote" or "spare" or "mapping" or "certificate" or "settings" or "service" or "visitor";

    public void Change(string description, Action<Editor> action, bool history = true)
    {
        lock (_gate)
        {
            var before = J.Clone(_state);
            try
            {
                action(new Editor(this));
                foreach (var remote in List<RemoteDevice>("remote"))
                    Validate.Config(BuildConfigLocked(remote.DeviceId));

                if (history)
                {
                    _state.History.Insert(0, new HistoryEntry
                    {
                        Description = description,
                        Records = before.Records.Values.Where(IsBusiness).Select(J.Clone).ToList()
                    });
                    if (_state.History.Count > 30) _state.History.RemoveRange(30, _state.History.Count - 30);
                }
                SaveLocked();
            }
            catch
            {
                _state = before;
                throw;
            }
        }
        Log.Audit(description);
        _ = Task.Run(async () =>
        {
            try { ReconcileVisitors(); await PublishAllAsync(false); }
            catch (Exception ex) { Log.Warn("配置", ex.Message); }
        });
    }

    public sealed class Editor(LocalRuntime rt)
    {
        public void Put<T>(string kind, string id, T value) => rt.PutLocked(kind, id, value);
        public void Delete(string kind, string id) => rt.DeleteLocked(kind, id);
    }

    private RemoteConfig BuildConfigLocked(string remoteId)
    {
        var settings = Get<RemoteSettings>("settings", remoteId) ?? new RemoteSettings();
        var mappings = List<LocalMapping>("mapping").Where(m => m.RemoteId == remoteId).Select(m => m.Mapping).ToList();
        foreach (var m in mappings) FillLegacyPort(m);
        var certIds = mappings.Select(m => m.CertificateId).Where(x => !string.IsNullOrEmpty(x)).ToHashSet();
        var certs = List<CertificateInfo>("certificate").Where(c => certIds.Contains(c.Id)).ToList();
        return new RemoteConfig { Settings = settings, Mappings = mappings, Certificates = certs, Revision = _state.Clock };
    }

    public RemoteConfig BuildConfig(string remoteId)
    {
        lock (_gate) return BuildConfigLocked(remoteId);
    }

    private void RegisterSelf()
    {
        lock (_gate)
        {
            var addresses = new List<string>();
            if (!string.IsNullOrWhiteSpace(Options.AdvertiseUrl)) addresses.Add(Options.AdvertiseUrl.TrimEnd('/'));
            else
                foreach (var ip in Net.LocalAddresses())
                    addresses.Add($"http://{Net.HostPort(ip, Options.ClusterPort)}");
            var info = new LocalNodeInfo { NodeId = _state.NodeId, Name = _state.NodeName, Addresses = addresses };
            var old = Get<LocalNodeInfo>("node", info.NodeId);
            if (old == null || J.S(old) != J.S(info))
            {
                PutLocked("node", info.NodeId, info);
                SaveLocked();
            }
        }
    }

    public async Task<RemoteDevice> AddRemoteAsync(string encrypted, string? name)
    {
        var ticket = Ticket.Decrypt(encrypted);
        if (ticket.Protocol != C.Protocol) throw new ArgumentException("远端协议版本不兼容");
        if (ticket.Endpoints.Count == 0) throw new ArgumentException("加密请求信息不包含远端地址");
        var existing = Get<RemoteDevice>("remote", ticket.DeviceId);
        if (existing != null) throw new ArgumentException("此远端集群已经添加");

        var device = new RemoteDevice
        {
            DeviceId = ticket.DeviceId,
            Name = string.IsNullOrWhiteSpace(name) ? ticket.Name : name.Trim(),
            IdentityKey = ticket.IdentityKey,
            PairingToken = ticket.PairingToken,
            Endpoints = ticket.Endpoints
        };

        Exception? last = null;
        foreach (var ep in device.Endpoints)
        {
            Mux? mux = null;
            try
            {
                mux = await ConnectAsync(device, ep, true, _cts.Token);
                var config = await mux.CallAsync<RemoteConfig>("config.get");
                Change($"添加远端集群 {device.Name}", e =>
                {
                    e.Put("remote", device.DeviceId, device);
                    e.Put("settings", device.DeviceId, config.Settings);
                    // Restore configuration retained by the remote for this same cluster, if any.
                    foreach (var m in config.Mappings)
                        e.Put("mapping", m.Id, new LocalMapping { RemoteId = device.DeviceId, Mapping = m });
                    foreach (var c in config.Certificates)
                        e.Put("certificate", c.Id, c);
                });
                return device;
            }
            catch (RemoteException)
            {
                throw;
            }
            catch (Exception ex)
            {
                last = ex;
            }
            finally
            {
                mux?.Dispose();
            }
        }
        throw new InvalidOperationException("无法连接远端集群：" + (last?.Message ?? "未知错误"));
    }

    private async Task<Mux> ConnectAsync(RemoteDevice device, EndpointInfo ep, bool claim, CancellationToken ct)
    {
        var uri = new UriBuilder(ep.Url.TrimEnd('/') + "/control");
        uri.Scheme = uri.Scheme switch
        {
            "https" or "wss" => "wss",
            "http" or "ws" => "ws",
            _ => throw new ArgumentException("远端地址协议无效")
        };
        var ws = new ClientWebSocket();
        ws.Options.Proxy = null;
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        Mux? mux = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await ws.ConnectAsync(uri.Uri, timeout.Token);
            var link = await WebSocketLink.ClientAsync(ws, device.DeviceId, device.IdentityKey, timeout.Token);
            mux = new Mux(link, true);
            mux.Handler = (method, data) => HandleRemoteRequest(device.DeviceId, method, data);
            mux.StreamHandler = stream => HandleIncomingStream(device.DeviceId, stream);
            mux.Start();

            LocalIdentityInfo auth;
            lock (_gate)
            {
                auth = new LocalIdentityInfo
                {
                    ClusterId = _state.ClusterId,
                    ClusterName = _state.ClusterName,
                    NodeId = _state.NodeId,
                    NodeName = _state.NodeName,
                    Credential = Credentials.ForRemote(_state.ClusterSecret, device.DeviceId),
                    PairingToken = device.PairingToken,
                    Claim = claim
                };
            }
            Udp.SetDiscoveryKey(device.DeviceId, C.Key(auth.Credential, "udp-discovery"));
            var response = await mux.CallAsync("auth", auth, 20, ct);
            if (response.TryGetProperty("endpoints", out var endpoints))
            {
                var list = endpoints.As<List<EndpointInfo>>();
                if (list is { Count: > 0 }) _discovered[device.DeviceId] = list;
            }
            return mux;
        }
        catch
        {
            mux?.Dispose();
            ws.Dispose();
            throw;
        }
    }

    private readonly ConcurrentDictionary<string, List<EndpointInfo>> _discovered = new();

    private void RememberEndpoints(string remoteId, List<EndpointInfo> endpoints)
    {
        var device = Get<RemoteDevice>("remote", remoteId);
        if (device == null) return;
        // The announcement lists every member of the remote cluster, so nodes missing from it were removed.
        var merged = endpoints.OrderBy(e => e.NodeId, StringComparer.Ordinal)
            .Select(ep => device.Endpoints.FirstOrDefault(e => e.NodeId == ep.NodeId) is { } cur ? device.Merge(cur, ep) : ep).ToList();
        device.PinnedNodes.RemoveAll(n => merged.All(e => e.NodeId != n));
        if (merged.Count == device.Endpoints.Count &&
            merged.Zip(device.Endpoints).All(p => p.First.NodeId == p.Second.NodeId && p.First.Url == p.Second.Url && p.First.UdpHost == p.Second.UdpHost && p.First.UdpPort == p.Second.UdpPort))
            return;
        device.Endpoints = merged;
        try
        {
            Change($"远端集群 {device.Name} 地址已更新", e => e.Put("remote", remoteId, device));
            Log.Info("连接", $"远端集群 {device.Name} 地址已更新为 {string.Join("、", merged.Select(e => e.Url))}");
        }
        catch (Exception ex) { Log.Warn("连接", $"保存远端集群 {device.Name} 的新地址失败：{ex.Message}"); }
    }

    private async Task MainLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var remotes = List<RemoteDevice>("remote");
                var wanted = new HashSet<string>();
                foreach (var r in remotes)
                {
                    var endpoints = r.Endpoints.ToList();
                    if (_discovered.TryGetValue(r.DeviceId, out var discovered))
                    {
                        foreach (var d in discovered)
                        {
                            var idx = endpoints.FindIndex(e => e.NodeId == d.NodeId);
                            if (idx < 0) endpoints.Add(d);
                            else endpoints[idx] = r.Merge(endpoints[idx], d);
                        }
                    }
                    foreach (var ep in endpoints)
                    {
                        var key = r.DeviceId + "/" + ep.NodeId;
                        wanted.Add(key);
                        if (_links.TryGetValue(key, out var existing))
                        {
                            if (existing.Endpoint.Url == ep.Url)
                            {
                                existing.Endpoint = ep;
                                continue;
                            }
                            existing.Cts.Cancel();
                            existing.Mux?.Dispose();
                            _links.TryRemove(key, out _);
                        }
                        var link = new RemoteLink { RemoteId = r.DeviceId, Endpoint = ep };
                        _links[key] = link;
                        _ = Task.Run(() => RunLink(link));
                    }
                }
                foreach (var kv in _links)
                {
                    if (!wanted.Contains(kv.Key) && _links.TryRemove(kv.Key, out var removed))
                    {
                        removed.Cts.Cancel();
                        removed.Mux?.Dispose();
                    }
                }
                await PublishAllAsync(false);
                ReconcileVisitors();
            }
            catch (Exception ex)
            {
                if (!_cts.IsCancellationRequested) Log.Warn("运行", ex.Message);
            }
            try { await Task.Delay(2000, _cts.Token); } catch { break; }
        }
    }

    private async Task RunLink(RemoteLink link)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(link.Cts.Token, _cts.Token);
        var ct = linked.Token;
        var failures = 0;
        while (!ct.IsCancellationRequested)
        {
            Mux? mux = null;
            try
            {
                var device = Get<RemoteDevice>("remote", link.RemoteId);
                if (device == null) return;
                mux = await ConnectAsync(device, link.Endpoint, false, ct);
                link.Mux = mux;
                link.Error = "";
                failures = 0;
                Log.Info("连接", $"已连接远端 {device.Name} / {link.Endpoint.NodeId}");
                await FetchIdentityAsync(device.DeviceId, mux);
                await SendHealth(mux);
                await PublishAllAsync(true);

                var heartbeat = 5;
                while (!ct.IsCancellationRequested && !mux.IsClosed)
                {
                    var sw = Stopwatch.StartNew();
                    await mux.CallAsync("ping", null, 10, ct);
                    link.LatencyMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                    try { await Udp.DiscoverAsync(device.DeviceId, link.Endpoint, ct); } catch { }
                    await Task.Delay(TimeSpan.FromSeconds(heartbeat), ct);
                }
            }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested)
                {
                    if (link.Error != ex.Message)
                        Log.Warn("连接", $"远端 {link.Endpoint.Url} 连接失败：{ex.Message}");
                    link.Error = ex.Message;
                }
                failures++;
            }
            finally
            {
                mux?.Dispose();
                link.Mux = null;
            }
            if (ct.IsCancellationRequested) break;
            var delay = Math.Min(15, Math.Max(1, failures * 2));
            try { await Task.Delay(TimeSpan.FromSeconds(delay), ct); } catch { break; }
        }
    }

    public List<Mux> Connected(string remoteId) =>
        _links.Values.Where(l => l.RemoteId == remoteId && l.Mux is { IsClosed: false })
            .OrderBy(l => l.Endpoint.NodeId).Select(l => l.Mux!).ToList();

    public Mux Require(string remoteId) =>
        Connected(remoteId).FirstOrDefault() ?? throw new InvalidOperationException("远端集群当前不在线");

    public async Task PublishAllAsync(bool force)
    {
        await _pushLock.WaitAsync();
        try
        {
            foreach (var remote in List<RemoteDevice>("remote"))
            {
                var connections = Connected(remote.DeviceId);
                if (connections.Count == 0) continue;
                var cfg = BuildConfig(remote.DeviceId);
                var comparable = J.Clone(cfg);
                comparable.Revision = 0;
                var hash = J.S(comparable);

                Exception? last = null;
                foreach (var mux in connections)
                {
                    try
                    {
                        var remoteCfg = await mux.CallAsync<RemoteConfig>("config.get", null, 10);
                        var remoteComparable = J.Clone(remoteCfg);
                        remoteComparable.Revision = 0;
                        if (J.S(remoteComparable) == hash)
                        {
                            PublishErrors.TryRemove(remote.DeviceId, out _);
                            last = null;
                            break;
                        }

                        // Avoid overwriting a newer configuration before local cluster synchronization catches up.
                        if (remoteCfg.Revision > cfg.Revision && !force)
                        {
                            last = null;
                            break;
                        }

                        var result = await mux.CallAsync("config.push", cfg, 20);
                        PublishErrors.TryRemove(remote.DeviceId, out _);
                        if (result.TryGetProperty("errors", out var errors) && errors.ValueKind == JsonValueKind.Object)
                        {
                            var errs = errors.EnumerateObject().Select(p => p.Name + ": " + p.Value.GetString()).ToList();
                            if (errs.Count > 0) PublishErrors[remote.DeviceId] = string.Join("; ", errs);
                        }
                        last = null;
                        break;
                    }
                    catch (Exception ex)
                    {
                        last = ex;
                        if (ex is RemoteException) break;
                    }
                }
                if (last != null)
                {
                    if (!PublishErrors.TryGetValue(remote.DeviceId, out var old) || old != last.Message)
                        Log.Warn("配置", $"向远端 {remote.Name} 发布配置失败：{last.Message}");
                    PublishErrors[remote.DeviceId] = last.Message;
                }
            }
        }
        finally { _pushLock.Release(); }
    }

    public async Task ReleaseRemoteAsync(string remoteId, bool forceLocal)
    {
        var device = Get<RemoteDevice>("remote", remoteId) ?? throw new ArgumentException("远端集群不存在");
        if (!forceLocal)
        {
            var mux = Require(remoteId);
            var confirmed = false;
            try
            {
                await mux.CallAsync("release", null, 20);
                confirmed = true;
            }
            catch (Exception ex) when (ex is IOException or TimeoutException)
            {
                // The remote closes authenticated connections after releasing the binding.
            }
            // Confirm release by checking whether the remote still accepts the old credentials.
            string? probeError = null;
            foreach (var ep in confirmed ? new List<EndpointInfo>() : device.Endpoints)
            {
                try
                {
                    using var probe = await ConnectAsync(device, ep, false, _cts.Token);
                    throw new InvalidOperationException("远端仍保留绑定，请重试");
                }
                catch (RemoteException ex) when (ex.Message.Contains("尚未绑定") || ex.Message.Contains("解除绑定"))
                {
                    confirmed = true;
                    break;
                }
                catch (RemoteException ex) when (ex.Message.Contains("其他本地"))
                {
                    confirmed = true;
                    break;
                }
                catch (InvalidOperationException) { throw; }
                catch (Exception ex) { probeError = ex.Message; }
            }
            if (!confirmed) throw new InvalidOperationException("无法确认远端已解除绑定，请重试" + (probeError == null ? "" : "：" + probeError));
        }

        Change($"移除远端集群 {device.Name}", e =>
        {
            e.Delete("remote", remoteId);
            e.Delete("settings", remoteId);
            foreach (var m in List<LocalMapping>("mapping").Where(m => m.RemoteId == remoteId))
                e.Delete("mapping", m.Mapping.Id);
        });
        foreach (var kv in _links.Where(k => k.Value.RemoteId == remoteId))
        {
            if (_links.TryRemove(kv.Key, out var l))
            {
                l.Cts.Cancel();
                l.Mux?.Dispose();
            }
        }
    }

    private Task<object?> HandleRemoteRequest(string remoteId, string method, JsonElement data)
    {
        switch (method)
        {
            case "config.changed":
            {
                if (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("endpoints", out var endpoints))
                {
                    var list = endpoints.As<List<EndpointInfo>>();
                    if (list is { Count: > 0 }) _discovered[remoteId] = list;
                }
                return Task.FromResult<object?>(true);
            }
            case "endpoints.changed":
            {
                var list = data.GetProperty("endpoints").As<List<EndpointInfo>>();
                if (list is { Count: > 0 })
                {
                    _discovered[remoteId] = list;
                    RememberEndpoints(remoteId, list);
                }
                return Task.FromResult<object?>(true);
            }
            case "cluster.sync":
            {
                var payload = data.GetProperty("payload").GetString() ?? "";
                return Task.FromResult<object?>(HandleSyncPayload(payload));
            }
            default:
                throw new InvalidOperationException("不支持的请求：" + method);
        }
    }

    private void CheckTarget(string host, int port)
    {
        List<string> allowed;
        lock (_gate) allowed = [.. _state.AllowedTargets];
        if (allowed.Count == 0) return;
        foreach (var rule in allowed)
        {
            var r = rule.Trim();
            if (r == "*" || r.Equals(host, StringComparison.OrdinalIgnoreCase) ||
                r.Equals(Net.HostPort(host, port), StringComparison.OrdinalIgnoreCase) ||
                Net.MatchIp(r, host))
                return;
        }
        throw new UnauthorizedAccessException($"本地安全策略不允许访问目标 {Net.HostPort(host, port)}");
    }

    private async Task HandleIncomingStream(string remoteId, MuxStream stream)
    {
        var req = stream.Request;
        switch (req.Kind)
        {
            case "forward":
                await HandleForward(remoteId, stream);
                break;
            case "peer":
                await AcceptPeer(remoteId, stream);
                break;
            default:
                stream.Reject("不支持的数据流");
                break;
        }
    }

    private readonly ConcurrentDictionary<string, int> _backendCounters = new();

    private List<Backend> SelectBackends(Mapping m, string clientIp)
    {
        Health.TryGetValue(m.Id, out var health);
        var candidates = new List<(Backend b, int index)>();
        for (var i = 0; i < m.Backends.Count; i++)
        {
            if (!m.HealthCheck || health == null || i >= health.Count || health[i])
                candidates.Add((m.Backends[i], i));
        }
        if (candidates.Count == 0) return [];
        if (m.Balance == "failover") return candidates.Select(x => x.b).ToList();

        var weighted = new List<Backend>();
        foreach (var c in candidates)
            for (var i = 0; i < c.b.Weight; i++) weighted.Add(c.b);

        int index;
        if (m.Balance == "iphash")
        {
            var hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(clientIp));
            index = (int)(BitConverter.ToUInt32(hash, 0) % (uint)weighted.Count);
        }
        else
        {
            var n = _backendCounters.AddOrUpdate(m.Id, 1, (_, v) => unchecked(v + 1));
            index = (int)((uint)n % (uint)weighted.Count);
        }
        var first = weighted[index];
        return new[] { first }.Concat(candidates.Select(c => c.b).Where(b => !ReferenceEquals(b, first))).ToList();
    }

    private async Task HandleForward(string remoteId, MuxStream stream)
    {
        var req = stream.Request;
        var local = Get<LocalMapping>("mapping", req.MappingId);
        if (local == null || local.RemoteId != remoteId || !local.Mapping.Enabled)
        {
            stream.Reject("本地映射不存在或已停用");
            return;
        }
        var m = local.Mapping;

        if (!string.IsNullOrEmpty(m.TargetNode) && m.TargetNode != NodeId)
        {
            if (req.Hops > 1) { stream.Reject("转发跳数过多"); return; }
            var peer = await GetPeerAsync(m.TargetNode);
            var forwarded = J.Clone(req);
            forwarded.Kind = "forward-peer";
            forwarded.Hops = req.Hops + 1;
            using var target = await peer.Mux.OpenAsync(forwarded);
            await stream.AcceptAsync();
            await Pipe.RunAsync(stream, target, _cts.Token);
            return;
        }

        await ServeMapping(m, stream);
    }

    private async Task ServeMapping(Mapping m, MuxStream stream)
    {
        Interlocked.Increment(ref _activeForwarding);
        try
        {
            if (m.Type == "udp")
            {
                var backend = SelectBackends(m, stream.Request.ClientIp).FirstOrDefault()
                              ?? throw new IOException("没有健康的内网目标");
                CheckTarget(backend.Host, backend.Port);
                var ep = await Net.ResolveAsync(backend.Host, backend.Port, _cts.Token);
                using var udp = new System.Net.Sockets.UdpClient(ep.AddressFamily);
                udp.Connect(ep);
                await stream.AcceptAsync();
                await Datagrams.BridgeAsync(stream, udp, _cts.Token);
                return;
            }

            Exception? last = null;
            foreach (var backend in SelectBackends(m, stream.Request.ClientIp))
            {
                try
                {
                    CheckTarget(backend.Host, backend.Port);
                    using var tcp = await Net.ConnectAsync(backend.Host, backend.Port, _cts.Token);
                    await stream.AcceptAsync();
                    await Pipe.RunAsync(stream, tcp.GetStream(), _cts.Token, idleSeconds: m.Policy.IdleTimeoutSeconds);
                    return;
                }
                catch (Exception ex)
                {
                    last = ex;
                    if (stream.IsAccepted) return;
                }
            }
            stream.Reject("无法连接内网目标：" + (last?.Message ?? "没有健康的内网目标"));
        }
        finally
        {
            Interlocked.Decrement(ref _activeForwarding);
        }
    }

    private static readonly HttpClient HealthHttp = new(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
    {
        Timeout = TimeSpan.FromSeconds(4)
    };

    public async Task<bool> ProbeAsync(Mapping m, Backend b)
    {
        try
        {
            CheckTarget(b.Host, b.Port);
            if (m.Type == "udp")
            {
                // UDP has no handshake; verify that the destination can be resolved.
                await Net.ResolveAsync(b.Host, b.Port, _cts.Token);
                return true;
            }
            if (!string.IsNullOrWhiteSpace(m.HealthPath))
            {
                var scheme = m.Type == "https" ? "https" : "http";
                using var handler = new HttpClientHandler
                {
                    AllowAutoRedirect = false,
                    UseProxy = false,
                    ServerCertificateCustomValidationCallback = scheme == "https" ? HttpClientHandler.DangerousAcceptAnyServerCertificateValidator : null
                };
                using var client = scheme == "https" ? new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) } : null;
                var path = m.HealthPath.StartsWith('/') ? m.HealthPath : "/" + m.HealthPath;
                using var response = await (client ?? HealthHttp).GetAsync($"{scheme}://{Net.HostPort(b.Host, b.Port)}{path}", _cts.Token);
                return (int)response.StatusCode < 400;
            }
            using var tcp = await Net.ConnectAsync(b.Host, b.Port, _cts.Token, 3);
            return true;
        }
        catch { return false; }
    }

    private async Task HealthLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var mappings = List<LocalMapping>("mapping").Select(x => x.Mapping).Where(m => m.Enabled).ToList();
                await Task.WhenAll(mappings.Select(async m =>
                {
                    var results = await Task.WhenAll(m.Backends.Select(b => m.HealthCheck ? ProbeAsync(m, b) : Task.FromResult(true)));
                    var list = results.ToList();
                    if (Health.TryGetValue(m.Id, out var old) && old.Any(x => x) && !list.Any(x => x))
                        Log.Warn("健康检查", $"映射 {m.Name} 的内网目标全部不可用");
                    Health[m.Id] = list;
                }));
                var ids = mappings.Select(m => m.Id).ToHashSet();
                foreach (var id in Health.Keys)
                    if (!ids.Contains(id)) Health.TryRemove(id, out _);

                foreach (var l in _links.Values)
                    if (l.Mux is { IsClosed: false } mux)
                        try { await SendHealth(mux); } catch { }
            }
            catch (Exception ex)
            {
                if (!_cts.IsCancellationRequested) Log.Warn("健康检查", ex.Message);
            }
            try { await Task.Delay(5000, _cts.Token); } catch { break; }
        }
    }

    private Task SendHealth(Mux mux)
    {
        NodeHealth h;
        lock (_gate)
        {
            h = new NodeHealth
            {
                NodeId = _state.NodeId,
                Name = _state.NodeName,
                Priority = _state.Priority,
                Drain = _state.Drain,
                Active = Volatile.Read(ref _activeForwarding),
                Health = Health.ToDictionary(k => k.Key, k => k.Value.ToList())
            };
        }
        return mux.CallAsync("health", h, 10);
    }
}
