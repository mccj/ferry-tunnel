using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tunnel.Shared;

namespace Tunnel.Remote;

public sealed class RemoteIdentityFile
{
    public string DeviceId { get; set; } = "";
    public string PrivateKey { get; set; } = "";
    public string NodeId { get; set; } = "";
}

/// <summary>
/// An authenticated control connection from one local node.
/// </summary>
public sealed class LocalConnection
{
    public required Mux Mux { get; init; }
    public required LocalIdentityInfo Info { get; init; }
    public string RemoteIp { get; init; } = "";
    public NodeHealth Health { get; set; } = new();
    public long Generation { get; init; }
    public int Active;
}

public sealed class MappingStats
{
    public long Connections;
    public long BytesIn;
    public long BytesOut;
    public long Rejected;
    public int Active;
    public string LastError { get; set; } = "";
    public DateTimeOffset? LastActive { get; set; }
}

public sealed class ActiveConnection
{
    public string Id { get; init; } = C.Id(6);
    public string MappingId { get; init; } = "";
    public string MappingName { get; init; } = "";
    public string ClientIp { get; init; } = "";
    public string LocalNode { get; set; } = "";
    public string Protocol { get; init; } = "";
    public DateTimeOffset Started { get; init; } = DateTimeOffset.Now;
    public long BytesIn;
    public long BytesOut;
    public CancellationTokenSource Cts { get; } = new();
}

/// <summary>
/// The remote node: authenticates local nodes, serves their requests, and opens public listeners for the replicated configuration.
/// </summary>
public sealed partial class RemoteRuntime : IAsyncDisposable
{
    public RemoteOptions Options { get; }
    public string DataDir { get; }
    public string DeviceId { get; }
    public string NodeId { get; }
    public Identity Identity { get; }
    public Consensus Consensus { get; }
    public EventLog Log { get; } = new();
    public DateTimeOffset StartedAt { get; } = DateTimeOffset.Now;
    public ConcurrentDictionary<string, LocalConnection> Locals { get; } = new();
    public ConcurrentDictionary<string, MappingStats> Stats { get; } = new();
    public ConcurrentDictionary<string, ActiveConnection> Connections { get; } = new();
    public ConcurrentDictionary<string, string> ListenerErrors { get; } = new();
    public UpgradeManager Upgrades { get; }

    private readonly CancellationTokenSource _cts = new();
    private readonly Dictionary<string, ListenerHandle> _listeners = new();
    private readonly object _listenerLock = new();
    private readonly ConcurrentDictionary<string, RateLimiter> _limiters = new();
    private readonly RateLimiter _globalLimiter;
    private readonly ConcurrentDictionary<string, Queue<long>> _connectionRates = new();
    private int _roundRobin;
    private readonly ConcurrentDictionary<string, Mux> _clusterLinks = new();
    private readonly SemaphoreSlim _clusterLinkLock = new(1, 1);
    private static readonly HttpClient WebhookClient = new() { Timeout = TimeSpan.FromSeconds(5) };
    private long _lastWebhook;

    private sealed class ListenerHandle
    {
        public required string Key;
        public TcpListener? Tcp;
        public UdpClient? Udp;
        public CancellationTokenSource Cts = new();
        public void Stop()
        {
            try { Cts.Cancel(); } catch { }
            try { Tcp?.Stop(); } catch { }
            try { Udp?.Dispose(); } catch { }
        }
    }

    public RemoteRuntime(RemoteOptions options)
    {
        Options = options;
        DataDir = Path.GetFullPath(options.DataDirectory);
        Directory.CreateDirectory(DataDir);
        Log.Init(DataDir);
        Upgrades = new UpgradeManager(this);

        var statePath = Path.Combine(DataDir, "remote-v2.json");
        var cluster = File.Exists(ClusterPath) ? Store.Load<RemoteClusterFile>(ClusterPath) : null;
        string? pairing = null;
        if (cluster is { Leave: true })
        {
            foreach (var f in new[] { IdentityPath, statePath, ClusterPath, Path.Combine(DataDir, "ticket-v2.txt") })
                try { File.Delete(f); } catch { }
            // A prepared identity lets the local console move this node into another cluster without copying a new ticket.
            if (cluster.Next != null)
            {
                Store.Save(IdentityPath, cluster.Next);
                pairing = cluster.NextPairingToken;
            }
            cluster = null;
            Log.Warn("集群", "本节点已退出远端集群，已清除集群身份和状态，恢复为未绑定的单台远端");
        }

        // Clusters formed with ClusterSecret/Peers in appsettings.json (before membership was managed from the console) migrate once.
        var legacy = cluster == null && options.Peers.Count > 0;
        if (legacy && (string.IsNullOrWhiteSpace(options.ClusterSecret) || options.ClusterSecret.Length < 16))
            throw new ArgumentException("远端集群必须设置至少 16 个字符的 ClusterSecret");
        if (legacy && string.IsNullOrWhiteSpace(options.NodeId))
            throw new ArgumentException("远端集群必须设置唯一的 NodeId");

        RemoteIdentityFile idFile;
        if (legacy)
        {
            idFile = new RemoteIdentityFile
            {
                DeviceId = Convert.ToHexString(C.Key(options.ClusterSecret, "device-id"))[..24].ToLowerInvariant(),
                PrivateKey = Identity.FromSecret(options.ClusterSecret),
                NodeId = options.NodeId
            };
            Store.Save(IdentityPath, idFile);
        }
        else
        {
            idFile = Store.Load<RemoteIdentityFile>(IdentityPath);
            if (string.IsNullOrEmpty(idFile.DeviceId))
            {
                idFile = new RemoteIdentityFile
                {
                    DeviceId = C.Id(12),
                    PrivateKey = Identity.Generate(),
                    NodeId = string.IsNullOrWhiteSpace(options.NodeId) ? "remote-1" : options.NodeId
                };
                Store.Save(IdentityPath, idFile);
            }
            // Inside a cluster the node id was assigned when joining and must stay unique.
            if (cluster == null && !string.IsNullOrWhiteSpace(options.NodeId)) idFile.NodeId = options.NodeId;
        }

        DeviceId = idFile.DeviceId;
        NodeId = idFile.NodeId;
        Identity = new Identity(idFile.PrivateKey);
        _privateKey = idFile.PrivateKey;

        if (legacy)
        {
            var url = SelfEndpoint().Url;
            cluster = new RemoteClusterFile { Secret = options.ClusterSecret, Members = options.ParsePeers(), SelfUrl = url };
            cluster.Members[NodeId] = url;
            Store.Save(ClusterPath, cluster);
            Log.Info("集群", "已将 appsettings.json 中的 ClusterSecret 和 Peers 迁移到数据目录，之后可从配置文件中删除，集群成员改在本地管理台管理");
        }
        if (cluster is { ResetState: true })
        {
            try { File.Delete(statePath); } catch { }
            // The first node of an empty cluster starts with the cluster's pairing token so the local console can claim it.
            if (!string.IsNullOrEmpty(cluster.InitialPairingToken)) pairing = cluster.InitialPairingToken;
            cluster.ResetState = false;
            cluster.InitialPairingToken = "";
            Store.Save(ClusterPath, cluster);
        }
        _cluster = cluster;
        var clustered = legacy;

        var initial = new RemoteData
        {
            PairingToken = pairing ?? (clustered ? Convert.ToHexString(C.Key(options.ClusterSecret, "initial-pairing")) : C.Id(32)),
            PairingExpiresAt = clustered ? DateTimeOffset.MaxValue : DateTimeOffset.UtcNow.AddDays(7),
            Config = new RemoteConfig
            {
                Settings = new RemoteSettings
                {
                    Name = string.IsNullOrWhiteSpace(options.PublicHost) ? "公网节点" : options.PublicHost,
                    ShowSystemInfo = options.ShowSystemInfo
                }
            }
        };
        // Cluster nodes must derive the same hash so their initial states are identical.
        if (!string.IsNullOrEmpty(options.SystemInfoPassword))
            initial.Config.Settings.SystemInfoPasswordHash = clustered
                ? DeterministicPassword(options.SystemInfoPassword, options.ClusterSecret)
                : C.HashPassword(options.SystemInfoPassword);

        if (initial.Config.Settings.ShowSystemInfo && string.IsNullOrEmpty(initial.Config.Settings.SystemInfoPasswordHash))
            throw new ArgumentException("开启远端系统信息必须设置 SystemInfoPassword");

        var transport = new ClusterTransport(cluster?.Secret ?? C.Id(32), PeersOf(cluster?.Members));
        Consensus = new Consensus(NodeId, statePath, initial, transport, Log, cluster?.Joining == true);
        _globalLimiter = new RateLimiter(() => Consensus.State.Config.Settings.BandwidthKbps);
        Consensus.Applied += OnApplied;
    }

    private static string DeterministicPassword(string password, string secret)
    {
        var salt = C.Key(secret, "initial-system-password")[..16];
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
        return Convert.ToBase64String(salt) + ":" + Convert.ToBase64String(hash);
    }

    public void Start()
    {
        Consensus.Start();
        Reconcile();
        Log.OnAlert = SendAlertAsync;
        _ = Task.Run(MaintenanceLoop);
        Log.Info("启动", $"远端节点 {NodeId} 已启动，设备 {DeviceId}");
    }

    private void OnApplied(RemoteData state)
    {
        SyncMembers(state);
        foreach (var kv in Locals)
        {
            var c = kv.Value;
            if (c.Info.ClusterId != state.OwnerClusterId ||
                !C.Eq(Credentials.Hash(c.Info.Credential), state.OwnerCredentialHash) ||
                state.BlockedLocalNodes.Contains(c.Info.NodeId) ||
                c.Generation != state.Generation)
            {
                ((ICollection<KeyValuePair<string, LocalConnection>>)Locals).Remove(kv);
                _ = Task.Run(async () =>
                {
                    await Task.Delay(300);
                    c.Mux.Dispose();
                });
            }
        }
        Reconcile();

        var enabled = state.Config.Mappings.Where(m => m.Enabled).ToDictionary(m => m.Id);
        foreach (var c in Connections.Values)
        {
            if (!enabled.ContainsKey(c.MappingId) || state.Config.Settings.Maintenance)
            {
                try { c.Cts.Cancel(); } catch { }
            }
        }
        var endpoints = Endpoints();
        foreach (var l in Locals.Values)
            _ = SafeEvent(l.Mux, "config.changed", new { revision = state.Config.Revision, endpoints });
    }

    private static async Task SafeEvent(Mux mux, string name, object data)
    {
        try { await mux.EventAsync(name, data); } catch { }
    }

    public async Task AnnounceEndpointsAsync()
    {
        var endpoints = Endpoints();
        await Task.WhenAll(Locals.Values.Select(l => SafeEvent(l.Mux, "endpoints.changed", new { endpoints })));
    }

    public void RebindListeners()
    {
        lock (_listenerLock)
        {
            foreach (var h in _listeners.Values) h.Stop();
            _listeners.Clear();
            ListenerErrors.Clear();
        }
        Reconcile();
    }

    public List<EndpointInfo> Endpoints()
    {
        var list = new List<EndpointInfo> { SelfEndpoint() };
        foreach (var p in Consensus.Transport.Peers)
        {
            var uri = new Uri(p.Value);
            var known = _peerEndpoints.GetValueOrDefault(p.Key);
            list.Add(known ?? new EndpointInfo
            {
                NodeId = p.Key,
                Url = p.Value,
                UdpHost = uri.Host,
                UdpPort = Options.P2PPort
            });
        }
        return list;
    }

    private readonly ConcurrentDictionary<string, EndpointInfo> _peerEndpoints = new();

    public EndpointInfo SelfEndpoint()
    {
        var scheme = string.IsNullOrEmpty(Options.ControlCertificatePath) ? "http" : "https";
        return new EndpointInfo
        {
            NodeId = NodeId,
            Url = string.IsNullOrWhiteSpace(Options.PublicUrl)
                ? $"{scheme}://{Net.HostPort(Options.PublicHost, Options.ControlPort)}"
                : Options.PublicUrl.TrimEnd('/'),
            UdpHost = Options.PublicHost,
            UdpPort = Options.P2PPort
        };
    }

    public (string Ticket, DateTimeOffset ExpiresAt) CreateTicket()
    {
        var s = Consensus.State;
        var t = new Ticket
        {
            DeviceId = DeviceId,
            Name = s.Config.Settings.Name,
            IdentityKey = Identity.PublicKey,
            PairingToken = s.PairingToken,
            Endpoints = Endpoints(),
            ExpiresAt = s.PairingExpiresAt
        };
        return (t.Encrypt(), t.ExpiresAt);
    }

    public void WriteTicketFiles()
    {
        var t = CreateTicket();
        File.WriteAllText(Path.Combine(DataDir, "ticket-v2.txt"),
            $"设备编号: {DeviceId}{Environment.NewLine}加密请求信息:{Environment.NewLine}{t.Ticket}{Environment.NewLine}");
    }

    public async Task HandleControlAsync(WebSocket ws, string remoteIp)
    {
        Mux? mux = null;
        try
        {
            var link = await WebSocketLink.ServerAsync(ws, Identity, DeviceId, NodeId, _cts.Token);
            mux = new Mux(link, false);
            LocalConnection? conn = null;
            var authenticated = new TaskCompletionSource<LocalConnection>(TaskCreationOptions.RunContinuationsAsynchronously);

            mux.Handler = async (method, data) =>
            {
                // Sent by a remote cluster node holding this remote's ticket; the pairing token is checked instead of a local login.
                if (method == "cluster.join" && conn == null) return JoinCluster(data.As<ClusterJoinRequest>());
                if (method == "auth")
                {
                    if (conn != null) throw new InvalidOperationException("连接已认证");
                    var info = data.As<LocalIdentityInfo>();
                    conn = await AuthenticateAsync(mux, info, remoteIp);
                    authenticated.TrySetResult(conn);
                    return new
                    {
                        deviceId = DeviceId,
                        nodeId = NodeId,
                        endpoints = Endpoints(),
                        revision = Consensus.State.Config.Revision,
                        heartbeatSeconds = Consensus.State.Config.Settings.HeartbeatSeconds,
                        version = C.Version
                    };
                }
                if (conn == null) throw new UnauthorizedAccessException("连接未认证");
                EnsureAuthorized(conn);
                return await HandleLocalRequest(conn, method, data);
            };
            mux.StreamHandler = async stream =>
            {
                if (conn == null) { stream.Reject("连接未认证"); return; }
                EnsureAuthorized(conn);
                await HandleLocalStream(conn, stream);
            };
            mux.Start();

            var completed = await Task.WhenAny(authenticated.Task, Task.Delay(TimeSpan.FromSeconds(15), _cts.Token));
            if (completed != authenticated.Task) return;
            conn = await authenticated.Task;

            while (!mux.IsClosed && !_cts.IsCancellationRequested)
            {
                await Task.Delay(1000, _cts.Token);
                var timeout = Math.Max(15, Consensus.State.Config.Settings.HeartbeatSeconds * 4);
                if (mux.IdleMilliseconds > timeout * 1000L)
                {
                    Log.Warn("连接", $"本地节点 {conn.Info.NodeName} 心跳超时");
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            if (!_cts.IsCancellationRequested && ex is not EndOfStreamException && ex is not WebSocketException)
                Log.Info("连接", $"控制连接结束 {remoteIp}：{ex.Message}");
        }
        finally
        {
            mux?.Dispose();
        }
    }

    private void EnsureAuthorized(LocalConnection c)
    {
        var s = Consensus.State;
        if (!Consensus.Available) throw new InvalidOperationException("远端集群未达到多数节点在线");
        if (s.OwnerClusterId != c.Info.ClusterId || c.Generation != s.Generation ||
            !C.Eq(Credentials.Hash(c.Info.Credential), s.OwnerCredentialHash) ||
            s.BlockedLocalNodes.Contains(c.Info.NodeId))
            throw new UnauthorizedAccessException("本地节点未获授权");
    }

    private async Task<LocalConnection> AuthenticateAsync(Mux mux, LocalIdentityInfo info, string ip)
    {
        if (info.Protocol != C.Protocol)
            throw new InvalidOperationException($"协议版本不一致：远端 {C.Protocol}，本地 {info.Protocol}");
        if (string.IsNullOrWhiteSpace(info.ClusterId) || string.IsNullOrWhiteSpace(info.NodeId) || string.IsNullOrWhiteSpace(info.Credential))
            throw new InvalidOperationException("本地身份信息不完整");
        if (!Consensus.Available) throw new InvalidOperationException("远端集群未达到多数节点在线，请稍后重试");

        var hash = Credentials.Hash(info.Credential);
        var state = Consensus.State;
        if (!string.IsNullOrEmpty(state.OwnerClusterId))
        {
            if (state.OwnerClusterId != info.ClusterId || !C.Eq(state.OwnerCredentialHash, hash))
            {
                Log.Warn("绑定", $"拒绝 {ip} 添加远端：设备已绑定到其他本地集群");
                throw new InvalidOperationException("该远端设备已被其他本地或本地集群添加");
            }
        }
        else
        {
            if (!info.Claim) throw new InvalidOperationException("远端设备尚未绑定或已解除绑定，请重新添加");
            var credentialKey = Convert.ToBase64String(C.Key(info.Credential, "udp-discovery"));
            await Consensus.SubmitAsync(new RemoteCommand
            {
                Type = "claim",
                ClusterId = info.ClusterId,
                ClusterName = info.ClusterName,
                CredentialHash = hash,
                UdpKey = credentialKey,
                PairingToken = info.PairingToken
            });
            Log.Audit($"本地集群 {info.ClusterName} ({info.ClusterId}) 绑定了远端设备，来源 {ip}");
        }

        state = Consensus.State;
        if (state.OwnerClusterId != info.ClusterId || !C.Eq(state.OwnerCredentialHash, hash))
            throw new InvalidOperationException("远端绑定状态已变化");
        if (state.BlockedLocalNodes.Contains(info.NodeId))
            throw new InvalidOperationException("此本地节点已被禁止连接");

        var conn = new LocalConnection
        {
            Mux = mux,
            Info = info,
            RemoteIp = ip,
            Generation = state.Generation,
            Health = new NodeHealth { NodeId = info.NodeId, Name = info.NodeName }
        };

        LocalConnection? previous = null;
        Locals.AddOrUpdate(info.NodeId, conn, (_, old) => { previous = old; return conn; });
        previous?.Mux.Dispose();

        mux.Closed += () =>
        {
            if (((ICollection<KeyValuePair<string, LocalConnection>>)Locals).Remove(new(info.NodeId, conn)))
                Log.Warn("连接", $"本地节点 {info.NodeName} 已断开");
        };
        Log.Info("连接", $"本地节点 {info.NodeName} ({info.NodeId}) 已连接，来源 {ip}");
        return conn;
    }

    public IEnumerable<int> ReservedTcp() => [Options.ControlPort];
    public IEnumerable<int> ReservedUdp() => [Options.P2PPort];

    private RemoteCommand OwnerCommand(LocalConnection c, string type) => new()
    {
        Type = type,
        ClusterId = c.Info.ClusterId,
        CredentialHash = Credentials.Hash(c.Info.Credential)
    };

    private static RemoteCommand WithNewPairing(RemoteCommand c)
    {
        c.NewPairingToken = C.Id(32);
        c.NewPairingExpiresAt = DateTimeOffset.UtcNow.AddDays(7);
        return c;
    }

    private async Task<object?> HandleLocalRequest(LocalConnection c, string method, JsonElement data)
    {
        switch (method)
        {
            case "config.get":
                return Consensus.State.Config;
            case "config.push":
            {
                var cfg = data.As<RemoteConfig>();
                Validate.Config(cfg, ReservedTcp(), ReservedUdp());
                CheckPortsAvailable(cfg);
                var cmd = OwnerCommand(c, "config");
                cmd.Config = cfg;
                await Consensus.SubmitAsync(cmd);
                Log.Info("配置", $"已应用本地节点 {c.Info.NodeName} 推送的配置，版本 {cfg.Revision}");
                return new { revision = cfg.Revision, errors = ListenerErrors.ToDictionary(x => x.Key, x => x.Value) };
            }
            case "status":
                return await ClusterStatusAsync();
            case "release":
                await Consensus.SubmitAsync(WithNewPairing(OwnerCommand(c, "release")));
                WriteTicketFiles();
                Log.Audit("本地集群解除了远端绑定");
                return true;
            case "health":
            {
                var h = data.As<NodeHealth>();
                h.NodeId = c.Info.NodeId;
                c.Health = h;
                return true;
            }
            case "connections.close":
            {
                var id = data.GetProperty("id").GetString() ?? "";
                if (Connections.TryGetValue(id, out var active)) active.Cts.Cancel();
                else
                {
                    foreach (var p in Consensus.Transport.Peers.Keys)
                    {
                        try
                        {
                            await Consensus.Transport.SendAsync(p, new RaftMessage { Type = "close", From = NodeId, Data = J.E(id) });
                        }
                        catch { }
                    }
                }
                return true;
            }
            case "node.block":
            {
                var cmd = OwnerCommand(c, data.GetProperty("blocked").GetBoolean() ? "block" : "unblock");
                cmd.NodeId = data.GetProperty("nodeId").GetString() ?? "";
                if (cmd.NodeId == c.Info.NodeId) throw new InvalidOperationException("不能禁止当前节点");
                await Consensus.SubmitAsync(cmd);
                return true;
            }
            case "peer.list":
                return await AllLocalNodesAsync();
            case "cluster.sync":
            {
                var target = data.GetProperty("target").GetString() ?? "";
                var payload = data.GetProperty("payload").GetString() ?? "";
                return await ForwardSyncAsync(c.Info.NodeId, target, payload);
            }
            case "cluster.add":
                return await AddMemberAsync(data.GetProperty("ticket").GetString() ?? "");
            case "cluster.remove":
                await RemoveMemberAsync(data.GetProperty("nodeId").GetString() ?? "");
                return true;
            case "cluster.identity":
                return ExportIdentity();
            case "cluster.leave":
            {
                // Without "leave" only the next identity is prepared; with it a sole member leaves right away.
                var ticket = PrepareLeave();
                if (data.TryGetProperty("leave", out var leave) && leave.GetBoolean()) LeaveAlone();
                return new { ticket, nodeId = NodeId };
            }
            case "cluster.dissolve":
                await DissolveAsync();
                Log.Audit("本地集群删除了远端集群，全部节点恢复为未绑定的单台远端");
                return true;
            case "upgrade.status":
                return Upgrades.Status();
            case "upgrade.begin":
                return new
                {
                    id = Upgrades.Begin(data.GetProperty("size").GetInt64(), data.GetProperty("sha256").GetString() ?? ""),
                    nodeId = NodeId
                };
            case "upgrade.chunk":
                return Upgrades.Chunk(data.GetProperty("id").GetString() ?? "", data.GetProperty("offset").GetInt64(),
                    Convert.FromBase64String(data.GetProperty("data").GetString() ?? ""));
            case "upgrade.commit":
                return new { version = Upgrades.Commit(data.GetProperty("id").GetString() ?? ""), current = C.Version };
            case "upgrade.apply":
                return Upgrades.Apply();
            default:
                throw new InvalidOperationException("不支持的请求：" + method);
        }
    }

    private void CheckPortsAvailable(RemoteConfig cfg)
    {
        var desired = DesiredListeners(cfg);
        foreach (var d in desired)
        {
            lock (_listenerLock)
            {
                if (_listeners.ContainsKey(d.Key)) continue;
            }
            try
            {
                if (d.Udp)
                {
                    using var u = UdpPackets.Bind(d.Port, Options.BindAddress);
                }
                else
                {
                    var l = Net.Listener(Options.BindAddress, d.Port);
                    l.Stop();
                }
            }
            catch (SocketException ex)
            {
                throw new InvalidOperationException($"远端节点 {NodeId} 无法监听端口 {d.Port}：{ex.Message}");
            }
        }
    }

    private sealed record Desired(string Key, int Port, bool Udp, string Kind, string MappingId);

    public bool IsListening(string key)
    {
        lock (_listenerLock) return _listeners.ContainsKey(key);
    }

    public (int Tcp, int Udp, int Failed) MappingListenerCounts()
    {
        int tcp, udp;
        lock (_listenerLock)
        {
            tcp = _listeners.Keys.Count(k => k.StartsWith("tcp:") || k.StartsWith("web:"));
            udp = _listeners.Keys.Count(k => k.StartsWith("udp:"));
        }
        return (tcp, udp, ListenerErrors.Keys.Count(k => k.StartsWith("tcp:") || k.StartsWith("udp:") || k.StartsWith("web:")));
    }

    private List<Desired> DesiredListeners(RemoteConfig cfg, bool bound = true)
    {
        var list = new List<Desired>();
        if (!bound) return list;
        var s = cfg.Settings;
        if (s.EnableP2P) list.Add(new($"p2p:{Options.P2PPort}", Options.P2PPort, true, "p2p", ""));
        var enabled = cfg.Mappings.Where(m => m.Enabled && m.PublicPort is > 0 and <= 65535).ToList();
        foreach (var port in enabled.Where(Validate.IsWeb).Select(m => m.PublicPort).Distinct().Order())
            list.Add(new($"web:{port}", port, false, "web", ""));
        foreach (var m in enabled)
        {
            if (m.Type == "tcp") list.Add(new($"tcp:{m.PublicPort}:{m.Id}", m.PublicPort, false, "tcp", m.Id));
            if (m.Type == "udp") list.Add(new($"udp:{m.PublicPort}:{m.Id}", m.PublicPort, true, "udp", m.Id));
        }
        return list;
    }

    public void Reconcile()
    {
        lock (_listenerLock)
        {
            if (_cts.IsCancellationRequested) return;
            var desired = DesiredListeners(Consensus.State.Config, !string.IsNullOrEmpty(Consensus.State.OwnerClusterId));
            var keys = desired.Select(d => d.Key).ToHashSet();
            foreach (var key in _listeners.Keys.Where(k => !keys.Contains(k)).ToList())
            {
                _listeners[key].Stop();
                _listeners.Remove(key);
            }
            foreach (var key in ListenerErrors.Keys.Where(k => !keys.Contains(k)).ToList())
                ListenerErrors.TryRemove(key, out _);

            foreach (var d in desired)
            {
                if (_listeners.ContainsKey(d.Key)) continue;
                var h = new ListenerHandle { Key = d.Key };
                try
                {
                    if (d.Udp)
                    {
                        h.Udp = UdpPackets.Bind(d.Port, Options.BindAddress);
                        _listeners[d.Key] = h;
                        if (d.Kind == "p2p") _ = Task.Run(() => UdpAssistLoop(h));
                        else _ = Task.Run(() => UdpLoop(h, d.MappingId));
                    }
                    else
                    {
                        h.Tcp = Net.Listener(Options.BindAddress, d.Port);
                        _listeners[d.Key] = h;
                        _ = Task.Run(() => TcpLoop(h, d));
                    }
                    ListenerErrors.TryRemove(d.Key, out _);
                }
                catch (Exception ex)
                {
                    h.Stop();
                    if (!ListenerErrors.TryGetValue(d.Key, out var old) || old != ex.Message)
                        Log.Warn("监听", $"无法监听 {d.Key}：{ex.Message}");
                    ListenerErrors[d.Key] = ex.Message;
                }
            }
        }
    }

    private async Task MaintenanceLoop()
    {
        var tick = 0;
        var wasAvailable = true;
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(2000, _cts.Token);
                tick++;
                Reconcile();

                var available = Consensus.Available;
                if (!available && wasAvailable && !Leaving)
                {
                    Log.Warn("集群", "远端集群失去多数节点，暂停转发以避免状态不一致");
                    foreach (var c in Connections.Values) try { c.Cts.Cancel(); } catch { }
                }
                else if (available && !wasAvailable) Log.Info("集群", "远端集群恢复多数节点");
                wasAvailable = available;

                await MaintainMembershipAsync();
                if (Consensus.Clustered)
                {
                    foreach (var p in Consensus.Transport.Peers.Keys)
                    {
                        try
                        {
                            using var t = new CancellationTokenSource(1500);
                            var r = await Consensus.Transport.SendAsync(p, new RaftMessage
                            {
                                Type = "endpoint",
                                From = NodeId,
                                Data = J.E(SelfEndpoint())
                            }, t.Token);
                            if (r.Success) _peerEndpoints[p] = r.Data.As<EndpointInfo>();
                        }
                        catch { }
                    }
                }

                var now = Environment.TickCount64;
                foreach (var kv in _connectionRates)
                {
                    lock (kv.Value)
                    {
                        while (kv.Value.Count > 0 && now - kv.Value.Peek() > 60000) kv.Value.Dequeue();
                        if (kv.Value.Count == 0) _connectionRates.TryRemove(kv.Key, out _);
                    }
                }
                if (tick % 1800 == 0) Log.Cleanup();
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { Log.Warn("运行", ex.Message); }
        }
    }

    private async Task SendAlertAsync(LogEntry e)
    {
        var url = Consensus.State.Config.Settings.WebhookUrl;
        if (string.IsNullOrWhiteSpace(url)) return;
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastWebhook);
        if (now - last < 10000) return;
        Interlocked.Exchange(ref _lastWebhook, now);
        using var content = new StringContent(J.S(new { source = "remote", deviceId = DeviceId, nodeId = NodeId, time = e.Time, level = e.Level, category = e.Category, message = e.Message }), Encoding.UTF8, "application/json");
        using var response = await WebhookClient.PostAsync(url, content);
    }

    private async Task UdpAssistLoop(ListenerHandle h)
    {
        var udp = h.Udp!;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token, h.Cts.Token);
        while (!cts.IsCancellationRequested)
        {
            try
            {
                var r = await udp.ReceiveAsync(cts.Token);
                var s = Consensus.State;
                if (!s.Config.Settings.EnableP2P || string.IsNullOrEmpty(s.UdpKey)) continue;
                if (!UdpPackets.Is(r.Buffer, UdpPackets.DiscoveryMagic)) continue;
                var key = Convert.FromBase64String(s.UdpKey);
                var d = UdpPackets.ReadDiscovery(key, r.Buffer);
                if (d.Kind != "discover" || Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - d.Time) > 120) continue;
                var response = UdpPackets.Discovery(key, new UdpDiscovery
                {
                    Kind = "discovered",
                    NodeId = NodeId,
                    Nonce = d.Nonce,
                    Time = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    Endpoint = UdpPackets.Normalize(r.RemoteEndPoint).ToString()
                });
                await udp.SendAsync(response, r.RemoteEndPoint, cts.Token);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    public async Task ResetBindingAsync()
    {
        await Consensus.SubmitAsync(WithNewPairing(new RemoteCommand { Type = "reset" }));
        WriteTicketFiles();
        Log.Audit("远端管理员重置了设备绑定");
    }

    public ValueTask DisposeAsync()
    {
        if (_cts.IsCancellationRequested) return ValueTask.CompletedTask;
        _cts.Cancel();
        lock (_listenerLock)
        {
            foreach (var l in _listeners.Values) l.Stop();
            _listeners.Clear();
        }
        foreach (var c in Connections.Values) try { c.Cts.Cancel(); } catch { }
        foreach (var l in Locals.Values) l.Mux.Dispose();
        foreach (var l in _clusterLinks.Values) l.Dispose();
        Consensus.Dispose();
        Identity.Dispose();
        return ValueTask.CompletedTask;
    }
}
