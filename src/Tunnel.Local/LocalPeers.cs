using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Tunnel.Shared;

namespace Tunnel.Local;

/// <summary>
/// A channel to another local node: relayed through a remote first, upgraded to P2P when possible.
/// </summary>
public sealed class PeerConnection : IDisposable
{
    public required string NodeId { get; init; }
    public required string SessionId { get; init; }
    public required string RemoteId { get; init; }
    public required string Initiator { get; init; }
    public required AdaptiveLink Link { get; init; }
    public required Mux Mux { get; init; }
    public UdpPeerLink? Udp { get; set; }
    public bool RelayOnly { get; set; }
    public long LastP2PAttempt;

    public void Dispose()
    {
        Mux.Dispose();
        Udp?.Dispose();
    }
}

public sealed partial class LocalRuntime
{
    private readonly ConcurrentDictionary<string, PeerConnection> _peers = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _peerLocks = new();
    private readonly ConcurrentDictionary<string, VisitorHandle> _visitors = new();
    private readonly ConcurrentDictionary<string, PeerSyncStatus> _peerSync = new();
    private readonly ConcurrentDictionary<string, long> _syncNonces = new();
    private readonly HttpClient _lanHttp = new(new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(1) })
    {
        Timeout = TimeSpan.FromSeconds(5)
    };

    private sealed class PeerSyncStatus
    {
        public string Path { get; set; } = "";
        public DateTimeOffset Time { get; set; }
        public string Error { get; set; } = "";
    }

    private sealed class VisitorHandle
    {
        public required string Signature;
        public required Visitor Visitor;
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

    public ConcurrentDictionary<string, string> VisitorErrors { get; } = new();

    private byte[] SyncKey => C.Key(ClusterSecret, "local-cluster-sync");

    private SyncMessage CreateSync(bool includeAll = false)
    {
        lock (_gate)
        {
            return new SyncMessage
            {
                ClusterId = _state.ClusterId,
                Sender = _state.NodeId,
                Versions = _state.Records.ToDictionary(k => k.Key, k => k.Value.Stamp),
                Records = includeAll ? _state.Records.Values.Select(J.Clone).ToList() : []
            };
        }
    }

    private static bool Newer(SyncRecord incoming, SyncRecord? current)
    {
        if (current == null) return true;
        if (incoming.Clock != current.Clock) return incoming.Clock > current.Clock;
        return string.CompareOrdinal(incoming.Writer, current.Writer) > 0;
    }

    private void Merge(IEnumerable<SyncRecord> records)
    {
        var changed = false;
        lock (_gate)
        {
            foreach (var r in records)
            {
                if (string.IsNullOrEmpty(r.Kind) || string.IsNullOrEmpty(r.Id)) continue;
                _state.Records.TryGetValue(r.Key, out var current);
                if (!Newer(r, current)) continue;
                _state.Records[r.Key] = r;
                _state.Clock = Math.Max(_state.Clock, r.Clock);
                changed = true;
            }
            if (changed) SaveLocked();
        }
        if (changed)
        {
            Log.Info("本地集群", "已同步其他本地节点的配置");
            _ = Task.Run(async () =>
            {
                try { ReconcileVisitors(); await PublishAllAsync(false); }
                catch { }
            });
        }
    }

    private List<SyncRecord> Missing(Dictionary<string, string> versions)
    {
        lock (_gate)
        {
            return _state.Records.Values
                .Where(r => !versions.TryGetValue(r.Key, out var stamp) || CompareStamp(r.Stamp, stamp) > 0)
                .Select(J.Clone).ToList();
        }
    }

    private static int CompareStamp(string a, string b)
    {
        var ia = a.IndexOf(':');
        var ib = b.IndexOf(':');
        if (ia < 0 || ib < 0) return string.CompareOrdinal(a, b);
        var ca = long.Parse(a[..ia]);
        var cb = long.Parse(b[..ib]);
        var c = ca.CompareTo(cb);
        return c != 0 ? c : string.CompareOrdinal(a[(ia + 1)..], b[(ib + 1)..]);
    }

    public string HandleSyncPayload(string payload)
    {
        var msg = C.OpenText<SyncMessage>(SyncKey, payload);
        if (msg.ClusterId != ClusterId) throw new UnauthorizedAccessException("本地集群不匹配");
        if (Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - msg.Time) > 120)
            throw new UnauthorizedAccessException("同步消息已过期");
        if (!_syncNonces.TryAdd(msg.Nonce, msg.Time))
            throw new UnauthorizedAccessException("重复的同步消息");
        if (_syncNonces.Count > 5000)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            foreach (var kv in _syncNonces)
                if (now - kv.Value > 120) _syncNonces.TryRemove(kv.Key, out _);
        }

        Merge(msg.Records);
        var response = CreateSync();
        response.Records = Missing(msg.Versions);
        response.Response = true;
        return C.SealText(SyncKey, response);
    }

    private async Task ExchangeAsync(string peerId, Func<string, Task<string>> send)
    {
        var first = CreateSync();
        var response = C.OpenText<SyncMessage>(SyncKey, await send(C.SealText(SyncKey, first)));
        // An empty peerId means a statically configured LAN address whose node id is not known yet.
        if (response.ClusterId != ClusterId || (peerId.Length > 0 && response.Sender != peerId))
            throw new UnauthorizedAccessException("同步响应来源不匹配");
        Merge(response.Records);

        var missing = Missing(response.Versions);
        if (missing.Count > 0)
        {
            var second = CreateSync();
            second.Records = missing;
            var reply = C.OpenText<SyncMessage>(SyncKey, await send(C.SealText(SyncKey, second)));
            if (reply.ClusterId != ClusterId) throw new UnauthorizedAccessException("同步响应来源不匹配");
            Merge(reply.Records);
        }
    }

    private async Task SyncLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(2000, _cts.Token);
                await SyncOnceAsync();
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                if (!_cts.IsCancellationRequested) Log.Warn("本地集群", ex.Message);
            }
        }
    }

    private readonly SemaphoreSlim _syncLock = new(1, 1);

    public async Task SyncOnceAsync()
    {
        if (!await _syncLock.WaitAsync(0)) return;
        try
        {
            var self = NodeId;
            var nodes = List<LocalNodeInfo>("node").Where(n => n.NodeId != self).ToDictionary(n => n.NodeId);

            // Discover nodes connected through any remote.
            foreach (var remote in List<RemoteDevice>("remote"))
            {
                foreach (var mux in Connected(remote.DeviceId).Take(1))
                {
                    try
                    {
                        var list = await mux.CallAsync<List<JsonElement>>("peer.list", null, 5);
                        foreach (var item in list ?? [])
                        {
                            var id = item.GetProperty("nodeId").GetString() ?? "";
                            if (id.Length > 0 && id != self && !nodes.ContainsKey(id))
                                nodes[id] = new LocalNodeInfo { NodeId = id, Name = item.GetProperty("name").GetString() ?? id };
                        }
                    }
                    catch { }
                }
            }

            // Static LAN peers help bootstrap nodes configured with the same cluster credentials.
            if (!Options.DisableDirectLan)
            {
                foreach (var address in Options.Peers)
                {
                    try
                    {
                        await ExchangeAsync("", payload => SendLan(address, payload, _cts.Token));
                    }
                    catch { }
                }
            }

            await Task.WhenAll(nodes.Values.Select(SyncNode));

            foreach (var p in _peers.Values)
            {
                if (p.Mux.IsClosed)
                {
                    ((ICollection<KeyValuePair<string, PeerConnection>>)_peers).Remove(new(p.NodeId, p));
                    continue;
                }
                MaintainPeer(p);
            }
        }
        finally { _syncLock.Release(); }
    }

    private async Task<string> SendLan(string address, string payload, CancellationToken ct)
    {
        using var content = new StringContent(payload, Encoding.UTF8, "text/plain");
        using var response = await _lanHttp.PostAsync(address.TrimEnd('/') + "/local-cluster/sync", content, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(ct);
    }

    private async Task SyncNode(LocalNodeInfo node)
    {
        string? error = null;

        if (_peers.TryGetValue(node.NodeId, out var peer) && !peer.Mux.IsClosed)
        {
            try
            {
                await ExchangeAsync(node.NodeId, async payload =>
                    (await peer.Mux.CallAsync("sync", payload, 10)).As<string>());
                _peerSync[node.NodeId] = new PeerSyncStatus { Path = peer.Link.Mode, Time = DateTimeOffset.Now };
                return;
            }
            catch (Exception ex) { error = ex.Message; }
        }

        if (!Options.DisableDirectLan)
        {
            foreach (var address in node.Addresses)
            {
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    timeout.CancelAfter(TimeSpan.FromSeconds(1.5));
                    await ExchangeAsync(node.NodeId, payload => SendLan(address, payload, timeout.Token));
                    _peerSync[node.NodeId] = new PeerSyncStatus { Path = "lan", Time = DateTimeOffset.Now };

                    // Establish a peer channel as well when private services need it.
                    if (NeedsPeer(node.NodeId))
                        try { await GetPeerAsync(node.NodeId); } catch { }
                    return;
                }
                catch (Exception ex) { error = ex.Message; }
            }
        }

        try
        {
            var peerConnection = await GetPeerAsync(node.NodeId);
            await ExchangeAsync(node.NodeId, async payload =>
                (await peerConnection.Mux.CallAsync("sync", payload, 10)).As<string>());
            _peerSync[node.NodeId] = new PeerSyncStatus { Path = peerConnection.Link.Mode, Time = DateTimeOffset.Now };
            return;
        }
        catch (Exception ex) { error = ex.Message; }

        // Fall back to control-message relay if peer streams are unavailable.
        foreach (var remote in List<RemoteDevice>("remote"))
        {
            foreach (var mux in Connected(remote.DeviceId).Take(1))
            {
                try
                {
                    await ExchangeAsync(node.NodeId, async payload =>
                        (await mux.CallAsync("cluster.sync", new { target = node.NodeId, payload }, 10)).As<string>());
                    _peerSync[node.NodeId] = new PeerSyncStatus { Path = "relay", Time = DateTimeOffset.Now };
                    return;
                }
                catch (Exception ex) { error = ex.Message; }
            }
        }
        _peerSync[node.NodeId] = new PeerSyncStatus { Path = "offline", Time = DateTimeOffset.Now, Error = error ?? "" };
    }

    private bool NeedsPeer(string nodeId)
    {
        var self = NodeId;
        var services = List<PrivateService>("service");
        return List<Visitor>("visitor").Any(v =>
        {
            if (!v.Enabled) return false;
            var s = services.FirstOrDefault(x => x.Id == v.ServiceId);
            return s != null && ((v.NodeId == self && s.NodeId == nodeId) || (s.NodeId == self && v.NodeId == nodeId));
        });
    }

    public async Task<PeerConnection> GetPeerAsync(string nodeId)
    {
        if (nodeId == NodeId) throw new InvalidOperationException("不能连接自身节点");
        if (_peers.TryGetValue(nodeId, out var existing) && !existing.Mux.IsClosed) return existing;

        var gate = _peerLocks.GetOrAdd(nodeId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(_cts.Token);
        try
        {
            if (_peers.TryGetValue(nodeId, out existing) && !existing.Mux.IsClosed) return existing;
            Exception? last = null;
            foreach (var remote in List<RemoteDevice>("remote"))
            {
                foreach (var mux in Connected(remote.DeviceId))
                {
                    try
                    {
                        var session = C.Id(16);
                        var stream = await mux.OpenAsync(new OpenRequest
                        {
                            Kind = "peer",
                            TargetNode = nodeId,
                            SourceNode = NodeId,
                            SessionId = session
                        }, _cts.Token, 10);
                        var peer = CreatePeer(remote.DeviceId, nodeId, session, stream, NodeId);
                        RegisterPeer(peer);
                        Log.Info("节点通信", $"已通过远端中转连接本地节点 {nodeId}");
                        _ = Task.Run(() => NegotiateP2P(peer));
                        return peer;
                    }
                    catch (Exception ex) { last = ex; }
                }
            }
            throw new InvalidOperationException("无法连接本地节点 " + nodeId + "：" + (last?.Message ?? "没有可用的远端连接"));
        }
        finally { gate.Release(); }
    }

    private PeerConnection CreatePeer(string remoteId, string nodeId, string session, MuxStream stream, string initiator)
    {
        if (session.Length != 32) throw new InvalidDataException("节点会话编号无效");
        var relayKey = C.Key(ClusterSecret, "peer-relay:" + session);
        var adaptive = new AdaptiveLink(new StreamLink(stream, relayKey));
        var mux = new Mux(adaptive, initiator == NodeId);
        var peer = new PeerConnection
        {
            NodeId = nodeId,
            SessionId = session,
            RemoteId = remoteId,
            Initiator = initiator,
            Link = adaptive,
            Mux = mux
        };
        mux.Handler = async (method, data) =>
        {
            switch (method)
            {
                case "sync":
                    return HandleSyncPayload(data.As<string>());
                case "p2p.negotiate":
                {
                    if (!P2PAllowed() || peer.RelayOnly) return new { enabled = false, candidates = new List<string>() };
                    var candidates = data.GetProperty("candidates").As<List<string>>() ?? [];
                    var udpSession = data.GetProperty("session").GetString() ?? "";
                    if (udpSession.Length != 32) throw new InvalidDataException("P2P 会话编号无效");
                    UdpPeerLink udp;
                    lock (_udpLock)
                    {
                        peer.Udp?.Dispose();
                        udp = Udp.CreateLink(udpSession, C.Key(ClusterSecret, "peer-udp:" + udpSession));
                        peer.Udp = udp;
                    }
                    peer.Link.PrepareDirect(udp);
                    udp.Punch(candidates);
                    _ = Task.Run(() => WaitAndSwitch(peer, udp));
                    return new { enabled = true, candidates = Udp.Candidates() };
                }
                case "peer.mode":
                {
                    var relayOnly = data.GetProperty("relayOnly").GetBoolean();
                    peer.RelayOnly = relayOnly;
                    await peer.Link.ForceRelayAsync(relayOnly);
                    if (relayOnly)
                    {
                        peer.Udp?.Dispose();
                        peer.Udp = null;
                    }
                    return true;
                }
                default:
                    throw new InvalidOperationException("不支持的节点请求：" + method);
            }
        };
        mux.StreamHandler = inner => HandlePeerStream(peer, inner);
        adaptive.PathChanged += mode => Log.Info("节点通信", $"与本地节点 {nodeId} 的通信路径：{(mode == "p2p" ? "P2P 直连" : mode == "relay" ? "远端中转" : mode)}");
        mux.Closed += () =>
        {
            ((ICollection<KeyValuePair<string, PeerConnection>>)_peers).Remove(new(nodeId, peer));
            peer.Udp?.Dispose();
        };
        return peer;
    }

    private bool P2PAllowed()
    {
        lock (_gate) return _state.EnableP2P && !Options.DisableP2P;
    }

    private readonly object _udpLock = new();

    private void RegisterPeer(PeerConnection peer)
    {
        PeerConnection? old = null;
        _peers.AddOrUpdate(peer.NodeId, peer, (_, existing) =>
        {
            if (existing.Mux.IsClosed) return peer;
            // Resolve simultaneous initiation consistently on both sides.
            var self = NodeId;
            var preferred = string.CompareOrdinal(self, peer.NodeId) < 0 ? self : peer.NodeId;
            if (peer.Initiator == preferred && existing.Initiator != preferred)
            {
                old = existing;
                return peer;
            }
            old = peer;
            return existing;
        });

        // The accepted connection must be started before any data is processed.
        peer.Mux.Start();
        if (old != null)
        {
            // Give the other side a moment; close the duplicate.
            _ = Task.Run(async () =>
            {
                await Task.Delay(100);
                old.Dispose();
            });
        }
    }

    private async Task AcceptPeer(string remoteId, MuxStream stream)
    {
        var req = stream.Request;
        if (string.IsNullOrEmpty(req.SourceNode) || req.SourceNode == NodeId)
        {
            stream.Reject("来源节点无效");
            return;
        }
        var peer = CreatePeer(remoteId, req.SourceNode, req.SessionId, stream, req.SourceNode);
        RegisterPeer(peer);
        await stream.AcceptAsync();
        Log.Info("节点通信", $"本地节点 {req.SourceNode} 通过远端中转建立了连接");

        // Keep the underlying relay stream alive until the peer connection closes.
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        peer.Mux.Closed += () => done.TrySetResult();
        if (peer.Mux.IsClosed) done.TrySetResult();

        // If this relay closes, the peer may continue over P2P. Wait only while relay is open;
        // disposing the relay later is harmless if already closed.
        while (!peer.Mux.IsClosed && !_cts.IsCancellationRequested)
        {
            if (!peer.Link.HasRelay) return;
            await Task.WhenAny(done.Task, Task.Delay(1000));
        }
    }

    private async Task NegotiateP2P(PeerConnection peer)
    {
        try
        {
            if (!P2PAllowed() || peer.RelayOnly || peer.Mux.IsClosed) return;
            Interlocked.Exchange(ref peer.LastP2PAttempt, Environment.TickCount64);
            var remote = Get<RemoteDevice>("remote", peer.RemoteId);
            if (remote != null)
            {
                foreach (var ep in remote.Endpoints)
                    try { await Udp.DiscoverAsync(remote.DeviceId, ep, _cts.Token); } catch { }
                await Task.Delay(150);
            }

            // UDP session id: use a fresh identifier for every negotiation.
            var udpSession = C.Id(16);
            var key = C.Key(ClusterSecret, "peer-udp:" + udpSession);
            UdpPeerLink udp;
            lock (_udpLock)
            {
                peer.Udp?.Dispose();
                udp = Udp.CreateLink(udpSession, key);
                peer.Udp = udp;
            }
            peer.Link.PrepareDirect(udp);
            var response = await peer.Mux.CallAsync("p2p.negotiate", new { session = udpSession, candidates = Udp.Candidates() }, 10);
            if (!response.GetProperty("enabled").GetBoolean())
            {
                udp.Dispose();
                return;
            }
            var candidates = response.GetProperty("candidates").As<List<string>>() ?? [];
            udp.Punch(candidates);
            await WaitAndSwitch(peer, udp);
        }
        catch (Exception ex)
        {
            if (!peer.Mux.IsClosed) Log.Info("P2P", $"与 {peer.NodeId} 建立直连失败，继续使用中转：{ex.Message}");
        }
    }

    private async Task WaitAndSwitch(PeerConnection peer, UdpPeerLink udp)
    {
        try
        {
            var completed = await Task.WhenAny(udp.Established.Task, Task.Delay(6000));
            if (completed == udp.Established.Task && udp.Connected && !peer.Mux.IsClosed && !peer.RelayOnly)
            {
                if (peer.Link.Mode != "p2p")
                {
                    // Both sides attach the same UDP link; avoid attaching twice.
                    if (_attachedUdp.TryAdd(udp, 0))
                        await peer.Link.SetDirectAsync(udp);
                }
            }
            else
            {
                udp.Dispose();
            }
        }
        catch { }
    }

    private readonly ConcurrentDictionary<UdpPeerLink, byte> _attachedUdp = new();

    /// <summary>
    /// Periodically retries P2P for relayed peers. Only the initiator retries so both sides do not race.
    /// </summary>
    private void MaintainPeer(PeerConnection peer)
    {
        if (peer.Link.Mode == "relay" && !peer.RelayOnly && P2PAllowed() &&
            Environment.TickCount64 - Interlocked.Read(ref peer.LastP2PAttempt) > 30000 &&
            peer.Initiator == NodeId)
        {
            _ = Task.Run(() => NegotiateP2P(peer));
        }
    }

    public async Task SetPeerModeAsync(string nodeId, bool relayOnly)
    {
        var peer = await GetPeerAsync(nodeId);
        peer.RelayOnly = relayOnly;
        await peer.Mux.CallAsync("peer.mode", new { relayOnly });
        await peer.Link.ForceRelayAsync(relayOnly);
        if (relayOnly)
        {
            peer.Udp?.Dispose();
            peer.Udp = null;
        }
        else
        {
            _ = Task.Run(() => NegotiateP2P(peer));
        }
    }

    private async Task HandlePeerStream(PeerConnection peer, MuxStream stream)
    {
        var req = stream.Request;
        if (req.Kind == "forward-peer")
        {
            var local = Get<LocalMapping>("mapping", req.MappingId);
            if (local == null || !local.Mapping.Enabled || local.Mapping.TargetNode != NodeId)
            {
                stream.Reject("目标映射不存在");
                return;
            }
            await ServeMapping(local.Mapping, stream);
            return;
        }

        if (req.Kind != "private")
        {
            stream.Reject("不支持的节点数据流");
            return;
        }
        var service = Get<PrivateService>("service", req.ServiceId);
        if (service == null || !service.Enabled || service.NodeId != NodeId)
        {
            stream.Reject("私有服务不存在或已停用");
            return;
        }
        if (service.AllowedNodes.Count > 0 && !service.AllowedNodes.Contains(peer.NodeId))
        {
            stream.Reject("此节点无权访问该私有服务");
            return;
        }
        CheckTarget(service.Host, service.Port);

        if (service.Protocol == "udp")
        {
            var ep = await Net.ResolveAsync(service.Host, service.Port, _cts.Token);
            using var udp = new UdpClient(ep.AddressFamily);
            udp.Connect(ep);
            await stream.AcceptAsync();
            await Datagrams.BridgeAsync(stream, udp, _cts.Token);
            return;
        }

        using var tcp = await Net.ConnectAsync(service.Host, service.Port, _cts.Token);
        await stream.AcceptAsync();
        await Pipe.RunAsync(stream, tcp.GetStream(), _cts.Token, idleSeconds: 600);
    }

    private readonly object _visitorLock = new();

    private void ReconcileVisitors()
    {
        lock (_visitorLock)
        {
            if (_cts.IsCancellationRequested) return;
            var self = NodeId;
            var desired = List<Visitor>("visitor").Where(v => v.Enabled && v.NodeId == self).ToDictionary(v => v.Id);
            foreach (var kv in _visitors)
            {
                if (!desired.TryGetValue(kv.Key, out var v) || J.S(v) != kv.Value.Signature)
                {
                    kv.Value.Stop();
                    _visitors.TryRemove(kv.Key, out _);
                }
            }
            foreach (var v in desired.Values)
            {
                if (_visitors.ContainsKey(v.Id)) continue;
                var service = Get<PrivateService>("service", v.ServiceId);
                if (service == null || !service.Enabled) continue;
                var h = new VisitorHandle { Signature = J.S(v), Visitor = v };
                try
                {
                    if (service.Protocol == "udp")
                    {
                        h.Udp = UdpPackets.Bind(v.ListenPort, v.ListenAddress);
                        _visitors[v.Id] = h;
                        _ = Task.Run(() => VisitorUdpLoop(h));
                    }
                    else
                    {
                        h.Tcp = Net.Listener(v.ListenAddress, v.ListenPort);
                        _visitors[v.Id] = h;
                        _ = Task.Run(() => VisitorTcpLoop(h));
                    }
                    VisitorErrors.TryRemove(v.Id, out _);
                }
                catch (Exception ex)
                {
                    h.Stop();
                    VisitorErrors[v.Id] = ex.Message;
                }
            }
            foreach (var id in VisitorErrors.Keys)
                if (!desired.ContainsKey(id)) VisitorErrors.TryRemove(id, out _);
        }
    }

    private async Task<Stream> OpenPrivateAsync(Visitor visitor, CancellationToken ct)
    {
        var service = Get<PrivateService>("service", visitor.ServiceId) ?? throw new IOException("私有服务不存在");
        if (!service.Enabled) throw new IOException("私有服务已停用");

        if (service.NodeId == NodeId)
        {
            CheckTarget(service.Host, service.Port);
            var tcp = await Net.ConnectAsync(service.Host, service.Port, ct);
            return tcp.GetStream();
        }

        var peer = await GetPeerAsync(service.NodeId);
        if (visitor.Mode == "relay" && !peer.RelayOnly)
            await SetPeerModeAsync(service.NodeId, true);
        else if (visitor.Mode == "auto" && peer.RelayOnly)
            await SetPeerModeAsync(service.NodeId, false);

        return await peer.Mux.OpenAsync(new OpenRequest
        {
            Kind = "private",
            ServiceId = service.Id,
            SourceNode = NodeId,
            TargetNode = service.NodeId,
            Protocol = service.Protocol
        }, ct);
    }

    private static bool VisitorAllowed(Visitor v, string ip) =>
        v.AllowIps.Count == 0 || v.AllowIps.Any(r => Net.MatchIp(r, ip));

    private async Task VisitorTcpLoop(VisitorHandle h)
    {
        while (!h.Cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await h.Tcp!.AcceptTcpClientAsync(h.Cts.Token); }
            catch { break; }
            _ = Task.Run(async () =>
            {
                using (client)
                {
                    try
                    {
                        client.NoDelay = true;
                        var ip = Net.Ip(client.Client.RemoteEndPoint);
                        if (!VisitorAllowed(h.Visitor, ip)) return;
                        using var stream = await OpenPrivateAsync(h.Visitor, h.Cts.Token);
                        await Pipe.RunAsync(client.GetStream(), stream, h.Cts.Token, idleSeconds: 600);
                    }
                    catch (Exception ex)
                    {
                        if (!h.Cts.IsCancellationRequested)
                            Log.Warn("私有访问", $"{h.Visitor.Name}：{ex.Message}");
                    }
                }
            });
        }
    }

    private sealed class VisitorUdpSession
    {
        public System.Threading.Channels.Channel<byte[]> Queue =
            System.Threading.Channels.Channel.CreateBounded<byte[]>(128);
        public long Last = Environment.TickCount64;
    }

    private async Task VisitorUdpLoop(VisitorHandle h)
    {
        var sessions = new ConcurrentDictionary<string, VisitorUdpSession>();
        try
        {
            while (!h.Cts.IsCancellationRequested)
            {
                var r = await h.Udp!.ReceiveAsync(h.Cts.Token);
                var from = UdpPackets.Normalize(r.RemoteEndPoint);
                if (!VisitorAllowed(h.Visitor, Net.NormalizeIp(from.Address.ToString()))) continue;
                var key = from.ToString();
                if (!sessions.TryGetValue(key, out var session))
                {
                    if (sessions.Count >= 1000) continue;
                    session = new VisitorUdpSession();
                    sessions[key] = session;
                    var s = session;
                    _ = Task.Run(async () =>
                    {
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(h.Cts.Token);
                        try
                        {
                            using var stream = await OpenPrivateAsync(h.Visitor, cts.Token);
                            var send = Task.Run(async () =>
                            {
                                await foreach (var p in s.Queue.Reader.ReadAllAsync(cts.Token))
                                    await Datagrams.WriteAsync(stream, p, cts.Token);
                            });
                            var receive = Task.Run(async () =>
                            {
                                while (true)
                                {
                                    var p = await Datagrams.ReadAsync(stream, cts.Token);
                                    if (p == null) break;
                                    Interlocked.Exchange(ref s.Last, Environment.TickCount64);
                                    await h.Udp.SendAsync(p, from, cts.Token);
                                }
                            });
                            var timer = Task.Run(async () =>
                            {
                                while (!cts.IsCancellationRequested)
                                {
                                    await Task.Delay(2000, cts.Token);
                                    if (Environment.TickCount64 - Interlocked.Read(ref s.Last) > 60000) break;
                                }
                            });
                            await Task.WhenAny(send, receive, timer);
                        }
                        catch (Exception ex)
                        {
                            if (!h.Cts.IsCancellationRequested) Log.Warn("私有访问", $"{h.Visitor.Name}：{ex.Message}");
                        }
                        finally
                        {
                            cts.Cancel();
                            sessions.TryRemove(key, out _);
                        }
                    });
                }
                Interlocked.Exchange(ref session.Last, Environment.TickCount64);
                session.Queue.Writer.TryWrite(r.Buffer);
            }
        }
        catch { }
    }

    public (string Invitation, string Code) CreateInvitation()
    {
        var code = C.Code();
        Invitation invitation;
        lock (_gate)
        {
            invitation = new Invitation
            {
                ClusterId = _state.ClusterId,
                ClusterName = _state.ClusterName,
                ClusterSecret = _state.ClusterSecret,
                Records = _state.Records.Values.Where(r => !r.Deleted).Select(J.Clone).ToList(),
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30)
            };
        }
        return ("NWI2." + C.SealText(C.PasswordKey(code), invitation), code);
    }

    public void JoinCluster(string invitation, string code)
    {
        Invitation inv;
        try
        {
            invitation = invitation.Trim();
            if (!invitation.StartsWith("NWI2.")) throw new InvalidDataException();
            inv = C.OpenText<Invitation>(C.PasswordKey(code), invitation[5..]);
        }
        catch { throw new ArgumentException("无法解密集群邀请，请检查邀请内容和邀请码"); }

        if (inv.ExpiresAt < DateTimeOffset.UtcNow) throw new ArgumentException("集群邀请已过期");
        lock (_gate)
        {
            if (_state.Records.Values.Any(r => r.Kind == "remote" && !r.Deleted))
                throw new InvalidOperationException("当前节点已添加远端设备，请先移除后再加入其他集群");
            _state.ClusterId = inv.ClusterId;
            _state.ClusterName = inv.ClusterName;
            _state.ClusterSecret = inv.ClusterSecret;
            _state.Records.Clear();
            _state.History.Clear();
            foreach (var r in inv.Records)
            {
                _state.Records[r.Key] = r;
                _state.Clock = Math.Max(_state.Clock, r.Clock);
            }
            SaveLocked();
        }
        foreach (var p in _peers.Values) p.Dispose();
        _peers.Clear();
        RegisterSelf();
        Log.Audit($"加入本地集群 {inv.ClusterName}");
    }

    public ValueTask DisposeAsync()
    {
        if (_cts.IsCancellationRequested) return ValueTask.CompletedTask;
        _cts.Cancel();
        foreach (var l in _links.Values)
        {
            l.Cts.Cancel();
            l.Mux?.Dispose();
        }
        foreach (var p in _peers.Values) p.Dispose();
        foreach (var v in _visitors.Values) v.Stop();
        Udp.Dispose();
        _lanHttp.Dispose();
        return ValueTask.CompletedTask;
    }
}
