using System.Net.WebSockets;
using Tunnel.Shared;

namespace Tunnel.Remote;

public sealed class LocalNodeView
{
    public string NodeId { get; set; } = "";
    public string Name { get; set; } = "";
    public string RemoteNode { get; set; } = "";
    public string Address { get; set; } = "";
    public bool Drain { get; set; }
    public int Priority { get; set; }
    public DateTimeOffset ConnectedAt { get; set; }
}

public sealed partial class RemoteRuntime
{
    private List<LocalNodeView> LocalViews() => Locals.Values.Where(l => !l.Mux.IsClosed).Select(l => new LocalNodeView
    {
        NodeId = l.Info.NodeId,
        Name = l.Info.NodeName,
        RemoteNode = NodeId,
        Address = l.RemoteIp,
        Drain = l.Health.Drain,
        Priority = l.Health.Priority,
        ConnectedAt = l.Mux.ConnectedAt
    }).ToList();

    public async Task<List<LocalNodeView>> AllLocalNodesAsync()
    {
        var result = LocalViews();
        var tasks = Consensus.Transport.Peers.Keys.Select(async p =>
        {
            try
            {
                using var t = new CancellationTokenSource(1500);
                return await Consensus.Transport.SendAsync(p, new RaftMessage { Type = "locals", From = NodeId }, t.Token);
            }
            catch { return null; }
        });
        foreach (var r in await Task.WhenAll(tasks))
            if (r is { Success: true }) result.AddRange(r.Data.As<List<LocalNodeView>>() ?? []);
        return result;
    }

    public object LocalStatus()
    {
        var process = System.Diagnostics.Process.GetCurrentProcess();
        var drives = DriveInfo.GetDrives().Where(d => d.IsReady).Select(d =>
        {
            try { return new { name = d.Name, total = d.TotalSize, free = d.AvailableFreeSpace }; }
            catch { return new { name = d.Name, total = 0L, free = 0L }; }
        }).ToList();

        return new
        {
            nodeId = NodeId,
            deviceId = DeviceId,
            version = C.Version,
            protocol = C.Protocol,
            machineName = Environment.MachineName,
            os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            architecture = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
            runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            processors = Environment.ProcessorCount,
            memory = process.WorkingSet64,
            startedAt = StartedAt,
            uptimeSeconds = (long)(DateTimeOffset.Now - StartedAt).TotalSeconds,
            addresses = Net.LocalAddresses(),
            drives,
            leader = Consensus.Leader,
            term = Consensus.Term,
            available = Consensus.Available,
            clustered = Consensus.Clustered,
            ownerClusterId = Consensus.State.OwnerClusterId,
            ownerClusterName = Consensus.State.OwnerClusterName,
            boundAt = Consensus.State.BoundAt,
            controlPort = Options.ControlPort,
            udpAssistPort = Options.P2PPort,
            revision = Consensus.State.Config.Revision,
            locals = LocalViews(),
            listenerErrors = ListenerErrors.ToDictionary(x => x.Key, x => x.Value),
            mappings = Consensus.State.Config.Mappings.Select(m =>
            {
                var st = Stat(m.Id);
                return new
                {
                    id = m.Id,
                    name = m.Name,
                    type = m.Type,
                    enabled = m.Enabled,
                    domains = m.Domains,
                    publicPort = m.PublicPort,
                    connections = Interlocked.Read(ref st.Connections),
                    active = Volatile.Read(ref st.Active),
                    bytesIn = Interlocked.Read(ref st.BytesIn),
                    bytesOut = Interlocked.Read(ref st.BytesOut),
                    rejected = Interlocked.Read(ref st.Rejected),
                    lastError = st.LastError
                };
            }).ToList(),
            connections = Connections.Values.Take(200).Select(c => new
            {
                id = c.Id,
                mappingId = c.MappingId,
                mappingName = c.MappingName,
                clientIp = c.ClientIp,
                localNode = c.LocalNode,
                protocol = c.Protocol,
                started = c.Started,
                bytesIn = Interlocked.Read(ref c.BytesIn),
                bytesOut = Interlocked.Read(ref c.BytesOut)
            }).ToList()
        };
    }

    public async Task<object> ClusterStatusAsync()
    {
        var nodes = new List<object> { LocalStatus() };
        var tasks = Consensus.Transport.Peers.Keys.Select(async p =>
        {
            try
            {
                using var t = new CancellationTokenSource(2000);
                var r = await Consensus.Transport.SendAsync(p, new RaftMessage { Type = "status", From = NodeId }, t.Token);
                if (r.Success) return (object)r.Data;
            }
            catch { }
            return new { nodeId = p, offline = true };
        });
        nodes.AddRange(await Task.WhenAll(tasks));
        return new { leader = Consensus.Leader, nodes };
    }

    public async Task<RaftMessage> HandleClusterMessageAsync(RaftMessage m)
    {
        switch (m.Type)
        {
            case "ping":
                return new RaftMessage { Success = true };
            case "leave":
                if (!Consensus.Transport.Peers.ContainsKey(m.From)) return new RaftMessage { Error = Consensus.NotMember };
                Leave();
                return new RaftMessage { Success = true };
            case "endpoint":
                _peerEndpoints[m.From] = m.Data.As<EndpointInfo>();
                return new RaftMessage { Success = true, Data = J.E(SelfEndpoint()) };
            case "locals":
                return new RaftMessage { Success = true, Data = J.E(LocalViews()) };
            case "status":
                return new RaftMessage { Success = true, Data = J.E(LocalStatus()) };
            case "close":
                if (Connections.TryGetValue(m.Data.As<string>() ?? "", out var c)) c.Cts.Cancel();
                return new RaftMessage { Success = true };
            case "sync":
            {
                try
                {
                    var source = m.Data.GetProperty("source").GetString() ?? "";
                    var target = m.Data.GetProperty("target").GetString() ?? "";
                    var result = await ForwardSyncAsync(source, target, m.Data.GetProperty("payload").GetString() ?? "", false);
                    return new RaftMessage { Success = true, Data = J.E(result) };
                }
                catch (Exception ex)
                {
                    return new RaftMessage { Success = false, Error = ex.Message };
                }
            }
            default:
                return await Consensus.HandleAsync(m);
        }
    }

    /// <summary>
    /// Relays an encrypted local-cluster sync payload to a local node attached here or, once, to a remote cluster peer.
    /// </summary>
    private async Task<object?> ForwardSyncAsync(string source, string target, string payload, bool allowForward = true)
    {
        if (Locals.TryGetValue(target, out var local) && !local.Mux.IsClosed)
            return await local.Mux.CallAsync("cluster.sync", new { source, payload }, 20);

        if (allowForward)
        {
            foreach (var p in Consensus.Transport.Peers.Keys)
            {
                try
                {
                    var r = await Consensus.Transport.SendAsync(p, new RaftMessage
                    {
                        Type = "sync",
                        From = NodeId,
                        Data = J.E(new { source, target, payload })
                    });
                    if (r.Success) return r.Data;
                }
                catch { }
            }
        }
        throw new InvalidOperationException("目标本地节点不在线");
    }

    private async Task HandleLocalStream(LocalConnection c, MuxStream stream)
    {
        var req = stream.Request;
        if (req.Kind != "peer")
        {
            stream.Reject("不支持的本地数据流");
            return;
        }
        if (!Consensus.State.Config.Settings.EnableRelay)
        {
            stream.Reject("远端已关闭节点间中转");
            return;
        }
        var forward = new OpenRequest
        {
            Kind = "peer",
            SourceNode = c.Info.NodeId,
            TargetNode = req.TargetNode,
            SessionId = req.SessionId
        };

        MuxStream? target = null;
        try
        {
            if (Locals.TryGetValue(req.TargetNode, out var local) && !local.Mux.IsClosed)
            {
                target = await local.Mux.OpenAsync(forward);
            }
            else
            {
                foreach (var p in Consensus.Transport.Peers.Keys)
                {
                    try
                    {
                        var link = await GetClusterLinkAsync(p, _cts.Token);
                        forward.Kind = "cluster-peer";
                        forward.Hops = 1;
                        target = await link.OpenAsync(forward);
                        break;
                    }
                    catch { }
                }
            }
            if (target == null)
            {
                stream.Reject("目标本地节点不在线");
                return;
            }
            await stream.AcceptAsync();
            await Pipe.RunAsync(stream, target, _cts.Token);
        }
        finally
        {
            target?.Dispose();
        }
    }

    private async Task<Mux> GetClusterLinkAsync(string peer, CancellationToken ct)
    {
        if (_clusterLinks.TryGetValue(peer, out var existing) && !existing.IsClosed) return existing;
        await _clusterLinkLock.WaitAsync(ct);
        try
        {
            if (_clusterLinks.TryGetValue(peer, out existing) && !existing.IsClosed) return existing;
            var url = Consensus.Transport.Peers[peer];
            var uri = new Uri(url + "/cluster/link");
            var wsUri = new UriBuilder(uri) { Scheme = uri.Scheme == "https" ? "wss" : "ws" }.Uri;
            var ws = new ClientWebSocket();
            ws.Options.Proxy = null;
            var time = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
            var nonce = C.Id(16);
            ws.Options.SetRequestHeader("X-Cluster-Node", NodeId);
            ws.Options.SetRequestHeader("X-Cluster-Time", time);
            ws.Options.SetRequestHeader("X-Cluster-Nonce", nonce);
            ws.Options.SetRequestHeader("X-Cluster-Auth", C.Mac(ClusterSecret ?? "", $"link|{NodeId}|{peer}|{time}|{nonce}"));
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(3000);
                await ws.ConnectAsync(wsUri, timeout.Token);
                var link = await WebSocketLink.ClientAsync(ws, DeviceId, Identity.PublicKey, ct);
                var mux = new Mux(link, true);
                mux.Start();
                _clusterLinks[peer] = mux;
                return mux;
            }
            catch
            {
                ws.Dispose();
                throw;
            }
        }
        finally { _clusterLinkLock.Release(); }
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> _linkNonces = new();

    public bool VerifyClusterLink(string from, string time, string nonce, string auth)
    {
        if (ClusterSecret is not { } secret || !Consensus.Transport.Peers.ContainsKey(from)) return false;
        if (!long.TryParse(time, out var t) || Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - t) > 120) return false;
        if (!C.Eq(auth, C.Mac(secret, $"link|{from}|{NodeId}|{time}|{nonce}"))) return false;
        if (_linkNonces.Count > 1000)
            foreach (var kv in _linkNonces)
                if (t - kv.Value > 120) _linkNonces.TryRemove(kv.Key, out _);
        return _linkNonces.TryAdd(nonce, t);
    }

    public async Task HandleClusterLinkAsync(WebSocket ws)
    {
        var link = await WebSocketLink.ServerAsync(ws, Identity, DeviceId, NodeId, _cts.Token);
        using var mux = new Mux(link, false);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        mux.Closed += () => done.TrySetResult();
        mux.StreamHandler = async stream =>
        {
            if (!Consensus.Available) { stream.Reject("远端集群暂时不可用"); return; }
            var req = stream.Request;
            if (req.Kind == "cluster-peer")
            {
                if (!Locals.TryGetValue(req.TargetNode, out var target) || target.Mux.IsClosed)
                {
                    stream.Reject("目标本地节点不在线");
                    return;
                }
                req.Kind = "peer";
                using var s = await target.Mux.OpenAsync(req);
                await stream.AcceptAsync();
                await Pipe.RunAsync(stream, s, _cts.Token);
                return;
            }
            if (req.Kind == "cluster-forward")
            {
                var m = Consensus.State.Config.Mappings.FirstOrDefault(x => x.Id == req.MappingId && x.Enabled);
                if (m == null) { stream.Reject("映射不存在"); return; }
                Exception? error = null;
                foreach (var local in Candidates(m))
                {
                    try
                    {
                        var f = J.Clone(req);
                        f.Kind = "forward";
                        using var s = await local.Mux.OpenAsync(f);
                        await stream.AcceptAsync();
                        await Pipe.RunAsync(stream, s, _cts.Token);
                        return;
                    }
                    catch (Exception ex)
                    {
                        error = ex;
                        if (stream.IsAccepted) throw;
                    }
                }
                stream.Reject(error?.Message ?? "没有在线的本地节点");
                return;
            }
            stream.Reject("不支持的集群数据流");
        };
        mux.Start();
        await done.Task;
    }
}
