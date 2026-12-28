using System.Net.WebSockets;
using Tunnel.Shared;

namespace Tunnel.Remote;

/// <summary>
/// This node's remote cluster settings (cluster-v2.json in the data directory). Written when a cluster is formed or joined from the local console.
/// </summary>
public sealed class RemoteClusterFile
{
    public string Secret { get; set; } = "";
    /// <summary>Members known at the last change; the replicated <see cref="RemoteData.Members"/> takes over once received.</summary>
    public Dictionary<string, string> Members { get; set; } = [];
    /// <summary>Control URL this node last published as its own member address.</summary>
    public string SelfUrl { get; set; } = "";
    public bool Joining { get; set; }
    /// <summary>Drop the standalone state on the next start (just joined).</summary>
    public bool ResetState { get; set; }
    /// <summary>Pairing token for the fresh state of the first node of an empty cluster.</summary>
    public string InitialPairingToken { get; set; } = "";
    /// <summary>Drop identity, state and this file on the next start (removed from the cluster).</summary>
    public bool Leave { get; set; }
    /// <summary>Identity and pairing token to use after leaving; announced in advance so the node can be moved to another cluster.</summary>
    public RemoteIdentityFile? Next { get; set; }
    public string NextPairingToken { get; set; } = "";
}

/// <summary>
/// Sent over the new remote's control connection; the pairing token from its ticket authorizes handing over the cluster identity.
/// </summary>
public sealed class ClusterJoinRequest
{
    public string PairingToken { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string PrivateKey { get; set; } = "";
    public string NodeId { get; set; } = "";
    public string Secret { get; set; } = "";
    /// <summary>Current members; empty when this remote becomes the first node of an empty cluster.</summary>
    public Dictionary<string, string> Members { get; set; } = [];
    /// <summary>For the first node: pairing token the local console then uses to claim the cluster.</summary>
    public string StatePairingToken { get; set; } = "";
}

public sealed class ClusterJoinResult
{
    public string NodeId { get; set; } = "";
    public string Url { get; set; } = "";
}

public sealed partial class RemoteRuntime
{
    private readonly object _clusterGate = new();
    private readonly SemaphoreSlim _memberLock = new(1, 1);
    private readonly string _privateKey;
    private RemoteClusterFile? _cluster;
    private int _restarting;

    private string ClusterPath => Path.Combine(DataDir, "cluster-v2.json");
    private string IdentityPath => Path.Combine(DataDir, "identity-v2.json");

    /// <summary>Raised when identity and state must be reloaded from disk after joining or leaving a cluster.</summary>
    public event Action? RestartRequested;

    public string? ClusterSecret { get { lock (_clusterGate) return _cluster is { Secret.Length: > 0 } c ? c.Secret : null; } }
    private bool Leaving { get { lock (_clusterGate) return _cluster?.Leave == true; } }

    private Dictionary<string, string> PeersOf(Dictionary<string, string>? members) =>
        members?.Where(m => m.Key != NodeId).ToDictionary(m => m.Key, m => m.Value) ?? [];

    private void SaveCluster()
    {
        lock (_clusterGate) if (_cluster != null) Store.Save(ClusterPath, _cluster);
    }

    private void Restart(int delayMs)
    {
        if (Interlocked.Exchange(ref _restarting, 1) != 0) return;
        _ = Task.Run(async () =>
        {
            await Task.Delay(delayMs);
            RestartRequested?.Invoke();
        });
    }

    // Runs inside Consensus.Apply, so it must not block.
    private void SyncMembers(RemoteData state)
    {
        RemoteClusterFile? cluster;
        lock (_clusterGate) cluster = _cluster;
        if (cluster == null || cluster.Leave || state.Members.Count == 0) return;
        if (!state.Members.ContainsKey(NodeId))
        {
            Leave();
            return;
        }
        var dirty = false;
        if (Consensus.Joining)
        {
            Consensus.Joining = false;
            lock (_clusterGate) cluster.Joining = false;
            dirty = true;
            Log.Info("集群", $"节点 {NodeId} 已加入远端集群并完成同步");
        }
        var peers = PeersOf(state.Members);
        var current = Consensus.Transport.Peers;
        if (peers.Count != current.Count || peers.Any(p => !current.TryGetValue(p.Key, out var u) || u != p.Value))
        {
            Consensus.Transport.SetPeers(peers);
            if (peers.Count == 0) Consensus.ElectNow();
            lock (_clusterGate) cluster.Members = new(state.Members);
            dirty = true;
            Log.Info("集群", $"远端集群成员已更新：{string.Join("、", state.Members.Keys.Order())}");
            _ = AnnounceEndpointsAsync();
        }
        if (dirty) SaveCluster();
    }

    private void Leave(int delayMs = 3000)
    {
        lock (_clusterGate)
        {
            _cluster ??= new RemoteClusterFile();
            if (_cluster.Leave) return;
            _cluster.Leave = true;
        }
        SaveCluster();
        Log.Warn("集群", "本节点即将退出远端集群，清除集群身份并重新加载");
        // A removed leader keeps sending heartbeats for a moment so the others learn the commit.
        Restart(delayMs);
    }

    /// <summary>
    /// Fixes the identity this node will use after leaving and returns its ticket, so the owner can add it to another cluster right away.
    /// </summary>
    public string PrepareLeave()
    {
        EnsureCluster();
        RemoteIdentityFile next;
        string token;
        lock (_clusterGate)
        {
            if (_cluster!.Next == null)
            {
                _cluster.Next = new RemoteIdentityFile { DeviceId = C.Id(12), PrivateKey = Identity.Generate(), NodeId = NodeId };
                _cluster.NextPairingToken = C.Id(32);
                Store.Save(ClusterPath, _cluster);
            }
            next = _cluster.Next;
            token = _cluster.NextPairingToken;
        }
        using var id = new Identity(next.PrivateKey);
        var ep = SelfEndpoint();
        return new Ticket
        {
            DeviceId = next.DeviceId,
            Name = Options.PublicHost,
            IdentityKey = id.PublicKey,
            PairingToken = token,
            Endpoints = [ep],
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(7)
        }.Encrypt();
    }

    /// <summary>Leaves when this node is the cluster's only member; with other members the owner removes it through the cluster instead.</summary>
    public void LeaveAlone()
    {
        if (Consensus.Transport.Peers.Count > 0) throw new InvalidOperationException("该节点还有其他集群成员，请通过移出集群操作");
        Leave(1000);
    }

    /// <summary>Every member leaves and becomes an unbound standalone remote.</summary>
    public async Task DissolveAsync()
    {
        foreach (var url in Consensus.Transport.Peers.Values) await TellLeaveAsync(url);
        Leave(1000);
    }

    /// <summary>The owner keeps the cluster identity so it can restart the cluster from an empty state.</summary>
    public object ExportIdentity()
    {
        var cluster = EnsureCluster();
        return new { deviceId = DeviceId, privateKey = _privateKey, secret = cluster.Secret };
    }

    /// <summary>
    /// Records the members once for clusters migrated from appsettings.json, and publishes this node's address when it changes.
    /// </summary>
    private async Task MaintainMembershipAsync()
    {
        RemoteClusterFile? cluster;
        lock (_clusterGate) cluster = _cluster;
        if (cluster == null || cluster.Leave || !Consensus.Available) return;
        var state = Consensus.State;
        if (state.Members.Count == 0)
        {
            if (Consensus.IsLeader) await EnsureMembersAsync(cluster);
            return;
        }
        var url = SelfEndpoint().Url;
        if (url == cluster.SelfUrl || !state.Members.ContainsKey(NodeId)) return;
        await Consensus.SubmitAsync(new RemoteCommand { Type = "member.set", NodeId = NodeId, Url = url });
        lock (_clusterGate) cluster.SelfUrl = url;
        SaveCluster();
        Log.Info("集群", $"本节点地址已改为 {url}，已同步到远端集群其他节点");
    }

    private async Task EnsureMembersAsync(RemoteClusterFile cluster)
    {
        if (Consensus.State.Members.Count > 0) return;
        var members = new Dictionary<string, string>(Consensus.Transport.Peers)
        {
            [NodeId] = cluster.Members.GetValueOrDefault(NodeId) ?? SelfEndpoint().Url
        };
        await Consensus.SubmitAsync(new RemoteCommand { Type = "members", Members = members });
    }

    private RemoteClusterFile EnsureCluster()
    {
        lock (_clusterGate)
        {
            if (_cluster is { Secret.Length: > 0 }) return _cluster;
            var url = SelfEndpoint().Url;
            _cluster = new RemoteClusterFile { Secret = C.Id(32), Members = new() { [NodeId] = url }, SelfUrl = url };
            Store.Save(ClusterPath, _cluster);
            Consensus.Transport.SetSecret(_cluster.Secret);
            Log.Info("集群", "已为本远端创建远端集群");
            return _cluster;
        }
    }

    public async Task<object> AddMemberAsync(string ticketText)
    {
        var t = Ticket.Decrypt(ticketText);
        if (t.DeviceId == DeviceId) throw new InvalidOperationException("该远端已经是本远端集群的节点");
        if (t.Protocol != C.Protocol) throw new InvalidOperationException($"协议版本不一致：新远端 {t.Protocol}，本远端 {C.Protocol}，请先升级");
        if (DateTimeOffset.UtcNow > t.ExpiresAt) throw new InvalidOperationException("加密请求信息已过期，请在新远端上重新获取");
        var target = t.Endpoints.FirstOrDefault() ?? throw new InvalidOperationException("加密请求信息不包含远端地址");
        if (!Consensus.Available) throw new InvalidOperationException("远端集群未达到多数节点在线，暂时无法添加节点");

        await _memberLock.WaitAsync(_cts.Token);
        try
        {
            var cluster = EnsureCluster();
            await EnsureMembersAsync(cluster);
            var members = new Dictionary<string, string>(Consensus.State.Members);
            if (members.ContainsValue(target.Url)) throw new InvalidOperationException($"地址 {target.Url} 已经是远端集群节点");
            var nodeId = target.NodeId;
            if (string.IsNullOrWhiteSpace(nodeId) || members.ContainsKey(nodeId))
                for (var i = 1; members.ContainsKey(nodeId = $"remote-{i}"); i++) { }

            var joined = await InviteAsync(t, target.Url, new ClusterJoinRequest
            {
                PairingToken = t.PairingToken,
                DeviceId = DeviceId,
                PrivateKey = _privateKey,
                NodeId = nodeId,
                Secret = cluster.Secret,
                Members = members
            });
            try
            {
                await WaitRestartedAsync(joined.Url);
                await Consensus.SubmitAsync(new RemoteCommand { Type = "member.set", NodeId = joined.NodeId, Url = joined.Url });
            }
            catch
            {
                await TellLeaveAsync(joined.Url);
                throw;
            }
            Log.Audit($"远端节点 {joined.NodeId}（{joined.Url}）已加入远端集群");
            // The majority now includes the new node; return once it has caught up so the next change is accepted.
            for (var i = 0; i < 100 && !Consensus.Available; i++) await Task.Delay(100, _cts.Token);
            return new { nodeId = joined.NodeId, url = joined.Url };
        }
        finally { _memberLock.Release(); }
    }

    public async Task RemoveMemberAsync(string nodeId)
    {
        if (!Consensus.Available) throw new InvalidOperationException("远端集群未达到多数节点在线，暂时无法移出节点");
        await _memberLock.WaitAsync(_cts.Token);
        try
        {
            RemoteClusterFile? cluster;
            lock (_clusterGate) cluster = _cluster;
            if (cluster == null) throw new InvalidOperationException("这是单台远端，没有可移出的集群节点");
            await EnsureMembersAsync(cluster);
            var members = Consensus.State.Members;
            if (!members.TryGetValue(nodeId, out var url)) throw new InvalidOperationException("远端集群中没有节点 " + nodeId);
            if (members.Count <= 1) throw new InvalidOperationException("远端集群至少需要保留一个节点");
            await Consensus.SubmitAsync(new RemoteCommand { Type = "member.remove", NodeId = nodeId });
            Log.Audit($"远端节点 {nodeId} 已被移出远端集群");
            // An offline node would otherwise keep the cluster identity; it is ignored by the others either way.
            if (nodeId != NodeId) await TellLeaveAsync(url);
        }
        finally { _memberLock.Release(); }
    }

    private async Task TellLeaveAsync(string url)
    {
        try
        {
            using var t = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            t.CancelAfter(3000);
            await Consensus.Transport.SendToAsync(url, new RaftMessage { Type = "leave", From = NodeId }, t.Token);
        }
        catch { }
    }

    private async Task<ClusterJoinResult> InviteAsync(Ticket t, string url, ClusterJoinRequest req)
    {
        var uri = new UriBuilder(url.TrimEnd('/') + "/control");
        uri.Scheme = uri.Scheme == "https" ? "wss" : "ws";
        using var ws = new ClientWebSocket();
        ws.Options.Proxy = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        try { await ws.ConnectAsync(uri.Uri, timeout.Token); }
        catch (Exception ex) { throw new InvalidOperationException($"无法连接新远端 {url}：{ex.Message}"); }
        var link = await WebSocketLink.ClientAsync(ws, t.DeviceId, t.IdentityKey, timeout.Token);
        using var mux = new Mux(link, true);
        mux.Start();
        var r = (await mux.CallAsync("cluster.join", req, 15, timeout.Token)).As<ClusterJoinResult>();
        return r ?? throw new InvalidOperationException("新远端未返回加入结果");
    }

    // Before the restart the new remote has no cluster secret and rejects cluster messages.
    private async Task WaitRestartedAsync(string url)
    {
        var end = Environment.TickCount64 + 30000;
        while (true)
        {
            await Task.Delay(500, _cts.Token);
            try
            {
                using var t = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                t.CancelAfter(2000);
                if ((await Consensus.Transport.SendToAsync(url, new RaftMessage { Type = "ping", From = NodeId }, t.Token)).Success) return;
            }
            catch { }
            if (Environment.TickCount64 >= end) throw new TimeoutException("新远端未能在 30 秒内以集群节点身份重新启动");
        }
    }

    private ClusterJoinResult JoinCluster(ClusterJoinRequest req)
    {
        var s = Consensus.State;
        if (!string.IsNullOrEmpty(s.OwnerClusterId))
            throw new InvalidOperationException("该远端已被本地集群绑定，请先在该远端以 --reset-binding 启动解除绑定");
        if (!C.Eq(s.PairingToken, req.PairingToken) || DateTimeOffset.UtcNow > s.PairingExpiresAt)
            throw new InvalidOperationException("配对信息已失效，请从新远端获取新的加密请求信息");
        var first = req.Members.Count == 0;
        if (string.IsNullOrWhiteSpace(req.NodeId) || string.IsNullOrWhiteSpace(req.DeviceId) || req.Secret.Length < 16 ||
            (first && req.StatePairingToken.Length < 16))
            throw new InvalidOperationException("加入请求不完整");
        using (new Identity(req.PrivateKey)) { }

        lock (_clusterGate)
        {
            if (_cluster is { Secret.Length: > 0 } || _restarting != 0) throw new InvalidOperationException("该远端已属于远端集群");
            var url = SelfEndpoint().Url;
            Store.Save(IdentityPath, new RemoteIdentityFile { DeviceId = req.DeviceId, PrivateKey = req.PrivateKey, NodeId = req.NodeId });
            var members = new Dictionary<string, string>(req.Members) { [req.NodeId] = url };
            Store.Save(ClusterPath, new RemoteClusterFile
            {
                Secret = req.Secret,
                Members = members,
                SelfUrl = url,
                Joining = !first,
                ResetState = true,
                InitialPairingToken = first ? req.StatePairingToken : ""
            });
            Log.Audit($"已加入远端集群（设备 {req.DeviceId}），节点编号 {req.NodeId}，正在以集群身份重启");
            Restart(500);
            return new ClusterJoinResult { NodeId = req.NodeId, Url = url };
        }
    }
}
