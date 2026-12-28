using System.Net.WebSockets;
using Tunnel.Shared;

namespace Tunnel.Local;

/// <summary>
/// Remote clusters managed from the console: a cluster exists on its own (possibly without nodes), and remote nodes are added, removed or moved between clusters.
/// </summary>
public sealed partial class LocalRuntime
{
    public RemoteDevice CreateCluster(string name)
    {
        name = name.Trim();
        if (name.Length == 0) throw new ArgumentException("请填写集群名称");
        var key = Identity.Generate();
        using var id = new Identity(key);
        var d = new RemoteDevice
        {
            DeviceId = C.Id(12),
            Name = name,
            IdentityKey = id.PublicKey,
            PairingToken = C.Id(32),
            PrivateKey = key,
            ClusterSecret = C.Id(32)
        };
        Change($"新建远端集群 {name}", e =>
        {
            e.Put("remote", d.DeviceId, d);
            e.Put("settings", d.DeviceId, new RemoteSettings { Name = name });
        });
        return d;
    }

    /// <summary>Adds the remote described by <paramref name="ticketText"/> to the cluster and returns its node id.</summary>
    public async Task<string> AddNodeAsync(string clusterId, string ticketText, bool waitForRemote = false)
    {
        var d = Get<RemoteDevice>("remote", clusterId) ?? throw new ArgumentException("远端集群不存在");
        var t = Ticket.Decrypt(ticketText);
        if (t.Protocol != C.Protocol) throw new ArgumentException("远端协议版本不兼容，请先升级");
        if (t.Endpoints.Count == 0) throw new ArgumentException("加密请求信息不包含远端地址");
        if (DateTimeOffset.UtcNow > t.ExpiresAt) throw new ArgumentException("加密请求信息已过期，请在远端上重新获取");
        if (List<RemoteDevice>("remote").Any(r => r.DeviceId == t.DeviceId))
            throw new ArgumentException("这台远端已经属于一个远端集群");

        // A moved node is still restarting with its new identity for a moment.
        var end = Environment.TickCount64 + (waitForRemote ? 30000 : 0);
        while (true)
        {
            try
            {
                if (Connected(clusterId).Count > 0)
                {
                    var r = await Require(clusterId).CallAsync("cluster.add", new { ticket = ticketText }, 90);
                    return r.GetProperty("nodeId").GetString() ?? "";
                }
                if (d.Endpoints.Count == 0) return await BootstrapAsync(d, t);
                throw new InvalidOperationException("集群节点当前都不在线，无法添加节点");
            }
            catch (Exception ex) when (ex is not ArgumentException && !_cts.IsCancellationRequested && Environment.TickCount64 < end)
            {
                await Task.Delay(1000, _cts.Token);
            }
        }
    }

    /// <summary>The first node of an empty cluster receives the identity from the local console and is then claimed like a single remote.</summary>
    private async Task<string> BootstrapAsync(RemoteDevice d, Ticket t)
    {
        if (string.IsNullOrEmpty(d.PrivateKey) || string.IsNullOrEmpty(d.ClusterSecret))
            throw new InvalidOperationException("尚未取得该集群的身份，请等集群节点上线一次后再试");
        var target = t.Endpoints[0];
        var nodeId = string.IsNullOrWhiteSpace(target.NodeId) ? "remote-1" : target.NodeId;
        ClusterJoinResult joined;
        using (var mux = await OpenControlAsync(t.DeviceId, t.IdentityKey, target.Url))
        {
            joined = (await mux.CallAsync("cluster.join", new
            {
                pairingToken = t.PairingToken,
                deviceId = d.DeviceId,
                privateKey = d.PrivateKey,
                nodeId,
                secret = d.ClusterSecret,
                members = new Dictionary<string, string>(),
                statePairingToken = d.PairingToken
            }, 20, _cts.Token)).As<ClusterJoinResult>();
        }
        var ep = new EndpointInfo { NodeId = joined.NodeId, Url = joined.Url, UdpHost = target.UdpHost, UdpPort = target.UdpPort };

        // Claim once the remote has reloaded with the cluster identity.
        var end = Environment.TickCount64 + 30000;
        while (true)
        {
            try
            {
                using var mux = await ConnectAsync(d, ep, true, _cts.Token);
                break;
            }
            catch (Exception) when (Environment.TickCount64 < end)
            {
                await Task.Delay(500, _cts.Token);
            }
        }
        var current = Get<RemoteDevice>("remote", d.DeviceId) ?? throw new InvalidOperationException("远端集群已被删除");
        current.Endpoints = [ep];
        current.PinnedNodes = [];
        Change($"远端集群 {current.Name} 加入第一个节点 {ep.NodeId}", e => e.Put("remote", current.DeviceId, current));
        Log.Info("连接", $"远端集群 {current.Name} 已由节点 {ep.NodeId}（{ep.Url}）启动");
        return ep.NodeId;
    }

    private async Task<int> MemberCountAsync(string clusterId)
    {
        var status = await Require(clusterId).CallAsync("status", null, 10);
        return status.GetProperty("nodes").GetArrayLength();
    }

    /// <summary>Removes a node; the node clears the cluster identity and returns to an unbound single remote. The last node leaves the cluster empty.</summary>
    public async Task<string?> RemoveNodeAsync(string clusterId, string nodeId, bool prepareMove = false)
    {
        var d = Get<RemoteDevice>("remote", clusterId) ?? throw new ArgumentException("远端集群不存在");
        string? ticket = null;
        var node = LinkFor(clusterId, nodeId);
        if (prepareMove)
        {
            if (node == null) throw new InvalidOperationException($"节点 {nodeId} 当前不在线，无法迁移");
            ticket = (await node.CallAsync("cluster.leave", new { leave = false }, 15)).GetProperty("ticket").GetString();
        }
        if (await MemberCountAsync(clusterId) > 1)
        {
            await Require(clusterId).CallAsync("cluster.remove", new { nodeId }, 30);
        }
        else
        {
            if (node == null) throw new InvalidOperationException($"节点 {nodeId} 当前不在线，无法移出");
            await node.CallAsync("cluster.leave", new { leave = true }, 15);
            var current = Get<RemoteDevice>("remote", clusterId)!;
            current.Endpoints = [];
            current.PinnedNodes = [];
            ClearDiscovered(clusterId);
            Change($"远端集群 {current.Name} 的最后一个节点 {nodeId} 已移出", e => e.Put("remote", clusterId, current));
        }
        Log.Audit($"远端集群 {d.Name} 移出了节点 {nodeId}");
        return ticket;
    }

    public async Task<string> MoveNodeAsync(string clusterId, string nodeId, string targetId)
    {
        if (clusterId == targetId) throw new ArgumentException("目标集群与当前集群相同");
        var target = Get<RemoteDevice>("remote", targetId) ?? throw new ArgumentException("目标远端集群不存在");
        var ticket = await RemoveNodeAsync(clusterId, nodeId, true);
        try
        {
            var joined = await AddNodeAsync(targetId, ticket!, true);
            Log.Audit($"远端节点 {nodeId} 已迁移到远端集群 {target.Name}，节点编号 {joined}");
            return joined;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"节点已退出原集群，但加入 {target.Name} 失败：{ex.Message}。可在该远端首页复制加密请求信息后手动添加");
        }
    }

    /// <summary>All nodes leave and become unbound single remotes; the cluster and its mappings are deleted locally.</summary>
    public async Task DeleteClusterAsync(string clusterId, bool forceLocal)
    {
        var d = Get<RemoteDevice>("remote", clusterId) ?? throw new ArgumentException("远端集群不存在");
        if (!forceLocal && d.Endpoints.Count > 0)
        {
            try { await Require(clusterId).CallAsync("cluster.dissolve", null, 20); }
            catch (Exception ex) when (ex is IOException or TimeoutException)
            {
                // The remote reloads right after answering.
            }
        }
        Change($"删除远端集群 {d.Name}", e =>
        {
            e.Delete("remote", clusterId);
            e.Delete("settings", clusterId);
            foreach (var m in List<LocalMapping>("mapping").Where(m => m.RemoteId == clusterId))
                e.Delete("mapping", m.Mapping.Id);
        });
        foreach (var kv in _links.Where(k => k.Value.RemoteId == clusterId))
        {
            if (_links.TryRemove(kv.Key, out var l))
            {
                l.Cts.Cancel();
                l.Mux?.Dispose();
            }
        }
    }

    /// <summary>Clusters added before identities were kept locally hand theirs over once a node is connected.</summary>
    private async Task FetchIdentityAsync(string clusterId, Mux mux)
    {
        var d = Get<RemoteDevice>("remote", clusterId);
        if (d == null || !string.IsNullOrEmpty(d.PrivateKey)) return;
        try
        {
            var r = await mux.CallAsync("cluster.identity", null, 10);
            if (r.GetProperty("deviceId").GetString() != d.DeviceId) return;
            d = Get<RemoteDevice>("remote", clusterId);
            if (d == null) return;
            d.PrivateKey = r.GetProperty("privateKey").GetString() ?? "";
            d.ClusterSecret = r.GetProperty("secret").GetString() ?? "";
            Change($"取得远端集群 {d.Name} 的集群身份", e => e.Put("remote", clusterId, d), false);
        }
        catch (RemoteException) { }
    }

    private async Task<Mux> OpenControlAsync(string deviceId, string identityKey, string url)
    {
        var uri = new UriBuilder(url.TrimEnd('/') + "/control");
        uri.Scheme = uri.Scheme == "https" ? "wss" : "ws";
        var ws = new ClientWebSocket();
        ws.Options.Proxy = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await ws.ConnectAsync(uri.Uri, timeout.Token);
            var link = await WebSocketLink.ClientAsync(ws, deviceId, identityKey, timeout.Token);
            var mux = new Mux(link, true);
            mux.Start();
            return mux;
        }
        catch
        {
            ws.Dispose();
            throw;
        }
    }

    private sealed class ClusterJoinResult
    {
        public string NodeId { get; set; } = "";
        public string Url { get; set; } = "";
    }
}
