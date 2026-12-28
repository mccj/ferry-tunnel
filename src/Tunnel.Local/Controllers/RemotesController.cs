using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

[Route("/api/remotes")]
public sealed class RemotesController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpPost("add")]
    public async Task<IResult> Add()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var d = await rt.AddRemoteAsync(Str(b, "ticket"), Str(b, "name"));
        return Json(new { deviceId = d.DeviceId });
    }

    [HttpPost("create")]
    public async Task<IResult> Create()
    {
        var b = await Body(HttpContext);
        var d = rt.CreateCluster(Str(b, "name"));
        return Json(new { deviceId = d.DeviceId, message = $"已新建远端集群 {d.Name}" });
    }

    [HttpPost("remove")]
    public async Task<IResult> Remove()
    {
        var b = await Body(HttpContext);
        rt.DeleteCluster(Str(b, "id"));
        return Json(new { ok = true, message = "远端集群已删除" });
    }

    [HttpPost("update")]
    public async Task<IResult> Update()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var id = Str(b, "id");
        var d = rt.Get<RemoteDevice>("remote", id) ?? throw new ArgumentException("远端集群不存在");
        d.Name = Str(b, "name", d.Name);
        rt.Change($"修改远端集群 {d.Name}", e => e.Put("remote", id, d));
        return Json(new { ok = true });
    }

    [HttpPost("node")]
    public async Task<IResult> Node()
    {
        var b = await Body(HttpContext);
        var id = Str(b, "id");
        var nodeId = Str(b, "nodeId");
        var url = Str(b, "url").TrimEnd('/');
        var d = rt.Get<RemoteDevice>("remote", id) ?? throw new ArgumentException("远端集群不存在");
        if (nodeId.Length == 0) throw new ArgumentException("远端节点编号不能为空");
        var idx = d.Endpoints.FindIndex(e => e.NodeId == nodeId);
        // Renaming alone keeps the address and whether it was set by hand.
        if (idx < 0 || url != d.Endpoints[idx].Url)
        {
            var announced = rt.Discovered(id, nodeId);
            var known = announced ?? (idx >= 0 ? d.Endpoints[idx] : null);
            d.PinnedNodes.Remove(nodeId);
            if (url.Length == 0)
            {
                if (announced == null) throw new ArgumentException("远端尚未公布该节点的地址，请填写控制地址");
                url = announced.Url;
            }
            else
            {
                if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != "http" && u.Scheme != "https"))
                    throw new ArgumentException("控制地址必须是 HTTP 或 HTTPS 地址");
                if (url != announced?.Url) d.PinnedNodes.Add(nodeId);
            }
            var ep = new EndpointInfo { NodeId = nodeId, Url = url, UdpHost = known?.UdpHost ?? "", UdpPort = known?.UdpPort ?? 0 };
            if (idx >= 0) d.Endpoints[idx] = ep;
            else d.Endpoints.Add(ep);
        }
        var name = Str(b, "name").Trim();
        if (name.Length > 0 && name != nodeId) d.NodeNames[nodeId] = name;
        else d.NodeNames.Remove(nodeId);
        rt.Change($"修改远端集群 {d.Name} 节点 {nodeId}", e => e.Put("remote", id, d));
        return Json(new { ok = true });
    }

    [HttpPost("node/remove")]
    public async Task<IResult> NodeRemove()
    {
        var b = await Body(HttpContext);
        var id = Str(b, "id");
        var nodeId = Str(b, "nodeId");
        var d = rt.Get<RemoteDevice>("remote", id) ?? throw new ArgumentException("远端集群不存在");
        if (d.Endpoints.RemoveAll(e => e.NodeId == nodeId) == 0) throw new ArgumentException("远端节点不存在");
        if (d.Endpoints.Count == 0) throw new ArgumentException("至少需要保留一个远端地址");
        d.PinnedNodes.Remove(nodeId);
        rt.ClearDiscovered(id);
        rt.Change($"移除远端集群 {d.Name} 节点 {nodeId}", e => e.Put("remote", id, d));
        return Json(new { ok = true });
    }

    [HttpGet("{id}/status")]
    public async Task<IResult> Status(string id)
    {
        var mux = rt.Require(id);
        return Json(await mux.CallAsync("status", null, 10));
    }

    [HttpPost("{id}/settings")]
    public async Task<IResult> Settings(string id)
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var old = rt.Get<RemoteSettings>("settings", id) ?? throw new ArgumentException("远端集群不存在");
        var settings = b.GetProperty("settings").As<RemoteSettings>();
        settings.SystemInfoPasswordHash = old.SystemInfoPasswordHash;
        var password = Str(b, "systemInfoPassword");
        if (password.Length > 0)
        {
            if (password.Length < 8) throw new ArgumentException("系统信息授权密码至少需要 8 个字符");
            settings.SystemInfoPasswordHash = C.HashPassword(password);
        }
        rt.Change("修改远端程序设置", e => e.Put("settings", id, settings));
        return await PublishResult(id);
    }

    [HttpPost("{id}/members/add")]
    public async Task<IResult> MemberAdd(string id)
    {
        var b = await Body(HttpContext);
        var nodeId = await rt.AddNodeAsync(id, Str(b, "ticket"));
        rt.Log.Audit($"远端集群 {id} 添加了节点 {nodeId}");
        return Json(new { ok = true, message = $"节点 {nodeId} 已加入远端集群" });
    }

    [HttpPost("{id}/members/remove")]
    public async Task<IResult> MemberRemove(string id)
    {
        var b = await Body(HttpContext);
        var nodeId = Str(b, "nodeId");
        await rt.RemoveNodeAsync(id, nodeId);
        return Json(new { ok = true, message = $"节点 {nodeId} 已移出，放入未分配节点" });
    }

    [HttpPost("spares/assign")]
    public async Task<IResult> SpareAssign()
    {
        var b = await Body(HttpContext);
        var target = Str(b, "target");
        var nodeId = await rt.AssignSpareAsync(Str(b, "id"), target, Str(b, "ticket"));
        var name = rt.Get<RemoteDevice>("remote", target)?.Name ?? target;
        return Json(new { ok = true, message = $"节点 {nodeId} 已加入 {name}" });
    }

    [HttpPost("spares/remove")]
    public async Task<IResult> SpareRemove()
    {
        var b = await Body(HttpContext);
        rt.RemoveSpare(Str(b, "id"));
        return Json(new { ok = true, message = "已删除未分配节点记录" });
    }

    [HttpPost("{id}/members/move")]
    public async Task<IResult> MemberMove(string id)
    {
        var b = await Body(HttpContext);
        var target = Str(b, "target");
        var nodeId = await rt.MoveNodeAsync(id, Str(b, "nodeId"), target);
        var name = rt.Get<RemoteDevice>("remote", target)?.Name ?? target;
        return Json(new { ok = true, message = $"节点已迁移到 {name}，节点编号 {nodeId}" });
    }

    [HttpGet("{id}/upgrade")]
    public async Task<IResult> UpgradeStatus(string id, [FromQuery] bool refresh = false) => Json(await rt.UpgradeViewAsync(id, refresh));

    [HttpPost("{id}/upgrade")]
    public async Task<IResult> StartUpgrade(string id)
    {
        var b = await Body(HttpContext);
        rt.StartUpgrade(id, Str(b, "nodeId"), Str(b, "version"), Str(b, "platform"));
        return Json(new { ok = true, message = "已开始升级" });
    }

    [HttpPost("{id}/connections/close")]
    public async Task<IResult> ConnectionsClose(string id)
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var remoteNode = Str(b, "remoteNode");
        var mux = rt.LinkFor(id, remoteNode) ?? rt.Require(id);
        await mux.CallAsync("connections.close", new { id = Str(b, "connectionId") });
        rt.Log.Audit("手动断开转发连接");
        return Json(new { ok = true });
    }
}
