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

    [HttpPost("remove")]
    public async Task<IResult> Remove()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        await rt.ReleaseRemoteAsync(Str(b, "id"), Bool(b, "forceLocal"));
        return Json(new { ok = true });
    }

    [HttpPost("update")]
    public async Task<IResult> Update()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var id = Str(b, "id");
        var d = rt.Get<RemoteDevice>("remote", id) ?? throw new ArgumentException("远端设备不存在");
        if (b.TryGetProperty("name", out _)) d.Name = Str(b, "name", d.Name);
        if (b.TryGetProperty("endpoints", out var eps))
        {
            var list = eps.As<List<EndpointInfo>>() ?? [];
            if (list.Count == 0) throw new ArgumentException("至少需要一个远端地址");
            foreach (var ep in list)
            {
                if (!Uri.TryCreate(ep.Url, UriKind.Absolute, out var u) || (u.Scheme != "http" && u.Scheme != "https"))
                    throw new ArgumentException("远端地址必须是 HTTP 或 HTTPS 地址");
                if (string.IsNullOrWhiteSpace(ep.NodeId)) throw new ArgumentException("远端节点编号不能为空");
            }
            d.Endpoints = list;
            rt.ClearDiscovered(id);
        }
        rt.Change($"修改远端设备 {d.Name}", e => e.Put("remote", id, d));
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
        var old = rt.Get<RemoteSettings>("settings", id) ?? throw new ArgumentException("远端设备不存在");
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

    [HttpGet("{id}/upgrade")]
    public async Task<IResult> UpgradeStatus(string id) => Json(await rt.UpgradeViewAsync(id));

    [HttpPost("upgrade/package")]
    [RequestSizeLimit(LocalRuntime.MaxUpgradePackageBytes + 1024 * 1024)]
    public async Task<IResult> UpgradePackage([FromQuery] string? name) =>
        Json(await rt.SaveUpgradePackageAsync(HttpContext.Request.Body, name ?? "remote.zip", HttpContext.RequestAborted));

    [HttpPost("{id}/upgrade")]
    public async Task<IResult> StartUpgrade(string id)
    {
        var b = await Body(HttpContext);
        rt.StartUpgrade(id, Str(b, "nodeId"));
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
