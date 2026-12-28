using System.Net;
using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

[Route("/api")]
public sealed class PrivateAccessController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpPost("services/save")]
    public async Task<IResult> SaveService()
    {
        var ctx = HttpContext;
        var s = (await Body(ctx)).As<PrivateService>();
        if (string.IsNullOrWhiteSpace(s.Id)) s.Id = C.Id(8);
        if (s.Protocol is not ("tcp" or "udp")) throw new ArgumentException("协议必须是 TCP 或 UDP");
        if (s.Port is < 1 or > 65535) throw new ArgumentException("端口无效");
        if (Uri.CheckHostName(s.Host) == UriHostNameType.Unknown) throw new ArgumentException("目标地址无效");
        if (string.IsNullOrWhiteSpace(s.NodeId)) s.NodeId = rt.NodeId;
        s.AllowedNodes ??= [];
        rt.Change($"保存私有服务 {s.Name}", e => e.Put("service", s.Id, s));
        return Json(new { ok = true });
    }

    [HttpPost("services/delete")]
    public async Task<IResult> DeleteService()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        rt.Change("删除私有服务", e =>
        {
            e.Delete("service", id);
            foreach (var v in rt.List<Visitor>("visitor").Where(v => v.ServiceId == id))
                e.Delete("visitor", v.Id);
        });
        return Json(new { ok = true });
    }

    [HttpPost("visitors/save")]
    public async Task<IResult> SaveVisitor()
    {
        var ctx = HttpContext;
        var v = (await Body(ctx)).As<Visitor>();
        if (string.IsNullOrWhiteSpace(v.Id)) v.Id = C.Id(8);
        if (rt.Get<PrivateService>("service", v.ServiceId) == null) throw new ArgumentException("请选择私有服务");
        if (v.ListenPort is < 1 or > 65535) throw new ArgumentException("监听端口无效");
        if (!IPAddress.TryParse(v.ListenAddress, out _)) throw new ArgumentException("监听地址无效");
        if (v.Mode is not ("auto" or "relay")) throw new ArgumentException("连接模式无效");
        v.AllowIps ??= [];
        foreach (var r in v.AllowIps)
            if (!Net.ValidRule(r)) throw new ArgumentException("无效的 IP 或网段：" + r);
        if (string.IsNullOrWhiteSpace(v.NodeId)) v.NodeId = rt.NodeId;
        var service = rt.Get<PrivateService>("service", v.ServiceId)!;
        foreach (var other in rt.List<Visitor>("visitor"))
        {
            if (other.Id == v.Id || !other.Enabled || !v.Enabled || other.NodeId != v.NodeId) continue;
            var os = rt.Get<PrivateService>("service", other.ServiceId);
            if (other.ListenPort == v.ListenPort && os?.Protocol == service.Protocol)
                throw new ArgumentException("该节点上的访问端口已被其他私有访问使用");
        }
        rt.Change($"保存私有访问 {v.Name}", e => e.Put("visitor", v.Id, v));
        return Json(new { ok = true });
    }

    [HttpPost("visitors/delete")]
    public async Task<IResult> DeleteVisitor()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        rt.Change("删除私有访问", e => e.Delete("visitor", id));
        return Json(new { ok = true });
    }
}
