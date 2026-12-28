using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

[Route("/api/mappings")]
public sealed class MappingsController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpPost("save")]
    public async Task<IResult> Save()
    {
        var ctx = HttpContext;
        var item = (await Body(ctx)).As<LocalMapping>();
        if (rt.Get<RemoteDevice>("remote", item.RemoteId) == null) throw new ArgumentException("请选择远端设备");
        if (string.IsNullOrWhiteSpace(item.Mapping.Id)) item.Mapping.Id = C.Id(8);
        rt.Change($"保存映射 {item.Mapping.Name}", e => e.Put("mapping", item.Mapping.Id, item));
        return await PublishResult(item.RemoteId);
    }

    [HttpPost("delete")]
    public async Task<IResult> Delete()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        var old = rt.Get<LocalMapping>("mapping", id) ?? throw new ArgumentException("映射不存在");
        rt.Change($"删除映射 {old.Mapping.Name}", e => e.Delete("mapping", id));
        return await PublishResult(old.RemoteId);
    }

    [HttpPost("toggle")]
    public async Task<IResult> Toggle()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        var old = rt.Get<LocalMapping>("mapping", id) ?? throw new ArgumentException("映射不存在");
        old.Mapping.Enabled = !old.Mapping.Enabled;
        rt.Change($"{(old.Mapping.Enabled ? "启用" : "停用")}映射 {old.Mapping.Name}", e => e.Put("mapping", id, old));
        return await PublishResult(old.RemoteId);
    }

    [HttpPost("diagnose")]
    public async Task<IResult> Diagnose()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        var item = rt.Get<LocalMapping>("mapping", id) ?? throw new ArgumentException("映射不存在");
        var results = new List<object>();
        foreach (var b in item.Mapping.Backends)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var ok = await rt.ProbeAsync(item.Mapping, b);
            results.Add(new { target = Net.HostPort(b.Host, b.Port), ok, milliseconds = sw.ElapsedMilliseconds });
        }
        return Json(new { remoteOnline = rt.Connected(item.RemoteId).Count > 0, targets = results });
    }
}
