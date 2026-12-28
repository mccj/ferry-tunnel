using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace Tunnel.Local.Controllers;

[Route("/api/cluster")]
public sealed class LocalClusterController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpPost("~/local-cluster/sync")]
    public async Task<IResult> Sync()
    {
        var ctx = HttpContext;
        using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
        var payload = await reader.ReadToEndAsync();
        try { return Results.Text(rt.HandleSyncPayload(payload), "text/plain"); }
        catch { return Results.Unauthorized(); }
    }

    [HttpPost("invite")]
    public IResult Invite()
    {
        var i = rt.CreateInvitation();
        rt.Log.Audit("生成本地集群邀请");
        return Json(new { invitation = i.Invitation, code = i.Code });
    }

    [HttpPost("join")]
    public async Task<IResult> Join()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        rt.JoinCluster(Str(b, "invitation"), Str(b, "code"));
        return Json(new { ok = true });
    }

    [HttpPost("connect")]
    public async Task<IResult> Connect()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var id = Str(b, "nodeId");
        if (b.TryGetProperty("relayOnly", out var ro))
            await rt.SetPeerModeAsync(id, ro.GetBoolean());
        else
            await rt.GetPeerAsync(id);
        return Json(new { ok = true });
    }

    [HttpPost("remove")]
    public async Task<IResult> Remove()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var id = Str(b, "nodeId");
        if (id == rt.NodeId) throw new ArgumentException("不能移除当前节点");
        var blocked = !b.TryGetProperty("blocked", out var bl) || bl.GetBoolean();
        foreach (var r in rt.List<RemoteDevice>("remote"))
        {
            var mux = rt.Connected(r.DeviceId).FirstOrDefault();
            if (mux != null) await mux.CallAsync("node.block", new { nodeId = id, blocked });
        }
        if (blocked) rt.Change($"移除并禁止本地节点 {id}", e => e.Delete("node", id), false);
        rt.DisconnectPeer(id);
        return Json(new { ok = true });
    }
}
