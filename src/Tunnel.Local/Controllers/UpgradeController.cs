using Microsoft.AspNetCore.Mvc;

namespace Tunnel.Local.Controllers;

[Route("/api/upgrade")]
public sealed class UpgradeController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpGet("local")]
    public async Task<IResult> Local([FromQuery] bool refresh = false) => Json(await rt.LocalUpgradeViewAsync(refresh));

    [HttpPost("local")]
    public async Task<IResult> StartLocal()
    {
        var b = await Body(HttpContext);
        rt.StartSelfUpgrade(Str(b, "version"));
        return Json(new { ok = true, message = "已开始升级本节点" });
    }
}
