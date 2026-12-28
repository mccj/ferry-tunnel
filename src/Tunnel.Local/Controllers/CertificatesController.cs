using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

[Route("/api/certificates")]
public sealed class CertificatesController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpPost("save")]
    public async Task<IResult> Save()
    {
        var ctx = HttpContext;
        var c = (await Body(ctx)).As<CertificateInfo>();
        if (string.IsNullOrWhiteSpace(c.Id)) c.Id = C.Id(8);
        using var cert = c.Load();
        if (string.IsNullOrWhiteSpace(c.Name)) c.Name = cert.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false);
        rt.Change($"保存证书 {c.Name}", e => e.Put("certificate", c.Id, c));
        await rt.PublishAllAsync(false);
        return Json(new { ok = true });
    }

    [HttpPost("delete")]
    public async Task<IResult> Delete()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        rt.Change("删除证书", e => e.Delete("certificate", id));
        await rt.PublishAllAsync(false);
        return Json(new { ok = true });
    }
}
