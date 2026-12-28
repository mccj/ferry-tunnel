using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

[Route("/api")]
public sealed class MaintenanceController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpGet("history")]
    public IResult History()
    {
        return Json(rt.Read(s => s.History.Select(h => new { h.Id, h.Time, h.Description }).ToList()));
    }

    [HttpPost("history/rollback")]
    public async Task<IResult> Rollback()
    {
        var ctx = HttpContext;
        var id = Str(await Body(ctx), "id");
        rt.RestoreHistory(id);
        await rt.PublishAllAsync(false);
        return Json(new { ok = true, errors = rt.PublishErrors.ToDictionary() });
    }

    [HttpPost("backup/export")]
    public async Task<IResult> ExportBackup()
    {
        var ctx = HttpContext;
        var password = Str(await Body(ctx), "password");
        if (password.Length < 8) throw new ArgumentException("备份密码至少需要 8 个字符");
        var backup = rt.ExportBackup();
        rt.Log.Audit("导出加密备份");
        return Json(new { content = "NWB2." + C.SealText(C.PasswordKey(password), backup) });
    }

    [HttpPost("backup/import")]
    public async Task<IResult> ImportBackup()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        BackupData backup;
        try
        {
            var content = Str(b, "content").Trim();
            if (!content.StartsWith("NWB2.")) throw new InvalidDataException();
            backup = C.OpenText<BackupData>(C.PasswordKey(Str(b, "password")), content[5..]);
        }
        catch { throw new ArgumentException("无法解密备份，请检查备份内容和密码"); }
        rt.ImportBackup(backup);
        await rt.PublishAllAsync(false);
        return Json(new { ok = true, errors = rt.PublishErrors.ToDictionary() });
    }

    [HttpPost("local/settings")]
    public async Task<IResult> UpdateSettings()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        rt.UpdateLocalSettings(b);
        return Json(new { ok = true });
    }

    [HttpGet("logs")]
    public IResult Logs() => Json(rt.Log.Recent(500));
}
