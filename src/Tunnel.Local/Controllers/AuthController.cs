using System.Net;
using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

[Route("/api")]
public sealed class AuthController(LocalApiContext api) : LocalControllerBase(api)
{
    [HttpGet("debug-login")]
    public IResult DebugLogin()
    {
        var ctx = HttpContext;
#if DEBUG
        if (_debugLogin)
        {
            var remote = ctx.Connection.RemoteIpAddress;
            if (remote is { IsIPv4MappedToIPv6: true }) remote = remote.MapToIPv4();
            var hostName = ctx.Request.Host.Host.Trim('[', ']');
            var localHost = string.Equals(hostName, "localhost", StringComparison.OrdinalIgnoreCase)
                || (IPAddress.TryParse(hostName, out var address) && IPAddress.IsLoopback(address));
            var fetchSite = ctx.Request.Headers["Sec-Fetch-Site"].ToString();
            var origin = ctx.Request.Headers.Origin.ToString();
            var forwarded = ctx.Request.Headers.ContainsKey("Forwarded")
                || ctx.Request.Headers.ContainsKey("X-Forwarded-For")
                || ctx.Request.Headers.ContainsKey("X-Forwarded-Host")
                || ctx.Request.Headers.ContainsKey("X-Real-IP");
            if (remote != null && IPAddress.IsLoopback(remote) && localHost && !forwarded
                && ctx.Request.Headers["X-Tunnel-Request"] == "1"
                && (fetchSite.Length == 0 || fetchSite is "same-origin" or "none")
                && (origin.Length == 0 || string.Equals(origin, $"{ctx.Request.Scheme}://{ctx.Request.Host}", StringComparison.OrdinalIgnoreCase)))
            {
                return Json(new { enabled = true, password = rt.GetDebugPassword() });
            }
        }
#endif
        return Json(new { enabled = false, password = (string?)null });
    }

    [HttpPost("login")]
    public async Task<IResult> Login()
    {
        var ctx = HttpContext;
        var ip = Net.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString());
        if (_sessions.IsLocked(ip)) return Results.Json(new { error = "登录失败次数过多，请 5 分钟后重试" }, statusCode: 429);
        var b = await Body(ctx);
        var password = Str(b, "password");
        var (admin, viewer) = rt.Read(s => (s.AdminPasswordHash, s.ViewerPasswordHash));
        string? role = null;
        if (C.VerifyPassword(password, admin)) role = "admin";
        else if (C.VerifyPassword(password, viewer)) role = "viewer";
        if (role == null)
        {
            _sessions.Fail(ip);
            rt.Log.Warn("安全", $"本地管理台登录失败，来源 {ip}");
            return Results.Json(new { error = "密码错误" }, statusCode: 401);
        }
        if (role == "admin") rt.RememberDebugPassword(password);
        var token = _sessions.Create(ip, role);
        ctx.Response.Cookies.Append("nwt_local", token, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = ctx.Request.IsHttps,
            MaxAge = TimeSpan.FromHours(8),
            Path = "/"
        });
        rt.Log.Audit($"登录本地管理台，角色 {role}，来源 {ip}");
        return Json(new { role });
    }

    [HttpPost("logout")]
    public IResult Logout()
    {
        var ctx = HttpContext;
        _sessions.Remove(ctx.Request.Cookies["nwt_local"]);
        ctx.Response.Cookies.Delete("nwt_local");
        return Json(new { ok = true });
    }

    [HttpGet("state")]
    public IResult State()
    {
        var ctx = HttpContext;
        var admin = (string?)ctx.Items["role"] == "admin";
        var state = rt.Snapshot();
        if (!admin)
        {
            // Viewers can monitor the system without receiving website credentials.
            var json = J.E(state);
            var node = System.Text.Json.Nodes.JsonNode.Parse(json.GetRawText())!;
            if (node["mappings"] is System.Text.Json.Nodes.JsonArray arr)
                foreach (var m in arr)
                {
                    var policy = m?["mapping"]?["policy"];
                    if (policy != null && policy["basicPassword"] != null) policy["basicPassword"] = "";
                    if (m?["mapping"]?["requestHeaders"] != null)
                        m["mapping"]!["requestHeaders"] = new System.Text.Json.Nodes.JsonObject();
                }
            return Json(new { role = "viewer", data = node });
        }
        return Json(new { role = "admin", data = state });
    }

    [HttpPost("password")]
    public async Task<IResult> ChangePassword()
    {
        var ctx = HttpContext;
        var b = await Body(ctx);
        var current = Str(b, "current");
        var next = Str(b, "password");
        var role = Str(b, "role", "admin");
        var hash = rt.Read(s => s.AdminPasswordHash);
        if (!C.VerifyPassword(current, hash)) throw new ArgumentException("当前管理员密码错误");
        if (role == "viewer" && next.Length == 0)
        {
            rt.SetPassword("viewer", "");
        }
        else
        {
            if (next.Length < 8) throw new ArgumentException("新密码至少需要 8 个字符");
            rt.SetPassword(role, C.HashPassword(next));
            if (role == "admin") rt.RememberDebugPassword(next);
        }
        _sessions.Clear();
        rt.Log.Audit("修改本地管理台密码");
        return Json(new { ok = true });
    }
}
