using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Tunnel.Shared;

namespace Tunnel.Local.Controllers;

public sealed class LocalApiContext(LocalRuntime runtime, bool debugLogin)
{
    public LocalRuntime Runtime { get; } = runtime;
    public SessionStore Sessions { get; } = new();
    public bool DebugLogin { get; } = debugLogin;
}

[ApiController]
public abstract class LocalControllerBase(LocalApiContext api) : ControllerBase
{
    protected LocalRuntime rt => api.Runtime;
    protected SessionStore _sessions => api.Sessions;
    protected bool _debugLogin => api.DebugLogin;

    protected static IResult Json(object? value) => Results.Json(value, J.Opt);

    protected static async Task<JsonElement> Body(HttpContext ctx)
    {
        using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
        return doc.RootElement.Clone();
    }

    protected static string Str(JsonElement e, string name, string fallback = "") =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() ?? fallback : fallback;

    protected static bool Bool(JsonElement e, string name) =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.True;

    protected async Task<IResult> PublishResult(string remoteId)
    {
        await rt.PublishAllAsync(false);
        rt.PublishErrors.TryGetValue(remoteId, out var error);
        return Json(new
        {
            ok = true,
            published = error == null && rt.Connected(remoteId).Count > 0,
            error,
            message = error ?? (rt.Connected(remoteId).Count > 0 ? "已保存并发布" : "已保存，远端上线后自动发布")
        });
    }
}
