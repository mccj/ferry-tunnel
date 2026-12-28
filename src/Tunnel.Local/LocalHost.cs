using System.Net;
using Tunnel.Local.Controllers;
using Tunnel.Shared;

namespace Tunnel.Local;

/// <summary>
/// Hosts the admin console and the LAN sync endpoint, with shared security headers and session checks.
/// </summary>
public sealed class LocalHost : IAsyncDisposable
{
    public WebApplication App { get; }
    public LocalRuntime Runtime { get; }
    private LocalApiContext _api = null!;
    private SessionStore _sessions => _api.Sessions;

    private LocalHost(WebApplication app, LocalRuntime rt)
    {
        App = app;
        Runtime = rt;
    }

    public static async Task<LocalHost> StartAsync(LocalOptions options, string? webRoot = null, bool quiet = false, bool debugLogin = false)
    {
        var rt = new LocalRuntime(options);
        if (debugLogin) rt.EnableDebugLogin();
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            Args = [],
            WebRootPath = webRoot ?? FindWebRoot()
        });
        if (quiet) builder.Logging.ClearProviders();
        else builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Limits.MaxRequestBodySize = 16 * 1024 * 1024;
            k.Listen(IPAddress.Parse(options.BindAddress), options.AdminPort);
            k.Listen(IPAddress.Parse(options.ClusterBindAddress), options.ClusterPort);
        });
        var api = new LocalApiContext(rt, debugLogin);
        builder.Services.AddSingleton(api);
        builder.Services.AddControllers().AddApplicationPart(typeof(LocalHost).Assembly);

        var app = builder.Build();
        var host = new LocalHost(app, rt);
        host._api = api;
        host.Map();
        try
        {
            rt.Start();
            await app.StartAsync();
            return host;
        }
        catch
        {
            await rt.DisposeAsync();
            await app.DisposeAsync();
            throw;
        }
    }

    private static string FindWebRoot()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "wwwroot"),
            Path.Combine(Directory.GetCurrentDirectory(), "wwwroot"),
            Path.Combine(Directory.GetCurrentDirectory(), "src", "Tunnel.Local", "wwwroot")
        };
        return candidates.FirstOrDefault(Directory.Exists) ?? candidates[0];
    }

    private void Map()
    {
        var app = App;
        var rt = Runtime;

        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'";
            var path = ctx.Request.Path.Value ?? "";
            try
            {
                if (ctx.Connection.LocalPort == rt.Options.ClusterPort)
                {
                    if (path != "/local-cluster/sync") { ctx.Response.StatusCode = 404; return; }
                    await next();
                    return;
                }
                if (path == "/local-cluster/sync") { ctx.Response.StatusCode = 404; return; }

                if (path.StartsWith("/api/", StringComparison.Ordinal))
                {
                    ctx.Response.Headers.CacheControl = "no-store";
                    if (ctx.Request.Method != "GET" && ctx.Request.Headers["X-Tunnel-Request"] != "1")
                    {
                        ctx.Response.StatusCode = 403;
                        await ctx.Response.WriteAsJsonAsync(new { error = "请求缺少安全校验头" });
                        return;
                    }
                    if (path != "/api/login" && !(path == "/api/debug-login" && ctx.Request.Method == "GET"))
                    {
                        var role = _sessions.Check(ctx.Request.Cookies["nwt_local"]);
                        if (role == null)
                        {
                            ctx.Response.StatusCode = 401;
                            await ctx.Response.WriteAsJsonAsync(new { error = "请先登录" });
                            return;
                        }
                        ctx.Items["role"] = role;
                        if (role != "admin" && ctx.Request.Method != "GET")
                        {
                            ctx.Response.StatusCode = 403;
                            await ctx.Response.WriteAsJsonAsync(new { error = "只读账户不能修改配置" });
                            return;
                        }
                    }
                }
                await next();
            }
            catch (Exception ex)
            {
                if (!ctx.Response.HasStarted)
                {
                    ctx.Response.StatusCode = 400;
                    await ctx.Response.WriteAsJsonAsync(new { error = ex.Message }, J.Opt);
                }
            }
        });

        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.MapControllers();
        app.MapGet("/healthz", () => Results.Text("ok"));
    }

    public async ValueTask DisposeAsync()
    {
        await Runtime.DisposeAsync();
        using var t = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try { await App.StopAsync(t.Token); } catch { }
        await App.DisposeAsync();
    }
}

public sealed class BackupData
{
    public string ClusterId { get; set; } = "";
    public string ClusterName { get; set; } = "";
    public string ClusterSecret { get; set; } = "";
    public List<SyncRecord> Records { get; set; } = [];
}
