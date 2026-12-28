using System.Net;
using System.Security.Cryptography.X509Certificates;
using Tunnel.Shared;

namespace Tunnel.Remote;

/// <summary>
/// Hosts the control port (control WebSocket, cluster endpoints, system page) and applies appsettings.json hot reloads.
/// </summary>
public sealed class RemoteHost : IAsyncDisposable
{
    public WebApplication App { get; private set; } = null!;
    public RemoteRuntime Runtime { get; private set; }
    /// <summary>Raised after the runtime was rebuilt from disk (joined or left a remote cluster).</summary>
    public event Action<RemoteRuntime>? Restarted;
    private readonly SessionStore _sessions = new();
    private X509Certificate2? _certificate;
    private readonly bool _quiet;
    private readonly SemaphoreSlim _reloadLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();

    private RemoteHost(RemoteRuntime runtime, X509Certificate2? certificate, bool quiet)
    {
        Runtime = runtime;
        _certificate = certificate;
        _quiet = quiet;
    }

    public static async Task<RemoteHost> StartAsync(RemoteOptions options, bool quiet = false)
    {
        var rt = new RemoteRuntime(options);
        var host = new RemoteHost(rt, LoadCertificate(options.ControlCertificatePath, options.ControlCertificatePassword), quiet);
        host.App = host.BuildControl(options.BindAddress, options.ControlPort, host._certificate);
        try
        {
            host.Attach(rt);
            rt.Start();
            await host.App.StartAsync();
            return host;
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    private void Attach(RemoteRuntime rt) => rt.RestartRequested += () => _ = Task.Run(RestartAsync);

    private async Task RestartAsync()
    {
        await _reloadLock.WaitAsync();
        try
        {
            if (_cts.IsCancellationRequested) return;
            var options = Runtime.Options;
            await Runtime.DisposeAsync();
            await StopAsync(App);
            Runtime = new RemoteRuntime(options);
            App = BuildControl(options.BindAddress, options.ControlPort, _certificate);
            Attach(Runtime);
            Runtime.Start();
            await App.StartAsync();
            Runtime.WriteTicketFiles();
            Restarted?.Invoke(Runtime);
        }
        catch (Exception ex)
        {
            if (!_quiet) Console.Error.WriteLine("远端重启失败：" + ex.Message);
            Environment.Exit(1);
        }
        finally { _reloadLock.Release(); }
    }

    private static WebApplicationBuilder CreateBuilder(bool quiet)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { Args = [] });
        if (quiet) builder.Logging.ClearProviders();
        else builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        return builder;
    }

    private static void UseCommon(WebApplication app)
    {
        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            ctx.Response.Headers["Cache-Control"] = "no-store";
            try { await next(); }
            catch (Exception ex)
            {
                if (!ctx.Response.HasStarted)
                {
                    ctx.Response.StatusCode = 400;
                    await ctx.Response.WriteAsJsonAsync(new { error = ex.Message });
                }
            }
        });
    }

    private static X509Certificate2? LoadCertificate(string path, string password) =>
        string.IsNullOrWhiteSpace(path) ? null : X509CertificateLoader.LoadPkcs12FromFile(path, password);

    private WebApplication BuildControl(string bindAddress, int port, X509Certificate2? cert)
    {
        var builder = CreateBuilder(_quiet);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Limits.MaxRequestBodySize = 16 * 1024 * 1024;
            k.Listen(IPAddress.Parse(bindAddress), port, l => { if (cert != null) l.UseHttps(cert); });
        });
        var app = builder.Build();
        MapControl(app);
        return app;
    }

    public async Task ReloadAsync(RemoteOptions next)
    {
        await _reloadLock.WaitAsync();
        try
        {
            if (_cts.IsCancellationRequested) return;
            var cur = Runtime.Options;
            cur.UpgradeMode = next.UpgradeMode;

            var restart = new List<string>();
            if (next.NodeId != cur.NodeId) restart.Add("NodeId");
            if (!string.Equals(Path.GetFullPath(next.DataDirectory), Path.GetFullPath(cur.DataDirectory), StringComparison.OrdinalIgnoreCase))
                restart.Add("DataDirectory");
            if (restart.Count > 0)
                Runtime.Log.Warn("配置", $"{string.Join("、", restart)} 修改后需要重启远端程序才能生效");
            if (next.ShowSystemInfo != cur.ShowSystemInfo || next.SystemInfoPassword != cur.SystemInfoPassword)
            {
                cur.ShowSystemInfo = next.ShowSystemInfo;
                cur.SystemInfoPassword = next.SystemInfoPassword;
                Runtime.Log.Warn("配置", "ShowSystemInfo 和 SystemInfoPassword 只在首次初始化时使用，请在本地管理台的“远端程序设置”中修改");
            }

            if (next.P2PPort != cur.P2PPort) await ApplyP2PPortAsync(next.P2PPort);

            var certChanged = next.ControlCertificatePath != cur.ControlCertificatePath ||
                              next.ControlCertificatePassword != cur.ControlCertificatePassword;
            var listenChanged = certChanged || next.BindAddress != cur.BindAddress || next.ControlPort != cur.ControlPort;
            if (!listenChanged && next.PublicHost == cur.PublicHost && next.PublicUrl == cur.PublicUrl) return;

            if (!IPAddress.TryParse(next.BindAddress, out _)) throw new ArgumentException("BindAddress 不是有效的 IP 地址");
            if (next.ControlPort is < 1 or > 65535) throw new ArgumentException("ControlPort 无效");
            if (string.IsNullOrWhiteSpace(next.PublicHost)) throw new ArgumentException("PublicHost 不能为空");
            if (!string.IsNullOrWhiteSpace(next.PublicUrl) &&
                (!Uri.TryCreate(next.PublicUrl, UriKind.Absolute, out var url) || (url.Scheme != "http" && url.Scheme != "https")))
                throw new ArgumentException("PublicUrl 必须是 HTTP 或 HTTPS 地址");
            Validate.Config(J.Clone(Runtime.Consensus.State.Config), [next.ControlPort], [cur.P2PPort]);

            var cert = certChanged ? LoadCertificate(next.ControlCertificatePath, next.ControlCertificatePassword) : _certificate;
            var previous = (cur.BindAddress, cur.ControlPort, cur.PublicHost, cur.PublicUrl, cur.ControlCertificatePath, cur.ControlCertificatePassword);
            var oldCertificate = _certificate;
            var bindChanged = next.BindAddress != cur.BindAddress;

            (cur.BindAddress, cur.ControlPort, cur.PublicHost, cur.PublicUrl, cur.ControlCertificatePath, cur.ControlCertificatePassword) =
                (next.BindAddress, next.ControlPort, next.PublicHost, next.PublicUrl, next.ControlCertificatePath, next.ControlCertificatePassword);
            // Locals must learn the new address before the old control listener goes away.
            await Runtime.AnnounceEndpointsAsync();

            WebApplication? oldApp = null;
            if (listenChanged)
            {
                try { oldApp = await SwapControlAsync(previous.BindAddress, previous.ControlPort, oldCertificate, cert); }
                catch
                {
                    (cur.BindAddress, cur.ControlPort, cur.PublicHost, cur.PublicUrl, cur.ControlCertificatePath, cur.ControlCertificatePassword) = previous;
                    if (certChanged) cert?.Dispose();
                    await Runtime.AnnounceEndpointsAsync();
                    throw;
                }
            }

            _certificate = cert;
            if (bindChanged) Runtime.RebindListeners();
            Runtime.WriteTicketFiles();

            if (oldApp != null)
            {
                await Task.Delay(1000);
                await StopAsync(oldApp);
            }
            if (certChanged) oldCertificate?.Dispose();

            Runtime.Log.Info("配置", $"远端配置已更新：监听 {Net.HostPort(cur.BindAddress, cur.ControlPort)}，连接地址 {Runtime.SelfEndpoint().Url}");
        }
        finally { _reloadLock.Release(); }
    }

    private async Task ApplyP2PPortAsync(int port)
    {
        var cur = Runtime.Options;
        if (port is < 1 or > 65535) throw new ArgumentException("P2PPort 无效");
        Validate.Config(J.Clone(Runtime.Consensus.State.Config), [cur.ControlPort], [port]);

        var old = cur.P2PPort;
        cur.P2PPort = port;
        Runtime.Reconcile();
        if (Runtime.ListenerErrors.TryGetValue($"p2p:{port}", out var error))
        {
            cur.P2PPort = old;
            Runtime.Reconcile();
            throw new InvalidOperationException($"无法监听 P2P UDP 端口 {port}：{error}");
        }
        await Runtime.AnnounceEndpointsAsync();
        Runtime.WriteTicketFiles();
        Runtime.Log.Info("配置", $"P2P 地址发现端口已改为 UDP {port}");
    }

    private async Task<WebApplication?> SwapControlAsync(string oldBind, int oldPort, X509Certificate2? oldCert, X509Certificate2? cert)
    {
        var o = Runtime.Options;
        var old = App;
        var app = BuildControl(o.BindAddress, o.ControlPort, cert);
        try
        {
            await app.StartAsync();
            App = app;
            return old;
        }
        catch
        {
            await app.DisposeAsync();
            if (o.ControlPort != oldPort) throw;
        }

        // Same port: the old listener has to release it first.
        await StopAsync(old);
        app = BuildControl(o.BindAddress, o.ControlPort, cert);
        try
        {
            await app.StartAsync();
            App = app;
            return null;
        }
        catch
        {
            await app.DisposeAsync();
            var restore = BuildControl(oldBind, oldPort, oldCert);
            await restore.StartAsync();
            App = restore;
            throw;
        }
    }

    private void MapControl(WebApplication app)
    {
        var rt = Runtime;
        app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(15) });
        UseCommon(app);

        app.MapGet("/healthz", () => Results.Json(new { status = rt.Consensus.Available ? "ok" : "unavailable" },
            statusCode: rt.Consensus.Available ? 200 : 503));

        app.Map("/control", async (HttpContext ctx) =>
        {
            if (!ctx.WebSockets.IsWebSocketRequest) { ctx.Response.StatusCode = 400; return; }
            using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
            await rt.HandleControlAsync(ws, Net.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString()));
        });

        app.MapPost("/cluster/rpc", async (HttpContext ctx) =>
        {
            if (rt.ClusterSecret == null) return Results.NotFound();
            using var ms = new MemoryStream();
            await ctx.Request.Body.CopyToAsync(ms);
            RaftMessage message;
            try { message = rt.Consensus.Transport.Decode(ms.ToArray()); }
            catch { return Results.Unauthorized(); }
            var result = await rt.HandleClusterMessageAsync(message);
            return Results.Bytes(rt.Consensus.Transport.EncodeResponse(result), "application/octet-stream");
        });

        app.Map("/cluster/link", async (HttpContext ctx) =>
        {
            var h = ctx.Request.Headers;
            if (!ctx.WebSockets.IsWebSocketRequest ||
                !rt.VerifyClusterLink(h["X-Cluster-Node"].ToString(), h["X-Cluster-Time"].ToString(),
                    h["X-Cluster-Nonce"].ToString(), h["X-Cluster-Auth"].ToString()))
            {
                ctx.Response.StatusCode = 401;
                return;
            }
            using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
            await rt.HandleClusterLinkAsync(ws);
        });

        MapSystemInfo(app);
    }

    private void MapSystemInfo(WebApplication app)
    {
        var rt = Runtime;

        IResult? Gate(HttpContext ctx)
        {
            var s = rt.Consensus.State.Config.Settings;
            if (!s.ShowSystemInfo) return Results.NotFound(new { error = "系统信息未开启" });
            var ip = Net.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString());
            if (s.SystemInfoAllowIps.Count > 0 && !s.SystemInfoAllowIps.Any(r => Net.MatchIp(r, ip)))
                return Results.Json(new { error = "当前 IP 无权访问" }, statusCode: 403);
            return null;
        }

        bool Authorized(HttpContext ctx)
        {
            var s = rt.Consensus.State.Config.Settings;
            return _sessions.Check(ctx.Request.Cookies["nwt_remote"], s.SystemInfoPasswordHash) != null;
        }

        app.MapGet("/", (HttpContext ctx) =>
        {
            var s = rt.Consensus.State.Config.Settings;
            if (!s.ShowSystemInfo)
            {
                var (ticket, expiresAt) = rt.CreateTicket();
                return Results.Content(RemotePage.Default(rt, ticket, expiresAt), "text/html; charset=utf-8");
            }
            return Results.Content(RemotePage.Html, "text/html; charset=utf-8");
        });

        app.MapPost("/api/login", async (HttpContext ctx) =>
        {
            if (Gate(ctx) is { } denied) return denied;
            if (ctx.Request.Headers["X-Tunnel-Request"] != "1") return Results.BadRequest();
            var ip = Net.NormalizeIp(ctx.Connection.RemoteIpAddress?.ToString());
            if (_sessions.IsLocked(ip)) return Results.Json(new { error = "登录失败次数过多，请 5 分钟后重试" }, statusCode: 429);
            var body = await ctx.Request.ReadFromJsonAsync<LoginRequest>();
            var hash = rt.Consensus.State.Config.Settings.SystemInfoPasswordHash;
            if (body == null || !C.VerifyPassword(body.Password ?? "", hash))
            {
                _sessions.Fail(ip);
                rt.Log.Warn("安全", $"远端系统信息登录失败，来源 {ip}");
                return Results.Json(new { error = "授权密码错误" }, statusCode: 401);
            }
            var token = _sessions.Create(ip, "viewer", hash);
            ctx.Response.Cookies.Append("nwt_remote", token, new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Strict,
                Secure = ctx.Request.IsHttps,
                MaxAge = TimeSpan.FromHours(8),
                Path = "/"
            });
            rt.Log.Audit($"远端系统信息登录成功，来源 {ip}");
            return Results.Ok(new { ok = true });
        });

        app.MapPost("/api/logout", (HttpContext ctx) =>
        {
            _sessions.Remove(ctx.Request.Cookies["nwt_remote"]);
            ctx.Response.Cookies.Delete("nwt_remote");
            return Results.Ok(new { ok = true });
        });

        app.MapGet("/api/system", (HttpContext ctx) =>
        {
            if (Gate(ctx) is { } denied) return denied;
            if (!Authorized(ctx)) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            return Results.Json(new { status = rt.LocalStatus(), logs = rt.Log.Recent(50) }, J.Opt);
        });
    }

    public sealed class LoginRequest
    {
        public string? Password { get; set; }
    }

    private static async Task StopAsync(WebApplication app)
    {
        using var t = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try { await app.StopAsync(t.Token); } catch { }
        await app.DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts.IsCancellationRequested) return;
        _cts.Cancel();
        await _reloadLock.WaitAsync();
        await Runtime.DisposeAsync();
        await StopAsync(App);
        _certificate?.Dispose();
    }
}
