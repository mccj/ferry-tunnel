using System.Net;
using System.Net.Sockets;
using System.Text;
using Tunnel.Local;
using Tunnel.Remote;
using Tunnel.Shared;
using Xunit;

namespace Tunnel.Tests;

public sealed class IntegrationTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "nwt-tests-" + Guid.NewGuid().ToString("N"));
    private readonly List<RemoteHost> _remotes = [];
    private readonly List<LocalHost> _locals = [];
    private readonly HashSet<int> _ports = [];

    public Task InitializeAsync() { Directory.CreateDirectory(_dir); return Task.CompletedTask; }

    public async Task DisposeAsync()
    {
        foreach (var l in _locals) await l.DisposeAsync();
        foreach (var r in _remotes) await r.DisposeAsync();
        if (Environment.GetEnvironmentVariable("NWT_KEEP_LOGS") != "1")
            try { Directory.Delete(_dir, true); } catch { }
    }

    private int Port()
    {
        lock (_ports)
        {
            while (true)
            {
                var p = Random.Shared.Next(20000, 45000);
                if (!_ports.Add(p)) continue;
                try
                {
                    var l = new TcpListener(IPAddress.Loopback, p);
                    l.Start(); l.Stop();
                    using var u = new UdpClient(new IPEndPoint(IPAddress.Loopback, p));
                    return p;
                }
                catch { }
            }
        }
    }

    private RemoteOptions RemoteOpt(string name) => new()
    {
        BindAddress = "127.0.0.1",
        PublicHost = "127.0.0.1",
        ControlPort = Port(),
        P2PPort = Port(),
        DataDirectory = Path.Combine(_dir, name)
    };

    private async Task<RemoteHost> StartRemote(RemoteOptions o)
    {
        var h = await RemoteHost.StartAsync(o, true);
        _remotes.Add(h);
        return h;
    }

    private async Task<LocalHost> StartLocal(string name, bool disableP2P = false)
    {
        var h = await LocalHost.StartAsync(new LocalOptions
        {
            BindAddress = "127.0.0.1",
            ClusterBindAddress = "127.0.0.1",
            AdminPort = Port(),
            ClusterPort = Port(),
            AdminPassword = "test-password",
            NodeName = name,
            DisableDirectLan = true,
            DisableP2P = disableP2P,
            DataDirectory = Path.Combine(_dir, name)
        }, quiet: true);
        _locals.Add(h);
        return h;
    }

    private static async Task Until(Func<bool> condition, int seconds = 25, string message = "等待超时")
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < end)
        {
            try { if (condition()) return; } catch { }
            await Task.Delay(150);
        }
        throw new TimeoutException(message);
    }

    private static async Task<RemoteDevice> Add(LocalHost l, RemoteHost r)
    {
        var t = r.Runtime.CreateTicket();
        return await l.Runtime.AddRemoteAsync(t.Ticket, null);
    }

    private sealed class Echo : IDisposable
    {
        public TcpListener Tcp = new(IPAddress.Loopback, 0);
        public UdpClient Udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        public int TcpPort => ((TcpListener)Tcp).LocalEndpoint is IPEndPoint e ? e.Port : 0;
        public int UdpPort => ((IPEndPoint)Udp.Client.LocalEndPoint!).Port;
        public string Name;
        private CancellationTokenSource cts = new();

        public Echo(string name = "backend")
        {
            Name = name;
            Tcp.Start();
            _ = Task.Run(async () =>
            {
                while (!cts.IsCancellationRequested)
                {
                    try
                    {
                        var c = await Tcp.AcceptTcpClientAsync(cts.Token);
                        _ = Task.Run(async () =>
                        {
                            using (c)
                            {
                                try
                                {
                                    var s = c.GetStream();
                                    var buf = new byte[65536];
                                    var n = await s.ReadAsync(buf, cts.Token);
                                    if (n == 0) return;
                                    var text = Encoding.UTF8.GetString(buf, 0, n);
                                    if (text.StartsWith("GET ") || text.StartsWith("POST "))
                                    {
                                        var body = Encoding.UTF8.GetBytes(Name + "\n" + text);
                                        var head = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                                        await s.WriteAsync(head);
                                        await s.WriteAsync(body);
                                        return;
                                    }
                                    await s.WriteAsync(buf.AsMemory(0, n));
                                    while ((n = await s.ReadAsync(buf, cts.Token)) > 0)
                                        await s.WriteAsync(buf.AsMemory(0, n));
                                }
                                catch { }
                            }
                        });
                    }
                    catch { break; }
                }
            });
            _ = Task.Run(async () =>
            {
                while (!cts.IsCancellationRequested)
                {
                    try
                    {
                        var r = await Udp.ReceiveAsync(cts.Token);
                        await Udp.SendAsync(r.Buffer, r.RemoteEndPoint);
                    }
                    catch { break; }
                }
            });
        }

        public void Dispose()
        {
            cts.Cancel();
            Tcp.Stop();
            Udp.Dispose();
        }
    }

    private static async Task<string> Http(int port, string host, string path = "/", Dictionary<string, string>? headers = null)
    {
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(8) };
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}{path}");
        req.Headers.Host = host;
        if (headers != null)
            foreach (var h in headers) req.Headers.TryAddWithoutValidation(h.Key, h.Value);
        using var res = await client.SendAsync(req);
        return (int)res.StatusCode + " " + await res.Content.ReadAsStringAsync();
    }

    private static async Task<string> TcpEcho(int port, string text)
    {
        using var c = new TcpClient();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await c.ConnectAsync(IPAddress.Loopback, port, cts.Token);
        var data = Encoding.UTF8.GetBytes(text);
        var s = c.GetStream();
        await s.WriteAsync(data, cts.Token);
        var buf = new byte[data.Length];
        await s.ReadExactlyAsync(buf, cts.Token);
        return Encoding.UTF8.GetString(buf);
    }

    private static async Task<string> UdpEcho(int port, string text)
    {
        using var u = new UdpClient();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await u.SendAsync(Encoding.UTF8.GetBytes(text), new IPEndPoint(IPAddress.Loopback, port), cts.Token);
        var r = await u.ReceiveAsync(cts.Token);
        return Encoding.UTF8.GetString(r.Buffer);
    }

    private static async Task Save(LocalHost l, string remote, Mapping m)
    {
        l.Runtime.Change("test", e => e.Put("mapping", m.Id, new LocalMapping { RemoteId = remote, Mapping = m }));
        await l.Runtime.PublishAllAsync(false);
    }

    private static Mapping Map(string type, int backend, int publicPort = 0, string domain = "") => new()
    {
        Name = type + "-" + Guid.NewGuid().ToString("N")[..5],
        Type = type,
        PublicPort = publicPort,
        Domains = domain.Length > 0 ? [domain] : [],
        Backends = [new Backend { Host = "127.0.0.1", Port = backend }]
    };

    [Fact]
    public void TicketEncryptionAndPolicies()
    {
        var t = new Ticket { DeviceId = "abc", PairingToken = "secret" };
        var encrypted = t.Encrypt();
        Assert.Equal("abc", Ticket.Decrypt(encrypted).DeviceId);
        Assert.Throws<ArgumentException>(() => Ticket.Decrypt(encrypted[..^4]));
        Assert.Throws<ArgumentException>(() => Ticket.Decrypt("abc"));

        var p = new Policy { AllowIps = ["192.168.1.0/24"], DenyIps = ["192.168.1.9"] };
        Assert.Null(p.Check("192.168.1.2"));
        Assert.NotNull(p.Check("192.168.1.9"));
        Assert.NotNull(p.Check("10.0.0.1"));
        p.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
        Assert.NotNull(p.Check("192.168.1.2"));

        var a = Map("http", 1, 8080, "*.example.com");
        var b = Map("http", 2, 8080, "app.example.com");
        var c = Map("http", 3, 8081, "app.example.com");
        Assert.Equal(b.Id, Validate.FindWeb([a, b, c], "http", 8080, "app.example.com", "/")!.Id);
        Assert.Equal(a.Id, Validate.FindWeb([a, b, c], "http", 8080, "x.example.com", "/")!.Id);
        Assert.Equal(c.Id, Validate.FindWeb([a, b, c], "http", 8081, "app.example.com", "/")!.Id);
        Assert.Null(Validate.FindWeb([a, b, c], "http", 8081, "x.example.com", "/"));

        var tcpOnWeb = Map("tcp", 4, 8080);
        Assert.Throws<ArgumentException>(() => Validate.Config(new RemoteConfig { Mappings = [a, b, c, tcpOnWeb] }));
        Validate.Config(new RemoteConfig { Mappings = [a, b, c, Map("https", 5, 8080, "pass.example.com")] });

        using var identity = new Identity(Identity.FromSecret("0123456789abcdef0123456789"));
        using var identity2 = new Identity(Identity.FromSecret("0123456789abcdef0123456789"));
        Assert.Equal(identity.PublicKey, identity2.PublicKey);
    }

    [Fact]
    public async Task ForwardingBindingAndRemoteSecurity()
    {
        var ro = RemoteOpt("r");
        var r = await StartRemote(ro);
        var l = await StartLocal("l1");
        var other = await StartLocal("l2");
        using var echo = new Echo();

        var d = await Add(l, r);
        await Assert.ThrowsAnyAsync<Exception>(() => Add(other, r));
        await Until(() => l.Runtime.Connected(d.DeviceId).Count == 1);

        var httpPort = Port();
        var http = Map("http", echo.TcpPort, httpPort, "app.test");
        var tcpPort = Port();
        var udpPort = Port();
        var tcp = Map("tcp", echo.TcpPort, tcpPort);
        var udp = Map("udp", echo.UdpPort, udpPort);
        await Save(l, d.DeviceId, http);
        await Save(l, d.DeviceId, tcp);
        await Save(l, d.DeviceId, udp);

        await Until(() => r.Runtime.Consensus.State.Config.Mappings.Count == 3);
        var response = await Http(httpPort, "app.test", "/hello");
        Assert.StartsWith("200", response);
        Assert.Contains("X-Forwarded-For: 127.0.0.1", response);
        Assert.StartsWith("404", await Http(httpPort, "unknown.test"));

        Assert.Equal("hello tcp", await TcpEcho(tcpPort, "hello tcp"));
        Assert.Equal("hello udp", await UdpEcho(udpPort, "hello udp"));

        var big = new string('x', 200000);
        Assert.Equal(big, await TcpEcho(tcpPort, big));

        http.Policy.BasicUser = "user";
        http.Policy.BasicPassword = "pass";
        await Save(l, d.DeviceId, http);
        Assert.StartsWith("401", await Http(httpPort, "app.test"));
        Assert.StartsWith("200", await Http(httpPort, "app.test", "/", new()
        {
            ["Authorization"] = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("user:pass"))
        }));

        tcp.Policy.DenyIps = ["127.0.0.1"];
        await Save(l, d.DeviceId, tcp);
        await Assert.ThrowsAnyAsync<Exception>(() => TcpEcho(tcpPort, "blocked"));

        using var admin = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{ro.ControlPort}") };
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync("/api/system")).StatusCode);

        var settings = l.Runtime.Get<RemoteSettings>("settings", d.DeviceId)!;
        settings.ShowSystemInfo = true;
        settings.SystemInfoPasswordHash = C.HashPassword("system-password");
        l.Runtime.Change("settings", e => e.Put("settings", d.DeviceId, settings));
        await l.Runtime.PublishAllAsync(false);

        admin.DefaultRequestHeaders.Add("Cookie", "nwt_remote=1");
        Assert.Equal(HttpStatusCode.Unauthorized, (await admin.GetAsync("/api/system")).StatusCode);
        admin.DefaultRequestHeaders.Remove("Cookie");
        using var login = new HttpRequestMessage(HttpMethod.Post, "/api/login") { Content = JsonContent.Create(new { password = "system-password" }) };
        login.Headers.Add("X-Tunnel-Request", "1");
        using var loginResponse = await admin.SendAsync(login);
        Assert.Equal(HttpStatusCode.OK, loginResponse.StatusCode);
        var info = await admin.GetStringAsync("/api/system");
        Assert.Contains(d.DeviceId, info);

        // Remote restart: local reconnects automatically.
        await r.DisposeAsync();
        _remotes.Remove(r);
        r = await StartRemote(ro);
        await Until(() => l.Runtime.Connected(d.DeviceId).Count == 1, 30, "本地未自动重连");
        Assert.Equal("again", await UdpEcho(udpPort, "again"));

        await l.Runtime.ReleaseRemoteAsync(d.DeviceId, false);
        Assert.Equal("", r.Runtime.Consensus.State.OwnerClusterId);
        var claimed = await Add(other, r);
        Assert.Equal(d.DeviceId, claimed.DeviceId);
    }

    [Fact]
    public async Task RemoteOptionsHotReload()
    {
        var ro = RemoteOpt("r");
        var r = await StartRemote(ro);
        var l = await StartLocal("l");
        var d = await Add(l, r);
        await Until(() => l.Runtime.Connected(d.DeviceId).Count == 1);

        RemoteOptions With(int controlPort) => new()
        {
            BindAddress = ro.BindAddress,
            PublicHost = ro.PublicHost,
            ControlPort = controlPort,
            DataDirectory = ro.DataDirectory
        };

        using var echo = new Echo();
        var mapped = Port();
        await Save(l, d.DeviceId, Map("tcp", echo.TcpPort, mapped));
        await Until(() => r.Runtime.Consensus.State.Config.Mappings.Count == 1);
        await Assert.ThrowsAnyAsync<ArgumentException>(() => r.ReloadAsync(With(mapped)));

        var oldPort = ro.ControlPort;
        var newPort = Port();
        await r.ReloadAsync(With(newPort));
        Assert.Equal(newPort, r.Runtime.Options.ControlPort);
        await Until(() => l.Runtime.Get<RemoteDevice>("remote", d.DeviceId)!.Endpoints[0].Url.EndsWith(":" + newPort), 10, "本地未保存新地址");
        await Assert.ThrowsAnyAsync<SocketException>(async () =>
        {
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, oldPort);
        });
        await Until(() => l.Runtime.Connected(d.DeviceId).Count == 1, 30, "本地未连接新的控制端口");
        Assert.EndsWith($":{newPort}", r.Runtime.SelfEndpoint().Url);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LocalClusterRelayAndP2P(bool relayOnly)
    {
        var r = await StartRemote(RemoteOpt("r"));
        var a = await StartLocal("a", relayOnly);
        var b = await StartLocal("b", relayOnly);
        using var echo = new Echo("shared");

        var d = await Add(a, r);
        var invitation = a.Runtime.CreateInvitation();
        b.Runtime.JoinCluster(invitation.Invitation, invitation.Code);
        await Until(() => b.Runtime.Connected(d.DeviceId).Count == 1, 30, "加入集群的节点未连接");

        var service = new PrivateService { Name = "private", NodeId = a.Runtime.NodeId, Protocol = "tcp", Host = "127.0.0.1", Port = echo.TcpPort };
        var udpService = new PrivateService { Name = "private udp", NodeId = a.Runtime.NodeId, Protocol = "udp", Host = "127.0.0.1", Port = echo.UdpPort };
        var vport = Port();
        var uport = Port();
        var visitor = new Visitor { Name = "v", NodeId = b.Runtime.NodeId, ServiceId = service.Id, ListenPort = vport, Mode = relayOnly ? "relay" : "auto" };
        var uvisitor = new Visitor { Name = "u", NodeId = b.Runtime.NodeId, ServiceId = udpService.Id, ListenPort = uport, Mode = relayOnly ? "relay" : "auto" };
        a.Runtime.Change("private", e =>
        {
            e.Put("service", service.Id, service);
            e.Put("service", udpService.Id, udpService);
            e.Put("visitor", vport.ToString(), visitor);
            e.Put("visitor", uport.ToString(), uvisitor);
        });
        // Visitor identifiers are stored inside the objects; normalize keys below is unnecessary when saved through the API.
        a.Runtime.Change("normalize", e =>
        {
            e.Delete("visitor", vport.ToString());
            e.Delete("visitor", uport.ToString());
            e.Put("visitor", visitor.Id, visitor);
            e.Put("visitor", uvisitor.Id, uvisitor);
        });

        await Until(() => b.Runtime.Get<Visitor>("visitor", visitor.Id) != null, 30, "配置未同步");
        var peer = await b.Runtime.GetPeerAsync(a.Runtime.NodeId);
        if (relayOnly)
        {
            await Task.Delay(1000);
            Assert.Equal("relay", peer.Link.Mode);
        }
        else
        {
            await Until(() => peer.Link.Mode == "p2p", 15, "未建立 P2P");
        }

        string? result = null;
        for (var i = 0; i < 30; i++)
        {
            try { result = await TcpEcho(vport, "private data"); break; }
            catch { await Task.Delay(300); }
        }
        Assert.Equal("private data", result);
        Assert.Equal("udp private", await UdpEcho(uport, "udp private"));

        var big = new string('z', 300000);
        Assert.Equal(big, await TcpEcho(vport, big));

        if (!relayOnly)
        {
            // Existing connection survives switching back to relay.
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, vport);
            using var cts = new CancellationTokenSource(10000);
            var s = c.GetStream();
            await s.WriteAsync("one"u8.ToArray(), cts.Token);
            var buf = new byte[3];
            await s.ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("one", Encoding.UTF8.GetString(buf));
            await b.Runtime.SetPeerModeAsync(a.Runtime.NodeId, true);
            await s.WriteAsync("two"u8.ToArray(), cts.Token);
            await s.ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("two", Encoding.UTF8.GetString(buf));
        }

        // Public forwarding fails over when one local node stops.
        var publicPort = Port();
        await Save(a, d.DeviceId, Map("tcp", echo.TcpPort, publicPort));
        await Until(() => r.Runtime.Consensus.State.Config.Mappings.Count == 1);
        await Until(() => b.Runtime.List<LocalMapping>("mapping").Count == 1);
        await a.DisposeAsync();
        _locals.Remove(a);
        await Until(() => r.Runtime.Locals.Count == 1);
        Assert.Equal("failover", await TcpEcho(publicPort, "failover"));
    }

    private static async Task<string> TcpEchoAt(string host, int port, string text)
    {
        using var c = new TcpClient();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await c.ConnectAsync(host, port, cts.Token);
        var data = Encoding.UTF8.GetBytes(text);
        await c.GetStream().WriteAsync(data, cts.Token);
        var buf = new byte[data.Length];
        await c.GetStream().ReadExactlyAsync(buf, cts.Token);
        return Encoding.UTF8.GetString(buf);
    }

    private static async Task UntilAsync(Func<Task<bool>> condition, int seconds, string message)
    {
        var end = DateTime.UtcNow.AddSeconds(seconds);
        while (DateTime.UtcNow < end)
        {
            try { if (await condition()) return; } catch { }
            await Task.Delay(200);
        }
        throw new TimeoutException(message);
    }

    [Fact]
    public async Task RemoteClustersCreatedEmptyAndNodesMoved()
    {
        var opts = new[] { RemoteOpt("n1"), RemoteOpt("n2"), RemoteOpt("n3") };
        for (var i = 0; i < 3; i++)
        {
            opts[i].NodeId = "n" + (i + 1);
            opts[i].BindAddress = opts[i].PublicHost = "127.0.0." + (i + 1);
        }
        var rs = new List<RemoteHost>();
        foreach (var o in opts) rs.Add(await StartRemote(o));
        var l = await StartLocal("l");
        using var echo = new Echo();

        // Empty clusters exist before any node; the first node gets the identity from the local console.
        var a = l.Runtime.CreateCluster("A");
        var b = l.Runtime.CreateCluster("B");
        var port = Port();
        await Save(l, a.DeviceId, Map("tcp", echo.TcpPort, port));
        Assert.Equal("n1", await l.Runtime.AddNodeAsync(a.DeviceId, rs[0].Runtime.CreateTicket().Ticket));
        await Until(() => rs[0].Runtime.DeviceId == a.DeviceId && l.Runtime.Connected(a.DeviceId).Count == 1, 30, "第一个节点未加入空集群");
        await UntilAsync(async () => await TcpEchoAt(opts[0].PublicHost, port, "a1") == "a1", 30, "空集群中预先配置的映射未生效");

        Assert.Equal("n2", await l.Runtime.AddNodeAsync(a.DeviceId, rs[1].Runtime.CreateTicket().Ticket));
        await Until(() => l.Runtime.Connected(a.DeviceId).Count == 2, 30, "第二个节点未加入");

        // Moving a node: it leaves A with a prepared identity and joins B, which has no node yet.
        await l.Runtime.MoveNodeAsync(a.DeviceId, "n2", b.DeviceId);
        await Until(() => rs[1].Runtime.DeviceId == b.DeviceId && l.Runtime.Connected(b.DeviceId).Count == 1, 30, "节点未迁移到空集群");
        await Until(() => rs[0].Runtime.Consensus.Transport.Peers.Count == 0 && l.Runtime.Get<RemoteDevice>("remote", a.DeviceId)!.Endpoints.Count == 1, 30, "原集群未更新成员");
        Assert.Empty(rs[1].Runtime.Consensus.State.Config.Mappings);

        // Moving the last node empties A but keeps its mappings.
        await l.Runtime.MoveNodeAsync(a.DeviceId, "n1", b.DeviceId);
        await Until(() => rs[0].Runtime.DeviceId == b.DeviceId && l.Runtime.Connected(b.DeviceId).Count == 2, 30, "最后一个节点未迁移");
        Assert.Empty(l.Runtime.Get<RemoteDevice>("remote", a.DeviceId)!.Endpoints);
        Assert.Single(l.Runtime.List<LocalMapping>("mapping"), m => m.RemoteId == a.DeviceId);

        // A remote added the old way hands over its identity, so its cluster can be refilled later.
        var legacy = await Add(l, rs[2]);
        await Until(() => l.Runtime.Get<RemoteDevice>("remote", legacy.DeviceId)!.PrivateKey.Length > 0, 30, "未取得旧集群的身份");

        // A cluster with nodes cannot be deleted; removing every node returns them to unbound single remotes first.
        Assert.Throws<ArgumentException>(() => l.Runtime.DeleteCluster(b.DeviceId));

        // A removed node is kept as unassigned with the ticket of its next identity, and can join any cluster later.
        var spare = await l.Runtime.RemoveNodeAsync(b.DeviceId, "n2");
        Assert.NotEmpty(spare.Ticket);
        Assert.NotNull(l.Runtime.Get<SpareNode>("spare", spare.Id));
        await Until(() => rs[1].Runtime.ClusterSecret == null && string.IsNullOrEmpty(rs[1].Runtime.Consensus.State.OwnerClusterId), 30, "移出后节点未恢复为单台远端");
        Assert.Equal("n2", await l.Runtime.AssignSpareAsync(spare.Id, a.DeviceId));
        await Until(() => rs[1].Runtime.DeviceId == a.DeviceId && l.Runtime.Connected(a.DeviceId).Count == 1, 30, "未分配节点未加入集群");
        Assert.Null(l.Runtime.Get<SpareNode>("spare", spare.Id));

        await l.Runtime.RemoveNodeAsync(b.DeviceId, "n1");
        await Until(() => rs[0].Runtime.DeviceId != b.DeviceId && rs[0].Runtime.ClusterSecret == null &&
            string.IsNullOrEmpty(rs[0].Runtime.Consensus.State.OwnerClusterId), 30, "最后一个节点移出后未恢复为单台远端");
        l.Runtime.DeleteCluster(b.DeviceId);
        Assert.Null(l.Runtime.Get<RemoteDevice>("remote", b.DeviceId));

        // An unreachable cluster can still be emptied locally; its node has no known ticket and needs a new one to be assigned.
        await rs[2].DisposeAsync();
        await Until(() => l.Runtime.Connected(legacy.DeviceId).Count == 0, 30, "远端停止后仍显示在线");
        var offline = await l.Runtime.RemoveNodeAsync(legacy.DeviceId, "n3");
        Assert.Empty(offline.Ticket);
        Assert.Empty(l.Runtime.Get<RemoteDevice>("remote", legacy.DeviceId)!.Endpoints);
        await Assert.ThrowsAsync<ArgumentException>(() => l.Runtime.AssignSpareAsync(offline.Id, a.DeviceId));
        l.Runtime.DeleteCluster(legacy.DeviceId);
        l.Runtime.RemoveSpare(offline.Id);
    }

    [Fact]
    public async Task RemoteClusterConsensusAndFailover()
    {
        var opts = new[] { RemoteOpt("r1"), RemoteOpt("r2"), RemoteOpt("r3") };
        for (var i = 0; i < 3; i++)
        {
            opts[i].NodeId = "r" + (i + 1);
            opts[i].BindAddress = "127.0.0." + (i + 1);
            opts[i].PublicHost = opts[i].BindAddress;
        }

        var rs = new List<RemoteHost>();
        foreach (var o in opts) rs.Add(await StartRemote(o));

        var owner = await StartLocal("a");
        var loser = await StartLocal("b");
        using var echo = new Echo();

        // The cluster is formed from the console: each new remote's ticket is handed to the bound remote.
        var device = (await Add(owner, rs[0])).DeviceId;
        await Until(() => owner.Runtime.Connected(device).Count == 1);
        foreach (var r in rs.Skip(1))
            await owner.Runtime.Require(device).CallAsync("cluster.add", new { ticket = r.Runtime.CreateTicket().Ticket }, 90);
        await Until(() => rs.All(r => r.Runtime.DeviceId == device && r.Runtime.Consensus.Available && r.Runtime.Consensus.Transport.Peers.Count == 2), 30, "远端集群未就绪");
        await Until(() => owner.Runtime.Connected(device).Count == 3, 30, "本地未连接全部远端节点");
        await Assert.ThrowsAnyAsync<Exception>(() => Add(loser, rs[1]));

        var port = Port();
        await Save(owner, device, Map("tcp", echo.TcpPort, port));
        await Until(() => rs.All(r => r.Runtime.Consensus.State.Config.Mappings.Count == 1));
        foreach (var o in opts)
        {
            using var c = new TcpClient();
            await c.ConnectAsync(o.PublicHost, port);
            using var cts = new CancellationTokenSource(10000);
            await c.GetStream().WriteAsync("cluster"u8.ToArray(), cts.Token);
            var buf = new byte[7];
            await c.GetStream().ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("cluster", Encoding.UTF8.GetString(buf));
        }

        var leader = rs.First(r => r.Runtime.Consensus.IsLeader);
        var dead = leader.Runtime.NodeId;
        await leader.DisposeAsync();
        _remotes.Remove(leader);
        rs.Remove(leader);
        await Until(() => rs.All(r => r.Runtime.Consensus.Available), 30, "远端集群未完成故障转移");

        var second = Port();
        await Save(owner, device, Map("tcp", echo.TcpPort, second));
        await Until(() => rs.All(r => r.Runtime.Consensus.State.Config.Mappings.Count == 2), 30, "故障转移后配置未同步");
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(rs[0].Runtime.Options.PublicHost, second);
            using var cts = new CancellationTokenSource(10000);
            await c.GetStream().WriteAsync("after"u8.ToArray(), cts.Token);
            var buf = new byte[5];
            await c.GetStream().ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("after", Encoding.UTF8.GetString(buf));
        }

        // Removing members: first the dead node, then a running one, which resets itself to an unbound standalone remote.
        await owner.Runtime.Require(device).CallAsync("cluster.remove", new { nodeId = dead }, 30);
        await Until(() => rs.All(r => !r.Runtime.Consensus.State.Members.ContainsKey(dead) && r.Runtime.Consensus.Transport.Peers.Count == 1), 30, "移出离线节点后成员未更新");

        // The node removed while offline comes back still believing it is a member; the others reject it and it leaves by itself.
        var back = await StartRemote(opts.First(o => o.NodeId == dead));
        await Until(() => back.Runtime.DeviceId != device && back.Runtime.ClusterSecret == null, 40, "移出时离线的节点恢复后未自动退出");
        Assert.True(rs.All(r => r.Runtime.Consensus.Available));

        // A node asked to remove itself (the console reached the cluster through it) still leaves.
        var keep = rs[0];
        var removed = rs[1];
        await owner.Runtime.LinkFor(device, removed.Runtime.NodeId)!.CallAsync("cluster.remove", new { nodeId = removed.Runtime.NodeId }, 30);
        await Until(() => removed.Runtime.DeviceId != device && removed.Runtime.ClusterSecret == null, 30, "被移出的节点未恢复为单台远端");
        Assert.True(string.IsNullOrEmpty(removed.Runtime.Consensus.State.OwnerClusterId));
        await Until(() => keep.Runtime.Consensus.Available && !keep.Runtime.Consensus.Clustered, 30, "剩余节点未恢复为单节点");
        await Until(() => owner.Runtime.Get<RemoteDevice>("remote", device)!.Endpoints.Select(e => e.NodeId).SequenceEqual([keep.Runtime.NodeId]), 30, "本地未更新远端节点列表");
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(keep.Runtime.Options.PublicHost, second);
            using var cts = new CancellationTokenSource(10000);
            await c.GetStream().WriteAsync("single"u8.ToArray(), cts.Token);
            var buf = new byte[6];
            await c.GetStream().ReadExactlyAsync(buf, cts.Token);
            Assert.Equal("single", Encoding.UTF8.GetString(buf));
        }
    }
}
