using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tunnel.Local;
using Tunnel.Remote;
using Tunnel.Shared;
using Xunit;

namespace Tunnel.Tests;

public sealed class TlsTests
{
    [Fact]
    public async Task HttpsTerminationAndPassthrough()
    {
        var dir = Path.Combine(Path.GetTempPath(), "nwt-tls-" + Guid.NewGuid().ToString("N"));
        var listeners = new List<TcpListener>();
        int Free()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            listeners.Add(l);
            return ((IPEndPoint)l.LocalEndpoint).Port;
        }
        int FreeClosed()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }
        var ports = Enumerable.Range(0, 7).Select(_ => Free()).ToArray();
        foreach (var l in listeners) l.Stop();
        while (true)
        {
            try
            {
                using var u = new UdpClient(new IPEndPoint(IPAddress.Loopback, ports[4]));
                break;
            }
            catch (SocketException)
            {
                ports[4] = FreeClosed();
            }
        }

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=secure.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("secure.test");
        san.AddDnsName("pass.test");
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        var certificate = new CertificateInfo
        {
            Name = "test",
            CertificatePem = cert.ExportCertificatePem(),
            PrivateKeyPem = rsa.ExportPkcs8PrivateKeyPem()
        };

        var backend = new TcpListener(IPAddress.Loopback, ports[6]);
        backend.Start();
        using var cts = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var c = await backend.AcceptTcpClientAsync(cts.Token);
                    _ = Task.Run(async () =>
                    {
                        using (c)
                        {
                            try
                            {
                                Stream s = c.GetStream();
                                var first = new byte[1];
                                var peeked = await c.Client.ReceiveAsync(first, SocketFlags.Peek);
                                if (peeked == 1 && first[0] == 22)
                                {
                                    var tls = new SslStream(s, false);
                                    using var serverCert = X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pkcs12), null);
                                    await tls.AuthenticateAsServerAsync(serverCert);
                                    s = tls;
                                }
                                var buf = new byte[8192];
                                var n = await s.ReadAsync(buf);
                                var text = Encoding.ASCII.GetString(buf, 0, n);
                                if (text.StartsWith("GET "))
                                {
                                    var body = "secure-ok";
                                    await s.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"));
                                }
                            }
                            catch { }
                        }
                    });
                }
                catch { break; }
            }
        });

        RemoteHost? remote = null;
        LocalHost? local = null;
        try
        {
            remote = await RemoteHost.StartAsync(new RemoteOptions
            {
                BindAddress = "127.0.0.1",
                ControlPort = ports[0],
                P2PPort = ports[4],
                DataDirectory = Path.Combine(dir, "r")
            }, true);
            local = await LocalHost.StartAsync(new LocalOptions
            {
                AdminPort = ports[5],
                ClusterPort = FreeClosed(),
                DisableDirectLan = true,
                DataDirectory = Path.Combine(dir, "l")
            }, quiet: true);
        }
        catch
        {
            if (local != null) await local.DisposeAsync();
            if (remote != null) await remote.DisposeAsync();
            backend.Stop();
            throw;
        }

        try
        {
            var t = remote.Runtime.CreateTicket();
            var d = await local.Runtime.AddRemoteAsync(t.Ticket, null);
            for (var i = 0; i < 100 && local.Runtime.Connected(d.DeviceId).Count == 0; i++) await Task.Delay(100);

            var web = new Mapping
            {
                Name = "secure",
                Type = "http",
                PublicPort = ports[1],
                Domains = ["secure.test"],
                CertificateId = certificate.Id,
                ForceHttps = true,
                Backends = [new Backend { Host = "127.0.0.1", Port = ports[6] }]
            };
            var pass = new Mapping
            {
                Name = "pass",
                Type = "https",
                PublicPort = ports[1],
                Domains = ["pass.test"],
                Backends = [new Backend { Host = "127.0.0.1", Port = ports[6] }]
            };
            local.Runtime.Change("tls", e =>
            {
                e.Put("certificate", certificate.Id, certificate);
                e.Put("mapping", web.Id, new LocalMapping { RemoteId = d.DeviceId, Mapping = web });
                e.Put("mapping", pass.Id, new LocalMapping { RemoteId = d.DeviceId, Mapping = pass });
            });
            await local.Runtime.PublishAllAsync(false);
            Assert.Equal(2, remote.Runtime.Consensus.State.Config.Mappings.Count);

            // TLS termination, passthrough and plain HTTP all share the mapping port.
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, ports[1]);
            using var ssl = new SslStream(client.GetStream(), false, (_, c, _, _) => c?.GetCertHashString() == cert.GetCertHashString());
            await ssl.AuthenticateAsClientAsync("secure.test");
            await ssl.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: secure.test\r\n\r\n"));
            using var reader = new StreamReader(ssl);
            var response = await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Contains("secure-ok", response);

            using var plain = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false });
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{ports[1]}/");
            request.Headers.Host = "secure.test";
            using var redirect = await plain.SendAsync(request);
            Assert.Equal(HttpStatusCode.PermanentRedirect, redirect.StatusCode);
            Assert.Equal($"https://secure.test:{ports[1]}/", redirect.Headers.Location?.ToString());

            // Passthrough forwards the original TLS bytes to the backend.
            using var passClient = new TcpClient();
            await passClient.ConnectAsync(IPAddress.Loopback, ports[1]);
            using var passSsl = new SslStream(passClient.GetStream(), false, (_, _, _, _) => true);
            using (var timeout = new CancellationTokenSource(5000))
                await passSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "pass.test" }, timeout.Token);
            await passSsl.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: pass.test\r\n\r\n"));
            using var passReader = new StreamReader(passSsl);
            Assert.Contains("secure-ok", await passReader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(10)));
        }
        finally
        {
            await local.DisposeAsync();
            await remote.DisposeAsync();
            cts.Cancel();
            backend.Stop();
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
