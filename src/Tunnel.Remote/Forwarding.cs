using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Tunnel.Shared;

namespace Tunnel.Remote;

public sealed partial class RemoteRuntime
{
    private readonly object _admission = new();

    private async Task TcpLoop(ListenerHandle h, Desired d)
    {
        while (!h.Cts.IsCancellationRequested)
        {
            try
            {
                var client = await h.Tcp!.AcceptTcpClientAsync(h.Cts.Token);
                client.NoDelay = true;
                _ = Task.Run(() => HandleClient(client, d, h.Cts.Token));
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { if (h.Cts.IsCancellationRequested) break; }
            catch (InvalidOperationException) { break; }
        }
    }

    private async Task HandleClient(TcpClient client, Desired d, CancellationToken listenerCt)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(listenerCt, _cts.Token);
        Stream stream = client.GetStream();
        try
        {
            var ep = (IPEndPoint)client.Client.RemoteEndPoint!;
            var ip = Net.NormalizeIp(ep.Address.ToString());
            var cfg = Consensus.State.Config;

            if (d.Kind == "tcp")
            {
                if (!Consensus.Available) return;
                var m = cfg.Mappings.FirstOrDefault(x => x.Id == d.MappingId && x.Enabled);
                if (m != null) await Forward(stream, m, ip, ep.Port, null, cts.Token);
                return;
            }

            if (d.Kind != "web") return;

            var first = new byte[1];
            using (var t = CancellationTokenSource.CreateLinkedTokenSource(cts.Token))
            {
                t.CancelAfter(15000);
                if (await stream.ReadAsync(first, t.Token) == 0) return;
            }
            var isTls = first[0] == 22;
            stream = new PrefixedStream(stream, first);

            if (!Consensus.Available)
            {
                if (!isTls) await HttpError(stream, 503, "远端集群暂时不可用");
                return;
            }

            if (!isTls)
            {
                await HandleHttp(stream, ip, ep.Port, d.Port, false, null, cts.Token);
                return;
            }

            byte[] hello;
            using (var t = CancellationTokenSource.CreateLinkedTokenSource(cts.Token))
            {
                t.CancelAfter(10000);
                hello = await ReadClientHello(stream, t.Token);
            }
            var sni = TlsParser.GetSni(hello);
            if (string.IsNullOrEmpty(sni)) return;

            cfg = Consensus.State.Config;
            var terminated = cfg.Mappings
                .Where(m => m.Enabled && m.Type == "http" && m.PublicPort == d.Port && !string.IsNullOrEmpty(m.CertificateId))
                .Select(m => new { m, score = m.Domains.Where(x => Validate.DomainMatch(x, sni)).Select(x => x.StartsWith("*.") ? x.Length : 10000 + x.Length).DefaultIfEmpty(-1).Max() })
                .Where(x => x.score >= 0)
                .OrderByDescending(x => x.score)
                .Select(x => x.m)
                .FirstOrDefault();

            var passthrough = Validate.FindWeb(cfg.Mappings, "https", d.Port, sni, "/");
            var prefixed = new PrefixedStream(stream, hello);

            if (terminated != null)
            {
                var certInfo = cfg.Certificates.FirstOrDefault(c => c.Id == terminated.CertificateId);
                if (certInfo == null) return;
                using var cert = certInfo.Load();
                await using var ssl = new SslStream(prefixed, false);
                using (var t = CancellationTokenSource.CreateLinkedTokenSource(cts.Token))
                {
                    t.CancelAfter(10000);
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = cert,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        ApplicationProtocols = [SslApplicationProtocol.Http11]
                    }, t.Token);
                }
                stream = ssl;
                await HandleHttp(ssl, ip, ep.Port, d.Port, true, sni, cts.Token);
                return;
            }

            if (passthrough != null)
                await Forward(prefixed, passthrough, ip, ep.Port, null, cts.Token);
        }
        catch (Exception ex)
        {
            if (!cts.IsCancellationRequested && ex is not EndOfStreamException && ex is not OperationCanceledException && ex is not IOException)
                Log.Info("转发", ex.Message);
        }
        finally
        {
            try { stream.Dispose(); } catch { }
            client.Dispose();
        }
    }

    private static async Task<byte[]> ReadClientHello(Stream s, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var header = new byte[5];
        // TLS ClientHello can span multiple records; usually one. Read complete records until handshake is complete.
        var needed = 4;
        var handshake = new MemoryStream();
        while (ms.Length < 65536)
        {
            await s.ReadExactlyAsync(header, ct);
            if (header[0] != 22) throw new InvalidDataException("不是 TLS 握手");
            var len = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
            if (len == 0 || len > 18432) throw new InvalidDataException("TLS 记录无效");
            var body = new byte[len];
            await s.ReadExactlyAsync(body, ct);
            ms.Write(header);
            ms.Write(body);
            handshake.Write(body);
            var h = handshake.ToArray();
            if (h.Length >= 4)
            {
                needed = 4 + ((h[1] << 16) | (h[2] << 8) | h[3]);
                if (h.Length >= needed) return ms.ToArray();
            }
        }
        throw new InvalidDataException("TLS 握手过大");
    }

    private async Task HandleHttp(Stream stream, string ip, int port, int publicPort, bool secure, string? sni, CancellationToken ct)
    {
        byte[] raw;
        int headerEnd;
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            timeout.CancelAfter(15000);
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            headerEnd = -1;
            while (headerEnd < 0)
            {
                var n = await stream.ReadAsync(buf, timeout.Token);
                if (n == 0) return;
                ms.Write(buf, 0, n);
                var arr = ms.GetBuffer();
                for (var i = Math.Max(0, (int)ms.Length - n - 3); i <= ms.Length - 4; i++)
                {
                    if (arr[i] == 13 && arr[i + 1] == 10 && arr[i + 2] == 13 && arr[i + 3] == 10)
                    {
                        headerEnd = i + 4;
                        break;
                    }
                }
                if (headerEnd < 0 && ms.Length > 65536)
                {
                    await HttpError(stream, 431, "请求头过大");
                    return;
                }
            }
            raw = ms.ToArray();
        }

        var text = Encoding.Latin1.GetString(raw, 0, headerEnd);
        var lines = text[..^4].Split("\r\n");
        var first = lines[0].Split(' ');
        if (first.Length != 3 || !first[2].StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            await HttpError(stream, 400, "无效的 HTTP 请求");
            return;
        }
        var method = first[0];
        var target = first[1];
        if (!target.StartsWith('/'))
        {
            await HttpError(stream, 400, "不支持的请求地址");
            return;
        }

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0 || char.IsWhiteSpace(line[0]))
            {
                await HttpError(stream, 400, "无效的请求头");
                return;
            }
            headers.Add(new(line[..colon], line[(colon + 1)..].Trim()));
        }

        string? Get(string name) => headers.FirstOrDefault(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

        if (headers.Count(h => h.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) != 1)
        {
            await HttpError(stream, 400, "Host 请求头无效");
            return;
        }
        var hostHeader = Get("Host") ?? "";
        string host;
        try
        {
            if (hostHeader.StartsWith('['))
            {
                var end = hostHeader.IndexOf(']');
                host = end > 0 ? hostHeader[1..end] : hostHeader;
            }
            else
            {
                var colon = hostHeader.LastIndexOf(':');
                host = colon >= 0 ? hostHeader[..colon] : hostHeader;
            }
            host = Validate.NormalizeDomain(host);
        }
        catch
        {
            await HttpError(stream, 400, "Host 请求头无效");
            return;
        }

        var cfg = Consensus.State.Config;
        var settings = cfg.Settings;
        var proto = secure ? "https" : "http";

        if (settings.TrustedProxies.Any(p => Net.MatchIp(p, ip)))
        {
            var xff = Get("X-Forwarded-For");
            if (!string.IsNullOrWhiteSpace(xff))
            {
                var chain = xff.Split(',').Select(x => Net.NormalizeIp(x.Trim())).ToList();
                for (var i = chain.Count - 1; i >= 0; i--)
                {
                    if (!IPAddress.TryParse(chain[i], out _)) break;
                    ip = chain[i];
                    if (!settings.TrustedProxies.Any(p => Net.MatchIp(p, ip))) break;
                }
            }
            var forwardedProto = Get("X-Forwarded-Proto");
            if (forwardedProto is "http" or "https") proto = forwardedProto;
        }

        if (secure && sni != null && !string.Equals(host, sni, StringComparison.OrdinalIgnoreCase))
        {
            // The certificate was selected by SNI; require the HTTP host to match it.
            await HttpError(stream, 421, "请求域名与 TLS 域名不一致");
            return;
        }

        var q = target.IndexOf('?');
        var path = q >= 0 ? target[..q] : target;
        var query = q >= 0 ? target[q..] : "";
        string normalizedPath;
        try
        {
            var decoded = Uri.UnescapeDataString(path);
            var parts = new List<string>();
            foreach (var part in decoded.Replace('\\', '/').Split('/'))
            {
                if (part == "." || part.Length == 0) continue;
                if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
                else parts.Add(part);
            }
            normalizedPath = "/" + string.Join("/", parts);
        }
        catch
        {
            await HttpError(stream, 400, "无效路径");
            return;
        }

        var mapping = Validate.FindWeb(cfg.Mappings, "http", publicPort, host, normalizedPath);
        if (mapping == null)
        {
            await HttpError(stream, 404, "未找到对应的网站映射");
            return;
        }
        if (secure && string.IsNullOrEmpty(mapping.CertificateId))
        {
            await HttpError(stream, 404, "此路径未启用 HTTPS");
            return;
        }

        if (!secure && mapping.ForceHttps && proto != "https")
        {
            var authority = publicPort == 443 ? (hostHeader.StartsWith('[') ? $"[{host}]" : host) : Net.HostPort(host, publicPort);
            var redirect = $"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://{authority}{target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.Latin1.GetBytes(redirect), ct);
            return;
        }

        var policy = mapping.Policy;
        if (policy.AllowedMethods.Count > 0 && !policy.AllowedMethods.Contains(method.ToUpperInvariant()))
        {
            Reject(mapping, "请求方法被拒绝");
            await HttpError(stream, 405, "请求方法被拒绝");
            return;
        }
        if (policy.DeniedPaths.Any(p => !string.IsNullOrWhiteSpace(p) && Validate.PathMatch(p, normalizedPath)))
        {
            Reject(mapping, "请求路径被拒绝");
            await HttpError(stream, 403, "请求路径被拒绝");
            return;
        }
        if (!string.IsNullOrEmpty(policy.BasicUser))
        {
            var expected = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(policy.BasicUser + ":" + policy.BasicPassword));
            if (!C.Eq(Get("Authorization"), expected))
            {
                Reject(mapping, "网站认证失败");
                await HttpError(stream, 401, "需要网站访问认证", "WWW-Authenticate: Basic realm=\"Tunnel\", charset=\"UTF-8\"\r\n");
                return;
            }
        }

        var upgrade = headers.Any(h => h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase) &&
                                      h.Value.Split(',').Any(v => v.Trim().Equals("upgrade", StringComparison.OrdinalIgnoreCase)))
                      && !string.IsNullOrEmpty(Get("Upgrade"));

        if (mapping.StripPrefix && mapping.PathPrefix != "/")
        {
            var prefix = mapping.PathPrefix.TrimEnd('/');
            if (path.StartsWith(prefix, StringComparison.Ordinal))
            {
                path = path[prefix.Length..];
                if (!path.StartsWith('/')) path = "/" + path;
            }
        }

        var connectionTokens = headers
            .Where(h => h.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
            .SelectMany(h => h.Value.Split(','))
            .Select(v => v.Trim().ToLowerInvariant())
            .Where(v => v.Length > 0)
            .ToHashSet();

        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(path).Append(query).Append(" HTTP/1.1\r\n");
        foreach (var h in headers)
        {
            var k = h.Key.ToLowerInvariant();
            if (k is "connection" or "keep-alive" or "proxy-connection" or "proxy-authenticate" or "proxy-authorization" or "te" or "trailer" or "forwarded" or "x-forwarded-for" or "x-forwarded-proto" or "x-forwarded-host" or "x-real-ip")
                continue;
            if (connectionTokens.Contains(k) && !(upgrade && k == "upgrade")) continue;
            if (k == "upgrade" && !upgrade) continue;
            if (k == "host")
            {
                sb.Append("Host: ").Append(string.IsNullOrEmpty(mapping.HostOverride) ? hostHeader : mapping.HostOverride).Append("\r\n");
                continue;
            }
            if (k == "authorization" && !string.IsNullOrEmpty(policy.BasicUser)) continue;
            if (mapping.RequestHeaders.Keys.Any(x => x.Equals(h.Key, StringComparison.OrdinalIgnoreCase))) continue;
            sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
        }
        foreach (var h in mapping.RequestHeaders)
            sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");

        sb.Append("X-Forwarded-For: ").Append(ip).Append("\r\n");
        sb.Append("X-Real-IP: ").Append(ip).Append("\r\n");
        sb.Append("X-Forwarded-Proto: ").Append(proto).Append("\r\n");
        sb.Append("X-Forwarded-Host: ").Append(hostHeader).Append("\r\n");
        sb.Append(upgrade ? "Connection: Upgrade\r\n" : "Connection: close\r\n");
        sb.Append("\r\n");

        var rewritten = Encoding.Latin1.GetBytes(sb.ToString());
        var initial = new byte[rewritten.Length + raw.Length - headerEnd];
        rewritten.CopyTo(initial, 0);
        Array.Copy(raw, headerEnd, initial, rewritten.Length, raw.Length - headerEnd);

        await Forward(stream, mapping, ip, port, initial, ct, http: true);
    }

    private static async Task HttpError(Stream s, int code, string message, string extra = "")
    {
        try
        {
            var body = Encoding.UTF8.GetBytes($"<!doctype html><html><meta charset=\"utf-8\"><title>{code}</title><body><h1>{code}</h1><p>{WebUtility.HtmlEncode(message)}</p></body></html>");
            var reason = code switch
            {
                400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found",
                405 => "Method Not Allowed", 421 => "Misdirected Request", 429 => "Too Many Requests",
                431 => "Request Header Fields Too Large", 502 => "Bad Gateway", 503 => "Service Unavailable",
                _ => "Error"
            };
            var head = Encoding.ASCII.GetBytes($"HTTP/1.1 {code} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n{extra}\r\n");
            await s.WriteAsync(head);
            await s.WriteAsync(body);
            await s.FlushAsync();
        }
        catch { }
    }

    private MappingStats Stat(string id) => Stats.GetOrAdd(id, _ => new MappingStats());

    private void Reject(Mapping m, string reason)
    {
        var s = Stat(m.Id);
        Interlocked.Increment(ref s.Rejected);
        s.LastError = reason;
    }

    private (ActiveConnection? Connection, string? Error, int Code) Admit(Mapping m, string ip)
    {
        var cfg = Consensus.State.Config;
        var s = cfg.Settings;
        string? error = null;
        var code = 403;
        if (!Consensus.Available) { error = "远端集群暂时不可用"; code = 503; }
        else if (s.Maintenance) { error = s.MaintenanceMessage; code = 503; }
        else if (s.GlobalDenyIps.Any(r => Net.MatchIp(r, ip))) error = "来源 IP 已被全局策略拒绝";
        else if (s.GlobalAllowIps.Count > 0 && !s.GlobalAllowIps.Any(r => Net.MatchIp(r, ip))) error = "来源 IP 不在全局允许名单";
        else error = m.Policy.Check(ip);

        lock (_admission)
        {
            if (error == null)
            {
                var p = m.Policy;
                if (Connections.Count >= s.MaxConnections) { error = "远端连接数已达上限"; code = 503; }
                else if (p.MaxConnections > 0 && Connections.Values.Count(c => c.MappingId == m.Id) >= p.MaxConnections)
                { error = "映射并发连接数已达上限"; code = 503; }
                else if (p.MaxPerIp > 0 && Connections.Values.Count(c => c.MappingId == m.Id && c.ClientIp == ip) >= p.MaxPerIp)
                { error = "单个 IP 的并发连接数已达上限"; code = 429; }
                else if (p.ConnectionsPerMinute > 0)
                {
                    var queue = _connectionRates.GetOrAdd(m.Id + "|" + ip, _ => new Queue<long>());
                    lock (queue)
                    {
                        var now = Environment.TickCount64;
                        while (queue.Count > 0 && now - queue.Peek() > 60000) queue.Dequeue();
                        if (queue.Count >= p.ConnectionsPerMinute) { error = "访问频率超过限制"; code = 429; }
                        else queue.Enqueue(now);
                    }
                }
            }
            if (error == null)
            {
                var c = new ActiveConnection { MappingId = m.Id, MappingName = m.Name, ClientIp = ip, Protocol = m.Type };
                Connections[c.Id] = c;
                var st = Stat(m.Id);
                Interlocked.Increment(ref st.Connections);
                Interlocked.Increment(ref st.Active);
                st.LastActive = DateTimeOffset.Now;
                return (c, null, 0);
            }
        }
        Reject(m, error);
        return (null, error, code);
    }

    private void Finish(ActiveConnection c)
    {
        if (Connections.TryRemove(c.Id, out _))
        {
            Interlocked.Decrement(ref Stat(c.MappingId).Active);
        }
    }

    private List<LocalConnection> Candidates(Mapping m)
    {
        var all = Locals.Values.Where(l => !l.Mux.IsClosed).ToList();
        bool Healthy(LocalConnection l)
        {
            if (!m.HealthCheck) return true;
            if (!l.Health.Health.TryGetValue(m.Id, out var h) || h.Count == 0) return true;
            return h.Any(x => x);
        }

        IEnumerable<LocalConnection> selected;
        if (!string.IsNullOrEmpty(m.TargetNode))
        {
            var direct = all.Where(l => l.Info.NodeId == m.TargetNode).ToList();
            if (direct.Count > 0) selected = direct;
            else
            {
                // Other local nodes can reach the designated node through peer relay/P2P.
                selected = all.Where(l => !l.Health.Drain);
            }
        }
        else
        {
            selected = all.Where(l => !l.Health.Drain && Healthy(l));
        }

        var list = selected.ToList();
        if (list.Count == 0) return list;
        var maxPriority = list.Max(l => l.Health.Priority);
        list = list.Where(l => l.Health.Priority == maxPriority).OrderBy(l => l.Info.NodeId).ToList();
        var start = (int)((uint)Interlocked.Increment(ref _roundRobin) % (uint)list.Count);
        return list.Skip(start).Concat(list.Take(start)).ToList();
    }

    private async Task<(Stream Stream, string Node)> OpenForwardAsync(Mapping m, string ip, int port, CancellationToken ct)
    {
        var request = new OpenRequest
        {
            Kind = "forward",
            MappingId = m.Id,
            ClientIp = ip,
            ClientPort = port,
            Protocol = m.Type == "udp" ? "udp" : "tcp",
            TargetNode = m.TargetNode
        };
        Exception? last = null;
        foreach (var local in Candidates(m))
        {
            try
            {
                var s = await local.Mux.OpenAsync(request, ct, 12);
                return (s, local.Info.NodeId);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                last = ex;
            }
        }

        // If this remote node has no suitable local connection, try another remote cluster node.
        if (Consensus.Clustered)
        {
            foreach (var peer in Consensus.Transport.Peers.Keys)
            {
                try
                {
                    var link = await GetClusterLinkAsync(peer, ct);
                    var forwarded = J.Clone(request);
                    forwarded.Kind = "cluster-forward";
                    forwarded.Hops = 1;
                    var s = await link.OpenAsync(forwarded, ct, 12);
                    return (s, "remote:" + peer);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    last ??= ex;
                }
            }
        }
        throw last ?? new IOException("没有在线且健康的本地节点");
    }

    private RateLimiter Limiter(string id) => _limiters.GetOrAdd(id, key => new RateLimiter(() =>
        Consensus.State.Config.Mappings.FirstOrDefault(m => m.Id == key)?.Policy.BandwidthKbps ?? 0));

    private async Task Forward(Stream client, Mapping m, string ip, int port, byte[]? initial, CancellationToken ct, bool http = false)
    {
        var admitted = Admit(m, ip);
        if (admitted.Connection == null)
        {
            if (http) await HttpError(client, admitted.Code, admitted.Error ?? "拒绝访问");
            return;
        }
        var active = admitted.Connection;
        var stats = Stat(m.Id);
        Stream? upstream = null;
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, active.Cts.Token);
            try
            {
                var opened = await OpenForwardAsync(m, ip, port, linked.Token);
                upstream = opened.Stream;
                active.LocalNode = opened.Node;
            }
            catch (Exception ex)
            {
                stats.LastError = ex.Message;
                if (http) await HttpError(client, 502, "内网服务不可用：" + ex.Message);
                return;
            }

            if (m.ProxyProtocol && !http)
            {
                var family = ip.Contains(':') ? "TCP6" : "TCP4";
                var destination = family == "TCP6" ? "::" : "0.0.0.0";
                var proxy = Encoding.ASCII.GetBytes($"PROXY {family} {ip} {destination} {port} 0\r\n");
                await upstream.WriteAsync(proxy, linked.Token);
            }
            if (initial is { Length: > 0 })
            {
                await upstream.WriteAsync(initial, linked.Token);
                Interlocked.Add(ref stats.BytesIn, initial.Length);
                Interlocked.Add(ref active.BytesIn, initial.Length);
            }

            var limiter = new CombinedLimiter(Limiter(m.Id), _globalLimiter);
            await LimitedPipe(client, upstream, linked.Token, limiter, m.Policy.IdleTimeoutSeconds, (n, forward) =>
            {
                if (forward)
                {
                    Interlocked.Add(ref stats.BytesIn, n);
                    Interlocked.Add(ref active.BytesIn, n);
                }
                else
                {
                    Interlocked.Add(ref stats.BytesOut, n);
                    Interlocked.Add(ref active.BytesOut, n);
                }
            });
        }
        finally
        {
            upstream?.Dispose();
            Finish(active);
        }
    }

    private sealed class CombinedLimiter(RateLimiter a, RateLimiter b)
    {
        public async Task Wait(int n, CancellationToken ct)
        {
            await a.WaitAsync(n, ct);
            await b.WaitAsync(n, ct);
        }
    }

    private static async Task LimitedPipe(Stream a, Stream b, CancellationToken ct, CombinedLimiter limiter, int idle, Action<int, bool> count)
    {
        // Apply the mapping limiter through Pipe; global limiting is applied by wrapping the client stream.
        await Pipe.RunAsync(new LimitedStream(a, limiter), b, ct, count, null, idle);
    }

    private sealed class LimitedStream(Stream inner, CombinedLimiter limiter) : Stream, IHalfClose
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = await inner.ReadAsync(buffer, cancellationToken);
            if (n > 0) await limiter.Wait(n, cancellationToken);
            return n;
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await limiter.Wait(buffer.Length, cancellationToken);
            await inner.WriteAsync(buffer, cancellationToken);
        }
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override void Flush() => inner.Flush();
        public Task CompleteWriteAsync()
        {
            if (inner is IHalfClose h) return h.CompleteWriteAsync();
            if (inner is SslStream ssl) return ssl.ShutdownAsync();
            if (inner is NetworkStream ns)
            {
                try { ns.Socket.Shutdown(SocketShutdown.Send); } catch { }
            }
            return Task.CompletedTask;
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
        public override bool CanRead => inner.CanRead;
        public override bool CanWrite => inner.CanWrite;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class UdpSession
    {
        public required string Key;
        public required IPEndPoint Client;
        public required ActiveConnection Active;
        public TaskCompletionSource<Stream> Stream = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public System.Threading.Channels.Channel<byte[]> Queue =
            System.Threading.Channels.Channel.CreateBounded<byte[]>(new System.Threading.Channels.BoundedChannelOptions(128)
            {
                FullMode = System.Threading.Channels.BoundedChannelFullMode.DropOldest
            });
        public long Last = Environment.TickCount64;
    }

    private async Task UdpLoop(ListenerHandle h, string mappingId)
    {
        var sessions = new ConcurrentDictionary<string, UdpSession>();
        var udp = h.Udp!;
        try
        {
            while (!h.Cts.IsCancellationRequested)
            {
                var r = await udp.ReceiveAsync(h.Cts.Token);
                var m = Consensus.State.Config.Mappings.FirstOrDefault(x => x.Id == mappingId && x.Enabled);
                if (m == null) continue;
                var from = UdpPackets.Normalize(r.RemoteEndPoint);
                var key = from.ToString();
                var ip = Net.NormalizeIp(from.Address.ToString());

                if (!sessions.TryGetValue(key, out var session))
                {
                    var admitted = Admit(m, ip);
                    if (admitted.Connection == null) continue;
                    session = new UdpSession { Key = key, Client = from, Active = admitted.Connection };
                    sessions[key] = session;
                    var created = session;
                    _ = Task.Run(() => RunUdpSession(h, sessions, created, m));
                }
                else
                {
                    var s = Consensus.State.Config.Settings;
                    if (s.Maintenance || !Consensus.Available || m.Policy.Check(ip) != null ||
                        s.GlobalDenyIps.Any(x => Net.MatchIp(x, ip)) ||
                        (s.GlobalAllowIps.Count > 0 && !s.GlobalAllowIps.Any(x => Net.MatchIp(x, ip))))
                        continue;
                }
                Interlocked.Exchange(ref session.Last, Environment.TickCount64);
                session.Queue.Writer.TryWrite(r.Buffer);
            }
        }
        catch { }
        finally
        {
            foreach (var s in sessions.Values)
                try { s.Active.Cts.Cancel(); } catch { }
        }
    }

    private async Task RunUdpSession(ListenerHandle h, ConcurrentDictionary<string, UdpSession> sessions, UdpSession session, Mapping m)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(h.Cts.Token, session.Active.Cts.Token, _cts.Token);
        Stream? stream = null;
        var stats = Stat(m.Id);
        try
        {
            var ip = Net.NormalizeIp(session.Client.Address.ToString());
            var opened = await OpenForwardAsync(m, ip, session.Client.Port, cts.Token);
            stream = opened.Stream;
            session.Active.LocalNode = opened.Node;
            var current = stream;

            var send = Task.Run(async () =>
            {
                await foreach (var packet in session.Queue.Reader.ReadAllAsync(cts.Token))
                {
                    await Limiter(m.Id).WaitAsync(packet.Length, cts.Token);
                    await _globalLimiter.WaitAsync(packet.Length, cts.Token);
                    await Datagrams.WriteAsync(current, packet, cts.Token);
                    Interlocked.Add(ref stats.BytesIn, packet.Length);
                    Interlocked.Add(ref session.Active.BytesIn, packet.Length);
                }
            });
            var receive = Task.Run(async () =>
            {
                while (!cts.IsCancellationRequested)
                {
                    var packet = await Datagrams.ReadAsync(current, cts.Token);
                    if (packet == null) break;
                    await Limiter(m.Id).WaitAsync(packet.Length, cts.Token);
                    await _globalLimiter.WaitAsync(packet.Length, cts.Token);
                    await h.Udp!.SendAsync(packet, session.Client, cts.Token);
                    Interlocked.Exchange(ref session.Last, Environment.TickCount64);
                    Interlocked.Add(ref stats.BytesOut, packet.Length);
                    Interlocked.Add(ref session.Active.BytesOut, packet.Length);
                }
            });
            var monitor = Task.Run(async () =>
            {
                while (!cts.IsCancellationRequested)
                {
                    await Task.Delay(1000, cts.Token);
                    if (Environment.TickCount64 - Interlocked.Read(ref session.Last) > m.UdpTimeoutSeconds * 1000L) break;
                }
            });
            await Task.WhenAny(send, receive, monitor);
        }
        catch (Exception ex)
        {
            stats.LastError = ex.Message;
        }
        finally
        {
            cts.Cancel();
            stream?.Dispose();
            sessions.TryRemove(new KeyValuePair<string, UdpSession>(session.Key, session));
            Finish(session.Active);
        }
    }
}

/// <summary>
/// Extracts the SNI host name from a TLS ClientHello without terminating TLS.
/// </summary>
public static class TlsParser
{
    public static string? GetSni(byte[] data)
    {
        try
        {
            using var hs = new MemoryStream();
            var pos = 0;
            while (pos + 5 <= data.Length)
            {
                var len = (data[pos + 3] << 8) | data[pos + 4];
                hs.Write(data, pos + 5, len);
                pos += 5 + len;
            }
            var b = hs.ToArray();
            if (b.Length < 4 || b[0] != 1) return null;
            var p = 4 + 2 + 32;
            p += 1 + b[p]; // session id
            p += 2 + ((b[p] << 8) | b[p + 1]); // cipher suites
            p += 1 + b[p]; // compression
            if (p + 2 > b.Length) return null;
            var extEnd = p + 2 + ((b[p] << 8) | b[p + 1]);
            p += 2;
            while (p + 4 <= extEnd && p + 4 <= b.Length)
            {
                var type = (b[p] << 8) | b[p + 1];
                var len = (b[p + 2] << 8) | b[p + 3];
                p += 4;
                if (type == 0)
                {
                    var q = p + 2;
                    var end = p + len;
                    while (q + 3 <= end)
                    {
                        var nameType = b[q];
                        var nameLen = (b[q + 1] << 8) | b[q + 2];
                        q += 3;
                        if (nameType == 0) return Encoding.ASCII.GetString(b, q, nameLen).ToLowerInvariant();
                        q += nameLen;
                    }
                }
                p += len;
            }
        }
        catch { }
        return null;
    }
}
