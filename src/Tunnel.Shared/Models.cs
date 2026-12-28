using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tunnel.Shared;

public sealed class Backend
{
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 8080;
    public int Weight { get; set; } = 1;
}

/// <summary>
/// Per-mapping access rules checked on the remote before a connection is forwarded.
/// </summary>
public sealed class Policy
{
    public List<string> AllowIps { get; set; } = [];
    public List<string> DenyIps { get; set; } = [];
    public int MaxConnections { get; set; }
    public int MaxPerIp { get; set; }
    public int BandwidthKbps { get; set; }
    public int ConnectionsPerMinute { get; set; }
    public int IdleTimeoutSeconds { get; set; } = 300;
    public DateTimeOffset? ExpiresAt { get; set; }
    public bool ScheduleEnabled { get; set; }
    public string StartTime { get; set; } = "08:00";
    public string EndTime { get; set; } = "20:00";
    public List<int> Days { get; set; } = [0, 1, 2, 3, 4, 5, 6];
    public int UtcOffsetMinutes { get; set; } = 480;
    public string BasicUser { get; set; } = "";
    public string BasicPassword { get; set; } = "";
    public List<string> AllowedMethods { get; set; } = [];
    public List<string> DeniedPaths { get; set; } = [];

    public string? Check(string ip, DateTimeOffset? time = null)
    {
        var now = time ?? DateTimeOffset.UtcNow;
        if (ExpiresAt.HasValue && now >= ExpiresAt.Value) return "映射已过期";
        if (DenyIps.Any(r => Net.MatchIp(r, ip))) return "来源 IP 已被拒绝";
        if (AllowIps.Count > 0 && !AllowIps.Any(r => Net.MatchIp(r, ip))) return "来源 IP 不在允许名单";
        if (ScheduleEnabled)
        {
            var local = now.ToOffset(TimeSpan.FromMinutes(UtcOffsetMinutes));
            var t = TimeOnly.FromDateTime(local.DateTime);
            var start = TimeOnly.ParseExact(StartTime, "HH:mm", CultureInfo.InvariantCulture);
            var end = TimeOnly.ParseExact(EndTime, "HH:mm", CultureInfo.InvariantCulture);
            var day = (int)local.DayOfWeek;
            if (start <= end)
            {
                if (!Days.Contains(day) || t < start || t > end) return "不在允许访问的时间段";
            }
            else
            {
                // Overnight window belongs to the day on which it started.
                var previous = (day + 6) % 7;
                var ok = (t >= start && Days.Contains(day)) || (t <= end && Days.Contains(previous));
                if (!ok) return "不在允许访问的时间段";
            }
        }
        return null;
    }

    public void Validate()
    {
        AllowIps ??= []; DenyIps ??= []; Days ??= []; AllowedMethods ??= []; DeniedPaths ??= [];
        foreach (var r in AllowIps.Concat(DenyIps))
            if (!Net.ValidRule(r)) throw new ArgumentException($"无效的 IP 或网段：{r}");
        if (MaxConnections < 0 || MaxPerIp < 0 || BandwidthKbps < 0 || ConnectionsPerMinute < 0 || IdleTimeoutSeconds < 0)
            throw new ArgumentException("限制数值不能为负数");
        if (UtcOffsetMinutes is < -840 or > 840) throw new ArgumentException("时区偏移无效");
        if (Days.Any(d => d < 0 || d > 6)) throw new ArgumentException("星期无效");
        if (!TimeOnly.TryParseExact(StartTime, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ||
            !TimeOnly.TryParseExact(EndTime, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new ArgumentException("时间格式应为 HH:mm");
        if (string.IsNullOrEmpty(BasicUser) != string.IsNullOrEmpty(BasicPassword))
            throw new ArgumentException("网站访问用户名和密码需要同时填写");
        if (BasicUser.Contains(':')) throw new ArgumentException("网站访问用户名不能包含冒号");
        AllowedMethods = AllowedMethods.Select(x => x.Trim().ToUpperInvariant()).Where(x => x.Length > 0).Distinct().ToList();
    }
}

/// <summary>
/// A public entry on the remote (website, HTTPS passthrough, TCP or UDP) forwarded to backends reachable from a local node.
/// </summary>
public sealed class Mapping
{
    public string Id { get; set; } = C.Id(8);
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string Type { get; set; } = "http"; // http, https, tcp, udp
    public List<string> Domains { get; set; } = [];
    public string PathPrefix { get; set; } = "/";
    public bool StripPrefix { get; set; }
    public int PublicPort { get; set; }
    public List<Backend> Backends { get; set; } = [new Backend()];
    public string Balance { get; set; } = "roundrobin"; // roundrobin, failover, iphash
    public string TargetNode { get; set; } = "";
    public string HostOverride { get; set; } = "";
    public bool ForceHttps { get; set; }
    public string CertificateId { get; set; } = "";
    public bool ProxyProtocol { get; set; }
    public bool HealthCheck { get; set; } = true;
    public string HealthPath { get; set; } = "";
    public int UdpTimeoutSeconds { get; set; } = 60;
    public Dictionary<string, string> RequestHeaders { get; set; } = new();
    public Policy Policy { get; set; } = new();
    public string Note { get; set; } = "";
}

public sealed class CertificateInfo
{
    public string Id { get; set; } = C.Id(8);
    public string Name { get; set; } = "";
    public string CertificatePem { get; set; } = "";
    public string PrivateKeyPem { get; set; } = "";

    public X509Certificate2 Load()
    {
        using var pem = X509Certificate2.CreateFromPem(CertificatePem, PrivateKeyPem);
        return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
    }
}

/// <summary>
/// Remote-wide behaviour edited in the local console and replicated to every remote node.
/// </summary>
public sealed class RemoteSettings
{
    public string Name { get; set; } = "公网节点";
    public bool ShowSystemInfo { get; set; }
    public string SystemInfoPasswordHash { get; set; } = "";
    public List<string> SystemInfoAllowIps { get; set; } = [];
    public bool EnableRelay { get; set; } = true;
    public bool EnableP2P { get; set; } = true;
    public bool Maintenance { get; set; }
    public string MaintenanceMessage { get; set; } = "系统维护中，请稍后重试";
    public int MinPort { get; set; } = 1024;
    public int MaxPort { get; set; } = 65535;
    public int MaxConnections { get; set; } = 2000;
    public int BandwidthKbps { get; set; }
    public List<string> GlobalAllowIps { get; set; } = [];
    public List<string> GlobalDenyIps { get; set; } = [];
    public List<string> TrustedProxies { get; set; } = [];
    public int HeartbeatSeconds { get; set; } = 10;
    public string WebhookUrl { get; set; } = "";
}

/// <summary>
/// Everything the local cluster publishes to one remote device; the remote stores it through consensus.
/// </summary>
public sealed class RemoteConfig
{
    public RemoteSettings Settings { get; set; } = new();
    public List<Mapping> Mappings { get; set; } = [];
    public List<CertificateInfo> Certificates { get; set; } = [];
    public long Revision { get; set; }
}

/// <summary>
/// How to reach one remote node: control URL plus the UDP address used for P2P discovery.
/// </summary>
public sealed class EndpointInfo
{
    public string NodeId { get; set; } = "";
    public string Url { get; set; } = "";
    public string UdpHost { get; set; } = "";
    public int UdpPort { get; set; }
}

/// <summary>
/// Pairing payload shown by an unbound remote ("加密请求信息"); holding it is enough to bind the remote.
/// </summary>
public sealed class Ticket
{
    public int Protocol { get; set; } = C.Protocol;
    public string DeviceId { get; set; } = "";
    public string Name { get; set; } = "";
    public string IdentityKey { get; set; } = "";
    public string PairingToken { get; set; } = "";
    public List<EndpointInfo> Endpoints { get; set; } = [];
    public DateTimeOffset ExpiresAt { get; set; }

    private static readonly byte[] Key = SHA256.HashData("neiwang-tunnel-ticket-v2"u8);

    public string Encrypt() => "NWT2." + C.SealText(Key, this);

    public static Ticket Decrypt(string text)
    {
        try
        {
            text = text.Trim();
            if (!text.StartsWith("NWT2.")) throw new ArgumentException();
            return C.OpenText<Ticket>(Key, text[5..]);
        }
        catch
        {
            throw new ArgumentException("无法解析加密请求信息，请从远端重新复制完整内容");
        }
    }
}

/// <summary>
/// A service published by one local node for cross-network private access.
/// </summary>
public sealed class PrivateService
{
    public string Id { get; set; } = C.Id(8);
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string NodeId { get; set; } = "";
    public string Protocol { get; set; } = "tcp";
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; }
    public List<string> AllowedNodes { get; set; } = [];
}

/// <summary>
/// A listener on a local node that tunnels to a <see cref="PrivateService"/> on another local node.
/// </summary>
public sealed class Visitor
{
    public string Id { get; set; } = C.Id(8);
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string NodeId { get; set; } = ""; // node where listener runs
    public string ServiceId { get; set; } = "";
    public string ListenAddress { get; set; } = "127.0.0.1";
    public int ListenPort { get; set; }
    public string Mode { get; set; } = "auto"; // auto, relay
    public List<string> AllowIps { get; set; } = [];
}

/// <summary>
/// Header of a multiplexed stream describing what the stream carries; see docs/架构.md for the kinds.
/// </summary>
public sealed class OpenRequest
{
    public string Kind { get; set; } = "forward"; // forward, peer, private
    public string MappingId { get; set; } = "";
    public string ServiceId { get; set; } = "";
    public string ClientIp { get; set; } = "";
    public int ClientPort { get; set; }
    public string Protocol { get; set; } = "tcp";
    public string TargetNode { get; set; } = "";
    public string SourceNode { get; set; } = "";
    public string SessionId { get; set; } = "";
    public int Hops { get; set; }
}

/// <summary>
/// Load and backend health a local node reports to the remote for node selection.
/// </summary>
public sealed class NodeHealth
{
    public string NodeId { get; set; } = "";
    public string Name { get; set; } = "";
    public int Priority { get; set; }
    public bool Drain { get; set; }
    public Dictionary<string, List<bool>> Health { get; set; } = new();
    public int Active { get; set; }
}

/// <summary>
/// Shared validation so the console and the remote reject the same configurations.
/// </summary>
public static class Validate
{
    public static string NormalizeDomain(string d)
    {
        d = d.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length == 0) return d;
        try
        {
            var idn = new IdnMapping();
            if (d.StartsWith("*.")) return "*." + idn.GetAscii(d[2..]);
            return idn.GetAscii(d);
        }
        catch { throw new ArgumentException($"无效域名：{d}"); }
    }

    public static bool DomainMatch(string pattern, string host)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        if (pattern == host) return true;
        if (pattern.StartsWith("*."))
        {
            var suffix = pattern[1..];
            return host.EndsWith(suffix, StringComparison.Ordinal) && host.Length > suffix.Length;
        }
        return false;
    }

    public static bool PathMatch(string prefix, string path)
    {
        if (string.IsNullOrEmpty(prefix) || prefix == "/") return true;
        prefix = prefix.TrimEnd('/');
        return path.Equals(prefix, StringComparison.Ordinal) ||
               path.StartsWith(prefix + "/", StringComparison.Ordinal);
    }

    public static bool IsWeb(Mapping m) => m.Type is "http" or "https";

    public static Mapping? FindWeb(IEnumerable<Mapping> mappings, string type, int port, string host, string path)
    {
        Mapping? best = null;
        var bestScore = -1;
        foreach (var m in mappings)
        {
            if (!m.Enabled || m.Type != type || m.PublicPort != port) continue;
            foreach (var d in m.Domains)
            {
                if (!DomainMatch(d, host)) continue;
                if (type == "http" && !PathMatch(m.PathPrefix, path)) continue;
                var score = (d.StartsWith("*.") ? d.Length : 10000 + d.Length) * 1000 + (type == "http" ? Math.Min(999, m.PathPrefix.Length) : 0);
                if (score > bestScore) { best = m; bestScore = score; }
            }
        }
        return best;
    }

    public static void Config(RemoteConfig cfg, IEnumerable<int>? reservedTcp = null, IEnumerable<int>? reservedUdp = null)
    {
        var s = cfg.Settings ?? throw new ArgumentException("缺少远端设置");
        cfg.Mappings ??= [];
        cfg.Certificates ??= [];
        s.SystemInfoAllowIps ??= []; s.GlobalAllowIps ??= []; s.GlobalDenyIps ??= []; s.TrustedProxies ??= [];
        foreach (var r in s.SystemInfoAllowIps.Concat(s.GlobalAllowIps).Concat(s.GlobalDenyIps).Concat(s.TrustedProxies))
            if (!Net.ValidRule(r)) throw new ArgumentException($"无效的 IP 或网段：{r}");
        if (s.MinPort < 1 || s.MaxPort > 65535 || s.MinPort > s.MaxPort) throw new ArgumentException("允许端口范围无效");
        if (s.MaxConnections < 1 || s.MaxConnections > 100000) throw new ArgumentException("最大连接数应在 1 到 100000 之间");
        if (s.BandwidthKbps < 0) throw new ArgumentException("带宽限制不能为负数");
        if (s.HeartbeatSeconds is < 2 or > 120) throw new ArgumentException("心跳间隔应在 2 到 120 秒之间");
        if (s.ShowSystemInfo && string.IsNullOrEmpty(s.SystemInfoPasswordHash)) throw new ArgumentException("开启系统信息前必须设置授权密码");
        if (!string.IsNullOrWhiteSpace(s.WebhookUrl) &&
            (!Uri.TryCreate(s.WebhookUrl, UriKind.Absolute, out var wh) || (wh.Scheme != "http" && wh.Scheme != "https")))
            throw new ArgumentException("告警 Webhook 必须是 HTTP 或 HTTPS 地址");

        var reserved = new HashSet<int>(reservedTcp ?? []);

        var certIds = new HashSet<string>();
        foreach (var c in cfg.Certificates)
        {
            if (string.IsNullOrWhiteSpace(c.Id) || !certIds.Add(c.Id)) throw new ArgumentException("证书编号重复或为空");
            try { using var cert = c.Load(); }
            catch (Exception ex) { throw new ArgumentException($"证书 {c.Name} 无效：{ex.Message}"); }
        }

        var ids = new HashSet<string>();
        var tcp = new Dictionary<int, string>();
        var udp = new Dictionary<int, string>();
        foreach (var p in reservedUdp ?? []) udp.TryAdd(p, "P2P 地址发现");
        var webPorts = new HashSet<int>();
        var routes = new HashSet<string>();
        var terminated = new HashSet<string>();
        var passthrough = new HashSet<string>();
        foreach (var p in reserved) tcp.TryAdd(p, "系统端口");

        foreach (var m in cfg.Mappings)
        {
            if (string.IsNullOrWhiteSpace(m.Id) || !ids.Add(m.Id)) throw new ArgumentException("映射编号重复或为空");
            if (string.IsNullOrWhiteSpace(m.Name)) m.Name = m.Id;
            if (m.Type is not ("http" or "https" or "tcp" or "udp")) throw new ArgumentException($"不支持的映射类型：{m.Type}");
            m.Domains = (m.Domains ?? []).Select(NormalizeDomain).Where(x => x.Length > 0).Distinct().ToList();
            m.Backends ??= [];
            m.Policy ??= new();
            m.RequestHeaders ??= new();
            m.Policy.Validate();
            if (m.Backends.Count == 0) throw new ArgumentException($"{m.Name} 至少需要一个内网目标");
            foreach (var b in m.Backends)
            {
                b.Host = (b.Host ?? "").Trim().Trim('[', ']');
                if (b.Host.Length == 0 || Uri.CheckHostName(b.Host) == UriHostNameType.Unknown)
                    throw new ArgumentException($"{m.Name} 的内网地址无效");
                if (b.Port is < 1 or > 65535) throw new ArgumentException($"{m.Name} 的内网端口无效");
                if (b.Weight is < 1 or > 100) throw new ArgumentException("权重应在 1 到 100 之间");
            }
            if (m.Balance is not ("roundrobin" or "failover" or "iphash")) throw new ArgumentException("负载均衡方式无效");
            if (string.IsNullOrWhiteSpace(m.PathPrefix)) m.PathPrefix = "/";
            if (!m.PathPrefix.StartsWith('/') || m.PathPrefix.Contains('?') || m.PathPrefix.Any(char.IsWhiteSpace))
                throw new ArgumentException($"{m.Name} 的路径前缀必须以 / 开头");
            if (m.UdpTimeoutSeconds is < 5 or > 3600) throw new ArgumentException("UDP 超时时间应在 5 到 3600 秒之间");
            foreach (var h in m.RequestHeaders)
            {
                if (h.Key.Length == 0 || h.Key.Any(ch => !IsToken(ch)) || h.Value.Contains('\r') || h.Value.Contains('\n'))
                    throw new ArgumentException("自定义请求头无效");
                if (new[] { "host", "content-length", "transfer-encoding", "connection", "upgrade" }.Contains(h.Key.ToLowerInvariant()))
                    throw new ArgumentException($"不能自定义请求头 {h.Key}");
            }
            if (m.HostOverride.Any(ch => char.IsWhiteSpace(ch) || ch == '\r' || ch == '\n'))
                throw new ArgumentException("转发 Host 无效");
            if (!string.IsNullOrEmpty(m.CertificateId))
            {
                if (m.Type != "http") throw new ArgumentException("远端 HTTPS 证书只能用于 HTTP 网站映射");
                if (!certIds.Contains(m.CertificateId)) throw new ArgumentException($"{m.Name} 引用的证书不存在");
            }
            if (m.ForceHttps && (m.Type != "http" || string.IsNullOrEmpty(m.CertificateId)))
                throw new ArgumentException($"{m.Name} 强制 HTTPS 需要选择证书");

            if (IsWeb(m))
            {
                if (m.Domains.Count == 0) throw new ArgumentException($"{m.Name} 至少需要一个域名");
                foreach (var d in m.Domains)
                {
                    var check = d.StartsWith("*.") ? d[2..] : d;
                    if (check.Length == 0 || check.Contains('*') || Uri.CheckHostName(check) == UriHostNameType.Unknown)
                        throw new ArgumentException($"无效域名：{d}");
                }
            }

            if (m.PublicPort < 1 || m.PublicPort > 65535) throw new ArgumentException($"{m.Name} 的公网端口无效");
            if (!m.Enabled) continue;
            if (m.PublicPort < s.MinPort || m.PublicPort > s.MaxPort)
                throw new ArgumentException($"{m.Name} 的公网端口不在允许范围 {s.MinPort}-{s.MaxPort}");

            if (IsWeb(m))
            {
                // HTTP and HTTPS mappings share a TCP port and are routed by Host / SNI.
                if (!webPorts.Contains(m.PublicPort) && tcp.TryGetValue(m.PublicPort, out var tcpOwner))
                    throw new ArgumentException($"公网端口 {m.PublicPort}/TCP 冲突：{tcpOwner}");
                webPorts.Add(m.PublicPort);
                tcp[m.PublicPort] = "网站映射";
                foreach (var d in m.Domains)
                {
                    var key = m.PublicPort + "|" + m.Type + "|" + d + "|" + (m.Type == "http" ? (m.PathPrefix == "/" ? "/" : m.PathPrefix.TrimEnd('/')) : "");
                    if (!routes.Add(key)) throw new ArgumentException($"域名或路径冲突：{d}:{m.PublicPort}{(m.Type == "http" ? m.PathPrefix : "")}");
                    var tls = m.PublicPort + "|" + d;
                    if (m.Type == "https") passthrough.Add(tls);
                    else if (!string.IsNullOrEmpty(m.CertificateId)) terminated.Add(tls);
                    if (passthrough.Contains(tls) && terminated.Contains(tls))
                        throw new ArgumentException($"域名 {d} 在端口 {m.PublicPort} 上同时配置了 HTTPS 透传和远端证书");
                }
            }
            else
            {
                var dict = m.Type == "tcp" ? tcp : udp;
                if (dict.TryGetValue(m.PublicPort, out var owner))
                    throw new ArgumentException($"公网端口 {m.PublicPort}/{m.Type.ToUpperInvariant()} 冲突：{owner}");
                dict[m.PublicPort] = m.Name;
            }
        }
    }

    private static bool IsToken(char c) => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c);
}
