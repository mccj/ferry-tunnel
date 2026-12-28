using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Tunnel.Shared;

public static class J
{
    public static readonly JsonSerializerOptions Opt = new(JsonSerializerDefaults.Web)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Converters = { new SafeJsonElementConverter() }
    };

    private sealed class SafeJsonElementConverter : JsonConverter<JsonElement>
    {
        public override JsonElement Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            using var doc = JsonDocument.ParseValue(ref reader);
            return doc.RootElement.Clone();
        }

        public override void Write(Utf8JsonWriter writer, JsonElement value, JsonSerializerOptions options)
        {
            if (value.ValueKind == JsonValueKind.Undefined) writer.WriteNullValue();
            else value.WriteTo(writer);
        }
    }
    public static string S<T>(T v) => JsonSerializer.Serialize(v, Opt);
    public static T D<T>(string s) => JsonSerializer.Deserialize<T>(s, Opt) ?? throw new InvalidDataException("JSON 内容为空");
    public static T Clone<T>(T v) => D<T>(S(v));
    public static T As<T>(this JsonElement e) => e.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null
        ? default! : e.Deserialize<T>(Opt)!;
    public static JsonElement E<T>(T v) => JsonSerializer.SerializeToElement(v, Opt);
}

/// <summary>
/// Crypto and identifier helpers shared by both sides.
/// </summary>
public static class C
{
    public const int Protocol = 2;
    public static readonly string Version = NormalizeVersion(
        typeof(C).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);

    public static string NormalizeVersion(string? version)
    {
        var v = (version ?? "").Trim();
        var plus = v.IndexOf('+');
        return plus >= 0 ? v[..plus] : v;
    }

    public static string Id(int bytes = 12) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();

    public static byte[] Key(string secret, string purpose) =>
        HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(purpose));

    public static string Mac(string secret, string text) =>
        Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(text)));

    public static bool Eq(string? a, string? b)
    {
        if (a == null || b == null) return false;
        return CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(a)),
            SHA256.HashData(Encoding.UTF8.GetBytes(b)));
    }

    public static byte[] Seal(byte[] key, ReadOnlySpan<byte> plain, ReadOnlySpan<byte> aad = default)
    {
        var output = new byte[12 + plain.Length + 16];
        RandomNumberGenerator.Fill(output.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(output.AsSpan(0, 12), plain, output.AsSpan(12, plain.Length), output.AsSpan(12 + plain.Length, 16), aad);
        return output;
    }

    public static byte[] Open(byte[] key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> aad = default)
    {
        if (data.Length < 28) throw new CryptographicException("密文无效");
        var plain = new byte[data.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(data[..12], data.Slice(12, plain.Length), data[^16..], plain, aad);
        return plain;
    }

    public static string SealText<T>(byte[] key, T value) => Convert.ToBase64String(Seal(key, JsonSerializer.SerializeToUtf8Bytes(value, J.Opt)));
    public static T OpenText<T>(byte[] key, string value) =>
        JsonSerializer.Deserialize<T>(Open(key, Convert.FromBase64String(value.Trim())), J.Opt) ?? throw new InvalidDataException("内容为空");

    public static byte[] PasswordKey(string password) =>
        Rfc2898DeriveBytes.Pbkdf2(password.Trim(), Encoding.UTF8.GetBytes("neiwang-tunnel-ticket-v2"), 100_000, HashAlgorithmName.SHA256, 32);

    public static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
        return Convert.ToBase64String(salt) + ":" + Convert.ToBase64String(hash);
    }

    public static bool VerifyPassword(string password, string? stored)
    {
        if (string.IsNullOrEmpty(stored)) return false;
        try
        {
            var p = stored.Split(':');
            var salt = Convert.FromBase64String(p[0]);
            var expected = Convert.FromBase64String(p[1]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch { return false; }
    }

    public static string Code()
    {
        const string a = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        return string.Create(12, 0, (span, _) =>
        {
            for (var i = 0; i < span.Length; i++) span[i] = a[RandomNumberGenerator.GetInt32(a.Length)];
        });
    }
}

/// <summary>
/// JSON state files written atomically through a temporary file.
/// </summary>
public static class Store
{
    private static readonly ConcurrentDictionary<string, object> Locks = new();

    public static T Load<T>(string path) where T : new()
    {
        if (!File.Exists(path)) return new T();
        return J.D<T>(File.ReadAllText(path));
    }

    public static void Save<T>(string path, T value)
    {
        var full = Path.GetFullPath(path);
        lock (Locks.GetOrAdd(full, _ => new object()))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            var tmp = full + ".tmp";
            File.WriteAllText(tmp, J.S(value));
            if (!OperatingSystem.IsWindows())
            {
                try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { }
            }
            File.Move(tmp, full, true);
        }
    }
}

public sealed class LogEntry
{
    public DateTimeOffset Time { get; set; } = DateTimeOffset.Now;
    public string Level { get; set; } = "info";
    public string Category { get; set; } = "";
    public string Message { get; set; } = "";
}

/// <summary>
/// In-memory recent events plus daily log files; warnings also trigger the webhook alert.
/// </summary>
public sealed class EventLog
{
    private readonly ConcurrentQueue<LogEntry> _entries = new();
    private readonly object _lock = new();
    private string? _dir;
    public Func<LogEntry, Task>? OnAlert { get; set; }

    public void Init(string dir)
    {
        _dir = Path.Combine(dir, "logs");
        Directory.CreateDirectory(_dir);
    }

    public void Info(string category, string message) => Add("info", category, message);
    public void Warn(string category, string message) => Add("warn", category, message);
    public void Audit(string message) => Add("audit", "审计", message);

    private void Add(string level, string category, string message)
    {
        var e = new LogEntry { Level = level, Category = category, Message = message };
        _entries.Enqueue(e);
        while (_entries.Count > 1000) _entries.TryDequeue(out _);
        if (_dir != null)
        {
            lock (_lock)
            {
                try
                {
                    var file = Path.Combine(_dir, DateTime.Now.ToString("yyyy-MM-dd") + ".log");
                    File.AppendAllText(file, J.S(e) + Environment.NewLine);
                }
                catch { }
            }
        }
        if (level == "warn" && OnAlert != null)
        {
            _ = Task.Run(async () => { try { await OnAlert(e); } catch { } });
        }
    }

    public List<LogEntry> Recent(int count = 200) => _entries.Reverse().Take(count).ToList();

    public void Cleanup()
    {
        if (_dir == null) return;
        try
        {
            foreach (var f in Directory.GetFiles(_dir, "*.log"))
                if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-14)) File.Delete(f);
        }
        catch { }
    }
}

public static class Net
{
    public static string NormalizeIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return "";
        if (!IPAddress.TryParse(ip.Trim(), out var a)) return ip.Trim();
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        return a.ToString();
    }

    public static string Ip(EndPoint? ep) => ep is IPEndPoint e ? NormalizeIp(e.Address.ToString()) : "";

    public static bool ValidRule(string rule)
    {
        rule = rule.Trim();
        if (rule == "*") return true;
        if (IPAddress.TryParse(rule, out _)) return true;
        var p = rule.Split('/');
        return p.Length == 2 && IPAddress.TryParse(p[0], out var a) && int.TryParse(p[1], out var n)
               && n >= 0 && n <= a.GetAddressBytes().Length * 8;
    }

    public static bool MatchIp(string rule, string ip)
    {
        rule = rule.Trim();
        if (rule == "*") return true;
        if (!IPAddress.TryParse(NormalizeIp(ip), out var addr)) return false;
        var p = rule.Split('/');
        if (!IPAddress.TryParse(p[0], out var network)) return false;
        if (network.IsIPv4MappedToIPv6) network = network.MapToIPv4();
        var a = addr.GetAddressBytes();
        var b = network.GetAddressBytes();
        if (a.Length != b.Length) return false;
        var prefix = b.Length * 8;
        if (p.Length == 2 && !int.TryParse(p[1], out prefix)) return false;
        if (p.Length > 2 || prefix < 0 || prefix > b.Length * 8) return false;
        for (var i = 0; i < a.Length && prefix > 0; i++)
        {
            var bits = Math.Min(8, prefix);
            var mask = (byte)(0xff << (8 - bits));
            if ((a[i] & mask) != (b[i] & mask)) return false;
            prefix -= bits;
        }
        return true;
    }

    public static string HostPort(string host, int port) =>
        host.Contains(':') && !host.StartsWith('[') ? $"[{host}]:{port}" : $"{host}:{port}";

    public static TcpListener Listener(string bind, int port)
    {
        var address = IPAddress.Parse(bind);
        var l = new TcpListener(address, port);
        if (address.Equals(IPAddress.IPv6Any)) l.Server.DualMode = true;
        l.Start(512);
        return l;
    }

    public static async Task<TcpClient> ConnectAsync(string host, int port, CancellationToken ct, int seconds = 8)
    {
        var c = new TcpClient { NoDelay = true };
        try
        {
            using var t = CancellationTokenSource.CreateLinkedTokenSource(ct);
            t.CancelAfter(TimeSpan.FromSeconds(seconds));
            await c.ConnectAsync(host, port, t.Token);
            c.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            return c;
        }
        catch
        {
            c.Dispose();
            throw;
        }
    }

    public static List<string> LocalAddresses()
    {
        var list = new List<string>();
        try
        {
            foreach (var n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                foreach (var u in n.GetIPProperties().UnicastAddresses)
                    if (u.Address.AddressFamily == AddressFamily.InterNetwork)
                        list.Add(u.Address.ToString());
            }
        }
        catch { }
        if (!list.Contains("127.0.0.1")) list.Add("127.0.0.1");
        return list.Distinct().ToList();
    }

    public static async Task<IPEndPoint> ResolveAsync(string host, int port, CancellationToken ct = default)
    {
        host = host.Trim('[', ']');
        if (IPAddress.TryParse(host, out var ip)) return new IPEndPoint(ip, port);
        var all = await Dns.GetHostAddressesAsync(host, ct);
        var chosen = all.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ?? all.First();
        return new IPEndPoint(chosen, port);
    }
}

public interface IHalfClose
{
    Task CompleteWriteAsync();
}

public sealed class RateLimiter
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Func<int> _kbps;
    private double _tokens;
    private long _last = Environment.TickCount64;

    public RateLimiter(Func<int> kbps) => _kbps = kbps;

    public async Task WaitAsync(int bytes, CancellationToken ct)
    {
        var rate = _kbps() * 1024.0;
        if (rate <= 0) return;
        await _lock.WaitAsync(ct);
        try
        {
            var capacity = Math.Max(rate, 32768);
            while (true)
            {
                var now = Environment.TickCount64;
                _tokens = Math.Min(capacity, _tokens + (now - _last) * rate / 1000.0);
                _last = now;
                var need = Math.Min(bytes, capacity);
                if (_tokens >= need)
                {
                    _tokens -= bytes;
                    break;
                }
                var delay = (int)Math.Ceiling((need - _tokens) * 1000 / rate);
                await Task.Delay(Math.Clamp(delay, 1, 1000), ct);
            }
        }
        finally { _lock.Release(); }
    }
}

/// <summary>
/// Bidirectional copy between two streams with half-close and idle timeout.
/// </summary>
public static class Pipe
{
    public static async Task RunAsync(Stream a, Stream b, CancellationToken ct, Action<int, bool>? count = null,
        RateLimiter? limiter = null, int idleSeconds = 0)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        long last = Environment.TickCount64;

        async Task Copy(Stream from, Stream to, bool forward)
        {
            var buf = new byte[32 * 1024];
            while (true)
            {
                var n = await from.ReadAsync(buf, cts.Token);
                if (n == 0)
                {
                    await HalfClose(to);
                    return;
                }
                if (limiter != null)
                {
                    // Limit in smaller pieces so very low bandwidth limits still progress.
                    var offset = 0;
                    while (offset < n)
                    {
                        var size = Math.Min(n - offset, 4096);
                        await limiter.WaitAsync(size, cts.Token);
                        await to.WriteAsync(buf.AsMemory(offset, size), cts.Token);
                        offset += size;
                    }
                }
                else await to.WriteAsync(buf.AsMemory(0, n), cts.Token);
                await to.FlushAsync(cts.Token);
                Interlocked.Exchange(ref last, Environment.TickCount64);
                count?.Invoke(n, forward);
            }
        }

        var t1 = Copy(a, b, true);
        var t2 = Copy(b, a, false);
        var both = Task.WhenAll(t1, t2);
        try
        {
            while (!both.IsCompleted)
            {
                var done = await Task.WhenAny(both, Task.Delay(1000, cts.Token));
                if (done == both) break;
                if (t1.IsFaulted || t2.IsFaulted || t1.IsCanceled || t2.IsCanceled) break;
                if (idleSeconds > 0 && Environment.TickCount64 - Interlocked.Read(ref last) > idleSeconds * 1000L) break;
                // If one direction finished, allow the other direction to drain, but don't wait forever.
                if ((t1.IsCompletedSuccessfully || t2.IsCompletedSuccessfully) &&
                    Environment.TickCount64 - Interlocked.Read(ref last) > 30_000) break;
            }
        }
        catch { }
        finally
        {
            cts.Cancel();
            try { a.Dispose(); } catch { }
            try { b.Dispose(); } catch { }
            try { await both; } catch { }
        }
    }

    private static async Task HalfClose(Stream s)
    {
        try
        {
            if (s is IHalfClose h) await h.CompleteWriteAsync();
            else if (s is NetworkStream ns) ns.Socket.Shutdown(SocketShutdown.Send);
                else if (s is System.Net.Security.SslStream ssl) await ssl.ShutdownAsync();
        }
        catch { }
    }
}
