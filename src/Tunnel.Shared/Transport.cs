using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace Tunnel.Shared;

/// <summary>
/// An ordered, message-oriented link that a <see cref="Mux"/> can run on.
/// </summary>
public interface IFrameLink : IDisposable
{
    Task SendAsync(byte[] frame, CancellationToken ct = default);
    void Start(Action<byte[]> receive, Action closed);
}

/// <summary>
/// The remote device's long-term ECDSA P-256 identity; locals pin its public key from the ticket.
/// </summary>
public sealed class Identity : IDisposable
{
    public ECDsa Key { get; }
    public string PublicKey => Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo());

    public Identity(string privateKey)
    {
        Key = ECDsa.Create();
        Key.ImportPkcs8PrivateKey(Convert.FromBase64String(privateKey), out _);
    }

    public static string Generate()
    {
        using var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Convert.ToBase64String(k.ExportPkcs8PrivateKey());
    }

    /// <summary>
    /// Derives a deterministic P-256 key so every node of a remote cluster presents the same identity.
    /// </summary>
    public static string FromSecret(string secret)
    {
        // A derived scalar outside the curve order is rejected by the platform; try the next derivation.
        for (var i = 0; ; i++)
        {
            var d = C.Key(secret, "remote-identity-" + i);
            try
            {
                using var k = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = d });
                return Convert.ToBase64String(k.ExportPkcs8PrivateKey());
            }
            catch (CryptographicException) { }
        }
    }

    public void Dispose() => Key.Dispose();
}

public sealed class Hello
{
    public int Protocol { get; set; } = C.Protocol;
    public string DeviceId { get; set; } = "";
    public string NodeId { get; set; } = "";
    public string Nonce { get; set; } = "";
    public string Ephemeral { get; set; } = "";
    public string Identity { get; set; } = "";
    public string Signature { get; set; } = "";
    public string Error { get; set; } = "";
}

public sealed class Cipher
{
    private readonly byte[] _key;
    private long _counter;
    public Cipher(byte[] key) => _key = key;

    public byte[] Encrypt(byte[] plain)
    {
        var n = _counter++;
        var output = new byte[12 + plain.Length + 16];
        BinaryPrimitives.WriteInt64BigEndian(output.AsSpan(4, 8), n);
        using var aes = new AesGcm(_key, 16);
        aes.Encrypt(output.AsSpan(0, 12), plain, output.AsSpan(12, plain.Length), output.AsSpan(12 + plain.Length), default);
        return output;
    }

    public byte[] Decrypt(byte[] data)
    {
        if (data.Length < 28) throw new CryptographicException("加密帧无效");
        var n = BinaryPrimitives.ReadInt64BigEndian(data.AsSpan(4, 8));
        if (n != _counter) throw new CryptographicException("加密帧序号无效");
        var plain = new byte[data.Length - 28];
        using var aes = new AesGcm(_key, 16);
        aes.Decrypt(data.AsSpan(0, 12), data.AsSpan(12, plain.Length), data.AsSpan(12 + plain.Length, 16), plain, default);
        _counter++;
        return plain;
    }
}

/// <summary>
/// Authenticated, encrypted frame link over a WebSocket (ECDHE + ECDSA signature, HKDF, AES-256-GCM).
/// </summary>
public sealed class WebSocketLink : IFrameLink
{
    private readonly WebSocket _ws;
    private readonly Cipher _send;
    private readonly Cipher _recv;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private int _closed;
    private Action? _closedCallback;
    public Hello RemoteHello { get; private set; } = new();

    private WebSocketLink(WebSocket ws, byte[] send, byte[] recv)
    {
        _ws = ws;
        _send = new Cipher(send);
        _recv = new Cipher(recv);
    }

    public static async Task<byte[]> ReadMessageAsync(WebSocket ws, CancellationToken ct, int max = 4 * 1024 * 1024)
    {
        using var ms = new MemoryStream();
        var buf = new byte[16 * 1024];
        while (true)
        {
            var r = await ws.ReceiveAsync(buf.AsMemory(), ct);
            if (r.MessageType == WebSocketMessageType.Close) throw new EndOfStreamException("连接已关闭");
            ms.Write(buf, 0, r.Count);
            if (ms.Length > max) throw new InvalidDataException("消息过大");
            if (r.EndOfMessage) return ms.ToArray();
        }
    }

    private static Task WriteRaw(WebSocket ws, byte[] data, CancellationToken ct) =>
        ws.SendAsync(data.AsMemory(), WebSocketMessageType.Binary, true, ct).AsTask();

    private static byte[] Transcript(Hello server, Hello client) =>
        Encoding.UTF8.GetBytes(J.S(new[] {
            server.Protocol.ToString(), server.DeviceId, server.NodeId, server.Nonce, server.Ephemeral, server.Identity,
            client.Protocol.ToString(), client.Nonce, client.Ephemeral
        }));

    private static (byte[] c2s, byte[] s2c) Derive(ECDiffieHellman mine, string other, byte[] transcript)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(Convert.FromBase64String(other), out _);
        var shared = mine.DeriveRawSecretAgreement(peer.PublicKey);
        var salt = SHA256.HashData(transcript);
        var keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 64, salt, Encoding.UTF8.GetBytes("neiwang-v2"));
        CryptographicOperations.ZeroMemory(shared);
        return (keys[..32], keys[32..]);
    }

    public static async Task<WebSocketLink> ServerAsync(WebSocket ws, Identity identity, string deviceId, string nodeId, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        ct = timeout.Token;
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var server = new Hello
        {
            DeviceId = deviceId,
            NodeId = nodeId,
            Nonce = C.Id(24),
            Ephemeral = Convert.ToBase64String(ecdh.ExportSubjectPublicKeyInfo()),
            Identity = identity.PublicKey
        };
        await WriteRaw(ws, JsonSerializer.SerializeToUtf8Bytes(server, J.Opt), ct);
        var client = JsonSerializer.Deserialize<Hello>(await ReadMessageAsync(ws, ct, 16384), J.Opt)!;
        if (client.Protocol != C.Protocol)
        {
            await WriteRaw(ws, JsonSerializer.SerializeToUtf8Bytes(new Hello { Error = $"协议版本不一致：远端 {C.Protocol}，本地 {client.Protocol}" }, J.Opt), ct);
            throw new InvalidDataException("协议版本不一致");
        }
        var transcript = Transcript(server, client);
        var sig = identity.Key.SignData(transcript, HashAlgorithmName.SHA256);
        await WriteRaw(ws, JsonSerializer.SerializeToUtf8Bytes(new Hello { Signature = Convert.ToBase64String(sig) }, J.Opt), ct);
        var (c2s, s2c) = Derive(ecdh, client.Ephemeral, transcript);
        return new WebSocketLink(ws, s2c, c2s) { RemoteHello = client };
    }

    public static async Task<WebSocketLink> ClientAsync(WebSocket ws, string deviceId, string identityKey, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        ct = timeout.Token;
        var server = JsonSerializer.Deserialize<Hello>(await ReadMessageAsync(ws, ct, 16384), J.Opt)!;
        if (server.Protocol != C.Protocol)
            throw new InvalidDataException($"协议版本不一致：远端 {server.Protocol}，本地 {C.Protocol}");
        if (server.DeviceId != deviceId || !C.Eq(server.Identity, identityKey))
            throw new CryptographicException("远端设备身份不匹配");
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var client = new Hello { Nonce = C.Id(24), Ephemeral = Convert.ToBase64String(ecdh.ExportSubjectPublicKeyInfo()) };
        await WriteRaw(ws, JsonSerializer.SerializeToUtf8Bytes(client, J.Opt), ct);
        var proof = JsonSerializer.Deserialize<Hello>(await ReadMessageAsync(ws, ct, 16384), J.Opt)!;
        if (!string.IsNullOrEmpty(proof.Error)) throw new InvalidDataException(proof.Error);
        var transcript = Transcript(server, client);
        using var verify = ECDsa.Create();
        verify.ImportSubjectPublicKeyInfo(Convert.FromBase64String(identityKey), out _);
        if (!verify.VerifyData(transcript, Convert.FromBase64String(proof.Signature), HashAlgorithmName.SHA256))
            throw new CryptographicException("远端签名验证失败");
        var (c2s, s2c) = Derive(ecdh, server.Ephemeral, transcript);
        return new WebSocketLink(ws, c2s, s2c) { RemoteHello = server };
    }

    public async Task SendAsync(byte[] frame, CancellationToken ct = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _cts.Token);
        linked.CancelAfter(TimeSpan.FromSeconds(30));
        await _lock.WaitAsync(linked.Token);
        try
        {
            if (_closed != 0) throw new IOException("连接已关闭");
            var encrypted = _send.Encrypt(frame);
            await WriteRaw(_ws, encrypted, linked.Token);
        }
        catch
        {
            Dispose();
            throw;
        }
        finally { _lock.Release(); }
    }

    public void Start(Action<byte[]> receive, Action closed)
    {
        _closedCallback = closed;
        if (_closed != 0) { closed(); return; }
        _ = Task.Run(async () =>
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    var data = await ReadMessageAsync(_ws, _cts.Token);
                    receive(_recv.Decrypt(data));
                }
            }
            catch { }
            finally { Dispose(); }
        });
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { _cts.Cancel(); } catch { }
        try { _ws.Abort(); } catch { }
        try { _ws.Dispose(); } catch { }
        try { _closedCallback?.Invoke(); } catch { }
    }
}

public sealed class ControlMessage
{
    public string T { get; set; } = "";
    public string Id { get; set; } = "";
    public string M { get; set; } = "";
    public JsonElement D { get; set; }
    public string? Error { get; set; }
}

/// <summary>
/// Request/response, events and flow-controlled streams multiplexed over one <see cref="IFrameLink"/>.
/// </summary>
public sealed class Mux : IDisposable
{
    private readonly IFrameLink _link;
    private readonly ConcurrentDictionary<int, MuxStream> _streams = new();
    private readonly ConcurrentDictionary<string, TaskCompletionSource<JsonElement>> _pending = new();
    private int _next;
    private int _closed;
    private long _lastReceive = Environment.TickCount64;
    public Func<string, JsonElement, Task<object?>>? Handler { get; set; }
    public Func<MuxStream, Task>? StreamHandler { get; set; }
    public event Action? Closed;
    public string Id { get; } = C.Id(8);
    public bool IsClosed => Volatile.Read(ref _closed) != 0;
    public long IdleMilliseconds => Environment.TickCount64 - Interlocked.Read(ref _lastReceive);
    public DateTimeOffset ConnectedAt { get; } = DateTimeOffset.Now;
    public IFrameLink Link => _link;

    public Mux(IFrameLink link, bool initiator)
    {
        _link = link;
        _next = initiator ? -1 : 0;
    }

    public void Start() => _link.Start(OnFrame, OnClosed);

    public async Task<JsonElement> CallAsync(string method, object? data = null, int timeoutSeconds = 15, CancellationToken ct = default)
    {
        if (IsClosed) throw new IOException("连接已关闭");
        var id = C.Id(8);
        var tcs = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;
        try
        {
            if (IsClosed) throw new IOException("连接已关闭");
            await SendControl(new ControlMessage { T = "req", Id = id, M = method, D = J.E(data) }, ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            return await tcs.Task.WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"请求 {method} 超时");
        }
        finally { _pending.TryRemove(id, out _); }
    }

    public async Task<T> CallAsync<T>(string method, object? data = null, int timeoutSeconds = 15, CancellationToken ct = default) =>
        (await CallAsync(method, data, timeoutSeconds, ct)).As<T>();

    public Task EventAsync(string method, object? data = null) =>
        SendControl(new ControlMessage { T = "evt", M = method, D = J.E(data) }, default);

    private Task SendControl(ControlMessage m, CancellationToken ct) =>
        SendFrame(0, 0, JsonSerializer.SerializeToUtf8Bytes(m, J.Opt), ct);

    private sealed record Outgoing(byte[] Frame, TaskCompletionSource? Completion);
    private readonly Channel<Outgoing> _outgoing = Channel.CreateUnbounded<Outgoing>(new UnboundedChannelOptions { SingleReader = true });
    private int _writerStarted;

    private void EnsureWriter()
    {
        if (Interlocked.Exchange(ref _writerStarted, 1) == 0)
            _ = Task.Run(WriteLoop);
    }

    private async Task WriteLoop()
    {
        try
        {
            await foreach (var item in _outgoing.Reader.ReadAllAsync())
            {
                try
                {
                    if (IsClosed) throw new IOException("连接已关闭");
                    await _link.SendAsync(item.Frame);
                    item.Completion?.TrySetResult();
                }
                catch (Exception ex)
                {
                    item.Completion?.TrySetException(ex);
                    Dispose();
                    break;
                }
            }
        }
        finally
        {
            _outgoing.Writer.TryComplete();
            while (_outgoing.Reader.TryRead(out var rest))
                rest.Completion?.TrySetException(new IOException("连接已关闭"));
        }
    }

    internal Task SendFrame(byte type, int stream, ReadOnlyMemory<byte> payload, CancellationToken ct = default)
    {
        if (IsClosed) return Task.FromException(new IOException("连接已关闭"));
        if (ct.IsCancellationRequested) return Task.FromCanceled(ct);
        var frame = new byte[5 + payload.Length];
        frame[0] = type;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1, 4), stream);
        payload.Span.CopyTo(frame.AsSpan(5));
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        EnsureWriter();
        if (!_outgoing.Writer.TryWrite(new Outgoing(frame, tcs)))
            return Task.FromException(new IOException("连接已关闭"));
        return ct.CanBeCanceled ? tcs.Task.WaitAsync(ct) : tcs.Task;
    }

    internal void Fire(byte type, int stream, byte[]? payload = null)
    {
        if (IsClosed) return;
        payload ??= [];
        var frame = new byte[5 + payload.Length];
        frame[0] = type;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1, 4), stream);
        payload.CopyTo(frame, 5);
        EnsureWriter();
        _outgoing.Writer.TryWrite(new Outgoing(frame, null));
    }

    public async Task<MuxStream> OpenAsync(OpenRequest request, CancellationToken ct = default, int timeoutSeconds = 15)
    {
        if (IsClosed) throw new IOException("连接已关闭");
        var id = Interlocked.Add(ref _next, 2);
        var s = new MuxStream(this, id, request);
        _streams[id] = s;
        try
        {
            await SendFrame(1, id, JsonSerializer.SerializeToUtf8Bytes(request, J.Opt), ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            await s.Opened.Task.WaitAsync(timeout.Token);
            return s;
        }
        catch
        {
            s.Abort();
            throw;
        }
    }

    internal void Remove(int id, MuxStream s) => ((ICollection<KeyValuePair<int, MuxStream>>)_streams).Remove(new(id, s));

    private void OnFrame(byte[] frame)
    {
        Interlocked.Exchange(ref _lastReceive, Environment.TickCount64);
        if (frame.Length < 5) throw new InvalidDataException("帧无效");
        var type = frame[0];
        var id = BinaryPrimitives.ReadInt32BigEndian(frame.AsSpan(1, 4));
        var payload = frame.AsSpan(5).ToArray();

        if (type == 0)
        {
            var m = JsonSerializer.Deserialize<ControlMessage>(payload, J.Opt)!;
            if (m.T == "res")
            {
                if (_pending.TryGetValue(m.Id, out var tcs))
                {
                    if (m.Error != null) tcs.TrySetException(new RemoteException(m.Error));
                    else tcs.TrySetResult(m.D);
                }
                return;
            }
            _ = Task.Run(() => HandleControl(m));
            return;
        }

        if (type == 1)
        {
            var req = JsonSerializer.Deserialize<OpenRequest>(payload, J.Opt)!;
            var s = new MuxStream(this, id, req);
            if (_streams.Count > 10000 || !_streams.TryAdd(id, s))
            {
                Fire(3, id, Encoding.UTF8.GetBytes("连接数过多或流编号冲突"));
                return;
            }
            _ = Task.Run(async () =>
            {
                try
                {
                    if (StreamHandler == null) throw new InvalidOperationException("不支持此数据流");
                    await StreamHandler(s);
                }
                catch (Exception ex)
                {
                    if (!s.IsAccepted) s.Reject(ex.Message);
                    else s.Abort();
                }
                finally { s.Dispose(); }
            });
            return;
        }

        if (!_streams.TryGetValue(id, out var stream)) return;
        switch (type)
        {
            case 2: stream.Opened.TrySetResult(true); break;
            case 3:
                stream.Opened.TrySetException(new RemoteException(Encoding.UTF8.GetString(payload)));
                stream.RemoteDone();
                break;
            case 4: stream.Receive(payload); break;
            case 5: stream.ReceiveFin(); break;
            case 6: stream.RemoteDone(); break;
            case 7: stream.AddCredit(BinaryPrimitives.ReadInt32BigEndian(payload)); break;
        }
    }

    private async Task HandleControl(ControlMessage m)
    {
        try
        {
            object? result = null;
            if (m.M == "ping") result = new { time = DateTimeOffset.UtcNow };
            else if (Handler != null) result = await Handler(m.M, m.D);
            else if (m.T == "req") throw new InvalidOperationException("不支持的请求：" + m.M);

            if (m.T == "req")
                await SendControl(new ControlMessage { T = "res", Id = m.Id, D = J.E(result) }, default);
        }
        catch (Exception ex)
        {
            if (m.T == "req")
            {
                try { await SendControl(new ControlMessage { T = "res", Id = m.Id, Error = ex.Message }, default); }
                catch { }
            }
        }
    }

    private void OnClosed()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        foreach (var p in _pending.Values) p.TrySetException(new IOException("连接已关闭"));
        foreach (var s in _streams.Values) s.RemoteDone();
        _streams.Clear();
        try { Closed?.Invoke(); } catch { }
    }

    public void Dispose()
    {
        _link.Dispose();
        OnClosed();
    }
}

public sealed class RemoteException(string message) : Exception(message);

/// <summary>
/// One logical stream inside a <see cref="Mux"/>; must be accepted or rejected by the receiving side.
/// </summary>
public sealed class MuxStream : Stream, IHalfClose
{
    private const int Window = 512 * 1024;
    private readonly Mux _mux;
    private readonly int _id;
    private readonly object _lock = new();
    private readonly Queue<byte[]> _queue = new();
    private int _offset;
    private int _buffered;
    private bool _fin;
    private bool _remoteDone;
    private bool _disposed;
    private bool _writeFin;
    private int _sendCredit = Window;
    private int _consumed;
    private TaskCompletionSource _readSignal = NewSignal();
    private TaskCompletionSource _writeSignal = NewSignal();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    internal TaskCompletionSource<bool> Opened { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public OpenRequest Request { get; }
    public bool IsAccepted { get; private set; }
    public Mux Mux => _mux;

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal MuxStream(Mux mux, int id, OpenRequest request)
    {
        _mux = mux;
        _id = id;
        Request = request;
    }

    public async Task AcceptAsync()
    {
        if (IsAccepted) return;
        IsAccepted = true;
        await _mux.SendFrame(2, _id, ReadOnlyMemory<byte>.Empty);
    }

    public void Reject(string message)
    {
        _mux.Remove(_id, this);
        lock (_lock) { _disposed = true; _writeFin = true; Signal(); }
        _mux.Fire(3, _id, Encoding.UTF8.GetBytes(message));
    }

    private void Signal()
    {
        var r = _readSignal; _readSignal = NewSignal(); r.TrySetResult();
        var w = _writeSignal; _writeSignal = NewSignal(); w.TrySetResult();
    }

    internal void Receive(byte[] data)
    {
        bool overflow;
        lock (_lock)
        {
            if (_disposed) return;
            _queue.Enqueue(data);
            _buffered += data.Length;
            overflow = _buffered > Window + 65536;
            var r = _readSignal; _readSignal = NewSignal(); r.TrySetResult();
        }
        if (overflow) Abort();
    }

    internal void ReceiveFin()
    {
        lock (_lock)
        {
            _fin = true;
            var r = _readSignal; _readSignal = NewSignal(); r.TrySetResult();
        }
    }

    internal void RemoteDone()
    {
        lock (_lock)
        {
            _remoteDone = true;
            _fin = true;
            Signal();
        }
        Opened.TrySetException(new IOException("数据流已关闭"));
        _mux.Remove(_id, this);
    }

    internal void AddCredit(int n)
    {
        lock (_lock)
        {
            _sendCredit += n;
            var w = _writeSignal; _writeSignal = NewSignal(); w.TrySetResult();
        }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.Length == 0) return 0;
        while (true)
        {
            Task wait;
            lock (_lock)
            {
                if (_queue.Count > 0)
                {
                    var total = 0;
                    while (buffer.Length > total && _queue.Count > 0)
                    {
                        var first = _queue.Peek();
                        var n = Math.Min(buffer.Length - total, first.Length - _offset);
                        first.AsMemory(_offset, n).CopyTo(buffer[total..]);
                        total += n;
                        _offset += n;
                        if (_offset == first.Length) { _queue.Dequeue(); _offset = 0; }
                    }
                    _buffered -= total;
                    _consumed += total;
                    if (_consumed >= Window / 4 && !_disposed && !_remoteDone)
                    {
                        var credit = new byte[4];
                        BinaryPrimitives.WriteInt32BigEndian(credit, _consumed);
                        _consumed = 0;
                        _mux.Fire(7, _id, credit);
                    }
                    return total;
                }
                if (_fin || _disposed || _remoteDone) return 0;
                wait = _readSignal.Task;
            }
            await wait.WaitAsync(cancellationToken);
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await _writeLock.WaitAsync(cancellationToken);
        try
        {
            while (buffer.Length > 0)
            {
                int n;
                while (true)
                {
                    Task wait;
                    lock (_lock)
                    {
                        if (_disposed || _remoteDone || _writeFin || _mux.IsClosed) throw new IOException("数据流已关闭");
                        if (_sendCredit > 0)
                        {
                            n = Math.Min(Math.Min(buffer.Length, 32 * 1024), _sendCredit);
                            _sendCredit -= n;
                            break;
                        }
                        wait = _writeSignal.Task;
                    }
                    await wait.WaitAsync(cancellationToken);
                }
                await _mux.SendFrame(4, _id, buffer[..n], cancellationToken);
                buffer = buffer[n..];
            }
        }
        finally { _writeLock.Release(); }
    }

    public async Task CompleteWriteAsync()
    {
        await _writeLock.WaitAsync();
        try
        {
            lock (_lock)
            {
                if (_writeFin || _disposed) return;
                _writeFin = true;
            }
            if (!_mux.IsClosed) await _mux.SendFrame(5, _id, ReadOnlyMemory<byte>.Empty);
        }
        finally { _writeLock.Release(); }
    }

    public void Abort()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
            Signal();
        }
        _mux.Remove(_id, this);
        _mux.Fire(6, _id);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            bool send;
            lock (_lock)
            {
                send = !_disposed;
                _disposed = true;
                Signal();
            }
            if (send)
            {
                _mux.Remove(_id, this);
                _mux.Fire(6, _id);
            }
        }
        base.Dispose(disposing);
    }

    public override bool CanRead => !_disposed;
    public override bool CanWrite => !_disposed && !_writeFin;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>
/// Length-prefixed framing for carrying UDP datagrams over a stream.
/// </summary>
public static class Datagrams
{
    public static async Task WriteAsync(Stream s, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        if (data.Length > 65535) throw new InvalidDataException("UDP 数据报过大");
        var buf = new byte[data.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(buf, (ushort)data.Length);
        data.Span.CopyTo(buf.AsSpan(2));
        await s.WriteAsync(buf, ct);
    }

    public static async Task<byte[]?> ReadAsync(Stream s, CancellationToken ct)
    {
        var h = new byte[2];
        var n = await s.ReadAtLeastAsync(h, 2, false, ct);
        if (n == 0) return null;
        if (n != 2) throw new EndOfStreamException();
        var len = BinaryPrimitives.ReadUInt16BigEndian(h);
        var data = new byte[len];
        await s.ReadExactlyAsync(data, ct);
        return data;
    }

    /// <summary>
    /// Pumps datagrams between a length-prefixed stream and a connected UDP socket until either side ends.
    /// </summary>
    public static async Task BridgeAsync(Stream stream, System.Net.Sockets.UdpClient udp, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var up = Task.Run(async () =>
        {
            while (await ReadAsync(stream, cts.Token) is { } packet)
                await udp.SendAsync(packet, cts.Token);
        });
        var down = Task.Run(async () =>
        {
            while (true)
            {
                var packet = await udp.ReceiveAsync(cts.Token);
                await WriteAsync(stream, packet.Buffer, cts.Token);
            }
        });
        await Task.WhenAny(up, down);
        cts.Cancel();
        try { await Task.WhenAll(up, down); } catch { }
    }
}

public sealed class PrefixedStream : Stream, IHalfClose
{
    private readonly Stream _inner;
    private byte[] _prefix;
    private int _offset;

    public PrefixedStream(Stream inner, byte[] prefix)
    {
        _inner = inner;
        _prefix = prefix;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_offset < _prefix.Length)
        {
            var n = Math.Min(buffer.Length, _prefix.Length - _offset);
            _prefix.AsMemory(_offset, n).CopyTo(buffer);
            _offset += n;
            return n;
        }
        return await _inner.ReadAsync(buffer, ct);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => _inner.WriteAsync(buffer, ct);
    public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);
    public override void Flush() => _inner.Flush();
    public Task CompleteWriteAsync()
    {
        if (_inner is IHalfClose h) return h.CompleteWriteAsync();
        if (_inner is System.Net.Sockets.NetworkStream ns)
        {
            try { ns.Socket.Shutdown(System.Net.Sockets.SocketShutdown.Send); } catch { }
        }
        return Task.CompletedTask;
    }
    protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); base.Dispose(disposing); }
    public override bool CanRead => _inner.CanRead;
    public override bool CanWrite => _inner.CanWrite;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>
/// Turns a stream (for example a relayed <see cref="MuxStream"/>) into an encrypted frame link.
/// </summary>
public sealed class StreamLink : IFrameLink
{
    private readonly Stream _stream;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly byte[]? _key;
    private int _closed;
    private Action? _onClosed;

    public StreamLink(Stream stream, byte[]? key = null)
    {
        _stream = stream;
        _key = key;
    }

    public async Task SendAsync(byte[] frame, CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (_closed != 0) throw new IOException("中转连接已关闭");
            var data = _key == null ? frame : C.Seal(_key, frame);
            var buf = new byte[data.Length + 4];
            BinaryPrimitives.WriteInt32BigEndian(buf, data.Length);
            data.CopyTo(buf, 4);
            await _stream.WriteAsync(buf, ct);
            await _stream.FlushAsync(ct);
        }
        finally { _lock.Release(); }
    }

    public void Start(Action<byte[]> receive, Action closed)
    {
        _onClosed = closed;
        if (_closed != 0) { closed(); return; }
        _ = Task.Run(async () =>
        {
            try
            {
                var h = new byte[4];
                while (!_cts.IsCancellationRequested)
                {
                    await _stream.ReadExactlyAsync(h, _cts.Token);
                    var len = BinaryPrimitives.ReadInt32BigEndian(h);
                    if (len < 0 || len > 4 * 1024 * 1024) throw new InvalidDataException("中转帧过大");
                    var data = new byte[len];
                    await _stream.ReadExactlyAsync(data, _cts.Token);
                    receive(_key == null ? data : C.Open(_key, data));
                }
            }
            catch { }
            finally { Dispose(); }
        });
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { _cts.Cancel(); } catch { }
        try { _stream.Dispose(); } catch { }
        try { _onClosed?.Invoke(); } catch { }
    }
}
