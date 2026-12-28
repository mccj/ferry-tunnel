using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Tunnel.Shared;

public sealed class UdpDiscovery
{
    public string Kind { get; set; } = "";
    public string NodeId { get; set; } = "";
    public long Time { get; set; }
    public string Nonce { get; set; } = "";
    public string Endpoint { get; set; } = "";
}

public static class UdpPackets
{
    public static readonly byte[] DiscoveryMagic = "NWD2"u8.ToArray();
    public static readonly byte[] PeerMagic = "NWP2"u8.ToArray();

    public static byte[] Discovery(byte[] key, UdpDiscovery d)
    {
        var body = C.Seal(key, Encoding.UTF8.GetBytes(J.S(d)));
        return [.. DiscoveryMagic, .. body];
    }

    public static UdpDiscovery ReadDiscovery(byte[] key, byte[] packet) =>
        J.D<UdpDiscovery>(Encoding.UTF8.GetString(C.Open(key, packet.AsSpan(4))));

    public static bool Is(byte[] p, byte[] magic) => p.Length >= 4 && p.AsSpan(0, 4).SequenceEqual(magic);

    public static UdpClient Bind(int port, string address = "0.0.0.0")
    {
        var ip = IPAddress.Parse(address);
        var c = new UdpClient(ip.AddressFamily);
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.Equals(IPAddress.IPv6Any))
            c.Client.DualMode = true;
        c.Client.Bind(new IPEndPoint(ip, port));
        if (OperatingSystem.IsWindows())
        {
            try { c.Client.IOControl(unchecked((int)0x9800000C), [0, 0, 0, 0], null); } catch { }
        }
        try
        {
            c.Client.ReceiveBufferSize = 4 * 1024 * 1024;
            c.Client.SendBufferSize = 4 * 1024 * 1024;
        }
        catch { }
        return c;
    }

    public static IPEndPoint Normalize(IPEndPoint ep) =>
        ep.Address.IsIPv4MappedToIPv6 ? new IPEndPoint(ep.Address.MapToIPv4(), ep.Port) : ep;
}

/// <summary>
/// The local node's UDP socket: learns its public address from remotes and dispatches packets to peer links.
/// </summary>
public sealed class UdpHub : IDisposable
{
    private readonly UdpClient _udp;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<string, UdpPeerLink> _links = new();
    private readonly ConcurrentDictionary<string, byte[]> _discoveryKeys = new();
    private readonly ConcurrentDictionary<string, string> _pendingDiscovery = new();
    public ConcurrentDictionary<string, string> PublicEndpoints { get; } = new();
    public int Port => ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
    public bool DisableDirect { get; set; }

    public UdpHub(int port = 0)
    {
        _udp = UdpPackets.Bind(port);
        _ = Task.Run(Loop);
    }

    public void SetDiscoveryKey(string deviceId, byte[] key) => _discoveryKeys[deviceId] = key;

    public async Task DiscoverAsync(string deviceId, EndpointInfo ep, CancellationToken ct = default)
    {
        if (!_discoveryKeys.TryGetValue(deviceId, out var key)) return;
        var host = ep.UdpHost;
        if (string.IsNullOrWhiteSpace(host)) host = new Uri(ep.Url).Host;
        if (ep.UdpPort <= 0) return;
        var addresses = await Dns.GetHostAddressesAsync(host.Trim('[', ']'), ct);
        var addr = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
        if (addr == null) return;
        var nonce = C.Id(12);
        _pendingDiscovery[nonce] = deviceId + "/" + ep.NodeId;
        if (_pendingDiscovery.Count > 200)
        {
            foreach (var k in _pendingDiscovery.Keys.Take(100)) _pendingDiscovery.TryRemove(k, out _);
        }
        var packet = UdpPackets.Discovery(key, new UdpDiscovery
        {
            Kind = "discover",
            NodeId = deviceId,
            Time = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            Nonce = nonce
        });
        await _udp.SendAsync(packet, new IPEndPoint(addr, ep.UdpPort), ct);
    }

    public List<string> Candidates()
    {
        var list = new List<string>();
        list.AddRange(PublicEndpoints.Values);
        foreach (var ip in Net.LocalAddresses()) list.Add(Net.HostPort(ip, Port));
        return list.Distinct().ToList();
    }

    public UdpPeerLink CreateLink(string sessionId, byte[] key)
    {
        var link = new UdpPeerLink(this, sessionId, key);
        _links[sessionId] = link;
        return link;
    }

    internal void Remove(string id, UdpPeerLink link) =>
        ((ICollection<KeyValuePair<string, UdpPeerLink>>)_links).Remove(new(id, link));

    internal async Task SendAsync(byte[] data, IPEndPoint ep)
    {
        if (_cts.IsCancellationRequested) return;
        try { await _udp.SendAsync(data, ep, _cts.Token); }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }
        catch (OperationCanceledException) { }
    }

    private async Task Loop()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                var r = await _udp.ReceiveAsync(_cts.Token);
                var p = r.Buffer;
                var from = UdpPackets.Normalize(r.RemoteEndPoint);
                if (UdpPackets.Is(p, UdpPackets.DiscoveryMagic))
                {
                    foreach (var kv in _discoveryKeys)
                    {
                        try
                        {
                            var d = UdpPackets.ReadDiscovery(kv.Value, p);
                            if (d.Kind == "discovered" && _pendingDiscovery.TryRemove(d.Nonce, out var name))
                            {
                                PublicEndpoints[name] = d.Endpoint;
                                break;
                            }
                        }
                        catch (CryptographicException) { }
                    }
                }
                else if (UdpPackets.Is(p, UdpPackets.PeerMagic) && p.Length > 20)
                {
                    var id = Convert.ToHexString(p.AsSpan(4, 16)).ToLowerInvariant();
                    if (_links.TryGetValue(id, out var link)) link.OnPacket(p, from);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        foreach (var l in _links.Values) l.Dispose();
        _udp.Dispose();
    }
}

/// <summary>
/// Encrypted, reliable, ordered frame link over UDP between two local nodes after hole punching.
/// </summary>
public sealed class UdpPeerLink : IFrameLink
{
    private const int Chunk = 1100;
    private const int Window = 256;
    private readonly UdpHub _hub;
    private readonly string _id;
    private readonly byte[] _idBytes;
    private readonly byte[] _key;
    private readonly object _lock = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly SortedDictionary<long, Pending> _pending = new();
    private readonly Dictionary<long, byte[]> _received = new();
    private readonly MemoryStream _assembly = new();
    private long _sendSeq;
    private long _recvSeq;
    private long _lastReceived = Environment.TickCount64;
    private IPEndPoint? _remote;
    private List<IPEndPoint> _candidates = [];
    private Action<byte[]>? _receive;
    private Action? _closed;
    private int _disposed;
    private bool _ackNeeded;
    private readonly Queue<byte[]> _early = new();
    private TaskCompletionSource _windowSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class Pending
    {
        public byte[] Packet = [];
        public long Sent;
        public bool Acked;
    }

    public bool Connected
    {
        get
        {
            lock (_lock)
                return _disposed == 0 && _remote != null && Environment.TickCount64 - _lastReceived < 8000;
        }
    }
    public string RemoteEndpoint { get { lock (_lock) return _remote?.ToString() ?? ""; } }
    public TaskCompletionSource<bool> Established { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public long BytesSent;
    public long BytesReceived;

    internal UdpPeerLink(UdpHub hub, string id, byte[] key)
    {
        _hub = hub;
        _id = id;
        _idBytes = Convert.FromHexString(id);
        _key = key;
        _ = Task.Run(TimerLoop);
    }

    private byte[] Packet(byte[] plain)
    {
        var enc = C.Seal(_key, plain, _idBytes);
        var p = new byte[20 + enc.Length];
        UdpPackets.PeerMagic.CopyTo(p, 0);
        _idBytes.CopyTo(p, 4);
        enc.CopyTo(p, 20);
        return p;
    }

    public void Punch(IEnumerable<string> candidates)
    {
        if (_hub.DisableDirect) return;
        var list = new List<IPEndPoint>();
        foreach (var c in candidates.Take(32))
            if (IPEndPoint.TryParse(c, out var ep) && ep.Port > 0)
                list.Add(UdpPackets.Normalize(ep));
        lock (_lock) _candidates = list;
        _ = Task.Run(async () =>
        {
            for (var i = 0; i < 20 && _disposed == 0 && !Connected; i++)
            {
                var probe = Packet([1]);
                List<IPEndPoint> targets;
                lock (_lock) targets = [.. _candidates];
                foreach (var ep in targets) await _hub.SendAsync(probe, ep);
                try { await Task.Delay(250, _cts.Token); } catch { return; }
            }
        });
    }

    internal void OnPacket(byte[] p, IPEndPoint from)
    {
        if (_disposed != 0 || _hub.DisableDirect) return;
        byte[] data;
        try { data = C.Open(_key, p.AsSpan(20), _idBytes); }
        catch { return; }
        if (data.Length == 0) return;

        lock (_lock)
        {
            _lastReceived = Environment.TickCount64;
        }

        switch (data[0])
        {
            case 1:
                _ = _hub.SendAsync(Packet([2]), from);
                break;
            case 2:
                lock (_lock) _remote ??= from;
                Established.TrySetResult(true);
                break;
            case 3:
                if (data.Length < 10) return;
                OnData(data);
                break;
            case 4:
                OnAck(data);
                break;
            case 5:
                lock (_lock) _remote ??= from;
                break;
            case 6:
                Dispose();
                break;
        }
    }

    private void OnData(byte[] data)
    {
        var seq = BinaryPrimitives.ReadInt64BigEndian(data.AsSpan(1, 8));
        lock (_delivery)
        {
            var frames = new List<byte[]>();
            lock (_lock)
            {
                _ackNeeded = true;
                if (seq >= _recvSeq && seq < _recvSeq + Window && !_received.ContainsKey(seq))
                    _received[seq] = data[9..];

                while (_received.Remove(_recvSeq, out var part))
                {
                    _recvSeq++;
                    if (part.Length > 1) _assembly.Write(part, 1, part.Length - 1);
                    if (_assembly.Length > 4 * 1024 * 1024)
                    {
                        _ = Task.Run(Dispose);
                        return;
                    }
                    if ((part[0] & 1) != 0)
                    {
                        frames.Add(_assembly.ToArray());
                        _assembly.SetLength(0);
                    }
                }
            }
            foreach (var f in frames)
            {
                Interlocked.Add(ref BytesReceived, f.Length);
                if (_receive != null) _receive(f);
                else _early.Enqueue(f);
            }
        }
    }

    private readonly object _delivery = new();

    private void OnAck(byte[] data)
    {
        if (data.Length < 9) return;
        var cumulative = BinaryPrimitives.ReadInt64BigEndian(data.AsSpan(1, 8));
        var count = (data.Length - 9);
        lock (_lock)
        {
            foreach (var k in _pending.Keys.TakeWhile(k => k < cumulative).ToList())
                _pending.Remove(k);
            for (var i = 0; i < count * 8; i++)
            {
                if ((data[9 + i / 8] & (1 << (i % 8))) != 0 && _pending.TryGetValue(cumulative + 1 + i, out var p))
                    p.Acked = true;
            }
            var s = _windowSignal;
            _windowSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);
            s.TrySetResult();
        }
    }

    public async Task SendAsync(byte[] frame, CancellationToken ct = default)
    {
        await _sendLock.WaitAsync(ct);
        try
        {
            var offset = 0;
            do
            {
                var n = Math.Min(Chunk, frame.Length - offset);
                var last = offset + n == frame.Length;
                while (true)
                {
                    Task wait;
                    IPEndPoint? remote;
                    byte[]? packet = null;
                    lock (_lock)
                    {
                        if (_disposed != 0) throw new IOException("P2P 连接已关闭");
                        remote = _remote;
                        if (remote == null) throw new IOException("P2P 尚未建立");
                        if (_pending.Count < Window)
                        {
                            var plain = new byte[10 + n];
                            plain[0] = 3;
                            BinaryPrimitives.WriteInt64BigEndian(plain.AsSpan(1, 8), _sendSeq);
                            plain[9] = (byte)(last ? 1 : 0);
                            frame.AsSpan(offset, n).CopyTo(plain.AsSpan(10));
                            packet = Packet(plain);
                            _pending[_sendSeq++] = new Pending { Packet = packet, Sent = Environment.TickCount64 };
                        }
                        wait = _windowSignal.Task;
                    }
                    if (packet != null)
                    {
                        await _hub.SendAsync(packet, remote!);
                        break;
                    }
                    await wait.WaitAsync(ct);
                }
                offset += n;
            } while (offset < frame.Length);
            Interlocked.Add(ref BytesSent, frame.Length);
        }
        finally { _sendLock.Release(); }
    }

    private async Task TimerLoop()
    {
        long lastKeepAlive = Environment.TickCount64;
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                await Task.Delay(20, _cts.Token);
                var now = Environment.TickCount64;
                var send = new List<byte[]>();
                IPEndPoint? remote;
                bool dead = false;
                lock (_lock)
                {
                    remote = _remote;
                    if (remote != null)
                    {
                        if (_ackNeeded)
                        {
                            _ackNeeded = false;
                            var ack = new byte[9 + 32];
                            ack[0] = 4;
                            BinaryPrimitives.WriteInt64BigEndian(ack.AsSpan(1, 8), _recvSeq);
                            for (var i = 0; i < 255; i++)
                                if (_received.ContainsKey(_recvSeq + 1 + i))
                                    ack[9 + i / 8] |= (byte)(1 << (i % 8));
                            send.Add(Packet(ack));
                        }
                        foreach (var p in _pending.Values)
                        {
                            if (!p.Acked && now - p.Sent >= 300)
                            {
                                p.Sent = now;
                                send.Add(p.Packet);
                            }
                        }
                        if (now - lastKeepAlive > 1000)
                        {
                            lastKeepAlive = now;
                            send.Add(Packet([5]));
                        }
                        if (now - _lastReceived > 8000) dead = true;
                    }
                }
                if (dead) { Dispose(); break; }
                if (remote != null)
                    foreach (var p in send) await _hub.SendAsync(p, remote);
            }
        }
        catch (OperationCanceledException) { }
        catch { Dispose(); }
    }

    public void Start(Action<byte[]> receive, Action closed)
    {
        lock (_delivery)
        {
            _receive = receive;
            _closed = closed;
            while (_early.Count > 0) receive(_early.Dequeue());
        }
        if (_disposed != 0) closed();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        _hub.Remove(_id, this);
        lock (_lock)
        {
            _windowSignal.TrySetResult();
        }
        Established.TrySetResult(false);
        try { _closed?.Invoke(); } catch { }
    }
}

/// <summary>
/// Ordered logical link that starts on a relay and can move to a direct path.
/// Unacknowledged frames are retransmitted when the path changes.
/// </summary>
public sealed class AdaptiveLink : IFrameLink
{
    private sealed class PathState
    {
        public required IFrameLink Link;
        public required string Name;
        public bool Closed;
    }

    private readonly object _lock = new();
    private readonly object _deliverLock = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly SortedDictionary<long, byte[]> _unacked = new();
    private readonly Dictionary<long, byte[]> _outOfOrder = new();
    private readonly CancellationTokenSource _cts = new();
    private PathState? _relay;
    private PathState? _direct;
    private PathState? _current;
    private long _sendSeq;
    private long _recvSeq;
    private long _unackedBytes;
    private bool _ackNeeded;
    private bool _started;
    private int _disposed;
    private bool _allowDirect = true;
    private Action<byte[]>? _receive;
    private Action? _closed;
    private TaskCompletionSource _space = New();

    public event Action<string>? PathChanged;
    public long RelayBytes;
    public long DirectBytes;

    private static TaskCompletionSource New() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    public string Mode
    {
        get { lock (_lock) return _current?.Name ?? "offline"; }
    }

    public string DirectEndpoint
    {
        get { lock (_lock) return (_direct?.Link as UdpPeerLink)?.RemoteEndpoint ?? ""; }
    }

    public bool HasRelay { get { lock (_lock) return _relay is { Closed: false }; } }

    public AdaptiveLink(IFrameLink relay)
    {
        _relay = new PathState { Link = relay, Name = "relay" };
        _current = _relay;
    }

    public void Start(Action<byte[]> receive, Action closed)
    {
        _receive = receive;
        _closed = closed;
        _started = true;
        Attach(_relay!);
        _ = Task.Run(AckLoop);
    }

    private void Attach(PathState p)
    {
        p.Link.Start(OnData, () => OnPathClosed(p));
    }

    public void PrepareDirect(IFrameLink direct)
    {
        var p = new PathState { Link = direct, Name = "p2p" };
        lock (_lock)
        {
            if (_disposed != 0) return;
            _prepared[direct] = p;
        }
        Attach(p);
    }

    private readonly Dictionary<IFrameLink, PathState> _prepared = new();

    public async Task SetDirectAsync(IFrameLink direct)
    {
        PathState? prepared;
        lock (_lock) _prepared.Remove(direct, out prepared);
        var p = prepared ?? new PathState { Link = direct, Name = "p2p" };
        PathState? old;
        await _sendLock.WaitAsync();
        try
        {
            lock (_lock)
            {
                if (_disposed != 0 || !_allowDirect)
                {
                    direct.Dispose();
                    return;
                }
                old = _direct;
                _direct = p;
            }
            if (prepared == null) Attach(p);
            lock (_lock) _current = p;
            await Retransmit(p);
        }
        finally { _sendLock.Release(); }
        if (old != null)
        {
            old.Closed = true;
            old.Link.Dispose();
        }
        PathChanged?.Invoke(Mode);
    }

    public async Task ForceRelayAsync(bool relayOnly)
    {
        PathState? direct = null;
        await _sendLock.WaitAsync();
        try
        {
            PathState? relay;
            lock (_lock)
            {
                _allowDirect = !relayOnly;
                relay = _relay is { Closed: false } ? _relay : null;
                if (relayOnly && relay != null)
                {
                    direct = _direct;
                    _direct = null;
                    if (direct != null) direct.Closed = true;
                    _current = relay;
                }
            }
            if (direct != null && relay != null) await Retransmit(relay);
        }
        finally { _sendLock.Release(); }
        direct?.Link.Dispose();
        PathChanged?.Invoke(Mode);
    }

    private async Task Retransmit(PathState p)
    {
        List<byte[]> frames;
        lock (_lock) frames = _unacked.Values.ToList();
        foreach (var f in frames)
        {
            try { await p.Link.SendAsync(f); }
            catch { break; }
        }
    }

    public async Task SendAsync(byte[] frame, CancellationToken ct = default)
    {
        while (true)
        {
            Task wait;
            lock (_lock)
            {
                if (_disposed != 0) throw new IOException("节点间连接已关闭");
                if (_unackedBytes < 8 * 1024 * 1024) break;
                wait = _space.Task;
            }
            await wait.WaitAsync(ct);
        }

        await _sendLock.WaitAsync(ct);
        try
        {
            byte[] packet;
            PathState? path;
            lock (_lock)
            {
                if (_disposed != 0) throw new IOException("节点间连接已关闭");
                packet = new byte[9 + frame.Length];
                packet[0] = 0;
                BinaryPrimitives.WriteInt64BigEndian(packet.AsSpan(1, 8), _sendSeq);
                frame.CopyTo(packet, 9);
                _unacked[_sendSeq++] = packet;
                _unackedBytes += packet.Length;
                path = _current;
                if (path?.Name == "p2p") DirectBytes += frame.Length;
                else RelayBytes += frame.Length;
            }
            if (path == null) throw new IOException("没有可用的通信路径");
            try { await path.Link.SendAsync(packet, ct); }
            catch
            {
                // Path closure triggers retransmission on the remaining path.
                path.Link.Dispose();
                if (_disposed != 0) throw;
            }
        }
        finally { _sendLock.Release(); }
    }

    private void OnData(byte[] data)
    {
        if (data.Length < 9 || _disposed != 0) return;
        var seq = BinaryPrimitives.ReadInt64BigEndian(data.AsSpan(1, 8));
        if (data[0] == 1)
        {
            lock (_lock)
            {
                foreach (var k in _unacked.Keys.TakeWhile(k => k < seq).ToList())
                {
                    _unackedBytes -= _unacked[k].Length;
                    _unacked.Remove(k);
                }
                var s = _space; _space = New(); s.TrySetResult();
            }
            return;
        }
        if (data[0] != 0) return;

        lock (_deliverLock)
        {
            var deliver = new List<byte[]>();
            lock (_lock)
            {
                _ackNeeded = true;
                if (seq >= _recvSeq && !_outOfOrder.ContainsKey(seq))
                    _outOfOrder[seq] = data[9..];
                while (_outOfOrder.Remove(_recvSeq, out var f))
                {
                    _recvSeq++;
                    deliver.Add(f);
                }
            }
            foreach (var f in deliver) _receive?.Invoke(f);
        }
    }

    private void OnPathClosed(PathState p)
    {
        bool closeAll = false;
        lock (_lock)
        {
            p.Closed = true;
            if (_disposed != 0) return;
            if (_current != p) return;
            PathState? fallback = null;
            if (_direct is { Closed: false } && _allowDirect) fallback = _direct;
            else if (_relay is { Closed: false }) fallback = _relay;
            _current = fallback;
            if (fallback == null) closeAll = true;
        }
        if (closeAll)
        {
            Dispose();
            return;
        }
        _ = Task.Run(async () =>
        {
            await _sendLock.WaitAsync();
            try
            {
                PathState? current;
                lock (_lock) current = _current;
                if (current != null) await Retransmit(current);
            }
            finally { _sendLock.Release(); }
            PathChanged?.Invoke(Mode);
        });
    }

    private async Task AckLoop()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                await Task.Delay(50, _cts.Token);
                byte[]? ack = null;
                PathState? path;
                lock (_lock)
                {
                    path = _current;
                    if (_ackNeeded)
                    {
                        _ackNeeded = false;
                        ack = new byte[9];
                        ack[0] = 1;
                        BinaryPrimitives.WriteInt64BigEndian(ack.AsSpan(1, 8), _recvSeq);
                    }
                }
                if (ack != null && path != null)
                {
                    try { await path.Link.SendAsync(ack, _cts.Token); }
                    catch { }
                }
            }
        }
        catch { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        PathState? a, b;
        lock (_lock)
        {
            a = _relay; b = _direct;
            _current = null;
            _space.TrySetResult();
        }
        try { a?.Link.Dispose(); } catch { }
        try { b?.Link.Dispose(); } catch { }
        if (_started) try { _closed?.Invoke(); } catch { }
    }
}
