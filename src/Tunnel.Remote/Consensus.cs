using System.Collections.Concurrent;
using System.Text.Json;
using Tunnel.Shared;

namespace Tunnel.Remote;

public sealed class RaftEntry
{
    public long Index { get; set; }
    public long Term { get; set; }
    public RemoteCommand Command { get; set; } = new();
}

public sealed class RaftDisk
{
    public long Term { get; set; }
    public string VotedFor { get; set; } = "";
    public long SnapshotIndex { get; set; }
    public long SnapshotTerm { get; set; }
    public RemoteData Snapshot { get; set; } = new();
    public List<RaftEntry> Log { get; set; } = [];
}

public sealed class RaftMessage
{
    public string Type { get; set; } = "";
    public long Term { get; set; }
    public string From { get; set; } = "";
    public long LastIndex { get; set; }
    public long LastTerm { get; set; }
    public long PrevIndex { get; set; }
    public long PrevTerm { get; set; }
    public List<RaftEntry> Entries { get; set; } = [];
    public long Commit { get; set; }
    public bool Active { get; set; }
    public bool Success { get; set; }
    public long MatchIndex { get; set; }
    public RemoteData? Snapshot { get; set; }
    public RemoteCommand? Command { get; set; }
    public string Error { get; set; } = "";
    public long Time { get; set; }
    public string Nonce { get; set; } = "";
    public JsonElement Data { get; set; }
}

/// <summary>
/// Encrypted, replay-protected HTTP messaging between remote cluster nodes.
/// </summary>
public sealed class ClusterTransport : IDisposable
{
    private readonly HttpClient _http = new(new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(3) })
    {
        Timeout = TimeSpan.FromSeconds(20)
    };
    private volatile byte[] _key;
    private volatile IReadOnlyDictionary<string, string> _peers;
    private readonly ConcurrentDictionary<string, long> _nonces = new();
    public IReadOnlyDictionary<string, string> Peers => _peers;
    public Func<string, bool>? Blocked { get; set; }

    public ClusterTransport(string secret, Dictionary<string, string> peers)
    {
        _key = C.Key(secret, "remote-cluster-http");
        _peers = peers;
    }

    public void SetSecret(string secret) => _key = C.Key(secret, "remote-cluster-http");
    public void SetPeers(Dictionary<string, string> peers) => _peers = peers;

    public async Task<RaftMessage> SendAsync(string peer, RaftMessage m, CancellationToken ct = default)
    {
        if (Blocked?.Invoke(peer) == true) throw new IOException("集群节点不可达");
        if (!Peers.TryGetValue(peer, out var url)) throw new IOException("未知集群节点");
        return await SendToAsync(url, m, ct);
    }

    public async Task<RaftMessage> SendToAsync(string url, RaftMessage m, CancellationToken ct = default)
    {
        m.Time = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        m.Nonce = C.Id(16);
        var body = C.Seal(_key, JsonSerializer.SerializeToUtf8Bytes(m, J.Opt));
        using var content = new ByteArrayContent(body);
        using var response = await _http.PostAsync(url + "/cluster/rpc", content, ct);
        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        return Decode(bytes, false);
    }

    public RaftMessage Decode(byte[] bytes, bool checkReplay = true)
    {
        var m = JsonSerializer.Deserialize<RaftMessage>(C.Open(_key, bytes), J.Opt) ?? throw new InvalidDataException();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(now - m.Time) > 120) throw new InvalidDataException("集群消息时间偏差过大");
        if (checkReplay)
        {
            if (!_nonces.TryAdd(m.Nonce, now)) throw new InvalidDataException("重复的集群消息");
            if (_nonces.Count > 5000)
                foreach (var kv in _nonces)
                    if (now - kv.Value > 120) _nonces.TryRemove(kv.Key, out _);
        }
        return m;
    }

    public byte[] EncodeResponse(RaftMessage m)
    {
        m.Time = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        m.Nonce = C.Id(16);
        return C.Seal(_key, JsonSerializer.SerializeToUtf8Bytes(m, J.Opt));
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>
/// Compact Raft that replicates <see cref="RemoteCommand"/>s so all remote nodes agree on binding and configuration. Without peers it commits locally.
/// </summary>
public sealed class Consensus : IDisposable
{
    private readonly object _gate = new();
    private readonly string _path;
    private readonly RaftDisk _db;
    private readonly Dictionary<string, long> _next = new();
    private readonly Dictionary<string, long> _match = new();
    private readonly Dictionary<string, long> _contact = new();
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _peerLocks = new();
    private readonly SemaphoreSlim _propose = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly EventLog _log;
    private long _commit;
    private long _applied;
    private RemoteData _state;
    private string _leader = "";
    private bool _isLeader;
    private bool _ready;
    private long _electionDeadline;
    private long _leaderQuorumTime;
    private long _followerActiveTime;
    private TaskCompletionSource _changed = NewSignal();
    private volatile bool _joining;

    public string NodeId { get; }
    public ClusterTransport Transport { get; }
    public bool Clustered => Transport.Peers.Count > 0;
    public event Action<RemoteData>? Applied;

    /// <summary>A freshly joined node holds no state yet; it must not start elections until the leader has replicated to it.</summary>
    public bool Joining { get => _joining; set => _joining = value; }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Consensus(string nodeId, string path, RemoteData initial, ClusterTransport transport, EventLog log, bool joining = false)
    {
        NodeId = nodeId;
        _path = path;
        Transport = transport;
        _log = log;
        _joining = joining;
        if (File.Exists(path)) _db = Store.Load<RaftDisk>(path);
        else
        {
            _db = new RaftDisk { Snapshot = initial };
            Save();
        }
        _state = J.Clone(_db.Snapshot);
        _commit = _applied = _db.SnapshotIndex;
        ResetElection();
    }

    public void Start()
    {
        if (!Clustered && !_joining)
        {
            lock (_gate)
            {
                _db.Term++;
                _isLeader = true;
                _ready = true;
                _leader = NodeId;
                // Uncommitted entries from a previous single-node run are discarded.
                _db.Log.RemoveAll(e => e.Index > _commit);
                Save();
            }
        }
        // Membership can change at runtime, so the loop runs even for a single node.
        _ = Task.Run(Loop);
    }

    private void Save() => Store.Save(_path, _db);
    private int Majority => (Transport.Peers.Count + 1) / 2 + 1;

    public const string NotMember = "不是远端集群成员";
    private readonly Dictionary<string, long> _rejectedSince = [];
    private int _expelled;

    /// <summary>Raised once when most peers keep rejecting this node: it was removed while it could not learn about it.</summary>
    public event Action? Expelled;

    // Called under _gate with every reply from a peer.
    private void NoteReply(string peer, RaftMessage r)
    {
        var now = Environment.TickCount64;
        if (r.Error != NotMember)
        {
            _rejectedSince.Remove(peer);
            return;
        }
        _rejectedSince.TryAdd(peer, now);
        var peers = Transport.Peers;
        var rejecting = _rejectedSince.Count(kv => peers.ContainsKey(kv.Key) && now - kv.Value >= 10000);
        if (peers.Count > 0 && rejecting * 2 > peers.Count && Interlocked.Exchange(ref _expelled, 1) == 0)
            _ = Task.Run(() => Expelled?.Invoke());
    }

    private long LastIndex => _db.Log.Count > 0 ? _db.Log[^1].Index : _db.SnapshotIndex;
    private long LastTerm => _db.Log.Count > 0 ? _db.Log[^1].Term : _db.SnapshotTerm;

    private long? TermAt(long index)
    {
        if (index == _db.SnapshotIndex) return _db.SnapshotTerm;
        if (index < _db.SnapshotIndex) return null;
        var offset = index - _db.SnapshotIndex - 1;
        if (offset >= 0 && offset < _db.Log.Count) return _db.Log[(int)offset].Term;
        return null;
    }

    private void ResetElection() => _electionDeadline = Environment.TickCount64 + Random.Shared.Next(1400, 2600);

    /// <summary>Called when this node became the only member: it can take over without waiting for the election timeout.</summary>
    public void ElectNow() { lock (_gate) _electionDeadline = 0; }

    private void Signal()
    {
        var c = _changed;
        _changed = NewSignal();
        c.TrySetResult();
    }

    public RemoteData State { get { lock (_gate) return _state; } }
    public string Leader { get { lock (_gate) return _leader; } }
    public bool IsLeader { get { lock (_gate) return _isLeader; } }
    public long Term { get { lock (_gate) return _db.Term; } }

    public bool Available
    {
        get
        {
            lock (_gate)
            {
                if (!Clustered) return true;
                var now = Environment.TickCount64;
                if (_isLeader) return _ready && now - _leaderQuorumTime < 3000;
                return _leader.Length > 0 && now - _followerActiveTime < 3000;
            }
        }
    }

    private void BecomeFollower(long term, string leader = "")
    {
        var changed = _db.Term != term;
        if (term > _db.Term)
        {
            _db.Term = term;
            _db.VotedFor = "";
        }
        if (_isLeader) _log.Info("集群", $"节点 {NodeId} 转为跟随节点");
        _isLeader = false;
        _ready = false;
        _leader = leader;
        if (changed) Save();
        Signal();
    }

    private async Task Loop()
    {
        long lastHeartbeat = 0;
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(100, _cts.Token);
                var now = Environment.TickCount64;
                bool heartbeat = false, elect = false;
                lock (_gate)
                {
                    if (_isLeader)
                    {
                        if (now - lastHeartbeat >= 350)
                        {
                            heartbeat = true;
                            lastHeartbeat = now;
                        }
                    }
                    else if (!_joining && now >= _electionDeadline)
                    {
                        elect = true;
                        ResetElection();
                    }
                }
                if (heartbeat) Broadcast();
                if (elect) _ = Task.Run(Elect);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _log.Warn("集群", ex.Message); }
        }
    }

    private async Task Elect()
    {
        RaftMessage req;
        lock (_gate)
        {
            if (_isLeader) return;
            _db.Term++;
            _db.VotedFor = NodeId;
            _leader = "";
            _ready = false;
            Save();
            req = new RaftMessage { Type = "vote", Term = _db.Term, From = NodeId, LastIndex = LastIndex, LastTerm = LastTerm };
        }

        var votes = 1;
        lock (_gate)
        {
            if (votes >= Majority)
            {
                if (_db.Term == req.Term && !_isLeader) BecomeLeader();
                return;
            }
        }
        var tasks = Transport.Peers.Keys.Select(async p =>
        {
            try
            {
                using var t = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                t.CancelAfter(1000);
                var r = await Transport.SendAsync(p, J.Clone(req), t.Token);
                lock (_gate)
                {
                    NoteReply(p, r);
                    if (r.Term > _db.Term) { BecomeFollower(r.Term); return; }
                    if (_db.Term != req.Term || _isLeader) return;
                    if (r.Success && ++votes >= Majority) BecomeLeader();
                }
            }
            catch { }
        });
        await Task.WhenAll(tasks);
    }

    private void BecomeLeader()
    {
        _isLeader = true;
        _ready = false;
        _leader = NodeId;
        _contact.Clear();
        foreach (var p in Transport.Peers.Keys)
        {
            _next[p] = LastIndex + 1;
            _match[p] = 0;
        }
        _db.Log.Add(new RaftEntry { Index = LastIndex + 1, Term = _db.Term, Command = new RemoteCommand { Type = "noop" } });
        Save();
        _log.Info("集群", $"节点 {NodeId} 成为远端集群主节点，任期 {_db.Term}");
        if (!Clustered)
        {
            _commit = LastIndex;
            Apply();
            _ready = true;
            return;
        }
        _ = Task.Run(Broadcast);
    }

    private void Broadcast()
    {
        foreach (var p in Transport.Peers.Keys)
            _ = Task.Run(() => Replicate(p));
    }

    private async Task Replicate(string peer)
    {
        var sem = _peerLocks.GetOrAdd(peer, _ => new SemaphoreSlim(1, 1));
        if (!await sem.WaitAsync(0)) return;
        try
        {
            for (var round = 0; round < 20 && !_cts.IsCancellationRequested; round++)
            {
                RaftMessage req;
                lock (_gate)
                {
                    if (!_isLeader) return;
                    var next = _next.GetValueOrDefault(peer, LastIndex + 1);
                    var prev = next - 1;
                    req = new RaftMessage
                    {
                        Type = "append",
                        Term = _db.Term,
                        From = NodeId,
                        Commit = _commit,
                        Active = _ready && (Environment.TickCount64 - _leaderQuorumTime < 3000)
                    };
                    if (prev < _db.SnapshotIndex)
                    {
                        req.Type = "snapshot";
                        req.PrevIndex = _db.SnapshotIndex;
                        req.PrevTerm = _db.SnapshotTerm;
                        req.Snapshot = J.Clone(_db.Snapshot);
                    }
                    else
                    {
                        req.PrevIndex = prev;
                        req.PrevTerm = TermAt(prev) ?? 0;
                        req.Entries = _db.Log.Where(e => e.Index >= next).Take(32).Select(J.Clone).ToList();
                    }
                }

                var started = Environment.TickCount64;
                RaftMessage res;
                using (var t = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token))
                {
                    t.CancelAfter(1500);
                    res = await Transport.SendAsync(peer, req, t.Token);
                }

                bool again = false;
                lock (_gate)
                {
                    NoteReply(peer, res);
                    if (res.Term > _db.Term) { BecomeFollower(res.Term); return; }
                    if (!_isLeader || res.Term != _db.Term) return;
                    _contact[peer] = started;
                    UpdateQuorum();

                    if (res.Success)
                    {
                        _match[peer] = Math.Max(_match.GetValueOrDefault(peer), res.MatchIndex);
                        _next[peer] = _match[peer] + 1;
                        AdvanceCommit();
                        again = _match[peer] < LastIndex;
                    }
                    else
                    {
                        var current = _next.GetValueOrDefault(peer, 1);
                        var suggested = res.MatchIndex + 1;
                        _next[peer] = Math.Max(1, Math.Min(current - 1, suggested));
                        again = true;
                    }
                }
                if (!again) break;
            }
        }
        catch { }
        finally { sem.Release(); }
    }

    private void UpdateQuorum()
    {
        var now = Environment.TickCount64;
        var times = _contact.Values.Where(t => now - t < 3000).OrderByDescending(t => t).ToList();
        // Self counts as one.
        if (times.Count + 1 >= Majority)
            _leaderQuorumTime = times.Count == 0 ? now : times[Majority - 2];
    }

    private void AdvanceCommit()
    {
        for (var n = LastIndex; n > _commit; n--)
        {
            if (TermAt(n) != _db.Term) continue;
            var count = 1 + Transport.Peers.Keys.Count(p => _match.GetValueOrDefault(p) >= n);
            if (count >= Majority)
            {
                _commit = n;
                Apply();
                _ready = true;
                break;
            }
        }
    }

    private void Apply()
    {
        var changed = false;
        while (_applied < _commit)
        {
            var idx = _applied + 1;
            var entry = _db.Log.FirstOrDefault(e => e.Index == idx);
            if (entry == null) break;
            var copy = J.Clone(_state);
            try { Execute(copy, entry.Command); }
            catch (Exception ex) { _log.Warn("集群", "配置变更未执行：" + ex.Message); }
            _state = copy;
            _applied = idx;
            changed = true;
        }
        if (changed)
        {
            var term = TermAt(_applied) ?? _db.SnapshotTerm;
            _db.SnapshotIndex = _applied;
            _db.SnapshotTerm = term;
            _db.Snapshot = J.Clone(_state);
            _db.Log.RemoveAll(e => e.Index <= _applied);
            Save();
            Notify(_state);
        }
        Signal();
    }

    private void Notify(RemoteData state)
    {
        try { Applied?.Invoke(state); } catch (Exception ex) { _log.Warn("集群", ex.Message); }
    }

    public static void Execute(RemoteData s, RemoteCommand c)
    {
        switch (c.Type)
        {
            case "noop":
                break;
            case "claim":
                if (!string.IsNullOrEmpty(s.OwnerClusterId))
                {
                    if (s.OwnerClusterId == c.ClusterId && C.Eq(s.OwnerCredentialHash, c.CredentialHash)) return;
                    throw new InvalidOperationException("该远端设备已被其他本地或本地集群添加");
                }
                if (!C.Eq(s.PairingToken, c.PairingToken)) throw new InvalidOperationException("配对信息已失效，请从远端获取新的加密请求信息");
                if (DateTimeOffset.UtcNow > s.PairingExpiresAt) throw new InvalidOperationException("配对信息已过期，请从远端获取新的加密请求信息");
                s.OwnerClusterId = c.ClusterId;
                s.OwnerClusterName = c.ClusterName;
                s.OwnerCredentialHash = c.CredentialHash;
                s.UdpKey = c.UdpKey;
                s.BoundAt = DateTimeOffset.UtcNow;
                s.Generation++;
                s.Config = new RemoteConfig { Settings = PreserveSettings(s.Config.Settings) };
                s.BlockedLocalNodes = [];
                break;
            case "config":
                CheckOwner(s, c);
                s.Config = c.Config ?? throw new InvalidOperationException("缺少配置");
                break;
            case "release":
                CheckOwner(s, c);
                ClearOwner(s, c);
                break;
            case "reset":
                ClearOwner(s, c);
                break;
            case "block":
                CheckOwner(s, c);
                if (!s.BlockedLocalNodes.Contains(c.NodeId)) s.BlockedLocalNodes.Add(c.NodeId);
                break;
            case "unblock":
                CheckOwner(s, c);
                s.BlockedLocalNodes.Remove(c.NodeId);
                break;
            case "members":
                if (s.Members.Count > 0) return;
                s.Members = c.Members is { Count: > 0 } ? new(c.Members) : throw new InvalidOperationException("缺少集群成员");
                break;
            case "member.set":
                if (string.IsNullOrWhiteSpace(c.NodeId) || string.IsNullOrWhiteSpace(c.Url)) throw new InvalidOperationException("缺少节点编号或地址");
                s.Members[c.NodeId] = c.Url;
                break;
            case "member.remove":
                if (!s.Members.ContainsKey(c.NodeId)) throw new InvalidOperationException("远端集群中没有节点 " + c.NodeId);
                if (s.Members.Count <= 1) throw new InvalidOperationException("远端集群至少需要保留一个节点");
                s.Members.Remove(c.NodeId);
                break;
            default:
                throw new InvalidOperationException("未知操作");
        }
    }

    private static RemoteSettings PreserveSettings(RemoteSettings old)
    {
        // Binding changes drop mappings but keep what the remote operator chose: name, system-info access and the allowed port range.
        return new RemoteSettings
        {
            Name = old.Name,
            ShowSystemInfo = old.ShowSystemInfo,
            SystemInfoPasswordHash = old.SystemInfoPasswordHash,
            SystemInfoAllowIps = [.. old.SystemInfoAllowIps],
            MinPort = old.MinPort,
            MaxPort = old.MaxPort
        };
    }

    private static void CheckOwner(RemoteData s, RemoteCommand c)
    {
        if (string.IsNullOrEmpty(s.OwnerClusterId) || s.OwnerClusterId != c.ClusterId || !C.Eq(s.OwnerCredentialHash, c.CredentialHash))
            throw new InvalidOperationException("本地集群无权操作此远端设备");
    }

    private static void ClearOwner(RemoteData s, RemoteCommand c)
    {
        s.OwnerClusterId = "";
        s.OwnerClusterName = "";
        s.OwnerCredentialHash = "";
        s.UdpKey = "";
        s.BoundAt = null;
        s.Generation++;
        s.Config = new RemoteConfig { Settings = PreserveSettings(s.Config.Settings) };
        s.BlockedLocalNodes = [];
        Rotate(s, c);
    }

    private static void Rotate(RemoteData s, RemoteCommand c)
    {
        s.PairingToken = c.NewPairingToken;
        s.PairingExpiresAt = c.NewPairingExpiresAt;
    }

    public async Task SubmitAsync(RemoteCommand command, CancellationToken ct = default)
    {
        string leader;
        bool self;
        lock (_gate) { leader = _leader; self = _isLeader; }
        if (self)
        {
            await SubmitLeaderAsync(command, ct);
            return;
        }
        if (string.IsNullOrEmpty(leader)) throw new InvalidOperationException("远端集群正在选举，请稍后重试");
        var res = await Transport.SendAsync(leader, new RaftMessage { Type = "submit", From = NodeId, Command = command }, ct);
        if (!res.Success) throw new InvalidOperationException(string.IsNullOrEmpty(res.Error) ? "远端集群提交失败" : res.Error);
        // A node that removed itself is no longer replicated to and would never apply it.
        if (command.Type == "member.remove" && command.NodeId == NodeId) return;

        // Wait until this node has applied the committed change.
        var deadline = Environment.TickCount64 + 3000;
        while (Environment.TickCount64 < deadline)
        {
            lock (_gate) { if (_applied >= res.MatchIndex) return; }
            await Task.Delay(30, ct);
        }
    }

    private async Task SubmitLeaderAsync(RemoteCommand command, CancellationToken ct)
    {
        await _propose.WaitAsync(ct);
        try
        {
            long index, term;
            lock (_gate)
            {
                if (!_isLeader || !_ready) throw new InvalidOperationException("远端集群正在选举，请稍后重试");
                if (Clustered && Environment.TickCount64 - _leaderQuorumTime >= 3000)
                    throw new InvalidOperationException("远端集群未达到多数节点在线，暂时无法修改");
                Execute(J.Clone(_state), command);
                term = _db.Term;
                index = LastIndex + 1;
                _db.Log.Add(new RaftEntry { Index = index, Term = term, Command = J.Clone(command) });
                Save();
                if (!Clustered)
                {
                    _commit = index;
                    Apply();
                    return;
                }
            }
            Broadcast();
            var deadline = Environment.TickCount64 + 6000;
            while (true)
            {
                Task changed;
                lock (_gate)
                {
                    if (_applied >= index)
                    {
                        // If leadership changed, the applied entry could differ.
                        if (_db.Term == term && _isLeader) return;
                        throw new InvalidOperationException("远端集群主节点发生变化，请重试");
                    }
                    if (!_isLeader || _db.Term != term)
                        throw new InvalidOperationException("远端集群主节点发生变化，请重试");
                    changed = _changed.Task;
                }
                if (Environment.TickCount64 >= deadline)
                {
                    lock (_gate)
                    {
                        if (_isLeader && _db.Term == term) BecomeFollower(_db.Term);
                    }
                    throw new TimeoutException("远端集群未能确认配置，请检查节点连接");
                }
                try { await changed.WaitAsync(TimeSpan.FromMilliseconds(200), ct); }
                catch (TimeoutException) { }
                Broadcast();
            }
        }
        finally { _propose.Release(); }
    }

    public async Task<RaftMessage> HandleAsync(RaftMessage m)
    {
        if (m.Type == "submit")
        {
            try
            {
                if (m.Command == null) throw new InvalidOperationException("缺少操作");
                await SubmitLeaderAsync(m.Command, _cts.Token);
                lock (_gate) return new RaftMessage { Success = true, Term = _db.Term, MatchIndex = _applied };
            }
            catch (Exception ex)
            {
                lock (_gate) return new RaftMessage { Success = false, Term = _db.Term, Error = ex.Message };
            }
        }

        lock (_gate)
        {
            // A removed node still holds the secret; ignoring it keeps its stale terms from disrupting the cluster.
            if (m.Type is "vote" or "append" or "snapshot" && !Transport.Peers.ContainsKey(m.From))
                return new RaftMessage { Term = _db.Term, Error = NotMember };

            if (m.Type == "vote")
            {
                if (m.Term < _db.Term) return new RaftMessage { Term = _db.Term };
                if (m.Term > _db.Term) BecomeFollower(m.Term);
                var upToDate = m.LastTerm > LastTerm || (m.LastTerm == LastTerm && m.LastIndex >= LastIndex);
                var grant = upToDate && (_db.VotedFor == "" || _db.VotedFor == m.From);
                if (grant)
                {
                    _db.VotedFor = m.From;
                    ResetElection();
                    Save();
                }
                return new RaftMessage { Term = _db.Term, Success = grant };
            }

            if (m.Type is "append" or "snapshot")
            {
                if (m.Term < _db.Term) return new RaftMessage { Term = _db.Term };
                if (m.Term > _db.Term || _isLeader || _leader != m.From)
                    BecomeFollower(m.Term, m.From);
                _leader = m.From;
                ResetElection();

                if (m.Type == "snapshot")
                {
                    if (m.Snapshot != null && m.PrevIndex > _commit)
                    {
                        var remaining = new List<RaftEntry>();
                        if (TermAt(m.PrevIndex) == m.PrevTerm)
                            remaining = _db.Log.Where(e => e.Index > m.PrevIndex).ToList();
                        _db.SnapshotIndex = m.PrevIndex;
                        _db.SnapshotTerm = m.PrevTerm;
                        _db.Snapshot = J.Clone(m.Snapshot);
                        _db.Log = remaining;
                        _state = J.Clone(m.Snapshot);
                        _commit = _applied = m.PrevIndex;
                        Save();
                        Notify(_state);
                        Signal();
                    }
                    if (m.Active) _followerActiveTime = Environment.TickCount64;
                    return new RaftMessage { Term = _db.Term, Success = true, MatchIndex = Math.Max(_applied, 0) };
                }

                if (m.PrevIndex < _db.SnapshotIndex)
                {
                    // Skip entries already covered by the snapshot.
                    var skip = _db.SnapshotIndex;
                    m.Entries = m.Entries.Where(e => e.Index > skip).ToList();
                    m.PrevIndex = skip;
                    m.PrevTerm = _db.SnapshotTerm;
                }

                var prevTerm = TermAt(m.PrevIndex);
                if (prevTerm == null || prevTerm != m.PrevTerm)
                {
                    return new RaftMessage
                    {
                        Term = _db.Term,
                        Success = false,
                        MatchIndex = Math.Min(LastIndex, Math.Max(0, m.PrevIndex - 1))
                    };
                }

                var dirty = false;
                foreach (var e in m.Entries)
                {
                    var existing = TermAt(e.Index);
                    if (existing != null)
                    {
                        if (existing == e.Term) continue;
                        _db.Log.RemoveAll(x => x.Index >= e.Index);
                    }
                    _db.Log.Add(e);
                    dirty = true;
                }
                if (dirty) Save();

                var lastNew = m.Entries.Count > 0 ? m.Entries[^1].Index : m.PrevIndex;
                if (m.Commit > _commit)
                {
                    _commit = Math.Max(_commit, Math.Min(m.Commit, lastNew));
                    Apply();
                }
                if (m.Active && _applied >= m.Commit) _followerActiveTime = Environment.TickCount64;
                else if (m.Active && _applied == LastIndex) _followerActiveTime = Environment.TickCount64;

                return new RaftMessage { Term = _db.Term, Success = true, MatchIndex = lastNew };
            }
            return new RaftMessage { Term = _db.Term, Error = "未知集群请求" };
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        Transport.Dispose();
    }
}
