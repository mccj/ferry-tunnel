using System.Collections.Concurrent;

namespace Tunnel.Shared;

public sealed class SessionStore
{
    private sealed record Session(DateTimeOffset Expires, string Role, string Stamp);
    private sealed class Failure
    {
        public int Count;
        public DateTimeOffset Until;
    }

    private readonly ConcurrentDictionary<string, Session> _sessions = new();
    private readonly ConcurrentDictionary<string, Failure> _failures = new();

    public bool IsLocked(string ip)
    {
        if (!_failures.TryGetValue(ip, out var f)) return false;
        lock (f)
        {
            if (f.Until > DateTimeOffset.UtcNow) return true;
            if (f.Until != default)
            {
                _failures.TryRemove(ip, out _);
            }
            return false;
        }
    }

    public void Fail(string ip)
    {
        var f = _failures.GetOrAdd(ip, _ => new Failure());
        lock (f)
        {
            f.Count++;
            if (f.Count >= 5) f.Until = DateTimeOffset.UtcNow.AddMinutes(5);
        }
    }

    public string Create(string ip, string role = "admin", string stamp = "")
    {
        _failures.TryRemove(ip, out _);
        foreach (var kv in _sessions)
            if (kv.Value.Expires < DateTimeOffset.UtcNow) _sessions.TryRemove(kv.Key, out _);
        var token = C.Id(32);
        _sessions[token] = new Session(DateTimeOffset.UtcNow.AddHours(8), role, stamp);
        return token;
    }

    public string? Check(string? token, string stamp = "")
    {
        if (string.IsNullOrEmpty(token)) return null;
        if (!_sessions.TryGetValue(token, out var s)) return null;
        if (s.Expires < DateTimeOffset.UtcNow || s.Stamp != stamp)
        {
            _sessions.TryRemove(token, out _);
            return null;
        }
        return s.Role;
    }

    public void Remove(string? token)
    {
        if (token != null) _sessions.TryRemove(token, out _);
    }

    public void Clear() => _sessions.Clear();
}
