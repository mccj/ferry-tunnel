using System.Text.Json;
using Tunnel.Shared;

namespace Tunnel.Local;

public sealed partial class LocalRuntime
{
    public void ClearDiscovered(string id) => _discovered.TryRemove(id, out _);

    public EndpointInfo? Discovered(string id, string nodeId) =>
        _discovered.TryGetValue(id, out var list) ? list.FirstOrDefault(e => e.NodeId == nodeId) : null;

    public Mux? LinkFor(string remoteId, string remoteNode) =>
        _links.TryGetValue(remoteId + "/" + remoteNode, out var l) && l.Mux is { IsClosed: false } ? l.Mux : null;

    public void DisconnectPeer(string id)
    {
        if (_peers.TryRemove(id, out var p)) p.Dispose();
    }

    public object Snapshot()
    {
        lock (_gate)
        {
            var remotes = List<RemoteDevice>("remote").Select(r => new
            {
                r.DeviceId,
                r.Name,
                r.Endpoints,
                r.PinnedNodes,
                r.NodeNames,
                hasIdentity = r.PrivateKey.Length > 0,
                online = Connected(r.DeviceId).Count > 0,
                publishError = PublishErrors.GetValueOrDefault(r.DeviceId),
                settings = Mask(Get<RemoteSettings>("settings", r.DeviceId) ?? new RemoteSettings()),
                hasSystemInfoPassword = !string.IsNullOrEmpty(Get<RemoteSettings>("settings", r.DeviceId)?.SystemInfoPasswordHash),
                links = _links.Values.Where(l => l.RemoteId == r.DeviceId).Select(l => new
                {
                    nodeId = l.Endpoint.NodeId,
                    url = l.Endpoint.Url,
                    online = l.Mux is { IsClosed: false },
                    latencyMs = l.LatencyMs,
                    error = l.Error
                }).ToList()
            }).ToList();

            var certificates = List<CertificateInfo>("certificate").Select(c =>
            {
                try
                {
                    using var cert = c.Load();
                    return new { c.Id, c.Name, subject = cert.Subject, expires = cert.NotAfter, valid = true };
                }
                catch
                {
                    return new { c.Id, c.Name, subject = "", expires = DateTime.MinValue, valid = false };
                }
            }).ToList();

            var nodes = List<LocalNodeInfo>("node");
            var peers = nodes.Where(n => n.NodeId != _state.NodeId).Select(n =>
            {
                _peers.TryGetValue(n.NodeId, out var p);
                _peerSync.TryGetValue(n.NodeId, out var sync);
                return new
                {
                    n.NodeId,
                    n.Name,
                    n.Addresses,
                    path = p is { Mux.IsClosed: false } ? p.Link.Mode : sync?.Path ?? "offline",
                    directEndpoint = p?.Link.DirectEndpoint ?? "",
                    relayBytes = p?.Link.RelayBytes ?? 0,
                    directBytes = p?.Link.DirectBytes ?? 0,
                    lastSync = sync?.Time,
                    error = sync?.Error ?? ""
                };
            }).ToList();

            // Include discovered peers that have not yet appeared in node records.
            foreach (var kv in _peerSync)
            {
                if (nodes.Any(n => n.NodeId == kv.Key)) continue;
                _peers.TryGetValue(kv.Key, out var p);
                peers.Add(new
                {
                    NodeId = kv.Key,
                    Name = kv.Key,
                    Addresses = new List<string>(),
                    path = p is { Mux.IsClosed: false } ? p.Link.Mode : kv.Value.Path,
                    directEndpoint = p?.Link.DirectEndpoint ?? "",
                    relayBytes = p?.Link.RelayBytes ?? 0,
                    directBytes = p?.Link.DirectBytes ?? 0,
                    lastSync = (DateTimeOffset?)kv.Value.Time,
                    error = kv.Value.Error
                });
            }

            return new
            {
                node = new
                {
                    _state.NodeId,
                    _state.NodeName,
                    _state.ClusterId,
                    _state.ClusterName,
                    _state.Drain,
                    _state.Priority,
                    _state.EnableP2P,
                    _state.WebhookUrl,
                    _state.AllowedTargets,
                    hasViewerPassword = !string.IsNullOrEmpty(_state.ViewerPasswordHash),
                    version = C.Version,
                    startedAt = StartedAt,
                    active = Volatile.Read(ref _activeForwarding),
                    p2pPort = Udp.Port,
                    publicEndpoints = Udp.PublicEndpoints.ToDictionary()
                },
                remotes,
                spares = List<SpareNode>("spare").OrderBy(s => s.RemovedAt).Select(s => new
                {
                    s.Id,
                    s.NodeId,
                    s.Name,
                    s.Url,
                    s.FromCluster,
                    s.RemovedAt,
                    s.ExpiresAt,
                    hasTicket = s.Ticket.Length > 0 && s.ExpiresAt > DateTimeOffset.UtcNow
                }),
                mappings = List<LocalMapping>("mapping"),
                certificates,
                services = List<PrivateService>("service"),
                visitors = List<Visitor>("visitor"),
                visitorErrors = VisitorErrors.ToDictionary(),
                nodes,
                peers,
                health = Health.ToDictionary()
            };
        }
    }

    private static RemoteSettings Mask(RemoteSettings s)
    {
        s.SystemInfoPasswordHash = "";
        return s;
    }

    public void RestoreHistory(string id)
    {
        List<SyncRecord> records;
        lock (_gate)
        {
            var h = _state.History.FirstOrDefault(x => x.Id == id) ?? throw new ArgumentException("历史记录不存在");
            records = h.Records.Select(J.Clone).ToList();
        }
        ReplaceBusiness("回滚配置到历史版本", records);
    }

    private void ReplaceBusiness(string description, List<SyncRecord> records)
    {
        Change(description, e =>
        {
            var wanted = records.Where(r => IsBusiness(r) && !r.Deleted).ToDictionary(r => r.Key);
            lock (_gate)
            {
                foreach (var current in _state.Records.Values.Where(IsBusiness).Where(r => !r.Deleted).ToList())
                    if (!wanted.ContainsKey(current.Key)) e.Delete(current.Kind, current.Id);
                foreach (var r in wanted.Values)
                {
                    using var doc = JsonDocument.Parse(r.Json);
                    e.Put(r.Kind, r.Id, doc.RootElement.Clone());
                }
            }
        });
    }

    public BackupData ExportBackup()
    {
        lock (_gate)
            return new BackupData
            {
                ClusterId = _state.ClusterId,
                ClusterName = _state.ClusterName,
                ClusterSecret = _state.ClusterSecret,
                Records = _state.Records.Values.Where(r => IsBusiness(r) && !r.Deleted).Select(J.Clone).ToList()
            };
    }

    public void ImportBackup(BackupData backup)
    {
        lock (_gate)
        {
            var hasRemotes = _state.Records.Values.Any(r => r.Kind == "remote" && !r.Deleted);
            if (!hasRemotes && !string.IsNullOrEmpty(backup.ClusterId))
            {
                _state.ClusterId = backup.ClusterId;
                _state.ClusterName = backup.ClusterName;
                _state.ClusterSecret = backup.ClusterSecret;
            }
            else if (hasRemotes && backup.ClusterId != _state.ClusterId)
            {
                throw new InvalidOperationException("备份属于其他本地集群，请在未添加远端的本地节点上恢复");
            }
            ReplaceBusiness("导入加密备份", backup.Records);
            SaveLocked();
        }
    }

    public void UpdateLocalSettings(JsonElement b)
    {
        lock (_gate)
        {
            var name = b.TryGetProperty("nodeName", out var n) ? n.GetString() ?? "" : _state.NodeName;
            if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("节点名称不能为空");
            var webhook = b.TryGetProperty("webhookUrl", out var w) ? w.GetString() ?? "" : _state.WebhookUrl;
            if (webhook.Length > 0 && (!Uri.TryCreate(webhook, UriKind.Absolute, out var u) || (u.Scheme != "http" && u.Scheme != "https")))
                throw new ArgumentException("告警 Webhook 必须是 HTTP 或 HTTPS 地址");
            var allowed = b.TryGetProperty("allowedTargets", out var a) ? a.As<List<string>>() ?? [] : _state.AllowedTargets;
            _state.NodeName = name.Trim();
            _state.WebhookUrl = webhook.Trim();
            _state.AllowedTargets = allowed.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()).ToList();
            if (b.TryGetProperty("drain", out var d)) _state.Drain = d.GetBoolean();
            if (b.TryGetProperty("priority", out var p)) _state.Priority = p.GetInt32();
            if (b.TryGetProperty("enableP2P", out var ep)) _state.EnableP2P = ep.GetBoolean();
            SaveLocked();
        }
        RegisterSelf();
        Log.Audit("修改本地节点设置");
    }

    public void SetPassword(string role, string hash)
    {
        lock (_gate)
        {
            if (role == "viewer") _state.ViewerPasswordHash = hash;
            else if (role == "admin") _state.AdminPasswordHash = hash;
            else throw new ArgumentException("角色无效");
            SaveLocked();
        }
    }
}
