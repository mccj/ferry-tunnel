using Tunnel.Shared;

namespace Tunnel.Local;

/// <summary>
/// Startup settings read from appsettings.json; cluster identity fields only seed a new data directory.
/// </summary>
public sealed class LocalOptions
{
    public string BindAddress { get; set; } = "127.0.0.1";
    public int AdminPort { get; set; } = 19100;
    public int ClusterPort { get; set; } = 19101;
    public string ClusterBindAddress { get; set; } = "0.0.0.0";
    public string AdvertiseUrl { get; set; } = "";
    public string AdminPassword { get; set; } = "";
    public string NodeName { get; set; } = "";
    public string ClusterId { get; set; } = "";
    public string ClusterName { get; set; } = "默认本地集群";
    public string ClusterSecret { get; set; } = "";
    public string DataDirectory { get; set; } = "data";
    public List<string> Peers { get; set; } = [];
    public int P2PPort { get; set; }
    public bool DisableP2P { get; set; }
    public bool DisableDirectLan { get; set; }
    public List<string> AllowedTargets { get; set; } = [];
    public string UpgradeSource { get; set; } = ReleaseSource.DefaultUrl;
    public string UpgradeMode { get; set; } = "self";
}

/// <summary>
/// One replicated configuration item. The highest (Clock, Writer) wins; deletions are kept as tombstones.
/// </summary>
public sealed class SyncRecord
{
    public string Kind { get; set; } = "";
    public string Id { get; set; } = "";
    public long Clock { get; set; }
    public string Writer { get; set; } = "";
    public bool Deleted { get; set; }
    public string Json { get; set; } = "";
    public string Key => Kind + "/" + Id;
    public string Stamp => Clock.ToString("D20") + ":" + Writer;
}

public sealed class RemoteDevice
{
    public string DeviceId { get; set; } = "";
    public string Name { get; set; } = "";
    public string IdentityKey { get; set; } = "";
    public string PairingToken { get; set; } = "";
    /// <summary>Remote cluster identity and cluster secret, kept so the cluster can be restarted from no nodes; empty until fetched from older remotes.</summary>
    public string PrivateKey { get; set; } = "";
    public string ClusterSecret { get; set; } = "";
    /// <summary>Remote nodes of the cluster; empty for a cluster that has no node yet.</summary>
    public List<EndpointInfo> Endpoints { get; set; } = [];
    /// <summary>Nodes whose control URL was set by hand; addresses announced by the remote must not replace it.</summary>
    public List<string> PinnedNodes { get; set; } = [];
    /// <summary>Display names given in the console, by node id; only kept locally.</summary>
    public Dictionary<string, string> NodeNames { get; set; } = [];

    public EndpointInfo Merge(EndpointInfo current, EndpointInfo announced) =>
        PinnedNodes.Contains(announced.NodeId)
            ? new EndpointInfo { NodeId = announced.NodeId, Url = current.Url, UdpHost = announced.UdpHost, UdpPort = announced.UdpPort }
            : announced;
}

/// <summary>A remote node moved out of a cluster and not yet added to another one.</summary>
public sealed class SpareNode
{
    public string Id { get; set; } = "";
    public string NodeId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string FromCluster { get; set; } = "";
    public DateTimeOffset RemovedAt { get; set; }
    /// <summary>Ticket for the identity the node prepared before leaving; empty when it was offline and its new identity is unknown.</summary>
    public string Ticket { get; set; } = "";
    public DateTimeOffset? ExpiresAt { get; set; }
}

public sealed class LocalMapping
{
    public string RemoteId { get; set; } = "";
    public Mapping Mapping { get; set; } = new();
}

public sealed class LocalNodeInfo
{
    public string NodeId { get; set; } = "";
    public string Name { get; set; } = "";
    public List<string> Addresses { get; set; } = [];
}

public sealed class HistoryEntry
{
    public string Id { get; set; } = C.Id(6);
    public DateTimeOffset Time { get; set; } = DateTimeOffset.Now;
    public string Description { get; set; } = "";
    public List<SyncRecord> Records { get; set; } = [];
}

/// <summary>
/// Everything persisted in local-v2.json.
/// </summary>
public sealed class LocalState
{
    public string NodeId { get; set; } = "";
    public string NodeName { get; set; } = "";
    public string ClusterId { get; set; } = "";
    public string ClusterName { get; set; } = "";
    public string ClusterSecret { get; set; } = "";
    public string AdminPasswordHash { get; set; } = "";
    public string ViewerPasswordHash { get; set; } = "";
    public long Clock { get; set; }
    public Dictionary<string, SyncRecord> Records { get; set; } = new();
    public List<HistoryEntry> History { get; set; } = [];
    public string WebhookUrl { get; set; } = "";
    public bool Drain { get; set; }
    public int Priority { get; set; }
    public bool EnableP2P { get; set; } = true;
    public List<string> AllowedTargets { get; set; } = [];
}

public sealed class Invitation
{
    public string ClusterId { get; set; } = "";
    public string ClusterName { get; set; } = "";
    public string ClusterSecret { get; set; } = "";
    public List<SyncRecord> Records { get; set; } = [];
    public DateTimeOffset ExpiresAt { get; set; }
}

public sealed class SyncMessage
{
    public string ClusterId { get; set; } = "";
    public string Sender { get; set; } = "";
    public long Time { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    public string Nonce { get; set; } = C.Id(12);
    public Dictionary<string, string> Versions { get; set; } = new();
    public List<SyncRecord> Records { get; set; } = [];
    public bool Response { get; set; }
}
