namespace Tunnel.Shared;

/// <summary>
/// Replicated remote state: binding owner, pairing token and the published configuration.
/// </summary>
public sealed class RemoteData
{
    public string OwnerClusterId { get; set; } = "";
    public string OwnerClusterName { get; set; } = "";
    public string OwnerCredentialHash { get; set; } = "";
    public string UdpKey { get; set; } = "";
    public DateTimeOffset? BoundAt { get; set; }
    public string PairingToken { get; set; } = "";
    public DateTimeOffset PairingExpiresAt { get; set; }
    public long Generation { get; set; }
    public RemoteConfig Config { get; set; } = new();
    public List<string> BlockedLocalNodes { get; set; } = [];
    /// <summary>Remote cluster members (node id → control URL); empty for a remote that never formed a cluster.</summary>
    public Dictionary<string, string> Members { get; set; } = [];
}

/// <summary>
/// The only way to change <see cref="RemoteData"/>; applied in log order on every remote node.
/// </summary>
public sealed class RemoteCommand
{
    public string Type { get; set; } = "noop";
    public string ClusterId { get; set; } = "";
    public string ClusterName { get; set; } = "";
    public string CredentialHash { get; set; } = "";
    public string UdpKey { get; set; } = "";
    public string PairingToken { get; set; } = "";
    public string NodeId { get; set; } = "";
    public string Url { get; set; } = "";
    public Dictionary<string, string>? Members { get; set; }
    public RemoteConfig? Config { get; set; }
    public string NewPairingToken { get; set; } = "";
    public DateTimeOffset NewPairingExpiresAt { get; set; }
}

/// <summary>
/// Sent by a local node in the <c>auth</c> call to prove it belongs to the owning local cluster.
/// </summary>
public sealed class LocalIdentityInfo
{
    public string ClusterId { get; set; } = "";
    public string ClusterName { get; set; } = "";
    public string NodeId { get; set; } = "";
    public string NodeName { get; set; } = "";
    public string Credential { get; set; } = "";
    public string PairingToken { get; set; } = "";
    public bool Claim { get; set; }
    public int Protocol { get; set; } = C.Protocol;
}

public static class Credentials
{
    public static string ForRemote(string clusterSecret, string deviceId) => C.Mac(clusterSecret, "owner:" + deviceId);
    public static string Hash(string credential) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(credential)));
}
