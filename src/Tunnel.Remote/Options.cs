namespace Tunnel.Remote;

/// <summary>
/// Deployment settings read from appsettings.json. Business configuration comes from the local console instead.
/// </summary>
public sealed class RemoteOptions
{
    public string BindAddress { get; set; } = "0.0.0.0";
    public string PublicHost { get; set; } = "127.0.0.1";
    public string PublicUrl { get; set; } = "";
    public string NodeId { get; set; } = "";
    public int ControlPort { get; set; } = 19001;
    public int P2PPort { get; set; } = 19002;
    public bool ShowSystemInfo { get; set; }
    public string SystemInfoPassword { get; set; } = "";
    public string DataDirectory { get; set; } = "data";
    // Only read to migrate clusters configured in appsettings.json by older versions; membership is now managed from the local console.
    public string ClusterSecret { get; set; } = "";
    public List<string> Peers { get; set; } = [];
    public string ControlCertificatePath { get; set; } = "";
    public string ControlCertificatePassword { get; set; } = "";
    public string UpgradeMode { get; set; } = "self";

    public Dictionary<string, string> ParsePeers()
    {
        var result = new Dictionary<string, string>();
        foreach (var p in Peers)
        {
            var i = p.IndexOf('=');
            if (i <= 0) throw new ArgumentException("远端集群 Peers 格式应为 nodeId=http://host:port");
            var id = p[..i].Trim();
            var url = p[(i + 1)..].Trim().TrimEnd('/');
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != "http" && u.Scheme != "https"))
                throw new ArgumentException("远端集群地址无效：" + p);
            if (id == NodeId) throw new ArgumentException("远端集群节点编号重复：" + id);
            result[id] = url;
        }
        return result;
    }
}
