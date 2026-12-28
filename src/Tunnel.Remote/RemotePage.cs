using System.Net;
using System.Runtime.InteropServices;
using Tunnel.Shared;

namespace Tunnel.Remote;

public static class RemotePage
{
    public static string Default(RemoteRuntime rt, string ticket, DateTimeOffset ticketExpiresAt)
    {
        var now = DateTimeOffset.Now;
        var state = rt.Consensus.State;

        var server = Grid(
            ("主机名", Environment.MachineName),
            ("操作系统", RuntimeInformation.OSDescription),
            ("系统架构", $"{RuntimeInformation.OSArchitecture} / {Environment.ProcessorCount} 核"),
            ("服务器时间", $"{now:yyyy-MM-dd HH:mm:ss} (UTC{now:zzz})"),
            ("时区", TimeZoneInfo.Local.DisplayName),
            ("服务状态", !rt.Consensus.Clustered ? "正常（单节点）" : rt.Consensus.Available ? "正常（集群）" : "不可用（集群失去多数节点）"));

        var program = Grid(
            ("程序版本", $"ferry-tunnel {C.Version}"),
            ("通信协议", $"v{C.Protocol}"),
            ("运行环境", RuntimeInformation.FrameworkDescription),
            ("运行标识", $"{RuntimeInformation.RuntimeIdentifier} / 进程 {RuntimeInformation.ProcessArchitecture}"),
            ("启动时间", rt.StartedAt.ToString("yyyy-MM-dd HH:mm:ss")),
            ("已运行", Duration(now - rt.StartedAt)),
            ("进程内存", Bytes(Environment.WorkingSet)),
            ("设备编号", rt.DeviceId),
            ("远端节点", rt.NodeId));

        var bound = !string.IsNullOrEmpty(state.OwnerClusterId);
        var portItems = new List<(string, string?)>
        {
            ("控制端口 TCP", $"{rt.Options.ControlPort}（本地连接和本页面共用）")
        };
        if (bound)
        {
            void Fixed(string label, string kind, int port)
            {
                var key = $"{kind}:{port}";
                if (rt.IsListening(key)) portItems.Add((label, port.ToString()));
                else if (rt.ListenerErrors.TryGetValue(key, out var error)) portItems.Add((label, $"{port} 监听失败：{error}"));
            }
            Fixed("P2P 地址发现 UDP", "p2p", rt.Options.P2PPort);
            var (tcp, udp, failed) = rt.MappingListenerCounts();
            if (tcp + udp + failed > 0)
                portItems.Add(("转发映射端口", $"TCP {tcp} 个 / UDP {udp} 个" + (failed > 0 ? $"，{failed} 个监听失败" : "")));
        }
        var ports = Grid(portItems.ToArray());

        string pairing;
        if (bound)
        {
            var boundAt = state.BoundAt is { } at ? $"，绑定于 {at.ToLocalTime():yyyy-MM-dd HH:mm:ss}" : "";
            pairing = $"<p class=\"ok\">此远端已绑定本地集群“{WebUtility.HtmlEncode(state.OwnerClusterName)}”{boundAt}。如需重新配对，请使用 --reset-binding 重新启动远端。</p>";
        }
        else
        {
            var expired = now > ticketExpiresAt
                ? "<p class=\"warn\">配对信息已过期，请使用 --renew-ticket 重新启动远端生成新的配对信息。</p>" : "";
            pairing = $"""
{expired}<p class="hint">在本地管理台添加远端设备时粘贴以下内容即可完成配对。任何拿到此内容的人都可以先行绑定此远端，请在绑定完成前注意保管。</p>
<textarea id="ticket" readonly rows="5">{WebUtility.HtmlEncode(ticket)}</textarea>
<div class="row"><button id="copy" type="button">复制加密请求信息</button><span>有效期至 {ticketExpiresAt.ToLocalTime():yyyy-MM-dd HH:mm:ss}</span></div>
""";
        }

        return $$"""
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ferry-tunnel</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f9;color:#1d2939;font:14px/1.6 system-ui,"Microsoft YaHei",sans-serif}
header{background:#14243d;color:white;padding:18px 28px}h1{font-size:19px;margin:0}header p{margin:4px 0 0;color:#a9b8d0}
main{max-width:1100px;margin:24px auto;padding:0 16px}.card{background:white;border:1px solid #e3e8ef;border-radius:10px;padding:20px;margin-bottom:18px}
h2{font-size:16px;margin:0 0 12px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
.item{background:#f8fafc;padding:12px;border-radius:7px;overflow-wrap:anywhere}.item small{display:block;color:#64748b}
.warn,.ok,.hint{padding:10px 14px;border-radius:7px;margin:0 0 12px}.warn{background:#fef3c7;color:#92400e}.ok{background:#dcfce7;color:#166534}.hint{background:#eff6ff;color:#1e40af}
textarea{width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:6px;font:12px/1.5 Consolas,monospace;resize:vertical;word-break:break-all}
.row{display:flex;gap:14px;align-items:center;margin-top:10px;color:#64748b}button{background:#2563eb;color:white;border:0;border-radius:6px;padding:8px 15px;cursor:pointer}
footer{color:#94a3b8;text-align:center;margin:8px 0 24px}
</style>
</head>
<body>
<header><h1>ferry-tunnel · 远端服务</h1><p>远端服务正在运行。业务配置请在本地管理台完成。</p></header>
<main>
<div class="card"><h2>加密请求信息</h2>{{pairing}}</div>
<div class="card"><h2>服务器</h2>{{server}}</div>
<div class="card"><h2>程序与运行环境</h2>{{program}}</div>
<div class="card"><h2>服务端口</h2>{{ports}}</div>
</main>
<footer>ferry-tunnel {{C.Version}} · 页面生成于 {{now:yyyy-MM-dd HH:mm:ss}}</footer>
<script>
const copy=document.getElementById('copy');
if(copy)copy.onclick=async()=>{const t=document.getElementById('ticket');try{await navigator.clipboard.writeText(t.value)}catch{t.select();document.execCommand('copy')}copy.textContent='已复制'};
</script>
</body>
</html>
""";
    }

    private static string Grid(params (string Label, string? Value)[] items) =>
        "<div class=\"grid\">" + string.Concat(items.Select(i =>
            $"<div class=\"item\"><small>{WebUtility.HtmlEncode(i.Label)}</small>{WebUtility.HtmlEncode(string.IsNullOrEmpty(i.Value) ? "—" : i.Value)}</div>")) + "</div>";

    private static string Duration(TimeSpan t) =>
        t.TotalDays >= 1 ? $"{(int)t.TotalDays} 天 {t.Hours} 小时 {t.Minutes} 分钟"
        : t.TotalHours >= 1 ? $"{t.Hours} 小时 {t.Minutes} 分钟"
        : $"{t.Minutes} 分钟 {t.Seconds} 秒";

    private static string Bytes(long n)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"];
        double v = n;
        var i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return i == 0 ? $"{v:0} {u[i]}" : $"{v:0.0} {u[i]}";
    }

    public const string Html = """
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ferry-tunnel - 远端系统信息</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f9;color:#1d2939;font:14px/1.6 system-ui,"Microsoft YaHei",sans-serif}
header{background:#14243d;color:white;padding:18px 28px;display:flex;justify-content:space-between;align-items:center}
main{max-width:1100px;margin:24px auto;padding:0 16px}.card{background:white;border:1px solid #e3e8ef;border-radius:10px;padding:20px;margin-bottom:18px;overflow:auto}
h1{font-size:19px;margin:0}h2{font-size:16px;margin:0 0 12px}button{background:#2563eb;color:white;border:0;border-radius:6px;padding:8px 15px;cursor:pointer}
input{width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:6px;margin:10px 0}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-bottom:1px solid #edf0f4;white-space:nowrap}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}.item{background:#f8fafc;padding:12px;border-radius:7px;overflow-wrap:anywhere}.item small{display:block;color:#64748b}
#login{max-width:380px;margin:80px auto}.error{color:#dc2626}[hidden]{display:none!important}
</style>
</head>
<body>
<header><h1>ferry-tunnel · 远端系统信息</h1><button id="logout" hidden>退出</button></header>
<main>
<form id="login" class="card"><h2>请输入授权密码</h2><input id="password" type="password" autocomplete="current-password" required><button type="submit">进入</button><p id="error" class="error"></p></form>
<section id="content" hidden><div id="info"></div></section>
</main>
<script>
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const bytes=n=>{n=Number(n||0);const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
function table(head,rows){return '<table><thead><tr>'+head.map(h=>'<th>'+esc(h)+'</th>').join('')+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(c=>'<td>'+esc(c)+'</td>').join('')+'</tr>').join('')+'</tbody></table>'}
let timer;
async function load(){
 const r=await fetch('/api/system');
 if(!r.ok){$('content').hidden=true;$('login').hidden=false;$('logout').hidden=true;clearInterval(timer);return}
 const {status:s,logs}=await r.json();
 $('login').hidden=true;$('content').hidden=false;$('logout').hidden=false;
 const items=[['设备编号',s.deviceId],['远端节点',s.nodeId],['程序版本',s.version+' / 协议 '+s.protocol],['服务器',s.machineName],['操作系统',s.os],['运行环境',s.runtime],['CPU',s.processors+' 核 / '+s.architecture],['进程内存',bytes(s.memory)],['运行时间',Math.floor(s.uptimeSeconds/60)+' 分钟'],['服务器地址',s.addresses.join(', ')],['集群',s.clustered?(s.available?'正常':'失去多数节点')+'，主节点 '+s.leader:'单节点'],['绑定的本地集群',s.ownerClusterName||'未绑定'],['端口',`控制 ${s.controlPort} / P2P UDP ${s.udpAssistPort}`],['磁盘',s.drives.map(d=>d.name+' 可用 '+bytes(d.free)).join('；')]];
 $('info').innerHTML='<div class="card"><h2>服务器与程序</h2><div class="grid">'+items.map(i=>'<div class="item"><small>'+esc(i[0])+'</small>'+esc(i[1])+'</div>').join('')+'</div></div>'
 +'<div class="card"><h2>在线本地节点</h2>'+table(['节点','编号','来源地址'],s.locals.map(l=>[l.name,l.nodeId,l.address]))+'</div>'
 +'<div class="card"><h2>转发映射</h2>'+table(['名称','类型','入口','连接数','上行','下行'],s.mappings.map(m=>[m.name,m.type,m.domains.length?m.domains.map(d=>d+':'+m.publicPort).join(', '):m.publicPort,m.connections,bytes(m.bytesIn),bytes(m.bytesOut)]))+'</div>'
 +'<div class="card"><h2>最近日志</h2>'+table(['时间','类别','内容'],logs.map(l=>[new Date(l.time).toLocaleString(),l.category,l.message]))+'</div>';
 if(!timer)timer=setInterval(load,5000);
}
$('login').onsubmit=async e=>{
 e.preventDefault();$('error').textContent='';
 const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Tunnel-Request':'1'},body:JSON.stringify({password:$('password').value})});
 if(r.ok){$('password').value='';clearInterval(timer);timer=null;await load()}
 else{let j={};try{j=await r.json()}catch{} $('error').textContent=j.error||'登录失败'}
};
$('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST'});location.reload()};
load();
</script>
</body>
</html>
""";
}
