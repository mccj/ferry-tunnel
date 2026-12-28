<#
.SYNOPSIS
  本机 Docker 集群测试：启动 3 台远端、3 个本地节点（本地集群）和 whoami 内网服务，
  然后在本地 l1 上新建远端集群、把 r1、r2、r3 添加为节点、创建 HTTP 映射，并从每台远端验证访问。

.EXAMPLE
  .\setup.ps1            # 编译当前源码、启动并完成绑定
  .\setup.ps1 -NoBuild   # 不重新编译镜像
  .\setup.ps1 -Down      # 停止并删除全部测试容器（数据随之清空）
#>
param([switch]$NoBuild, [switch]$Down)

$ErrorActionPreference = 'Stop'
$composeFile = Join-Path $PSScriptRoot 'compose.yaml'
# docker 把进度写到标准错误，不能让它触发 $ErrorActionPreference = 'Stop'
function Compose {
    $ErrorActionPreference = 'Continue'
    docker compose -f $composeFile @args
    if ($LASTEXITCODE) { throw "docker compose $args 失败" }
}

if ($Down) { Compose down --remove-orphans; return }

$password = '123456'
$admin = 'http://127.0.0.1:29101'
$headers = @{ 'X-Tunnel-Request' = '1' }

function Wait-Until([string]$what, [scriptblock]$test, [int]$seconds = 120) {
    Write-Host "等待${what}…" -NoNewline
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        try { if (& $test) { Write-Host ' 完成' -ForegroundColor Green; return } } catch { }
        Start-Sleep 2
        Write-Host '.' -NoNewline
    }
    Write-Host ' 超时' -ForegroundColor Red
    throw "等待${what}超时，可用 docker compose -f `"$composeFile`" logs 查看日志"
}

function Login([string]$base) {
    $body = [Text.Encoding]::UTF8.GetBytes((@{ password = $password } | ConvertTo-Json))
    Invoke-RestMethod "$base/api/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable s | Out-Null
    $s
}

# 默认调用 l1 的管理台；-Base / -Session 指定其他本地节点
function Api([string]$path, $body, [string]$Base = $admin, $Session = $script:session) {
    $p = @{ Uri = "$Base$path"; Headers = $headers; WebSession = $Session }
    if ($null -ne $body) {
        $p.Method = 'Post'
        $p.ContentType = 'application/json; charset=utf-8'
        $p.Body = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 6 -Compress))
    }
    Invoke-RestMethod @p
}

function Read-Ticket([string]$service) {
    $ticket = (Compose exec -T $service cat /data/ticket-v2.txt) | Where-Object { $_ -like 'NWT2.*' } | Select-Object -First 1
    if (-not $ticket) { throw "无法从 $service 读取加密请求信息" }
    $ticket
}

if ($NoBuild) { Compose up -d } else { Compose up -d --build }

foreach ($port in 29001, 29002, 29003) {
    Wait-Until "远端控制端口 $port 启动" { (Invoke-WebRequest "http://127.0.0.1:$port/healthz" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200 }
}
Wait-Until '本地 l1 管理台启动' { (Invoke-WebRequest "$admin/healthz" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200 }

$session = Login $admin

$state = (Api '/api/state').data
$remote = $state.remotes | Select-Object -First 1
if (-not $remote) {
    $r = Api '/api/remotes/create' @{ name = '测试远端集群' }
    Write-Host $r.message
    $remote = (Api '/api/state').data.remotes | Where-Object deviceId -eq $r.deviceId
}
$id = $remote.deviceId

# 与实际部署相同：在管理台中用各远端的加密请求信息添加节点，其他节点自动更新成员
foreach ($node in 'r1', 'r2', 'r3') {
    $members = @((Api '/api/state').data.remotes | Where-Object deviceId -eq $id | ForEach-Object { $_.endpoints } | ForEach-Object { $_.nodeId })
    if ($members -contains $node) { continue }
    $r = Api "/api/remotes/$id/members/add" @{ ticket = (Read-Ticket $node) }
    Write-Host $r.message
    Wait-Until "本地 l1 连接节点 $node" { @((Api '/api/state').data.remotes | Where-Object deviceId -eq $id | ForEach-Object { $_.links } | Where-Object { $_.online -and $_.nodeId -eq $node }).Count -ge 1 }
}
Wait-Until '本地 l1 连接全部远端节点' { @((Api '/api/state').data.remotes[0].links | Where-Object online).Count -ge 3 }

if (-not ($state.mappings | Where-Object { $_.mapping.name -eq 'whoami' })) {
    $mapping = @{
        name = 'whoami'; type = 'http'; domains = @('localhost', '127.0.0.1'); publicPort = 18080
        backends = @(@{ host = 'web'; port = 80; weight = 1 })
    }
    $r = Api '/api/mappings/save' @{ remoteId = $remote.deviceId; mapping = $mapping }
    Write-Host "已创建映射 whoami：$($r.message)"
}

foreach ($port in 28081, 28082, 28083) {
    Wait-Until "经远端端口 $port 访问 whoami" { (Invoke-WebRequest "http://localhost:$port/" -UseBasicParsing -TimeoutSec 5).Content -match 'Hostname' } 60
}

# l3 不使用局域网同步，需要像跨网络的节点一样通过邀请加入，邀请中带有远端设备和全部配置
$l3 = 'http://127.0.0.1:29103'
Wait-Until '本地 l3 管理台启动' { (Invoke-WebRequest "$l3/healthz" -UseBasicParsing -TimeoutSec 3).StatusCode -eq 200 }
$l3Session = Login $l3
if (-not (Api '/api/state' -Base $l3 -Session $l3Session).data.remotes) {
    $invite = Api '/api/cluster/invite' @{}
    Api '/api/cluster/join' @{ invitation = $invite.invitation; code = $invite.code } -Base $l3 -Session $l3Session | Out-Null
    Write-Host '本地 l3 已通过邀请加入本地集群'
}

Wait-Until '本地集群发现全部节点' { ((Api '/api/state').data.peers).Count -ge 2 } 90

$state = (Api '/api/state').data
Write-Host ''
Write-Host '集群测试环境已就绪' -ForegroundColor Green
Write-Host "  本地管理台：l1 $admin  l2 http://127.0.0.1:29102  l3 http://127.0.0.1:29103（密码 $password）"
Write-Host '  远端控制端口：r1 http://127.0.0.1:29001  r2 http://127.0.0.1:29002  r3 http://127.0.0.1:29003'
Write-Host '  映射 whoami：http://localhost:28081  http://localhost:28082  http://localhost:28083（分别经 r1、r2、r3）'
Write-Host '  l1 看到的其他本地节点：'
foreach ($p in $state.peers) { Write-Host "    $($p.name)：$($p.path)" }
Write-Host ''
Write-Host '测试故障切换：docker compose -f test/cluster/compose.yaml stop r1（或 l1、l2），然后在管理台“拓扑图”中观察'
Write-Host '清理：.\test\cluster\setup.ps1 -Down'
