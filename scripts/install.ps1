<#
ferry-tunnel 部署脚本（Windows）：从 GitHub Releases 下载编译好的发布包，安装或升级远端 / 本地节点。

在“以管理员身份运行”的 PowerShell 中执行：
  irm https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.ps1 -OutFile install.ps1
  powershell -ExecutionPolicy Bypass -File install.ps1 local
  powershell -ExecutionPolicy Bypass -File install.ps1 remote -PublicHost 203.0.113.10

再次运行即升级：保留 appsettings.json 和 data 目录，替换其余程序文件。
程序注册为开机自启的计划任务（SYSTEM 身份运行，异常退出后自动重启）。
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('remote', 'local')]
    [string]$Role,
    # 远端的公网 IP 或域名，首次安装远端时使用；留空自动探测公网 IP
    [string]$PublicHost = '',
    # 安装指定版本，例如 2.0.0；默认最新版本
    [string]$Version = '',
    # 安装根目录，程序装在 <目录>\remote 或 <目录>\local
    [string]$Prefix = (Join-Path $env:ProgramData 'ferry'),
    # 只安装文件，不注册计划任务
    [switch]$NoService
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'mccj/ferry-tunnel'
$App = if ($Role -eq 'remote') { 'Tunnel.Remote' } else { 'Tunnel.Local' }
$Service = "ferry-$Role"
$Dir = Join-Path $Prefix $Role
$Exe = Join-Path $Dir "$App.exe"

function Info([string]$Message) { Write-Host "==> $Message" }
function Fail([string]$Message) { Write-Host "错误：$Message" -ForegroundColor Red; exit 1 }

# 修改 JSON（含注释）中某个字符串配置项的值，只替换第一处
function Set-JsonValue([string]$File, [string]$Key, [string]$Value) {
    $text = [IO.File]::ReadAllText($File)
    $text = ([regex]('"' + $Key + '":\s*"[^"]*"')).Replace($text, ('"' + $Key + '": "' + $Value + '"'), 1)
    [IO.File]::WriteAllText($File, $text, (New-Object Text.UTF8Encoding $false))
}

function Wait-File([string]$Path) {
    for ($i = 0; $i -lt 30; $i++) {
        if ((Test-Path $Path) -and (Get-Item $Path).Length -gt 0) { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $NoService -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail '请在“以管理员身份运行”的 PowerShell 中执行'
}

# ---- 下载与校验 ----
if (-not $Version) {
    Info '查询最新版本'
    try {
        $r = Invoke-WebRequest "https://github.com/$Repo/releases/latest" -Method Head -UseBasicParsing
        $uri = if ($r.BaseResponse.ResponseUri) { $r.BaseResponse.ResponseUri } else { $r.BaseResponse.RequestMessage.RequestUri }
    } catch { Fail '无法获取最新版本，请使用 -Version 指定' }
    if ("$uri" -notmatch '/tag/v([^/]+)$') { Fail '无法获取最新版本，请使用 -Version 指定' }
    $Version = $Matches[1]
}
$Version = $Version.TrimStart('v')
$base = "https://github.com/$Repo/releases/download/v$Version"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ferry-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $sums = Join-Path $tmp 'SHA256SUMS.txt'
    try { Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile $sums -UseBasicParsing } catch { Fail "版本 $Version 不存在或无法下载" }
    $name = "ferry-$Role-$Version-win-x64.zip"
    $expected = $null
    foreach ($line in Get-Content $sums) {
        $parts = $line.Trim() -split '\s+'
        if ($parts.Count -eq 2 -and $parts[1] -eq $name) { $expected = $parts[0] }
    }
    if (-not $expected) { Fail "版本 $Version 没有 Windows 发布包" }

    Info "下载 $name"
    $zip = Join-Path $tmp $name
    try { Invoke-WebRequest "$base/$name" -OutFile $zip -UseBasicParsing } catch { Fail "下载失败：$base/$name" }
    if ((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected.ToLowerInvariant()) {
        Fail "校验失败：$name 的 SHA-256 与 SHA256SUMS.txt 不一致"
    }
    $pkg = Join-Path $tmp 'pkg'
    Expand-Archive -Path $zip -DestinationPath $pkg
    if (-not (Test-Path (Join-Path $pkg "$App.exe"))) { Fail '发布包内容不完整' }

    # ---- 安装 ----
    $first = -not (Test-Path (Join-Path $Dir 'appsettings.json'))
    if (Get-ScheduledTask -TaskName $Service -ErrorAction SilentlyContinue) {
        Info "停止 $Service"
        Stop-ScheduledTask -TaskName $Service
    }
    Get-Process -Name $App -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($Dir, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force
    Start-Sleep -Seconds 1

    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    if (-not $first) {
        Info "升级 $Dir 到 $Version（保留 appsettings.json 和 data）"
        Get-ChildItem $Dir -Force | Where-Object { $_.Name -notin @('data', 'appsettings.json') } | Remove-Item -Recurse -Force
        Remove-Item (Join-Path $pkg 'appsettings.json')
    } else {
        Info "安装到 $Dir"
    }
    Copy-Item (Join-Path $pkg '*') $Dir -Recurse -Force
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

$settings = Join-Path $Dir 'appsettings.json'
$adminPassword = ''
if ($first) {
    if ($Role -eq 'remote') {
        if (-not $PublicHost) {
            try { $PublicHost = "$(Invoke-RestMethod 'https://api.ipify.org' -TimeoutSec 10)".Trim() } catch { }
            if (-not $PublicHost) { Fail '无法自动探测公网 IP，请使用 -PublicHost 指定' }
            Info "探测到公网 IP：$PublicHost"
        }
        if ($PublicHost -notmatch '^[A-Za-z0-9.:-]+$') { Fail "公网地址无效：$PublicHost" }
        Set-JsonValue $settings 'PublicHost' $PublicHost
    } else {
        $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
        $bytes = New-Object byte[] 16
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $adminPassword = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
        Set-JsonValue $settings 'AdminPassword' $adminPassword
    }
}

# ---- 计划任务与防火墙 ----
if (-not $NoService) {
    $action = New-ScheduledTaskAction -Execute $Exe -WorkingDirectory $Dir
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $taskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $Service -Action $action -Trigger $trigger -Settings $taskSettings -Principal $taskPrincipal `
        -Description "ferry-tunnel $Role" -Force | Out-Null

    if ($Role -eq 'remote' -and -not (Get-NetFirewallRule -DisplayName $Service -ErrorAction SilentlyContinue)) {
        # 按程序放行入站，映射端口变化时无需再改防火墙
        New-NetFirewallRule -DisplayName $Service -Direction Inbound -Program $Exe -Action Allow | Out-Null
        Info "已添加防火墙规则 $Service"
    }

    Start-ScheduledTask -TaskName $Service
    Info "已启动计划任务 $Service"
}

# ---- 结果 ----
Write-Host ''
Write-Host "ferry-tunnel $Role $Version 已安装到 $Dir"
if ($NoService) {
    Write-Host "启动命令：cd `"$Dir`"; .\$App.exe"
} else {
    Write-Host "管理计划任务：Get-ScheduledTask $Service | Start-ScheduledTask / Stop-ScheduledTask"
    Write-Host "运行日志：$Dir\data\logs"
}

if ($Role -eq 'remote') {
    Write-Host '云服务器的安全组需要放行 TCP 19001（控制连接）、UDP 19002（P2P，可选）以及映射使用的公网端口。'
    $ticket = Join-Path $Dir 'data\ticket-v2.txt'
    if ($first -and -not $NoService -and (Wait-File $ticket)) {
        Write-Host ''
        Write-Host '加密请求信息（在本地管理台“远端设备”中添加时粘贴，绑定前请妥善保管）：'
        Get-Content $ticket
        Write-Host ''
    } elseif ($first) {
        Write-Host "启动后加密请求信息保存在 $ticket，也显示在 http://${PublicHost}:19001/"
    }
} else {
    if ($adminPassword) {
        if (-not $NoService -and (Wait-File (Join-Path $Dir 'data\configured-password-v2'))) {
            # 密码已写入数据目录，从配置文件中清除明文
            Set-JsonValue $settings 'AdminPassword' ''
        } else {
            Write-Host "首次启动后请把 $settings 中的 AdminPassword 改回空字符串，避免明文保存密码。"
        }
        Write-Host "管理台：http://127.0.0.1:19100    初始管理密码：$adminPassword"
    } else {
        Write-Host '管理台：http://127.0.0.1:19100'
    }
    Write-Host '管理台默认只允许本机访问；需要从其他机器访问时修改 appsettings.json 中的 BindAddress。'
}
