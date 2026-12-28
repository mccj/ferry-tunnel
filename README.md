# ferry-tunnel

自托管的内网穿透工具：把公网域名、网站、TCP、UDP 入口安全地“摆渡”到内网服务。内网不需要公网 IP，也不需要开放任何入站端口。

- **公网远端**：部署在有公网 IP 的服务器上，接收访客流量。
- **本地节点**：部署在能访问内网服务的机器上，主动连接远端，并提供 Web 管理台。所有业务配置都在本地完成，远端上不保存可编辑的业务配置。

## 功能

- **多协议转发**：HTTP 按域名转发（可由远端终止 TLS，可强制 HTTPS），HTTPS 按 SNI 透传（证书留在内网），TCP、UDP 端口映射。
- **一次配对、独占绑定**：远端生成加密请求信息，本地粘贴即可添加。一台远端只能被一个本地集群绑定。
- **双端集群**：远端多节点通过共识保持配置一致，可同时承接流量；本地多节点共享配置，一台掉线由其他节点接流。
- **跨网络私有访问**：本地节点之间可以互相访问私有服务，先经远端中转，UDP 打洞成功后自动切换为加密 P2P 直连。
- **访问策略**：IP 白名单/黑名单、Basic 认证、限速、并发与连接频率限制、访问时段、健康检查与负载均衡。
- **运维**：配置历史与回滚、加密备份、告警 Webhook、远端和本地在线升级（自动从 GitHub 或自定义镜像下载，确认后升级，失败自动回滚）、配置热更新。
- **安全**：控制连接使用 ECDHE + ECDSA 身份校验 + AES-256-GCM 加密；远端默认只展示简单状态页，不暴露机器细节。

## 工作原理

```mermaid
flowchart LR
    U[访客] -->|域名 / 端口| R[公网远端<br/>Tunnel.Remote]
    L[本地节点<br/>Tunnel.Local] -->|主动建立加密长连接<br/>TCP 19001| R
    R -.->|按映射转发| L
    L --> S1[内网网站]
    L --> S2[内网 TCP / UDP 服务]
    A[管理员浏览器] -->|127.0.0.1:19100| L
```

本地节点主动连接远端的控制端口。访客流量到达远端后，经这条加密连接转给本地节点，再由本地节点访问内网服务。

## 快速部署

部署脚本从 [Releases](https://github.com/mccj/ferry-tunnel/releases) 下载对应系统和架构的编译好的发布包（自包含，无需安装 .NET），校验 SHA-256 后安装并注册为系统服务。再次运行同一条命令即可升级，`appsettings.json` 和 `data` 目录会保留。也可以使用 [Docker](#docker-部署)。

### 1. 部署公网远端

Linux 服务器：

```bash
curl -fsSL https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.sh | sudo bash -s -- remote --public-host 203.0.113.10
```

Windows 服务器（在“以管理员身份运行”的 PowerShell 中）：

```powershell
irm https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1 remote -PublicHost 203.0.113.10
```

把 `203.0.113.10` 换成服务器的公网 IP 或域名；省略该参数时脚本自动探测公网 IP。

- Linux 安装到 `/opt/ferry/remote`，注册 systemd 服务 `ferry-remote`（以 `ferry` 用户运行，在线升级后由 systemd 重新拉起）。
- Windows 安装到 `C:\ProgramData\ferry\remote`，注册开机自启的计划任务 `ferry-remote`，并添加防火墙规则。

安装完成后脚本会输出**加密请求信息**（以 `NWT2.` 开头）。同样的内容也保存在安装目录的 `data/ticket-v2.txt`，并显示在 `http://公网地址:19001/` 页面上。

防火墙（以及云服务器的安全组）需要放行：

| 端口 | 用途 |
|---|---|
| TCP 19001 | 控制连接（必需） |
| UDP 19002 | P2P 地址发现（只在使用跨网络私有访问时需要） |
| 映射的公网端口 | 例如网站用的 80/443，或自定义的 TCP/UDP 端口 |

> 加密请求信息就是配对凭据，任何人拿到都可以抢先绑定这台远端。完成绑定前请妥善保管。

### 2. 部署本地节点

在能访问内网服务的机器上。Linux / macOS：

```bash
curl -fsSL https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.sh | sudo bash -s -- local
```

Windows（在“以管理员身份运行”的 PowerShell 中）：

```powershell
irm https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1 local
```

脚本会输出**初始管理密码**。打开 `http://127.0.0.1:19100` 登录。本地节点只需要能访问远端的 TCP 19001，不需要开放任何入站端口。管理台默认只允许本机访问，需要从其他机器访问时修改安装目录下 `appsettings.json` 的 `BindAddress`。macOS 上脚本只安装文件，按输出的命令启动。

### 脚本选项与常用命令

| Linux / macOS | Windows | 说明 |
|---|---|---|
| `--public-host <地址>` | `-PublicHost <地址>` | 远端的公网地址，只在首次安装时使用 |
| `--version 2.0.0` | `-Version 2.0.0` | 安装指定版本，默认最新版本 |
| `--prefix /opt/ferry` | `-Prefix C:\ProgramData\ferry` | 安装根目录 |
| `--no-service` | `-NoService` | 只安装文件，不注册服务 |

```bash
systemctl status ferry-remote         # 查看状态（本地节点为 ferry-local）
journalctl -u ferry-remote -f         # 查看日志
sudo systemctl restart ferry-remote   # 重启
```

Windows 上用 `Start-ScheduledTask` / `Stop-ScheduledTask -TaskName ferry-remote` 启停，日志在安装目录的 `data\logs`。

也可以手动从 Releases 下载解压：`ferry-远端或本地-版本-平台.zip` 为自包含包，直接运行 `Tunnel.Remote` / `Tunnel.Local`；`portable.zip` 为框架依赖包，需要 ASP.NET Core 11 运行时，用 `dotnet Tunnel.Remote.dll` 启动。

### 3. 添加远端并创建映射

1. 在管理台“远端设备”中点击添加，粘贴加密请求信息，完成绑定。
2. 在“远端程序设置”中，按需调整允许使用的公网端口范围（使用 80/443 时需要包含它们）。
3. 在“转发映射”中添加映射，例如：
   - **网站**：类型选 HTTP，填写域名 `app.example.com`、公网端口 80、内网目标 `192.168.1.10:8080`。
   - **远程桌面**：类型选 TCP，公网端口 13389，内网目标 `192.168.1.20:3389`。
4. 把域名解析到远端的公网 IP，即可访问。

保存后配置会自动推送到远端，无需手动发布。

## Docker 部署

镜像构建时直接下载 Releases 中编译好的 portable 发布包，不编译源码，只需要 `compose.yaml` 和 `Dockerfile` 两个文件：

```bash
mkdir ferry && cd ferry
curl -fsSLO https://raw.githubusercontent.com/mccj/ferry-tunnel/main/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/mccj/ferry-tunnel/main/Dockerfile

# 公网服务器：使用宿主机网络，以便按映射动态开放端口
PUBLIC_HOST=203.0.113.10 docker compose up -d --build remote
docker compose logs remote     # 查看加密请求信息

# 内网机器：管理台映射到 127.0.0.1:19100
docker compose up -d --build local
docker compose logs local      # 查看初始管理密码
```

默认使用最新版本，指定版本时加 `FERRY_VERSION=2.0.0`。升级到最新版本：`docker compose build --no-cache remote && docker compose up -d remote`。

## 文档

- [部署](docs/部署.md)：端口说明、远端集群、本地集群、HTTPS 与证书、反向代理、在线升级
- [运维](docs/运维.md)：日常检查、备份恢复、解除绑定、常见问题、安全说明
- [架构](docs/架构.md)：代码结构、连接协议、集群与 P2P 原理
- [需求](docs/需求.md)：功能范围与设计取舍

## 开发

```bash
dotnet run --project src/Tunnel.Remote   # 远端，控制端口 19001
dotnet run --project src/Tunnel.Local    # 本地，管理台 19100
dotnet test                              # 端到端集成测试
```

| 目录 | 说明 |
|---|---|
| `src/Tunnel.Remote` | 公网远端 |
| `src/Tunnel.Local` | 本地节点与管理台 |
| `src/Tunnel.Shared` | 两端共用的模型、加密控制连接、多路复用和 P2P 传输 |
| `tests/Tunnel.Tests` | 集成测试 |

## 许可

[MIT NON-AI License](LICENSE)（[NON-AI-MIT](https://github.com/non-ai-licenses/non-ai-licenses)）：可免费使用、修改、分发（含商用），需保留版权与许可声明；**禁止将本项目及其修改版用于训练或改进机器学习 / AI 算法，或放入任何 AI 训练数据集**。
