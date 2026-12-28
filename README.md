# 内网通道

把公网域名、网站、TCP、UDP 转到内网服务。程序分远端、本地两部分，目标框架为 .NET 11。

- **远端** `src/Tunnel.Remote`：部署在公网，支持远端集群。
- **本地** `src/Tunnel.Local`：部署在内网或其他能访问目标服务的位置，提供配置管理台，支持本地集群。
- **共享** `src/Tunnel.Shared`：两端共用的模型、加密控制连接、多路复用和 P2P 传输。

业务配置只在本地完成。远端启动后输出设备编号和加密请求信息，本地粘贴加密请求信息即可添加远端。一台远端设备或一个远端集群只能被一个本地节点或一个本地集群添加。

## 启动

```bash
dotnet run --project src/Tunnel.Remote
dotnet run --project src/Tunnel.Local
```

本地管理台默认 `http://127.0.0.1:19100`，初始密码在本地启动日志里。

## 测试

```bash
dotnet test
```

## 文档

- [需求](docs/需求.md)
- [架构](docs/架构.md)
- [部署](docs/部署.md)
- [运维](docs/运维.md)
