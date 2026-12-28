# 从当前源码编译远端和本地，用于本机 Docker 集群测试。生产部署请使用仓库根目录的 Dockerfile。
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/ src/
RUN dotnet publish src/Tunnel.Remote -c Release -o /out/remote \
 && dotnet publish src/Tunnel.Local -c Release -o /out/local

FROM mcr.microsoft.com/dotnet/aspnet:11.0
COPY --from=build /out /app
# 端口由程序配置决定，去掉基础镜像默认的 8080
ENV ASPNETCORE_HTTP_PORTS=
RUN mkdir -p /data
