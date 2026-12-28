# 使用 GitHub Releases 中编译好的 portable 发布包构建镜像，不需要编译源码。
# APP：Tunnel.Remote 或 Tunnel.Local；VERSION：版本号（如 2.0.0），留空使用最新版本。
FROM alpine:3 AS fetch
ARG APP=Tunnel.Remote
ARG VERSION=
RUN apk add --no-cache curl unzip
RUN set -e; \
    repo=https://github.com/mccj/ferry-tunnel; \
    v="${VERSION#v}"; \
    if [ -z "$v" ]; then \
      v=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$repo/releases/latest"); \
      v="${v##*/tag/v}"; \
    fi; \
    role=$(echo "${APP#Tunnel.}" | tr 'A-Z' 'a-z'); \
    name="ferry-$role-$v-portable.zip"; \
    cd /tmp; \
    curl -fsSLO "$repo/releases/download/v$v/SHA256SUMS.txt"; \
    curl -fsSLO "$repo/releases/download/v$v/$name"; \
    grep " $name\$" SHA256SUMS.txt | sha256sum -c -; \
    mkdir /out; \
    unzip -q "$name" -d /out

FROM mcr.microsoft.com/dotnet/aspnet:11.0
ARG APP=Tunnel.Remote
WORKDIR /app
COPY --from=fetch /out ./
ENV APP_NAME=${APP}
# 端口由程序配置决定，去掉基础镜像默认的 8080
ENV ASPNETCORE_HTTP_PORTS=
RUN mkdir -p /data
ENTRYPOINT ["sh", "-c", "exec dotnet /app/$APP_NAME.dll"]
