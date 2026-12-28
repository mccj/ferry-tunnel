#!/usr/bin/env bash
# ferry-tunnel 部署脚本（Linux / macOS）：从 GitHub Releases 下载编译好的发布包，安装或升级远端 / 本地节点。
#
#   curl -fsSL https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.sh | sudo bash -s -- remote --public-host 203.0.113.10
#   curl -fsSL https://raw.githubusercontent.com/mccj/ferry-tunnel/main/scripts/install.sh | sudo bash -s -- local
#
# 再次运行即升级：保留 appsettings.json 和 data 目录，替换其余程序文件。
set -euo pipefail

REPO="mccj/ferry-tunnel"
ROLE=""
VERSION=""
PREFIX="/opt/ferry"
PUBLIC_HOST=""
NO_SERVICE=0

usage() {
  cat <<'EOF'
用法：install.sh <remote|local> [选项]

  remote                  部署公网远端
  local                   部署本地节点（管理台）

选项：
  --public-host <地址>    远端的公网 IP 或域名，首次安装远端时使用；留空自动探测公网 IP
  --version <版本>        安装指定版本，例如 2.0.0；默认最新版本
  --prefix <目录>         安装根目录，默认 /opt/ferry（程序装在 <目录>/remote 或 <目录>/local）
  --no-service            只安装文件，不注册 systemd 服务
  -h, --help              显示帮助
EOF
}

die() { echo "错误：$*" >&2; exit 1; }
info() { echo "==> $*"; }
has() { command -v "$1" >/dev/null 2>&1; }

while [ $# -gt 0 ]; do
  case "$1" in
    remote|local) ROLE=$1 ;;
    --public-host) [ $# -ge 2 ] || die "--public-host 需要参数"; PUBLIC_HOST=$2; shift ;;
    --version) [ $# -ge 2 ] || die "--version 需要参数"; VERSION=${2#v}; shift ;;
    --prefix) [ $# -ge 2 ] || die "--prefix 需要参数"; PREFIX=${2%/}; shift ;;
    --no-service) NO_SERVICE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数：$1（使用 --help 查看用法）" ;;
  esac
  shift
done
[ -n "$ROLE" ] || { usage; exit 1; }

if [ "$ROLE" = remote ]; then APP=Tunnel.Remote; else APP=Tunnel.Local; fi
SERVICE="ferry-$ROLE"
DIR="$PREFIX/$ROLE"

fetch() {
  if has curl; then curl -fsSL --retry 3 -o "$2" "$1"
  elif has wget; then wget -q -O "$2" "$1"
  else die "需要 curl 或 wget"
  fi
}

fetch_text() {
  if has curl; then curl -fsSL --max-time 10 "$1"
  else wget -q -T 10 -O - "$1"
  fi
}

latest_version() {
  local url
  if has curl; then
    url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")
  else
    url=$(wget -S --spider "https://github.com/$REPO/releases/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1)
  fi
  url=$(printf '%s' "$url" | tr -d '\r')
  case "$url" in */tag/v*) printf '%s' "${url##*/tag/v}" ;; *) return 1 ;; esac
}

sha256() {
  if has sha256sum; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'
  fi
}

extract() {
  if has unzip; then unzip -q "$1" -d "$2"
  elif has python3; then python3 -m zipfile -e "$1" "$2"
  else die "需要 unzip（例如 apt install unzip）"
  fi
}

# 修改 JSON（含注释）中某个字符串配置项的值，只替换第一处
set_json() {
  local file=$1 key=$2 value=$3
  sed "0,/\"$key\": *\"[^\"]*\"/s//\"$key\": \"$value\"/" "$file" > "$file.tmp" && mv "$file.tmp" "$file"
}

# ---- 平台与权限 ----
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=osx ;;
  *) die "不支持的系统：$(uname -s)，Windows 请使用 install.ps1" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "不支持的 CPU 架构：$(uname -m)" ;;
esac

USE_SYSTEMD=0
if [ "$NO_SERVICE" = 0 ] && [ "$os" = linux ] && has systemctl && [ -d /run/systemd/system ]; then USE_SYSTEMD=1; fi
if [ "$USE_SYSTEMD" = 1 ] || [ ! -w "$(dirname "$PREFIX")" ]; then
  [ "$(id -u)" -eq 0 ] || die "请使用 root 运行（在命令前加 sudo）"
fi
if [ "$os" = osx ]; then
  # BSD sed 不支持 0,/re/ 地址
  set_json() {
    local file=$1 key=$2 value=$3
    awk -v k="\"$key\"" -v v="$value" '!done && index($0, k) { sub(/: *"[^"]*"/, ": \"" v "\""); done=1 } { print }' "$file" > "$file.tmp" && mv "$file.tmp" "$file"
  }
fi

# ---- 下载与校验 ----
if [ -z "$VERSION" ]; then
  info "查询最新版本"
  VERSION=$(latest_version) || die "无法获取最新版本，请使用 --version 指定"
fi
BASE="https://github.com/$REPO/releases/download/v$VERSION"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fetch "$BASE/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt" || die "版本 $VERSION 不存在或无法下载"
NAME="ferry-$ROLE-$VERSION-$os-$arch.zip"
PORTABLE=0
if ! grep -q " $NAME\$" "$TMP/SHA256SUMS.txt"; then
  NAME="ferry-$ROLE-$VERSION-portable.zip"
  PORTABLE=1
  has dotnet || die "没有适用于 $os-$arch 的自包含包，portable 包需要先安装 ASP.NET Core 11 运行时"
fi
info "下载 $NAME"
fetch "$BASE/$NAME" "$TMP/$NAME" || die "下载失败：$BASE/$NAME"
expected=$(awk -v n="$NAME" '$2 == n {print $1}' "$TMP/SHA256SUMS.txt")
[ "$(sha256 "$TMP/$NAME")" = "$expected" ] || die "校验失败：$NAME 的 SHA-256 与 SHA256SUMS.txt 不一致"
mkdir "$TMP/pkg"
extract "$TMP/$NAME" "$TMP/pkg"
[ -f "$TMP/pkg/$APP.dll" ] || die "发布包内容不完整"

# ---- 安装 ----
FIRST=1
[ -f "$DIR/appsettings.json" ] && FIRST=0
if [ "$USE_SYSTEMD" = 1 ] && systemctl is-active --quiet "$SERVICE"; then
  info "停止 $SERVICE"
  systemctl stop "$SERVICE"
fi

mkdir -p "$DIR"
if [ "$FIRST" = 0 ]; then
  info "升级 $DIR 到 $VERSION（保留 appsettings.json 和 data）"
  find "$DIR" -mindepth 1 -maxdepth 1 ! -name data ! -name appsettings.json -exec rm -rf {} +
  rm -f "$TMP/pkg/appsettings.json"
else
  info "安装到 $DIR"
fi
cp -R "$TMP/pkg/." "$DIR/"
[ "$PORTABLE" = 1 ] || chmod +x "$DIR/$APP"

ADMIN_PASSWORD=""
if [ "$FIRST" = 1 ]; then
  if [ "$ROLE" = remote ]; then
    if [ -z "$PUBLIC_HOST" ]; then
      PUBLIC_HOST=$(fetch_text https://api.ipify.org 2>/dev/null | tr -d '[:space:]' || true)
      [ -n "$PUBLIC_HOST" ] || die "无法自动探测公网 IP，请使用 --public-host 指定"
      info "探测到公网 IP：$PUBLIC_HOST"
    fi
    printf '%s' "$PUBLIC_HOST" | grep -Eq '^[A-Za-z0-9.:-]+$' || die "公网地址无效：$PUBLIC_HOST"
    set_json "$DIR/appsettings.json" PublicHost "$PUBLIC_HOST"
  else
    ADMIN_PASSWORD=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 16 || true)
    set_json "$DIR/appsettings.json" AdminPassword "$ADMIN_PASSWORD"
  fi
  if [ "$USE_SYSTEMD" = 1 ]; then set_json "$DIR/appsettings.json" UpgradeMode service; fi
fi

if [ "$os" = linux ] && [ "$PORTABLE" = 0 ]; then
  if ! { has ldconfig && ldconfig -p 2>/dev/null | grep -q libicuuc; } && ! ls /usr/lib*/libicuuc.so* /usr/lib/*/libicuuc.so* >/dev/null 2>&1; then
    echo "提示：未检测到 ICU 库（libicu），程序可能无法启动。请先安装，例如 apt install libicu-dev 或 yum install libicu" >&2
  fi
fi

if [ "$PORTABLE" = 1 ]; then EXEC="$(command -v dotnet) $DIR/$APP.dll"; else EXEC="$DIR/$APP"; fi

# ---- 服务 ----
if [ "$USE_SYSTEMD" = 1 ]; then
  if ! id ferry >/dev/null 2>&1; then
    if has useradd; then useradd --system --no-create-home --home-dir "$PREFIX" --shell /usr/sbin/nologin ferry
    else adduser -S -H -h "$PREFIX" -s /sbin/nologin ferry
    fi
  fi
  chown -R ferry "$DIR"
  CAPS=""
  [ "$ROLE" = remote ] && CAPS="AmbientCapabilities=CAP_NET_BIND_SERVICE"
  cat > "/etc/systemd/system/$SERVICE.service" <<EOF
[Unit]
Description=ferry-tunnel $ROLE
After=network-online.target
Wants=network-online.target

[Service]
User=ferry
WorkingDirectory=$DIR
ExecStart=$EXEC
Restart=always
RestartSec=2
$CAPS

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now "$SERVICE"
  info "已启动服务 $SERVICE"
fi

# ---- 结果 ----
wait_file() {
  local i
  for i in $(seq 1 30); do [ -s "$1" ] && return 0; sleep 1; done
  return 1
}

echo
echo "ferry-tunnel $ROLE $VERSION 已安装到 $DIR"
if [ "$USE_SYSTEMD" = 1 ]; then
  echo "查看状态：systemctl status $SERVICE    查看日志：journalctl -u $SERVICE -f"
else
  echo "启动命令：cd $DIR && $EXEC"
fi

if [ "$ROLE" = remote ]; then
  echo "防火墙需要放行 TCP 19001（控制连接）、UDP 19002（P2P，可选）以及映射使用的公网端口。"
  if [ "$FIRST" = 1 ] && [ "$USE_SYSTEMD" = 1 ] && wait_file "$DIR/data/ticket-v2.txt"; then
    echo
    echo "加密请求信息（在本地管理台“远端设备”中添加时粘贴，绑定前请妥善保管）："
    cat "$DIR/data/ticket-v2.txt"
    echo
  elif [ "$FIRST" = 1 ]; then
    echo "启动后加密请求信息保存在 $DIR/data/ticket-v2.txt，也显示在 http://$PUBLIC_HOST:19001/"
  fi
else
  if [ -n "$ADMIN_PASSWORD" ]; then
    if [ "$USE_SYSTEMD" = 1 ] && wait_file "$DIR/data/configured-password-v2"; then
      # 密码已写入数据目录，从配置文件中清除明文
      set_json "$DIR/appsettings.json" AdminPassword ""
    else
      echo "首次启动后请把 $DIR/appsettings.json 中的 AdminPassword 改回空字符串，避免明文保存密码。"
    fi
    echo "管理台：http://127.0.0.1:19100    初始管理密码：$ADMIN_PASSWORD"
  else
    echo "管理台：http://127.0.0.1:19100"
  fi
  echo "管理台默认只允许本机访问；需要从其他机器访问时修改 appsettings.json 中的 BindAddress。"
fi
