#!/bin/bash
# ==============================================================================
# mproxy 全自动一键部署与无损升级初始化脚本
# 支持本地执行与 GitHub 远程一键安装 / 旧节点无损升级:
# curl -fsSL https://raw.githubusercontent.com/browndown381-pixel/mproxy/main/deploy/install.sh | sudo bash
# ==============================================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

GITHUB_REPO="${GITHUB_REPO:-"browndown381-pixel/mproxy"}"

# 现有配置文件无损自动升级助手 (保留全部已有监听器/端口/UUID/密码/证书路径，按需注入 AnyTLS 与 Reality-Vision)
migrate_existing_config() {
    local cfg_file="$1"
    local bin_core="$2"

    if [[ ! -f "$cfg_file" ]]; then
        return 0
    fi
    local py_bin=""
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        py_bin="python3"
    elif command -v python >/dev/null 2>&1 && python -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        py_bin="python"
    fi
    if [[ -z "$py_bin" ]]; then
        echo -e "${YELLOW}[提示]${PLAIN} 未检测到可用的 Python 3 环境，跳过现有配置文件特性迁移（原有配置 100% 保留）。"
        return 0
    fi

    local bak_file="${cfg_file}.bak.$(date +%s)"
    cp -p "$cfg_file" "$bak_file"

    local mig_rc=0
    "$py_bin" - "$cfg_file" "$bin_core" << 'PYEOF' || mig_rc=$?
import json
import os
import secrets
import string
import subprocess
import sys
import uuid

cfg_path = sys.argv[1]
bin_core = sys.argv[2]

with open(cfg_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

if not isinstance(cfg, dict):
    sys.exit(1)

changed = False

def to_int(val, default=0):
    if isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default

# 0. 确保 limits 连接并发上限充足，防止旧版低配参数在高并发复用下提前触顶拒绝
limits = cfg.get("limits")
if not isinstance(limits, dict):
    limits = {}
    cfg["limits"] = limits
    changed = True

if to_int(limits.get("max_conns"), 0) < 20000:
    limits["max_conns"] = 20000
    changed = True
if to_int(limits.get("max_conns_per_ip"), 0) < 512:
    limits["max_conns_per_ip"] = 512
    changed = True

# 1. 确保 outbound 包含 Happy Eyeballs v2 并发拨号与 TCP 隧道 QUIC 快速阻断参数
outbound = cfg.get("outbound")
if not isinstance(outbound, dict):
    outbound = {}
    cfg["outbound"] = outbound
    changed = True

if not outbound.get("dial_timeout"):
    outbound["dial_timeout"] = "8s"
    changed = True
if not outbound.get("happy_eyeballs_delay"):
    outbound["happy_eyeballs_delay"] = "150ms"
    changed = True
if "block_quic_on_tcp" not in outbound or outbound["block_quic_on_tcp"] is None:
    outbound["block_quic_on_tcp"] = True
    changed = True
if "block_private" not in outbound:
    outbound["block_private"] = True
    changed = True
if "bind" not in outbound:
    outbound["bind"] = ""
    changed = True

listeners = cfg.get("listeners")
if not isinstance(listeners, list):
    sys.exit(1)

def extract_port(listen_str):
    if not isinstance(listen_str, str) or ":" not in listen_str:
        return ""
    return listen_str.rsplit(":", 1)[-1].strip()

tcp_ports = set()
all_ports = set()
has_anytls = False
has_reality = False
existing_tls_cert = ""
existing_tls_key = ""
existing_fallback = ""
existing_vless_uuid = ""

for item in listeners:
    if not isinstance(item, dict):
        continue
    ltype = str(item.get("type", "")).strip().lower()
    port = extract_port(item.get("listen", ""))
    if port:
        all_ports.add(port)
        if ltype not in ("hysteria2", "hy2"):
            tcp_ports.add(port)

    if ltype == "anytls":
        has_anytls = True

    reality_cfg = item.get("reality")
    if isinstance(reality_cfg, dict) and bool(reality_cfg):
        has_reality = True

    tls_cfg = item.get("tls")
    if not existing_tls_cert and isinstance(tls_cfg, dict):
        c_path = str(tls_cfg.get("cert", "")).strip()
        k_path = str(tls_cfg.get("key", "")).strip()
        if c_path and k_path:
            existing_tls_cert = c_path
            existing_tls_key = k_path

    if not existing_fallback:
        fb = str(item.get("fallback", "")).strip()
        if fb:
            existing_fallback = fb

    if not existing_vless_uuid and ltype == "vless":
        pws = item.get("passwords")
        if isinstance(pws, list) and len(pws) > 0 and str(pws[0]).strip():
            existing_vless_uuid = str(pws[0]).strip()
        else:
            users = item.get("users")
            if isinstance(users, dict) and len(users) > 0:
                first_val = str(next(iter(users.values()))).strip()
                if first_val:
                    existing_vless_uuid = first_val

def gen_secret(length=16):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))

# 2. 若尚未配置 anytls 且 8443/tcp 未被其他 TCP 监听器占用，则复用现有证书无损注入 AnyTLS (0.0.0.0:8443)
if not has_anytls and "8443" not in tcp_ports:
    cert_path = existing_tls_cert or "/etc/mproxy/cert.pem"
    key_path = existing_tls_key or "/etc/mproxy/key.pem"
    fallback_addr = existing_fallback or "127.0.0.1:8088"
    if extract_port(fallback_addr) in tcp_ports:
        fallback_addr = "127.0.0.1:18088"

    anytls_listener = {
        "type": "anytls",
        "listen": "0.0.0.0:8443",
        "udp": True,
        "tls": {
            "cert": cert_path,
            "key": key_path,
        },
        "password": gen_secret(16),
        "fallback": fallback_addr,
    }
    listeners.append(anytls_listener)
    tcp_ports.add("8443")
    all_ports.add("8443")
    changed = True
    print("[迁移] 已在 0.0.0.0:8443 (TCP) 注入 AnyTLS 多路复用节点（自动复用证书: " + cert_path + "）")

# 3. 若尚未配置 reality 且 2053 端口空闲，则调用 mproxy-core -keygen 注入 VLESS + Reality + Vision 备用节点 (0.0.0.0:2053)
if not has_reality and "2053" not in all_ports:
    proc = subprocess.run([bin_core, "-keygen"], capture_output=True, text=True, check=True)
    priv_key = ""
    pub_key = ""
    short_id = ""
    for line in proc.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            if parts[0] == "PrivateKey:":
                priv_key = parts[1].strip()
            elif parts[0] == "PublicKey:":
                pub_key = parts[1].strip()
            elif parts[0] == "ShortID:":
                short_id = parts[1].strip()
    if not priv_key or not pub_key:
        raise RuntimeError("mproxy-core -keygen did not return valid X25519 keys")
    if not short_id:
        short_id = secrets.token_hex(8)

    vless_uuid = existing_vless_uuid or str(uuid.uuid4())
    reality_listener = {
        "type": "vless",
        "listen": "0.0.0.0:2053",
        "udp": True,
        "flow": "xtls-rprx-vision",
        "passwords": [vless_uuid],
        "reality": {
            "dest": "www.microsoft.com:443",
            "server_names": ["www.microsoft.com", "microsoft.com"],
            "private_key": priv_key,
            "public_key": pub_key,
            "short_ids": [short_id],
        },
    }
    listeners.append(reality_listener)
    tcp_ports.add("2053")
    all_ports.add("2053")
    changed = True
    print("[迁移] 已在 0.0.0.0:2053 (TCP) 注入 VLESS + Reality + XTLS-Vision 免域名强抗封锁节点")

if not changed:
    sys.exit(2)

tmp_path = cfg_path + ".tmp." + str(os.getpid())
with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
os.replace(tmp_path, cfg_path)
PYEOF

    if [[ $mig_rc -eq 2 ]]; then
        rm -f "$bak_file"
        echo -e "${GREEN}[保持]${PLAIN} 检测到现有配置文件已具备全部 Phase 2 特性，原配置无损保留。"
        return 0
    elif [[ $mig_rc -ne 0 ]]; then
        cp -f "$bak_file" "$cfg_file"
        chmod 600 "$cfg_file" 2>/dev/null || true
        echo -e "${YELLOW}[警告]${PLAIN} 配置自动迁移未完成，已无损恢复原配置 (备份: ${bak_file})。"
        return 1
    fi

    chmod 600 "$cfg_file" 2>/dev/null || true
    if ! "$bin_core" -t -c "$cfg_file" >/dev/null 2>&1; then
        cp -f "$bak_file" "$cfg_file"
        chmod 600 "$cfg_file" 2>/dev/null || true
        echo -e "${RED}[回滚]${PLAIN} 迁移后的配置未通过 -t 语法校验，已自动无损恢复原配置 (备份: ${bak_file})！"
        return 1
    fi

    echo -e "${GREEN}[成功]${PLAIN} 现有服务器配置已完成无损升级 (原配置安全备份: ${bak_file})"
    return 0
}

echo -e "=================================================================="
echo -e "        ${CYAN}mproxy 现代多协议代理 全自动一键部署${PLAIN}"
echo -e "=================================================================="

# 1. 检查 root 权限
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[错误]${PLAIN} 本安装脚本必须以 root 权限运行！请使用: sudo bash $0"
    exit 1
fi

# 2. 检查系统架构 (amd64 / arm64)
ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64)
        BIN_ARCH="amd64"
        ;;
    aarch64|arm64)
        BIN_ARCH="arm64"
        ;;
    *)
        echo -e "${RED}[错误]${PLAIN} 暂不支持的 CPU 架构: $ARCH"
        exit 1
        ;;
esac
echo -e "${GREEN}[1/7]${PLAIN} 检测到 CPU 架构: ${CYAN}${BIN_ARCH}${PLAIN}"

# 3. 安装依赖工具 (curl, ca-certificates, openssl, tar, iptables, git, python3)
echo -e "${GREEN}[2/7]${PLAIN} 检查并安装基础依赖工具..."
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y curl ca-certificates openssl tar iptables git python3 systemd >/dev/null 2>&1 || true
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl ca-certificates openssl tar iptables git python3 systemd >/dev/null 2>&1 || true
elif command -v yum >/dev/null 2>&1; then
    yum install -y curl ca-certificates openssl tar iptables git python3 systemd >/dev/null 2>&1 || true
fi

# 4. 定位与安装核心二进制
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo "")"
    PROJECT_ROOT="$(dirname "$SCRIPT_DIR" 2>/dev/null || echo "")"
else
    SCRIPT_DIR=""
    PROJECT_ROOT=""
fi

echo -e "${GREEN}[3/7]${PLAIN} 部署 mproxy 核心二进制..."

INSTALLED=0
BIN_NAME="mproxy-linux-${BIN_ARCH}"
TMP_BIN="/tmp/${BIN_NAME}.$$"

if [[ -x /usr/local/go/bin/go ]]; then
    export PATH=$PATH:/usr/local/go/bin
fi

# 策略 1：若显式指定 BUILD_FROM_SOURCE=1 且本地目录有源码，优先本地编译
if [[ "${BUILD_FROM_SOURCE:-0}" == "1" ]] && command -v go >/dev/null 2>&1 && [[ -n "$PROJECT_ROOT" && -f "$PROJECT_ROOT/main.go" ]]; then
    echo -e "${CYAN}检测到 BUILD_FROM_SOURCE=1，正在本地编译最新源码...${PLAIN}"
    (cd "$PROJECT_ROOT" && go mod tidy && go build -trimpath -ldflags="-s -w" -o "$TMP_BIN" .)
    chmod +x "$TMP_BIN"
    mv -f "$TMP_BIN" /usr/local/bin/mproxy-core
    INSTALLED=1
fi

# 策略 2：默认优先从 GitHub Releases 下载预编译二进制并校验 SHA256
if [[ $INSTALLED -eq 0 ]]; then
    RELEASE_BASE="https://github.com/${GITHUB_REPO}/releases/latest/download"
    echo -e "${CYAN}正在从 GitHub Release (${GITHUB_REPO}) 获取预编译程序...${PLAIN}"
    if curl -fL --retry 3 -o "$TMP_BIN" "${RELEASE_BASE}/${BIN_NAME}" 2>/dev/null; then
        if curl -fsSL -o "/tmp/sha256sums.$$" "${RELEASE_BASE}/sha256sums.txt" 2>/dev/null; then
            EXPECTED_SUM=$(awk -v f="$BIN_NAME" '$2 == f {print $1}' "/tmp/sha256sums.$$")
            ACTUAL_SUM=$(sha256sum "$TMP_BIN" | awk '{print $1}')
            rm -f "/tmp/sha256sums.$$"
            if [[ -n "$EXPECTED_SUM" && "$EXPECTED_SUM" != "$ACTUAL_SUM" ]]; then
                echo -e "${RED}[错误]${PLAIN} Release 二进制 SHA256 校验失败！"
                rm -f "$TMP_BIN"
                exit 1
            fi
        fi
        chmod +x "$TMP_BIN"
        mv -f "$TMP_BIN" /usr/local/bin/mproxy-core
        INSTALLED=1
    fi
fi

# 策略 3：回退使用本地仓库 dist/ 或 GitHub main 分支 dist/ 预编译二进制
if [[ $INSTALLED -eq 0 ]]; then
    if [[ -n "$PROJECT_ROOT" && -f "$PROJECT_ROOT/dist/${BIN_NAME}" ]]; then
        echo -e "${CYAN}使用本地仓库 dist/${BIN_NAME} 预编译二进制...${PLAIN}"
        cp -f "$PROJECT_ROOT/dist/${BIN_NAME}" "$TMP_BIN"
        chmod +x "$TMP_BIN"
        mv -f "$TMP_BIN" /usr/local/bin/mproxy-core
        INSTALLED=1
    elif curl -fL --retry 2 -o "$TMP_BIN" "https://raw.githubusercontent.com/${GITHUB_REPO}/main/dist/${BIN_NAME}" 2>/dev/null; then
        echo -e "${CYAN}使用远程分支 dist/${BIN_NAME} 预编译二进制...${PLAIN}"
        chmod +x "$TMP_BIN"
        mv -f "$TMP_BIN" /usr/local/bin/mproxy-core
        INSTALLED=1
    fi
fi

# 策略 4：终极兜底——自动配置 Go 1.22 并拉取源码现场编译
if [[ $INSTALLED -eq 0 ]]; then
    echo -e "${YELLOW}未找到可用预编译包，正在配置 Go 环境从源码编译...${PLAIN}"
    if ! command -v go >/dev/null 2>&1; then
        GO_TAR="go1.22.8.linux-${BIN_ARCH}.tar.gz"
        if curl -fsSL -o "/tmp/${GO_TAR}" "https://go.dev/dl/${GO_TAR}" 2>/dev/null; then
            rm -rf /usr/local/go && tar -C /usr/local -xzf "/tmp/${GO_TAR}"
            rm -f "/tmp/${GO_TAR}"
            export PATH=$PATH:/usr/local/go/bin
        elif command -v apt-get >/dev/null 2>&1; then
            apt-get install -y golang >/dev/null 2>&1 || true
        fi
    fi
    if command -v go >/dev/null 2>&1; then
        if [[ -n "$PROJECT_ROOT" && -f "$PROJECT_ROOT/main.go" ]]; then
            (cd "$PROJECT_ROOT" && go mod tidy && go build -trimpath -ldflags="-s -w" -o "$TMP_BIN" .)
            chmod +x "$TMP_BIN"
            mv -f "$TMP_BIN" /usr/local/bin/mproxy-core
            INSTALLED=1
        else
            TMP_SRC=$(mktemp -d)
            if git clone --depth=1 "https://github.com/${GITHUB_REPO}.git" "$TMP_SRC" 2>/dev/null; then
                (cd "$TMP_SRC" && go mod tidy && go build -trimpath -ldflags="-s -w" -o "$TMP_BIN" .)
                chmod +x "$TMP_BIN"
                mv -f "$TMP_BIN" /usr/local/bin/mproxy-core
                INSTALLED=1
            fi
            rm -rf "$TMP_SRC"
        fi
    fi
fi

# 校验核心二进制是否就绪
if [[ ! -f /usr/local/bin/mproxy-core || ! -x /usr/local/bin/mproxy-core ]]; then
    echo -e "${RED}[错误]${PLAIN} 无法获取 mproxy-core 可执行文件！"
    echo -e "请确认 GitHub Release 已生成，或在源码目录执行: go mod tidy && go build -o /usr/local/bin/mproxy-core ."
    exit 1
fi

# 安装 CLI 快捷管理工具
TMP_SH="/tmp/mproxy.sh.$$"
if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/mproxy.sh" ]]; then
    cp -f "$SCRIPT_DIR/mproxy.sh" "$TMP_SH"
    chmod +x "$TMP_SH"
    mv -f "$TMP_SH" /usr/local/bin/mproxy
elif curl -fsSL "https://raw.githubusercontent.com/${GITHUB_REPO}/main/deploy/mproxy.sh" -o "$TMP_SH" 2>/dev/null; then
    chmod +x "$TMP_SH"
    mv -f "$TMP_SH" /usr/local/bin/mproxy
fi

# 5. 生成生产环境配置与安全凭据（或对已有节点执行无损平滑升级）
echo -e "${GREEN}[4/7]${PLAIN} 初始化配置与安全凭据..."
mkdir -p /etc/mproxy

# 生成默认自签 TLS 证书（若用户已申请 Let's Encrypt 权威证书则完整保留）
if [[ ! -f /etc/mproxy/cert.pem || ! -f /etc/mproxy/key.pem ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout /etc/mproxy/key.pem -out /etc/mproxy/cert.pem \
        -days 3650 -nodes -subj "/CN=www.microsoft.com" >/dev/null 2>&1
    chmod 600 /etc/mproxy/key.pem
fi

# 若不存在配置文件，则全自动生成旗舰多协议配置（443 Reality-Vision + 8443/tcp AnyTLS + 8443/udp Hy2）
if [[ ! -f /etc/mproxy/config.json ]]; then
    VLESS_UUID=$(openssl rand -hex 16 | awk '{print substr($0,1,8)"-"substr($0,9,4)"-"substr($0,13,4)"-"substr($0,17,4)"-"substr($0,21,12)}')
    ANYTLS_PW=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 16)
    HY2_PW=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 16)
    TROJAN_PW=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 16)
    SS_PW=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 16)
    SOCKS_PW=$(openssl rand -base64 24 | tr -dc 'a-zA-Z0-9' | head -c 12)
    SUB_TOKEN=$(openssl rand -hex 16)

    KEYGEN_OUT=$(/usr/local/bin/mproxy-core -keygen)
    REALITY_PRIV=$(printf '%s\n' "$KEYGEN_OUT" | awk '/^PrivateKey:/ {print $2; exit}')
    REALITY_PUB=$(printf '%s\n' "$KEYGEN_OUT" | awk '/^PublicKey:/ {print $2; exit}')
    REALITY_SID=$(printf '%s\n' "$KEYGEN_OUT" | awk '/^ShortID:/ {print $2; exit}')
    REALITY_SID="${REALITY_SID:-$(openssl rand -hex 8)}"

    cat > /etc/mproxy/config.json << EOF
{
  "log_level": "info",
  "metrics_listen": "127.0.0.1:9090",
  "sub_token": "${SUB_TOKEN}",
  "limits": {
    "max_conns": 20000,
    "max_conns_per_ip": 512,
    "idle_timeout": "5m",
    "handshake_timeout": "10s",
    "ban_after_failures": 8,
    "ban_duration": "10m",
    "shutdown_grace": "30s"
  },
  "outbound": {
    "dial_timeout": "8s",
    "happy_eyeballs_delay": "150ms",
    "block_quic_on_tcp": true,
    "block_private": true,
    "bind": ""
  },
  "listeners": [
    {
      "type": "vless",
      "listen": "0.0.0.0:443",
      "udp": true,
      "flow": "xtls-rprx-vision",
      "passwords": ["${VLESS_UUID}"],
      "reality": {
        "dest": "www.microsoft.com:443",
        "server_names": ["www.microsoft.com", "microsoft.com"],
        "private_key": "${REALITY_PRIV}",
        "public_key": "${REALITY_PUB}",
        "short_ids": ["${REALITY_SID}"]
      }
    },
    {
      "type": "anytls",
      "listen": "0.0.0.0:8443",
      "udp": true,
      "tls": {
        "cert": "/etc/mproxy/cert.pem",
        "key": "/etc/mproxy/key.pem"
      },
      "password": "${ANYTLS_PW}",
      "fallback": "127.0.0.1:8088"
    },
    {
      "type": "hysteria2",
      "listen": "0.0.0.0:8443",
      "udp": true,
      "tls": {
        "cert": "/etc/mproxy/cert.pem",
        "key": "/etc/mproxy/key.pem"
      },
      "hy2": {
        "password": "${HY2_PW}",
        "alpn": ["h3"],
        "masquerade": "127.0.0.1:8088"
      }
    },
    {
      "type": "vless",
      "listen": "0.0.0.0:8080",
      "udp": true,
      "passwords": ["${VLESS_UUID}"],
      "transport": {
        "type": "ws",
        "ws": {
          "path": "/vless-ws"
        }
      }
    },
    {
      "type": "trojan",
      "listen": "0.0.0.0:9443",
      "udp": true,
      "tls": {
        "cert": "/etc/mproxy/cert.pem",
        "key": "/etc/mproxy/key.pem"
      },
      "passwords": ["${TROJAN_PW}"],
      "fallback": "127.0.0.1:8088",
      "fallback_proxy_protocol": true
    },
    {
      "type": "shadowsocks",
      "listen": "0.0.0.0:8388",
      "udp": true,
      "method": "aes-256-gcm",
      "password": "${SS_PW}"
    },
    {
      "type": "socks5",
      "listen": "127.0.0.1:1080",
      "udp": true,
      "users": {
        "admin": "${SOCKS_PW}"
      }
    }
  ]
}
EOF
    chmod 600 /etc/mproxy/config.json
    echo -e "${GREEN}[成功]${PLAIN} 已生成全新旗舰多协议配置文件: /etc/mproxy/config.json"
else
    echo -e "${CYAN}检测到已有配置文件 /etc/mproxy/config.json，正在执行无损平滑升级...${PLAIN}"
    migrate_existing_config /etc/mproxy/config.json /usr/local/bin/mproxy-core || true
fi

# 6. 配置网络内核调优 (BBR & TCP Fast Open)
echo -e "${GREEN}[5/7]${PLAIN} 开启 BBR 拥塞控制算法与网络内核优化..."
cat > /etc/sysctl.d/99-mproxy.conf << 'EOF'
# /etc/sysctl.d/99-mproxy.conf  —— 执行 sysctl --system 生效
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 60
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 3
net.ipv4.ip_local_port_range = 10240 65535
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 131072 16777216
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.netfilter.nf_conntrack_max = 262144
net.netfilter.nf_conntrack_tcp_timeout_established = 1800
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
net.netfilter.nf_conntrack_udp_timeout = 30
net.netfilter.nf_conntrack_udp_timeout_stream = 120
EOF
modprobe nf_conntrack >/dev/null 2>&1 || true
sysctl --system >/dev/null 2>&1 || true

# 配置 UDP Port Hopping (针对 Hysteria 2 UDP 端口跳跃抗 QoS，同时兼容 IPv4 与 IPv6)
if command -v iptables >/dev/null 2>&1; then
    iptables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || \
    iptables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || true
fi
if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || \
    ip6tables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || true
fi

# 自动放行防火墙端口 (443, 8443 TCP/UDP, 2053 TCP, 20000-50000 UDP 等)
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    ufw allow 443/tcp >/dev/null 2>&1 || true
    ufw allow 8443/tcp >/dev/null 2>&1 || true
    ufw allow 8443/udp >/dev/null 2>&1 || true
    ufw allow 2053/tcp >/dev/null 2>&1 || true
    ufw allow 20000:50000/udp >/dev/null 2>&1 || true
    ufw allow 8080/tcp >/dev/null 2>&1 || true
    ufw allow 9443/tcp >/dev/null 2>&1 || true
    ufw allow 8388/tcp >/dev/null 2>&1 || true
    ufw allow 8388/udp >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port=443/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=8443/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=8443/udp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=2053/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=20000:50000/udp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=8080/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=9443/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=8388/tcp >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port=8388/udp >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
fi

# 7. 配置内存软上限 (GOMEMLIMIT) 与 systemd 服务自启
echo -e "${GREEN}[6/7]${PLAIN} 配置内存保护上限与 systemd 系统服务..."
# 读取物理内存 MemTotal，按约 70% 计算 GOMEMLIMIT（范围 256MiB ~ 4096MiB），防止低配 VPS OOM
MEM_TOTAL_KB=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)
if [[ "$MEM_TOTAL_KB" =~ ^[0-9]+$ && "$MEM_TOTAL_KB" -gt 0 ]]; then
    MEM_LIMIT=$(( (MEM_TOTAL_KB / 1024) * 70 / 100 ))
    if [[ "$MEM_LIMIT" -lt 256 ]]; then
        MEM_LIMIT=256
    elif [[ "$MEM_LIMIT" -gt 4096 ]]; then
        MEM_LIMIT=4096
    fi
else
    MEM_LIMIT=400
fi
if [[ ! -f /etc/mproxy/env ]]; then
    cat > /etc/mproxy/env << EOF
GOMEMLIMIT=${MEM_LIMIT}MiB
EOF
    chmod 600 /etc/mproxy/env
elif ! grep -q '^GOMEMLIMIT=' /etc/mproxy/env 2>/dev/null; then
    printf 'GOMEMLIMIT=%sMiB\n' "$MEM_LIMIT" >> /etc/mproxy/env
fi

cat > /etc/systemd/system/mproxy.service << 'EOF'
[Unit]
Description=mproxy multi-protocol proxy service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=GOMEMLIMIT=400MiB
EnvironmentFile=-/etc/mproxy/env
ExecStartPre=+/bin/sh -c 'command -v iptables >/dev/null 2>&1 && (iptables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || iptables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null) || true'
ExecStartPre=+/bin/sh -c 'command -v ip6tables >/dev/null 2>&1 && (ip6tables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || ip6tables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null) || true'
ExecStart=/usr/local/bin/mproxy-core -c /etc/mproxy/config.json
Restart=always
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# 启动 systemd 服务前校验配置文件合法性
if ! /usr/local/bin/mproxy-core -t -c /etc/mproxy/config.json; then
    echo -e "${RED}[错误]${PLAIN} 配置文件 /etc/mproxy/config.json 校验失败，已中止启动服务！"
    exit 1
fi

systemctl daemon-reload
systemctl enable mproxy >/dev/null 2>&1
systemctl restart mproxy

# 8. 验证服务启动状态并输出订阅链接
echo -e "${GREEN}[7/7]${PLAIN} 验证服务运行状态..."
sleep 1
if systemctl is-active --quiet mproxy; then
    ACTIVE_MEM_LIMIT=$(awk -F= '/^GOMEMLIMIT=/{print $2; exit}' /etc/mproxy/env 2>/dev/null || true)
    ACTIVE_MEM_LIMIT="${ACTIVE_MEM_LIMIT:-${MEM_LIMIT}MiB}"
    echo -e "\n${GREEN}==================================================================${PLAIN}"
    echo -e "${GREEN}          恭喜！mproxy 现代多协议代理服务已成功部署并启动！${PLAIN}"
    echo -e "${GREEN}==================================================================${PLAIN}"
    echo -e "  快捷管理命令: ${CYAN}mproxy${PLAIN} (在任意终端输入即可打开管理面板)"
    echo -e "  配置文件路径: ${YELLOW}/etc/mproxy/config.json${PLAIN}"
    echo -e "  内存上限配置: ${YELLOW}/etc/mproxy/env${PLAIN} (当前 GOMEMLIMIT=${ACTIVE_MEM_LIMIT})"
    echo -e "  配置无损升级: ${CYAN}sudo mproxy upgrade-config${PLAIN}"
    echo -e "  健康指标诊断: ${CYAN}sudo mproxy stats${PLAIN}"
    echo -e "  服务状态查询: ${CYAN}systemctl status mproxy${PLAIN}"
    echo -e "  实时日志查看: ${CYAN}journalctl -u mproxy -f${PLAIN}"
    echo -e "------------------------------------------------------------------"
    echo -e "${YELLOW}[云安全组提醒]${PLAIN} 如使用 AWS / Oracle Cloud / 阿里云 / 腾讯云等云服务器，"
    echo -e "  请务必在云控制台【安全组 / 防火墙】入方向放行以下端口，否则客户端无法连接："
    echo -e "  - TCP: ${CYAN}443${PLAIN}, ${CYAN}8443${PLAIN} (AnyTLS), ${CYAN}2053${PLAIN} (Reality), ${CYAN}8080${PLAIN}, ${CYAN}9443${PLAIN}, ${CYAN}8388${PLAIN}"
    echo -e "  - UDP: ${CYAN}8443${PLAIN} (Hy2), ${CYAN}20000-50000${PLAIN} (Hy2 端口跳跃), ${CYAN}8388${PLAIN} (SS UDP)"
    echo -e "------------------------------------------------------------------\n"

    PUBLIC_IP=$(curl -s4 --max-time 3 ip.sb || curl -s4 --max-time 3 ifconfig.me || echo "")
    SUB_HOST=""
    if [[ -f /etc/mproxy/domain ]]; then
        SUB_HOST=$(tr -d ' \r\n' < /etc/mproxy/domain)
    elif [[ -f /etc/mproxy/cert.pem ]] && command -v openssl >/dev/null 2>&1; then
        CERT_CN=$(openssl x509 -in /etc/mproxy/cert.pem -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p')
        if [[ -n "$CERT_CN" && "$CERT_CN" != "www.microsoft.com" && "$CERT_CN" != "localhost" ]]; then
            SUB_HOST="$CERT_CN"
        fi
    fi
    if [[ -z "$SUB_HOST" ]]; then
        SUB_HOST="${PUBLIC_IP:-YOUR_SERVER_IP}"
    fi
    /usr/local/bin/mproxy-core -sub -host "$SUB_HOST" -ip "$PUBLIC_IP" -c /etc/mproxy/config.json
else
    echo -e "${RED}[警告]${PLAIN} 服务启动异常，请执行: journalctl -u mproxy -n 30 查看详细原因"
fi
