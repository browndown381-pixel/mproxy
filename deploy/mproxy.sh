#!/bin/bash
# ==============================================================================
# mproxy 管理面板 & 快捷命令工具
# ==============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

CONFIG_FILE="${CONFIG_FILE:-/etc/mproxy/config.json}"
BIN_CORE="${BIN_CORE:-/usr/local/bin/mproxy-core}"
SERVICE_NAME="${SERVICE_NAME:-mproxy}"
GITHUB_REPO="${GITHUB_REPO:-"browndown381-pixel/mproxy"}"

# 如果带有参数，且首个参数以 - 开头 (如 -c config.json)，直接透传给核心程序
if [[ "$#" -gt 0 && "$1" == -* ]]; then
    exec "$BIN_CORE" "$@"
fi

# 检查权限
check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[错误]${PLAIN} 该命令必须以 root 权限运行！请使用 sudo mproxy"
        exit 1
    fi
}

# 获取服务运行状态
get_status() {
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}正在运行${PLAIN}"
    else
        echo -e "${RED}未运行${PLAIN}"
    fi
}

# 获取 BBR 状态
get_bbr_status() {
    local bbr=$(sysctl net.ipv4.tcp_congestion_control 2>/dev/null | awk '{print $3}')
    if [[ "$bbr" == "bbr" ]]; then
        echo -e "${GREEN}已开启 (BBR)${PLAIN}"
    else
        echo -e "${YELLOW}未启用 ($bbr)${PLAIN}"
    fi
}

find_python3() {
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        echo "python3"
    elif command -v python >/dev/null 2>&1 && python -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        echo "python"
    fi
}

# 从配置文件动态读取 Hysteria 2 监听端口（若配置中无 Hy2 监听器则返回空字符串以跳过 NAT）
get_hy2_port() {
    local cfg_file="${1:-$CONFIG_FILE}"
    if [[ ! -r "$cfg_file" ]]; then
        return 0
    fi
    local py_bin
    py_bin="$(find_python3)"
    if [[ -n "$py_bin" ]]; then
        "$py_bin" - "$cfg_file" 2>/dev/null << 'PYEOF' || true
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    cfg = json.load(f)
for item in cfg.get("listeners") or []:
    if not isinstance(item, dict):
        continue
    ltype = str(item.get("type", "")).strip().lower()
    if ltype in ("hysteria2", "hy2"):
        listen = str(item.get("listen", "")).strip()
        if ":" in listen:
            port = listen.rsplit(":", 1)[-1].strip()
            if port.isdigit() and 1 <= int(port) <= 65535:
                print(port)
                sys.exit(0)
        print("8443")
        sys.exit(0)
PYEOF
        return 0
    fi
    if grep -qiE '"type"[[:space:]]*:[[:space:]]*"(hysteria2|hy2)"' "$cfg_file" 2>/dev/null; then
        local port
        port=$(awk '
            /"type"[[:space:]]*:[[:space:]]*"(hysteria2|hy2)"/ { in_hy2 = 1; next }
            in_hy2 && /"listen"[[:space:]]*:/ {
                if (match($0, /:[0-9]+"/)) {
                    p = substr($0, RSTART + 1, RLENGTH - 2)
                    print p
                    exit
                }
            }
            in_hy2 && /\}/ { in_hy2 = 0 }
        ' "$cfg_file" 2>/dev/null || true)
        echo "${port:-8443}"
    fi
}

# 检测配置文件中是否包含绑定 TCP 80 端口的监听器
config_binds_port_80() {
    local cfg_file="${1:-$CONFIG_FILE}"
    if [[ ! -r "$cfg_file" ]]; then
        return 1
    fi
    local py_bin
    py_bin="$(find_python3)"
    if [[ -n "$py_bin" ]]; then
        "$py_bin" - "$cfg_file" << 'PYEOF' >/dev/null 2>&1
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    cfg = json.load(f)
for item in cfg.get("listeners") or []:
    if not isinstance(item, dict):
        continue
    ltype = str(item.get("type", "")).strip().lower()
    if ltype in ("hysteria2", "hy2"):
        continue
    listen = str(item.get("listen", "")).strip()
    if ":" in listen and listen.rsplit(":", 1)[-1].strip() == "80":
        sys.exit(0)
sys.exit(1)
PYEOF
        return $?
    fi
    grep -qE '"listen"[[:space:]]*:[[:space:]]*"[^"]*:80"' "$cfg_file" 2>/dev/null
}

# 清理 mproxy 的 20000:50000 UDP PREROUTING NAT 规则（可指定保留的目标端口）
clear_port_hop_nat() {
    local keep_port="${1:-}"
    local tool rule port
    for tool in iptables ip6tables; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            continue
        fi
        while IFS= read -r rule; do
            port=$(printf '%s\n' "$rule" | sed -n 's/.*--to-ports[[:space:]][[:space:]]*\([0-9][0-9]*\).*/\1/p')
            if [[ -z "$port" ]]; then
                continue
            fi
            if [[ -n "$keep_port" && "$port" == "$keep_port" ]]; then
                continue
            fi
            while "$tool" -t nat -D PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$port" 2>/dev/null; do
                :
            done
        done < <("$tool" -t nat -S PREROUTING 2>/dev/null | grep -E -- '--dport[[:space:]]+20000:50000.*-j[[:space:]]+REDIRECT.*--to-ports' || true)
        if [[ "$keep_port" != "8443" ]]; then
            while "$tool" -t nat -D PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null; do
                :
            done
        fi
    done
}

# 按当前配置动态同步 Hysteria 2 UDP 端口跳跃 NAT 规则 (20000:50000 -> <hy2_port>)
sync_port_hop_nat() {
    local cfg_file="${1:-$CONFIG_FILE}"
    local hy2_port
    hy2_port="$(get_hy2_port "$cfg_file")"
    if [[ -z "$hy2_port" ]]; then
        clear_port_hop_nat ""
        return 0
    fi
    clear_port_hop_nat "$hy2_port"
    if command -v iptables >/dev/null 2>&1; then
        iptables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$hy2_port" 2>/dev/null || \
        iptables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$hy2_port" 2>/dev/null || true
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$hy2_port" 2>/dev/null || \
        ip6tables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$hy2_port" 2>/dev/null || true
    fi
}

# 从配置文件提取实际对外监听的端口/协议列表（跳过回环监听，不暴露已删除协议端口）
get_firewall_port_specs() {
    local cfg_file="${1:-$CONFIG_FILE}"
    local py_bin
    py_bin="$(find_python3)"
    if [[ -r "$cfg_file" && -n "$py_bin" ]]; then
        local specs=""
        specs=$("$py_bin" - "$cfg_file" 2>/dev/null << 'PYEOF' || true
import ipaddress
import json
import sys

def split_host_port(addr):
    s = str(addr or "").strip()
    if not s or ":" not in s:
        return "", ""
    if s.startswith("["):
        end = s.find("]")
        if end == -1 or end + 1 >= len(s) or s[end + 1] != ":":
            return "", ""
        return s[1:end].strip(), s[end + 2:].strip()
    host, port = s.rsplit(":", 1)
    return host.strip(), port.strip()

def is_loopback_host(host):
    h = host.strip().lower()
    if not h or h in ("0.0.0.0", "::", "*"):
        return False
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

with open(sys.argv[1], "r", encoding="utf-8") as f:
    cfg = json.load(f)

specs = set()
has_hy2 = False
for item in cfg.get("listeners") or []:
    if not isinstance(item, dict):
        continue
    ltype = str(item.get("type", "")).strip().lower()
    host, port = split_host_port(item.get("listen", ""))
    if not port.isdigit() or not (1 <= int(port) <= 65535):
        continue
    if is_loopback_host(host):
        continue
    if ltype in ("hysteria2", "hy2"):
        specs.add(f"{port}/udp")
        has_hy2 = True
    elif ltype == "shadowsocks":
        specs.add(f"{port}/tcp")
        if item.get("udp", True) is not False:
            specs.add(f"{port}/udp")
    else:
        specs.add(f"{port}/tcp")

if has_hy2:
    specs.add("20000:50000/udp")

for spec in sorted(specs):
    print(spec)
PYEOF
)
        if [[ -n "$specs" ]]; then
            printf '%s\n' "$specs"
            return 0
        fi
    fi
    printf '%s\n' "443/tcp" "8443/tcp" "8443/udp" "2053/tcp" "20000:50000/udp"
}

# 按配置文件实际启用的监听器放行防火墙端口
ensure_firewall_ports() {
    local cfg_file="${1:-$CONFIG_FILE}"
    local spec fw_spec
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        while IFS= read -r spec; do
            [[ -z "$spec" ]] && continue
            ufw allow "$spec" >/dev/null 2>&1 || true
        done < <(get_firewall_port_specs "$cfg_file")
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        while IFS= read -r spec; do
            [[ -z "$spec" ]] && continue
            fw_spec="${spec/:/-}"
            firewall-cmd --permanent --add-port="$fw_spec" >/dev/null 2>&1 || true
        done < <(get_firewall_port_specs "$cfg_file")
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
}

# 同步 /etc/mproxy/env (GOMEMLIMIT) 与 systemd 服务单元文件
sync_systemd_and_env() {
    check_root
    mkdir -p /etc/mproxy
    local mem_total_kb mem_limit
    mem_total_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)
    if [[ "$mem_total_kb" =~ ^[0-9]+$ && "$mem_total_kb" -gt 0 ]]; then
        mem_limit=$(( (mem_total_kb / 1024) * 70 / 100 ))
        if [[ "$mem_limit" -lt 256 ]]; then
            mem_limit=256
        elif [[ "$mem_limit" -gt 4096 ]]; then
            mem_limit=4096
        fi
    else
        mem_limit=400
    fi
    if [[ ! -f /etc/mproxy/env ]]; then
        cat > /etc/mproxy/env << EOF
GOMEMLIMIT=${mem_limit}MiB
EOF
        chmod 600 /etc/mproxy/env
    elif ! grep -q '^GOMEMLIMIT=' /etc/mproxy/env 2>/dev/null; then
        printf 'GOMEMLIMIT=%sMiB\n' "$mem_limit" >> /etc/mproxy/env
    fi

    if [[ -d /etc/systemd/system ]]; then
        cat > "/etc/systemd/system/${SERVICE_NAME}.service" << EOF
[Unit]
Description=mproxy multi-protocol proxy service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=GOMEMLIMIT=400MiB
EnvironmentFile=-/etc/mproxy/env
ExecStartPre=+/bin/sh -c 'if [ -x /usr/local/bin/mproxy ]; then /usr/local/bin/mproxy _sync_hop ${CONFIG_FILE}; fi'
ExecStart=${BIN_CORE} -c ${CONFIG_FILE}
Restart=always
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
}

# 现有配置文件无损自动升级助手 (保留全部已有监听器/端口/UUID/密码/证书路径，按需注入 AnyTLS 与 Reality-Vision)
migrate_config_file() {
    local cfg_file="${1:-$CONFIG_FILE}"
    local bin_core="${2:-$BIN_CORE}"

    if [[ ! -f "$cfg_file" ]]; then
        echo -e "${RED}[错误]${PLAIN} 配置文件不存在: $cfg_file"
        return 1
    fi
    local py_bin
    py_bin="$(find_python3)"
    if [[ -z "$py_bin" ]]; then
        echo -e "${YELLOW}[提示]${PLAIN} 未检测到可用的 Python 3 环境，跳过配置文件自动迁移（原有配置保持不变）。"
        return 0
    fi

    local cfg_dir
    cfg_dir="$(dirname "$cfg_file")"
    if [[ "$cfg_dir" == "/etc/mproxy" ]]; then
        mkdir -p /etc/mproxy 2>/dev/null || true
        if [[ ! -f /etc/mproxy/cert.pem || ! -f /etc/mproxy/key.pem ]] && command -v openssl >/dev/null 2>&1; then
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -keyout /etc/mproxy/key.pem -out /etc/mproxy/cert.pem \
                -days 3650 -nodes -subj "/CN=www.microsoft.com" >/dev/null 2>&1 || true
            chmod 600 /etc/mproxy/key.pem 2>/dev/null || true
        fi
    fi

    local bak_file="${cfg_file}.bak.$(date +%s)"
    cp -p "$cfg_file" "$bak_file"

    local mig_rc=0
    "$py_bin" - "$cfg_file" "$bin_core" << 'PYEOF' || mig_rc=$?
import json
import os
import secrets
import socket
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

def is_tcp_port_available(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("0.0.0.0", int(port)))
        return True
    except OSError:
        return False
    finally:
        s.close()

sub_token = cfg.get("sub_token")
if not isinstance(sub_token, str) or not sub_token.strip():
    cfg["sub_token"] = secrets.token_hex(16)
    changed = True
    print("[迁移] 已自动生成 32 位随机 sub_token，保护 /sub 与 /metrics 访问安全")

limits = cfg.get("limits")
if not isinstance(limits, dict):
    limits = {}
    cfg["limits"] = limits
    changed = True

if to_int(limits.get("max_conns"), 0) <= 0:
    limits["max_conns"] = 20000
    changed = True
if to_int(limits.get("max_conns_per_ip"), 0) <= 0:
    limits["max_conns_per_ip"] = 512
    changed = True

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

if not has_anytls and "8443" not in tcp_ports:
    if not is_tcp_port_available(8443):
        print("[警告] 检测到宿主机 8443/tcp 端口已被其他进程占用，跳过自动注入 AnyTLS 节点以避免启动冲突。")
    else:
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

if not has_reality and "2053" not in all_ports:
    if not is_tcp_port_available(2053):
        print("[警告] 检测到宿主机 2053/tcp 端口已被其他进程占用，跳过自动注入 VLESS + Reality 节点以避免启动冲突。")
    else:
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
        echo -e "${GREEN}[保持]${PLAIN} 当前配置文件已包含全部最新特性 (AnyTLS / Reality-Vision / Happy Eyeballs)，无需修改。"
        return 0
    elif [[ $mig_rc -ne 0 ]]; then
        cp -f "$bak_file" "$cfg_file"
        chmod 600 "$cfg_file" 2>/dev/null || true
        echo -e "${RED}[回滚]${PLAIN} 配置迁移异常，已恢复原配置 (备份: ${bak_file})！"
        return 1
    fi

    chmod 600 "$cfg_file" 2>/dev/null || true
    if ! "$bin_core" -t -c "$cfg_file" >/dev/null 2>&1; then
        cp -f "$bak_file" "$cfg_file"
        chmod 600 "$cfg_file" 2>/dev/null || true
        echo -e "${RED}[回滚]${PLAIN} 迁移后配置未通过 mproxy-core -t 语法校验，已自动恢复原配置 (备份: ${bak_file})！"
        return 1
    fi

    echo -e "${GREEN}[成功]${PLAIN} 配置已无损升级并通过语法校验 (原配置备份: ${bak_file})"
    return 0
}

# 一键无损升级现有配置、同步 systemd/内核/防火墙/端口跳跃、重启服务并打印最新订阅链接
upgrade_config() {
    check_root
    echo -e "${CYAN}正在检查并无损升级现有配置文件 (${CONFIG_FILE})...${PLAIN}"
    if ! migrate_config_file "$CONFIG_FILE" "$BIN_CORE"; then
        return 1
    fi
    sync_systemd_and_env
    enable_bbr >/dev/null 2>&1 || true
    ensure_firewall_ports "$CONFIG_FILE"
    sync_port_hop_nat "$CONFIG_FILE"
    if ! "$BIN_CORE" -t -c "$CONFIG_FILE"; then
        echo -e "${RED}[错误] 配置文件校验失败，已中止重启！${PLAIN}"
        return 1
    fi
    systemctl restart "$SERVICE_NAME"
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}[成功] mproxy 已使用升级后的配置重启生效！${PLAIN}"
        echo -e "${YELLOW}[云安全组提醒]${PLAIN} 请确认云服务器安全组已放行配置文件中启用的 TCP/UDP 监听端口及 Hy2 跳跃端口 (20000-50000/udp)\n"
        view_sub
    else
        echo -e "${RED}[失败] 服务重启异常，请执行 journalctl -u mproxy -n 30 查看日志！${PLAIN}"
        return 1
    fi
}

# 启动服务
start_service() {
    check_root
    echo -e "${CYAN}正在启动 mproxy...${PLAIN}"
    systemctl start "$SERVICE_NAME"
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}[成功] mproxy 已启动！${PLAIN}"
    else
        echo -e "${RED}[失败] 启动失败，请检查配置或日志 (journalctl -u mproxy -n 20)${PLAIN}"
    fi
}

# 停止服务
stop_service() {
    check_root
    echo -e "${CYAN}正在停止 mproxy...${PLAIN}"
    systemctl stop "$SERVICE_NAME"
    echo -e "${GREEN}[成功] mproxy 已停止！${PLAIN}"
}

# 重启服务
restart_service() {
    check_root
    echo -e "${CYAN}正在重启 mproxy...${PLAIN}"
    systemctl restart "$SERVICE_NAME"
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}[成功] mproxy 重启成功！${PLAIN}"
    else
        echo -e "${RED}[失败] 重启失败，请检查配置或日志！${PLAIN}"
    fi
}

# 查看实时健康与指标统计 (mproxy stats)
view_stats() {
    echo -e "=================================================================="
    echo -e "          ${CYAN}mproxy 实时运行健康与连接统计 (mproxy stats)${PLAIN}"
    echo -e "=================================================================="
    echo -e " 服务状态: $(get_status)  |  拥塞控制: $(get_bbr_status)"
    echo -e "------------------------------------------------------------------"

    local metrics_listen=""
    local sub_token=""
    local py_bin
    py_bin="$(find_python3)"

    local cfg_unreadable=0
    if [[ ! -r "$CONFIG_FILE" ]]; then
        cfg_unreadable=1
    else
        if [[ -n "$py_bin" ]]; then
            local parsed_cfg
            parsed_cfg=$("$py_bin" - "$CONFIG_FILE" 2>/dev/null << 'PYEOF' || true
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    cfg = json.load(f)
ml = str(cfg.get("metrics_listen", "") or "").strip()
tok = str(cfg.get("sub_token", "") or "").strip()
print(ml)
print(tok)
PYEOF
)
            metrics_listen=$(printf '%s\n' "$parsed_cfg" | sed -n '1p')
            sub_token=$(printf '%s\n' "$parsed_cfg" | sed -n '2p')
        else
            metrics_listen=$(sed -n 's/.*"metrics_listen"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n 1)
            sub_token=$(sed -n 's/.*"sub_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n 1)
        fi
    fi

    echo -e " ${CYAN}[1] 核心代理指标 (/metrics)${PLAIN}"
    if [[ $cfg_unreadable -eq 1 ]]; then
        if [[ $EUID -ne 0 ]]; then
            echo -e "  ${YELLOW}当前用户无权读取 ${CONFIG_FILE}，请使用 sudo mproxy stats 查看完整 /metrics 实时指标${PLAIN}"
        else
            echo -e "  ${YELLOW}配置文件不存在或不可读: ${CONFIG_FILE}${PLAIN}"
        fi
    elif [[ -z "$metrics_listen" ]]; then
        echo -e "  ${YELLOW}未在 ${CONFIG_FILE} 中启用 metrics_listen（默认推荐 127.0.0.1:9090）${PLAIN}"
    else
        local target_addr="$metrics_listen"
        if [[ "$target_addr" == :* ]]; then
            target_addr="127.0.0.1${target_addr}"
        elif [[ "$target_addr" == 0.0.0.0:* ]]; then
            target_addr="127.0.0.1:${target_addr#0.0.0.0:}"
        elif [[ "$target_addr" == "[::]:"* ]]; then
            target_addr="[::1]:${target_addr#\[::\]:}"
        fi

        local curl_args=(-fsS -g --max-time 3)
        if [[ -n "$sub_token" ]]; then
            curl_args+=(-H "X-Sub-Token: ${sub_token}")
        fi
        local metrics_json=""
        metrics_json=$(curl "${curl_args[@]}" "http://${target_addr}/metrics" 2>/dev/null || true)

        if [[ -z "$metrics_json" ]]; then
            echo -e "  ${RED}无法访问 http://${target_addr}/metrics（请确认 mproxy 正在运行）${PLAIN}"
        elif [[ -n "$py_bin" ]]; then
            "$py_bin" - "$metrics_json" << 'PYEOF'
import json
import sys

m = json.loads(sys.argv[1])
active = int(m.get("active", 0))
total = int(m.get("total", 0))
rejected = int(m.get("rejected", 0))
banned = int(m.get("banned_drops", m.get("banned", 0)))
auth_fail = int(m.get("auth_fail", 0))
udp_sessions = int(m.get("udp_sessions", 0))
bytes_up = int(m.get("bytes_up", 0))
bytes_down = int(m.get("bytes_down", 0))

def fmt_bytes(n):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024.0 or unit == "TiB":
            return f"{n:.2f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{n:.2f} TiB"

print(f"  active       (当前活跃连接): {active}")
print(f"  total        (累计处理连接): {total}")
print(f"  rejected     (超限拒绝次数): {rejected}")
print(f"  banned       (拉黑丢弃/鉴权失败): {banned} (auth_fail={auth_fail})")
print(f"  udp_sessions (活跃UDP会话) : {udp_sessions}")
print(f"  traffic      (累计上下行)  : UP {fmt_bytes(bytes_up)} / DOWN {fmt_bytes(bytes_down)}")
PYEOF
        else
            local v_active v_total v_rejected v_banned v_udp
            v_active=$(printf '%s' "$metrics_json" | grep -oE '"active":[0-9]+' | cut -d: -f2)
            v_total=$(printf '%s' "$metrics_json" | grep -oE '"total":[0-9]+' | cut -d: -f2)
            v_rejected=$(printf '%s' "$metrics_json" | grep -oE '"rejected":[0-9]+' | cut -d: -f2)
            v_banned=$(printf '%s' "$metrics_json" | grep -oE '"banned_drops":[0-9]+' | cut -d: -f2)
            v_udp=$(printf '%s' "$metrics_json" | grep -oE '"udp_sessions":[0-9]+' | cut -d: -f2)
            echo "  active       (当前活跃连接): ${v_active:-0}"
            echo "  total        (累计处理连接): ${v_total:-0}"
            echo "  rejected     (超限拒绝次数): ${v_rejected:-0}"
            echo "  banned       (拉黑丢弃次数): ${v_banned:-0}"
            echo "  udp_sessions (活跃UDP会话) : ${v_udp:-0}"
        fi
    fi

    local core_name
    core_name="$(basename "$BIN_CORE")"
    echo -e "------------------------------------------------------------------"
    echo -e " ${CYAN}[2] 进程内存与 CPU 占用 (${core_name})${PLAIN}"
    local pids=""
    if ps -o pid= -C "$core_name" >/dev/null 2>&1; then
        pids=$(ps -o pid= -C "$core_name" 2>/dev/null | awk '{ out = (out ? out "," $1 : $1) } END { print out }')
    fi
    if [[ -z "$pids" ]] && command -v pgrep >/dev/null 2>&1; then
        pids=$(pgrep -f -- "$BIN_CORE" 2>/dev/null | awk -v self="$$" '$1 != self { out = (out ? out "," $1 : $1) } END { print out }' || true)
        if [[ -z "$pids" ]]; then
            pids=$(pgrep -f -- "$core_name" 2>/dev/null | awk -v self="$$" '$1 != self { out = (out ? out "," $1 : $1) } END { print out }' || true)
        fi
    fi
    if [[ -n "$pids" ]]; then
        ps -o pid,rss,pcpu,etime,comm -p "$pids" 2>/dev/null | awk '
            NR==1 { printf "  %-8s %-14s %-8s %-12s %s\n", "PID", "RSS(MiB)", "%CPU", "ELAPSED", "COMMAND"; next }
            { printf "  %-8s %-14s %-8s %-12s %s\n", $1, sprintf("%.1f MiB (%sK)", $2/1024, $2), $3"%", $4, $5 }
        '
    else
        echo -e "  ${YELLOW}未检测到运行中的 ${core_name} 进程${PLAIN}"
    fi

    echo -e "------------------------------------------------------------------"
    echo -e " ${CYAN}[3] 内核套接字状态汇总 (ss -s)${PLAIN}"
    if command -v ss >/dev/null 2>&1; then
        ss -s | sed 's/^/  /'
    else
        echo -e "  ${YELLOW}当前系统未安装 ss (iproute2) 工具${PLAIN}"
    fi
    echo -e "=================================================================="
}

# 查看实时日志
view_log() {
    echo -e "${CYAN}正在查看 mproxy 实时日志 (按 Ctrl+C 退出)...${PLAIN}"
    journalctl -u "$SERVICE_NAME" -f -n 50
}

# 查看节点与客户端订阅配置
view_sub() {
    check_root
    if [[ ! -f "$CONFIG_FILE" ]]; then
        echo -e "${RED}[错误] 配置文件不存在: $CONFIG_FILE${PLAIN}"
        return
    fi
    local host_arg="$1"
    local srv_ip=$(curl -s4 --max-time 2 ip.sb || curl -s4 --max-time 2 ifconfig.me || echo "")
    if [[ -z "$host_arg" ]]; then
        # 优先读取已绑定的正规证书域名，或从 /etc/mproxy/cert.pem 自动提取非自签域名
        if [[ -f /etc/mproxy/domain ]]; then
            host_arg=$(cat /etc/mproxy/domain | tr -d ' \r\n')
        elif [[ -f /etc/mproxy/cert.pem ]] && command -v openssl >/dev/null 2>&1; then
            local cert_cn=$(openssl x509 -in /etc/mproxy/cert.pem -noout -subject 2>/dev/null | sed -n 's/.*CN[[:space:]]*=[[:space:]]*\([^,/]*\).*/\1/p')
            if [[ -n "$cert_cn" && "$cert_cn" != "www.microsoft.com" && "$cert_cn" != "localhost" ]]; then
                host_arg="$cert_cn"
            fi
        fi
    fi
    if [[ -z "$host_arg" ]]; then
        host_arg="${srv_ip:-YOUR_SERVER_IP}"
    fi
    echo -e "${CYAN}正在生成节点与订阅配置 (域名/地址: $host_arg, 直连 IPv4: ${srv_ip:-自动解析})...${PLAIN}\n"
    "$BIN_CORE" -sub -host "$host_arg" -ip "$srv_ip" -c "$CONFIG_FILE"
}

# 编辑配置文件
edit_config() {
    check_root
    if command -v nano >/dev/null 2>&1; then
        nano "$CONFIG_FILE"
    elif command -v vim >/dev/null 2>&1; then
        vim "$CONFIG_FILE"
    else
        vi "$CONFIG_FILE"
    fi
    echo -e "\n${YELLOW}配置文件已修改，是否立即重启服务？[Y/n]: ${PLAIN}\c"
    read -r choice
    choice=${choice:-Y}
    if [[ "$choice" =~ ^[Yy]$ ]]; then
        restart_service
    fi
}

# 申请正规 Let's Encrypt 证书
apply_cert() {
    check_root
    local domain="$1"
    local srv_ip=$(curl -s4 --max-time 3 ip.sb || curl -s4 --max-time 3 ifconfig.me || echo "")

    if [[ -z "$domain" ]]; then
        echo -e "${YELLOW}请输入已解析到当前服务器 ($srv_ip) 的域名: ${PLAIN}\c"
        read -r domain
    fi

    if [[ -z "$domain" ]]; then
        echo -e "${RED}[错误] 域名不能为空！${PLAIN}"
        return 1
    fi

    if [[ "$domain" == -* || ! "$domain" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo -e "${RED}[错误] 域名格式不合法: ${domain}${PLAIN}"
        return 1
    fi

    echo -e "${CYAN}正在校验域名 DNS 解析...${PLAIN}"
    local resolved_ip=""
    if command -v getent >/dev/null 2>&1; then
        resolved_ip=$(getent ahostsv4 "$domain" 2>/dev/null | awk 'NR==1 {print $1; exit}' || true)
    fi
    if [[ -z "$resolved_ip" ]] && command -v ping >/dev/null 2>&1; then
        resolved_ip=$(ping -4 -c 1 -- "$domain" 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || \
                      ping -c 1 -- "$domain" 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || echo "")
    fi
    if [[ -n "$srv_ip" && -n "$resolved_ip" && "$srv_ip" != "$resolved_ip" ]]; then
        echo -e "${RED}[警告] 域名 $domain 解析到的 IP ($resolved_ip) 与服务器公网 IP ($srv_ip) 不一致！${PLAIN}"
        echo -e "${YELLOW}请确保已在域名提供商控制台添加 A 记录指向 $srv_ip，继续申请可能因无法完成 HTTP 验证而失败。${PLAIN}"
        echo -e "是否强行继续？[y/N]: \c"
        read -r continue_apply
        if [[ ! "$continue_apply" =~ ^[Yy]$ ]]; then
            return
        fi
    fi

    echo -e "${CYAN}正在安装 acme.sh 自动化证书工具...${PLAIN}"
    if ! command -v socat >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -y >/dev/null 2>&1 && apt-get install -y socat >/dev/null 2>&1 || true
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y socat >/dev/null 2>&1 || true
        elif command -v yum >/dev/null 2>&1; then
            yum install -y socat >/dev/null 2>&1 || true
        fi
    fi

    if [[ ! -f ~/.acme.sh/acme.sh ]]; then
        curl -fsSL https://get.acme.sh | sh -s email="admin@${domain}"
    fi

    local binds_80=0
    if config_binds_port_80 "$CONFIG_FILE"; then
        binds_80=1
    fi

    local temp_fw=""
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        if ! ufw status 2>/dev/null | grep -qE '^80(/tcp)?[[:space:]]+ALLOW'; then
            ufw allow 80/tcp >/dev/null 2>&1 || true
            temp_fw="ufw"
        fi
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        if ! firewall-cmd --query-port=80/tcp >/dev/null 2>&1 && ! firewall-cmd --query-service=http >/dev/null 2>&1; then
            firewall-cmd --add-port=80/tcp >/dev/null 2>&1 || true
            temp_fw="firewalld"
        fi
    fi

    local pre_hook_cmds=()
    local post_hook_cmds=()
    if [[ $binds_80 -eq 1 ]]; then
        pre_hook_cmds+=("systemctl stop ${SERVICE_NAME} || true")
        post_hook_cmds+=("systemctl start ${SERVICE_NAME} || true")
    fi
    if [[ "$temp_fw" == "ufw" ]]; then
        pre_hook_cmds+=("ufw allow 80/tcp >/dev/null 2>&1 || true")
        post_hook_cmds+=("ufw delete allow 80/tcp >/dev/null 2>&1 || true")
    elif [[ "$temp_fw" == "firewalld" ]]; then
        pre_hook_cmds+=("firewall-cmd --add-port=80/tcp >/dev/null 2>&1 || true")
        post_hook_cmds+=("firewall-cmd --remove-port=80/tcp >/dev/null 2>&1 || true")
    fi

    local acme_issue_args=(--issue -d "$domain" --standalone --keylength ec-256 --force)
    if [[ ${#pre_hook_cmds[@]} -gt 0 ]]; then
        local pre_hook_str=""
        local post_hook_str=""
        pre_hook_str=$(printf '%s; ' "${pre_hook_cmds[@]}")
        pre_hook_str="${pre_hook_str%; }"
        post_hook_str=$(printf '%s; ' "${post_hook_cmds[@]}")
        post_hook_str="${post_hook_str%; }"
        acme_issue_args+=(--pre-hook "$pre_hook_str" --post-hook "$post_hook_str")
    fi

    echo -e "${CYAN}正在向 Let's Encrypt 申请 ECC (prime256v1) 权威证书...${PLAIN}"
    if [[ $binds_80 -eq 1 ]]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi

    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt
    local issue_rc=0
    ~/.acme.sh/acme.sh "${acme_issue_args[@]}" || issue_rc=$?

    # 验证结束后立即回收临时开放的 80/tcp 防火墙放行规则
    if [[ "$temp_fw" == "ufw" ]]; then
        ufw delete allow 80/tcp >/dev/null 2>&1 || true
    elif [[ "$temp_fw" == "firewalld" ]]; then
        firewall-cmd --remove-port=80/tcp >/dev/null 2>&1 || true
    fi

    if [[ $issue_rc -eq 0 ]]; then
        mkdir -p /etc/mproxy
        echo "$domain" > /etc/mproxy/domain
        ~/.acme.sh/acme.sh --install-cert -d "$domain" --ecc \
            --fullchain-file /etc/mproxy/cert.pem \
            --key-file /etc/mproxy/key.pem \
            --reloadcmd "true"

        echo -e "\n${GREEN}[成功] 权威 SSL 证书已成功申请并安装至 /etc/mproxy/！${PLAIN}"
        echo -e "${GREEN}[成功] 已自动添加证书续期定时任务（每天自动检查，到期前自动续约）。${PLAIN}"
        echo -e "${CYAN}[提示] mproxy 内置证书热加载机制：后续证书续期后将在 60 秒内自动重载新证书，无需重启服务、不会断开现有连接。${PLAIN}"

        if [[ $binds_80 -eq 1 ]]; then
            systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
        else
            systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 || true
        fi
        echo -e "\n${CYAN}正在生成使用域名 ($domain) 的全新正规证书节点配置:${PLAIN}\n"
        view_sub "$domain"
    else
        echo -e "\n${RED}[失败] 证书申请失败！请检查 80 端口是否被占用，以及域名 A 记录是否正确解析到当前服务器。${PLAIN}"
        if [[ $binds_80 -eq 1 ]]; then
            systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
        fi
    fi
}

# 开启并调优 BBR（持久化内核模块确保重启后生效）
enable_bbr() {
    check_root
    echo -e "${CYAN}正在开启 Linux BBR 拥塞控制算法、持久化内核模块并优化网络参数...${PLAIN}"
    mkdir -p /etc/modules-load.d /etc/sysctl.d
    cat > /etc/modules-load.d/mproxy.conf << 'EOF'
# /etc/modules-load.d/mproxy.conf —— 开机自动加载内核模块，确保 systemd-sysctl 应用全部调优参数
nf_conntrack
tcp_bbr
EOF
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
    modprobe tcp_bbr >/dev/null 2>&1 || true
    sysctl --system >/dev/null 2>&1 || true
    echo -e "${GREEN}[成功] BBR 拥塞控制及网络调优参数已生效！当前算法: $(get_bbr_status)${PLAIN}"
}

# 生成 Reality X25519 密钥对
generate_keys() {
    echo -e "${CYAN}正在生成全新 Reality X25519 密钥对与 short_id...${PLAIN}\n"
    "$BIN_CORE" -keygen
    echo -e "\n${YELLOW}提示：您可以将上述密钥与 shortID 填入 /etc/mproxy/config.json 的 reality 配置节点中。${PLAIN}"
}

# UDP 端口跳跃管理 (Hysteria 2 Port Hopping，自动适配配置中的实际 Hy2 端口)
manage_port_hop() {
    check_root
    local hy2_port
    hy2_port="$(get_hy2_port "$CONFIG_FILE")"
    if [[ -z "$hy2_port" ]]; then
        echo -e "${CYAN}--- UDP 端口跳跃转发规则管理 (Hysteria 2) ---${PLAIN}"
        echo -e "${YELLOW}[提示] 当前配置 (${CONFIG_FILE}) 未启用 Hysteria 2 监听器，跳过 NAT 端口跳跃规则配置。${PLAIN}"
        local has_stale=0
        if command -v iptables >/dev/null 2>&1 && iptables -t nat -S PREROUTING 2>/dev/null | grep -qE -- '--dport[[:space:]]+20000:50000.*-j[[:space:]]+REDIRECT'; then
            has_stale=1
        fi
        if command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -S PREROUTING 2>/dev/null | grep -qE -- '--dport[[:space:]]+20000:50000.*-j[[:space:]]+REDIRECT'; then
            has_stale=1
        fi
        if [[ $has_stale -eq 1 ]]; then
            echo -e "${YELLOW}检测到残留的 20000:50000 UDP 端口跳跃 NAT 规则，是否清理？[Y/n]: ${PLAIN}\c"
            read -r choice
            choice=${choice:-Y}
            if [[ "$choice" =~ ^[Yy]$ ]]; then
                clear_port_hop_nat ""
                echo -e "${GREEN}[成功] 已清理残留的 UDP 端口跳跃规则。${PLAIN}"
            fi
        fi
        return 0
    fi

    echo -e "${CYAN}--- UDP 端口跳跃转发规则管理 (20000:50000 -> ${hy2_port}) ---${PLAIN}"
    local v4_active=0
    local v6_active=0
    if command -v iptables >/dev/null 2>&1 && iptables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$hy2_port" 2>/dev/null; then
        v4_active=1
    fi
    if command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports "$hy2_port" 2>/dev/null; then
        v6_active=1
    fi
    if [[ $v4_active -eq 1 || $v6_active -eq 1 ]]; then
        local v4_status="${YELLOW}未生效${PLAIN}"
        local v6_status="${YELLOW}未生效${PLAIN}"
        [[ $v4_active -eq 1 ]] && v4_status="${GREEN}已生效${PLAIN}"
        [[ $v6_active -eq 1 ]] && v6_status="${GREEN}已生效${PLAIN}"
        echo -e "当前状态: IPv4 ${v4_status} | IPv6 ${v6_status}"
        echo -e "${YELLOW}是否需要移除该规则？[y/N]: ${PLAIN}\c"
        read -r choice
        if [[ "$choice" =~ ^[Yy]$ ]]; then
            clear_port_hop_nat ""
            echo -e "${GREEN}[成功] 已移除 UDP 端口跳跃规则。${PLAIN}"
        fi
    else
        echo -e "当前状态: ${RED}未生效 (Inactive)${PLAIN}"
        echo -e "${YELLOW}是否立即添加并开启端口跳跃？[Y/n]: ${PLAIN}\c"
        read -r choice
        choice=${choice:-Y}
        if [[ "$choice" =~ ^[Yy]$ ]]; then
            sync_port_hop_nat "$CONFIG_FILE"
            echo -e "${GREEN}[成功] 已成功开启 UDP 20000:50000 -> ${hy2_port} 端口跳跃 (IPv4/IPv6)！${PLAIN}"
        fi
    fi
}

# 更新后置收尾流程（由新下载的 /usr/local/bin/mproxy 通过 exec _post_update 首次即生效执行）
post_update_mproxy() {
    check_root
    if [[ -f "$CONFIG_FILE" ]]; then
        migrate_config_file "$CONFIG_FILE" "$BIN_CORE" || true
    fi
    sync_systemd_and_env
    enable_bbr >/dev/null 2>&1 || true
    ensure_firewall_ports "$CONFIG_FILE"
    sync_port_hop_nat "$CONFIG_FILE"

    if [[ -f "$CONFIG_FILE" ]] && ! "$BIN_CORE" -t -c "$CONFIG_FILE"; then
        echo -e "${RED}[错误] 配置文件校验失败，已中止重启服务！${PLAIN}"
        return 1
    fi

    systemctl restart "$SERVICE_NAME"
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}[成功] mproxy 已从 ${GITHUB_REPO} 更新至最新版本并完成配置与系统环境同步！${PLAIN}\n"
        if [[ -f "$CONFIG_FILE" ]]; then
            view_sub
        fi
        return 0
    else
        echo -e "${RED}[失败] 服务重启异常，请执行 journalctl -u ${SERVICE_NAME} -n 30 查看详细日志！${PLAIN}"
        return 1
    fi
}

# 一键从 GitHub 获取最新 Release 或源码更新（同文件系统原子替换 + exec 新脚本收尾）
update_mproxy() {
    check_root
    echo -e "${CYAN}正在从 GitHub (${GITHUB_REPO}) 获取最新版本更新 mproxy...${PLAIN}"

    local arch
    case "$(uname -m)" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *)
            echo -e "${RED}[错误] 暂不支持的 CPU 架构: $(uname -m)${PLAIN}"
            exit 1
            ;;
    esac

    local bin_dir
    bin_dir="$(dirname "$BIN_CORE")"
    mkdir -p "$bin_dir" /usr/local/bin

    local bin_name="mproxy-linux-${arch}"
    local release_base="https://github.com/${GITHUB_REPO}/releases/latest/download"
    local sh_url="https://raw.githubusercontent.com/${GITHUB_REPO}/main/deploy/mproxy.sh"
    local tmp_bin="${bin_dir}/.mproxy-core.tmp.$$"
    local tmp_sums="/tmp/mproxy-sha256sums.$$"
    local tmp_sh="/usr/local/bin/.mproxy.tmp.$$"
    local updated=0

    # 优先下载 GitHub Release 预编译二进制并强制校验 SHA256 (fail-closed)
    if curl -fL --retry 3 -o "$tmp_bin" "${release_base}/${bin_name}" 2>/dev/null; then
        if ! curl -fsSL --retry 3 -o "$tmp_sums" "${release_base}/sha256sums.txt" 2>/dev/null; then
            echo -e "${YELLOW}[警告]${PLAIN} 无法获取 Release sha256sums.txt，已丢弃未校验二进制并尝试备用更新方式。"
            rm -f "$tmp_bin" "$tmp_sums"
        else
            local expected_sum actual_sum
            expected_sum=$(tr -d '\r' < "$tmp_sums" | awk -v f="$bin_name" '($2 == f || $2 == "*" f) {print tolower($1); exit}')
            rm -f "$tmp_sums"
            actual_sum=""
            if command -v sha256sum >/dev/null 2>&1; then
                actual_sum=$(sha256sum "$tmp_bin" | awk '{print tolower($1)}')
            elif command -v shasum >/dev/null 2>&1; then
                actual_sum=$(shasum -a 256 "$tmp_bin" | awk '{print tolower($1)}')
            fi
            if [[ -z "$expected_sum" ]]; then
                echo -e "${YELLOW}[警告]${PLAIN} sha256sums.txt 中未包含 ${bin_name} 校验项，已丢弃未校验二进制并尝试备用更新方式。"
                rm -f "$tmp_bin"
            elif [[ -z "$actual_sum" ]]; then
                echo -e "${YELLOW}[警告]${PLAIN} 系统缺少 sha256sum/shasum 工具，已丢弃未校验二进制并尝试备用更新方式。"
                rm -f "$tmp_bin"
            elif [[ "$expected_sum" != "$actual_sum" ]]; then
                echo -e "${RED}[错误] Release 二进制 SHA256 校验失败！(期望: ${expected_sum}, 实际: ${actual_sum})${PLAIN}"
                rm -f "$tmp_bin"
                exit 1
            else
                chmod +x "$tmp_bin"
                mv -f "$tmp_bin" "$BIN_CORE"
                updated=1
            fi
        fi
    else
        rm -f "$tmp_bin"
    fi

    # 若 Release 暂未生成或不可校验，回退拉取仓库最新源码编译或调用在线安装器
    if [[ $updated -eq 0 ]]; then
        if [[ -x /usr/local/go/bin/go ]]; then
            export PATH=$PATH:/usr/local/go/bin
        fi
        if command -v go >/dev/null 2>&1; then
            echo -e "${YELLOW}未获取到可校验的 Release 包，正在拉取 ${GITHUB_REPO} 最新源码编译...${PLAIN}"
            local src_dir
            src_dir=$(mktemp -d)
            if git clone --depth=1 "https://github.com/${GITHUB_REPO}.git" "$src_dir"; then
                if (cd "$src_dir" && go mod tidy && go build -trimpath -ldflags="-s -w" -o "$tmp_bin" .); then
                    chmod +x "$tmp_bin"
                    mv -f "$tmp_bin" "$BIN_CORE"
                    updated=1
                else
                    rm -f "$tmp_bin"
                fi
            fi
            rm -rf "$src_dir"
        else
            echo -e "${YELLOW}正在调用 ${GITHUB_REPO} 在线安装器完成更新...${PLAIN}"
            curl -fsSL "https://raw.githubusercontent.com/${GITHUB_REPO}/main/deploy/install.sh" | GITHUB_REPO="$GITHUB_REPO" bash
            exit 0
        fi
    fi

    if [[ $updated -eq 0 ]]; then
        rm -f "$tmp_bin" "$tmp_sh" "$tmp_sums"
        echo -e "${RED}[错误] 更新失败，请检查网络连接或 GitHub 仓库状态！${PLAIN}"
        exit 1
    fi

    # 同文件系统原子更新管理面板脚本自身
    if curl -fsSL "$sh_url" -o "$tmp_sh" 2>/dev/null; then
        if [[ -s "$tmp_sh" ]] && bash -n "$tmp_sh" >/dev/null 2>&1; then
            chmod +x "$tmp_sh"
            mv -f "$tmp_sh" /usr/local/bin/mproxy
        else
            echo -e "${YELLOW}[警告]${PLAIN} 下载的 mproxy 管理脚本语法校验未通过，保留现有脚本继续。"
            rm -f "$tmp_sh"
        fi
    else
        rm -f "$tmp_sh"
    fi

    # 立刻 exec 新下载的 /usr/local/bin/mproxy 执行 _post_update，确保首次更新即运行最新收尾逻辑
    if [[ "${MPROXY_POST_UPDATE:-0}" != "1" && -x /usr/local/bin/mproxy ]]; then
        exec env MPROXY_POST_UPDATE=1 \
            CONFIG_FILE="$CONFIG_FILE" \
            BIN_CORE="$BIN_CORE" \
            SERVICE_NAME="$SERVICE_NAME" \
            GITHUB_REPO="$GITHUB_REPO" \
            /usr/local/bin/mproxy _post_update
    fi

    post_update_mproxy
    exit $?
}

# 卸载 mproxy
uninstall_mproxy() {
    check_root
    echo -e "${RED}警告：此操作将彻底删除 mproxy 服务、二进制、NAT 端口跳跃规则及配置文件！${PLAIN}"
    echo -e "${YELLOW}确定要卸载吗？[y/N]: ${PLAIN}\c"
    read -r confirm
    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
        systemctl daemon-reload >/dev/null 2>&1 || true
        clear_port_hop_nat ""
        rm -rf /etc/mproxy
        rm -f /usr/local/bin/mproxy-core /usr/local/bin/mproxy
        if [[ -n "$BIN_CORE" && "$BIN_CORE" != "/usr/local/bin/mproxy-core" ]]; then
            rm -f "$BIN_CORE"
        fi
        rm -f /etc/sysctl.d/99-mproxy.conf
        rm -f /etc/modules-load.d/mproxy.conf
        echo -e "${GREEN}[成功] mproxy 已完全卸载（含 iptables/ip6tables 端口跳跃 NAT 规则与内核模块配置）！${PLAIN}"
        exit 0
    else
        echo -e "${CYAN}已取消卸载。${PLAIN}"
    fi
}

# 快捷命令行分流
case "$1" in
    start)
        start_service
        exit 0
        ;;
    stop)
        stop_service
        exit 0
        ;;
    restart)
        restart_service
        exit 0
        ;;
    status)
        echo -e "mproxy 状态: $(get_status)"
        echo -e "BBR 状态  : $(get_bbr_status)"
        exit 0
        ;;
    stats|metrics)
        view_stats
        exit 0
        ;;
    log|logs)
        view_log
        exit 0
        ;;
    sub|link|links)
        view_sub "$2"
        exit 0
        ;;
    cert|ssl)
        apply_cert "$2"
        exit 0
        ;;
    config)
        edit_config
        exit 0
        ;;
    hop|port-hop)
        manage_port_hop
        exit 0
        ;;
    keygen|key)
        generate_keys
        exit 0
        ;;
    bbr)
        enable_bbr
        exit 0
        ;;
    upgrade-config|migrate|migrate-config)
        upgrade_config
        exit $?
        ;;
    update|upgrade)
        update_mproxy
        exit $?
        ;;
    _post_update)
        post_update_mproxy
        exit $?
        ;;
    _sync_hop)
        check_root
        sync_port_hop_nat "${2:-$CONFIG_FILE}"
        exit 0
        ;;
    uninstall)
        uninstall_mproxy
        exit 0
        ;;
esac

# 交互式管理主菜单
show_menu() {
    clear
    echo -e "=================================================================="
    echo -e "          ${CYAN}mproxy 多协议现代代理 一键管理面板${PLAIN}"
    echo -e "=================================================================="
    echo -e " 服务状态: $(get_status)"
    echo -e " BBR 加速: $(get_bbr_status)"
    echo -e " 配置文件: ${CONFIG_FILE}"
    echo -e "------------------------------------------------------------------"
    echo -e " ${GREEN}1.${PLAIN} 查看客户端节点链接与订阅配置 (sing-box/Clash/v2rayN)"
    echo -e " ${GREEN}2.${PLAIN} 一键申请并配置正规域名权威证书 (Let's Encrypt)"
    echo -e " ${GREEN}3.${PLAIN} 管理 UDP 端口跳跃规则 (Port Hopping 20000-50000)"
    echo -e " ${GREEN}4.${PLAIN} 生成 Reality X25519 密钥对与 ShortID"
    echo -e "------------------------------------------------------------------"
    echo -e " ${GREEN}5.${PLAIN} 启动 mproxy"
    echo -e " ${GREEN}6.${PLAIN} 停止 mproxy"
    echo -e " ${GREEN}7.${PLAIN} 重启 mproxy"
    echo -e "------------------------------------------------------------------"
    echo -e " ${GREEN}8.${PLAIN} 查看实时运行日志"
    echo -e " ${GREEN}9.${PLAIN} 修改服务端配置文件 (config.json)"
    echo -e " ${GREEN}10.${PLAIN} 一键开启与优化 BBR 内核加速"
    echo -e " ${GREEN}11.${PLAIN} 一键在线更新 mproxy 至最新版本 (mproxy update)"
    echo -e " ${GREEN}12.${PLAIN} 无损升级现有配置并注入新协议 (mproxy upgrade-config)"
    echo -e " ${GREEN}13.${PLAIN} 查看实时连接与内核健康指标 (mproxy stats)"
    echo -e " ${RED}14.${PLAIN} 彻底卸载 mproxy"
    echo -e "------------------------------------------------------------------"
    echo -e " ${CYAN}0.${PLAIN} 退出管理面板"
    echo -e "=================================================================="
    echo -e "请输入选项 [0-14]: \c"
    read -r num

    case "$num" in
        1) view_sub ;;
        2) apply_cert ;;
        3) manage_port_hop ;;
        4) generate_keys ;;
        5) start_service ;;
        6) stop_service ;;
        7) restart_service ;;
        8) view_log ;;
        9) edit_config ;;
        10) enable_bbr ;;
        11) update_mproxy ;;
        12) upgrade_config ;;
        13) view_stats ;;
        14) uninstall_mproxy ;;
        0) exit 0 ;;
        *) echo -e "${RED}[错误] 无效选项！${PLAIN}" ;;
    esac
}

show_menu
