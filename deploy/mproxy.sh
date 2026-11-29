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

# 自动放行防火墙新协议端口 (443, 8443 TCP/UDP, 2053 TCP, 20000:50000 UDP, 8080, 9443, 8388)
ensure_firewall_ports() {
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
}

# 现有配置文件无损自动升级助手 (保留全部已有监听器/端口/UUID/密码/证书路径，按需注入 AnyTLS 与 Reality-Vision)
migrate_config_file() {
    local cfg_file="${1:-$CONFIG_FILE}"
    local bin_core="${2:-$BIN_CORE}"

    if [[ ! -f "$cfg_file" ]]; then
        echo -e "${RED}[错误]${PLAIN} 配置文件不存在: $cfg_file"
        return 1
    fi
    local py_bin=""
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        py_bin="python3"
    elif command -v python >/dev/null 2>&1 && python -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        py_bin="python"
    fi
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

# 一键无损升级现有配置、放行防火墙、重启服务并打印最新订阅链接
upgrade_config() {
    check_root
    echo -e "${CYAN}正在检查并无损升级现有配置文件 (${CONFIG_FILE})...${PLAIN}"
    if ! migrate_config_file "$CONFIG_FILE" "$BIN_CORE"; then
        return 1
    fi
    enable_bbr >/dev/null 2>&1 || true
    ensure_firewall_ports
    if ! "$BIN_CORE" -t -c "$CONFIG_FILE"; then
        echo -e "${RED}[错误] 配置文件校验失败，已中止重启！${PLAIN}"
        return 1
    fi
    systemctl restart "$SERVICE_NAME"
    sleep 1
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo -e "${GREEN}[成功] mproxy 已使用升级后的配置重启生效！${PLAIN}"
        echo -e "${YELLOW}[云安全组提醒]${PLAIN} 请确认云服务器安全组已放行 TCP: ${CYAN}443, 8443 (AnyTLS), 2053 (Reality), 8080, 9443${PLAIN} 及 UDP: ${CYAN}8443 (Hy2), 20000-50000${PLAIN}\n"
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
    if [[ -f "$CONFIG_FILE" && ! -r "$CONFIG_FILE" ]]; then
        check_root
    fi
    echo -e "=================================================================="
    echo -e "          ${CYAN}mproxy 实时运行健康与连接统计 (mproxy stats)${PLAIN}"
    echo -e "=================================================================="
    echo -e " 服务状态: $(get_status)  |  拥塞控制: $(get_bbr_status)"
    echo -e "------------------------------------------------------------------"

    local metrics_listen=""
    local sub_token=""
    local py_bin=""
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        py_bin="python3"
    elif command -v python >/dev/null 2>&1 && python -c 'import json, sys; assert sys.version_info[0] >= 3' >/dev/null 2>&1; then
        py_bin="python"
    fi

    if [[ -r "$CONFIG_FILE" ]]; then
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
    if [[ -z "$metrics_listen" ]]; then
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

        local curl_args=(-fsS --max-time 3)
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

    echo -e "------------------------------------------------------------------"
    echo -e " ${CYAN}[2] 进程内存与 CPU 占用 (ps -o rss,pcpu -C mproxy-core)${PLAIN}"
    if ps -o rss,pcpu -C mproxy-core >/dev/null 2>&1; then
        ps -o pid,rss,pcpu,etime,comm -C mproxy-core | awk '
            NR==1 { printf "  %-8s %-14s %-8s %-12s %s\n", "PID", "RSS(MiB)", "%CPU", "ELAPSED", "COMMAND"; next }
            { printf "  %-8s %-14s %-8s %-12s %s\n", $1, sprintf("%.1f MiB (%sK)", $2/1024, $2), $3"%", $4, $5 }
        '
    else
        echo -e "  ${YELLOW}未检测到运行中的 mproxy-core 进程${PLAIN}"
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
        return
    fi

    echo -e "${CYAN}正在校验域名 DNS 解析...${PLAIN}"
    local resolved_ip=$(ping -c 1 "$domain" 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' || echo "")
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
        apt-get update -y >/dev/null 2>&1 && apt-get install -y socat >/dev/null 2>&1 || true
    fi

    if [[ ! -f ~/.acme.sh/acme.sh ]]; then
        curl -fsSL https://get.acme.sh | sh -s email="admin@${domain}"
    fi

    echo -e "${CYAN}正在向 Let's Encrypt 申请 ECC (prime256v1) 权威证书...${PLAIN}"
    # 释放 80 端口短暂用于 ACME 验证
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true

    ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt
    if ~/.acme.sh/acme.sh --issue -d "$domain" --standalone --keylength ec-256 --force; then
        mkdir -p /etc/mproxy
        echo "$domain" > /etc/mproxy/domain
        ~/.acme.sh/acme.sh --install-cert -d "$domain" --ecc \
            --fullchain-file /etc/mproxy/cert.pem \
            --key-file /etc/mproxy/key.pem \
            --reloadcmd "true"

        echo -e "\n${GREEN}[成功] 权威 SSL 证书已成功申请并安装至 /etc/mproxy/！${PLAIN}"
        echo -e "${GREEN}[成功] 已自动添加证书续期定时任务（每天自动检查，到期前自动续约）。${PLAIN}"
        echo -e "${CYAN}[提示] mproxy 内置证书热加载机制：后续证书续期后将在 60 秒内自动重载新证书，无需重启服务、不会断开现有连接。${PLAIN}"

        systemctl start "$SERVICE_NAME"
        echo -e "\n${CYAN}正在生成使用域名 ($domain) 的全新正规证书节点配置:${PLAIN}\n"
        view_sub "$domain"
    else
        echo -e "\n${RED}[失败] 证书申请失败！请检查 80 端口是否被占用，以及域名 A 记录是否正确解析到当前服务器。${PLAIN}"
        systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
}

# 开启并调优 BBR
enable_bbr() {
    check_root
    echo -e "${CYAN}正在开启 Linux BBR 拥塞控制算法与网络调优...${PLAIN}"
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
    echo -e "${GREEN}[成功] BBR 拥塞控制及网络调优参数已生效！当前算法: $(get_bbr_status)${PLAIN}"
}

# 生成 Reality X25519 密钥对
generate_keys() {
    echo -e "${CYAN}正在生成全新 Reality X25519 密钥对与 short_id...${PLAIN}\n"
    "$BIN_CORE" -keygen
    echo -e "\n${YELLOW}提示：您可以将上述密钥与 shortID 填入 /etc/mproxy/config.json 的 reality 配置节点中。${PLAIN}"
}

# UDP 端口跳跃管理 (Hysteria 2 Port Hopping)
manage_port_hop() {
    check_root
    echo -e "${CYAN}--- UDP 端口跳跃转发规则管理 (20000:50000 -> 8443) ---${PLAIN}"
    local v4_active=0
    local v6_active=0
    if command -v iptables >/dev/null 2>&1 && iptables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null; then
        v4_active=1
    fi
    if command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null; then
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
            if command -v iptables >/dev/null 2>&1; then
                iptables -t nat -D PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || true
            fi
            if command -v ip6tables >/dev/null 2>&1; then
                ip6tables -t nat -D PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || true
            fi
            echo -e "${GREEN}[成功] 已移除 UDP 端口跳跃规则。${PLAIN}"
        fi
    else
        echo -e "当前状态: ${RED}未生效 (Inactive)${PLAIN}"
        echo -e "${YELLOW}是否立即添加并开启端口跳跃？[Y/n]: ${PLAIN}\c"
        read -r choice
        choice=${choice:-Y}
        if [[ "$choice" =~ ^[Yy]$ ]]; then
            if command -v iptables >/dev/null 2>&1; then
                iptables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || \
                iptables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || true
            fi
            if command -v ip6tables >/dev/null 2>&1; then
                ip6tables -t nat -C PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || \
                ip6tables -t nat -A PREROUTING -p udp --dport 20000:50000 -j REDIRECT --to-ports 8443 2>/dev/null || true
            fi
            echo -e "${GREEN}[成功] 已成功开启 UDP 20000:50000 -> 8443 端口跳跃 (IPv4/IPv6)！${PLAIN}"
        fi
    fi
}

# 一键从 GitHub 获取最新 Release 或源码更新（自动无损升级现有配置）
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

    local bin_name="mproxy-linux-${arch}"
    local release_base="https://github.com/${GITHUB_REPO}/releases/latest/download"
    local sh_url="https://raw.githubusercontent.com/${GITHUB_REPO}/main/deploy/mproxy.sh"
    local tmp_bin="/tmp/${bin_name}.$$"
    local updated=0

    # 优先下载 GitHub Release 预编译二进制并校验 SHA256
    if curl -fL --retry 3 -o "$tmp_bin" "${release_base}/${bin_name}" 2>/dev/null; then
        if curl -fsSL -o "/tmp/sha256sums.$$" "${release_base}/sha256sums.txt" 2>/dev/null; then
            local expected_sum=$(awk -v f="$bin_name" '$2 == f {print $1}' "/tmp/sha256sums.$$")
            local actual_sum=$(sha256sum "$tmp_bin" | awk '{print $1}')
            rm -f "/tmp/sha256sums.$$"
            if [[ -n "$expected_sum" && "$expected_sum" != "$actual_sum" ]]; then
                echo -e "${RED}[错误] Release 二进制 SHA256 校验失败！${PLAIN}"
                rm -f "$tmp_bin"
                exit 1
            fi
        fi
        chmod +x "$tmp_bin"
        mv -f "$tmp_bin" "$BIN_CORE"
        updated=1
    fi

    # 若 Release 暂未生成，回退拉取仓库最新源码编译或调用在线安装器
    if [[ $updated -eq 0 ]]; then
        if [[ -x /usr/local/go/bin/go ]]; then
            export PATH=$PATH:/usr/local/go/bin
        fi
        if command -v go >/dev/null 2>&1; then
            echo -e "${YELLOW}未找到 Release 包，正在拉取 ${GITHUB_REPO} 最新源码编译...${PLAIN}"
            local src_dir
            src_dir=$(mktemp -d)
            if git clone --depth=1 "https://github.com/${GITHUB_REPO}.git" "$src_dir"; then
                if (cd "$src_dir" && go mod tidy && go build -trimpath -ldflags="-s -w" -o "$tmp_bin" .); then
                    chmod +x "$tmp_bin"
                    mv -f "$tmp_bin" "$BIN_CORE"
                    updated=1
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
        echo -e "${RED}[错误] 更新失败，请检查网络连接或 GitHub 仓库状态！${PLAIN}"
        exit 1
    fi

    # 原子更新管理面板脚本自身
    local tmp_sh="/tmp/mproxy.sh.$$"
    if curl -fsSL "$sh_url" -o "$tmp_sh" 2>/dev/null; then
        chmod +x "$tmp_sh"
        mv -f "$tmp_sh" /usr/local/bin/mproxy
    fi

    # 自动无损升级现有配置（补充 AnyTLS / Reality-Vision / Happy Eyeballs 特性）、刷新内核调优并放行防火墙端口
    if [[ -f "$CONFIG_FILE" ]]; then
        migrate_config_file "$CONFIG_FILE" "$BIN_CORE" || true
    fi
    enable_bbr >/dev/null 2>&1 || true
    ensure_firewall_ports

    if [[ -f "$CONFIG_FILE" ]] && ! "$BIN_CORE" -t -c "$CONFIG_FILE"; then
        echo -e "${RED}[错误] 配置文件校验失败，已中止重启服务！${PLAIN}"
        exit 1
    fi

    systemctl restart "$SERVICE_NAME"
    echo -e "${GREEN}[成功] mproxy 已从 ${GITHUB_REPO} 更新至最新版本并完成配置无损升级！${PLAIN}\n"
    if [[ -f "$CONFIG_FILE" ]]; then
        view_sub
    fi
    exit 0
}

# 卸载 mproxy
uninstall_mproxy() {
    check_root
    echo -e "${RED}警告：此操作将彻底删除 mproxy 服务、二进制及配置文件！${PLAIN}"
    echo -e "${YELLOW}确定要卸载吗？[y/N]: ${PLAIN}\c"
    read -r confirm
    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1
        rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
        systemctl daemon-reload
        rm -rf /etc/mproxy
        rm -f /usr/local/bin/mproxy-core /usr/local/bin/mproxy
        rm -f /etc/sysctl.d/99-mproxy.conf
        echo -e "${GREEN}[成功] mproxy 已完全卸载！${PLAIN}"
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
