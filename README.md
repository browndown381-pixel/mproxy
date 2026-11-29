# mproxy: 高性能、强抗干扰、全协议现代代理程序

mproxy 是一个集成了 **AnyTLS (v1/v2 0-RTT 多路复用)、VLESS + REALITY / TLS + XTLS-Vision (`xtls-rprx-vision`)、Hysteria 2 (QUIC + BBR)、Trojan、Shadowsocks (AEAD)、SOCKS5 与 HTTP Proxy** 的全能高性能现代代理程序，内置 **极速并发多源 DNS 解析 + RFC 8305 Happy Eyeballs v2 并行拨号出站引擎**，专为复杂网络环境与高吞吐极低首包延迟场景打造。

---

## 协议支持矩阵

| 协议 | 传输层 | 加密 / 伪装 | UDP 支持 | 特性与适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **VLESS + REALITY / TLS + XTLS-Vision** | TCP | 真实海外大站证书借用 / 权威 TLS + `xtls-rprx-vision` | XUDP / 原生多路复用 | **抗封锁与零双重加密天花板**：免域名开箱即连 (`0.0.0.0:443`)，支持内层 TLS 1.3 握手长填充塑形与 `Direct` 原始连接零拷贝直通；未授权主动探测自动透明反弹至微软等真实大站。 |
| **AnyTLS (v1 / v2)** | TCP + TLS / REALITY | TLS (`h2`/`http/1.1` ALPN) + 动态抗指纹填充 | SagerNet UoT (v1/v2) | **0-RTT 会话多路复用新主力**：单条持久长连接并发承载数百条逻辑流，内置首包动态长度填充消除 TLS-in-TLS 特征，彻底告别每次新建连接的握手延迟。 |
| **Hysteria 2 (Hy2)** | UDP / QUIC | TLS 1.3 (`h3` ALPN) + 动态 Padding | RFC 9221 Datagram | **抗丢包王牌**：内置精准 BBR Pacer 拥塞控制与 UDP 端口跳跃 (`20000-50000`)，在严重丢包的高延迟跨洋线路上跑满物理带宽；支持 HTTP/3 伪装回落。 |
| **VLESS + WebSocket** | TCP / WS / WSS | 双栈自适应 TLS 或 CDN 卸载 | 原生中继 | **CDN 救砖与中转**：默认支持 `?ed=2048` 0-RTT Early Data 与 443 单端口 WSS 复用，可挂载在 Cloudflare 橙色云之后隐藏源站 IP。 |
| **Trojan** | TCP + TLS | TLS 1.2 / 1.3 | 原生 UDP Associate | **经典 Web 伪装**：双 ALPN (`h2` + `http/1.1`) 协商，未认证流量支持 PROXY protocol v1 透传回落真实网站。 |
| **Shadowsocks** | TCP + UDP | aes-128-gcm / aes-256-gcm | SIP003 AEAD | **经典穿透**：集成双代内存重放过滤器，认证失败随机化延时吞噬，消除固定超时指纹。 |
| **SOCKS5** | TCP + UDP | 用户名 / 密码 (RFC 1929) | RFC 1928 UDP Associate | **通用内网穿透**：完整支持 Full-Cone UDP 中继，适配各类终端工具。 |
| **HTTP Proxy** | TCP | Basic Auth (RFC 7617) | HTTP CONNECT 隧道 | **标准代理**：兼容各类开发工具、包管理器与爬虫。 |

---

## 核心出站加速引擎 (Zero-Lag Outbound Engine)

* **本地优先 + 35ms 对冲并发 IPv4 极速 DNS 解析**：内置内存 DNS 缓存（支持 SWR 后台无感刷新），默认优先使用宿主机/云 VPC 本地解析器并在 `35ms` 内未返回时自动对冲并发 `1.1.1.1:53` 与 `8.8.8.8:53`，首个可用 IPv4 `A` 记录返回即刻放行（`<20ms`），绝不因慢速或黑洞 IPv6 `AAAA` 查询拖慢首包；如需强制指定外部上游，可在 `outbound.dns_servers` 中按需覆盖。
* **RFC 8305 Happy Eyeballs v2 交错并行拨号**：多 IP 目标按 `150ms` (`happy_eyeballs_delay`) 阶梯并发竞速建连，首包胜出者自动晋升至缓存首位，彻底消除传统顺序拨号遇到死 IP 时的数秒卡顿。
* **TCP 隧道 QUIC (`UDP:443`) 毫秒级快阻断**：当 `block_quic_on_tcp: true`（默认开启）时，自动拦截基于 TCP 隧道 (`VLESS` / `AnyTLS` / `Trojan` / `SOCKS5`) 的 `UDP:443` 请求并立即通知客户端关闭流，使浏览器 0ms 瞬时回退至流畅的 `TCP HTTP/2`（同时保留原生 UDP 协议 `Hysteria 2` 与 `Shadowsocks` 的完整 `HTTP/3 QUIC` 能力）。

---

## 快速一键部署与无损升级

### 1. 全新安装或旧服务器一键无损升级
支持全新 VPS 零域名即装即用（默认开启 `443/tcp` VLESS-Reality-Vision + `8443/tcp` AnyTLS + `8443/udp` Hysteria2），同时也支持**已有域名证书老服务器无损平滑升级**（100% 保留原有端口、UUID、密码与 Let's Encrypt 证书，自动在空闲端口补充 `8443/tcp` AnyTLS 与 `2053/tcp` VLESS-Reality-Vision 并在校验失败时自动回滚）：

```bash
curl -fsSL https://raw.githubusercontent.com/browndown381-pixel/mproxy/main/deploy/install.sh | sudo bash
```

或在本地解压源码目录中执行：

```bash
sudo bash deploy/install.sh
```

### 2. 快捷管理面板 (`mproxy`)
安装完成后，在服务器任意终端中输入 `mproxy` 即可随时呼出交互式管理控制台：

```bash
sudo mproxy
```

#### 常用快捷命令：
* `sudo mproxy`：打开交互式主菜单
* `sudo mproxy sub`：查看所有客户端通用导入链接 (`vless://`, `anytls://`, `hysteria2://`, `trojan://`) 及 Clash.Meta / sing-box 配置
* `sudo mproxy update`：在线更新核心程序并自动无损升级现有配置
* `sudo mproxy upgrade-config`：单独对现有 `/etc/mproxy/config.json` 执行无损迁移（自动注入 AnyTLS / Reality-Vision 并放行防火墙）
* `sudo mproxy cert <域名>`：一键申请并自动续期 Let's Encrypt ECC 权威证书（支持 60s 无感热重载）
* `sudo mproxy status`：查看服务运行状态与 BBR 开启状态
* `sudo mproxy stats`：查看实时活跃连接、上下行流量、拉黑/拒绝指标 (`/metrics`)、进程 RSS/CPU 占用与内核套接字汇总 (`ss -s`)
* `sudo mproxy hop`：管理 Hysteria 2 的 UDP 端口跳跃 NAT 转发规则（自动适配配置中的实际 Hy2 端口，`20000:50000 -> <hy2_port>`，兼容 IPv4/IPv6）
* `sudo mproxy keygen`：生成全新的 Reality X25519 密钥对 (`PrivateKey` / `PublicKey`) 与随机 `ShortID`
* `sudo mproxy start` / `stop` / `restart`：控制服务启停
* `sudo mproxy log`：实时查看服务端运行与访问日志
* `sudo mproxy config`：快速编辑服务端 `/etc/mproxy/config.json` 配置文件
* `sudo mproxy bbr`：一键开启并调优 Linux 内核 BBR 拥塞控制与 PMTUD 算法
* `sudo mproxy uninstall`：一键完全卸载

---

## 配置文件结构 (`/etc/mproxy/config.json`)

```json
{
  "log_level": "info",
  "metrics_listen": "127.0.0.1:9090",
  "sub_token": "CHANGE_ME_SUBSCRIPTION_TOKEN",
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
      "passwords": ["a5e18239-6523-446f-b258-2e06180632a7"],
      "reality": {
        "dest": "www.microsoft.com:443",
        "server_names": ["www.microsoft.com", "microsoft.com"],
        "private_key": "HnC_UdZiuMqFyVI-3QbppBImfBHm3JN9LnmYapAH83A",
        "public_key": "a47htyEO-vp9fx9kcyzkw3_5hdCY6TMMoBH6MSNGAAQ",
        "short_ids": ["9594d340081542c4"]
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
      "password": "CHANGE_ME_ANYTLS_SECURE_PASSWORD",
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
        "password": "CHANGE_ME_HY2_SECURE_TOKEN",
        "alpn": ["h3"],
        "masquerade": "127.0.0.1:8088"
      }
    },
    {
      "type": "vless",
      "listen": "0.0.0.0:8080",
      "udp": true,
      "passwords": ["a5e18239-6523-446f-b258-2e06180632a7"],
      "transport": {
        "type": "ws",
        "ws": { "path": "/vless-ws" }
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
      "passwords": ["CHANGE_ME_LONG_RANDOM_TROJAN_PASSWORD"],
      "fallback": "127.0.0.1:8088",
      "fallback_proxy_protocol": true
    },
    {
      "type": "shadowsocks",
      "listen": "0.0.0.0:8388",
      "udp": true,
      "method": "aes-256-gcm",
      "password": "CHANGE_ME_ANOTHER_LONG_RANDOM_PASSWORD"
    },
    {
      "type": "socks5",
      "listen": "127.0.0.1:1080",
      "udp": true,
      "users": { "admin": "CHANGE_ME_PASSWORD" }
    }
  ]
}
```

### 高级可选配置项说明

以下字段均为可选项，默认省略即可启用最优出厂策略；按需写入 `/etc/mproxy/config.json` 对应区块即可生效：

* `outbound.dns_servers` (`[]string`)：可选自定义上游 DNS 服务器列表（例如 `["1.1.1.1:53", "8.8.8.8:53"]`）。默认省略以启用「系统/VPC 本地解析器优先 + 35ms 对冲并发公共 DNS」策略；显式配置后将直接使用所列上游并发解析。
* `anytls.padding_scheme` (`[]string`)：在 `anytls` 监听器下配置 `"anytls": { "padding_scheme": ["stop=8", "0=30-30", "1=100-400"] }`，可自定义 AnyTLS 动态抗指纹填充规则（省略时使用内置默认填充方案）。
* `hy2.up_mbps` / `hy2.down_mbps` (`int`)：在 `hysteria2` 监听器的 `hy2` 区块中配置服务端允许的最大上行 / 下行带宽（单位 `Mbps`，省略或设为 `0` 表示不限制，自动与客户端协商 BBR / Brutal 速率）。
* `reality.max_time_diff` (`string` 时长，例如 `"120s"`)：在 `reality` 区块中配置允许的最大客户端时钟偏差（默认 `"120s"`），用于 TLS ClientHello 时间戳防重放校验。

---

## 客户端支持

安装后运行 `sudo mproxy sub` 即可直接导出支持以下客户端的免配置即连订阅：
1. **v2rayN / Shadowrocket / NekoBox / Quantumult X / Loon / Surge / v2rayNG**：一键从剪贴板导入通用标准 URI 链接与整包 Base64 订阅串（自动识别权威证书设置 `insecure=0`）。
2. **Clash.Meta (Mihomo)**：直接复制导出的 `proxies` 结构（内置 `xtls-rprx-vision` 与 AnyTLS 会话池 `min-idle-session: 2` 参数）。
3. **sing-box (1.12+)**：直接复制导出的 `outbounds` 结构（内置 Chrome uTLS 指纹、AnyTLS 连接池与 Early Data 参数）。
