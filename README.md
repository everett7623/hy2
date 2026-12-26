<div align="center">

# Proxy Suite

**面向 Linux VPS 的零依赖多协议部署与运维套件**

统一管理 **VLESS REALITY** · **AnyTLS** · **Hysteria 2** · **Shadowsocks-Rust** · **HTTP/SOCKS** · **家宽中转（双机隧道 / 单机双 IP）** · **Realm TCP 中转** · **EUserv IPv6 HY2**

[![Latest Release](https://img.shields.io/github/v/release/everett7623/hy2?color=2563eb&label=Release)](https://github.com/everett7623/hy2/releases)
[![Shell Script](https://img.shields.io/badge/Language-Bash-16a34a)](https://github.com/everett7623/hy2)
[![Distros](https://img.shields.io/badge/Linux-9%2B%20Distros-0284c7)](#系统与网络支持)
[![License](https://img.shields.io/badge/License-MIT-ea580c)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/everett7623/hy2?style=flat&color=eab308)](https://github.com/everett7623/hy2/stargazers)
[![Last Commit](https://img.shields.io/github/last-commit/everett7623/hy2?color=7c3aed)](https://github.com/everett7623/hy2/commits/main)

[快速开始](#快速开始) · [场景选型](#场景选型) · [一机双 IP](#一机双-ip同机优化入口--住宅isp-出口) · [家宽 / 落地中转](#家宽--落地中转双机隧道模式) · [客户端导出](#客户端导出) · [安全与运维](#安全防护与运维边界) · [界面预览](#界面预览) · [常见问题](#常见问题)

</div>

> 当前版本：v2.6.4（2026-12-26） · 本次更新：全脚本深度排障与稳定性加固——修复 Hysteria 2 与 Shadowsocks 运行中升级误判失败回滚、修复 EUserv 缺失 `valid_port` 与 OpenSSL SAN 版本判断、修复 Shadowsocks 修改配置降级 IPv6 及 Quantumult X IPv6 括号缺失、修复 Alpine BusyBox `find -quit` 误删共享 `sing-box` 与 `mktemp` 后缀报错、补齐 `realm-node` 共享核心联动重启及 Realm IPv6/musl/回滚修复、加固 HTTP/SOCKS 防火墙白名单 `iptables DROP` 与清理回收、并修复 `landing.sh` TCP 隧道两阶段回滚证书/端口泄漏与 `install.sh` 洁净主机恢复和域名通配符展开等 30 余项问题。

![Proxy Suite 架构与安全边界](docs/assets/diagrams/multi-protocol-architecture.svg)

---

## 快速开始

### 一键启动

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/install.sh)
```

首次运行会自动安装全局快捷命令，之后在终端直接输入（同时保留 `sb` 兼容别名）：

```bash
px
```

> [!IMPORTANT]
> **安装前确认**
> - 脚本需要 `root` 权限，会按需写入 `/etc`、systemd / OpenRC、防火墙、cron 与内核参数。
> - 交互菜单依赖 `/dev/tty`，请务必使用 `bash <(curl ...)`，**不要**使用 `curl ... | sh`。
> - 建议先在可销毁 VPS 上测试，并在云服务商安全组 / 面板放行对应端口。
> - VPS 需能访问 `raw.githubusercontent.com` 和 `api.github.com`（下载核心与探测均内置多源回退）。

<details>
<summary>先审阅脚本再运行，或独立运行单个协议脚本</summary>

先审阅入口脚本：

```bash
curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/install.sh -o install.sh
less install.sh
bash install.sh
```

独立运行各子脚本：

```bash
# VLESS + REALITY + Vision
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/vless.sh)

# AnyTLS
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/anytls.sh)

# Hysteria 2
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/hy2.sh)

# Shadowsocks-Rust
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/ss.sh)

# HTTP/SOCKS Proxy（住宅 IP / mixed 同端口）
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/proxy.sh)

# 家宽 / 落地中转（双机隧道 / 单机双 IP）
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/landing.sh)

# Realm TCP 中转（在线路机上运行）
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/realm.sh)

# EUserv IPv6-only Hysteria 2
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/euservhy2.sh)
```

</details>

---

## 核心能力

| 维度 | 工程实现 |
| --- | --- |
| **统一仪表盘** | 单入口 `install.sh`（快捷命令 `px`，兼容 `sb`）汇总 OS / Kernel / BBR / 双栈网络与 8 项协议状态，自动适配 CJK 终端宽字符与 `NO_COLOR` |
| **一机双 IP 入出分离** | `landing.sh` 原生支持免隧道「单机双 IP」与出口防串流验真；5 个单机协议在检测到 ≥2 个公网 IPv4 时自动支持源地址绑定（单 IP 机器无感） |
| **家宽双机中转** | 线路机一键 SSH 部署落地机，支持 WireGuard（UDP，推荐反向连接免家宽开端口）与 AnyTLS TCP（禁 UDP），两端自动校验与两阶段回滚 |
| **Realm TCP 中转** | 落地机跑 sing-box 节点、线路机跑 `realm` 纯 TCP 透传转发，路径与 `landing.sh` 隔离 |
| **共享核心协调** | AnyTLS / VLESS / HTTP-SOCKS / 家宽中转安全共用 `/usr/local/bin/sing-box`：带升级互斥锁、预校验全部 `/etc/sing-box/*.json`、跨服务联动重启与失败回滚 |
| **反滥用安全基线** | HY2 默认静态 404 零回源伪装；VLESS REALITY 拦截 Cloudflare/CDN 回落并启用 `max_time_difference: 1m`；HTTP/SOCKS 支持源 IP 白名单；内置一键安全与滥用自查 |
| **受限网络容错** | 公网 IP 探测跨多 ASN 并含免 DNS 字面量端点，全失败时按原生路由兜底；下载内置多镜像回退与 ELF 校验 |
| **原子部署与运维** | 临时文件 + 原子替换 + 信号捕获回滚；支持全量配置备份/校验恢复、全客户端格式导出与按需标准 `bbr + fq` |

---

## 场景选型

### 按你的机器形态 30 秒选方案

| 你的机器 / 需求 | 推荐入口 | 为什么选它 |
| --- | --- | --- |
| **常规直连 VPS（首选 TCP）** | **AnyTLS** 或 **VLESS REALITY** | AnyTLS 免域名、自签证书自带流量填充；VLESS REALITY + Vision 借大厂 TLS 1.3 握手免客户端信任证书 |
| **晚高峰丢包 / 偏重 UDP 吞吐** | **Hysteria 2** | 原生支持端口跳跃与 NAT 外部端口，默认静态 404 零回源伪装防滥用告警 |
| **一机双 IP（如 CN2 副 IP + 住宅/ISP 主 IP）** | **家宽中转 → `[2] 单机双 IP`**<br>或任意单机协议 | 入口绑 CN2、出口按源 IPv4 绑住宅 IP；免隧道、不改系统 `ip rule`，`landing.sh` 还带出口防串流实测 |
| **两台机（优化线路机 + 真家宽/解锁落地机）** | **家宽中转 → `[1] 双机中转`** | 落地机主动反连线路机，路由器后真家宽无需开端口、换 IP 自动重连；禁 UDP 可切换 TCP 隧道 |
| **传统 TCP 端口转发中转** | **Realm TCP 中转** | 节点在落地机、线路机只跑轻量 `realm` 纯 TCP 转发 |
| **指纹浏览器 / 住宅代理接口** | **HTTP/SOCKS (`proxy.sh`)** | sing-box `mixed` 同端口 HTTP + SOCKS5，支持源 IP 白名单、原生网卡绑定与双 IP 入出分离 |
| **备用节点 / 经典轻量兼容** | **Shadowsocks-Rust** | 支持经典 AEAD 与 SS-2022（注意系统校时），全平台客户端支持最广 |
| **EUserv 纯 IPv6 免费机** | **EUserv IPv6-only HY2** | 独立处理临时 NAT64 DNS（带中断恢复）、WARP 过滤与纯 IPv6 下载回退 |

### 协议与端口总览

| 协议 | 传输层 | 默认交互端口 | 关键特性 |
| --- | --- | --- | --- |
| **VLESS REALITY** | TCP | 随机 `10000-65535/TCP` | 自动生成 UUID、REALITY 密钥与 short ID；内置只读诊断 `vless.sh diagnose` |
| **AnyTLS** | TCP | 随机 `10000-65535/TCP` | 支持自签、已有证书和 sing-box ≥ 1.14 ACME；核心最低 `1.12.10` 防会话卡死 |
| **Hysteria 2** | UDP | 随机 `10000-65535/UDP` | 单端口 / 端口跳跃 / NAT 外部端口；支持双 IP `bindIPv4` |
| **Shadowsocks** | TCP+UDP | 随机 `10000-65535` | AEAD / SS-2022；支持双 IP `outbound_bind_addr` |
| **HTTP/SOCKS** | TCP | 随机 `10000-65535/TCP` | `mixed` 入站；可选源 IP/CIDR 白名单与双 IP `inet4_bind_address` |
| **家宽 / 落地中转** | TCP（入站） | 随机 `10000-65535/TCP` | AnyTLS / VLESS 入站；双机 WireGuard/TCP 隧道 或 单机双 IP |
| **Realm TCP 中转** | TCP | 随机 `10000-65535/TCP` | `zhboner/realm` 纯 TCP 转发（`use_udp = false`） |
| **EUserv HY2** | UDP (IPv6) | 自定义 | 独立脚本，专为纯 IPv6 环境定制 |

> 生成端口均为交互默认值，用户输入与 NAT 外部端口映射始终优先。

<details>
<summary>VLESS REALITY 目标选择策略说明</summary>

安装时提供两种 SNI 来源：
1. **随机大厂 SNI**：从 Apple、Amazon、AMD、Mozilla、NVIDIA、Samsung 候选池中随机挑选，并从当前 VPS 并行验证 TLS 1.3 可达性（已排除易触发风控的 Cloudflare 等 CDN 域名）。
2. **自定义 SNI**：支持任意域名输入，并提供 `bgp.tools` 查询链接作可选辅助；脚本**不会**抓取网页或盲信机房默认 PTR，输入域名必须通过格式校验、非 Cloudflare/CDN 校验、TLS 1.3 与当前地址族可达性检查后才写入。

REALITY 目标仅用于握手伪装，不承载客户端后续下载流量。

</details>

---

## 一机双 IP（同机优化入口 + 住宅/ISP 出口）

针对市面上常见的「**单台 VPS 同挂载优化线路 IP（如 CN2 / CMIN2 / 9929）+ 纯净住宅/ISP IP**」机型（常见同网卡 `eth0` 双 IPv4 + 商家预置基于源地址的 Linux `ip rule` 策略路由），一台机器即可同时充当「线路机 + 落地家宽机」：

```text
客户端 ──▶ 优化入口 IP（如 CN2 副 IP，listen 显式绑定）
               │  回包源地址锁定为入口 IP → 自动命中系统策略路由原路回国
               ▼
         sing-box / HY2 / SS（免隧道、免 SSH、不改 ip rule / ip route）
               │  出站显式按源 IPv4 绑定（inet4_bind_address / bindIPv4 / outbound_bind_addr）
               ▼
         住宅 / ISP 出口 IP（命中住宅路由表）──▶ 目标网站（全原生解锁）
```

### 两种使用方式（按需任选，也可同机共存）

| 方式 | 入口路径 | 适用场景 | 额外优势 |
| --- | --- | --- | --- |
| **方式一（主力推荐）** | `px` → `[1] 安装` → `[6] 家宽 / 落地中转` → **`[2] 单机双 IP`** | 主力科学上网节点（AnyTLS / VLESS REALITY） | 自带 `probe-in` 闭环出口验真（实测确认出口 `== 住宅 IP` 且 `!= CN2 IP`，防止 CN2 出口触发 Claude / ChatGPT 封控）、失败自动回滚、无 IPv6 出口自动拦截 AAAA 防泄漏 |
| **方式二（全协议扩展）** | 直接安装 **VLESS / AnyTLS / HY2 / SS / HTTP-SOCKS** | 需要 Hysteria 2 跑 CN2 晚高峰，或给指纹浏览器开「CN2 进 + 住宅出」SOCKS5 | 单 IP 机器**完全无感**；仅当检测到本机 ≥2 个公网 IPv4 时自动提示启用入出分离 |

### 核心兼容性保证

- **不依赖网卡名分流**：两枚 IP 同在 `eth0` 时绝不靠 `SO_BINDTODEVICE` / `bind_interface` 分流，全协议统一按**源 IPv4 地址绑定**：
  - sing-box（`landing.sh` / `anytls.sh` / `vless.sh` / `proxy.sh`）：`direct` 出站与 VLESS REALITY `handshake` 写入 `"inet4_bind_address": "<出口IP>"`（`ensure_outbound_bind` 自动识别并保护该字段不被刷新覆盖）。
  - Hysteria 2（`hy2.sh`）：`listen: <入口IP>:<端口或跳跃范围>` + `outbounds.direct.mode: 4` / `bindIPv4: <出口IP>`（原生支持端口跳跃，无 iptables `REDIRECT` 串 IP 风险）。
  - Shadowsocks-Rust（`ss.sh`）：`"server": "<入口IP>"` + `"outbound_bind_addr": "<出口IP>"`。
- **零侵入系统网络**：绝不修改本机既有 `ip rule` 与带 `onlink` 的策略路由表。
- **节点分享链接自动指向入口 IP**：客户端导出统一填 CN2/优化入口 IP，节点国家/地区自动按住宅出口 IP 识别。

---

## 家宽 / 落地中转（双机隧道模式）

适合「线路好的 VPS 做入口，独立家宽 / 住宅 IP 机器做出口」的两台机场景。

![家宽与落地中转双模式拓扑](docs/assets/diagrams/relay-landing-topology.svg)

### 协议、传输与连接方式矩阵

| 维度 | 选项 1（默认推荐） | 选项 2 |
| --- | --- | --- |
| **客户端 → 线路机协议** | **AnyTLS**：自签证书免域名、自带流量填充；Mihomo / Surfboard / Loon 自动固定证书指纹 | **VLESS + REALITY**：借大厂 TLS 握手，客户端无需信任自签证书 |
| **线路机 ↔ 落地机隧道** | **WireGuard（UDP）**：用户态 `system: false`，延迟低、支持反向连接 | **TCP 隧道（AnyTLS）**：禁 UDP 时使用（落地机需放行一个 TCP 端口） |
| **WireGuard 连接方向** | **落地机主动连接线路机**：落地机**无需放行端口 / 路由器端口转发**，家宽换 IP 自动重连（要求线路机有非 NAT 公网 IPv4） | **线路机主动连接落地机**：线路机为 NAT 机时使用；落地机放行 1 个 UDP 端口，推荐配 DDNS（内置 2 分钟看门狗自动重连） |

> 若仅需传统「线路机纯 TCP 端口转发、节点跑在落地机」，可直接使用菜单中的 **`[7] Realm TCP 中转`**。

### 一键部署 4 步走

在**线路机**运行 `px` → `[1] 安装 / 重装协议` → `[6] 家宽 / 落地中转` → `1. 一键部署` → 选择 `[1] 双机中转`：

1. 选择节点协议（回车默认 AnyTLS）、隧道传输（回车默认 WireGuard）与连接方式（回车默认落地机主动连接）。
2. 填写落地机公网 IP（或 DDNS 域名）、SSH 端口与用户名，输入一次落地机 SSH 密码（脚本不读取也不保存密码）。
3. 看到以下三行即表示两端全链路打通：
   - `✓ 隧道出口验证通过`：实测出口为落地机 IP，且域名解析与大包复测均通过；
   - `✓ 从落地机（境外）可以连通线路机节点端口 TCP xxxx`：商家面板 / 安全组已放行；
   - `✓ 部署完成`。
4. 客户端导入**带二维码的 IPv4 节点**（双栈线路机的 IPv6 节点仅作备用链接）。

<details>
<summary>一键部署全过程截图（VLESS；IP 已打码）</summary>

![家宽 / 落地中转一键部署](docs/assets/screenshots/07-landing-deploy.png)

</details>

<details>
<summary>双机中转进阶细节与排障要点（IPv6 过滤 / MTU 1280 / SSH 主机密钥 / AnyTLS 证书固定）</summary>

- **落地机无 IPv6 时的防断网机制**：线路机会自动接管客户端经节点发出的明文 DNS（端口 53 TCP/UDP）并对 `AAAA` 返回空应答，避免出现「Telegram 能用、网页 / YouTube 打不开」。若客户端使用加密 DNS（`https://` / `tls://`）或本地直连解析，请在客户端关闭 IPv6（Exclave 将「IPv6 路由」设为禁用；Mihomo 设 `ipv6: false`）。
- **MTU 黑洞防护**：用户态 WireGuard 固定 `WG_MTU=1280` 且两端开启 `"udp_fragment": true`（清除 DF 标记），部署与诊断都会以大请求头复测，杜绝「小包通、网页卡死」。
- **落地机重装系统后的 SSH 主机密钥变更**：脚本会先以 `PreferredAuthentications=none` 探测并展示新指纹，仅在用户确认 `y` 后移除旧 `known_hosts` 记录（自动备份 `.old`），绝不使用 `StrictHostKeyChecking=no`。
- **v2rayN 导入 AnyTLS 自签证书提示 `AllowInsecure`**：自签 URI 只能携带 `insecure=1`；AnyTLS 走 sing-box 内核，「证书指纹【仅 Xray】」无效。请在脚本菜单「查看节点信息」复制完整 `-----BEGIN CERTIFICATE-----` PEM 粘贴到 v2rayN「完整证书（链）」，保存后即可关闭跳过验证并安全固定证书。
- **反向连接模式重启恢复时间**：重启线路机后，节点需等待落地机下一次 WireGuard 握手（通常 ≤ 2 分钟，最长约 3 分钟），期间日志每 5 秒出现 `no known endpoint for peer` 属正常；重启落地机可立即恢复。
- **零侵入系统路由**：两端均不开启 `ip_forward`、不写 iptables NAT；落地机默认 `ip_is_private: true -> reject`，阻止经隧道访问家宽内网与本机服务。

</details>

---

## 客户端导出

| 客户端 / 格式 | Hysteria 2 | Shadowsocks | AnyTLS | VLESS REALITY | HTTP/SOCKS |
| --- | :---: | :---: | :---: | :---: | :---: |
| **URI 分享链接** | ✅ | ✅ | ✅ | ✅ | HTTP + SOCKS5 |
| **Mihomo / Clash Meta** | ✅ | ✅ | ✅ | ✅ | — |
| **Shadowrocket** | ✅ | ✅ | ✅ | ✅ URI | URI |
| **Loon** | ✅ | ✅ | ✅ | ✅ | — |
| **Surfboard** | ✅ | ✅ | ✅ | 暂无已确认格式 | — |
| **Quantumult X** | 暂不推荐 | ✅ | 暂不推荐 | ✅ | — |
| **终端二维码 / PNG** | ✅ | ✅ | ✅ | ✅ | SOCKS5 |
| **v2rayN / NekoBox** | ✅ | ✅ | 视客户端支持 | ✅ URI | URI |
| **Stash** | ✅ | ✅ | 视客户端支持 | 视客户端版本 | 视客户端支持 |

- 家宽 / 落地中转（含双机与单机双 IP）按所选节点协议输出对应格式；单机双 IP 与双机中转的分享链接均自动指向**入口 / 线路机 IP**。
- Throne 与 Sing-box / SFA 客户端 JSON 导出暂未提供。

---

## 安全防护与运维边界

### 内置反滥用安全基线

- **Hysteria 2 零回源伪装**：`hy2.sh` 与 `euservhy2.sh` 默认 `masquerade.type: string`（静态 404），杜绝高频回源滥用告警；手动切换 `proxy` 且目标命中 Cloudflare CDN 时主动拦截提醒。
- **VLESS REALITY 安全护栏**：`vless.sh`、`landing.sh`、`realm.sh` 均校验自定义 SNI 拦截 Cloudflare/CDN 域名，并启用 `"max_time_difference": "1m"`。
- **HTTP/SOCKS 暴露控制**：`proxy.sh` 支持防火墙来源 IP/CIDR 白名单（firewalld / ufw / iptables）。
- **一键安全与滥用自查**：`px` → `系统检测 / BBR 优化` → `[4] 安全与滥用自查`，一键审计公网监听端口、统计外部 `ESTABLISHED` 活跃连接 Top 10、扫描无认证入站 / Cloudflare 回落 / 配置文件权限。
- **服务端统一拦截 / 屏蔽（默认关闭，按需开启）**：`px` → `[6] 服务端拦截 / 屏蔽`，支持一键开关**中国大陆域名 + IP**（客户端分流 + 服务端拦截双保险，防国内 App / 全局模式漏流回国）、**BT / PT 种子下载**（防 DMCA 封机）、**内网 / 私有 IP**（防宿主机与云 Metadata 扫描）、**广告与追踪域名**、**自定义域名黑名单（拒绝）**及**自定义域名白名单（优先放行）**；sing-box 使用 1.12+ 原生本地 `.srs` 规则集，Hysteria 2 使用 `acl.inline` + 本地 `.dat` 规则库，增删即时同步、每周静默更新、热重启回滚与重装自动继承。

### 运维边界与只读诊断

- **手动备份 / 校验恢复**：安装、升级、卸载不自动生成归档；可在「备份 / 恢复」手动操作，恢复前完整校验归档成员与路径白名单，失败自动回滚。
- **按需标准 BBR**：默认只读展示拥塞控制与队列状态，由用户主动启用标准 `bbr + fq`（写入 `/etc/sysctl.d/99-singbox-tools-bbr.conf`，失败自动回滚）。
- **共享核心升级**：AnyTLS / VLESS / HTTP-SOCKS / 家宽中转共用 `/usr/local/bin/sing-box`，自动更新 cron 错峰在每周一 `04:17 / 04:27 / 04:37 / 04:47`。
- **只读诊断命令**：

```bash
# VLESS 状态、REALITY 可达性与下载探针诊断
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/vless.sh) diagnose

# 家宽中转 / 单机双 IP 出口诊断
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/landing.sh) diagnose
```

---

## 系统与网络支持

| 维度 | 支持范围 |
| --- | --- |
| **Linux 发行版** | Debian 10/11/12+ · Ubuntu 20.04/22.04/24.04+ · CentOS/RHEL 7/8/9 · Rocky/AlmaLinux 8/9 · Fedora 38+ · Arch/Manjaro · Alpine 3.x (OpenRC) |
| **网络形态** | 标准 IPv4 · IPv4/IPv6 双栈 · 纯 IPv6（含 EUserv）· NAT VPS · 同网卡 / 多网卡双公网 IPv4（含源地址策略路由） |
| **CPU 架构** | `amd64` · `arm64` · `armv7` · `386` · `s390x`（取决于上游二进制发布范围） |

---

## 界面预览

<details>
<summary>点击展开终端运行截图（8 张，敏感 IP 与凭据已脱敏）</summary>

| 首页仪表盘 | 安装 / 重装协议 |
| --- | --- |
| ![首页总览](docs/assets/screenshots/01-main-menu.png) | ![安装 / 重装协议（含家宽 / 落地中转）](docs/assets/screenshots/06-install-menu.png) |

| AnyTLS 安装与节点导出 | 家宽 / 落地中转一键部署与导出 |
| --- | --- |
| ![AnyTLS 安装与节点导出](docs/assets/screenshots/02-anytls-install-export.png) | ![家宽 / 落地中转一键部署与节点导出](docs/assets/screenshots/08-home-broadband-deploy.png) |

| 系统检测 | 更新 / 升级中心 |
| --- | --- |
| ![系统检测](docs/assets/screenshots/03-system-detect.png) | ![更新/升级中心](docs/assets/screenshots/04-upgrade-center.png) |

| 卸载 / 清理中心 | |
| --- | --- |
| ![卸载/清理中心](docs/assets/screenshots/05-uninstall-center.png) | |

</details>

---

## 常见问题

<details>
<summary><strong>1. 运行后无法输入 / 首页大字标题错位、乱码或想关闭颜色</strong></summary>

- 无法输入：请改用 `bash <(curl -fsSL URL)`，避免 `curl URL | sh`。
- 宽字符终端兼容：`px`（或 `sb`）会自动检测终端字符宽度并回退 ASCII；也可手动指定：

```bash
SB_ASCII=1 px   # 强制纯 ASCII 线框
SB_ASCII=0 px   # 强制 Unicode 大字标题
NO_COLOR=1 px   # 关闭全部 ANSI 颜色
```

首页公网 IP 与地区缓存 30 分钟，主菜单按 `r` 可立即刷新。

</details>

<details>
<summary><strong>2. 单机双 IP 部署提示「实测出口仍是入口 IP」怎么排查？</strong></summary>

说明系统策略路由未将指定源 IPv4（住宅 IP）正确导向住宅网关。请检查：

```bash
ip -br -4 addr
ip rule
curl -4 --interface <住宅出口IP> https://1.1.1.1/cdn-cgi/trace | grep ^ip=
curl -4 --interface <CN2入口IP> https://1.1.1.1/cdn-cgi/trace | grep ^ip=
```

两条 `curl --interface` 应分别返回各自的公网 IP。若商家面板未自动配好策略路由，请先按商家文档修复源地址路由后再运行部署（脚本本身不会改动系统 `ip rule`）。

</details>

<details>
<summary><strong>3. GitHub 下载失败或刚发布后仍拉取到旧版本</strong></summary>

```bash
curl -I https://raw.githubusercontent.com
curl -I https://api.github.com
date
```

刚发布新版本时可绕过 GitHub Raw 边缘缓存：

```bash
bash <(curl -fsSL -H 'Cache-Control: no-cache' "https://raw.githubusercontent.com/everett7623/hy2/main/install.sh?nocache=$(date +%s)")
```

</details>

<details>
<summary><strong>4. 机器被误判为「纯 IPv6」，或服务运行中但客户端连不上</strong></summary>

- **IPv4 兜底排查**：外部探测站全不可达时脚本会按「原生网卡全局 IPv4 + 默认 IPv4 路由」兜底（不计 WARP / 隧道网卡）。可手动确认：

```bash
ip -4 route show default
ip -4 addr show scope global
curl -s4 --connect-timeout 5 https://1.1.1.1/cdn-cgi/trace | grep ^ip=
```

- **客户端连不上 7 步排查**：
  1. 检查脚本菜单中的服务状态、日志与监听端口；
  2. 检查云服务商安全组 / 面板防火墙是否放行对应 TCP/UDP 端口；
  3. NAT 机核对外部端口映射是否指向本机监听端口；
  4. 确认节点未误用 WARP 出口或不可达 IPv6；
  5. SS-2022 核对两端系统时钟；
  6. VLESS 核对 UUID、SNI、REALITY 公钥、short ID 与 `xtls-rprx-vision`；
  7. 确认 REALITY 目标从当前 VPS 可正常访问。

</details>

<details>
<summary><strong>5. AnyTLS 偶发 <code>tls: first record does not look like a TLS handshake</code> / VLESS 速度慢</strong></summary>

- **AnyTLS uTLS 兼容**：旧版导出的 `fp=chrome` / `client-fingerprint: chrome` 会导致 v2rayN 等 sing-box 客户端新建会话偶发约 1.6% 失败。`v2.1.3+` 已移除 AnyTLS 指纹导出，重新导入节点或在客户端清空 Fingerprint 即可（VLESS REALITY 依赖 uTLS，必须保留 `fp=chrome`）。
- **VLESS 速度慢**：运行 `vless.sh diagnose` 交叉检查 REALITY 目标可达性、Cloudflare 下载探针与 BBR 状态（下载探针仅反映 VPS 当次网络，不等价于客户端端到端测速）。

</details>

---

## 开发与维护

| 文件 | 用途 |
| --- | --- |
| `install.sh` | 统一入口、仪表盘、备份恢复、安全自查与跨协议调度 |
| `anytls.sh` / `vless.sh` | sing-box 原生 AnyTLS 与 VLESS REALITY 管理（含多 IP 入出分离） |
| `hy2.sh` / `ss.sh` | Hysteria 2 与 Shadowsocks-Rust 管理（含多 IP 入出分离） |
| `proxy.sh` | sing-box 原生 `mixed`（HTTP + SOCKS5）管理（含白名单与多 IP 入出分离） |
| `landing.sh` | 家宽 / 落地中转：双机 WireGuard/TCP 隧道 + 单机双 IP 模式 |
| `realm.sh` | Realm TCP 中转：落地机节点 + 线路机纯 TCP 透传转发 |
| `euservhy2.sh` | EUserv IPv6-only 独立脚本 |
| `tests/validate_scripts.sh` | Bash 语法、版本、换行与全协议行为回归验证总入口 |
| `docs/` | 架构说明、测试矩阵、发布流程、安全边界与静态项目页 |

开发文档：[贡献指南](CONTRIBUTING.md) · [架构说明](docs/ARCHITECTURE.md) · [测试指南](docs/TESTING.md) · [发布流程](docs/RELEASE.md) · [维护与安全边界](docs/MAINTENANCE.md) · [变更日志](CHANGELOG.md)

本地提交前验证：

```bash
bash tests/validate_scripts.sh
git diff --check
```

---

## 项目信息与免责声明

| 项目 | 链接 |
| --- | --- |
| GitHub | [everett7623/hy2](https://github.com/everett7623/hy2) |
| VPS 测评 | [vpsknow.com](https://vpsknow.com) |
| 许可证 | [MIT](LICENSE) |

> 本项目仅供学习、技术研究与网络协议交流使用。请遵守所在地法律法规及云服务商服务条款，使用本项目产生的任何风险与后果由使用者自行承担。

如果项目对你有帮助，欢迎点亮 **Star** 支持。
