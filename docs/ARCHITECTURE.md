# 脚本架构说明

![Sing-box Multi-Protocol Tools 架构与安全边界](assets/diagrams/multi-protocol-architecture.svg)

## 设计原则

1. **零依赖运行**：每个 .sh 文件完全独立，无 `source`/`include`，无共享库
2. **远程交互部署**：面向 `bash <(curl -fsSL URL)` 运行方式，需保留 TTY fix、bash 自举与 CRLF guard
3. **busybox 兼容**：不用 `grep -oP`，不用 `${var,,}`，不用 `head -c`
4. **全发行版覆盖**：Debian/Ubuntu/CentOS/Alpine/Arch，systemd + openrc

## 脚本模板

添加新协议（如 Tuic、Reality 等）时，复制以下骨架：

```bash
#!/bin/bash
#========================================================================
# 项目：XXX Management Script
# 版本：v1.0.0
# 更新日期: YYYY-MM-DD
#========================================================================

# --- bash 自举 ---
[ -z "$BASH_VERSION" ] && exec bash "$0" "$@"

# --- TTY fix ---
[ ! -t 0 ] && [ -c /dev/tty ] && exec < /dev/tty

# --- CRLF guard ---
[ -f "$0" ] && grep -q $'\r' "$0" 2>/dev/null && { sed -i 's/\r$//' "$0"; exec bash "$0" "$@"; }

# ---- 颜色 ----
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; PLAIN='\033[0m'

# ---- 路径常量 ----
BIN="/usr/local/bin/xxx"
CONFIG="/etc/xxx/config.yaml"
META="/etc/xxx/meta"
SERVICE="/etc/systemd/system/xxx-server.service"

# ---- 全局状态 ----
INIT_SYS=""; NAT_MODE=0; IPV6_ONLY=0
HAS_IPV4=0; HAS_IPV6=0
PUBLIC_IP=""; PUBLIC_IPV6=""
LISTEN_PORT=""

# ---- 必须实现的核心函数 ----
# check_root()          — 检查 root
# detect_init()         — 检测 init 系统
# detect_network()      — IPv4/IPv6/NAT 检测（含 WARP 过滤）
# install_dependencies()— 安装依赖（按发行版分支）
# get_latest_version()  — 获取最新版本号
# download_xxx()        — 下载二进制（双源 fallback，return 1 不用 exit）
# install_xxx()         — 完整安装流程
# upgrade_xxx()         — 升级（含备份回滚）
# uninstall_xxx()       — 卸载
# service_start/stop/restart — 按 $INIT_SYS 分发
# show_config()         — 展示配置/分享链接
# gen_password()        — 密码生成
# main_menu()           — 主菜单循环

# ---- 可选功能 ----
# change_password()     — 修改密码（awk 块检测 + 备份回滚）
# change_bandwidth()    — 修改带宽
# change_port()         — 修改端口
# open_firewall_port()  — 防火墙单端口
# open_firewall_range() — 防火墙端口范围
# enable_bbr()          — BBR 调优
# setup_autoupdate()    — 自动更新 cron
# server_tools_menu()   — 服务工具子菜单
```

## 关键约束

| 规则 | 说明 |
|------|------|
| `return 1` 不用 `exit 1` | 下载函数失败应 return，让调用方决定是否退出 |
| 升级必须备份 | `cp "$BIN" "${BIN}.bak"` 在删除旧二进制前执行 |
| trap 不覆盖 | 设置 trap 前需考虑已存在的 trap（特别是 DNS restore） |
| awk 块检测 | 修改 YAML 配置必须用块检测（`/^auth:/` → `in_auth=1`）而非裸 sed |
| 防火墙范围 | 端口跳跃场景用 `open_firewall_range()` 而非单端口 |
| mktemp -d | 下载解压用临时目录而非临时文件，避免空文件回退 |
| IPv6 过滤 | EUserv 场景需 `_get_real_ipv6()` 排除 WARP/tunnel 网卡 |
| 安装端口 | 常规协议生成 `10000-65535` 随机默认值，并尽量避开本机已监听端口；用户输入仍优先 |
| REALITY 目标 | VLESS 可选随机大厂或自定义 SNI；自定义流程提供 `bgp.tools` 查询辅助，写入前验证格式、TLS 1.3 和当前地址族可达性 |

## 执行与发布模型

```text
用户运行 install.sh
        │
        ├── 写入 /usr/local/bin/sb 快捷命令（远程主入口优先，本地缓存兜底）
        ├── 选择 Hysteria 2 ──────> 下载 main/hy2.sh ──────> 按动作参数执行
        ├── 选择 Shadowsocks ─────> 下载 main/ss.sh ───────> 按动作参数执行
        ├── 选择 AnyTLS ──────────> 下载 main/anytls.sh ───> 按动作参数执行
        ├── 选择 VLESS ───────────> 下载 main/vless.sh ────> 按动作参数执行
        ├── 选择 HTTP/SOCKS ──────> 下载 main/proxy.sh ────> 按动作参数执行
        ├── 选择 家宽/落地中转 ───> 下载 main/landing.sh ──> 按动作参数执行
        ├── 选择 Realm TCP 中转 ──> 下载 main/realm.sh ────> 按动作参数执行
        └── 选择 EUserv IPv6 HY2 ─> 下载 main/euservhy2.sh > 按动作参数执行
```

- `install.sh` 是统一远程入口，会向子脚本传入 `install`、`info`、`manage`、`upgrade`、`uninstall` 等动作参数；协议子脚本也可独立运行，不带参数时显示原菜单。
- 首次运行 `install.sh` 会写入 `/usr/local/bin/sb` 快捷命令；`sb` 会优先拉取 GitHub `main` 的最新主入口，远程失败时使用本地缓存。
- 启动器不读取仓库中的本地子脚本；未推送到 GitHub `main` 的修改不会通过启动器生效。
- 项目没有预发布分支。静态检查由 `tests/validate_scripts.sh` 和 GitHub Actions 执行；运行时行为仍需在一次性 VPS 上端到端验证。
- 九个脚本的项目版本保持一致，但版本文本分散在文件头、菜单、变量、README、测试和变更日志中；每次准备提交一组修改时都必须提升版本并人工同步，不能延后到 GitHub Release 阶段。
- `anytls.sh` 使用 sing-box >= 1.12.10 原生 AnyTLS 入站（`ANYTLS_MIN_SING_BOX`：1.12.0–1.12.9 内置的 sing-anytls v0.0.8 收到 FIN 时阻塞回写且控制帧写入无超时，一条连接卡住会拖住整条复用会话，已有核心低于下限时安装会升级）；证书支持自签、已有文件和 sing-box >= 1.14.0 ACME Certificate Provider。ACME 仅在满足核心版本时开放，已有证书保留原始路径且不复制私钥。
- `vless.sh` 使用 sing-box >= 1.12.0 原生 VLESS 入站，默认组合为 TCP + REALITY + `xtls-rprx-vision`；Shell 生成 UUID、REALITY 密钥、short ID、JSON 及 `vless-server` wrapper。
- `proxy.sh` 使用 sing-box >= 1.12.0 原生 `mixed` 入站（同端口 HTTP + SOCKS5），生成用户名/密码、JSON、`proxy-server` wrapper；出站为 `direct`，检测到原生网卡时写入 `bind_interface`。
- VLESS 安装提供随机大厂与自定义 SNI 两种来源。自定义流程可通过 WHOIS TCP 43 查询 BGP Prefix 并输出 DNS 页面，也可直接输入任意候选域名；不抓取 `bgp.tools` HTML，输入域名必须通过当前地址族下的 TLS 1.3 可达性验证。诊断中的 Cloudflare 小文件下载仅作为 VPS 当次网络状态参考，不等价于客户端经 VLESS 的端到端测速。
- `landing.sh` 支持「双机中转」（`ROLE=relay|exit`）与「单机双 IP」（`ROLE=dualip`，v2.5.0）两种形态。双机中转在线路机与落地机两端都使用 sing-box 用户态隧道，不依赖内核模块、`ip_forward`、iptables NAT 或路由表修改；单机双 IP 针对同机优化入口（如 CN2）+ 住宅/ISP 出口机型，免隧道免 SSH，入站绑定入口 IP、出站与 REALITY 握手通过 `inet4_bind_address` 按源 IPv4 绑定出口（不依赖网卡名，直接命中系统基于源地址的策略路由），并复用 `probe-in` 闭环验证出口未串流到入口 IP。隧道传输由 `TUNNEL_TYPE` 决定：`wireguard`（缺省 / 旧元数据）为用户态 WireGuard endpoint（`system: false`）；`tcp`（v2.3.0）为线路机 AnyTLS outbound → 落地机 AnyTLS inbound，禁 UDP 时使用，本期仅 `forward`。线路机节点入站在部署时二选一（`NODE_PROTO`）：AnyTLS（`anytls-in`，v2.0.61 起新部署默认，自签证书在 `/etc/sing-box/landing-cert/`）或 VLESS + REALITY + Vision（`vless-in`，旧元数据缺省值）；协议与隧道方向 / 传输互不影响。AnyTLS 节点或 TCP 隧道要求核心 >= 1.12.10（原因同 `anytls.sh`），纯 WireGuard 落地仍为 >= 1.12.0。线路机部署前询问本机是否每周自动更新核心（默认开启），落地机 commit 之后才写入 cron，部署回滚时不留下。仅节点入站与探测入站显式路由到 `wg-out` / `tunnel-out`，`route.final` 为 `direct`；REALITY 握手与 WireGuard 拨号不得设置 `detour: direct`（空 direct 出站会在拨号时报错）。隧道方向由 `WG_MODE` 决定：`reverse`（新部署默认，仅 WireGuard）由落地机主动拨号线路机的固定 UDP 端口，线路机 peer 不写地址、靠 WireGuard roaming 跟随落地机 IP，落地机无需入站端口；`forward` 为线路机拨号落地机（旧部署缺省值；TCP 隧道也走此方向，落地机放行 TCP）。DNS 经隧道由落地机解析（WireGuard 用隧道内 DNS；TCP 隧道用经 `tunnel-out` 的 TCP 1.1.1.1）；forward 模式下落地机地址为域名时，线路机 cron 看门狗在解析变化后重启服务。线路机通过 OpenSSH ControlMaster（`StrictHostKeyChecking=accept-new`、`BatchMode=yes`）在落地机上运行同一脚本的 `--remote-exit-*` 动作，私钥只在各自机器生成，脚本不读取也不保存 SSH 密码。落地机配置以 `landing-pending` 两阶段提交：线路机验证出口 IP 成功后才 commit，否则 abort 恢复两端旧状态。
- `realm.sh`（v2.3.0）是独立的「Realm TCP 中转」：节点跑在落地机，线路机只装 realm 做纯 TCP 端口转发（`use_udp = false`）。与 `landing.sh` 的家宽隧道模型不同，菜单单独一项；路径隔离（`/etc/realm/`、`/etc/sing-box/realm-node*`），不进批量升级/卸载循环（可能提示落地机 SSH 密码）。
- VLESS、AnyTLS、HTTP/SOCKS 与家宽中转共用 `/usr/local/bin/sing-box`（Realm 落地节点也共用）。替换核心前必须用新二进制校验 `/etc/sing-box/*.json`；替换后须重启升级前处于运行中的全部托管消费者（AnyTLS、VLESS、`proxy-server`、`landing-server`）；`.singbox-tools-managed` 用于在不同卸载顺序下延续项目核心所有权。
- AnyTLS/VLESS/HTTP/SOCKS 通过 `ensure_outbound_bind` 在安装、升级与工具菜单中刷新/愈合 `bind_interface`，避免网卡改名或 WARP 切换后出站仍绑旧接口。

## 本地验证清单

```bash
bash tests/validate_scripts.sh
```

语法检查通过后，至少手动覆盖以下路径：

1. 全新安装与重复运行。
2. systemd 和 OpenRC 服务启停、重启与日志。
3. 标准 IPv4、NAT、双栈及纯 IPv6 网络检测。
4. 防火墙单端口与 Hysteria 2 端口跳跃范围。
5. 升级成功、下载失败及备份回滚。
6. 自动更新 cron 的创建、执行日志与移除。
7. 卸载后服务、配置和定时任务清理。

## 文件结构

```
sing-box-multi-protocol-tools/  # 仓库 slug 仍为 hy2，raw URL 不变
├── install.sh          # 统一远程入口（子脚本也可独立运行）
├── hy2.sh              # Hysteria 2 管理
├── ss.sh               # Shadowsocks 管理
├── anytls.sh           # sing-box 原生 AnyTLS 管理
├── vless.sh            # sing-box 原生 VLESS + REALITY + Vision 管理
├── proxy.sh            # sing-box 原生 mixed（HTTP + SOCKS5）管理
├── landing.sh          # 家宽/落地中转：线路机 AnyTLS / VLESS 入站 + 用户态 WireGuard/AnyTLS 到落地机
├── realm.sh            # Realm TCP 中转：落地机节点 + 线路机纯 TCP 转发
├── euservhy2.sh        # EUserv IPv6 Hysteria 2
├── CHANGELOG.md        # 更新日志
├── CONTRIBUTING.md     # 贡献与开发流程
├── README.md           # 项目说明
├── CLAUDE.md           # AI 开发助手统一指引（适用于 Claude、Cursor、Copilot、Windsurf 等）
├── .cursorrules        # Cursor 配置文件（引用 CLAUDE.md）
├── .windsurfrules      # Windsurf 配置文件（引用 CLAUDE.md）
├── .github/copilot-instructions.md  # GitHub Copilot 配置（引用 CLAUDE.md）
├── tests/
│   ├── validate_scripts.sh     # 总验证入口，末尾串联下列全部验证脚本
│   ├── validate_recovery.sh    # 三协议网卡绑定刷新回滚 + EUserv DNS 恢复
│   ├── validate_restore.sh     # install.sh 配置恢复的归档校验
│   ├── validate_autoupdate.sh  # 生成的 cron 脚本：镜像回退与 tag 校验
│   ├── validate_anytls.sh      # AnyTLS 行为测试
│   ├── validate_vless.sh       # VLESS/REALITY 行为测试
│   ├── validate_proxy.sh       # HTTP/SOCKS mixed 行为测试
│   ├── validate_landing.sh     # 家宽中转 WireGuard/两端配置/远程编排测试
│   ├── validate_hy2_network.sh # hy2 网络检测、版本获取与下载器
│   ├── validate_ss_network.sh  # ss 网络检测、版本获取与下载器
│   └── helpers/                # bats 风格函数库（仍受语法与 CRLF 检查）
│       ├── validators.bash
│       └── generators.bash
├── .github/workflows/
│   └── shell-checks.yml # GitHub Actions
└── docs/
    ├── ARCHITECTURE.md # 本文档
    ├── TESTING.md      # VPS 测试矩阵
    ├── RELEASE.md      # 发布与回滚流程
    └── MAINTENANCE.md  # 维护、安全与外部依赖
```
