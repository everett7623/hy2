# CHANGELOG

所有脚本统一版本号，同步更新。

---

## v2.6.4 (2026-12-26)

- **修复 Hysteria 2 与 Shadowsocks 核心升级必回滚与多处配置 Bug（`hy2.sh` / `ss.sh` / `euservhy2.sh`）**：
  - `hy2.sh` 与 `ss.sh` 升级函数补齐 `read_config_vars`，修复升级运行中服务时 `LISTEN_PORT` 为空导致健康检查必败并误回滚且返回退出码 `0` 的严重缺陷。
  - `hy2.sh` 修复端口跳跃模式下 `read_config_vars` 误取结束端口导致改密/改带宽回滚、修复重装关闭端口跳跃后残留旧 `port_hop`、修复改密时 `awk sub()` 展开 `&` 字符破坏 YAML、修复读取密码误删合法单引号 `'`、并补齐开启拦截后再装 HY2 时自动补下载 `.dat` 规则库。
  - `ss.sh` 修复 `read_config_vars` 未恢复 `HAS_IPV6=1` 与 `LISTEN_PORT` 兜底导致修改配置将 `"::"` 误降级为 `"0.0.0.0"` 断开 IPv6、修复 Quantumult X 导出 IPv6 缺少方括号 `[...]`、修复 `test_connection` 在双 IP / 纯 IPv6 模式误测 `127.0.0.1`、修复 Alpine BusyBox `mktemp` `.tar.xz` 后缀失败。
  - `euservhy2.sh` 补齐缺失的 `valid_port()`（此前导致每次安装与改配置中断）、修复 OpenSSL 1.1.1+/3.x 版本号正则误判导致 SAN 始终未启用、修复 URI 密码未编码、修复升级中断时 `enable_nat64_dns` 覆盖升级恢复 trap。
- **修复 Alpine（BusyBox）与 sing-box 共享核心多项高危缺陷（`anytls.sh` / `vless.sh` / `proxy.sh` / `landing.sh` / `realm.sh`）**：
  - 全系列卸载逻辑将 GNU 专属 `find -print -quit` 改为 `-print | head -n 1`，彻底消除 Alpine 卸载单个 sing-box 协议时误删共享 `/usr/local/bin/sing-box` 的风险；自动更新脚本移除 `mktemp` 模板尾部 `.sh` 后缀以兼容 BusyBox `mktemp`。
  - 共享核心升级（`anytls.sh` / `vless.sh` / `proxy.sh` / `landing.sh`）将 `realm-node` 纳入跨服务重启、健康检查与失败回滚。
  - 统一将 `anytls.sh` / `vless.sh` / `proxy.sh` / `realm.sh` / `euservhy2.sh` 的元数据读取从 `IFS='=' read` 改为安全拆行，避免密码/密钥末尾单个 `=` 被 Bash 静默截断；同步修复 5 个单机协议在双 IP 模式下节点名称国旗误取入口 IP 国家的问题。
  - `anytls.sh` 修复 ACME 切回自签/已有证书且监听 443/80 时误关节点端口、移除 `show_config` 过时的 `TLS 指纹: chrome` 提示、修复 `change_config` 提前返回残留 `.bak`；`anytls.sh` / `vless.sh` 修复非 NAT 机修改监听端口后 `EXT_PORT` 停留在旧端口；`vless.sh` 修复双 IP 模式每次升级触发无谓迁移、并在 `change_config` 补齐 Cloudflare SNI 拦截；三协议 `apply_block_policy` 回滚同步恢复 `config.env`。
  - `proxy.sh` 加固来源 IP 白名单：使用 `is_valid_ipv4`/`is_valid_ipv6` 严格校验并防通配符展开、`iptables` 白名单补齐默认 `DROP` 规则与持久化、记录白名单防火墙标记供卸载/换端口彻底清理、修复双 IP 模式 `check_egress_ip` 误报红字、修复 `diagnose_proxy` 密码含 `%` 时认证失败。
- **修复家宽中转、Realm TCP 与统一入口问题（`landing.sh` / `realm.sh` / `install.sh`）**：
  - `landing.sh` 与 `realm.sh` 远程 SSH 执行改用 `sh` 触发 Alpine Bash 自举；`landing.sh` 修复 TCP 隧道两阶段回滚丢失 `landing-tunnel-cert` 与泄漏防火墙规则、补齐 `dualip` 角色防误覆写/误删与切换角色清理旧端口、适配 `ipv6.disable=1` 内核并修正 TCP 隧道摘要文案。
  - `realm.sh` 修复 IPv6 / 双栈线路机仍监听 `0.0.0.0` 与 TOML 缺 `[::]` 方括号、默认优先下载 `musl` 并加 `-v` 可执行校验防老 glibc 崩溃、补齐 `upgrade_realm` 二进制备份回滚、端口冲突检测与旧端口清理、及 `iproute2`/`openssh-keygen` 依赖检查。
  - `install.sh` 允许在全新无配置主机直接恢复归档、将 `/etc/realm` 与 `realm`/`realm-node` 服务纳入备份恢复、修复域名黑/白名单输入 `*.domain` 触发通配符展开与大小写/注释行无法删除的问题、并在规则库部分更新失败时仍热同步已成功更新的规则。
- 补充跨协议静态与行为回归测试，统一版本号升级到 v2.6.4。

## v2.6.3 (2026-12-14)

- **新增自定义域名白名单（优先于屏蔽规则放行）**：
  - 状态文件 `/etc/proxy-suite/allow-domains.txt`，主菜单 `[6] 服务端拦截 / 屏蔽` 新增 `[6] 管理自定义域名白名单`。
  - 规则优先级（全协议统一）：`内网/私有 IP 拒绝（防 SSRF）` → **`自定义域名白名单优先放行`** → `自定义域名黑名单 / 广告 / 中国大陆域名与 IP / BT 拒绝`。
  - 家宽模式（`landing.sh`）白名单严格路由至业务出口（`egress-out` / `wg-out` / `tunnel-out`），确保放行站点依旧走住宅/落地出口，且不干扰 `probe-in` 验真探针；Hysteria 2（`hy2.sh` / `euservhy2.sh`）通过 `direct(suffix:...)` 优先放行。
- **修复自定义域名黑名单增删未即时同步生效的体验问题（`install.sh`）**：
  - 此前添加/删除域名后仅落盘文件，需按 `0` 返回上一级才触发热同步重启，导致用户在子菜单内测试时规则尚未写入运行配置；现改为每次添加、删除、清空后**立即热同步到全部已安装协议**，并增加客户端「全局模式」验证提示。
- 补充 `validate_anytls.sh`、`validate_landing.sh`、`validate_hy2_network.sh` 与 `validate_scripts.sh` 白名单优先级回归测试，统一版本号升级到 v2.6.3。

## v2.6.2 (2026-12-13)

- **修复广告屏蔽规则 `geosite-category-ads-all.srs` 下载被误拒（`install.sh`）**：
  - 上游 `geosite-category-ads-all.srs` 经 sing-box 二进制压缩后实际体积约 8.2 KB，此前 `10000` 字节最小体积校验将其误判为下载失败。
  - 将 `.srs` 规则的校验升级为 **3 字节魔数头 `SRS`（`dd bs=3 count=1`）+ 最小 1024 字节**双重校验（同时防 HTML 404 错误页误覆盖），并同步更新每周定时更新脚本及追加 `MetaCubeX/meta-rules-dat` 第四级备用镜像源。
- 统一版本号升级到 v2.6.2。

## v2.6.1 (2026-12-13)

- **优化主菜单排序规范（`install.sh`）**：按“高频日常运维在前、周期维护居中、破坏性操作垫底”重排「运维与安全」分组：`[5] 服务管理` → `[6] 服务端拦截 / 屏蔽` → `[7] 系统检测 / BBR 优化` → `[8] 备份 / 恢复` → `[9] 更新 / 升级中心` → `[10] 卸载 / 清理中心` → `[0] 退出`；拦截管理界面新增本地规则库缓存时间与每周自动更新状态展示。
- **开发指引统一为 `AGENTS.md`**：合并项目规范至通用 `AGENTS.md`，移除不再维护的 `CLAUDE.md`、`.cursorrules`、`.windsurfrules`、`.github/copilot-instructions.md` 与历史 `.codex/tasks/`、`.kiro/specs/`。
- 同步更新 `README.md`、`CONTRIBUTING.md`、`docs/`、`tests/validate_scripts.sh` 及全部脚本统一版本号至 v2.6.1。

## v2.6.0 (2026-12-13)

- **新增统一服务端拦截 / 屏蔽管理中心（`install.sh` 主菜单 `[10]`，覆盖 sing-box 全家桶 + Hysteria 2）**：
  - 统一策略保存在 `/etc/proxy-suite/block.env` 与 `/etc/proxy-suite/block-domains.txt`（默认全部关闭），所有已装协议即时同步生效，后续重装、改端口/SNI 或切换双 IP 自动继承。
  - 支持 5 项独立可控策略：**屏蔽中国大陆域名 + IP**（`geosite-cn` + `geoip-cn`，防国内 App 与全局模式漏流回国）、**屏蔽 BT / PT 种子下载**（防 DMCA 投诉封机）、**屏蔽内网 / 私有 IP**（防宿主机与云 Metadata 扫描）、**屏蔽广告与追踪域名**（`geosite-category-ads-all`）与**自定义域名后缀黑名单**。
  - **sing-box 1.12+ 原生实现**（`anytls.sh` / `vless.sh` / `proxy.sh` / `landing.sh`）：采用本地二进制 `.srs` `rule_set`（绝不使用已弃用 `geoip`/`geosite` 字段，也不裸挂易断连的远程 URL），结合 `action: "sniff"`、`action: "resolve"` 与 `action: "reject"`；家宽模式严格仅拦截业务入站，确保 `probe-in` 出口验真不受影响。
  - **Hysteria 2 原生实现**（`hy2.sh` / `euservhy2.sh`）：自动生成 `acl.inline` + 本地 `geoip.dat`/`geosite.dat` 规则，完整兼容单 IP 与双 IP `outbounds`。
  - **可靠性保障**：内置多镜像源规则下载与最小体积校验（失败保留旧规则且取消开启）、每周一 03:47 静默更新规则库（仅在校验和变化时重载服务）、热应用前强制配置校验与失败自动回滚；`backup_config` 同步归档 `/etc/proxy-suite`。
- 补充 `validate_anytls.sh`、`validate_landing.sh`、`validate_hy2_network.sh` 与 `validate_scripts.sh` 服务端拦截回归测试，统一版本号升级到 v2.6.0。

## v2.5.8 (2026-12-12)

- **移除原社区外链（`nodeloc.com`）**：清理主入口、各协议子菜单、`README.md` 与 `docs/index.html` 中的社区推荐项，顶栏精简为项目地址 + `vpsknow.com`（VPS 测评）。
- 同步更新 `tests/validate_scripts.sh` 断言与全部脚本统一版本号至 v2.5.8。

## v2.5.7 (2026-12-12)

- **新增推荐站点 `vpsknow.com`（VPS 测评）**：
  - 在 `install.sh` 主菜单顶栏（宽屏单行与窄屏折行布局）、各协议子菜单（`landing.sh` / `anytls.sh` / `vless.sh` / `proxy.sh` / `hy2.sh` / `ss.sh` / `realm.sh`）、`README.md` 与 `docs/index.html` 中新增推荐站点 `vpsknow.com`。
- 更新 `tests/validate_scripts.sh` 静态断言与全部脚本统一版本号至 v2.5.7。

## v2.5.6 (2026-12-12)

- **主菜单品牌与快捷命令焕新（`install.sh` / `landing.sh`）**：
  - 主菜单顶部方块大字标题与窄屏标题由 `SING-BOX` 更换为 **`PROXY SUITE`**（保持 5 行纯 `█` 无阴影字体与 60 列对齐，同步更新 ASCII 兜底字形）。
  - 退出提示语、脚本头与 `landing.sh` 副标题去除过时的 `Sing-box` / `sing-box WireGuard` 品牌表述（`landing.sh` 副标题改为「双机中转（WireGuard / TCP）· 单机双 IP 分流」）。
  - 全局快捷命令升级为 **`px`**（`/usr/local/bin/px`），并通过软链接保留 **`sb`**（`/usr/local/bin/sb`）完全向后兼容。
- 同步更新 `README.md`、`tests/validate_scripts.sh` 及全部脚本统一版本号至 v2.5.6。

## v2.5.5 (2026-12-12)

- **修复主 IP 归属地与 ASN 偶发缺失（`landing.sh` / `anytls.sh` / `vless.sh` / `proxy.sh` / `hy2.sh` / `ss.sh`）**：
  - `get_ipv4_label` 增加 `ip-api.com`（HTTP）作为第二级兜底，超时由 `2s/3s` 放宽至 `3s/5s`，并将 JSON 提取改用 POSIX `awk match()` 同时兼容单行与多行返回，解决首包 DNS 冷启动或接口限频导致主 IP 漏显国家与运营商的问题。
- **优化单机双 IP 全流程提示语（`landing.sh`）**：
  - 精简部署开场说明（移除仅属于双机隧道的 WireGuard/TCP 细节，留待选 `[1]` 后展示）。
  - 单机双 IP 模式下自动更新提示改为「开启每周自动更新 sing-box（推荐）？」、参数标题改为「单机双 IP 节点参数」，去除双机残留的「本机也」「线路机」字样。
  - 精简节点详情摘要：合并重复项为 `入口地址 : <IP>:<端口>（客户端连接）` 与 `落地出口 : <IP>（国家，网站看到的 IP）`。
- 补充 `validate_landing.sh` 单行 JSON 兜底断言，统一版本号升级到 v2.5.5。

## v2.5.4 (2026-12-12)

- **多 IP 标签统一精简（`landing.sh` / `anytls.sh` / `vless.sh` / `proxy.sh` / `hy2.sh` / `ss.sh`）**：
  - 将每枚 IP 的角色与归属地合并为直观短标签：`[<国家> · 主IP · 推荐出口（ISP）]` 与 `[<国家> · 副IP · 推荐入口（优化）]` / `[<国家> · 副IP · 推荐入口（普通）]`，后附弱化显示的 ASN/运营商信息。
  - 自动识别 CN/CN2/CTGNet/CMIN2/CMI/9929/CUG 及主流优化 ASN 标记为「优化」，其余标记为「普通」。
- 更新 `validate_landing.sh` 回归断言（覆盖韩国主 IP、中国 CN2 优化副 IP、日本普通副 IP），统一版本号升级到 v2.5.4。

## v2.5.3 (2026-12-12)

- **多 IP 选择界面小白友好化升级（`landing.sh` / `anytls.sh` / `vless.sh` / `proxy.sh` / `hy2.sh` / `ss.sh`）**：
  - 列表顶部增加通俗说明（「入口 IP ＝ 你的手机/电脑连它」「出口 IP ＝ 访问网站时显示的 IP」），每枚 IP 后直接标注醒目角色标签 **`【推荐作入口·设备连接】`** 与 **`【推荐作出口·访问网站】`** 以及中文国家/地区 + 运营商（如 `韩国 (KR) · AS9848 ...`、`中国/优化线路 (CN) · AS138415 ...`）。
  - 交互提示改为 `第 1 步｜入口 IP（设备连接）[直接回车=选 N: ...]` 与 `第 2 步｜出口 IP（访问网站）[直接回车=选 N: ...]`，新手直接连按两次回车即可选对。
- 同步更新测试期望与文档，统一版本号升级到 v2.5.3。

## v2.5.2 (2026-12-12)

- **家宽部署向导补齐层级返回（`landing.sh`）**：部署架构、双 IP 选择（入口/出口）、节点协议、隧道传输、连接方式、落地机地址与自动更新提示均支持输入 `0`（或 `q`）逐级返回上一级或主菜单，选错步骤无需 `Ctrl+C` 重来。
- **多 IP 列表自动标注归属地与 ASN/运营商（`landing.sh` / `anytls.sh` / `vless.sh` / `proxy.sh` / `hy2.sh` / `ss.sh`）**：新增 `get_ipv4_label`（查询 `ipinfo.io` 并以 `ipapi.co` 兜底，纯 awk 解析且过滤控制字符），在多 IP 菜单每枚 IPv4 后展示 `[国家 · ASN 运营商]` 与 `[当前默认出口]`，一眼区分 CN2 入口与住宅/ISP 出口；单机协议多 IP 向导同样支持 `0` 返回/取消。
- 补充 `validate_landing.sh` 与 `validate_scripts.sh` 回归测试，统一版本号升级到 v2.5.2。

## v2.5.1 (2026-12-12)

- **文档全面升级（`README.md`）**：重构顶栏 Hero 与一键锚点导航，前置快速启动命令；新增「30 秒按机器形态场景选型」表与「一机双 IP（同机优化入口 + 住宅/ISP 出口）」专章与流量路径图；整理双机家宽中转与高频排障为结构化折叠区，并将 8 张终端运行截图整合为双列预览画廊。
- 统一版本号升级到 v2.5.1。

## v2.5.0 (2026-12-12)

- **家宽 / 落地中转新增「单机双 IP」模式（`landing.sh`、`ROLE=dualip`）**：
  - 针对“主 IP 为住宅/ISP、副 IP 为 CN2/优化线路”的单机双 IP VPS，在 `[6] 家宽 / 落地中转` 内新增免隧道、免 SSH 的单机双 IP 部署模式（检测到 ≥2 个公网 IPv4 时自动默认推荐）。
  - 自动枚举本机原生公网 IPv4 与所属网卡，交互选择入口 IP（写进分享链接与 `listen`）和出口 IP（sing-box `direct` 出站与 REALITY 握手写入 `inet4_bind_address`），按源 IPv4 绑定直接命中同网卡 Linux 策略路由，绝不修改系统 `ip rule` / `ip route`。
  - 复用 `probe-in` 闭环出口验真（`verify_dualip_egress`）：实测确认出口不串流到入口 IP（防 CN2 出口触发风控），失败自动回滚；无住宅 IPv6 时对 AAAA 返回空应答防止 IPv6 泄漏。
  - `install.sh` 状态栏与 `landing.sh` 主菜单/诊断/节点展示完整支持 `单机双IP` 角色。
- **五大单机协议支持多 IP 自动入出分离（`anytls.sh` / `vless.sh` / `proxy.sh` / `hy2.sh` / `ss.sh`）**：
  - 单 IP 机器保持零打扰；仅在检测到本机 ≥2 个公网 IPv4 时提示是否启用「双 IP 入出分离」。
  - `anytls.sh` / `vless.sh` / `proxy.sh` 使用 `listen` 绑定入口 IP + `inet4_bind_address` 绑定出口源 IP，并升级 `ensure_outbound_bind` 避免刷新网卡时覆盖 `inet4_bind_address`；`hy2.sh` 使用 `listen: <入口IP>:<端口>` + `outbounds.direct.bindIPv4`（原生兼容端口跳跃）；`ss.sh` 使用 `server: <入口IP>` + `outbound_bind_addr`。
- **测试与版本同步**：在 `validate_landing.sh`、`validate_anytls.sh`、`validate_vless.sh`、`validate_proxy.sh`、`validate_hy2_network.sh`、`validate_ss_network.sh` 与 `validate_scripts.sh` 中补齐单机双 IP 与源地址绑定回归测试；统一版本号升级到 v2.5.0。

## v2.4.2 (2026-12-08)

- **上游兜底版本同步**：`anytls.sh`、`vless.sh`、`proxy.sh`、`landing.sh`、`realm.sh` 的 `SING_BOX_STABLE_FALLBACK_TAG` 从 `v1.13.14` 升级至 `v1.14.8`；`euservhy2.sh` 内置 Hysteria 兜底版本从 `app/v2.9.1` 升级至 `app/v2.14.0`。
- **安全护栏对齐**：`realm.sh` 落地机 VLESS + REALITY 模式补齐 `is_cloudflare_sni` Cloudflare/CDN 回落拦截与入站 `"max_time_difference": "1m"`，并在 `tests/validate_realm.sh` 与 `tests/validate_scripts.sh` 新增回归锁定测试。
- **文档、官网与仓库卫生**：`README.md` 与 `docs/ARCHITECTURE.md` 补全 `realm.sh` 清单；`docs/assets/diagrams/relay-landing-topology.svg` 统一为纯 LF 行尾；`docs/index.html` 复制按钮补充非 HTTPS / 剪贴板不可用时的异常兜底；`.gitignore` 新增忽略本地月报目录 `reports/`。
- 统一版本号升级到 v2.4.2。

## v2.4.1 (2026-12-07)

- 修复 `install.sh` 首页仪表盘显示位置：将「双栈 / 纯 IPv6 / 纯 IPv4」网络栈标签移至 `IPv4 | IPv6` 网络信息行末尾；协议状态板中 `EUserv` 未安装但网络支持时改为暗色空心点 `○ 可用`，不再显示亮蓝色 `● 双栈` 造成错位与视觉误导。
- 统一版本号升级到 v2.4.1。

## v2.4.0 (2026-12-07)

- **反滥用安全加固（防 Open Proxy 与高频回源）**：
  - `hy2.sh`、`euservhy2.sh` 默认伪装改为 `masquerade.type: string`（静态 404 响应，零出站回源）；保留 `proxy` 为高阶可选，并在目标命中 Cloudflare CDN 响应头时给出安全警告。
  - `vless.sh`、`landing.sh` 自定义 REALITY SNI 校验新增 Cloudflare/CDN 域名与响应头拦截；REALITY 入站补充 `"max_time_difference": "1m"`。
  - `proxy.sh` 新增可选防火墙来源 IP/CIDR 白名单配置（支持 firewalld / ufw / iptables），并强化明文代理公网暴露风险提醒。
  - `install.sh` 系统检测中心新增「安全与滥用自查」，支持一键审计监听端口、统计外部 ESTABLISHED 活跃连接 Top 10 远端 IP、扫描无认证入站/Cloudflare 回落/HY2 proxy 回源与配置文件权限。
- **架构图与静态官网**：新增多协议架构与家宽中转双模式出版级 SVG 架构图（嵌入 `README.md` 与 `docs/ARCHITECTURE.md`），新增克制专业的 GitHub Pages 静态项目官网与协议选型向导（`docs/index.html`）。
- 统一版本号升级到 v2.4.0。

## v2.3.3 (2026-11-26)

- 首页改成仪表盘：OS / Kernel / BBR / IPv4 / IPv6 对齐成三行，八个协议收成两行状态徽标。未安装用暗色空心点，避免一片红色「未安装」把正在运行的协议淹没。窄屏仍逐行展开，版本号留在系统检测里。
- 主菜单每一项在宽屏后附一行内说明，输入提示改为高亮。大字标题保持天蓝纯色。
- 统一版本号升级到 v2.3.3。

## v2.3.2 (2026-11-12)

- 移除项目信息与脚本页眉/菜单中的个人标识：作者 everettlabs、博客与测评站点；保留 GitHub 仓库与推荐社区。
- 统一版本号升级到 v2.3.2。

## v2.3.1 (2026-11-12)

- 项目信息与脚本页眉标签统一为中文：作者 / GitHub / 博客 / 测评 / 推荐社区 / 许可证；其中 nodeloc.com 明确为推荐交流社区，并非作者自有站点。
- 统一版本号升级到 v2.3.1。

## v2.3.0 (2026-11-12)

- 家宽中转新增 TCP 隧道：部署时先选传输 `[1] WireGuard（UDP，推荐）` / `[2] TCP 隧道（禁 UDP 时用）`，再选连接方向。TCP 模式用 sing-box AnyTLS 连接线路机与落地机，节点仍在线路机，出口验证 / DNS 接管 / 两阶段回滚保留；本期 TCP 仅支持 forward（落地机放行一个 TCP 端口）。旧元数据没有 `TUNNEL_TYPE` 时仍按 WireGuard。
- 新增独立一键「Realm TCP 中转」：在线路机运行，SSH 到落地机安装节点（AnyTLS / VLESS），本机只装 realm 做纯 TCP 转发；客户端连线路机地址，网站看到落地机出口。与家宽 WireGuard/TCP 隧道是另一套产品，菜单单独一项。SSH 对接与家宽中转同级：主机密钥变化先探测再确认、`accept-new` 记录指纹、不关闭校验；卸载可选同步拆落地节点。
- 回归测试：TCP 隧道元数据缺省兼容、两端 JSON、远程参数、核心下限、防火墙协议；Realm 一键菜单 / 远程动作 / SSH 约束与版本同步。
- 统一版本号升级到 v2.3.0。

## v2.2.3 (2026-11-10)

- 澄清 v2rayN 固定证书步骤：弹窗标题写「二选一」，但「证书指纹（SHA-256）【仅 Xray】」对 AnyTLS（sing-box）无效，只填指纹时「跳过证书验证」仍开着，警告不消失；关掉跳过但不贴完整证书会报 `certificate signed by unknown authority`。自签时「获取证书」也常失败。
- 节点信息改为明确：不要只填【仅 Xray】指纹栏；必须把本机证书粘贴到「完整证书（链），PEM 格式」；粘贴成功后跳过验证会自动关掉。
- 统一版本号升级到 v2.2.3。

## v2.2.2 (2026-11-10)

- 修复 v2rayN 导入 AnyTLS 自签节点（家宽中转与独立 AnyTLS）后的中间人风险。v2rayN 对这类节点提示「检测到不安全配置：AllowInsecure 已启用，但未提供证书。这可能会导致中间人攻击。」，脚本此前只说「编辑节点点『获取证书』即改为严格校验」。但「获取证书」是从网络现取服务器证书的，首次获取时连接已被劫持，固定下来的就是攻击者的证书，之后的「严格校验」反而一直信任攻击者。
- 现在节点信息给出两种方法：一是直接输出本机证书原文（只输出第一张证书、不含私钥），粘贴到 v2rayN 编辑节点的「完整证书（链），PEM 格式」，即严格校验且不再提示；二是点「获取证书」后核对「证书指纹（SHA-256）」，脚本按 v2rayN 的显示格式（大写十六进制、无冒号）给出指纹，不一致说明连接被劫持，不要保存。证书原文只在完整节点信息里打印一次，单独导出 URI 等格式时只给指纹与步骤。
- 链接本身无法消除这条提示：已对照 v2rayN 源码核实，AnyTLS 走 sing-box 内核时只有节点里存了完整 PEM 证书才会关闭 `insecure`，没有任何链接参数能填进这个字段，`pcs` 只用于 Xray 内核的 `pinnedPeerCertSha256`。Mihomo / Surfboard / Loon 导出本来就已固定证书指纹，不受影响。
- 回归测试：节点信息必须含 v2rayN 格式指纹与「不一致说明连接被劫持」，禁止再出现「点获取证书即改为严格校验」的旧说法；PEM 只含证书、不含私钥；读不到指纹时不输出核对步骤。
- 统一版本号升级到 v2.2.2。

## v2.2.1 (2026-11-09)

- 修复落地机重装系统后家宽中转部署失败。落地机重装会生成新的 SSH 主机密钥，线路机 `known_hosts` 里还是旧记录，ssh 报 `REMOTE HOST IDENTIFICATION HAS CHANGED` 并拒绝连接；脚本以前把所有 SSH 失败都报成「无法 SSH 登录落地机，请检查地址、SSH 端口、用户名与密码」，用户无从下手，只能自己去跑 ssh-keygen。
- 现在正式登录前先做一次不登录的探测（`PreferredAuthentications=none`，不提示密码、只连到主机密钥校验为止）。主机密钥变化时说明最常见的原因（落地机重装系统）和风险（没动过落地机时可能有人冒充），显示落地机现在的密钥指纹及核对命令，询问「确认落地机重装过、信任新的主机密钥？[y/N]」。输入 `y` 才删除本机记录的旧密钥（`ssh-keygen -R`，原文件备份为 `.old`；非 22 端口按 `[主机]:端口` 删除），再探测一次确认无误后继续部署；直接回车则不连接，并给出手动命令。不会自动信任新密钥——那等于关闭主机密钥校验，冒充落地机的中间人可截获 SSH 密码。
- 落地机连不上（端口不通、地址解析失败）时，直接显示 ssh 的原话并提示检查地址与 SSH 端口，不再用正式登录把同样的超时再等一遍。部署、诊断、升级、卸载四处连接落地机都走这一流程。
- 安装 SSH 客户端时一并检查 `ssh-keygen`：Alpine 上它在单独的 `openssh-keygen` 包里，现在与 `openssh-client` 一起安装。删不掉旧记录（缺少 ssh-keygen 或 known_hosts 不可写）时如实报错并给出手动命令，不再误报「删除后仍不一致」。
- 实测：本机 OpenSSH 10.3 对 github.com 用临时 known_hosts 写入错误密钥，回答 n 时不连接、旧记录保留；回答 y 时删除旧记录并记录真实新密钥，再次连接不再提示；端口不通约 2 秒即报错。解析逻辑同时用 OpenSSH 10.3 与 Debian（带 `remove with:` 提示行）两种输出格式核对。
- 回归测试：模拟 ssh / ssh-keygen 覆盖确认后删除再登录、非 22 端口、拒绝、删除后仍不一致、删不掉旧记录、连不上、密钥正常七种情况；静态检查禁止 `StrictHostKeyChecking=no|off` 与 `UserKnownHostsFile=/dev/null`。以上用变异测试逐项确认能拦住回归。

## v2.2.0 (2026-11-03)

- 家宽中转的 AnyTLS 节点与独立 AnyTLS（`anytls.sh`）要求 sing-box ≥ 1.12.10：安装 / 重新部署时，已有核心低于此版本会先提示「会话卡死问题」，再升级到最新稳定版。原因：1.12.0–1.12.9 内置 sing-anytls v0.0.8，收到对端 FIN 时在会话接收循环里阻塞回写 FIN，控制帧写入也没有超时；只要一条连接写不出去，同一条复用会话上的所有连接一起卡住，表现为网页、视频成批卡死，要等客户端重建会话。1.12.10 起（sing-anytls v0.0.11）改为本地关闭，控制帧写入 5 秒超时。VLESS 节点仍要求 1.12.0，不受影响。家宽「诊断」在 AnyTLS 线路机核心低于 1.12.10 时提示到菜单升级。
- 线路机部署时询问本机是否也每周自动更新 sing-box（默认开启，每周一 04:47，与落地机相同）。此前只有落地机可选自动更新，线路机一直停在部署时的核心版本，拿不到上游修复。cron 只在部署成功（落地机 commit）后写入，部署失败回滚时不会留下；答「否」会移除已有的线路机自动更新。升级仍走原有流程：先用新核心校验 `/etc/sing-box` 下的全部配置，重启失败自动回滚。
- 本机压测 sing-box 1.14.4（当前稳定版，开启自动更新的节点会升到它）。完整链路为客户端 → 线路机 AnyTLS → WireGuard（reverse）→ 落地机 → 直连出网，配置由 `landing.sh` 自身函数生成，客户端按导出参数（不带 uTLS 指纹）：
  - 10 并发、复用会话，300 次请求：299 次成功，平均 0.42 秒，p95 0.74 秒。唯一失败是 curl 0 毫秒退出，没有到达代理。
  - 逐个请求、会话空闲 1 秒即关闭（频繁新建会话），120 次：118 次成功，没有出现 `first record does not look like a TLS handshake`。失败的 2 次都在 3 秒整断开，原因如下：AnyTLS 客户端在复用会话上新开连接后，3 秒内收不到线路机的确认就关闭整条会话；而线路机要先经隧道解析域名、连上目标才回确认。
  - 重启落地机：25 / 25 成功，无中断。
  - 重启线路机：reverse 模式下，线路机重启后不知道落地机的地址，要等落地机下一次 WireGuard 重新握手才恢复。两次实测分别为 19 秒和 125 秒，取决于距上次握手多久；按 WireGuard 定时器，通常 2 分钟内恢复，最长约 3 分钟。这期间线路机日志每 5 秒出现一条 `no known endpoint for peer`，属正常。重启落地机、forward 模式不受影响。
- 回归测试：核心下限（1.12.9 升级、1.12.10 不重复下载、VLESS 节点不升级、低于 1.12.0 照旧升级）；线路机自动更新的默认开启、答「否」、写入 cron、移除已有任务；询问在备份之前、写入在落地机 commit 之后。

## v2.1.4 (2026-11-02)

- 独立 AnyTLS 自签证书的节点信息页（证书校验段）补充 v2rayN 说明：导入后提示「检测到不安全配置：AllowInsecure 已启用，但未提供证书」属正常——自签链接只能带 `insecure=1`，v2rayN 的链接格式里没有能传完整证书的参数（`pcs` 只对 Xray 内核生效）；编辑节点点「获取证书」即改为严格校验。域名证书模式不显示这条。家宽中转的节点信息页自 v2.1.2 起已有同样说明。
- 按真实 sing-box 1.14.3 压测确认 v2.1.3 的修复：用 `anytls.sh` 自身函数生成的服务端配置，客户端按旧链接（uTLS chrome）240 个新会话失败 4 个（全是 `first record does not look like a TLS handshake`），按新链接（不带指纹）240 / 240 成功。
- 按 AnyTLS 官方链接格式（`anytls://密码@地址:端口/?sni=…&insecure=1`）核对导出：保留 `security=tls`——规范允许第三方参数，v2rayN 只有在它为 `tls` 时才给 AnyTLS 加 TLS，去掉会连不上；`?` 前是否带 `/` 两种写法 v2rayN、Exclave 都能解析（v2rayN 自己导出不带，Exclave 带），不改；`"padding_scheme": []` 即 sing-box 官方示例写法，等同默认填充方案。
- `docs/TESTING.md` 恢复 v2.0.62 子任务里没合进来的措辞：自签时 Mihomo / Surfboard / Loon 钉住证书指纹、URI / Shadowrocket 输出兼容参数。
- 回归测试：自签节点信息页出现「获取证书」说明，域名证书模式不出现。

## v2.1.3 (2026-11-02)

- 独立安装的 AnyTLS（`anytls.sh`）同样修复客户端偶发 `failed to create session: tls: first record does not look like a TLS handshake`（个别网页、图片加载失败）：分享链接不再带 `fp=chrome`，Mihomo 配置不再带 `client-fingerprint: chrome`。原因与证据同 v2.1.2：带指纹时客户端用 uTLS 的 Chrome 指纹建立 AnyTLS 会话，本机压测约 1.6% 的新会话失败，标准 TLS 为 0；v2rayN 只在链接带 `fp` 时才启用 uTLS。
- 自签证书（`insecure=1`）与域名证书两种链接、Mihomo 的三种证书校验写法都已去掉指纹；Shadowrocket 与二维码用同一条链接，一并生效。Surfboard、Loon 配置本来就不带 uTLS 指纹，未改动。
- 服务端配置不变，无需重装；但客户端里已导入的节点不会自动更新：重新查看节点信息，删除旧节点后重新导入链接或 Mihomo 配置，或在 v2rayN 编辑节点把 Fingerprint 清空。
- VLESS REALITY 导出保留 `fp=chrome` / `client-fingerprint: chrome`：REALITY 依赖 uTLS 指纹。
- 回归测试：AnyTLS 链接与三种 Mihomo 配置改为整行断言，节点信息页不得出现 `fp=` / `client-fingerprint`；静态检查 `anytls.sh` 的链接与 Mihomo 行不得再带 uTLS 指纹（旧代码会被拦下）。

## v2.1.2 (2026-11-02)

- 修复家宽 AnyTLS 节点偶发连接失败：v2rayN 日志里出现 `failed to create session: tls: first record does not look like a TLS handshake`，表现为个别网页、图片加载不出来。原因在客户端：分享链接带 `fp=chrome`，客户端于是用 uTLS 的 Chrome 指纹建立 AnyTLS 会话，新建会话时偶发这个错误。本机用真实 sing-box 1.14.3 加字节级抓包压测：Chrome 指纹约 15 / 912 个新会话失败（约 1.6%），失败的连接上线路机一个字节都没收到也没发出；不带指纹（标准 TLS）0 / 360，firefox、edge 指纹各 0 / 120。线路机端改曲线（去掉 MLKEM）无效。
- 家宽 AnyTLS 分享链接不再带 `fp`，Mihomo 配置不再带 `client-fingerprint`（Mihomo 与 sing-box 用同一个 uTLS 分支）。v2rayN 只在链接带 `fp` 时才启用 uTLS，重新导入后即用标准 TLS；sing-box 官方文档也已将 uTLS 标为不推荐。线路机配置不变，已部署节点无需重新部署：重新查看节点信息、导入新链接即可，或在 v2rayN 编辑节点把 Fingerprint 清空。
- v2rayN 对自签证书 + `insecure=1` 会提示「检测到不安全配置：AllowInsecure 已启用，但未提供证书」。这是提示，不影响连接；它的链接格式里也没有能传完整证书的参数（`pcs` 只对 Xray 内核生效），所以无法从服务端消除。节点信息页改为说明严格校验的办法：v2rayN 编辑节点，在「固定证书」处点「获取证书」。已实测：填入线路机证书后严格校验通过（24 / 24），填别的证书时全部失败（`x509: certificate signed by unknown authority`）。
- 不改线路机 AnyTLS 入站：`"padding_scheme": []` 与不写等价（sing-box 为空时用默认填充方案），不能解决此问题，未加入。
- 回归测试：AnyTLS 链接与 Mihomo 配置不得带 uTLS 指纹（导出断言与静态检查，旧代码会被拦下），节点信息页给出 v2rayN「获取证书」说明。

## v2.1.1 (2026-10-31)

- `sb` 首页大字标题改为天蓝纯色（256 色 39 / #00afff，与菜单蓝色编号色块同色系；16 色终端用青色）。v2.1.0 的青→蓝→紫逐行渐变在终端里色带明显，显得杂乱。
- 标题字体换成只用 `█` 的纯方块字（5 行，比原来少 1 行）：原字体的阴影线（`╗ ═ ║ ╚`）在不少终端字体里画成断续的细线，字母显得碎。分隔线同步改为与标题等宽的 60 列。
- 回归测试：标题不得再用渐变或阴影线字符，5 行同色，窄屏退回单行标题，`NO_COLOR` 时标题颜色同样清空。

## v2.1.0 (2026-10-31)

- `sb` 首页改版：6 行 SING-BOX 方块大字标题，自上而下青→蓝→紫渐变；标题下一行显示版本、真实的运行 / 停止 / 未装数量和地区，替换原来写死的 `ONLINE` 和右边框错位的方框。终端不足 64 列（手机 SSH）时自动改为单行标题。
- 视觉放大：终端字号由 SSH 客户端决定，脚本无法修改；统一入口的所有菜单改为彩色色块编号、文字加粗，菜单编号与输入方式不变。
- 首页不再每次联网等待：公网 IP 与地区的探测结果缓存 30 分钟（`/root/singbox-tools/cache/netinfo`），此前每次回到主菜单都要重新探测，常等 1–3 秒。主菜单输入 `r` 立即重新探测；「系统检测」始终实时探测并刷新缓存。缓存内容校验后才显示，网络暂时不通时不写缓存。
- 兼容兜底：启动时检测终端是否把线框 / 方块字符显示成双宽（常见于中文终端），是则改用纯 ASCII 标题与分隔线；也可用 `SB_ASCII=1` / `SB_ASCII=0` 手动指定。支持 `NO_COLOR`，输出被重定向时不带颜色码，菜单退回原来的 `[n]` 文字。
- 修复 GitHub Actions 自 v2.0.63 起一直失败：`euservhy2.sh` 的 `SCRIPT_VERSION` 停在 2.0.62；v2.0.64 起的首页改版又去掉了版本校验依赖的标题行。现已同步，测试改为校验新标题行。
- 新增回归测试：菜单项必须走 `menu_item`，`get_status` 不得直接联网探测，`NO_COLOR` / `SB_ASCII` 兜底、色块编号、分隔线宽度与缓存的读写、损坏、过期、强制刷新行为。
- 版本按新规则升为 v2.1.0（用户可见的新功能）。各协议子脚本的菜单未改动。

## v2.0.69 (2026-10-30)

- 优化统一入口配色：标题使用白色、版本使用黄色、协议使用青色；环境概览、协议状态、主菜单、部署与分享、运维与安全分区标题统一使用黄色高亮。

## v2.0.68 (2026-10-30)

- 统一入口标题改为纯 ASCII 等宽框，更新为 SING-BOX PROXY SUITE，避免不同终端的 Unicode 列宽导致边框错位。

## v2.0.67 (2026-10-30)

- 完全重做统一入口顶部欢迎区，改为 SBX 网络控制台状态条、主标题与协议标签栏三层布局。

## v2.0.66 (2026-10-30)

- 重新设计统一入口标题框，加入 SBX 字符图形 Logo、双线框体和协议矩阵副标题。

## v2.0.65 (2026-10-30)

- 重新设计统一入口顶部欢迎区，改为终端仪表盘风格的项目名与协议矩阵展示。

## v2.0.64 (2026-10-30)

- 优化统一入口顶部欢迎区：项目名、版本号和协议列表分成两行，增加闪电标识，提升终端菜单的可读性。

## v2.0.63 (2026-10-30)

- 按版本递增策略同步当前版本号；本次为兼容性与排版修复，使用 PATCH 版本递增。

## v2.0.62 (2026-10-30)

- 修复 AnyTLS 的 Surfboard 导出。按 [Surfboard 官方文档](https://getsurfboard.com/docs/profile-format/proxy/external-proxy/anytls/)，只有名称、服务器、端口、密码按位置填写，其余参数写成 `key=value`；此前 `skip-cert-verify`、SNI、证书指纹和 `reuse` 全部按位置输出，Surfboard 无法正确识别。现在输出 `skip-cert-verify=…, sni=…`，自签证书再加 `server-cert-fingerprint-sha256=…`。
- 修复 AnyTLS 的 Loon 导出。按 [Loon 官方文档](https://nsloon.app/docs/Node/) 的 `名称 = AnyTLS,服务器,端口,"密码",可选参数` 格式，密码改用双引号（此前为单引号）。自签证书读到指纹时，Loon 也改为 `skip-cert-verify=false` 加 `tls-cert-sha256=…` 钉住证书，不再跳过证书校验。家宽中转的 AnyTLS 节点同步改用同一格式。
- 证书 SHA256 指纹改为 64 位小写十六进制、不带冒号。此前是 openssl 默认的冒号分隔大写格式，而 Surfboard 要求 64 个字符；Mihomo 的 `fingerprint` 两种写法都接受，节点信息里显示的指纹同步改为新格式。openssl 输出异常时不再导出半截指纹。
- 已有证书与 ACME 模式仍走系统信任链校验，Surfboard 不再附带会随证书续期变化的指纹。
- 「证书校验」提示更新为：严格模式 Mihomo / Surfboard / Loon 使用证书指纹，兼容模式（`skip-cert-verify=true`）只剩 URI / Shadowrocket。已部署节点无需重装，重新查看节点信息后导入即可。
- 回归测试：Surfboard / Loon 在自签有指纹、自签无指纹、已有证书三种情况下逐字比对输出；指纹规范化（冒号大写转小写、长度异常拒绝）；Linux 下用真实 openssl 校验导出的指纹等于证书 DER 的 SHA-256；家宽中转 Loon 导出与读不到证书时的回退。

## v2.0.61 (2026-10-30)

- 家宽 / 落地中转新增节点协议选择。一键部署在「落地机信息」之前多一步「节点协议（客户端 → 本机）」：`[1] AnyTLS（推荐）`，直接回车即选；`[2] VLESS + REALITY`，即原有方案。协议只决定客户端怎么连线路机，与「连接方式」（线路机和落地机之间由谁发起 WireGuard 连接）互不影响，可任意搭配，所以两者分成两个菜单，格式一致。
- AnyTLS 节点使用自签证书，无需域名：连接密码自动生成（只含字母和数字）；TLS SNI 从同一份大厂候选中随机，回车即用；证书放在线路机 `/etc/sing-box/landing-cert/`，有效期 10 年，与 `anytls.sh` 的证书目录分开。选「保留现有节点参数」重新部署时沿用原证书，客户端里固定的证书指纹不变；证书缺失或与私钥不匹配时才重新生成。部署失败回滚时恢复证书目录；卸载，以及改为 VLESS 重新部署成功后，删除证书目录。
- AnyTLS 节点导出：URI 带 `insecure=1`，Exclave、Shadowrocket 可直接导入。Exclave 只读取 `sni` 与 `insecure`，并拒绝 `security=reality`，所以不提供「AnyTLS + REALITY」。Mihomo 带证书指纹（`fingerprint`），严格校验；Surfboard 按其官方文档的 `key=value` 写法输出，并带 `server-cert-fingerprint-sha256`。Loon 暂无经官方文档确认的 AnyTLS 格式，提示改用 URI 或 Mihomo；Quantumult X 不支持 AnyTLS。节点信息页显示证书 SHA256，可在 Exclave 里手动固定证书。
- 两种协议共用同一套隧道与规则：DNS 接管（落地机无 IPv6 时 AAAA 回空）、隧道 MTU 1280 与 `udp_fragment`、只让节点入站与探测入口走 `wg-out`、出口验证、节点端口检测。只有节点入站不同（`anytls-in` / `vless-in`）。
- 已部署的 VLESS 节点不受影响：元数据新增 `NODE_PROTO`、`ANYTLS_PASSWORD`，没有这两项的旧部署按 VLESS 读取。VLESS 线路机生成的配置与 v2.0.60 逐字节一致。
- 配置自愈（诊断、升级 sing-box、每周自动更新时执行）改为按 `wg-out` 识别线路机配置。此前它只认 REALITY 的 `"handshake"` 字段，AnyTLS 线路机会被直接跳过。诊断对 AnyTLS 节点检查证书是否有效，不再检测 REALITY 握手目标。
- 换协议解决不了 IP 被封：线路机 IP 被封时两种协议都连不上，只能换 IP。
- 回归测试：协议菜单的默认值、`2` 和非法输入；一路回车生成 AnyTLS 参数；证书沿用、损坏后重建、部署回滚时恢复、卸载时删除；AnyTLS 线路机 JSON 与 DNS / 路由规则；旧元数据按 VLESS 读取且配置逐字一致；篡改后的密码或协议拒绝加载；AnyTLS 线路机自愈；URI / Mihomo / Surfboard 导出与读不到证书时的回退；节点信息页。以上用变异测试逐项确认能拦住回归。本机用真实 sing-box 1.14.3 跑通端到端：AnyTLS 客户端 → 线路机 → WireGuard → 落地机，覆盖网页、10MB 下载、300KB 上传，以及 TCP / UDP 明文 DNS 接管（AAAA 为空）。

## v2.0.60 (2026-10-15)

- 随机大厂 SNI 候选去掉 `www.microsoft.com` 与 `www.cloudflare.com`，只保留 Apple、Amazon、AMD、Mozilla、NVIDIA、Samsung 六个。VLESS 安装、修改配置时输入 `auto` 重选、诊断重选，家宽中转部署，以及 AnyTLS 安装时的随机默认 SNI 都用这份候选；手动输入的 SNI 不受限制，其他逻辑不变。
- 已部署节点保留原有 SNI，不会被自动更换。需要换掉时：VLESS 在「5. 修改配置」的 SNI 提示处输入 `auto`；家宽中转重新部署并选择不保留现有节点参数。
- 回归测试：候选列表不含 Microsoft / Cloudflare，`random_sni` 的每个分支都落在候选列表内（VLESS、家宽中转、AnyTLS 三处各自校验）。

## v2.0.59 (2026-10-13)

- 家宽中转不再需要客户端关闭 IPv6。线路机现在会接管客户端经节点发出的明文 DNS（`vless-in` 入站的 53 端口，TCP / UDP 都接管），统一交给落地机解析。落地机没有 IPv6 时，AAAA 查询直接返回空结果，客户端拿不到 IPv6 地址，就不会把只有 IPv4 的落地机连不出去的 IPv6 目标发进隧道。此前这正是「Telegram 能用、网页 / YouTube 打不开」的实际原因。Exclave 默认的远程 DNS 是 `tcp://1.1.1.1`，属于明文 DNS，会被接管；只有加密 DNS（DoH / DoT）或本机直连解析时，仍需在客户端关闭 IPv6。
- 实现说明：客户端发来的 IPv6 地址无法在服务端改回域名（sing-box 1.13 已删除 `sniff_override_destination`），所以从 DNS 源头处理。过滤用 DNS 规则的 `predefined` 空应答，没有用 DNS 规则的 `strategy`：后者在 sing-box 1.14 已弃用、1.16 将删除，每周自动升级核心后配置会校验失败。指定了解析服务器的查询（REALITY 握手、`resolve` 动作）不经过 DNS 规则，不受影响。落地机有 IPv6 时只接管 DNS，不过滤 AAAA。
- 已部署的线路机在「出口检测与诊断」「升级 sing-box」或每周自动更新时自动补上，无需重新对接，落地机不用改动。用官方 sing-box 1.14.3 本机端到端验证：TCP（模拟 Exclave 默认）与 UDP 两种 DNS 查询，A 记录正常、AAAA 为空；落地机有 IPv6 时 AAAA 正常返回；浏览、上传、大请求与出口验证不受影响。1.12.0 同样支持所用的规则写法。
- 回归测试：接管规则存在且排在 `resolve` 之前、AAAA 过滤只在落地机无 IPv6 时出现、禁止 DNS 规则使用已弃用的 `strategy`、v2.0.58 及以前的配置自动补齐。

## v2.0.58 (2026-10-13)

- README 家宽中转章节新增「实测可用的完整流程」：线路机为美国双栈 VPS（Debian 13），落地机为只有 IPv4 的美国家宽 VM，客户端为 Android Exclave。流程是一键部署选 `[1]`，只输入一次 SSH 密码，确认三条 ✓，只导入带二维码的 IPv4 节点；落地机没有 IPv6 时客户端关闭 IPv6（Exclave「IPv6 路由」设为禁用）。另附部署全过程截图，IP、主机名和公钥已遮盖，节点链接和二维码已裁掉。
- 更正排查顺序：「Telegram 能用、网页 / YouTube 打不开」在实测中最常见的原因是客户端开着 IPv6 而落地机只有 IPv4。线路机日志会出现 IPv6 地址的 `connection was refused`。线路机只能把域名按 IPv4 解析，客户端已经解析好的 IPv6 地址改不回来，所以需要在客户端关闭 IPv6。隧道大包被丢（MTU）排在其后。
- 首页截图更新到当前版本，新增安装协议菜单截图；`docs/TESTING.md` 补充对应的 VPS 实测项；静态测试纳入两张新截图。

## v2.0.57 (2026-10-13)

- 家宽中转连接方式由三项合并为两项，格式统一：`[1] 落地机主动连接本机（推荐）`、`[2] 本机主动连接落地机`。原来的「A 公网直达 / 云主机」和「B 真·家宽在路由器后」都是线路机拨号落地机的公网 UDP 端口，区别只在 UDP 在面板放行还是在路由器转发，现在统一为 `[2]`：可直接填已放行的端口，也可留空随机再去放行。
- 部署时由落地机（境外）实际连一次线路机的节点 TCP 端口。此前商家面板 / 安全组没放行新端口时，隧道验证照样全部通过、部署显示成功，客户端却只会超时，线路机日志里也看不到任何连接；现在会直接提示放行哪个端口（只提示，不回滚，放行后无需重新部署）。
- 双栈线路机只给 IPv4 节点出二维码，IPv6 节点改为带说明的备用链接。此前部署输出最下方是 IPv6 节点的二维码，最容易被扫；手机走 IPv6 连不上线路机时，看起来就像节点坏了。
- 落地机没有 IPv6 时，节点信息里提示客户端关闭 IPv6（如 Exclave「IPv6 路由」设为禁用），否则发往 IPv6 地址的连接会被拒绝。
- 测试：发现 `set -e` 下独立一行的 `! cmd` 否定断言不会让测试失败（bash 对 `!` 取反的命令不触发 errexit），本版新增的否定断言改用 `( ! cmd )`；存量断言另行修复。新增节点端口检测（通 / 不通 / 无法检测 / 拒绝拼接非法地址）与双栈节点输出的回归测试。

## v2.0.56 (2026-10-13)

- 家宽中转两端的 WireGuard 端点加上 `"udp_fragment": true`。sing-box 默认给隧道外层 UDP 包加 DF，超过路径 MTU 时直接丢弃；内核 WireGuard 不加 DF，由路由器分片，所以服务商教程里 MTU 1420 也能用。现在两端行为与内核 WireGuard 一致：配合 MTU 1280，常见路径不需要分片，路径 MTU 比 1324 还小时也是分片送达，而不是丢包。sing-box 1.12.0 起支持该字段；用官方 1.14.3 本机复现，配置校验和各项流量测试都照常通过。
- 已部署的线路机在「出口检测与诊断」「升级 sing-box」或每周自动更新时自动补上该字段并重启，无需重新对接；落地机在下次重新对接时更新。
- 回归测试：两端模板都必须带 `udp_fragment`，v2.0.55 的配置（MTU 1280、没有该字段）会被自动补齐。

## v2.0.55 (2026-10-13)

- 修复家宽中转部署成功、Telegram 能用，但网页与 YouTube 打不开的问题：sing-box 的 WireGuard 套接字默认带 DF（不分片），隧道 MTU 1380 时外层 UDP 包约 1420 字节，线路机到落地机的路径 MTU 稍小（家宽 VPS 隧道、移动网络、多层封装等）满尺寸包就被静默丢弃。Telegram 和延迟测试只发小包，部署时的出口探测请求也很小，所以都正常；浏览器带抗量子密钥的 TLS ClientHello 约 1.8KB、要拆成两个包，握手直接卡死。隧道 MTU 改为 1280（外层约 1324 字节，也是 IPv6 最小 MTU）。用官方 sing-box 1.14.3 本机复现：在两机之间模拟 1400 的路径 MTU，1380 时小请求与 10MB 下载正常、3KB 请求与上传超时，1280 时全部通过。
- 出口验证新增大包复测：小请求通过后，对同一探测站再发一个带 3KB 请求头的请求，仍不通即判定路径 MTU 过小并回滚，不再部署出「只有小流量能用」的节点；「出口检测与诊断」同样会检查。
- 已部署的线路机在「出口检测与诊断」「升级 sing-box」或每周自动更新时自动把隧道 MTU 改为 1280 并重启，无需重新对接：隧道内 TCP 的 MSS 取两端较小值，只改线路机就能让两个方向都改用小包（实测线路机 1280、落地机仍为 1380 时全部通过）。
- 回归测试：配置模板 MTU、旧配置 1380 自动改写、大包不通必须判失败、大包偶发丢一次不误判，以及探测请求头的生成。

## v2.0.54 (2026-10-13)

- 修复家宽中转一键部署总在「出口验证失败」后回滚、并提示放行 UDP 的问题：隧道其实已经建立，但经隧道的免 DNS 探测被改成了 `http://1.1.1.1/cdn-cgi/trace`，Cloudflare 对 http 一律 301 跳转到 https，永远取不到 `ip=`，每次部署都被判失败（v2.0.51 之后的提交引入，v2.0.52 / v2.0.53 的 forward 与 reverse 两种方向都受影响）。现改回 `https://1.1.1.1` / `https://1.0.0.1`，这两个地址的证书本就含 IP SAN，正常校验即可。用官方 sing-box 1.14.3 本机复现：reverse 隧道 3 秒内建立，旧版验证仍判失败，新版通过。
- 出口验证每轮换一个探测站（1.1.1.1、1.0.0.1、ipify、amazonaws、icanhazip），落地机所在网络屏蔽个别站点时不再误判；IP 来自字面量地址时，仍单独确认经落地机的 DNS 路径。
- 修复失败提示误导：reverse 模式下第一个探测包总比落地机的下一次握手先到，线路机日志出现一次 `no known endpoint for peer` 属正常，不再据此提示「落地机一直没有连上本机」；只有重复出现时才提示放行 UDP。隧道已建立但落地机连不上探测站时，提示在落地机自查外网。
- 部署时的验证时长提示更正为「最多约 1 分钟」。

## v2.0.53 (2026-10-12)

- 家宽中转新增并默认使用「落地机主动连接线路机」（reverse）：线路机监听一个 UDP 并自动放行本机防火墙，落地机只需出站 UDP，不再需要在落地机面板放行端口或在家里路由器做端口转发；落地机重启或家宽换 IP 后由 WireGuard 自动恢复，无需 DDNS 与看门狗。实测 sing-box 1.12.0 / 1.13.14 两个方向均可建立隧道。
- 原「线路机拨号落地机」保留为选项 2（A 云主机）/ 3（B 路由器后），线路机是 NAT 机或未确认公网 IPv4 时自动改用；旧部署元数据没有 `WG_MODE` 时按原方式读取，行为不变。
- 修复部署失败时展示的 WireGuard 报错其实是以前几次部署的旧日志（`journalctl -u` 历史尾部）：现在按本次服务的 InvocationID 取日志，过滤探测超时的 `context canceled` 噪音；日志为空时提示握手包被防火墙拦截，`no known endpoint for peer` 时提示落地机从未连上。
- 落地机确认生效时关闭被替换掉的旧 UDP 监听端口（改为 reverse 或换端口），线路机重新对接时同样关闭旧的 UDP 端口。
- 诊断：reverse 线路机检查 UDP 监听，并在本机公网 IP 变化时提示重新部署。

## v2.0.52 (2026-10-12)

- 修复家宽中转隧道永远无法握手、一键部署总在「出口验证失败」后回滚的问题：v2.0.47 / v2.0.49 给 REALITY 握手和 WireGuard 端点加了 `"detour": "direct"`，而 `direct` 出站没有任何拨号选项，sing-box（1.12 / 1.13 实测）会在拨号时报 `detour to an empty direct outbound makes no sense`，`sing-box check` 却不报错。现已去掉该字段（dial 字段不经路由，本来就是直连）。
- 已部署的线路机在诊断、手动升级或每周自动更新时会自动去掉该字段并重启，无需重新对接；此前从旧版本升级上来的线路机也会被修复。
- 新增 DDNS 看门狗：落地机填写域名时，线路机每 2 分钟重新解析，地址变化才重启 `landing-server`。sing-box 只在启动时解析一次落地机域名，此前家宽换 IP 后隧道会一直断开，直到手动重启。
- 隧道验证失败时直接展示线路机日志中的 WireGuard 报错，不再只提示检查防火墙。
- 回归测试：禁止配置模板出现 `"detour": "direct"`，覆盖旧配置迁移、看门狗生成脚本的换 IP / DNS 失败 / 改地址场景。

## v2.0.51 (2026-10-12)

- 场景 A（云主机落地）部署前先固定 WireGuard UDP 端口并要求确认面板已放行，避免「留空随机 → 面板未开 UDP → 隧道验证失败回滚」被误认为脚本 bug。

## v2.0.50 (2026-10-12)

- 家宽中转一键部署可选落地机网络：A 公网直达/云主机（UDP 可随机）、B 真·家宽在路由器后（必填已转发的 UDP 端口，任意国家家宽均可）；部署说明与 README 同步。

## v2.0.49 (2026-10-12)

- 修复家宽中转外网 TCP 通但 REALITY/延迟 `-1`：线路机 `route.final` 从 `wg-out` 改为 `direct`，仅 `vless-in` / `probe-in` 显式路由进隧道；WireGuard endpoint 增加 `detour: direct`。此前默认 final 过宽，伪装站握手仍可能走家宽失败。诊断/升级会自动改写已部署配置。

## v2.0.48 (2026-10-12)

- `install.sh` 把「家宽 / 落地中转」并入安装、节点信息、导出、二维码的协议选择列表，排在 HTTP/SOCKS 之后、EUserv 之前为 `[6]`（部分导出格式隐藏 HTTP/SOCKS 时为 `[5]`）。
- 主菜单不再单独占用部署区编号；运维项恢复为 `[5]`–`[9]`。
- 卸载中心协议顺序与安装列表一致：`[6]` 卸载家宽中转，EUserv 与批量清理为 `[7]`–`[10]`。

## v2.0.47 (2026-10-12)

- 修复家宽中转客户端连不上、但线路机出口探测仍显示成功的问题：REALITY 握手未指定 `detour`，会跟着 `route.final = wg-out` 经落地机去连伪装站。落地机往往到不了安装时在线路机上测通的 SNI。握手改为线路机直连；诊断和升级会给已部署节点补上该项。重新一键部署也会生成正确配置。

## v2.0.46 (2026-10-12)

- `install.sh` 主菜单按阅读顺序重新编号。部署与分享为 `[1]` 安装、`[2]` 节点信息、`[3]` 导出、`[4]` 二维码、`[5]` 家宽 / 落地中转；运维与安全为 `[6]` 服务管理、`[7]` 系统检测 / BBR、`[8]` 备份 / 恢复、`[9]` 更新 / 升级中心、`[10]` 卸载 / 清理中心。
- 此前家宽中转占用 `[10]`，却显示在 `[4]` 和 `[5]` 之间。服务管理、升级中心、卸载中心里的家宽入口编号不变。

## v2.0.45 (2026-10-10)

- 修复 `vless.sh` 在 Debian 默认 mawk 环境下无法从 `sing-box generate uuid` 提取 UUID 的问题（mawk 不支持 awk 区间表达式 `{36}`），改用 `grep -E`；此前会退回内核随机 UUID，测试在 mawk 下失败。
- 修复 AnyTLS / VLESS / HTTP/SOCKS 安装失败回滚时，共享 sing-box 核心正被其他协议运行导致 `cp` 报 “Text file busy”、旧核心未能恢复的问题：核心未变化时不再覆盖，变化时先复制到同目录临时文件再原子替换，失败时明确提示重新安装核心。
- 静态验证新增回归断言，禁止回退为直接覆盖运行中的核心或在 awk 中使用区间表达式。
- `tests/validate_landing.sh` 固定 init 检测结果，避免在带 systemd 的 CI runner 上触发真实 `systemctl daemon-reload`。

## v2.0.44 (2026-10-09)

- 新增 `landing.sh`「家宽 / 落地中转」节点方案：客户端经 VLESS + REALITY + Vision 连接线路机，线路机再通过 WireGuard 隧道从落地机（家宽机）出网，网站看到的是落地机 IP。
- 两端均使用 sing-box 用户态 WireGuard（`system: false`），不创建系统网卡、不开启 `ip_forward`、不写 iptables NAT、不改系统路由；线路机的 SSH、系统更新和其他协议保持直连，OpenVZ / LXC 也可使用。
- 只需在线路机操作：脚本经 SSH 登录落地机自动部署（密码由 ssh 自己读取，脚本不读取、不保存），WireGuard 私钥各自在本机生成，公钥与预共享密钥以文件方式传递。
- 落地机两阶段提交：线路机验证出口 IP 成功后才确认，任一步失败都会自动恢复两端原状；家宽换 IP 或改用 DDNS 时可在线路机直接更新落地机地址，无需再次 SSH。
- 安全默认：落地机只接受线路机隧道地址，拒绝访问私网与本机回环目标；域名经隧道交给落地机系统 DNS 解析，CDN 就近解析与出口 IP 一致；SSH 首次连接按 `accept-new` 记录主机指纹，指纹变化时拒绝连接。
- `vless.sh`、`anytls.sh`、`proxy.sh` 升级共享 sing-box 核心时一并重启 `landing-server`，失败时与其他协议一起回滚；`landing.sh` 升级时同样重启这三个协议。
- `install.sh` 主菜单新增 `[10] 家宽 / 落地中转`，并接入状态总览、服务管理、日志、备份/恢复、升级中心、卸载中心和脚本缓存刷新。
- 测试：新增 `tests/validate_landing.sh`，覆盖密钥与地址校验、带 `=` 结尾密钥的元数据回读、双端配置生成、落地机回传解析、出口验证、两阶段回滚以及共享核心保留规则；可选 `REAL_SING_BOX_BIN` 对生成配置执行 `sing-box check`。

---

## v2.0.43 (2026-09-09)

- Alpine 上的 AnyTLS、VLESS 与 HTTP/SOCKS 改用 sing-box 官方 musl 静态构建，避免普通 Linux 包在 musl 环境中因运行库不兼容而无法启动。
- 修复 UFW 状态判断包含匹配 `active`，导致 `inactive` 被误判为已启用并触发端口放行失败的问题；状态与规则检查统一使用英文 locale 和精确匹配。
- sing-box 候选核心执行失败时保留退出码与原始错误，并针对 OOM、运行库/执行权限、CPU 指令集问题给出明确提示。
- 新增 Alpine 构建选择和 UFW 启用、停用、重复放行、失败路径的回归测试。

---

## v2.0.42 (2026-09-08)

- 修复 `hy2.sh` 与 `ss.sh` 自动更新在 GitHub API 受限时长期静默失效的问题。这两个脚本的 cron 任务是安装时写死的自包含快照，其 `get_latest()` 只有 GitHub API 一条来源；API 限频（每 IP 每小时 60 次，廉价 VPS 常共享出口 IP）或被阻断时只在日志留下「跳过更新」，用户以为自动更新在正常工作。
- 与 `anytls.sh`/`vless.sh`/`proxy.sh` 不同，后三者的 cron 每次重新下载最新脚本再执行 `--upgrade-noninteractive`，主脚本的修复会自动生效；hy2/ss 的快照逻辑冻结在安装那一刻，v2.0.37 为交互路径补的镜像回退根本到不了它。
- 两份生成脚本的 `get_latest()` 补齐回退链：GitHub API → `github.com` / `kkgithub.com` / `gh-proxy.com` 重定向。
- 同时新增 `_norm_tag()` 格式校验。加入重定向兜底就必须校验格式，否则等于把 v2.0.37 修掉的脏 tag 缺陷重新引入无人值守的 cron 路径 —— `curl -w %{url_effective}` 在跳转失败时仍会输出原始请求 URL。
- 测试：新增 `tests/validate_autoupdate.sh`，从两个脚本中抽取 `AUTOUPDATE_EOF` heredoc 并验证 API 可用、限频后走镜像、脏 tag 被拒、全失败返回空值四条路径，已接入主入口；回归锁额外断言 anytls/vless/proxy 的 `--upgrade-noninteractive` 入口与其调用点必须同时存在。
- 文档：`CLAUDE.md` 补入 `--upgrade-noninteractive` 入口说明，以及「两种自动更新架构」对照表 —— hy2/ss 的 cron 是冻结快照，修升级逻辑时必须同步修改 `AUTOUPDATE_EOF` heredoc，否则改动不会生效。

---

## v2.0.41 (2026-09-08)

- 统一 `hy2.sh` 的密码校验。此前安装与改密码是两处独立的内联判断且规则不一致：安装拦截 `" \ $ ` ` 与控制字符，改密码只拦前四个，漏掉控制字符。
- 影响面：从 Windows 复制的密码常带尾随回车符（CR）。经改密码路径写入时不会被拒绝，CR 会进入 YAML 配置与分享链接（编码为 `%0D`），服务能正常启动，但客户端使用的密码与服务端不一致，连接失败且全程没有任何报错。
- 新增 `valid_hy2_password()` 单点定义，安装与改密码共用，规则取双引号 YAML、分享链接和 `awk` 替换文本三处危险字符的并集。改用 `printf` 而非 `echo` 传入，避免 `echo` 解释反斜杠转义。
- 已核对其余脚本：`ss.sh` 的 `valid_json_secret()`、`anytls.sh` 与 `proxy.sh` 的 `validate_password()` 均已在安装与修改路径共用，无同类问题；`vless.sh` 使用带校验的 UUID，不涉及。
- 审计结论（无需改动）：分享链接的 `uri_encode()` 采用严格白名单 `[a-zA-Z0-9.~_-]`，`@ : / ? #` 均会被百分号编码，密码不会破坏 URI 结构；`yaml_single_quote_escape()` 的单引号加倍处理正确。
- 测试：新增密码校验用例（四类危险字符、CR、TAB、尾随 CR，以及自动生成密码 20 次必须通过），并加入「校验必须单点定义且两处共用」的回归锁，同时覆盖 ss/anytls/proxy 三个脚本。

---

## v2.0.40 (2026-09-08)

- `install.sh` 的 `run_script` 在下载并通过非空与 `bash -n` 校验后，把脚本原子落盘为本地缓存。此前只有菜单里的「刷新缓存」会写入缓存，而远程不可达时的兜底恰恰依赖它 —— 从未手动刷新过的用户等于没有兜底。缓存写入失败不影响本次运行。
- 文档同步：`docs/ARCHITECTURE.md` 的文件树补齐 `validate_recovery.sh`、`validate_restore.sh`、`validate_hy2_network.sh`、`validate_ss_network.sh` 与 `tests/helpers/`，此前只列了四个测试文件。
- `docs/MAINTENANCE.md` 的外部依赖表补入 GitHub 镜像、公网 IP 探测站、免 DNS 端点与跨 ASN 端点，并明确「探测与版本获取必须保持多来源」的维护约束。
- `docs/TESTING.md` 增加 `validate_restore.sh` 的覆盖说明，并标注解包失败后的回滚与服务重启仍需实机验证 —— 静态测试只覆盖归档预检，不覆盖真实写 `/` 的行为。
- `CLAUDE.md` 测试章节补入 `validate_restore.sh`，断言计数由 ~198/~33 更新为 ~244/~40。
- `README.md` 能力表补充受限网络与恢复校验说明，并新增「机器类型被识别成纯 IPv6 但明明有公网 IPv4」的常见问题条目与排查命令。
- 验证：对 v2.0.35–v2.0.39 做了交叉场景验证（探测表扩容后路由兜底仍生效、脏 tag 被拒后不残留脏值、GitHub 全线不可达时版本未知→镜像下载→版本回填端到端、免 DNS 端点可用时不退化到网卡地址），并确认健康路径行为与 v2.0.34 基线逐字节一致。

---

## v2.0.39 (2026-09-07)

- 加固 `install.sh` 的配置恢复。`restore_config` 以 root 身份把归档解包到 `/`，是全项目风险最高的写入路径，此前缺少解包前校验、备份失败拦截和失败回滚。
- 新增 `validate_backup_archive()`：解包前先用 `tar -tzf` 走完整个归档。gzip 与 tar 的完整性要读到末尾才能确认，截断归档若直接解包会先写入一部分再失败 —— 实测 200 个文件的归档截断后仍会落盘 120 个，留下无人回滚的半还原状态。
- 归档成员限制在 `etc/` 前缀内，拒绝绝对路径、`..` 组件和其他顶层目录。恢复路径接受用户手输的任意路径，放行越界成员等于以 root 身份任意写文件。空归档与非 tar.gz 文件同样拒绝。
- 恢复前的安全备份失败时中止，不再 `backup_config || true` 带着无法回退的状态继续 —— 与项目其余五个脚本八处「备份失败必须中止」的既有约定对齐。
- 解包失败时自动从安全备份回滚并重启服务；回滚同样失败时保留备份并给出手动恢复路径，不谎报成功。
- 新增 `restart_restored_services()`：只重启确实已安装的服务（按 systemd unit 或 OpenRC 脚本存在判定），并如实报告启动失败。此前无条件重启全部五个服务且一律 `|| true`，未安装的会被算作失败，真正起不来的又会被宣告「恢复完成」。
- 测试：新增 `tests/validate_restore.sh`，覆盖正常归档、截断归档、非归档文件、空归档、越界成员、绝对路径与 `..` 成员七类用例，并接入 `tests/validate_scripts.sh` 主入口。
- 因重启逻辑由五条显式调用改为循环表，同步更新 `tests/validate_scripts.sh` 中对应的服务与 pidfile 配对断言（覆盖全部五个服务，强度不低于原断言）。

---

## v2.0.38 (2026-09-07)

- GitHub 全线不可达时，`hy2.sh` 的全新安装不再被版本获取失败阻断。官方永久镜像 `download.hysteria.network/app/latest/` 本身不依赖版本号，此前 `install_hy2` 在 `get_latest_version` 失败时直接返回，这条本来可用的安装路径被白白浪费 —— 而 GitHub 受限正是本项目目标用户的常见网络环境。
- 版本未知时跳过无法构造的 GitHub 下载 URL，直接走官方镜像，并在下载后从二进制自报版本回填 `LAST_VERSION` 与 `LAST_VERSION_TAG`，供元数据写入和后续升级比对使用。
- 下载物读不出合法版本号时一律判失败，不会被当成「未知版本」放行；版本已知时仍严格比对，镜像给出不同版本照样判失败。
- 升级路径行为不变：`_upgrade_hy2_locked` 在版本未知时仍然中止。版本不明时盲目替换正在工作的二进制会带来不可控的回退风险，这与全新安装的取舍不同。
- 测试：新增镜像安装回填版本、版本已知时比对不符判失败、下载物非二进制判失败三类用例，并加入「安装可降级、升级不可降级」的回归锁断言。

---

## v2.0.37 (2026-09-07)

- 修复 `hy2.sh` 与 `ss.sh` 在 GitHub API 限频时可能把整条 URL 当成版本号的缺陷。原重定向兜底用裸 `sed 's|.*/tag/||'` 提取 tag，而 `curl -w %{url_effective}` 在跳转失败时仍会输出原始请求 URL，抽不出 tag 就原样返回，非空检查无法拦截。
- 该脏 tag 会被拼进下载 URL；`hy2.sh` 还会用它比对下载到的二进制实际版本，导致官方永久镜像 `download.hysteria.network` 这条本来可用的路径被误判为版本不符，安装直接中止。
- 新增 `normalize_hy2_tag()` / `set_hy2_version_tag()` 与 `normalize_ss_tag()` / `set_ss_version_tag()`，tag 必须匹配 `vX.Y.Z`（Hysteria 另加 `app/` 前缀）才被接受，与 AnyTLS/VLESS/HTTP\/SOCKS 侧的 `normalize_version_tag()` 对齐。
- `hy2.sh`、`ss.sh` 的版本获取补齐镜像回退：GitHub API → `github.com` / `kkgithub.com` / `gh-proxy.com` 重定向 → HTML 抓取。此前只有 `github.com` 一条路径，被阻断即彻底失败，而这正是本项目目标用户的常见网络环境。
- `install.sh` 系统检测的 IPv4/IPv6 连通性判断改用多站点探测并显示实际公网地址，单一探测站被阻断不再误报「FAILED」。
- 测试：新增 tag 规范化边界、API 可用、镜像重定向回退、HTML 抓取回退、全来源失败返回非零且不残留脏值等用例，并加入格式校验与镜像回退的回归锁断言。

---

## v2.0.36 (2026-09-07)

- 强化公网 IP 探测，从源头减少 v2.0.35 兜底逻辑被触发的概率。原探测表 `api.ipify.org`、`ip.gs`、`ipv4.icanhazip.com` 三站同在 Cloudflare 之后且全部依赖 DNS 解析，并非独立信源：一次 DNS 故障或单点阻断即导致全部探测失败，机器 IP 检测随之失准。
- 探测清单改为跨 ASN 组合，并各加入一个免 DNS 的字面量地址端点（IPv4 `https://1.1.1.1/cdn-cgi/trace`、IPv6 `https://[2606:4700:4700::1111]/cdn-cgi/trace`）与 AWS `checkip.amazonaws.com`。DNS 完全不可用时仍能取到公网地址。
- 新增 `extract_probe_ip()`，同时支持纯地址响应与 Cloudflare trace 的 `key=value` 多行响应；HTML 错误页不会被当作地址，仍由 `is_valid_ipv4` / `is_valid_ipv6` 拦截。
- 新增 `get_default_public_ipv6()`，节点元数据刷新路径由单端点无回退改为多站点回退，与 IPv4 侧对齐。
- `install.sh` 主菜单顶部的 IP 状态改用同一套多站点探测，不再因单站不可达而整片显示「无」。
- `proxy.sh` 的本机 HTTP 代理自检改为遍历探测清单，避免单站故障被误报成代理不通。
- 单次请求超时从 `--max-time 6` 收紧到 5 秒，抵消站点数量增加带来的最坏耗时。
- 测试：新增 `extract_probe_ip` 响应解析、多站点回退计数、全失败返回非零、探测清单必须含免 DNS 端点与跨 ASN 站点等用例，并加入对应回归锁断言。

---

## v2.0.35 (2026-09-07)

- 修复公网 IP 探测站不可达时，双栈 VPS 被误判为「纯 IPv6」的缺陷。此前 `hy2.sh`、`ss.sh`、`anytls.sh`、`vless.sh`、`proxy.sh` 的 IPv4 判定完全依赖 `api.ipify.org` 等外部探测站，探测失败即认定本机没有 IPv4；而 IPv6 判定已经支持「本机地址 + 默认路由」兜底，两侧不对称导致有公网 IPv4 的机器只下发 IPv6 节点，IPv4 客户端全部连不上。
- 五个协议脚本新增 `has_default_ipv4_route()`、`get_native_local_ipv4()` 与 `is_private_ipv4()`：探测站全部不可达时，改用「原生网卡全局 IPv4 + 默认 IPv4 路由」确认 IPv4 可用，与 IPv6 分支对称。
- 兜底命中私网/CGNAT 地址（10/8、172.16/12、192.168/16、100.64/10）时按 NAT 处理，不写入 `PUBLIC_IP`，避免私网地址进入分享链接；机器类型提示改为「公网 IPv4 未确认，请手动指定节点地址」。
- WARP、隧道网卡持有的 IPv4 不参与兜底；无 IPv4 地址且无默认 IPv4 路由的真实纯 IPv6 机判定不变。
- 探测站不可达但按路由确认 IPv4 时输出提示，便于区分「真的没有 IPv4」与「探测站被墙」。
- `PUBLIC_IP` 为空时不再执行 NAT 比对，避免空串参与匹配造成误判。
- 测试：五个协议验证脚本新增双栈探测失败、私网 NAT、WARP 独占、纯 IPv6 四类场景与 `is_private_ipv4` 边界用例；`tests/validate_scripts.sh` 增加对应回归锁断言。
- 文档：`CLAUDE.md` 补充测试入口的实际覆盖范围、验证套件的回归锁性质、`*_LIB_ONLY` 库模式、命令行动作参数与共享 sing-box 核心协调机制；修正 `.windsurfrules` 的陈旧版本与脚本数量。

---

## v2.0.34 (2026-09-06)

- 整合远程 v2.0.32/v2.0.33 的升级锁、IPv6 校验、依赖检查、EUserv 备份保护和快捷入口清理修复，保留已有 VLESS 双 SNI 诊断及错峰自动更新。
- EUserv DNS 恢复失败保留原配置与恢复标记，不再误报成功；拒绝覆盖上次遗留备份，并在退出时重试恢复。DNS 写入失败立即尝试恢复。
- AnyTLS、VLESS、HTTP/SOCKS 网卡绑定刷新同时备份配置与元数据；写入、校验、重启、健康检查失败或中断时回滚，恢复不完整时保留备份路径。
- 核心已是最新版时，网卡绑定变更仍会重启原本运行中的服务并检查健康；停止中的服务保持停止，无变化时不重复重启。刷新失败中止升级。
- 新增 DNS 和三协议配置恢复故障注入，覆盖校验失败、备份失败、重启失败、回滚失败、中断及同版本升级。

---

## v2.0.33 (2026-09-01)

- 收紧 `is_valid_ipv6`：旧实现只检查"含冒号且全为十六进制字符"，会把 `::`、`:`、`::::`、
  `2001:db8:::1`、`1:2:3:4:5:6:7:8:9`、`12345::1` 等结构非法的值判为合法。该函数是外网
  IPv6 探测结果（`api6.ipify.org` 等）进入 `PUBLIC_IPV6` 的唯一关卡，放行后会直接写入
  分享链接与二维码。现按 `::` 只能出现一次、分组数与分组长度的完整规则校验（5 个脚本）。

---

## v2.0.32 (2026-08-28)

- HTTP/SOCKS 自动更新改为每周一 04:37，与 VLESS 的 04:27、AnyTLS 的 04:17 错开，避免共享 sing-box 升级锁互斥导致其中一方跳过整周更新。
- VLESS 诊断在握手目标不可达时改为走双 SNI 来源（大厂候选或自定义），写回前备份，校验或重启失败则回滚；未验证成功的目标不会落盘。
- 修改 VLESS 配置时先收集 REALITY 目标端口，再进行 SNI 重选/验证，避免 `auto` 探测旧端口。
- AnyTLS 与 HTTP/SOCKS 补齐死 IPv6 判定：接口有全局 IPv6 但外网不可达且无默认 IPv6 路由时按纯 IPv4 处理，避免出站拨号解析到 AAAA 后拨向死路由导致连接超时（此前仅 VLESS 有该判定）。
- VLESS 依赖校验补上 `ss`：`service_is_healthy` 硬依赖 `ss`，缺失时健康检查恒失败，会把正常的安装与升级误判为失败并触发回滚。
- 修复 mkdir 兜底升级锁的永久死锁：无 `flock` 的系统上，持有者若在写 pid 文件前被杀，锁目录会没有 pid，旧逻辑对这种目录永远拒绝回收，此后所有升级都被静默跳过；现按目录 mtime 超过 5 分钟判定陈旧后回收（5 个主脚本 + hy2/ss 自动更新脚本共 7 处）。
- 修复 EUserv 脚本 NAT64 DNS 无法恢复：`/etc/resolv.conf` 备份失败被 `|| true` 吞掉却仍覆盖 DNS，而 `restore_dns` 要求备份存在才恢复，机器会永久停留在 NAT64 DNS；现备份失败即跳过切换，原本无 resolv.conf 的情况在恢复时删除脚本创建的文件。
- 修复 EUserv 升级备份失败仍继续覆盖二进制、且回滚失败仍提示“已回滚”的问题；修改配置时同样校验备份非空，避免回滚用空文件覆盖正常配置。
- 修复 `sb` 快捷命令的临时文件泄漏：`exec` 替换进程后 EXIT trap 不再触发，改为子进程运行并透传退出码。

---

## v2.0.31 (2026-08-21)

- 将 VLESS REALITY 第二种 SNI 来源明确命名为“自定义 SNI”；`bgp.tools` 保留为可选的候选筛选辅助。
- 自定义域名仍须通过格式、TLS 1.3 和当前地址族可达性验证。

---

## v2.0.30 (2026-08-21)

- 修正 `bgp.tools` 邻居 SNI 查询链接：通过 WHOIS 解析 BGP Prefix，优先直达 Prefix 的 DNS 页面，WHOIS 不可用时回退搜索页。
- 明确 DNS 页面主要提供 PTR/反向解析，正向 FDNS 邻居域名需站点权限；用户粘贴域名仍须通过格式、TLS 1.3 和地址族可达性验证。

---

## v2.0.29 (2026-08-21)

- VLESS REALITY 安装与 `auto` 重选新增两种 SNI 来源：保留随机大厂候选，并增加 `bgp.tools` 邻居域名辅助流程。
- 邻居方案通过 WHOIS 解析 BGP Prefix 并直达 DNS 页面，失败时回退搜索页；不抓取网页，用户粘贴的域名必须通过格式、TLS 1.3 和当前地址族可达性验证。

---

## v2.0.28 (2026-08-11)

- VLESS diagnose now treats REALITY handshake targets unreachable under the active address-family strategy as critical, and can auto re-select a reachable target.
- VLESS config edit accepts `auto` to re-pick REALITY SNI; Mihomo export adds `packet-encoding: xudp` for Vision UDP.
- Strengthen VLESS dual-stack / DNS client tips; hide HTTP/SOCKS from non-URI export formats in `install.sh`.
- HTTP/SOCKS diagnose adds local HTTP proxy egress smoke check; remove obsolete `AGENTS.md` from architecture tree.

---

## v2.0.27 (2026-08-11)

- HTTP/SOCKS client export keeps only HTTP URI, SOCKS5 URI, and SOCKS5 terminal QR code; remove Mihomo single-line exports for this protocol.

---

## v2.0.26 (2026-08-11)

- Shared sing-box upgrades from AnyTLS/VLESS now also restart an active `proxy-server` peer so HTTP/SOCKS reloads the new core.
- Add `ensure_outbound_bind` refresh/heal for AnyTLS, VLESS, and HTTP/SOCKS when the native egress interface changes or `bind_interface` is missing from JSON.
- Reorder `install.sh` protocol menus so HTTP/SOCKS is `[5]` and EUserv is `[6]`.
- HTTP/SOCKS CLI accepts unsupported client export formats gracefully with a fallback message instead of failing hard.

---

## v2.0.25 (2026-08-10)

- Remove Mihomo streaming DNS snippet exports from protocol client output; keep single-line Mihomo proxy entries and server-side native egress binding.
- Leave Netflix/streaming DNS customization to the user's own client YAML configuration.

---

## v2.0.24 (2026-08-10)

- Add standalone `proxy.sh` for HTTP/SOCKS via sing-box native `mixed` inbound (HTTP + SOCKS5 on one port), with username/password auth, wrapper/service files, firewall ownership, auto-update, and shared sing-box core management alongside AnyTLS/VLESS.
- Bind direct outbound traffic to the native egress interface when detected, reducing WARP/tunnel IP leakage for residential or streaming use cases.
- Export Mihomo streaming DNS snippets (SOCKS5 / socks5h + nameserver detour) across proxy and other protocol scripts to keep client DNS on-proxy.
- Integrate HTTP/SOCKS into the unified `install.sh` menus for install, status, service, upgrade, cache refresh, and uninstall.
- Add `tests/validate_proxy.sh` and synchronize version, documentation, and static validation for seven scripts at v2.0.24.
- Fix `detect_network` returning non-zero under `set -e` when no egress interface is bound, so AnyTLS/VLESS/Proxy validation and install flows no longer abort after a successful detection.

---

## v2.0.23 (2026-07-30)

- Unify AI development tool documentation: refactor `CLAUDE.md` to support Claude Code, Cursor, GitHub Copilot, Windsurf, and other AI assistants.
- Add configuration files for Cursor (`.cursorrules`), GitHub Copilot (`.github/copilot-instructions.md`), and Windsurf (`.windsurfrules`) that reference the unified `CLAUDE.md`.
- Expand `CLAUDE.md` with current version, `sb` shortcut behavior, VLESS REALITY target selection mechanism, complete testing command list, version synchronization checklist, client export format matrix, and Git commit guidelines.
- Remove deprecated `AGENTS.md` (content merged into `CLAUDE.md`) and update all documentation references in `CONTRIBUTING.md`, `ARCHITECTURE.md`, and `MAINTENANCE.md`.
- Remove `AGENTS.md` validation check from `tests/validate_scripts.sh`.

---

## v2.0.22 (2026-07-21)

- Restore the complete last-known-good VLESS fixes that were accidentally omitted from the v2.0.21 rollback, including dead-IPv6 detection, address-family-aware REALITY resolution, bounded health polling, diagnostics, and quoted Mihomo credentials.
- Migrate installed VLESS configurations to the current schema without rotating UUIDs, REALITY keys, ports, or node addresses, and restore the previous config if validation or service recovery fails.
- Make firewall failures visible across VLESS, AnyTLS, Hysteria 2, Shadowsocks, and EUserv; require verified listeners for service health and clean up project-owned Hysteria 2 rules on rollback or uninstall.
- Verify AnyTLS/VLESS mirror downloads against SHA-256 digests from the official GitHub Release API; when no trusted digest is available, allow only the official GitHub asset URL.
- Expand regression coverage for configuration migration, delayed service startup, firewall failure propagation, rule ownership, and optional real `sing-box check` validation.

---

## v2.0.21 (2026-07-21)

- Restore `vless.sh` and its behavior tests to the proven v2.0.19 baseline after v2.0.20 connectivity regressions.
- Reorganize README around installation safety, protocol selection, client exports, operational boundaries, and task-oriented troubleshooting while preserving current commands and capabilities.

---

## v2.0.20 (2026-07-21)

- Quote VLESS UUID, REALITY public key, and short ID as YAML strings in Mihomo exports to preserve credential types and leading zeroes.
- Prioritize Microsoft, Apple, and Samsung for VLESS REALITY targets, then randomize the first fallback among Amazon, Bing, Intel, AMD, and Adobe while preserving VPS-side address-family reachability checks.
- Constrain VLESS REALITY handshake DNS resolution to the detected IPv4 or IPv6 family through sing-box 1.12+ `domain_resolver` fields, preventing dead alternate-family routes from stalling handshakes.
- Correct the VLESS external download probe direction and add local TCP retransmit/timeout, IP discard, interface error/drop, active qdisc and established-session diagnostics without adding a throughput-test dependency.
- Add opt-in standard `bbr + fq` status and enablement to the standalone VLESS toolbox, with atomic sysctl configuration and rollback when either setting fails to apply.

---

## v2.0.19 (2026-07-17)

- Generate random unused high-port defaults for VLESS, AnyTLS, Hysteria 2, and Shadowsocks while preserving explicit user and NAT mapping choices.
- Put VLESS first in protocol selection, service management, core upgrade, and uninstall menus.
- Select VLESS REALITY targets from globally reachable non-China candidates after probing HTTPS/TLS from the VPS, and remove GitHub/Bing from random SNI defaults.
- Extend VLESS diagnostics with direct CLI/service-menu access, REALITY target reachability, a bounded VPS direct-download probe, and TCP congestion-control context for slow or blocked Speedtest reports.
- Add AnyTLS certificate modes for self-signed certificates, validated existing domain certificate files, and the sing-box 1.14+ ACME Certificate Provider; trusted domain certificates now export strict client verification settings.
- Add standalone VLESS management through sing-box native VLESS inbound with TCP, REALITY, and `xtls-rprx-vision`.
- Generate and validate VLESS UUIDs, REALITY X25519 key pairs, short IDs, JSON metadata, wrappers, systemd/OpenRC services, firewall ownership, and automatic core updates.
- Export VLESS REALITY nodes for URI/Shadowrocket, Mihomo, Loon, and Quantumult X, with an explicit Surfboard compatibility notice.
- Integrate VLESS into the unified install, status, export, QR, service, upgrade, cache, and uninstall menus.
- Validate every existing `/etc/sing-box/*.json` before replacing the shared sing-box core, and preserve project ownership across AnyTLS/VLESS uninstall order with a managed marker.
- Serialize AnyTLS/VLESS core replacement with one shared lock and restart every active managed consumer, rolling back the core if either service fails to recover.
- Add `tests/validate_vless.sh` and extend static validation, architecture, testing, maintenance, contribution, and user documentation.

---

## v2.0.18 (2026-07-14)

- Make HY2, Shadowsocks, and AnyTLS configuration changes atomic and roll back configs, metadata, ports, and service state when validation or restart fails.
- Track firewall rules created by the scripts so port changes and uninstall never remove pre-existing administrator rules.
- Serialize manual and automatic core upgrades with shared locks, including stale-lock recovery on systems without `flock`.
- Check temporary and target filesystem capacity before large downloads, extraction, backup, and binary replacement operations.
- Require the configured TCP or UDP port to be listening before treating an active service as healthy, while degrading safely when `ss` is unavailable.
- Retry package-manager and binary-download failures with bounded exponential backoff and curl/wget fallback.
- Expand regression tests for atomic-write failures, rollback, firewall ownership, lock contention, low-disk conditions, missing listeners, and transient network failures.

---

## v2.0.17 (2026-07-13)

- Restore Hysteria 2, Shadowsocks, and AnyTLS files plus service active/enabled state when reinstall is interrupted by `Ctrl+C` or `TERM`.
- Skip package-manager refreshes when core dependencies already exist, reducing install time and failures caused by slow mirrors or package locks.
- Allow Hysteria 2, Shadowsocks, and generated auto-updaters to fall back between curl and wget instead of requiring one downloader.
- Prefer disk-backed `/var/tmp` for large downloads, extraction, and transactional backups to reduce tmpfs memory pressure on small VPS instances.
- Reject malformed IPv6 discovery responses and cancel only the current Shadowsocks install when the IPv4-only warning is declined.
- Make menu clearing safe in non-TTY, container, serial-console, and missing-TERM environments.
- Add regression coverage for interrupted rollback, service enablement restoration, downloader fallback, IPv6 validation, and IPv4-only cancellation.

---

## v2.0.16 (2026-07-13)

- Prevent AnyTLS, Hysteria 2, and Shadowsocks exports from using a WARP egress IPv4 as the inbound node address.
- Repair legacy metadata containing a confirmed WARP address when a native public IPv4 can be detected.
- Preserve stopped service state during HY2 and Shadowsocks core upgrades, with target-version validation before replacement.
- Add transactional reinstall rollback for HY2 and Shadowsocks binaries, configs, metadata, certificates, and service files.
- Write HY2 YAML and Shadowsocks JSON configs through same-directory temporary files before atomic replacement.

---

## v2.0.15 (2026-07-04)

- Add five README screenshot slots backed by `docs/assets/screenshots/` images.
- Make the unified export menu pass the selected output format to protocol scripts.
- Make the QR menu output QR content only instead of all client formats.
- Add per-format output modes for Hysteria2, Shadowsocks, AnyTLS, and EUserv HY2.
- Replace the broken third-party Project Views badge with stable shields.io GitHub stars and last-commit badges.

---

## v2.0.14 (2026-07-04)

- Remove automatic VPS-side rollback archive creation from install, upgrade, uninstall, config-delete, and BBR flows.
- Keep VPS configuration backup as an explicit manual action in the “备份 / 恢复” menu.
- Clarify upgrade and uninstall prompts so users create VPS config backups manually when needed.
- Keep local source rollback archives outside the repository for development/testing recovery.
- Document the optional GitHub raw `nocache` command for post-release cache troubleshooting.
- Refresh and simplify the README structure, removing outdated screenshot embeds and repeated menu details.

---

## v2.0.13 (2026-07-04)

- Add a unified launcher “系统检测 / BBR 优化” menu with manual standard `bbr + fq` enablement.
- Keep BBR opt-in only; protocol installation does not automatically modify global TCP settings.
- Remove HY2 and Shadowsocks standalone experimental BBR auto-detection and keep the mainstream stable `bbr + fq` profile.
- Include sysctl / BBR config files in the pre-change rollback archive scope.

---

## v2.0.12 (2026-07-04)

- Optimize the unified launcher homepage layout while preserving the author, GitHub, blog, review-site, and forum promotion links.
- Clarify the update/upgrade center so script-cache refresh and core-binary upgrade are shown as separate actions.
- Generate a single rollback archive with metadata before install/reinstall, config-change entry, restore, upgrade, uninstall, and full config deletion flows.
- Add confirmation, best-effort backup, and result summaries around single and batch core upgrades.
- Add confirmation, best-effort backup, and result summaries around single and batch uninstall flows.
- Keep service start/stop results visible with an explicit return prompt.

---

## v2.0.11 (2026-07-03)

- Fix unified launcher child-script exit status propagation so failures are not hidden by temporary-file cleanup.
- Remove obsolete `anytls.py`, which was not part of the shell-script project and could not be imported standalone.
- Include `tests/helpers/*.bash` in Bash syntax and CRLF validation, and normalize helper working-tree line endings to LF.
- Add static regression checks for launcher status preservation to prevent future regressions.

---

## v2.0.10 (2026-07-03)

- 新增快捷命令 `sb`，首次运行统一入口后自动写入 `/usr/local/bin/sb`，后续可直接打开主菜单。
- `sb` 默认优先拉取 GitHub `main` 最新主入口，远程失败时回退到本地缓存脚本。
- 修复部分系统 `mktemp` 不兼容带后缀模板导致加载协议脚本时报“无法创建临时文件”的问题。
- 静态验证新增快捷命令 wrapper 与临时文件创建逻辑检查。

---

## v2.0.9 (2026-07-03)

- Mihomo / Clash 单行配置中的节点名、密码、SNI 和证书指纹等字符串字段统一改为单引号输出。
- Loon 配置中的密码字段统一改为单引号输出。
- 新增 YAML 单引号转义，避免节点名、密码或 SNI 中包含 `'` 时破坏配置。
- 静态与 AnyTLS 行为验证同步新增单引号格式检查。

---

## v2.0.8 (2026-07-03)

- 优化统一入口更新菜单：`更新 install.sh 主入口` 改为 `刷新 install.sh 主入口缓存`，远程运行时不再提示无法原地更新。
- `更新 AnyTLS / sing-box core` 改为 `更新 AnyTLS 核心`，避免和已移除的 Sing-box 客户端导出混淆。
- 子脚本远程下载失败或内容无效时，会尝试使用已验证的本地缓存脚本继续执行。
- 脚本缓存刷新增加空文件和残留临时文件保护，并在批量刷新时提示失败项。
- 静态验证新增更新菜单文案防回归检查。

---

## v2.0.7 (2026-07-03)

- 修复 AnyTLS 安装时获取 sing-box 最新稳定版失败会直接中断的问题。
- AnyTLS 版本获取新增稳定版标签规范化、多源跳转解析、releases 页面解析，以及内置稳定版 `v1.13.14` 兜底。
- 自动测试新增 GitHub 版本接口不可达时的 fallback 覆盖。

---

## v2.0.6 (2026-07-03)

- 统一入口改为向子脚本传入动作参数，安装、节点信息、二维码、升级和卸载不再先落到子脚本主菜单。
- Hysteria2、Shadowsocks、AnyTLS 与 EUserv HY2 新增 `install`、`info`、`manage`、`upgrade`、`uninstall` 命令入口；不带参数时仍保留原独立菜单。
- README 与架构文档同步新的统一入口调度模型。
- 静态验证新增子脚本动作入口和统一入口动作传参检查。

---

## v2.0.5 (2026-07-03)

- 调整统一入口与四个协议脚本的客户端输出顺序：`Loon 配置` 移到 `Shadowrocket 配置` 后面。
- README 和测试说明同步新的输出顺序。
- 静态验证新增输出顺序检查，确保 Shadowrocket 始终排在 Loon 前。

---

## v2.0.4 (2026-07-03)

- 移除 Hysteria2、Shadowsocks、AnyTLS 与 EUserv HY2 的 Throne 客户端导出，避免继续输出不可用或不稳定的导入格式。
- 移除四协议 Sing-box/SFA 客户端 JSON 导出；AnyTLS 服务端仍继续使用 sing-box 原生 AnyTLS inbound，不影响安装、升级和运行。
- README 同步 v2.0.4 说明，新增项目浏览计数徽章，并更新客户端格式兼容说明。
- 静态验证新增不稳定客户端导出防回归检查。

---

## v2.0.3 (2026-07-03)

- 精简四协议 Sing-box / SFA TUN JSON：移除 `ipv4_only`、IPv6 拒绝和 `strict_route`，保留 DNS 缓存、DNS 劫持、私网直连和 UDP 443/853 拒绝规则。
- AnyTLS 的 Throne / Shadowrocket / Sing-box 输出改为兼容模式，不再自动写入 `certificate_public_key_sha256`，避免 Throne 导入时报 base64 解析错误。
- AnyTLS 客户端输出显式使用 `min_idle_session=0`，减少 GUI 客户端预热空闲连接导致的网络切换感和加载卡顿。

---

## v2.0.2 (2026-07-03)

- 修复 Sing-box JSON 内部出站 `tag`、DNS `detour`、`route.final` 使用节点展示名导致 emoji 或隐藏字符破坏 JSON 的问题，统一改为固定 ASCII tag。

---

## v2.0.1 (2026-07-03)

- 优化四协议 Sing-box JSON 客户端导出：日志级别从 debug 调整为 info，并增加 DNS 缓存，降低日志写入和重复远端解析带来的速度损耗。

---

## v2.0.0 (2026-07-02)

**升级为 Sing-box Multi-Protocol Tools**

- 统一入口升级为 `Sing-box Multi-Protocol Tools v2.0`，主菜单重构为安装、节点信息、导出、服务管理、系统检测、备份恢复、更新和卸载
- 保留顶部作者、项目、博客、测评、论坛广告区的原有文案、链接和排序
- AnyTLS、Hysteria2、Shadowsocks、EUserv HY2 节点名统一为 `国家 | 主机名 | 协议 | IP 类型`
- URI、Throne、Mihomo、Loon、Surfboard、Shadowrocket、Quantumult X、Sing-box 输出去除可复制内容前导空格
- AnyTLS 保留现有安装和运行链路，仅优化节点输出、Throne 严格/兼容模式、证书安全提示和二维码隐私提示
- Hysteria2、Shadowsocks、EUserv HY2 补充 Sing-box JSON、Loon、Surfboard 与客户端支持提示
- 按最新要求移除 Surge 输出格式
- 统一入口新增配置备份/恢复、服务状态、监听端口、最近日志和系统检测页面
- 优化统一入口和 AnyTLS 菜单头部排版，BBR 状态显示实际拥塞控制与队列算法
- 国家/地区状态改为 `DE / Germany` 这类文本格式，避免终端不支持旗帜 emoji 时显示异常
- 节点名和 Sing-box tag 增加国旗并保留国家代码，统一使用 `🇩🇪 DE | hostname | 协议 | IP 类型`
- 客户端输出顺序调整为主流格式优先，Sing-box JSON 放到最后并恢复为完整 TUN 客户端配置
- Sing-box JSON 出站 `tag` 和 `route.final` 使用节点名，内置 DNS、TUN、私网直连和 UDP 443/853 拒绝规则
- 修复 AnyTLS 的 Shadowrocket 输出，改为生成可导入的 AnyTLS URI
- 优化 AnyTLS 证书校验提示，按客户端实际输出区分严格模式和兼容模式
- AnyTLS 依赖安装改为静默检查，减少安装页面滚动和闪屏感
- 仅重整四个协议的 Sing-box JSON：恢复 UDP DNS、IPv4 DNS 策略、IPv6 拒绝规则及一致的出站 tag，其他客户端输出保持不变
- 新增四协议 Sing-box JSON 结构化测试，校验 DNS detour、TUN、路由与 AnyTLS TLS 公钥锁定字段
- 修复脚本换行清理误删行尾 `r` 导致的 `clear`、服务名、变量名、wrapper、日志与 BBR 配置截断
- AnyTLS 的代理 DNS 改用 TCP，避免 UDP DNS 经 TCP/TLS 隧道时在丢包或网络切换后长时间卡住
- 五个脚本、测试版本断言和文档同步到 v2.0.0

---

## v1.0.3 (2026-07-01)

**全新实现 AnyTLS**

- 参考已验证的 sing-box AnyTLS 入站链路，将实现迁移为纯 Shell 生成 JSON、证书与服务 wrapper
- 修复自动更新脚本递归调用自身的问题，并为 sing-box 升级增加配置校验与失败回滚
- AnyTLS 安装时随机提供常用 SNI 默认值，并补充证书、配置校验和启动阶段的故障诊断
- 修复配置函数在正常主机名下错误返回失败、导致输入 SNI 后直接退出安装的问题
- AnyTLS 节点信息统一为 HY2/SS 风格，补充 Mihomo/Clash 与 sing-box 客户端配置块
- 完整审计 AnyTLS 安装生命周期：增加重装事务回滚、下载包/可执行校验和同版本升级跳过
- 卸载仅清理 AnyTLS 专属文件并保留共享 sing-box，补充防火墙、cron 与日志清理
- 修复纯 IPv4 监听地址，修改端口后清理旧规则；工具箱新增运行诊断和自动更新移除
- 修复 sing-box 输出仅包含 outbound 片段及 mixed 端口冲突，改为 Android/SFA 可直接运行的完整 TUN 配置
- 新增 Throne AnyTLS 导入链接，并为 Throne、sing-box 与 Mihomo 输出证书公钥/指纹锁定
- 在完整删除旧实现后，从空文件重新开发 `anytls.sh`，不继承旧 AnyTLS 代码
- 使用 sing-box >= 1.12.0 原生 AnyTLS 入站，不依赖 Python 运行环境
- 支持 systemd、OpenRC 和无 init 环境，覆盖 IPv4、IPv6 与双栈监听
- 增加配置读写、节点 URI、升级回滚、自动更新、防火墙和完整卸载流程
- 新增可直接 source 的测试模式及 `tests/validate_anytls.sh` 行为测试
- 统一入口、项目文档和五个脚本版本同步至 v1.0.3

---

## v1.0.2 (2026-06-30)

**移除旧 AnyTLS 实现**

- 删除旧 `anytls.sh` 及统一入口引用
- 删除旧 AnyTLS 文档、维护说明与静态测试断言
- 为全新实现建立无遗留代码的基线

---

## v1.0.1 (2026-06-11)

**兼容性与可靠性修复**

- 修复 `install.sh` 在 Debian/RHEL 系统缺少 Bash 时使用错误包管理器参数的问题
- 启动器兼容 systemd、OpenRC 和无 init 环境的服务状态检测
- 下载二进制改为临时文件校验后原子替换，失败时保留当前可用版本
- 自动更新增加架构补全、二进制校验、服务验证和失败回滚
- 修复运行中但未启用开机启动的服务不会被自动更新器重启的问题
- 增加 Hysteria 2 / Shadowsocks 端口、带宽和密码输入校验
- Shadowsocks 与 EUserv 配置修改增加服务验证和失败回滚
- 防火墙规则改为幂等写入，并补充 IPv6 与 EUserv firewalld 支持
- 修复纯 Bash URI 编码对非 ASCII 内容的错误处理
- Python URI 编码不可用时自动回退到纯 Bash 实现
- 补充多发行版所需的 CA、iproute2 和进程工具依赖
- 调整极简系统的依赖安装顺序，将可选二维码组件与核心依赖拆分
- Bash 自举在 Debian 系列先刷新 apt 索引，提升最小化镜像成功率
- 安装自动更新时主动启用 cron/crond，并验证 `crontab` 可用
- EUserv 下载使用唯一临时文件，移除会直接改写目标二进制的远程安装脚本路径
- EUserv 增加伪装域名与 SNI 校验，并支持在修改配置时更新 SNI
- EUserv 明确校验 systemd 环境，并避免重复插入 iptables 规则
- 修正 Hysteria 2 官方 ARMv7 二进制文件名映射（`arm`）
- 新增 `tests/validate_scripts.sh` 与 GitHub Actions 静态验证
- 新增贡献指南、VPS 测试矩阵、发布流程及维护/AI 接手文档
- 修复 EUserv 卸载遗漏 BBR 配置文件的问题

---

## v1.0.0 (2026-06-11)

**首次统一发布**

### hy2.sh
- 端口跳跃 (Port Hopping) 支持，防火墙范围放行
- BBR 调优、自动更新 cron、防火墙自动放行
- QR 二维码 (qrencode)、修改带宽、服务工具子菜单
- awk 块检测修改密码/带宽，备份回滚机制
- download_hy2() 双源 fallback (GitHub + 官方镜像)

### ss.sh
- IPv6 优先检测 + WARP 虚拟网卡过滤
- 双栈 VPS 支持 IPv4/IPv6 切换
- 架构支持: amd64 / arm64 / armv7 / s390x / loongarch64
- 升级功能 (备份回滚)、BBR、自动更新、QR 二维码
- 修改配置 (端口/密码/加密)、连接测试
- Shadowsocks 2022 协议支持 (blake3-aes-256-gcm)
- Clash/Surge/Loon/Quantumult X 全客户端配置输出

### euservhy2.sh
- EUserv IPv6-only VPS 一键部署 Hysteria2
- NAT64 DNS 临时切换、多级下载 fallback
- WARP/tunnel 虚拟网卡 IPv6 过滤
- bash 自举 / CRLF guard / TTY fix
- busybox 兼容 (无 grep -oP, 无 ${var,,})

### install.sh
- 统一启动器，支持 hy2 / ss / euserv 三种脚本
- 实时状态检测 (运行中/已停止/未安装 + 版本号)

### 项目结构
- dev 版本合并，hy2dev.sh / ssdev.sh 删除
- CLAUDE.md / AGENTS.md / docs/ARCHITECTURE.md
- 脚本模板骨架 (docs/ARCHITECTURE.md)
- 完善 README 快速入口、日常管理、选型、故障排查与安全说明
- 统一开发文档中的版本策略、远程启动器行为和本地验证流程
