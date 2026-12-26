#!/bin/bash
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

SCRIPTS="install.sh hy2.sh ss.sh anytls.sh vless.sh proxy.sh landing.sh realm.sh euservhy2.sh"
HELPER_SCRIPTS="tests/helpers/validators.bash tests/helpers/generators.bash tests/validate_recovery.sh tests/validate_restore.sh tests/validate_autoupdate.sh tests/validate_landing.sh tests/validate_realm.sh"
EXPECTED_VERSION="v2.6.4"
EXPECTED_VERSION_NUMBER="${EXPECTED_VERSION#v}"
REQUIRED_DOCS="
README.md
AGENTS.md
CONTRIBUTING.md
CHANGELOG.md
docs/ARCHITECTURE.md
docs/TESTING.md
docs/RELEASE.md
docs/MAINTENANCE.md
"

for doc in $REQUIRED_DOCS; do
    if [ ! -s "$doc" ]; then
        echo "Required documentation missing or empty: $doc" >&2
        exit 1
    fi
done

for script in $SCRIPTS $HELPER_SCRIPTS; do
    bash -n "$script"

    if grep -q "$(printf '\r')" "$script"; then
        echo "CRLF detected: $script" >&2
        exit 1
    fi
done

for script in $SCRIPTS; do
    case "$script" in
        install.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "PROXY SUITE.*${EXPECTED_VERSION}" "$script"
            ;;
        hy2.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "Hysteria2 Management Script ${EXPECTED_VERSION}" "$script"
            ;;
        ss.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "Shadowsocks-Rust Management Script ${EXPECTED_VERSION}" "$script"
            ;;
        anytls.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "AnyTLS Management Script.*${EXPECTED_VERSION}" "$script"
            grep -q 'github.com/SagerNet/sing-box/releases/download' "$script"
            grep -q '"type": "anytls"' "$script"
            grep -q 'ANYTLS_LIB_ONLY' "$script"
            ;;
        vless.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "VLESS Management Script.*${EXPECTED_VERSION}" "$script"
            grep -q 'github.com/SagerNet/sing-box/releases/download' "$script"
            grep -q '"type": "vless"' "$script"
            grep -q '"flow": "xtls-rprx-vision"' "$script"
            grep -q '"reality": {' "$script"
            grep -q 'VLESS_LIB_ONLY' "$script"
            grep -q 'packet-encoding: xudp' "$script"
            ;;
        proxy.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "HTTP/SOCKS Proxy Management Script.*${EXPECTED_VERSION}" "$script"
            grep -q 'github.com/SagerNet/sing-box/releases/download' "$script"
            grep -q '"type": "mixed"' "$script"
            grep -q 'PROXY_LIB_ONLY' "$script"
            grep -q 'export_uri_http()' "$script"
            grep -q 'export_uri_socks5()' "$script"
            ! grep -q 'export_mihomo_http\|export_mihomo_socks\|Mihomo HTTP 单行' "$script"
            ;;
        landing.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "Landing Relay Management Script.*${EXPECTED_VERSION}" "$script"
            grep -q 'github.com/SagerNet/sing-box/releases/download' "$script"
            grep -q '"type": "wireguard"' "$script"
            grep -q '"type": "vless"' "$script"
            grep -q '"type": "anytls"' "$script"
            grep -q '"system": false' "$script"
            grep -q 'LANDING_LIB_ONLY' "$script"
            ;;
        realm.sh)
            grep -q "# 版本：${EXPECTED_VERSION}" "$script"
            grep -q "Realm TCP Relay Management Script.*${EXPECTED_VERSION}" "$script"
            grep -q 'zhboner/realm' "$script"
            grep -q 'REALM_LIB_ONLY' "$script"
            grep -q 'use_udp = false' "$script"
            grep -q '[[endpoints]]' "$script"
            ;;
        euservhy2.sh)
            grep -q "#  版本: ${EXPECTED_VERSION}" "$script"
            ;;
    esac

    if grep -qE 'grep -oP|head -c|\$\{[^}]+,,\}|\$\{[^}]+\^\^\}' "$script"; then
        echo "Unsupported compatibility construct found: $script" >&2
        exit 1
    fi

    # BusyBox find 不支持 GNU -quit，BusyBox mktemp 要求 XXXXXX 位于模板末尾（不能带 .sh/.tar.xz 后缀）
    if grep -qE 'find[[:space:]].*[[:space:]]-quit([[:space:]]|$)' "$script"; then
        echo "BusyBox-incompatible find -quit found: $script" >&2
        exit 1
    fi
    if grep -qE 'mktemp[[:space:]][^#]*XXXXXX\.[A-Za-z0-9]+' "$script"; then
        echo "BusyBox-incompatible mktemp suffix found: $script" >&2
        exit 1
    fi
done

for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh landing.sh; do
    tmp=$(mktemp)
    awk '
        /cat > "\$AUTO_UPDATE_SCRIPT" <<'\''AUTOUPDATE_EOF'\''/ {
            capture=1
            next
        }
        capture && /^AUTOUPDATE_EOF$/ { exit }
        capture { print }
    ' "$script" > "$tmp"

    if [ ! -s "$tmp" ]; then
        echo "Unable to extract auto-update script: $script" >&2
        rm -f "$tmp"
        exit 1
    fi

    bash -n "$tmp"
    rm -f "$tmp"
done

grep -q "SCRIPT_VERSION=\"${EXPECTED_VERSION_NUMBER}\"" euservhy2.sh
grep -q '版本: v${SCRIPT_VERSION}' euservhy2.sh
grep -q "script_version=${EXPECTED_VERSION}" install.sh
grep -q "^> 当前版本：${EXPECTED_VERSION}" README.md
grep -q "^## ${EXPECTED_VERSION} " CHANGELOG.md
grep -q 'UPGRADE_LOCK_FILE="${UPGRADE_LOCK_FILE:-/var/lock/sing-box-tools-upgrade.lock}"' anytls.sh
grep -q 'UPGRADE_LOCK_FILE="${UPGRADE_LOCK_FILE:-/var/lock/sing-box-tools-upgrade.lock}"' vless.sh
grep -q 'UPGRADE_LOCK_FILE="${UPGRADE_LOCK_FILE:-/var/lock/sing-box-tools-upgrade.lock}"' proxy.sh
! grep -q 'upgrade_core || true' anytls.sh vless.sh
grep -q '^shared_vless_service_restart()' anytls.sh
grep -q '^shared_anytls_service_restart()' vless.sh
grep -q '^shared_proxy_service_restart()' anytls.sh
grep -q '^shared_proxy_service_restart()' vless.sh
# 家宽中转与三个 sing-box 协议共用核心：任一方升级核心后都必须重启另外几方，
# 否则旧进程继续持有已被替换的二进制，失败时也无法一并回滚。
grep -q '^shared_landing_service_restart()' anytls.sh
grep -q '^shared_landing_service_restart()' vless.sh
grep -q '^shared_realm_node_service_restart()' anytls.sh
grep -q '^shared_realm_node_service_restart()' vless.sh
grep -q 'shared_service_restart realm-node /usr/local/bin/realm-node' proxy.sh
grep -q 'shared_service_restart realm-node /usr/local/bin/realm-node' landing.sh
grep -q '^valid_port()' euservhy2.sh
grep -q 'shared_landing_service_is_active && _landing_was_active=1' anytls.sh
grep -q 'shared_landing_service_is_active && _landing_was_active=1' vless.sh
grep -q 'shared_service_is_active landing-server && _landing_was_active=1' proxy.sh
grep -q 'shared_service_restart landing-server /usr/local/bin/landing-server' proxy.sh
grep -q 'UPGRADE_LOCK_FILE="${UPGRADE_LOCK_FILE:-/var/lock/sing-box-tools-upgrade.lock}"' landing.sh
grep -q 'LANDING_URL="${BASE_URL}/landing.sh"' install.sh
grep -q 'REALM_URL="${BASE_URL}/realm.sh"' install.sh
grep -q 'landing-server:start) nohup /usr/local/bin/landing-server' install.sh
grep -q '"landing-server /var/run/landing-server.pid"' install.sh
grep -q 'etc/systemd/system/landing-server.service' install.sh
grep -q 'menu_item 6 "家宽 / 落地中转（线路机 + 落地机）"' install.sh
grep -q 'menu_item 7 "Realm TCP 中转"' install.sh
grep -q 'run_script "家宽中转" "$LANDING_URL" "$_action"' install.sh
grep -q 'run_script "Realm TCP 中转" "$REALM_URL" "$_action"' install.sh
grep -q 'menu_item 6 "卸载家宽中转"' install.sh
grep -q 'menu_item 7 "卸载 Realm TCP 中转"' install.sh
grep -q '6) run_uninstall_action "家宽中转" "$LANDING_URL"' install.sh
grep -q '7) run_uninstall_action "Realm TCP 中转" "$REALM_URL"' install.sh
! grep -q 'menu_item 10 "卸载家宽中转"' install.sh
! grep -q '5) run_script "家宽中转" "$LANDING_URL" "menu"' install.sh
grep -q 'download_script_to_cache landing.sh "$LANDING_URL"' install.sh
grep -q 'download_script_to_cache realm.sh "$REALM_URL"' install.sh
grep -q '^ensure_outbound_bind()' anytls.sh
grep -q '^ensure_outbound_bind()' vless.sh
grep -q '^ensure_outbound_bind()' proxy.sh
! grep -R -q 'Keep "tag": "proxy"' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh
! grep -R -qE '"(tag|detour|final)": "\$\{(_tag|_safe_tag|safe_node)\}"' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh
! grep -R -qE '"strategy": "ipv4_only"|"strict_route": true|"ip_version": 6|tls_certificate_public_key_sha256' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh
! grep -R -q 'Path to each client configuration file' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh README.md CHANGELOG.md
! grep -R -q 'sing-box-examples/tree/main/Tun' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh README.md CHANGELOG.md
! grep -R -qE 'Throne URI|export_throne|render_throne|export_singbox|render_singbox|print_singbox_template_note' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh install.sh
! grep -R -qE 'Sing-box JSON 配置|完整 Sing-box/SFA TUN|Sing-box 输出说明|SFA / SFM / SFI' install.sh
! grep -qE 'sing-box core|进程替换运行|无法原地更新|更新 install\.sh 主入口' install.sh
grep -q '刷新 install.sh 主入口缓存' install.sh
grep -q '升级 AnyTLS 核心' install.sh
grep -q '更新 / 升级中心' install.sh
grep -q '卸载 / 清理中心' install.sh
grep -q '系统检测 / BBR 优化' install.sh
grep -q '^show_bbr_detail()' install.sh
grep -q '^enable_standard_bbr()' install.sh
grep -q '^security_audit()' install.sh
grep -q 'menu_item 4 "安全与滥用自查"' install.sh
grep -q 'is_cloudflare_sni()' vless.sh
grep -q 'is_cloudflare_sni()' landing.sh
grep -q 'is_cloudflare_sni()' realm.sh
grep -q '"max_time_difference": "1m"' vless.sh
grep -q '"max_time_difference": "1m"' landing.sh
grep -q '"max_time_difference": "1m"' realm.sh
grep -q 'is_cloudflare_domain()' hy2.sh
grep -q 'is_cloudflare_domain()' euservhy2.sh
grep -q 'MASQUERADE_MODE="string"' hy2.sh
grep -q 'validate_allow_ips()' proxy.sh
grep -q '^system_tools_menu()' install.sh
grep -q '开启标准 BBR + fq' install.sh
! grep -q 'nodeloc.com' install.sh
! grep -q 'seedloc.com' install.sh
grep -q 'vpsknow.com' install.sh
! grep -q 'everettlabs' install.sh
grep -q '^confirm_action()' install.sh
grep -q '^list_backup_archives()' install.sh
grep -q '^run_upgrade_action()' install.sh
grep -q '^run_uninstall_action()' install.sh
grep -q '^upgrade_all_cores()' install.sh
grep -q '^uninstall_all_protocols()' install.sh
! grep -q '^prepare_change_backup()' install.sh
! grep -q '^run_protocol_action()' install.sh
! grep -q 'rollback-.*\.tar\.gz' install.sh
! grep -q 'manifest-.*\.txt' install.sh
! grep -q '改动前创建回滚包' install.sh
grep -q 'VPS 配置备份完成' install.sh
grep -q '如需 VPS 配置备份，请先' install.sh
grep -q 'run_script "AnyTLS" "$ANYTLS_URL" "$_action"' install.sh
grep -q 'run_script "VLESS" "$VLESS_URL" "$_action"' install.sh
grep -q 'select_protocol_and_run "选择协议以导出 URI 分享链接" "uri"' install.sh
grep -q 'select_protocol_and_run "选择协议以导出 Mihomo / Clash 配置" "mihomo"' install.sh
grep -q 'select_protocol_and_run "选择协议以导出 Shadowrocket 配置" "shadowrocket"' install.sh
grep -q 'select_protocol_and_run "生成二维码" "qrcode"' install.sh
! grep -q '协议脚本会输出当前支持的全部格式' install.sh
grep -q 'menu_item 4 "生成二维码"' install.sh
grep -q 'menu_item 5 "服务管理"' install.sh
grep -q 'menu_item 6 "服务端拦截 / 屏蔽"' install.sh
grep -q 'menu_item 7 "系统检测 / BBR 优化"' install.sh
grep -q 'menu_item 8 "备份 / 恢复"' install.sh
grep -q 'menu_item 9 "更新 / 升级中心"' install.sh
grep -q 'menu_item 10 "卸载 / 清理中心"' install.sh
! grep -q 'menu_item 5 "生成二维码"' install.sh
grep -q 'menu_item 6 "家宽 / 落地中转（线路机 + 落地机）"' install.sh
grep -q 'menu_item 7 "Realm TCP 中转"' install.sh
grep -q 'menu_item 8 "EUserv IPv6-only HY2"' install.sh
grep -q 'etc/sysctl.d/99-singbox-tools-bbr.conf' install.sh
! grep -R -qE 'bbr3|tcp_bbr3' install.sh hy2.sh ss.sh README.md CHANGELOG.md
grep -q 'net.ipv4.tcp_congestion_control = bbr' install.sh
grep -q 'net.ipv4.tcp_congestion_control = ${_cc}' hy2.sh
grep -q 'net.ipv4.tcp_congestion_control = ${_cc}' ss.sh
! grep -q 'net.ipv4.tcp_fastopen = 3' hy2.sh
! grep -q 'net.ipv4.tcp_fastopen = 3' ss.sh
grep -q '\[ -s "\$_dest.tmp" \]' install.sh
grep -q '全部脚本缓存刷新完成' install.sh
grep -q '^SHORTCUT_BIN="/usr/local/bin/px"' install.sh
grep -q '^SHORTCUT_ALIAS_BIN="/usr/local/bin/sb"' install.sh
grep -q 'ln -sf "$SHORTCUT_BIN" "$SHORTCUT_ALIAS_BIN"' install.sh
grep -q '^make_temp_file()' install.sh
grep -q '^install_shortcut_command()' install.sh
grep -q '_tmp=$(make_temp_file)' install.sh
grep -q 'install_shortcut_command || true' install.sh
grep -q '快捷命令: .*sb' install.sh
! grep -R -qE 'systemctl (start|restart|is-active --quiet) (hysteria|shadowsocks|anytls|vless|proxy)-serve$|--no-page$|write_wrappe$' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh
! grep -R -qE '(^|[[:space:]])clea$|show_banne$|_numbe$|_manual_add$|_new_ve$|_url_mirro$|_uptime_st$|_tmp_di$|tcp_congestion_control = bb$' hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh euservhy2.sh; do
    grep -q "printf '%s %s | %s | %s | %s'" "$script"
    grep -q '^get_country_flag()' "$script"
    grep -q '^yaml_single_quote_escape()' "$script"
    grep -q '^should_show_output()' "$script"
done

grep -q "name: '\${_safe_node}'" hy2.sh
grep -q "password: '\${_pass}'" hy2.sh
grep -q "Hysteria2, %s, %s, '%s'" hy2.sh
grep -q "name: '\${_safe_node}'" ss.sh
grep -q "password: '\${_pass}'" ss.sh
grep -q "Shadowsocks, %s, %s, %s, '%s'" ss.sh
grep -q "name: '\${_safe_node}'" anytls.sh
grep -q "fingerprint: '\${_fingerprint}'" anytls.sh
grep -q 'AnyTLS,%s,%s,"%s"' anytls.sh
# 独立 AnyTLS 导出同样不带 uTLS 指纹（原因同家宽 landing.sh）：fp=chrome / client-fingerprint: chrome 让客户端
# （v2rayN 等 sing-box 内核）新建会话偶发 “tls: first record does not look like a TLS handshake”（v2.1.2 及以前）。
( ! grep -qE "anytls://[^']*fp=" anytls.sh )
( ! grep -qE "type: anytls[^\"]*client-fingerprint" anytls.sh )
grep -q "name: '\${safe_node}'" euservhy2.sh
grep -q "password: '\${safe_password}'" euservhy2.sh
grep -q "Hysteria2, \${ipv6_raw}, \${port}, '\${password}'" euservhy2.sh

for script in install.sh hy2.sh ss.sh anytls.sh vless.sh euservhy2.sh; do
    _shadow_line=$(grep -n 'Shadowrocket 配置' "$script" | head -1 | cut -d: -f1)
    _loon_line=$(grep -n 'Loon 配置' "$script" | head -1 | cut -d: -f1)
    if [ -z "$_shadow_line" ] || [ -z "$_loon_line" ] || [ "$_shadow_line" -ge "$_loon_line" ]; then
        echo "Loon must appear after Shadowrocket in $script" >&2
        exit 1
    fi
done

grep -q '^run_local_script()' install.sh
grep -q 'run_local_script "$_tmp" "$_action"' install.sh
grep -q '_status=\$?' install.sh
grep -q 'return "\$_status"' install.sh
grep -q '使用本地缓存脚本' install.sh
grep -q 'select_protocol_and_run "安装 / 重装协议" "install"' install.sh
grep -q 'select_protocol_and_run "查看节点信息" "info"' install.sh
grep -q 'select_protocol_and_run "生成二维码" "qrcode"' install.sh
grep -q 'run_script "AnyTLS" "$ANYTLS_URL" "upgrade"' install.sh
grep -q 'run_script "AnyTLS" "$ANYTLS_URL" "uninstall"' install.sh
grep -q 'run_script "VLESS" "$VLESS_URL" "upgrade"' install.sh
grep -q 'run_script "VLESS" "$VLESS_URL" "uninstall"' install.sh
grep -q 'menu_item 1 "VLESS + REALITY + Vision"' install.sh
grep -q '1) run_script "VLESS" "$VLESS_URL" "\$_action"' install.sh
grep -q 'menu_item 1 "VLESS 服务管理"' install.sh
grep -q '1) protocol_service_menu "VLESS"' install.sh
grep -q 'menu_item 2 "升级 VLESS 核心"' install.sh
grep -q '2) run_upgrade_action "VLESS" "$VLESS_URL"' install.sh
grep -q 'menu_item 1 "卸载 VLESS"' install.sh
grep -q '1) run_uninstall_action "VLESS" "$VLESS_URL"' install.sh
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh; do
    grep -q '^generate_random_port()' "$script"
done
! grep -qE '默认 (18888|28888|38888|48888)' hy2.sh ss.sh anytls.sh vless.sh proxy.sh
grep -q '17 4 \* \* 1 \$AUTO_UPDATE_SCRIPT' anytls.sh
grep -q '27 4 \* \* 1 \$AUTO_UPDATE_SCRIPT' vless.sh
grep -q '37 4 \* \* 1 \$AUTO_UPDATE_SCRIPT' proxy.sh
grep -q '47 4 \* \* 1 \$AUTO_UPDATE_SCRIPT' landing.sh
# 隧道传输与连接方式都是 [1]/[2] 菜单，不合并成带 [3] 的长列表；TCP 隧道单独一项且本期仅 forward。
grep -q '\[1\] WireGuard（UDP，推荐）' landing.sh
grep -q '\[2\] TCP 隧道（禁 UDP 时用）' landing.sh
grep -q '\[1\] 落地机主动连接本机（推荐）' landing.sh
grep -q '\[2\] 本机主动连接落地机：' landing.sh
grep -q '请输入 1 或 2' landing.sh
grep -q 'TCP 隧道本期不支持' landing.sh
grep -q 'TUNNEL_TYPE' landing.sh
grep -q 'landing-tunnel-cert' landing.sh
grep -q '"tag": "tunnel-out"' landing.sh
# 单机双 IP（同机优化入口 + 住宅/ISP 出口，源地址绑定免隧道）回归锁
grep -q '^write_dualip_config()' landing.sh
grep -q '^verify_dualip_egress()' landing.sh
grep -q '"tag": "egress-out"' landing.sh
grep -q '单机双IP' install.sh
for script in anytls.sh vless.sh proxy.sh hy2.sh ss.sh; do
    grep -q '^prompt_dualip_split()' "$script"
    grep -q '^list_local_public_ipv4s()' "$script"
    grep -q '^get_ipv4_label()' "$script"
done
grep -q '^get_ipv4_label()' landing.sh
grep -q '\[0\] 返回上一级' landing.sh
grep -q '\[0\] 返回主菜单' landing.sh
grep -qF '\"inet4_bind_address\": \"${EGRESS_IP}\"' anytls.sh
grep -qF '\"inet4_bind_address\": \"${EGRESS_IP}\"' vless.sh
grep -qF '\"inet4_bind_address\": \"${EGRESS_IP}\"' proxy.sh
grep -q 'bindIPv4: ${EGRESS_IP}' hy2.sh
grep -q 'outbound_bind_addr' ss.sh
# set -e 不会因为 `! cmd` 失败而退出，否定断言必须包进子 shell：( ! cmd )。
( ! grep -qE 'A：公网直达|B：真·家宽|场景 [AB]|\[3\] ' landing.sh )
grep -q '已放行 UDP' landing.sh
grep -q '已放行 TCP' landing.sh
grep -q '看起来像脚本 bug' landing.sh
# 面板 / 安全组没放行节点 TCP 端口时，隧道验证全过、部署“成功”，客户端却只会超时：部署时由落地机（境外）实测一次。
grep -q '^check_node_port_from_exit()' landing.sh
grep -q 'check_node_port_from_exit || _port_warn=1' landing.sh
grep -q '^ensure_reality_handshake_direct()' landing.sh
# 线路机配置模板禁止 "detour": "direct"：direct 出站为空时 sing-box 拨号报
# “detour to an empty direct outbound makes no sense”，WG 隧道与 REALITY 握手永远失败（v2.0.47–v2.0.51）。
! grep -qE '^[[:space:]]+"detour": "direct"' landing.sh
grep -q 'grep -q '\''"detour": "direct"'\'' "$LANDING_CONFIG" && _need=1' landing.sh
grep -q '"action": "route", "outbound": "${_route_outbound}"' landing.sh
grep -q '"final": "direct"' landing.sh
grep -q 'grep -q '\''"final": "wg-out"'\'' "$LANDING_CONFIG"' landing.sh
grep -q '_route_outbound="wg-out"' landing.sh
grep -q '_route_outbound="tunnel-out"' landing.sh
# 隧道出口探测禁止用 http://1.1.1.1：Cloudflare 对 http 一律 301 跳转 https，永远拿不到 ip=，
# 隧道明明已通也被判“握手失败”并回滚（v2.0.52–v2.0.53）。1.1.1.1 证书含 IP SAN，https 可正常校验。
! grep -qE 'http://1\.(1\.1\.1|0\.0\.1)' landing.sh
grep -q 'TUNNEL_IP_PROBE_URLS="${TUNNEL_IP_PROBE_URLS:-https://1.1.1.1/cdn-cgi/trace' landing.sh
# WireGuard 套接字带 DF：隧道 MTU 1380 时外层包约 1420 字节，路径 MTU 偏小即被静默丢弃。
# Telegram 与部署时的小请求探测都正常，浏览器跨两个包的 ClientHello 却卡死，网页 / YouTube 打不开（v2.0.44–v2.0.54）。
( ! grep -qx 'WG_MTU=1380' landing.sh )
grep -qx 'WG_MTU=1280' landing.sh
grep -qF 'probe_via_tunnel "$_ok_url" "$TUNNEL_PAD_BYTES"' landing.sh
grep -qF 'grep -q "\"mtu\": ${WG_MTU}," "$LANDING_CONFIG" || _need=1' landing.sh
# 两端端点都要 "udp_fragment": true 去掉 DF（与内核 WireGuard 一致）：路径 MTU 比 1280 隧道的外层包还小时分片送达，而不是丢弃。
[ "$(grep -c '^      "udp_fragment": true,$' landing.sh)" = "2" ]
grep -qF "grep -q '\"udp_fragment\": true' \"\$LANDING_CONFIG\" || _need=1" landing.sh
( ! grep -q '"udp_fragment": false' landing.sh )
# 客户端开着 IPv6、落地机只有 IPv4 时，IPv6 目标会被落地机拒绝（Telegram 能用、网页打不开）。
# 线路机接管客户端明文 DNS 并对 AAAA 回空，客户端无需关 IPv6；DNS 规则不得用已弃用的 strategy（1.16 删除）。
grep -qF '{ "inbound": ["${_node_tag}"], "port": 53, "action": "hijack-dns" },' landing.sh
grep -qF '{ "inbound": ["%s"], "query_type": ["AAAA"], "action": "predefined" },' landing.sh
grep -qF "grep -q '\"port\": 53, \"action\": \"hijack-dns\"' \"\$LANDING_CONFIG\" || _need=1" landing.sh
( ! grep -qE '"action": "route", "server": "[a-z-]+", "strategy"' landing.sh )
# 家宽中转可选 AnyTLS（默认）或 VLESS REALITY：协议是客户端 → 线路机这一段，与连接方式（WireGuard 方向）
# 互不影响，单独一个菜单，格式与连接方式菜单一致。DNS 接管、隧道与路由规则按入站 tag 引用，两种协议共用。
grep -qF -- '--- 节点协议（客户端 → 本机）---' landing.sh
grep -q '\[1\] AnyTLS（推荐）：' landing.sh
grep -q '\[2\] VLESS + REALITY：' landing.sh
grep -qF '节点协议 [默认 1]' landing.sh
grep -q '"tag": "anytls-in"' landing.sh
# 路由出站按 TUNNEL_TYPE 用 ${_route_outbound}（wg-out / tunnel-out），禁止写死 vless-in。
grep -qF '{ "inbound": ["${_node_tag}", "probe-in"], "action": "route", "outbound": "${_route_outbound}" }' landing.sh
( ! grep -qF '"inbound": ["vless-in"' landing.sh )
# 家宽 AnyTLS 导出不带 uTLS 指纹：fp=chrome / client-fingerprint: chrome 让客户端（v2rayN 等 sing-box 内核）
# 新建会话偶发 “tls: first record does not look like a TLS handshake”，本机压测约 1.6%，标准 TLS 为 0（v2.1.1 及以前）。
( ! grep -qE "anytls://[^']*fp=" landing.sh )
( ! grep -qE "type: anytls[^\"]*client-fingerprint" landing.sh )
# 自愈不能只认 REALITY 的 "handshake" 字段，否则 AnyTLS 线路机在诊断 / 自动更新时永远不会被修复；
# TCP 隧道线路机看 tunnel-out，WireGuard 看 wg-out。
( ! grep -qF "grep -q '\"handshake\"' \"\$LANDING_CONFIG\" || return 0" landing.sh )
grep -qF 'grep -q '\''"tag": "tunnel-out"'\'' "$LANDING_CONFIG"' landing.sh
grep -qF 'grep -q '\''"tag": "wg-out"'\'' "$LANDING_CONFIG"' landing.sh
grep -qF 'grep -q '\''"final": "tunnel-out"'\'' "$LANDING_CONFIG" && _need=1' landing.sh
# AnyTLS 自签证书目录随部署失败回滚恢复、随卸载删除（卸载时留下它，共享 sing-box 核心也删不掉），
# 改为 VLESS 重新部署成功后也删除。
grep -qF 'cp -a "$LANDING_CERT_DIR" "$INSTALL_BACKUP_DIR/cert"' landing.sh
grep -qF 'rm -rf "$LANDING_META" "$LANDING_PENDING_DIR" "$LANDING_CERT_DIR"' landing.sh
grep -qF '[ "$NODE_PROTO" = "anytls" ] || rm -rf "$LANDING_CERT_DIR"' landing.sh
# AnyTLS 最低核心 1.12.10：之前内置的 sing-anytls v0.0.8 在会话接收循环里阻塞回写 FIN、控制帧写入没有超时，
# 一条连接写阻塞就让整条复用会话一起卡住；家宽线路机与独立 AnyTLS 都要把低于下限的核心升级。
grep -qx 'ANYTLS_MIN_SING_BOX="1.12.10"' landing.sh
grep -qx 'ANYTLS_MIN_SING_BOX="1.12.10"' anytls.sh
grep -qF 'version_at_least "${_installed_version:-0.0.0}" "$ANYTLS_MIN_SING_BOX"' anytls.sh
# 线路机自身的每周自动更新在部署前询问、部署成功后才写入 cron（失败回滚时不留下半套配置）。
grep -q '^prompt_relay_auto_update()' landing.sh
grep -q '^apply_relay_auto_update()' landing.sh
! grep -q '27 4 \* \* 1 \$AUTO_UPDATE_SCRIPT' proxy.sh
grep -q '每周一 04:37' proxy.sh
grep -q '是否重选 REALITY 目标并写回配置' vless.sh
grep -q 'choose_reality_target "$HANDSHAKE_PORT"' vless.sh
! grep -q 'select_reality_target "$HANDSHAKE_PORT"' vless.sh
awk '
    /REALITY 目标端口/ { port_seen=1 }
    /REALITY 目标域名\/SNI/ {
        if (!port_seen) {
            print "VLESS SNI prompt appears before handshake port" > "/dev/stderr"
            exit 1
        }
        port_seen=0
    }
' vless.sh
# service_is_healthy 硬依赖 ss：缺 ss 时健康检查恒失败，会把正常安装/升级误判为失败并回滚。
# 因此五个脚本的两处依赖列表都必须把 ss 列为致命缺失项。
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh; do
    grep -q 'command -v ss >/dev/null 2>&1 || return 1' "$script"
    [ "$(grep -c 'for _cmd in .* ss; do' "$script")" -eq 2 ]
done
# hy2/ss 的自动更新是安装时写死的自包含快照，不像 anytls/vless/proxy 那样
# 每次下载最新脚本 —— 主脚本的修复到不了它。因此快照自身必须带镜像回退，
# 否则 GitHub API 限频或被阻断时自动更新会长期静默跳过，而用户以为它在工作。
for script in hy2.sh ss.sh; do
    _au=$(mktemp)
    awk '/cat > "\$AUTO_UPDATE_SCRIPT" <<'\''AUTOUPDATE_EOF'\''/{c=1;next} c&&/^AUTOUPDATE_EOF$/{exit} c' "$script" > "$_au"
    grep -q '^_norm_tag()' "$_au"
    grep -q 'kkgithub.com' "$_au"
    grep -q 'gh-proxy.com' "$_au"
    grep -q 'url_effective' "$_au"
    # 加了重定向兜底就必须同时校验格式，否则等于把脏 tag 缺陷带进 cron 路径。
    grep -q "grep -qE '\^v\[0-9\]" "$_au"
    rm -f "$_au"
done
# anytls/vless/proxy 走委托模式，其入口参数是自动更新的命脉，不可删改。
for script in anytls.sh vless.sh proxy.sh landing.sh; do
    grep -q 'bash "\$TMP_SCRIPT" --upgrade-noninteractive' "$script"
    grep -q 'if \[ "\${1:-}" = "--upgrade-noninteractive" \]; then' "$script"
done

# 密码校验必须单点定义，安装与修改共用。此前 hy2 两处内联判断规则不一致：
# 安装拦控制字符、改密码不拦，粘贴带 \r 的密码会被静默写进配置和分享链接。
grep -q '^valid_hy2_password()' hy2.sh
[ "$(grep -c 'valid_hy2_password "' hy2.sh)" -eq 2 ]
! grep -q 'echo "\$NEW_PASS" | grep -qE' hy2.sh
! grep -q 'echo "\$PASSWORD" | grep -qE' hy2.sh
# ss 走 JSON，anytls/proxy 走各自的 validate_password，同样必须两处以上共用。
[ "$(grep -c 'valid_json_secret "' ss.sh)" -ge 2 ]
[ "$(grep -c 'validate_password "' anytls.sh)" -ge 2 ]
[ "$(grep -c 'validate_password "' proxy.sh)" -ge 2 ]

# restore_config 以 root 身份把归档解到 /，是全项目风险最高的写入路径。
# 解包前必须完成完整性与成员校验：gzip/tar 的完整性要读到末尾才能确认，
# 截断归档直接解包会写入一半再失败，留下无人回滚的半还原状态。
grep -q '^validate_backup_archive()' install.sh
grep -q '^RESTORE_ALLOWED_PREFIX=' install.sh
grep -q 'validate_backup_archive "\$_file" || return 1' install.sh
# 与项目其他改动路径一致：备份失败必须中止，不能带着无法回退的状态继续。
! grep -q '^    backup_config || true$' install.sh
grep -q '无法备份当前配置，已取消恢复' install.sh
# 解包失败必须回滚，回滚失败不得谎报成功。
grep -q '正在回滚到恢复前状态' install.sh
grep -q '回滚失败：请手动解包' install.sh
# 只重启确实已安装的服务，并如实报告失败，不再无条件宣告恢复成功。
grep -q '^restart_restored_services()' install.sh
! grep -q 'echo -e "\${GREEN}\[OK\] 恢复完成，已尝试重启相关服务\${PLAIN}"' install.sh

# GitHub 全线不可达时，官方永久镜像 download.hysteria.network 不依赖版本号，
# 全新安装不应被版本获取失败阻断；但升级路径必须保持中止，
# 版本未知时盲目替换正在工作的二进制会带来不可控回退风险。
grep -q 'echo -e "\${YELLOW}\[WARN\] 无法确定最新版本，将尝试官方永久镜像安装\${PLAIN}"' hy2.sh
grep -q 'if \[ -n "\$LAST_VERSION_TAG" \] && download_file "\$_url_github" "\$_tmp_bin"; then' hy2.sh
grep -q 'if \[ -n "\$LAST_VERSION" \] && \[ "\$_downloaded_version" != "\$LAST_VERSION" \]; then' hy2.sh
grep -q '无法从下载的二进制读取版本号' hy2.sh
# 升级仍须在版本未知时中止。
sed -n '/^_upgrade_hy2_locked() {/,/^}$/p' hy2.sh | grep -q '^    get_latest_version || return$'
! sed -n '/^install_hy2() {/,/^}$/p' hy2.sh | grep -q '^    get_latest_version || return$'

# 版本 tag 必须经过格式校验后才能进入下载 URL。重定向兜底失败时 curl 会输出
# 原始请求 URL，裸 sed 抽不出 tag 就把整条 URL 当版本号，非空检查拦不住；
# hy2 还会用它比对二进制实际版本，导致官方永久镜像这条可用路径被误判中止。
grep -q '^normalize_hy2_tag()' hy2.sh
grep -q '^set_hy2_version_tag()' hy2.sh
grep -q '^normalize_ss_tag()' ss.sh
grep -q '^set_ss_version_tag()' ss.sh
! grep -q 'sed .s|\.\*/tag/||.' hy2.sh
! grep -q 'sed .s|\.\*/tag/||.' ss.sh
# github.com 不可达是本项目目标用户的常见场景，五个脚本都必须有镜像回退。
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh landing.sh; do
    grep -q 'kkgithub.com' "$script"
    grep -q 'gh-proxy.com' "$script"
done

# 公网 IP 探测站不能全部依赖 DNS，也不能全部落在同一个 CDN 之后：
# 旧表的 ipify / ip.gs / icanhazip 同在 Cloudflare 且都要解析域名，
# 一次 DNS 故障或单点阻断就会让全部探测一起失败。
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh install.sh; do
    grep -q '^extract_probe_ip()' "$script"
    grep -q 'https://1.1.1.1/cdn-cgi/trace' "$script"
    grep -q 'https://\[2606:4700:4700::1111\]/cdn-cgi/trace' "$script"
    grep -q 'checkip.amazonaws.com' "$script"
    ! grep -q 'for _url in "https://api.ipify.org" "https://ip.gs"' "$script"
done
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh; do
    grep -q '^get_default_public_ipv6()' "$script"
    grep -q 'for _url in \$IPV4_PROBE_URLS; do' "$script"
    grep -q 'for _url in \$IPV6_PROBE_URLS; do' "$script"
    # 单端点无回退的探测会重新引入同一类故障。
    ! grep -q 'curl -s6 --max-time 6 https://api6.ipify.org' "$script"
done
grep -q '^probe_public_ip()' install.sh
! grep -q 'curl -4 -s --max-time 3 ip.sb' install.sh

# 公网 IP 探测站不可达时，不得直接判定“本机没有 IPv4”。五个协议脚本都必须保留
# “本机原生全局 IPv4 + 默认 IPv4 路由”兜底，否则双栈机被误判为纯 IPv6，
# 节点只下发 IPv6 地址，IPv4 客户端全部连不上。
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh; do
    grep -q '^is_private_ipv4()' "$script"
    grep -q '^has_default_ipv4_route()' "$script"
    grep -q '^get_native_local_ipv4()' "$script"
    grep -q 'if is_valid_ipv4 "\$_local_ipv4" && has_default_ipv4_route; then' "$script"
    grep -q 'IPV4_UNVERIFIED=1' "$script"
    # 私网地址只能证明有 IPv4 出网，落进 PUBLIC_IP 会直接写入分享链接。
    grep -q 'if is_private_ipv4 "\$_local_ipv4"; then' "$script"
    # PUBLIC_IP 为空时不得再做 NAT 比对，否则空串会误判 NAT 状态。
    grep -q 'if \[ "\$HAS_IPV4" = "1" \] && \[ -n "\$PUBLIC_IP" \] && command -v ip >/dev/null 2>&1; then' "$script"
    grep -q 'NAT 机器\${PLAIN}（公网 IPv4 未确认，请手动指定节点地址）' "$script"
done

# 死 IPv6（接口有全局地址但无默认路由且外网不可达）必须按纯 IPv4 处理，
# 否则出站/握手拨号解析到 AAAA 后拨向死路由，连接全部超时。
for script in anytls.sh vless.sh proxy.sh; do
    grep -q '^has_default_ipv6_route()' "$script"
    grep -q 'if \[ -n "\$_real_ipv6" \] && { \[ "\$_ipv6_reachable" = "1" \] || has_default_ipv6_route; }; then' "$script"
    ! grep -q 'if is_valid_ipv6 "\$_ip"; then PUBLIC_IPV6="\$_ip"; HAS_IPV6=1; break; fi' "$script"
done
# mkdir 兜底锁（无 flock 的系统）：持有者若在写 pid 前被杀，锁目录会没有 pid 文件。
# 旧逻辑对这种目录永远拒绝回收，升级会被静默跳过；必须按目录 mtime 判定陈旧后回收。
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh; do
    grep -q 'maxdepth 0 -mmin -5' "$script"
    ! grep -q '\[ -n "$_owner" \] && ! kill -0 "$_owner" 2>/dev/null || return 1' "$script"
done
# 回滚时共享核心可能正被其他协议运行，直接 cp 覆盖会因 Text file busy 失败而留下新核心；
# 必须先复制到同目录临时文件再原子 mv。mawk 不支持 awk 区间表达式 {36}，UUID 提取必须用 grep -E。
for script in anytls.sh vless.sh proxy.sh landing.sh; do
    ! grep -q 'cp -a "\$INSTALL_BACKUP_DIR/sing-box" "\$SING_BOX_BIN"' "$script"
    grep -q 'mv -f "\${SING_BOX_BIN}.restore" "\$SING_BOX_BIN"' "$script"
done
! grep -qE "awk '[^']*\{[0-9]+\}" anytls.sh vless.sh proxy.sh landing.sh
[ "$(grep -c 'maxdepth 0 -mmin -5' hy2.sh)" -eq 2 ]
[ "$(grep -c 'maxdepth 0 -mmin -5' ss.sh)" -eq 2 ]
# NAT64 DNS 切换必须可回滚：备份失败却照样覆盖 resolv.conf 会导致 DNS 永久停留在 NAT64。
! grep -q 'cp /etc/resolv.conf /etc/resolv.conf.hy2bak 2>/dev/null || true' euservhy2.sh
grep -q 'resolv.conf.hy2absent' euservhy2.sh
grep -q '已跳过 NAT64 DNS 切换' euservhy2.sh
# euservhy2.sh 升级/改配置：备份失败必须中止，回滚失败不得谎报“已回滚”。
grep -q '无法备份现有二进制，已取消升级' euservhy2.sh
grep -q '无法备份当前配置，已取消修改' euservhy2.sh
[ "$(grep -c '回滚失败：备份' euservhy2.sh)" -eq 2 ]
! grep -qE '^    cp "\$HY2_BIN" "\$\{HY2_BIN\}\.bak" 2>/dev/null$' euservhy2.sh
! grep -qE '^ +mv "\$\{HY2_BIN\}\.bak" "\$HY2_BIN"$' euservhy2.sh
# 五个协议脚本的 is_valid_ipv6 必须是完整语法校验，不能退回“含冒号即通过”的宽松写法。
for script in hy2.sh ss.sh anytls.sh vless.sh proxy.sh; do
    grep -q '^is_valid_ipv6()' "$script"
    ! grep -qF "*:*) echo \"\$1\" | grep -qE '^[0-9A-Fa-f:]+\$' ;;" "$script"
    grep -q 'if (s ~ /:::/) exit 1' "$script"
    grep -q 'if (gsub(/::/, "::") > 1) exit 1' "$script"
    grep -q 'if (groups == 0) exit 1' "$script"
done
grep -q 'vless-server:start) nohup /usr/local/bin/vless-server' install.sh
grep -q 'vless-server:stop)' install.sh
grep -q 'etc/systemd/system/vless-server.service' install.sh
grep -q 'etc/init.d/vless-server' install.sh
# 重启表必须把每个服务与正确的 pidfile 配对（原为五条显式调用，现为循环表）。
grep -q '"vless-server /var/run/vless-server.pid"' install.sh
grep -q '"anytls-server /var/run/anytls-server.pid"' install.sh
grep -q '"proxy-server /var/run/proxy-server.pid"' install.sh
grep -q '"hysteria-server /var/run/hysteria.pid"' install.sh
grep -q '"shadowsocks-server /var/run/ssserver.pid"' install.sh
grep -q 'VLESS    : .*VLESS_STATUS' install.sh
grep -q 'install) install_hy2' hy2.sh
grep -q 'info|node|export|all) show_config' hy2.sh
grep -q 'qrcode|qr) show_config qrcode' hy2.sh
grep -q 'install) install_ss' ss.sh
grep -q 'info|node|export|all) show_config' ss.sh
grep -q 'qrcode|qr) show_config qrcode' ss.sh
grep -q '_downloaded_version.*LAST_VERSION' hy2.sh
grep -q '_downloaded_version.*LAST_VERSION' ss.sh
grep -q '\[ "\$_was_active" = "0" \] || service_restart' hy2.sh
grep -q '\[ "\$_was_active" = "0" \] || service_restart' ss.sh
grep -q 'install) install_anytls' anytls.sh
grep -q 'info|node|export|all) show_config' anytls.sh
grep -q 'qrcode|qr) show_config qrcode' anytls.sh
grep -q 'install) install_vless' vless.sh
grep -q 'info|node|export|all) show_config' vless.sh
grep -q 'qrcode|qr) show_config qrcode' vless.sh
grep -q 'install) install_proxy' proxy.sh
grep -q 'info|node|export|all) show_config' proxy.sh
grep -q 'qrcode|qr) show_config qrcode' proxy.sh
grep -q 'PROXY_URL="${BASE_URL}/proxy.sh"' install.sh
grep -q 'HTTP/SOCKS' install.sh
grep -q 'proxy-server' install.sh
grep -q 'diagnose|check|health) diagnose_vless' vless.sh
grep -q '6. 运行状态与速度诊断' vless.sh
grep -q 'install) do_install' euservhy2.sh
grep -q 'info|node|export|all) show_banner; show_node_info' euservhy2.sh
grep -q 'qrcode|qr) show_banner; show_node_info qrcode' euservhy2.sh

for img in \
    docs/assets/screenshots/01-main-menu.png \
    docs/assets/screenshots/02-anytls-install-export.png \
    docs/assets/screenshots/03-system-detect.png \
    docs/assets/screenshots/04-upgrade-center.png \
    docs/assets/screenshots/05-uninstall-center.png \
    docs/assets/screenshots/06-install-menu.png \
    docs/assets/screenshots/07-landing-deploy.png
do
    [ -s "$img" ] || { echo "Required screenshot missing or empty: $img" >&2; exit 1; }
    grep -q "$img" README.md
done

bash tests/validate_recovery.sh dns
bash tests/validate_restore.sh
bash tests/validate_autoupdate.sh
bash tests/validate_platform.sh
bash tests/validate_anytls.sh
bash tests/validate_vless.sh
bash tests/validate_proxy.sh
bash tests/validate_landing.sh
bash tests/validate_realm.sh
bash tests/validate_hy2_network.sh
bash tests/validate_ss_network.sh

tmp=$(mktemp)
awk '
    /cat > "\$SHORTCUT_BIN" <<'\''SB_EOF'\''/ {
        capture=1
        next
    }
    capture && /^SB_EOF$/ { exit }
    capture { print }
' install.sh > "$tmp"

if [ ! -s "$tmp" ]; then
    echo "Unable to extract sb shortcut wrapper" >&2
    rm -f "$tmp"
    exit 1
fi

bash -n "$tmp"
grep -q 'CACHE_FILE="${CACHE_DIR}/install.sh"' "$tmp"
# exec 会替换掉当前进程，EXIT trap 不再触发，$_tmp 会每次运行都残留在 /tmp；
# 必须以子进程运行并透传退出码，让 cleanup 正常清理临时文件。
! grep -q 'exec bash "$_tmp" "$@"' "$tmp"
! grep -q 'exec bash "$CACHE_FILE" "$@"' "$tmp"
grep -q 'bash "$_tmp" "$@"' "$tmp"
grep -q 'bash "$CACHE_FILE" "$@"' "$tmp"
grep -q 'trap cleanup EXIT INT TERM' "$tmp"
[ "$(grep -c '^    exit \$?$' "$tmp")" -eq 2 ]
rm -f "$tmp"

# --- install.sh 界面：大字标题、色块菜单、NO_COLOR / ASCII 兜底、首页网络信息缓存 ---
# 菜单项必须走 menu_item：直接 echo "[n] ..." 的菜单没有色块与加粗，也绕过 NO_COLOR 兜底。
! grep -qE '^[[:space:]]*echo -e "  \[[0-9]+\]' install.sh
grep -q '^print_big_title()' install.sh
grep -q 'NO_COLOR' install.sh
grep -q 'SB_ASCII' install.sh
grep -q 'r|R) load_net_info 1 ;;' install.sh
# 主菜单（含 [10]）、服务管理（含 [11] Realm）、更新中心（含 [10]）、卸载中心以外若再有两位数编号菜单须同步此计数。
[ "$(grep -c '^    local MENU_KEY_WIDTH=2$' install.sh)" -eq 4 ]
# 服务端拦截 / 屏蔽管理（Sing-box 全家桶 + Hysteria 2）
grep -q '^block_policy_menu()' install.sh
grep -q '^manage_allow_domains()' install.sh
grep -q '^normalize_block_domain()' install.sh
for _bs in anytls.sh vless.sh proxy.sh landing.sh hy2.sh; do
    grep -q 'apply-block) apply_block_policy ;;' "$_bs"
done
rules_tmp=$(mktemp)
awk '
    /cat > "\$RULES_AUTO_UPDATE_SCRIPT" <<'\''RULES_EOF'\''/ { capture=1; next }
    capture && /^RULES_EOF$/ { exit }
    capture { print }
' install.sh > "$rules_tmp"
[ -s "$rules_tmp" ]
bash -n "$rules_tmp"
rm -f "$rules_tmp"
# 返回主菜单曾每次重新联网探测 IP / 地区（常等 1–3 秒）：get_status 只能读缓存，不得直接探测。
! sed -n '/^get_status() {/,/^}$/p' install.sh | grep -qE 'probe_public_ip|get_ip_country'
# 大字标题为天蓝纯色：v2.1.0 的青→蓝→紫逐行渐变在终端里色带明显、显得杂乱。
! grep -q 'TITLE_GRADIENT' install.sh
# 大字标题只用 █：带阴影线的字体（╗ ═ ║ ╚）在不少终端字体里画成断续细线，字母显得碎。
! sed -n '/^print_big_title() {/,/^}$/p' install.sh | grep -qF -e '╗' -e '═' -e '║' -e '╚' -e '╝' -e '╔'
ui_tmp=$(mktemp -d)
for _fn in menu_item status_chip load_net_info save_net_cache get_country_name init_ui terminal_ambiguous_wide term_cols print_rule print_big_title normalize_block_domain; do
    awk -v name="$_fn" '
        index($0, name "() {") == 1 { capture = 1 }
        capture { print }
        capture && /^}$/ { exit }
    ' install.sh
done > "$ui_tmp/ui.sh"
bash -n "$ui_tmp/ui.sh"
(
    RED='r'; GREEN='g'; YELLOW='y'; SKYBLUE='s'; CYAN='c'; MAGENTA='m'; WHITE='w'; PLAIN='p'; BOLD='b'; DIM='d'
    KEY_BLOCK=''; KEY_BLOCK_EXIT=''; TITLE_COLOR='t'
    GLYPH_DOT='●'; GLYPH_HOLLOW='○'; GLYPH_RULE='─'; GLYPH_VBAR='│'; GLYPH_MID='·'; UI_ASCII=0
    . "$ui_tmp/ui.sh"
    # 大字标题 5 行、每行同一种颜色（纯色）；不足 64 列时退回单行标题
    TITLE_COLOR='<T>'; PLAIN='</>'; BOLD='<B>'
    term_cols() { printf 80; }
    [ "$(print_big_title | wc -l | tr -d ' ')" = 5 ]
    [ "$(print_big_title | grep -c '^ <T>.*</>$')" = 5 ]
    term_cols() { printf 50; }
    [ "$(print_big_title)" = "  <T><B>PROXY SUITE</>" ]
    TITLE_COLOR='t'; PLAIN='p'; BOLD='b'
    # NO_COLOR 或输出被重定向：颜色全部清空，菜单退回原来的 [n] 文字；SB_ASCII=1 换成 ASCII 线框
    NO_COLOR=1 SB_ASCII=1 init_ui
    [ -z "$RED$PLAIN$BOLD$KEY_BLOCK$KEY_BLOCK_EXIT$TITLE_COLOR" ]
    # set -e 下 a && b 中前项失败不会中止脚本，断言必须逐条写。
    [ "$GLYPH_RULE" = "-" ]
    [ "$GLYPH_DOT" = "*" ]
    [ "$UI_ASCII" = 1 ]
    [ "$(menu_item 1 '安装 / 重装协议')" = "  [1] 安装 / 重装协议" ]
    # 有色块时编号在色块内、文字加粗；两位数编号的菜单用 MENU_KEY_WIDTH 补齐
    KEY_BLOCK='<K>'; KEY_BLOCK_EXIT='<X>'; PLAIN='</>'; BOLD='<B>'
    [ "$(menu_item 1 '服务管理')" = "  <K> 1 </> <B>服务管理</>" ]
    [ "$(menu_item 0 '退出')" = "  <X> 0 </> <B>退出</>" ]
    [ "$(MENU_KEY_WIDTH=2 menu_item 1 'VLESS')" = "  <K>  1 </> <B>VLESS</>" ]
    # 域名黑名单规范化校验（剥离协议/路径/通配符、小写化、拒绝非法输入）
    [ "$(normalize_block_domain 'https://*.Baidu.COM/path?q=1')" = "baidu.com" ]
    [ "$(normalize_block_domain '.Example.Org')" = "example.org" ]
    ! normalize_block_domain 'nodot'
    ! normalize_block_domain 'bad domain.com'
    # 行内说明只在宽屏出现；窄屏（手机 SSH）省略，避免一项折成两行
    DIM='<D>'
    term_cols() { printf 80; }
    [ "$(menu_item 1 '安装 / 重装协议' '八个协议')" = "  <K> 1 </> <B>安装 / 重装协议</>  <D>八个协议</>" ]
    term_cols() { printf 40; }
    [ "$(menu_item 1 '安装 / 重装协议' '八个协议')" = "  <K> 1 </> <B>安装 / 重装协议</>" ]
    # 首页徽标：未安装是暗色空心点，不是红色警告
    GREEN='<G>'; YELLOW='<Y>'; CYAN='<C>'; SKYBLUE='<S>'; DIM='<D>'; PLAIN='</>'
    GLYPH_DOT='*'; GLYPH_HOLLOW='o'
    [ "$(status_chip '* 运行中 extra')" = "<G>* 运行</>" ]
    [ "$(status_chip '* 已停止')" = "<Y>* 停止</>" ]
    [ "$(status_chip '* 未安装')" = "<D>o 未装</>" ]
    [ "$(status_chip 'IPv6 双栈可用')" = "<D>o 可用</>" ]
    [ "$(status_chip '纯 IPv6 可用')" = "<D>o 可用</>" ]
    [ "$(status_chip '不适用')" = "<D>o 不适用</>" ]
    # 分隔线最长 60 列（与大字标题同宽），窄屏按终端宽度收短
    SKYBLUE=''; PLAIN=''
    term_cols() { printf 120; }
    [ "$(print_rule 1)" = " $(printf '%60s' '' | tr ' ' '-')" ]
    term_cols() { printf 40; }
    [ "$(print_rule 2)" = "  $(printf '%37s' '' | tr ' ' '-')" ]
    # 首次探测并写缓存；再次加载只读缓存不联网；r（强制）重新探测
    NET_CACHE_FILE="$ui_tmp/cache/netinfo"; NET_CACHE_TTL=1800; NET_INFO_LOADED=0
    probe_public_ip() { echo x >> "$ui_tmp/probes"; [ "$1" = 4 ] && printf '203.0.113.7'; }
    get_real_ipv6() { printf '2001:db8::7'; }
    get_ip_country() { printf 'CA'; }
    : > "$ui_tmp/probes"
    load_net_info > /dev/null
    [ "$NET_IPV4" = 203.0.113.7 ]
    [ "$NET_IPV6" = 2001:db8::7 ]
    [ "$COUNTRY_CODE" = CA ]
    [ "$(wc -l < "$ui_tmp/probes" | tr -d ' ')" = 1 ]
    grep -qx 'IPV4=203.0.113.7' "$NET_CACHE_FILE"
    NET_INFO_LOADED=0; NET_IPV4=""; load_net_info > /dev/null
    [ "$NET_IPV4" = 203.0.113.7 ]
    [ "$(wc -l < "$ui_tmp/probes" | tr -d ' ')" = 1 ]
    load_net_info 1 > /dev/null
    [ "$(wc -l < "$ui_tmp/probes" | tr -d ' ')" = 2 ]
    # 缓存会原样显示在终端：混入控制字符时按损坏处理并重新探测
    printf 'TS=%s\nIPV4=192.0.2.1\033[31m\nIPV6=\nCOUNTRY=CA\n' "$(date +%s)" > "$NET_CACHE_FILE"
    NET_INFO_LOADED=0; load_net_info > /dev/null
    [ "$NET_IPV4" = 203.0.113.7 ]
    [ "$(wc -l < "$ui_tmp/probes" | tr -d ' ')" = 3 ]
    # 过期缓存重新探测
    printf 'TS=1\nIPV4=198.51.100.9\nIPV6=\nCOUNTRY=US\n' > "$NET_CACHE_FILE"
    NET_INFO_LOADED=0; load_net_info > /dev/null
    [ "$NET_IPV4" = 203.0.113.7 ]
    [ "$COUNTRY_CODE" = CA ]
    # 两个地址都探测不到（网络暂时不通）时不写缓存，下次打开重新探测
    rm -f "$NET_CACHE_FILE"
    probe_public_ip() { return 1; }
    get_real_ipv6() { return 1; }
    NET_INFO_LOADED=0; load_net_info > /dev/null
    [ "$NET_IPV4" = "无" ]
    [ ! -e "$NET_CACHE_FILE" ]
)
rm -rf "$ui_tmp"

echo "Static script validation passed."
