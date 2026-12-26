#!/bin/bash
#====================================================================================
# 项目：Proxy Suite — 多协议一键管理入口
# 脚本：VLESS · AnyTLS · Hysteria2 · Shadowsocks · HTTP/SOCKS · 家宽中转 · Realm TCP · EUserv IPv6 HY2
# 版本：v2.6.4
# GitHub  : https://github.com/everett7623/hy2
# VPS 测评: https://vpsknow.com
# 更新日期: 2026-12-26
#====================================================================================

# ============================================================
# 自举：确保以 bash 运行
# ============================================================
if [ -z "$BASH_VERSION" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    else
        if command -v apk >/dev/null 2>&1; then
            apk add --no-cache bash >/dev/null 2>&1
        elif command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq >/dev/null 2>&1
            apt-get install -y -qq bash >/dev/null 2>&1
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y bash >/dev/null 2>&1
        elif command -v yum >/dev/null 2>&1; then
            yum install -y bash >/dev/null 2>&1
        fi
        command -v bash >/dev/null 2>&1 || { echo "错误: 无法安装 bash，请手动安装后重试"; exit 1; }
        exec bash "$0" "$@"
    fi
fi
[ ! -t 0 ] && [ -c /dev/tty ] && exec < /dev/tty

if [ -f "$0" ] && grep -q $'\r' "$0" 2>/dev/null; then
    sed -i 's/\r$//' "$0"
    exec bash "$0" "$@"
fi

# ---- 颜色 ----
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
SKYBLUE='\033[0;36m'
CYAN='\033[1;36m'
MAGENTA='\033[0;35m'
WHITE='\033[1;37m'
PLAIN='\033[0m'

clear_screen() {
    [ -t 1 ] || return 0
    command -v clear >/dev/null 2>&1 && clear 2>/dev/null && return 0
    printf '\033[2J\033[H'
}
BOLD='\033[1m'
DIM='\033[2m'

# ---- 界面主题（由 init_ui 按终端能力设置）----
# 色块编号与大字标题颜色；NO_COLOR 或输出被重定向时全部为空，菜单退回原来的 [n] 文字。
KEY_BLOCK=''
KEY_BLOCK_EXIT=''
TITLE_COLOR=''
# 线框 / 圆点字符：中文终端把它们显示成双宽，或设置 SB_ASCII=1 时换成纯 ASCII。
GLYPH_DOT='●'
GLYPH_HOLLOW='○'
GLYPH_RULE='─'
GLYPH_VBAR='│'
GLYPH_MID='·'
UI_ASCII=0

# ---- 脚本地址 / 路径 ----
BASE_URL="https://raw.githubusercontent.com/everett7623/hy2/main"
INSTALL_URL="${BASE_URL}/install.sh"
HY2_URL="${BASE_URL}/hy2.sh"
SS_URL="${BASE_URL}/ss.sh"
ANYTLS_URL="${BASE_URL}/anytls.sh"
VLESS_URL="${BASE_URL}/vless.sh"
PROXY_URL="${BASE_URL}/proxy.sh"
LANDING_URL="${BASE_URL}/landing.sh"
REALM_URL="${BASE_URL}/realm.sh"
EUSERV_URL="${BASE_URL}/euservhy2.sh"
BACKUP_DIR="/root/singbox-tools/backup"
LAST_BACKUP_FILE=""
SCRIPT_CACHE_DIR="/root/singbox-tools/scripts"
SHORTCUT_BIN="/usr/local/bin/px"
SHORTCUT_ALIAS_BIN="/usr/local/bin/sb"
# 首页公网 IP / 地区的探测结果缓存：返回主菜单不再每次联网，过期或按 r 后重新探测。
NET_CACHE_FILE="/root/singbox-tools/cache/netinfo"
NET_CACHE_TTL=1800
NET_INFO_LOADED=0
BLOCK_POLICY_DIR="${BLOCK_POLICY_DIR:-/etc/proxy-suite}"
BLOCK_POLICY_FILE="${BLOCK_POLICY_FILE:-${BLOCK_POLICY_DIR}/block.env}"
BLOCK_DOMAINS_FILE="${BLOCK_DOMAINS_FILE:-${BLOCK_POLICY_DIR}/block-domains.txt}"
ALLOW_DOMAINS_FILE="${ALLOW_DOMAINS_FILE:-${BLOCK_POLICY_DIR}/allow-domains.txt}"
SING_BOX_RULES_DIR="${SING_BOX_RULES_DIR:-/etc/sing-box/rules}"
HY2_RULES_DIR="${HY2_RULES_DIR:-/etc/hysteria/rules}"
RULES_AUTO_UPDATE_SCRIPT="${RULES_AUTO_UPDATE_SCRIPT:-/usr/local/bin/proxy-suite-update-rules.sh}"
RULES_AUTO_UPDATE_LOG="${RULES_AUTO_UPDATE_LOG:-/var/log/proxy-suite-rules-update.log}"

# ============================================================
# 基础工具
# ============================================================
check_root() {
    [ "$EUID" -ne 0 ] && echo -e "${RED}错误: 请以 root 权限运行${PLAIN}" && exit 1
}

pause_return() {
    echo ""
    read -r -p "按回车键返回..." _tmp
}

run_local_script() {
    local _file="$1" _action="${2:-}"
    if [ -n "$_action" ]; then
        bash "$_file" "$_action"
    else
        bash "$_file"
    fi
}

make_temp_file() {
    local _dir="${TMPDIR:-/tmp}" _tmp _i=0
    [ -d "$_dir" ] || _dir="/tmp"
    _dir="${_dir%/}"
    _tmp=$(mktemp "${_dir}/singbox_tools.XXXXXX" 2>/dev/null) && { printf '%s' "$_tmp"; return 0; }
    while [ "$_i" -lt 10 ]; do
        _tmp="${_dir}/singbox_tools.$$.$RANDOM"
        ( set -C; : > "$_tmp" ) 2>/dev/null && { printf '%s' "$_tmp"; return 0; }
        _i=$((_i + 1))
    done
    return 1
}

install_shortcut_command() {
    mkdir -p "$SCRIPT_CACHE_DIR" "$(dirname "$SHORTCUT_BIN")" 2>/dev/null || return 1
    cat > "$SHORTCUT_BIN" <<'SB_EOF' || return 1
#!/bin/sh
BASE_URL="https://raw.githubusercontent.com/everett7623/hy2/main"
INSTALL_URL="${BASE_URL}/install.sh"
CACHE_DIR="/root/singbox-tools/scripts"
CACHE_FILE="${CACHE_DIR}/install.sh"

if [ "$(id -u)" -ne 0 ]; then
    echo "错误: 请以 root 权限运行 px（或 sb）"
    exit 1
fi

mkdir -p "$CACHE_DIR" 2>/dev/null || true
_tmp=""
cleanup() {
    [ -n "$_tmp" ] && rm -f "$_tmp"
}
trap cleanup EXIT INT TERM

make_tmp() {
    _dir="${TMPDIR:-/tmp}"
    [ -d "$_dir" ] || _dir="/tmp"
    _dir="${_dir%/}"
    _tmp=$(mktemp "${_dir}/singbox_tools_sb.XXXXXX" 2>/dev/null) && return 0
    _tmp="${_dir}/singbox_tools_sb.$$"
    ( set -C; umask 077; : > "$_tmp" ) 2>/dev/null
}

if command -v curl >/dev/null 2>&1 && make_tmp && curl -fsSL --connect-timeout 15 --max-time 60 "$INSTALL_URL" -o "$_tmp" 2>/dev/null && [ -s "$_tmp" ] && bash -n "$_tmp" 2>/dev/null; then
    cp "$_tmp" "$CACHE_FILE" 2>/dev/null && chmod +x "$CACHE_FILE" 2>/dev/null || true
    bash "$_tmp" "$@"
    exit $?
fi

if [ -s "$CACHE_FILE" ] && bash -n "$CACHE_FILE" 2>/dev/null; then
    echo "[WARN] 远程主入口不可用，使用本地缓存: $CACHE_FILE"
    bash "$CACHE_FILE" "$@"
    exit $?
fi

echo "[ERROR] 无法加载 Proxy Suite，请检查网络或重新运行:"
echo "bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/install.sh)"
exit 1
SB_EOF
    chmod +x "$SHORTCUT_BIN"
    ln -sf "$SHORTCUT_BIN" "$SHORTCUT_ALIAS_BIN" 2>/dev/null || true
}

install_curl_if_missing() {
    command -v curl >/dev/null 2>&1 && return 0
    echo -e "${YELLOW}[WARN] curl 未安装，正在尝试安装...${PLAIN}"
    if command -v apk >/dev/null 2>&1; then
        apk add --no-cache curl ca-certificates >/dev/null 2>&1
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq >/dev/null 2>&1
        apt-get install -y -qq curl ca-certificates >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl ca-certificates >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then
        yum install -y curl ca-certificates >/dev/null 2>&1
    fi
    command -v curl >/dev/null 2>&1
}

run_script() {
    local _name="$1" _url="$2" _action="${3:-}"
    local _script_name="${_url##*/}" _cache="${SCRIPT_CACHE_DIR}/${_script_name}"
    echo ""
    print_rule 0
    if [ -n "$_action" ]; then
        echo -e "正在加载 ${BOLD}${_name}${PLAIN} ${DIM}(${_action})${PLAIN} ..."
    else
        echo -e "正在加载 ${BOLD}${_name}${PLAIN} ..."
    fi
    print_rule 0

    install_curl_if_missing || {
        echo -e "${RED}[ERROR] curl 安装失败，无法下载脚本${PLAIN}"
        sleep 2
        return 1
    }

    local _tmp
    _tmp=$(make_temp_file) || {
        echo -e "${RED}[ERROR] 无法创建临时文件${PLAIN}"
        sleep 2
        return 1
    }
    if curl -fsSL --connect-timeout 15 --max-time 60 "$_url" -o "$_tmp" 2>/dev/null; then
        if ! [ -s "$_tmp" ] || ! bash -n "$_tmp" 2>/dev/null; then
            echo -e "${RED}[ERROR] 下载内容无效或脚本语法检查失败${PLAIN}"
            rm -f "$_tmp"
            if [ -s "$_cache" ] && bash -n "$_cache" 2>/dev/null; then
                echo -e "${YELLOW}[WARN] 尝试使用本地缓存脚本: ${_cache}${PLAIN}"
                run_local_script "$_cache" "$_action"
                return $?
            fi
            sleep 3
            return 1
        fi
        chmod +x "$_tmp"
        # 校验通过的脚本顺手落盘为缓存。远程不可达时的兜底此前只能依赖用户
        # 在菜单里手动刷新缓存，多数人从未执行过，兜底形同虚设。
        # 内容已通过非空与 bash -n 校验，与 download_script_to_cache 同级。
        if mkdir -p "$SCRIPT_CACHE_DIR" 2>/dev/null; then
            if cp -f "$_tmp" "${_cache}.tmp" 2>/dev/null; then
                mv -f "${_cache}.tmp" "$_cache" 2>/dev/null || rm -f "${_cache}.tmp"
            else
                rm -f "${_cache}.tmp"
            fi
        fi
        run_local_script "$_tmp" "$_action"
        _status=$?
        rm -f "$_tmp"
        return "$_status"
    else
        rm -f "$_tmp"
        if [ -s "$_cache" ] && bash -n "$_cache" 2>/dev/null; then
            echo -e "${YELLOW}[WARN] 远程下载失败，使用本地缓存脚本: ${_cache}${PLAIN}"
            run_local_script "$_cache" "$_action"
            return $?
        fi
        echo -e "${RED}[ERROR] 下载失败，请检查网络${PLAIN}"
        echo -e "${YELLOW}也可直接运行: bash <(curl -fsSL ${_url})${PLAIN}"
        sleep 3
        return 1
    fi
}

service_active() {
    local _service="$1" _pidfile="$2"
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl is-active --quiet "$_service" 2>/dev/null
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service "$_service" status 2>/dev/null | grep -q "started"
    else
        [ -f "$_pidfile" ] && kill -0 "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null
    fi
}

service_action() {
    local _service="$1" _action="$2" _pidfile="$3"
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl "$_action" "$_service"
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service "$_service" "$_action"
    else
        case "$_service:$_action" in
            vless-server:start) nohup /usr/local/bin/vless-server >/var/log/vless-server.log 2>&1 & echo $! > "$_pidfile" ;;
            vless-server:stop)  [ -f "$_pidfile" ] && kill "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null; rm -f "$_pidfile" ;;
            anytls-server:start) nohup /usr/local/bin/anytls-server >/var/log/anytls-server.log 2>&1 & echo $! > "$_pidfile" ;;
            anytls-server:stop)  [ -f "$_pidfile" ] && kill "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null; rm -f "$_pidfile" ;;
            proxy-server:start) nohup /usr/local/bin/proxy-server >/var/log/proxy-server.log 2>&1 & echo $! > "$_pidfile" ;;
            proxy-server:stop)  [ -f "$_pidfile" ] && kill "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null; rm -f "$_pidfile" ;;
            landing-server:start) nohup /usr/local/bin/landing-server >/var/log/landing-server.log 2>&1 & echo $! > "$_pidfile" ;;
            landing-server:stop)  [ -f "$_pidfile" ] && kill "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null; rm -f "$_pidfile" ;;
            hysteria-server:start) nohup /usr/local/bin/hysteria server -c /etc/hysteria/config.yaml >/var/log/hysteria.log 2>&1 & echo $! > "$_pidfile" ;;
            hysteria-server:stop)  [ -f "$_pidfile" ] && kill "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null; rm -f "$_pidfile" ;;
            shadowsocks-server:start) nohup /usr/local/bin/ssserver -c /etc/shadowsocks-rust/config.json >/var/log/ssserver.log 2>&1 & echo $! > "$_pidfile" ;;
            shadowsocks-server:stop)  [ -f "$_pidfile" ] && kill "$(cat "$_pidfile" 2>/dev/null)" 2>/dev/null; rm -f "$_pidfile" ;;
            *:restart) service_action "$_service" stop "$_pidfile"; sleep 1; service_action "$_service" start "$_pidfile" ;;
            *) return 1 ;;
        esac
    fi
}

service_logs() {
    local _service="$1" _log="$2"
    if [ -d /run/systemd/system ] && command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$_service" -n 80 --no-pager
    else
        tail -n 80 "$_log" 2>/dev/null || echo -e "${YELLOW}[WARN] 暂无日志${PLAIN}"
    fi
}

get_real_ipv6() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -6 addr show scope global 2>/dev/null | awk '
        /^[0-9]+:/ { iface=$2; sub(/:.*/,"",iface) }
        /inet6/ && iface !~ /wgcf|warp|^tun|^wg|tailscale|zt/ {
            addr=$2; sub(/\/.*/,"",addr)
            if (addr !~ /^fe80/ && addr !~ /^2606:4700:/) { print addr; exit }
        }
    '
}

get_ip_country() {
    local _ip="$1" _code=""
    [ -z "$_ip" ] && return 1
    _code=$(curl -s --connect-timeout 3 --max-time 4 "https://ipapi.co/${_ip}/country/" 2>/dev/null \
        | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]' | awk '/^[A-Z][A-Z]$/ { print; exit }')
    [ -z "$_code" ] && _code=$(curl -s --connect-timeout 3 --max-time 4 "https://ipinfo.io/${_ip}/country" 2>/dev/null \
        | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]' | awk '/^[A-Z][A-Z]$/ { print; exit }')
    [ -n "$_code" ] && printf '%s' "$_code"
}

get_country_flag() {
    case "$1" in
        US) printf '🇺🇸' ;; DE) printf '🇩🇪' ;; JP) printf '🇯🇵' ;; SG) printf '🇸🇬' ;;
        HK) printf '🇭🇰' ;; TW) printf '🇹🇼' ;; KR) printf '🇰🇷' ;; GB) printf '🇬🇧' ;;
        FR) printf '🇫🇷' ;; NL) printf '🇳🇱' ;; CA) printf '🇨🇦' ;; AU) printf '🇦🇺' ;;
        RU) printf '🇷🇺' ;; IN) printf '🇮🇳' ;; VN) printf '🇻🇳' ;; TH) printf '🇹🇭' ;;
        *) printf '🌐' ;;
    esac
}

get_country_name() {
    case "$1" in
        US) printf 'United States' ;; DE) printf 'Germany' ;; JP) printf 'Japan' ;; SG) printf 'Singapore' ;;
        HK) printf 'Hong Kong' ;; TW) printf 'Taiwan' ;; KR) printf 'South Korea' ;; GB) printf 'United Kingdom' ;;
        FR) printf 'France' ;; NL) printf 'Netherlands' ;; CA) printf 'Canada' ;; AU) printf 'Australia' ;;
        RU) printf 'Russia' ;; IN) printf 'India' ;; VN) printf 'Vietnam' ;; TH) printf 'Thailand' ;;
        UN) printf 'Unknown' ;; *) printf 'Unknown' ;;
    esac
}

get_bbr_status() {
    local _cc _qdisc
    _cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    _qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    if echo "${_cc:-}" | grep -qi bbr; then
        printf '%s / %s' "${_cc}" "${_qdisc:-unknown}"
    else
        printf 'disabled (%s / %s)' "${_cc:-unknown}" "${_qdisc:-unknown}"
    fi
}

# 公网 IP 探测站。混合不同 ASN，并各放一个免 DNS 的字面量地址端点：
# 单一 CDN 被阻断或 DNS 故障时，菜单顶部的 IP 状态不再整片显示"无"。
IPV4_PROBE_URLS="${IPV4_PROBE_URLS:-https://api.ipify.org https://1.1.1.1/cdn-cgi/trace https://checkip.amazonaws.com https://ip.sb https://ipv4.icanhazip.com}"
IPV6_PROBE_URLS="${IPV6_PROBE_URLS:-https://api6.ipify.org https://[2606:4700:4700::1111]/cdn-cgi/trace https://ipv6.icanhazip.com}"

# 探测响应可能是纯地址，也可能是 Cloudflare trace 的 key=value 多行文本。
extract_probe_ip() {
    awk '
        /^ip=/ { sub(/^ip=/, ""); print; found = 1; exit }
        NR == 1 && $0 !~ /=/ { first = $0 }
        END { if (!found && first != "") print first }
    ' | tr -d ' \t\r\n'
}

probe_public_ip() {
    local _family="$1" _ip _url _urls
    case "$_family" in
        6) _urls="$IPV6_PROBE_URLS" ;;
        *) _urls="$IPV4_PROBE_URLS" ;;
    esac
    for _url in $_urls; do
        _ip=$(curl -"$_family" -s --connect-timeout 3 --max-time 5 "$_url" 2>/dev/null | extract_probe_ip)
        case "$_ip" in
            "") continue ;;
            *[!0-9A-Fa-f.:]*) continue ;;
            *) printf '%s' "$_ip"; return 0 ;;
        esac
    done
    return 1
}

save_net_cache() {
    local _dir="${NET_CACHE_FILE%/*}" _tmp
    # 两个地址都没探测到（网络暂时不通）时不写缓存，下次打开照常重新探测。
    [ -n "$2$3" ] || return 0
    mkdir -p "$_dir" 2>/dev/null && chmod 700 "$_dir" 2>/dev/null || return 0
    _tmp=$(mktemp "${NET_CACHE_FILE}.XXXXXX" 2>/dev/null) || return 0
    if printf 'TS=%s\nIPV4=%s\nIPV6=%s\nCOUNTRY=%s\n' "$1" "$2" "$3" "$4" > "$_tmp" && chmod 600 "$_tmp"; then
        mv -f "$_tmp" "$NET_CACHE_FILE" 2>/dev/null || rm -f "$_tmp"
    else
        rm -f "$_tmp"
    fi
}

# 首页的公网 IP 与地区要联网探测（常见 1–3 秒）：同一进程只探测一次并写入缓存，
# NET_CACHE_TTL 秒内重新打开 sb 也直接读缓存；$1=1 时强制重新探测（主菜单 r 键、系统检测）。
load_net_info() {
    local _force="${1:-0}" _now _ts=0 _v4="" _v6="" _cc="" _line
    if [ "$_force" != "1" ] && [ "$NET_INFO_LOADED" = "1" ]; then
        return 0
    fi
    _now=$(date +%s 2>/dev/null)
    case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
    if [ "$_force" != "1" ] && [ -f "$NET_CACHE_FILE" ]; then
        while IFS= read -r _line || [ -n "$_line" ]; do
            case "$_line" in
                TS=*) _ts="${_line#TS=}" ;;
                IPV4=*) _v4="${_line#IPV4=}" ;;
                IPV6=*) _v6="${_line#IPV6=}" ;;
                COUNTRY=*) _cc="${_line#COUNTRY=}" ;;
            esac
        done < "$NET_CACHE_FILE"
        case "$_ts" in ''|*[!0-9]*) _ts=0 ;; esac
        # 缓存内容会原样显示在终端：只接受 IP 字符与两位国家码，其余按缓存损坏重新探测。
        case "$_v4$_v6" in *[!0-9A-Fa-f.:]*) _ts=0 ;; esac
        case "$_cc" in [A-Z][A-Z]) ;; *) _ts=0 ;; esac
        if [ "$_ts" -gt 0 ] && [ "$_now" -ge "$_ts" ] && [ $((_now - _ts)) -lt "$NET_CACHE_TTL" ]; then
            NET_IPV4="${_v4:-无}"
            NET_IPV6="${_v6:-无}"
            COUNTRY_CODE="$_cc"
            COUNTRY_INFO="${_cc} / $(get_country_name "$_cc")"
            NET_INFO_LOADED=1
            return 0
        fi
    fi
    [ -t 1 ] && echo -e "  ${DIM}正在检测网络环境...${PLAIN}"
    _v4=$(probe_public_ip 4 2>/dev/null || true)
    _v6=$(get_real_ipv6 2>/dev/null || true)
    [ -z "$_v6" ] && _v6=$(probe_public_ip 6 2>/dev/null || true)
    _cc=""
    [ -n "$_v4" ] && _cc=$(get_ip_country "$_v4" 2>/dev/null || true)
    [ -z "$_cc" ] && [ -n "$_v6" ] && _cc=$(get_ip_country "$_v6" 2>/dev/null || true)
    [ -z "$_cc" ] && _cc="UN"
    NET_IPV4="${_v4:-无}"
    NET_IPV6="${_v6:-无}"
    COUNTRY_CODE="$_cc"
    COUNTRY_INFO="${_cc} / $(get_country_name "$_cc")"
    NET_INFO_LOADED=1
    save_net_cache "$_now" "$_v4" "$_v6" "$_cc"
    return 0
}

get_status() {
    local _ver _state
    load_net_info
    OS_INFO=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2 || uname -s)
    ARCH_INFO=$(uname -m)
    KERNEL_INFO=$(uname -r)
    BBR_STATUS=$(get_bbr_status)

    if [ -f "/usr/local/bin/hysteria" ]; then
        _ver=$(/usr/local/bin/hysteria version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        service_active hysteria-server /var/run/hysteria.pid \
            && HY2_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}${DIM} ${_ver}${PLAIN}" \
            || HY2_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}${DIM} ${_ver}${PLAIN}"
    else
        HY2_STATUS="${RED}${GLYPH_DOT} 未安装${PLAIN}"
    fi

    if [ -f "/usr/local/bin/ssserver" ]; then
        _ver=$(/usr/local/bin/ssserver --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        service_active shadowsocks-server /var/run/ssserver.pid \
            && SS_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}${DIM} v${_ver}${PLAIN}" \
            || SS_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}${DIM} v${_ver}${PLAIN}"
    else
        SS_STATUS="${RED}${GLYPH_DOT} 未安装${PLAIN}"
    fi

    if [ -x "/usr/local/bin/anytls-server" ] && [ -f "/etc/sing-box/anytls.json" ]; then
        service_active anytls-server /var/run/anytls-server.pid \
            && ANYTLS_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}" \
            || ANYTLS_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}"
    else
        ANYTLS_STATUS="${RED}${GLYPH_DOT} 未安装${PLAIN}"
    fi

    if [ -x "/usr/local/bin/vless-server" ] && [ -f "/etc/sing-box/vless.json" ]; then
        service_active vless-server /var/run/vless-server.pid \
            && VLESS_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}" \
            || VLESS_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}"
    else
        VLESS_STATUS="${RED}${GLYPH_DOT} 未安装${PLAIN}"
    fi

    if [ -x "/usr/local/bin/proxy-server" ] && [ -f "/etc/sing-box/proxy.json" ]; then
        service_active proxy-server /var/run/proxy-server.pid \
            && PROXY_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}" \
            || PROXY_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}"
    else
        PROXY_STATUS="${RED}${GLYPH_DOT} 未安装${PLAIN}"
    fi

    if [ -x "/usr/local/bin/landing-server" ] && [ -f "/etc/sing-box/landing.json" ]; then
        local _role_label="线路机" _landing_role=""
        _landing_role=$(awk -F= '$1 == "ROLE" { print $2; exit }' /etc/sing-box/landing-meta/config.env 2>/dev/null)
        case "$_landing_role" in
            exit) _role_label="落地机" ;;
            dualip) _role_label="单机双IP" ;;
        esac
        service_active landing-server /var/run/landing-server.pid \
            && LANDING_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}${DIM} ${_role_label}${PLAIN}" \
            || LANDING_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}${DIM} ${_role_label}${PLAIN}"
    else
        LANDING_STATUS="${RED}${GLYPH_DOT} 未部署${PLAIN}"
    fi

    if [ -x "/usr/local/bin/realm" ] && [ -f "/etc/realm/config.toml" ]; then
        service_active realm /var/run/realm.pid \
            && REALM_STATUS="${GREEN}${GLYPH_DOT} 运行中${PLAIN}" \
            || REALM_STATUS="${YELLOW}${GLYPH_DOT} 已停止${PLAIN}"
    else
        REALM_STATUS="${RED}${GLYPH_DOT} 未部署${PLAIN}"
    fi

    if [ "$NET_IPV6" != "无" ]; then
        [ "$NET_IPV4" = "无" ] \
            && EUSERV_STATUS="${CYAN}${GLYPH_DOT} 纯 IPv6 可用${PLAIN}" \
            || EUSERV_STATUS="${SKYBLUE}${GLYPH_DOT} IPv6 双栈可用${PLAIN}"
    else
        EUSERV_STATUS="${RED}${GLYPH_DOT} 不适用${PLAIN}"
    fi

    # 首页标题行的真实计数（7 个可安装协议；EUserv 只表示网络是否适用，不计入）。
    UI_RUNNING=0; UI_STOPPED=0; UI_ABSENT=0
    for _state in "$VLESS_STATUS" "$ANYTLS_STATUS" "$HY2_STATUS" "$SS_STATUS" "$PROXY_STATUS" "$LANDING_STATUS" "$REALM_STATUS"; do
        case "$_state" in
            *运行中*) UI_RUNNING=$((UI_RUNNING + 1)) ;;
            *已停止*) UI_STOPPED=$((UI_STOPPED + 1)) ;;
            *) UI_ABSENT=$((UI_ABSENT + 1)) ;;
        esac
    done
}

# ============================================================
# UI
# ============================================================
# 中文环境的终端常把线框 / 方块字符（█ ─ ●）按双宽显示，大字标题和分隔线会折行错乱。
# 打印一个 █ 后用 DSR（ESC[6n）读回光标列：占 2 列就改用纯 ASCII；终端不回应时 1 秒内放弃。
terminal_ambiguous_wide() {
    local _esc="" _row="" _col=""
    [ -t 0 ] && [ -t 1 ] && [ -t 2 ] || return 1
    case "${TERM:-dumb}" in dumb|unknown) return 1 ;; esac
    printf '\r█' >&2
    IFS='[;' read -rs -d R -t 1 -p $'\033[6n' _esc _row _col
    printf '\r\033[K' >&2
    case "$_col" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_col" -ge 3 ]
}

# 只在启动时调用一次：NO_COLOR（no-color.org）或输出被重定向时不输出任何颜色码；
# 支持 256 色的终端：大字标题用天蓝纯色（#00afff，与蓝色编号色块同色系），其余退回 16 色青色。
# 渐变（v2.1.0）实测在终端里色带明显、显得杂乱，v2.1.1 起改为纯色。
# SB_ASCII=1 强制纯 ASCII 线框，SB_ASCII=0 强制 Unicode，未设置时自动检测。
init_ui() {
    if [ -n "${NO_COLOR:-}" ] || [ ! -t 1 ]; then
        RED=''; GREEN=''; YELLOW=''; SKYBLUE=''; CYAN=''; MAGENTA=''; WHITE=''; PLAIN=''; BOLD=''; DIM=''
        KEY_BLOCK=''; KEY_BLOCK_EXIT=''; TITLE_COLOR=''
    else
        case "${COLORTERM:-}:${TERM:-}" in
            *truecolor*|*24bit*|*256color*|*:xterm*|*:screen*|*:tmux*|*:rxvt*|*:alacritty|*:foot*|*:kitty*|*:wezterm)
                KEY_BLOCK='\033[1;97;48;5;25m'
                KEY_BLOCK_EXIT='\033[1;97;48;5;242m'
                TITLE_COLOR='\033[1;38;5;39m'
                ;;
            *)
                KEY_BLOCK='\033[1;37;44m'
                KEY_BLOCK_EXIT='\033[1;37;40m'
                TITLE_COLOR='\033[1;36m'
                ;;
        esac
    fi
    case "${SB_ASCII:-auto}" in
        1|yes|true) UI_ASCII=1 ;;
        0|no|false) UI_ASCII=0 ;;
        *) terminal_ambiguous_wide && UI_ASCII=1 ;;
    esac
    if [ "$UI_ASCII" = "1" ]; then
        GLYPH_DOT='*'; GLYPH_HOLLOW='o'; GLYPH_RULE='-'; GLYPH_VBAR='|'; GLYPH_MID='-'
    fi
    return 0
}

term_cols() {
    local _cols=""
    _cols=$(stty size 2>/dev/null < /dev/tty | awk '{ print $2 }')
    case "$_cols" in ''|*[!0-9]*|0) _cols=$(tput cols 2>/dev/null) ;; esac
    case "$_cols" in ''|*[!0-9]*|0) _cols="${COLUMNS:-80}" ;; esac
    case "$_cols" in ''|*[!0-9]*|0) _cols=80 ;; esac
    printf '%s' "$_cols"
}

# 分隔线：最长 60 列，与大字标题同宽；窄屏按终端宽度收短，避免折行。
# 按次数拼接而不用 ${#var}：C locale 下 ${#var} 数的是字节，多字节线框字符会只画出三分之一。
print_rule() {
    local _indent="${1:-2}" _width _line="" _i=0
    _width=$(( $(term_cols) - _indent - 1 ))
    [ "$_width" -gt 60 ] && _width=60
    [ "$_width" -lt 10 ] && _width=10
    while [ "$_i" -lt "$_width" ]; do
        _line="${_line}${GLYPH_RULE}"
        _i=$((_i + 1))
    done
    printf '%*s%b%s%b\n' "$_indent" '' "$SKYBLUE" "$_line" "$PLAIN"
}

# 菜单项：编号做成色块、文字加粗；没有颜色（NO_COLOR / 输出重定向）时退回原来的 [n] 文字。
# 有两位数编号的菜单在函数里设 local MENU_KEY_WIDTH=2，各项文字才能对齐。
# 第三个参数是行内说明（暗色）。不足 72 列时不打印，避免手机 SSH 折行把菜单撑乱。
menu_item() {
    local _key="$1" _text="$2" _hint="${3:-}" _block="$KEY_BLOCK"
    [ "$_key" = "0" ] && _block="$KEY_BLOCK_EXIT"
    if [ -n "$_hint" ] && [ "$(term_cols)" -lt 72 ]; then
        _hint=""
    fi
    if [ -n "$_block" ]; then
        if [ -n "$_hint" ]; then
            printf '  %b %*s %b %b%s%b  %b%s%b\n' "$_block" "${MENU_KEY_WIDTH:-1}" "$_key" "$PLAIN" "$BOLD" "$_text" "$PLAIN" "$DIM" "$_hint" "$PLAIN"
        else
            printf '  %b %*s %b %b%s%b\n' "$_block" "${MENU_KEY_WIDTH:-1}" "$_key" "$PLAIN" "$BOLD" "$_text" "$PLAIN"
        fi
    else
        if [ -n "$_hint" ]; then
            printf '  [%s] %s  %s\n' "$_key" "$_text" "$_hint"
        else
            printf '  [%s] %s\n' "$_key" "$_text"
        fi
    fi
}

# 首页大字标题：5 行纯方块字（只用 █，天蓝纯色）；ASCII 模式用 5 行线条字；
# 不足 64 列（手机 SSH）时只显示单行标题。
# 不用带阴影线的字体（╗ ═ ║ ╚）：不少终端字体把这些线框字符画成断续的细线，字母显得碎。
print_big_title() {
    local _i
    local -a _lines
    if [ "$(term_cols)" -lt 64 ]; then
        printf '  %b%s%b\n' "${TITLE_COLOR}${BOLD}" "PROXY SUITE" "$PLAIN"
        return 0
    fi
    if [ "$UI_ASCII" = "1" ]; then
        _lines=(
            ' ___  ___   ___  __  __ __  __   ___  _   _ ___ _____ ____ '
            '| _ \| _ \ / _ \ \ \/ / \ \/ /  / __|| | | |_ _|_   _| ___|'
            '|  _/|   /| | | | \  /   \  /   \__ \| | | || |  | | | _|  '
            '| |  | |\ \| |_| |/  \    ||    ___) | |_| || |  | | | |___'
            '|_|  |_| \_\\___//_/\_\   ||   |____/ \___/|___| |_| |_____|'
        )
    else
        _lines=(
            '████  ████   ███  ██ ██ ██  ██    ████ ██ ██ ██ ██████ █████'
            '██ ██ ██ ██ ██ ██  █ █  ██  ██   ██    ██ ██ ██   ██   ██   '
            '████  ████  ██ ██   █    ████     ███  ██ ██ ██   ██   ████ '
            '██    ██ ██ ██ ██  █ █    ██        ██ ██ ██ ██   ██   ██   '
            '██    ██ ██  ███  ██ ██   ██     ████   ███  ██   ██   █████'
        )
    fi
    for _i in "${!_lines[@]}"; do
        printf ' %b%s%b\n' "$TITLE_COLOR" "${_lines[$_i]}" "$PLAIN"
    done
}

show_header() {
    local _title _state=""
    clear_screen
    print_big_title
    _title="  ${WHITE}${BOLD}PROXY SUITE${PLAIN} ${DIM}${GLYPH_MID}${PLAIN} ${YELLOW}${BOLD}v2.6.4${PLAIN}"
    # 计数来自上一次 get_status（主菜单每次刷新都会调用）；还没统计过时不显示。
    if [ -n "${UI_RUNNING:-}" ]; then
        _state="${GREEN}${GLYPH_DOT} 运行 ${UI_RUNNING}${PLAIN}"
        [ "${UI_STOPPED:-0}" -gt 0 ] && _state="${_state}   ${YELLOW}${GLYPH_DOT} 停止 ${UI_STOPPED}${PLAIN}"
        _state="${_state}   ${DIM}${GLYPH_HOLLOW} 未装 ${UI_ABSENT:-0}${PLAIN}"
        case "${COUNTRY_CODE:-UN}" in
            UN) ;;
            *) _state="${_state}   ${WHITE}${COUNTRY_CODE} $(get_country_name "$COUNTRY_CODE")${PLAIN}" ;;
        esac
    fi
    if [ "$(term_cols)" -ge 64 ]; then
        echo -e "${_title}       ${_state}"
    else
        echo -e "$_title"
        [ -n "$_state" ] && echo -e "  ${_state}"
    fi
    if [ "$(term_cols)" -ge 64 ]; then
        echo -e "  ${DIM}项目${PLAIN} ${YELLOW}github.com/everett7623/hy2${PLAIN}  ${DIM}${GLYPH_MID}${PLAIN}  ${DIM}VPS 测评${PLAIN} ${GREEN}vpsknow.com${PLAIN}"
    else
        echo -e "  ${DIM}项目${PLAIN} ${YELLOW}github.com/everett7623/hy2${PLAIN}"
        echo -e "  ${DIM}VPS 测评${PLAIN} ${GREEN}vpsknow.com${PLAIN}"
    fi
    print_rule 1
}

# 首页协议徽标。长状态里的版本号留给系统检测和服务管理，这里只留运行 / 停止 / 未装。
# 未安装/仅可用用暗色空心点：避免非运行态把真正在运行的绿色淹没。
status_chip() {
    local _s="$1"
    case "$_s" in
        *运行中*) printf '%b%s 运行%b' "$GREEN" "$GLYPH_DOT" "$PLAIN" ;;
        *已停止*) printf '%b%s 停止%b' "$YELLOW" "$GLYPH_DOT" "$PLAIN" ;;
        *不适用*) printf '%b%s 不适用%b' "$DIM" "$GLYPH_HOLLOW" "$PLAIN" ;;
        *可用*)   printf '%b%s 可用%b' "$DIM" "$GLYPH_HOLLOW" "$PLAIN" ;;
        *) printf '%b%s 未装%b' "$DIM" "$GLYPH_HOLLOW" "$PLAIN" ;;
    esac
}

# 名字按 7 个显示列手写补齐（「家宽」占 4 列，其余为 ASCII），后面跟短状态。
node_chip() {
    printf '%b%s%b %s' "$BOLD" "$1" "$PLAIN" "$(status_chip "$2")"
}

print_node_board() {
    local _sep
    _sep=$(printf '  %b|%b  ' "$DIM" "$PLAIN")
    printf '  %s%s%s%s%s%s%s\n' \
        "$(node_chip 'VLESS  ' "$VLESS_STATUS")" "$_sep" \
        "$(node_chip 'AnyTLS ' "$ANYTLS_STATUS")" "$_sep" \
        "$(node_chip 'HY2    ' "$HY2_STATUS")" "$_sep" \
        "$(node_chip 'SS     ' "$SS_STATUS")"
    printf '  %s%s%s%s%s%s%s\n' \
        "$(node_chip 'HTTP   ' "$PROXY_STATUS")" "$_sep" \
        "$(node_chip '家宽   ' "$LANDING_STATUS")" "$_sep" \
        "$(node_chip 'Realm  ' "$REALM_STATUS")" "$_sep" \
        "$(node_chip 'EUserv ' "$EUSERV_STATUS")"
}

# 调用前需先 get_status（main_menu 每轮刷新都会调用）。
# 宽屏收成三行机器信息加两行协议徽标；窄屏仍逐行展开，版本号不会被挤掉。
show_status_summary() {
    local _bbr_color="$GREEN" _v4_color="$WHITE" _v6_color="$WHITE" _stack_label="" _stack_color="$CYAN"
    case "${BBR_STATUS:-}" in
        disabled*) _bbr_color="$YELLOW" ;;
    esac
    [ "${NET_IPV4:-无}" = "无" ] && _v4_color="$DIM"
    [ "${NET_IPV6:-无}" = "无" ] && _v6_color="$DIM"
    if [ "${NET_IPV4:-无}" != "无" ] && [ "${NET_IPV6:-无}" != "无" ]; then
        _stack_label="双栈"
    elif [ "${NET_IPV6:-无}" != "无" ]; then
        _stack_label="纯 IPv6"
    elif [ "${NET_IPV4:-无}" != "无" ]; then
        _stack_label="纯 IPv4"
        _stack_color="$DIM"
    fi
    printf '  %b%-6s%b %b%s (%s)%b\n' "$SKYBLUE" "OS" "$PLAIN" "$WHITE" "${OS_INFO:-unknown}" "${ARCH_INFO:-}" "$PLAIN"
    printf '  %b%-6s%b %b%s%b  %b|%b  %b%s%b %b%s%b\n' \
        "$SKYBLUE" "Kernel" "$PLAIN" "$WHITE" "${KERNEL_INFO:-unknown}" "$PLAIN" \
        "$DIM" "$PLAIN" \
        "$SKYBLUE" "BBR" "$PLAIN" "$_bbr_color" "${BBR_STATUS:-unknown}" "$PLAIN"
    if [ -n "$_stack_label" ]; then
        printf '  %b%-6s%b %b%s%b  %b|%b  %b%s%b %b%s%b  %b|%b  %b%s%b\n' \
            "$SKYBLUE" "IPv4" "$PLAIN" "$_v4_color" "${NET_IPV4:-无}" "$PLAIN" \
            "$DIM" "$PLAIN" \
            "$SKYBLUE" "IPv6" "$PLAIN" "$_v6_color" "${NET_IPV6:-无}" "$PLAIN" \
            "$DIM" "$PLAIN" \
            "$_stack_color" "$_stack_label" "$PLAIN"
    else
        printf '  %b%-6s%b %b%s%b  %b|%b  %b%s%b %b%s%b\n' \
            "$SKYBLUE" "IPv4" "$PLAIN" "$_v4_color" "${NET_IPV4:-无}" "$PLAIN" \
            "$DIM" "$PLAIN" \
            "$SKYBLUE" "IPv6" "$PLAIN" "$_v6_color" "${NET_IPV6:-无}" "$PLAIN"
    fi
    print_rule 1
    # 两行徽标大约 73 列；● 被当成双宽时更长。80 列以下改回逐行，避免折行把对齐打乱。
    if [ "$(term_cols)" -ge 80 ]; then
        print_node_board
    else
        echo -e "  ${YELLOW}${BOLD}协议状态${PLAIN}"
        echo -e "  VLESS         $(echo -e "$VLESS_STATUS")"
        echo -e "  AnyTLS        $(echo -e "$ANYTLS_STATUS")"
        echo -e "  Hysteria2     $(echo -e "$HY2_STATUS")"
        echo -e "  Shadowsocks   $(echo -e "$SS_STATUS")"
        echo -e "  HTTP/SOCKS    $(echo -e "$PROXY_STATUS")"
        echo -e "  家宽中转      $(echo -e "$LANDING_STATUS")"
        echo -e "  Realm TCP     $(echo -e "$REALM_STATUS")"
        echo -e "  EUserv HY2    $(echo -e "$EUSERV_STATUS")"
    fi
    print_rule 1
}

select_protocol_and_run() {
    local _title="$1" _action="${2:-}" _show_proxy=1 _range="0-8"
    case "$_action" in
        mihomo|clash|surfboard|shadowrocket|loon|quantumult|quantumultx) _show_proxy=0; _range="0-7" ;;
    esac
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}${_title}${PLAIN}"
        echo ""
        menu_item 1 "VLESS + REALITY + Vision"
        menu_item 2 "AnyTLS"
        menu_item 3 "Hysteria2"
        menu_item 4 "Shadowsocks"
        if [ "$_show_proxy" = "1" ]; then
            menu_item 5 "HTTP/SOCKS 代理"
            menu_item 6 "家宽 / 落地中转（线路机 + 落地机）"
            menu_item 7 "Realm TCP 中转"
            menu_item 8 "EUserv IPv6-only HY2"
        else
            menu_item 5 "家宽 / 落地中转（线路机 + 落地机）"
            menu_item 6 "Realm TCP 中转"
            menu_item 7 "EUserv IPv6-only HY2"
            echo -e "  ${DIM}（HTTP/SOCKS 仅支持 URI / 二维码导出）${PLAIN}"
        fi
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择协议 [${_range}]: " p
        case "$p" in
            1) run_script "VLESS" "$VLESS_URL" "$_action"; return ;;
            2) run_script "AnyTLS" "$ANYTLS_URL" "$_action"; return ;;
            3) run_script "Hysteria2" "$HY2_URL" "$_action"; return ;;
            4) run_script "Shadowsocks" "$SS_URL" "$_action"; return ;;
            5)
                if [ "$_show_proxy" = "1" ]; then
                    run_script "HTTP/SOCKS" "$PROXY_URL" "$_action"
                else
                    run_script "家宽中转" "$LANDING_URL" "$_action"
                fi
                return
                ;;
            6)
                if [ "$_show_proxy" = "1" ]; then
                    run_script "家宽中转" "$LANDING_URL" "$_action"
                else
                    run_script "Realm TCP 中转" "$REALM_URL" "$_action"
                fi
                return
                ;;
            7)
                if [ "$_show_proxy" = "1" ]; then
                    run_script "Realm TCP 中转" "$REALM_URL" "$_action"
                else
                    run_script "EUserv IPv6 HY2" "$EUSERV_URL" "$_action"
                fi
                return
                ;;
            8)
                if [ "$_show_proxy" = "1" ]; then
                    run_script "EUserv IPv6 HY2" "$EUSERV_URL" "$_action"; return
                fi
                echo -e "${RED}无效选项${PLAIN}"; sleep 1
                ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

install_menu() {
    select_protocol_and_run "安装 / 重装协议" "install"
}

node_info_menu() {
    select_protocol_and_run "查看节点信息" "info"
}

export_config_menu() {
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}导出客户端配置${PLAIN}"
        echo -e "${DIM}选择格式后只输出对应配置；需要全部格式请选 [7]。${PLAIN}"
        echo ""
        menu_item 1 "URI 分享链接"
        menu_item 2 "Mihomo / Clash Meta / Clash Verge 单行配置"
        menu_item 3 "Surfboard 配置"
        menu_item 4 "Shadowrocket 配置"
        menu_item 5 "Loon 配置"
        menu_item 6 "Quantumult X 配置"
        menu_item 7 "全部输出"
        menu_item 0 "返回"
        echo ""
        echo -e "  ${DIM}提示: HTTP/SOCKS 仅支持 [1] URI 与二维码菜单；选 [2]-[6] 时不会列出该协议。${PLAIN}"
        echo ""
        read -r -p "  请选择导出格式 [0-7]: " fmt
        case "$fmt" in
            1) select_protocol_and_run "选择协议以导出 URI 分享链接" "uri"; return ;;
            2) select_protocol_and_run "选择协议以导出 Mihomo / Clash 配置" "mihomo"; return ;;
            3) select_protocol_and_run "选择协议以导出 Surfboard 配置" "surfboard"; return ;;
            4) select_protocol_and_run "选择协议以导出 Shadowrocket 配置" "shadowrocket"; return ;;
            5) select_protocol_and_run "选择协议以导出 Loon 配置" "loon"; return ;;
            6) select_protocol_and_run "选择协议以导出 Quantumult X 配置" "quantumult"; return ;;
            7) select_protocol_and_run "选择协议以导出全部配置" "info"; return ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

list_listening_ports() {
    echo -e "\n${WHITE}${BOLD}监听端口${PLAIN}"
    print_rule 0
    if command -v ss >/dev/null 2>&1; then
        ss -tulnp 2>/dev/null | head -30
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tulnp 2>/dev/null | head -30
    else
        echo -e "${YELLOW}[WARN] 未找到 ss/netstat，无法查看监听端口${PLAIN}"
    fi
}

show_all_services() {
    get_status
    echo -e "VLESS       : $(echo -e "$VLESS_STATUS")"
    echo -e "AnyTLS      : $(echo -e "$ANYTLS_STATUS")"
    echo -e "Hysteria2   : $(echo -e "$HY2_STATUS")"
    echo -e "Shadowsocks : $(echo -e "$SS_STATUS")"
    echo -e "HTTP/SOCKS  : $(echo -e "$PROXY_STATUS")"
    echo -e "家宽中转    : $(echo -e "$LANDING_STATUS")"
    echo -e "Realm TCP   : $(echo -e "$REALM_STATUS")"
    echo -e "EUserv HY2  : $(echo -e "$EUSERV_STATUS")"
}

protocol_service_menu() {
    local _label="$1" _service="$2" _pidfile="$3" _log="$4" _script_name="$5" _script_url="$6"
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}${_label} 服务管理${PLAIN}"
        service_active "$_service" "$_pidfile" \
            && echo -e "当前状态: ${GREEN}运行中${PLAIN}" \
            || echo -e "当前状态: ${YELLOW}未运行 / 未安装${PLAIN}"
        echo ""
        menu_item 1 "查看状态"
        menu_item 2 "启动服务"
        menu_item 3 "停止服务"
        menu_item 4 "重启服务"
        menu_item 5 "查看日志"
        menu_item 6 "查看监听端口"
        menu_item 7 "修改配置"
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择 [0-7]: " opt
        case "$opt" in
            1) show_all_services; pause_return ;;
            2) service_action "$_service" start "$_pidfile" && echo -e "${GREEN}[OK] 服务已启动${PLAIN}" || echo -e "${RED}[ERROR] 启动失败${PLAIN}"; pause_return ;;
            3) service_action "$_service" stop "$_pidfile" && echo -e "${GREEN}[OK] 服务已停止${PLAIN}" || echo -e "${RED}[ERROR] 停止失败${PLAIN}"; pause_return ;;
            4)
                if service_action "$_service" restart "$_pidfile"; then
                    sleep 1
                    service_active "$_service" "$_pidfile" && echo -e "${GREEN}[OK] 服务已重启${PLAIN}" || { echo -e "${RED}[ERROR] 重启后未运行，最近日志：${PLAIN}"; service_logs "$_service" "$_log"; }
                else
                    echo -e "${RED}[ERROR] 重启失败，最近日志：${PLAIN}"
                    service_logs "$_service" "$_log"
                fi
                pause_return
                ;;
            5) service_logs "$_service" "$_log"; pause_return ;;
            6) list_listening_ports; pause_return ;;
            7)
                echo -e "${YELLOW}[WARN] 修改配置前如需 VPS 配置备份，请先到“备份 / 恢复”手动创建。${PLAIN}"
                sleep 1
                run_script "$_script_name" "$_script_url" "manage"
                ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

service_management_menu() {
    local MENU_KEY_WIDTH=2
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}服务管理${PLAIN}"
        echo ""
        menu_item 1 "VLESS 服务管理"
        menu_item 2 "AnyTLS 服务管理"
        menu_item 3 "Hysteria2 服务管理"
        menu_item 4 "Shadowsocks 服务管理"
        menu_item 5 "HTTP/SOCKS 服务管理"
        menu_item 6 "EUserv HY2 服务管理"
        menu_item 7 "查看所有服务状态"
        menu_item 8 "查看监听端口"
        menu_item 9 "查看最近日志"
        menu_item 10 "家宽中转服务管理"
        menu_item 11 "Realm TCP 服务管理"
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择 [0-11]: " opt
        case "$opt" in
            1) protocol_service_menu "VLESS" "vless-server" "/var/run/vless-server.pid" "/var/log/vless-server.log" "VLESS" "$VLESS_URL" ;;
            2) protocol_service_menu "AnyTLS" "anytls-server" "/var/run/anytls-server.pid" "/var/log/anytls-server.log" "AnyTLS" "$ANYTLS_URL" ;;
            3) protocol_service_menu "Hysteria2" "hysteria-server" "/var/run/hysteria.pid" "/var/log/hysteria.log" "Hysteria2" "$HY2_URL" ;;
            4) protocol_service_menu "Shadowsocks" "shadowsocks-server" "/var/run/ssserver.pid" "/var/log/ssserver.log" "Shadowsocks" "$SS_URL" ;;
            5) protocol_service_menu "HTTP/SOCKS" "proxy-server" "/var/run/proxy-server.pid" "/var/log/proxy-server.log" "HTTP/SOCKS" "$PROXY_URL" ;;
            6) protocol_service_menu "EUserv HY2" "hysteria-server" "/var/run/hysteria.pid" "/var/log/hysteria.log" "EUserv IPv6 HY2" "$EUSERV_URL" ;;
            7) show_all_services; pause_return ;;
            8) list_listening_ports; pause_return ;;
            9)
                echo -e "${WHITE}${BOLD}最近日志${PLAIN}"
                service_logs vless-server /var/log/vless-server.log
                service_logs anytls-server /var/log/anytls-server.log
                service_logs hysteria-server /var/log/hysteria.log
                service_logs shadowsocks-server /var/log/ssserver.log
                service_logs proxy-server /var/log/proxy-server.log
                service_logs landing-server /var/log/landing-server.log
                service_logs realm /var/log/realm.log
                pause_return
                ;;
            10) protocol_service_menu "家宽中转" "landing-server" "/var/run/landing-server.pid" "/var/log/landing-server.log" "家宽中转" "$LANDING_URL" ;;
            11) protocol_service_menu "Realm TCP" "realm" "/var/run/realm.pid" "/var/log/realm.log" "Realm TCP 中转" "$REALM_URL" ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

qrcode_menu() {
    select_protocol_and_run "生成二维码" "qrcode"
}

system_detect() {
    local _diag_ip=""
    show_header
    # 检测要看实时结果：重新探测 IP / 地区并刷新首页缓存。
    load_net_info 1
    get_status
    echo -e "${WHITE}${BOLD}系统检测${PLAIN}"
    print_rule 0
    echo "OS       : ${OS_INFO}"
    echo "Arch     : ${ARCH_INFO}"
    echo "Kernel   : ${KERNEL_INFO}"
    echo "IPv4     : ${NET_IPV4}"
    echo "IPv6     : ${NET_IPV6}"
    echo "Country  : ${COUNTRY_INFO}"
    if [ -x /usr/local/bin/sing-box ]; then
        echo "sing-box : installed, $(/usr/local/bin/sing-box version 2>/dev/null | head -1)"
    else
        echo "sing-box : not installed"
    fi
    [ -x /usr/local/bin/hysteria ] && echo "hysteria : $(/usr/local/bin/hysteria version 2>/dev/null | head -1)" || echo "hysteria : not installed"
    [ -x /usr/local/bin/ssserver ] && echo "ssserver : $(/usr/local/bin/ssserver --version 2>/dev/null | head -1)" || echo "ssserver : not installed"
    echo "VLESS    : $(echo -e "$VLESS_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "AnyTLS   : $(echo -e "$ANYTLS_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "HY2      : $(echo -e "$HY2_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "SS       : $(echo -e "$SS_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "HTTP/SOCKS: $(echo -e "$PROXY_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "Landing  : $(echo -e "$LANDING_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "Realm    : $(echo -e "$REALM_STATUS" | sed 's/\x1b\[[0-9;]*m//g')"
    echo "BBR      : ${BBR_STATUS}"
    echo "Time     : $(date '+%F %T %Z')"
    echo "Disk     : $(df -h / 2>/dev/null | awk 'NR==2 {print $3" / "$2" ("$5" used)"}')"
    echo "Memory   : $(awk '/MemTotal/ {t=$2} /MemAvailable/ {a=$2} END { if (t) printf "%.0fMB / %.0fMB", (t-a)/1024, t/1024 }' /proc/meminfo 2>/dev/null)"
    echo "Load     : $(uptime 2>/dev/null | awk -F'load average:' '{print $2}' | awk '{$1=$1; print}')"
    print_rule 0
    list_listening_ports
    print_rule 0
    echo -ne "IPv4 网络: "
    # 单一探测站被阻断会误报「网络不通」，把用户引向错误方向。
    _diag_ip=$(probe_public_ip 4 2>/dev/null || true)
    [ -n "$_diag_ip" ] && echo "OK (${_diag_ip})" || echo "FAILED"
    echo -ne "IPv6 网络: "
    _diag_ip=$(probe_public_ip 6 2>/dev/null || true)
    [ -n "$_diag_ip" ] && echo "OK (${_diag_ip})" || echo "FAILED"
    pause_return
}

show_bbr_detail() {
    local _cc _qdisc _avail
    _cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    _qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    _avail=$(cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null)
    echo -e "  拥塞控制算法: ${YELLOW}${_cc:-未知}${PLAIN}"
    echo -e "  队列调度算法: ${YELLOW}${_qdisc:-未知}${PLAIN}"
    echo -e "  可用算法    : ${SKYBLUE}${_avail:-未知}${PLAIN}"
    if [ "${_cc:-}" = "bbr" ] && [ "${_qdisc:-}" = "fq" ]; then
        echo -e "  标准 BBR    : ${GREEN}已启用 (bbr + fq)${PLAIN}"
    elif [ "${_cc:-}" = "bbr" ]; then
        echo -e "  标准 BBR    : ${YELLOW}部分启用 (bbr / ${_qdisc:-未知})${PLAIN}"
    else
        echo -e "  标准 BBR    : ${RED}未启用${PLAIN}"
    fi
}

enable_standard_bbr() {
    show_header
    echo -e "${WHITE}${BOLD}开启标准 BBR + fq${PLAIN}"
    echo -e "${DIM}仅手动启用，不会在安装协议时默认修改系统 TCP 参数。${PLAIN}"
    echo -e "${DIM}适合 VLESS / AnyTLS / Shadowsocks 等 TCP 代理；Hysteria2 主要走 UDP，收益不一定明显。${PLAIN}"
    print_rule 0

    local _kver _kmaj _kmin _cc _qdisc _sysctl_conf
    _kver=$(uname -r)
    _kmaj=$(echo "$_kver" | cut -d. -f1)
    _kmin=$(echo "$_kver" | cut -d. -f2)
    echo -e "  当前内核: ${YELLOW}${_kver}${PLAIN}"
    show_bbr_detail

    if [ "${_kmaj:-0}" -lt 4 ] || { [ "${_kmaj:-0}" -eq 4 ] && [ "${_kmin:-0}" -lt 9 ]; }; then
        echo -e "${RED}[ERROR] 内核版本低于 4.9，不支持标准 BBR。${PLAIN}"
        pause_return
        return 1
    fi

    confirm_action "确认开启标准 BBR + fq" || { pause_return; return 1; }
    modprobe tcp_bbr 2>/dev/null || true

    _sysctl_conf="/etc/sysctl.d/99-singbox-tools-bbr.conf"
    cat > "$_sysctl_conf" <<EOF
# Proxy Suite - 标准 BBR 优化
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF

    sysctl -p "$_sysctl_conf" >/dev/null 2>&1
    _cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    _qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)
    if [ "$_cc" = "bbr" ] && [ "$_qdisc" = "fq" ]; then
        echo -e "${GREEN}[OK] 标准 BBR + fq 已启用，配置写入 ${_sysctl_conf}${PLAIN}"
    elif [ "$_cc" = "bbr" ]; then
        echo -e "${YELLOW}[WARN] BBR 已启用，但队列算法为 ${_qdisc:-未知}，请检查内核是否支持 fq。${PLAIN}"
    else
        echo -e "${RED}[ERROR] BBR 未生效，请检查内核是否支持 tcp_bbr。${PLAIN}"
    fi
    pause_return
}

security_audit() {
    show_header
    echo -e "${WHITE}${BOLD}安全与滥用自查（Open Proxy / 高频回源排查）${PLAIN}"
    print_rule 0

    echo -e "\n${YELLOW}${BOLD}[1/3] 监听端口审计${PLAIN}"
    if command -v ss >/dev/null 2>&1; then
        ss -tulnp 2>/dev/null | head -30
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tulnp 2>/dev/null | head -30
    else
        echo -e "  ${YELLOW}[WARN] 未找到 ss/netstat，跳过端口检查${PLAIN}"
    fi

    echo -e "\n${YELLOW}${BOLD}[2/3] 外部活跃连接 Top 10 远端 IP（ESTABLISHED）${PLAIN}"
    if command -v ss >/dev/null 2>&1; then
        local _top_ips
        _top_ips=$(ss -antn state established 2>/dev/null | awk '
            NR > 1 {
                peer = $4
                if (peer == "" || peer ~ /^127\./ || peer ~ /^\[::1\]:/ || peer ~ /^::1:/) next
                sub(/:[0-9]+$/, "", peer)
                gsub(/^\[|\]$/, "", peer)
                if (peer != "") count[peer]++
            }
            END {
                for (ip in count) printf "%6d  %s\n", count[ip], ip
            }
        ' | sort -rn | head -10)
        if [ -n "$_top_ips" ]; then
            printf '%s\n' "$_top_ips" | while IFS= read -r _line; do
                local _cnt
                _cnt=$(printf '%s' "$_line" | awk '{print $1}')
                if [ "${_cnt:-0}" -ge 50 ]; then
                    echo -e "  ${RED}${_line}  [高并发告警]${PLAIN}"
                else
                    echo -e "  ${WHITE}${_line}${PLAIN}"
                fi
            done
        else
            echo -e "  ${GREEN}[OK] 当前无外部活跃 TCP 连接${PLAIN}"
        fi
    else
        echo -e "  ${YELLOW}[WARN] 未找到 ss，跳过活跃连接统计${PLAIN}"
    fi

    echo -e "\n${YELLOW}${BOLD}[3/3] 本机代理配置合规扫描${PLAIN}"
    local _issues=0 _cfg _perm
    for _cfg in /etc/sing-box/*.json; do
        [ -f "$_cfg" ] || continue
        if grep -qE '"type":[[:space:]]*"(mixed|socks|http)"' "$_cfg" && ! grep -q '"users"' "$_cfg"; then
            echo -e "  ${RED}[高危] ${_cfg} 存在无认证 HTTP/SOCKS 入站（Open Proxy 风险）${PLAIN}"
            _issues=$((_issues + 1))
        fi
        if grep -q '"reality"' "$_cfg"; then
            if grep -qiE '"server":[[:space:]]*"([^"]*\.)?(cloudflare\.(com|net)|workers\.dev|pages\.dev)"' "$_cfg"; then
                echo -e "  ${RED}[高危] ${_cfg} REALITY 回落目标指向 Cloudflare，易触发高频回源滥用告警${PLAIN}"
                _issues=$((_issues + 1))
            fi
            if ! grep -q '"max_time_difference"' "$_cfg"; then
                echo -e "  ${YELLOW}[建议] ${_cfg} REALITY 未配置 max_time_difference，建议补充 \"1m\"${PLAIN}"
                _issues=$((_issues + 1))
            fi
        fi
        _perm=$(stat -c '%a' "$_cfg" 2>/dev/null || true)
        if [ -n "$_perm" ] && [ "$_perm" != "600" ]; then
            echo -e "  ${YELLOW}[建议] ${_cfg} 权限为 ${_perm}，建议收紧为 600（chmod 600 ${_cfg}）${PLAIN}"
            _issues=$((_issues + 1))
        fi
    done

    for _cfg in /etc/hysteria/config.yaml /etc/hysteria2/config.yaml; do
        [ -f "$_cfg" ] || continue
        if grep -qE '^[[:space:]]*type:[[:space:]]*proxy([[:space:]]|$)' "$_cfg"; then
            echo -e "  ${YELLOW}[警告] ${_cfg} 启用了 masquerade.type: proxy，被扫描时可能产生高频回源流量，建议改用 type: string${PLAIN}"
            _issues=$((_issues + 1))
        fi
        _perm=$(stat -c '%a' "$_cfg" 2>/dev/null || true)
        if [ -n "$_perm" ] && [ "$_perm" != "600" ]; then
            echo -e "  ${YELLOW}[建议] ${_cfg} 权限为 ${_perm}，建议收紧为 600（chmod 600 ${_cfg}）${PLAIN}"
            _issues=$((_issues + 1))
        fi
    done

    if [ "$_issues" -eq 0 ]; then
        echo -e "  ${GREEN}[OK] 未发现开放代理或高危回源配置隐患${PLAIN}"
    else
        echo -e "\n  ${YELLOW}共发现 ${_issues} 项待关注安全项，请按提示及时整改。${PLAIN}"
    fi
    pause_return
}

system_tools_menu() {
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}系统检测 / BBR 优化${PLAIN}"
        echo -e "${DIM}默认只展示状态；需要时手动开启标准 bbr + fq 或执行安全自查。${PLAIN}"
        echo ""
        menu_item 1 "系统检测"
        menu_item 2 "查看 BBR 状态"
        menu_item 3 "开启标准 BBR + fq"
        menu_item 4 "安全与滥用自查"
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择 [0-4]: " opt
        case "$opt" in
            1) system_detect ;;
            2) show_header; echo -e "${WHITE}${BOLD}BBR 状态${PLAIN}"; show_bbr_detail; pause_return ;;
            3) enable_standard_bbr ;;
            4) security_audit ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

backup_config() {
    mkdir -p "$BACKUP_DIR"
    local _file="${BACKUP_DIR}/backup-$(date '+%Y%m%d-%H%M%S').tar.gz"
    LAST_BACKUP_FILE=""
    local _items=""
    [ -d /etc/sing-box ] && _items="${_items} etc/sing-box"
    [ -d /etc/hysteria ] && _items="${_items} etc/hysteria"
    [ -d /etc/proxy-suite ] && _items="${_items} etc/proxy-suite"
    [ -d /etc/shadowsocks-rust ] && _items="${_items} etc/shadowsocks-rust"
    [ -d /etc/realm ] && _items="${_items} etc/realm"
    [ -f /etc/shadowsocks.json ] && _items="${_items} etc/shadowsocks.json"
    [ -f /etc/systemd/system/vless-server.service ] && _items="${_items} etc/systemd/system/vless-server.service"
    [ -f /etc/systemd/system/anytls-server.service ] && _items="${_items} etc/systemd/system/anytls-server.service"
    [ -f /etc/systemd/system/proxy-server.service ] && _items="${_items} etc/systemd/system/proxy-server.service"
    [ -f /etc/systemd/system/landing-server.service ] && _items="${_items} etc/systemd/system/landing-server.service"
    [ -f /etc/systemd/system/realm.service ] && _items="${_items} etc/systemd/system/realm.service"
    [ -f /etc/systemd/system/realm-node.service ] && _items="${_items} etc/systemd/system/realm-node.service"
    [ -f /etc/systemd/system/hysteria-server.service ] && _items="${_items} etc/systemd/system/hysteria-server.service"
    [ -f /etc/systemd/system/shadowsocks-server.service ] && _items="${_items} etc/systemd/system/shadowsocks-server.service"
    [ -f /etc/init.d/vless-server ] && _items="${_items} etc/init.d/vless-server"
    [ -f /etc/init.d/anytls-server ] && _items="${_items} etc/init.d/anytls-server"
    [ -f /etc/init.d/proxy-server ] && _items="${_items} etc/init.d/proxy-server"
    [ -f /etc/init.d/landing-server ] && _items="${_items} etc/init.d/landing-server"
    [ -f /etc/init.d/realm ] && _items="${_items} etc/init.d/realm"
    [ -f /etc/init.d/realm-node ] && _items="${_items} etc/init.d/realm-node"
    [ -f /etc/init.d/hysteria-server ] && _items="${_items} etc/init.d/hysteria-server"
    [ -f /etc/init.d/shadowsocks-server ] && _items="${_items} etc/init.d/shadowsocks-server"
    [ -f /etc/sysctl.conf ] && _items="${_items} etc/sysctl.conf"
    [ -f /etc/sysctl.d/99-singbox-tools-bbr.conf ] && _items="${_items} etc/sysctl.d/99-singbox-tools-bbr.conf"
    [ -f /etc/sysctl.d/99-hysteria-bbr.conf ] && _items="${_items} etc/sysctl.d/99-hysteria-bbr.conf"
    [ -f /etc/sysctl.d/99-ss-bbr.conf ] && _items="${_items} etc/sysctl.d/99-ss-bbr.conf"
    [ -f /etc/sysctl.d/99-euserv-bbr.conf ] && _items="${_items} etc/sysctl.d/99-euserv-bbr.conf"
    if [ -z "$_items" ]; then
        echo -e "${YELLOW}[WARN] 未找到可备份配置${PLAIN}"
        return 1
    fi
    ( cd / && tar -czf "$_file" $_items 2>/dev/null ) || {
        echo -e "${RED}[ERROR] 备份失败${PLAIN}"
        return 1
    }
    LAST_BACKUP_FILE="$_file"
    printf '%s\n' "script_version=v2.6.4" > "${BACKUP_DIR}/latest-version.txt"
    echo -e "${GREEN}[OK] VPS 配置备份完成: ${_file}${PLAIN}"
}

list_backup_archives() {
    mkdir -p "$BACKUP_DIR"
    find "$BACKUP_DIR" -maxdepth 1 -type f -name 'backup-*.tar.gz' 2>/dev/null | sort
}

show_backup_archives() {
    local _list _file
    _list=$(list_backup_archives)
    [ -n "$_list" ] || { echo -e "${YELLOW}[WARN] 暂无备份${PLAIN}"; return 1; }
    printf '%s\n' "$_list" | while IFS= read -r _file; do
        [ -f "$_file" ] && ls -lh "$_file"
    done
}

# 恢复归档允许出现的顶层前缀。备份只收 etc/ 下的配置，
# 而 restore_config 以 root 身份把归档解到 /，放行越界成员等于任意文件写入。
RESTORE_ALLOWED_PREFIX="etc/"

# 解包前完成全部校验。gzip 与 tar 的完整性要读到末尾才能确认：
# 截断归档若直接解包，会先写入一部分再失败，留下半还原状态。
validate_backup_archive() {
    local _file="$1" _members _bad
    if ! tar -tzf "$_file" >/dev/null 2>&1; then
        echo -e "${RED}[ERROR] 备份文件损坏或不是有效的 tar.gz${PLAIN}"
        return 1
    fi
    _members=$(tar -tzf "$_file" 2>/dev/null)
    if [ -z "$_members" ]; then
        echo -e "${RED}[ERROR] 备份文件为空${PLAIN}"
        return 1
    fi
    _bad=$(printf '%s\n' "$_members" | awk -v pfx="$RESTORE_ALLOWED_PREFIX" '
        /^\// { print; exit }
        /(^|\/)\.\.(\/|$)/ { print; exit }
        index($0, pfx) != 1 { print; exit }
    ')
    if [ -n "$_bad" ]; then
        echo -e "${RED}[ERROR] 备份包含越界或非配置路径，已拒绝: ${_bad}${PLAIN}"
        return 1
    fi
    return 0
}

# 恢复后只重启确实已安装的服务，并如实报告失败。
# 无条件 restart 全部五个服务会把"未安装"也算成失败，
# 而一律 || true 又会在服务起不来时谎报恢复成功。
restart_restored_services() {
    local _entry _svc _pid _failed=""
    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload
    for _entry in \
        "vless-server /var/run/vless-server.pid" \
        "anytls-server /var/run/anytls-server.pid" \
        "proxy-server /var/run/proxy-server.pid" \
        "landing-server /var/run/landing-server.pid" \
        "realm /var/run/realm.pid" \
        "realm-node /var/run/realm-node.pid" \
        "hysteria-server /var/run/hysteria.pid" \
        "shadowsocks-server /var/run/ssserver.pid"
    do
        _svc="${_entry%% *}"
        _pid="${_entry##* }"
        [ -f "/etc/systemd/system/${_svc}.service" ] || [ -f "/etc/init.d/${_svc}" ] || continue
        service_action "$_svc" restart "$_pid" >/dev/null 2>&1 || _failed="${_failed} ${_svc}"
    done
    if [ -n "$_failed" ]; then
        echo -e "${RED}[WARN] 以下服务重启失败，请检查配置和日志:${_failed}${PLAIN}"
        return 1
    fi
    return 0
}

restore_config() {
    mkdir -p "$BACKUP_DIR"
    echo -e "${WHITE}${BOLD}备份列表${PLAIN}"
    show_backup_archives || return 1
    echo ""
    read -r -p "请输入要恢复的完整备份路径: " _file
    [ -f "$_file" ] || { echo -e "${RED}[ERROR] 备份文件不存在${PLAIN}"; return 1; }

    validate_backup_archive "$_file" || return 1

    # 若本机已有配置则先自动备份以支持失败回滚；全新无配置主机允许直接恢复。
    local _has_existing=0 _p
    for _p in /etc/sing-box /etc/hysteria /etc/proxy-suite /etc/shadowsocks-rust /etc/realm /etc/shadowsocks.json; do
        if [ -e "$_p" ]; then
            _has_existing=1
            break
        fi
    done
    LAST_BACKUP_FILE=""
    if [ "$_has_existing" = "1" ]; then
        echo -e "${YELLOW}[WARN] 恢复前将自动备份当前配置${PLAIN}"
        if ! backup_config; then
            echo -e "${RED}[ERROR] 无法备份当前配置，已取消恢复（未做任何改动）${PLAIN}"
            return 1
        fi
    else
        echo -e "${DIM}[INFO] 当前主机尚无已有协议配置，将直接恢复归档${PLAIN}"
    fi
    local _safety="$LAST_BACKUP_FILE"

    if ! tar -xzf "$_file" -C / 2>/dev/null; then
        echo -e "${RED}[ERROR] 恢复失败，正在回滚到恢复前状态...${PLAIN}"
        if [ -n "$_safety" ] && [ -f "$_safety" ] && tar -xzf "$_safety" -C / 2>/dev/null; then
            restart_restored_services || true
            echo -e "${YELLOW}已回滚到恢复前配置${PLAIN}"
        else
            echo -e "${RED}回滚失败：请手动解包 ${_safety:-${BACKUP_DIR} 下最新备份} 到 /${PLAIN}"
        fi
        return 1
    fi

    if restart_restored_services; then
        echo -e "${GREEN}[OK] 恢复完成，相关服务已重启${PLAIN}"
    else
        echo -e "${YELLOW}[WARN] 配置已恢复，但部分服务未能启动${PLAIN}"
        return 1
    fi
}

backup_restore_menu() {
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}备份 / 恢复${PLAIN}"
        echo ""
        menu_item 1 "备份当前配置"
        menu_item 2 "查看备份列表"
        menu_item 3 "恢复指定备份"
        menu_item 4 "删除旧备份"
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择 [0-4]: " opt
        case "$opt" in
            1) backup_config; pause_return ;;
            2) show_backup_archives; pause_return ;;
            3) restore_config; pause_return ;;
            4)
                mkdir -p "$BACKUP_DIR"
                read -r -p "确认删除 30 天前备份？[y/N]: " c
                case "$c" in
                    [yY]) find "$BACKUP_DIR" -maxdepth 1 -name 'backup-*.tar.gz' -type f -mtime +30 -print -delete ;;
                    *) echo "已取消。" ;;
                esac
                pause_return
                ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

download_script_to_cache() {
    local _name="$1" _url="$2" _dest="${SCRIPT_CACHE_DIR}/${_name}"
    mkdir -p "$SCRIPT_CACHE_DIR"
    install_curl_if_missing || return 1
    if ! curl -fsSL --connect-timeout 15 --max-time 60 "$_url" -o "$_dest.tmp" 2>/dev/null; then
        rm -f "$_dest.tmp"
        return 1
    fi
    [ -s "$_dest.tmp" ] || { rm -f "$_dest.tmp"; return 1; }
    bash -n "$_dest.tmp" 2>/dev/null || { rm -f "$_dest.tmp"; return 1; }
    mv -f "$_dest.tmp" "$_dest"
    chmod +x "$_dest"
    echo -e "${GREEN}[OK] 已更新缓存脚本: ${_dest}${PLAIN}"
}

confirm_action() {
    local _prompt="$1" _answer
    read -r -p "${_prompt} [y/N]: " _answer
    case "$_answer" in
        y|Y|yes|YES|Yes) return 0 ;;
        *) echo "已取消。"; return 1 ;;
    esac
}

run_upgrade_action() {
    local _name="$1" _url="$2" _status
    echo -e "${YELLOW}[INFO] 升级前建议确认当前节点可用；如需 VPS 配置备份，请先在“备份 / 恢复”中手动创建。${PLAIN}"
    confirm_action "确认升级 ${_name} 核心" || { pause_return; return 1; }
    run_script "$_name" "$_url" "upgrade"
    _status=$?
    if [ "$_status" -eq 0 ]; then
        echo -e "${GREEN}[OK] ${_name} 升级流程已完成${PLAIN}"
    else
        echo -e "${RED}[ERROR] ${_name} 升级流程失败，建议查看对应协议日志。${PLAIN}"
    fi
    pause_return
    return "$_status"
}

run_uninstall_action() {
    local _name="$1" _url="$2" _status
    echo -e "${RED}[WARN] 卸载会停止并移除 ${_name} 相关服务与配置。${PLAIN}"
    confirm_action "确认卸载 ${_name}" || { pause_return; return 1; }
    run_script "$_name" "$_url" "uninstall"
    _status=$?
    if [ "$_status" -eq 0 ]; then
        echo -e "${GREEN}[OK] ${_name} 卸载流程已完成${PLAIN}"
    else
        echo -e "${RED}[ERROR] ${_name} 卸载流程失败，请查看输出并手动复查残留。${PLAIN}"
    fi
    pause_return
    return "$_status"
}

upgrade_all_cores() {
    local _failed=0 _total=5
    echo -e "${YELLOW}[INFO] 将依次升级 VLESS、AnyTLS、Hysteria2、Shadowsocks-Rust、HTTP/SOCKS 核心。${PLAIN}"
    echo -e "${YELLOW}[INFO] 如需 VPS 配置备份，请先在“备份 / 恢复”中手动创建。${PLAIN}"
    confirm_action "确认批量升级全部核心" || { pause_return; return 1; }
    run_script "VLESS" "$VLESS_URL" "upgrade" || _failed=$((_failed + 1))
    run_script "AnyTLS" "$ANYTLS_URL" "upgrade" || _failed=$((_failed + 1))
    run_script "Hysteria2" "$HY2_URL" "upgrade" || _failed=$((_failed + 1))
    run_script "Shadowsocks" "$SS_URL" "upgrade" || _failed=$((_failed + 1))
    run_script "HTTP/SOCKS" "$PROXY_URL" "upgrade" || _failed=$((_failed + 1))
    if [ "$_failed" -eq 0 ]; then
        echo -e "${GREEN}[OK] 全部核心升级完成（${_total}/${_total}）${PLAIN}"
        pause_return
        return 0
    fi
    echo -e "${YELLOW}[WARN] 批量升级完成，但有 ${_failed} 项失败。请查看上方输出。${PLAIN}"
    pause_return
    return 1
}

uninstall_all_protocols() {
    local _failed=0 _total=6
    echo -e "${RED}[WARN] 将依次卸载 VLESS、AnyTLS、Hysteria2、Shadowsocks、HTTP/SOCKS、EUserv HY2。${PLAIN}"
    echo -e "${DIM}家宽中转与 Realm TCP 中转可能提示落地机 SSH 密码，请在卸载中心单独卸载。${PLAIN}"
    echo -e "${YELLOW}[INFO] 如需 VPS 配置备份，请先在“备份 / 恢复”中手动创建。${PLAIN}"
    confirm_action "确认批量卸载全部协议" || { pause_return; return 1; }
    run_script "VLESS" "$VLESS_URL" "uninstall" || _failed=$((_failed + 1))
    run_script "AnyTLS" "$ANYTLS_URL" "uninstall" || _failed=$((_failed + 1))
    run_script "Hysteria2" "$HY2_URL" "uninstall" || _failed=$((_failed + 1))
    run_script "Shadowsocks" "$SS_URL" "uninstall" || _failed=$((_failed + 1))
    run_script "HTTP/SOCKS" "$PROXY_URL" "uninstall" || _failed=$((_failed + 1))
    run_script "EUserv IPv6 HY2" "$EUSERV_URL" "uninstall" || _failed=$((_failed + 1))
    if [ "$_failed" -eq 0 ]; then
        echo -e "${GREEN}[OK] 全部协议卸载完成（${_total}/${_total}）${PLAIN}"
        pause_return
        return 0
    fi
    echo -e "${YELLOW}[WARN] 批量卸载完成，但有 ${_failed} 项失败。请查看上方输出。${PLAIN}"
    pause_return
    return 1
}

update_menu() {
    local MENU_KEY_WIDTH=2
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}更新 / 升级中心${PLAIN}"
        echo -e "${DIM}脚本缓存 = 刷新菜单脚本；核心升级 = 更新已安装服务二进制。${PLAIN}"
        echo ""
        menu_item 1 "刷新 install.sh 主入口缓存"
        menu_item 2 "升级 VLESS 核心"
        menu_item 3 "升级 AnyTLS 核心"
        menu_item 4 "升级 Hysteria2 核心"
        menu_item 5 "升级 Shadowsocks-Rust 核心"
        menu_item 6 "升级 HTTP/SOCKS 核心"
        menu_item 7 "刷新全部脚本缓存"
        menu_item 8 "升级全部核心（VLESS/AnyTLS/HY2/SS/HTTP/SOCKS）"
        menu_item 9 "升级家宽中转核心（可同时升级落地机）"
        menu_item 10 "升级 Realm 二进制"
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择 [0-10]: " opt
        case "$opt" in
            1)
                if download_script_to_cache install.sh "$INSTALL_URL"; then
                    echo -e "${GREEN}[OK] 主入口已刷新到缓存: ${SCRIPT_CACHE_DIR}/install.sh${PLAIN}"
                    echo -e "${DIM}远程运行模式会在每次执行时从 GitHub main 拉取最新 install.sh，无需原地覆盖当前进程。${PLAIN}"
                else
                    echo -e "${RED}[ERROR] 主入口缓存刷新失败，请检查 GitHub raw 访问${PLAIN}"
                fi
                pause_return
                ;;
            2) run_upgrade_action "VLESS" "$VLESS_URL" ;;
            3) run_upgrade_action "AnyTLS" "$ANYTLS_URL" ;;
            4) run_upgrade_action "Hysteria2" "$HY2_URL" ;;
            5) run_upgrade_action "Shadowsocks" "$SS_URL" ;;
            6) run_upgrade_action "HTTP/SOCKS" "$PROXY_URL" ;;
            7)
                local _ok=1
                download_script_to_cache install.sh "$INSTALL_URL" || { echo -e "${RED}[ERROR] install.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache vless.sh "$VLESS_URL" || { echo -e "${RED}[ERROR] vless.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache anytls.sh "$ANYTLS_URL" || { echo -e "${RED}[ERROR] anytls.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache hy2.sh "$HY2_URL" || { echo -e "${RED}[ERROR] hy2.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache ss.sh "$SS_URL" || { echo -e "${RED}[ERROR] ss.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache proxy.sh "$PROXY_URL" || { echo -e "${RED}[ERROR] proxy.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache landing.sh "$LANDING_URL" || { echo -e "${RED}[ERROR] landing.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache realm.sh "$REALM_URL" || { echo -e "${RED}[ERROR] realm.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                download_script_to_cache euservhy2.sh "$EUSERV_URL" || { echo -e "${RED}[ERROR] euservhy2.sh 缓存刷新失败${PLAIN}"; _ok=0; }
                [ "$_ok" = "1" ] && echo -e "${GREEN}[OK] 全部脚本缓存刷新完成${PLAIN}" || echo -e "${YELLOW}[WARN] 部分脚本缓存刷新失败${PLAIN}"
                pause_return
                ;;
            8) upgrade_all_cores ;;
            9) run_upgrade_action "家宽中转" "$LANDING_URL" ;;
            10) run_upgrade_action "Realm TCP 中转" "$REALM_URL" ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

uninstall_menu() {
    local MENU_KEY_WIDTH=2
    while true; do
        show_header
        echo -e "${WHITE}${BOLD}卸载 / 清理中心${PLAIN}"
        echo -e "${DIM}单协议卸载会先确认；如需 VPS 配置备份，请先到“备份 / 恢复”手动创建。${PLAIN}"
        echo ""
        menu_item 1 "卸载 VLESS"
        menu_item 2 "卸载 AnyTLS"
        menu_item 3 "卸载 Hysteria2"
        menu_item 4 "卸载 Shadowsocks"
        menu_item 5 "卸载 HTTP/SOCKS"
        menu_item 6 "卸载家宽中转"
        menu_item 7 "卸载 Realm TCP 中转"
        menu_item 8 "卸载 EUserv HY2"
        menu_item 9 "卸载全部协议"
        menu_item 10 "删除所有配置"
        menu_item 11 "删除所有备份"
        menu_item 0 "返回"
        echo ""
        read -r -p "  请选择 [0-11]: " opt
        case "$opt" in
            1) run_uninstall_action "VLESS" "$VLESS_URL" ;;
            2) run_uninstall_action "AnyTLS" "$ANYTLS_URL" ;;
            3) run_uninstall_action "Hysteria2" "$HY2_URL" ;;
            4) run_uninstall_action "Shadowsocks" "$SS_URL" ;;
            5) run_uninstall_action "HTTP/SOCKS" "$PROXY_URL" ;;
            6) run_uninstall_action "家宽中转" "$LANDING_URL" ;;
            7) run_uninstall_action "Realm TCP 中转" "$REALM_URL" ;;
            8) run_uninstall_action "EUserv IPv6 HY2" "$EUSERV_URL" ;;
            9) uninstall_all_protocols ;;
            10)
                echo -e "${RED}这会删除 /etc/sing-box、/etc/hysteria、/etc/shadowsocks-rust、/etc/realm 和相关服务文件。${PLAIN}"
                read -r -p "请输入 DELETE-CONFIG 确认: " c
                if [ "$c" = "DELETE-CONFIG" ]; then
                    service_action vless-server stop /var/run/vless-server.pid >/dev/null 2>&1 || true
                    service_action anytls-server stop /var/run/anytls-server.pid >/dev/null 2>&1 || true
                    service_action proxy-server stop /var/run/proxy-server.pid >/dev/null 2>&1 || true
                    service_action landing-server stop /var/run/landing-server.pid >/dev/null 2>&1 || true
                    service_action realm stop /var/run/realm.pid >/dev/null 2>&1 || true
                    service_action realm-node stop /var/run/realm-node.pid >/dev/null 2>&1 || true
                    service_action hysteria-server stop /var/run/hysteria.pid >/dev/null 2>&1 || true
                    service_action shadowsocks-server stop /var/run/ssserver.pid >/dev/null 2>&1 || true
                    rm -rf /etc/sing-box /etc/hysteria /etc/shadowsocks-rust /etc/realm
                    rm -f /etc/shadowsocks.json /etc/systemd/system/vless-server.service /etc/systemd/system/anytls-server.service /etc/systemd/system/proxy-server.service /etc/systemd/system/hysteria-server.service /etc/systemd/system/shadowsocks-server.service
                    rm -f /etc/systemd/system/landing-server.service /etc/init.d/landing-server
                    rm -f /etc/systemd/system/realm.service /etc/init.d/realm /etc/systemd/system/realm-node.service /etc/init.d/realm-node
                    rm -f /usr/local/bin/realm /usr/local/bin/realm-node
                    rm -f /etc/init.d/vless-server /etc/init.d/anytls-server /etc/init.d/proxy-server /etc/init.d/hysteria-server /etc/init.d/shadowsocks-server
                    [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload
                    echo -e "${GREEN}[OK] 配置与服务文件已删除${PLAIN}"
                else
                    echo "已取消。"
                fi
                pause_return
                ;;
            11)
                echo -e "${RED}这会删除 ${BACKUP_DIR} 下所有备份。${PLAIN}"
                read -r -p "请输入 DELETE-BACKUP 确认: " c
                if [ "$c" = "DELETE-BACKUP" ] && [ -d "$BACKUP_DIR" ]; then
                    find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'backup-*.tar.gz' -o -name 'latest-version.txt' \) -print -delete
                    echo -e "${GREEN}[OK] 备份已删除${PLAIN}"
                else
                    echo "已取消。"
                fi
                pause_return
                ;;
            0) return ;;
            *) echo -e "${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

# ============================================================
# 服务端拦截 / 屏蔽管理（Sing-box 全家桶 + Hysteria 2）
# ============================================================
normalize_block_domain() {
    local _raw="$1" _d
    _d=$(printf '%s' "$_raw" | sed 's/#.*$//; s/^[[:space:]]*//; s/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]')
    _d="${_d#http://}"
    _d="${_d#https://}"
    _d="${_d%%/*}"
    _d="${_d%%:*}"
    _d="${_d#\*.}"
    _d="${_d#.}"
    [ -n "$_d" ] || return 1
    printf '%s\n' "$_d" | grep -qE '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' || return 1
    printf '%s\n' "$_d" | grep -q '\.' || return 1
    printf '%s' "$_d"
}

read_block_policy() {
    BLOCK_CN=0; BLOCK_BT=0; BLOCK_PRIVATE=0; BLOCK_ADS=0; BLOCK_DOMAINS_COUNT=0; ALLOW_DOMAINS_COUNT=0
    local _k _v _line _d
    if [ -f "$BLOCK_POLICY_FILE" ]; then
        while IFS='=' read -r _k _v || [ -n "$_k" ]; do
            case "$_k" in
                BLOCK_CN)      [ "$_v" = "1" ] && BLOCK_CN=1 ;;
                BLOCK_BT)      [ "$_v" = "1" ] && BLOCK_BT=1 ;;
                BLOCK_PRIVATE) [ "$_v" = "1" ] && BLOCK_PRIVATE=1 ;;
                BLOCK_ADS)     [ "$_v" = "1" ] && BLOCK_ADS=1 ;;
            esac
        done < "$BLOCK_POLICY_FILE"
    fi
    if [ -f "$BLOCK_DOMAINS_FILE" ]; then
        while IFS= read -r _line || [ -n "$_line" ]; do
            _d=$(normalize_block_domain "$_line" 2>/dev/null || true)
            [ -n "$_d" ] && BLOCK_DOMAINS_COUNT=$((BLOCK_DOMAINS_COUNT + 1))
        done < "$BLOCK_DOMAINS_FILE"
    fi
    if [ -f "$ALLOW_DOMAINS_FILE" ]; then
        while IFS= read -r _line || [ -n "$_line" ]; do
            _d=$(normalize_block_domain "$_line" 2>/dev/null || true)
            [ -n "$_d" ] && ALLOW_DOMAINS_COUNT=$((ALLOW_DOMAINS_COUNT + 1))
        done < "$ALLOW_DOMAINS_FILE"
    fi
}

write_block_policy() {
    mkdir -p "$BLOCK_POLICY_DIR" || return 1
    chmod 700 "$BLOCK_POLICY_DIR" 2>/dev/null || true
    local _tmp
    _tmp=$(mktemp "${BLOCK_POLICY_FILE}.new.XXXXXX" 2>/dev/null) || return 1
    if ! cat > "$_tmp" <<EOF
BLOCK_CN=${BLOCK_CN}
BLOCK_BT=${BLOCK_BT}
BLOCK_PRIVATE=${BLOCK_PRIVATE}
BLOCK_ADS=${BLOCK_ADS}
EOF
    then
        rm -f "$_tmp"
        return 1
    fi
    chmod 600 "$_tmp" && mv -f "$_tmp" "$BLOCK_POLICY_FILE" || { rm -f "$_tmp"; return 1; }
}

download_rule_file() {
    local _target="$1" _min_bytes="$2"
    shift 2
    local _dir _tmp _url _size _magic=""
    _dir=$(dirname "$_target")
    mkdir -p "$_dir" || return 1
    install_curl_if_missing || return 1
    for _url in "$@"; do
        _tmp=$(mktemp "${_target}.new.XXXXXX" 2>/dev/null) || return 1
        if curl -fsSL --connect-timeout 15 --max-time 60 "$_url" -o "$_tmp" 2>/dev/null; then
            _size=$(wc -c < "$_tmp" 2>/dev/null | tr -d ' ')
            if [ "${_size:-0}" -ge "$_min_bytes" ]; then
                case "$_target" in
                    *.srs)
                        _magic=$(dd bs=3 count=1 < "$_tmp" 2>/dev/null || true)
                        if [ "$_magic" != "SRS" ]; then
                            rm -f "$_tmp"
                            continue
                        fi
                        ;;
                esac
                chmod 644 "$_tmp" && mv -f "$_tmp" "$_target" && return 0
            fi
        fi
        rm -f "$_tmp"
    done
    return 1
}

ensure_block_rules() {
    local _force="${1:-0}" _need_sb_cn=0 _need_sb_ads=0 _need_hy2_geoip=0 _need_hy2_geosite=0 _ok=0
    local _hy2_present=0
    if [ -f /etc/hysteria/config.yaml ] || [ -x /usr/local/bin/hysteria ]; then
        _hy2_present=1
    fi
    if [ "$BLOCK_CN" = "1" ]; then
        _need_sb_cn=1
        [ "$_hy2_present" = "1" ] && { _need_hy2_geoip=1; _need_hy2_geosite=1; }
    fi
    if [ "$BLOCK_ADS" = "1" ]; then
        _need_sb_ads=1
        [ "$_hy2_present" = "1" ] && _need_hy2_geosite=1
    fi

    if [ "$_need_sb_cn" = "1" ]; then
        if [ "$_force" = "1" ] || [ ! -s "${SING_BOX_RULES_DIR}/geosite-cn.srs" ]; then
            echo -e "  ${YELLOW}正在下载 sing-box 规则: geosite-cn.srs ...${PLAIN}"
            download_rule_file "${SING_BOX_RULES_DIR}/geosite-cn.srs" 1024 \
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs" \
                "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs" \
                "https://gh-proxy.com/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs" || {
                    echo -e "  ${RED}下载 geosite-cn.srs 失败${PLAIN}"
                    _ok=1
                }
        fi
        if [ "$_force" = "1" ] || [ ! -s "${SING_BOX_RULES_DIR}/geoip-cn.srs" ]; then
            echo -e "  ${YELLOW}正在下载 sing-box 规则: geoip-cn.srs ...${PLAIN}"
            download_rule_file "${SING_BOX_RULES_DIR}/geoip-cn.srs" 1024 \
                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs" \
                "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs" \
                "https://gh-proxy.com/https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs" || {
                    echo -e "  ${RED}下载 geoip-cn.srs 失败${PLAIN}"
                    _ok=1
                }
        fi
    fi

    if [ "$_need_sb_ads" = "1" ]; then
        if [ "$_force" = "1" ] || [ ! -s "${SING_BOX_RULES_DIR}/geosite-category-ads-all.srs" ]; then
            echo -e "  ${YELLOW}正在下载 sing-box 规则: geosite-category-ads-all.srs ...${PLAIN}"
            download_rule_file "${SING_BOX_RULES_DIR}/geosite-category-ads-all.srs" 1024 \
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs" \
                "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs" \
                "https://gh-proxy.com/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs" \
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs" || {
                    echo -e "  ${RED}下载 geosite-category-ads-all.srs 失败${PLAIN}"
                    _ok=1
                }
        fi
    fi

    if [ "$_need_hy2_geosite" = "1" ]; then
        if [ "$_force" = "1" ] || [ ! -s "${HY2_RULES_DIR}/geosite.dat" ]; then
            echo -e "  ${YELLOW}正在下载 Hysteria2 规则: geosite.dat ...${PLAIN}"
            download_rule_file "${HY2_RULES_DIR}/geosite.dat" 100000 \
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" \
                "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat" \
                "https://gh-proxy.com/https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" || {
                    echo -e "  ${RED}下载 Hysteria2 geosite.dat 失败${PLAIN}"
                    _ok=1
                }
        fi
    fi

    if [ "$_need_hy2_geoip" = "1" ]; then
        if [ "$_force" = "1" ] || [ ! -s "${HY2_RULES_DIR}/geoip.dat" ]; then
            echo -e "  ${YELLOW}正在下载 Hysteria2 规则: geoip.dat ...${PLAIN}"
            download_rule_file "${HY2_RULES_DIR}/geoip.dat" 100000 \
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" \
                "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat" \
                "https://gh-proxy.com/https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" || {
                    echo -e "  ${RED}下载 Hysteria2 geoip.dat 失败${PLAIN}"
                    _ok=1
                }
        fi
    fi

    return "$_ok"
}

sync_rules_cron() {
    command -v crontab >/dev/null 2>&1 || return 0
    local _cur _cron_line
    _cron_line="47 3 * * 1 ${RULES_AUTO_UPDATE_SCRIPT} >> ${RULES_AUTO_UPDATE_LOG} 2>&1"
    if [ "$BLOCK_CN" = "1" ] || [ "$BLOCK_ADS" = "1" ]; then
        cat > "$RULES_AUTO_UPDATE_SCRIPT" <<'RULES_EOF' || return 1
#!/bin/sh
set -u
SB_DIR="/etc/sing-box/rules"
HY_DIR="/etc/hysteria/rules"
CHANGED_SB=0
CHANGED_HY=0

fetch_rule() {
    _target="$1"; _min="$2"; shift 2
    [ -f "$_target" ] || return 0
    for _u in "$@"; do
        _tmp="${_target}.tmp.$$"
        if curl -fsSL --connect-timeout 15 --max-time 60 "$_u" -o "$_tmp" 2>/dev/null; then
            _sz=$(wc -c < "$_tmp" 2>/dev/null | tr -d ' ')
            if [ "${_sz:-0}" -ge "$_min" ]; then
                case "$_target" in
                    *.srs)
                        _magic=$(dd bs=3 count=1 < "$_tmp" 2>/dev/null || true)
                        if [ "$_magic" != "SRS" ]; then
                            rm -f "$_tmp"
                            continue
                        fi
                        ;;
                esac
                if ! cmp -s "$_tmp" "$_target" 2>/dev/null; then
                    chmod 644 "$_tmp" && mv -f "$_tmp" "$_target" && return 10
                fi
                rm -f "$_tmp"
                return 0
            fi
        fi
        rm -f "$_tmp"
    done
    return 1
}

fetch_rule "${SB_DIR}/geosite-cn.srs" 1024 \
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs" \
    "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs" \
    "https://gh-proxy.com/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
[ "$?" = "10" ] && CHANGED_SB=1

fetch_rule "${SB_DIR}/geoip-cn.srs" 1024 \
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs" \
    "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs" \
    "https://gh-proxy.com/https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
[ "$?" = "10" ] && CHANGED_SB=1

fetch_rule "${SB_DIR}/geosite-category-ads-all.srs" 1024 \
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs" \
    "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs" \
    "https://gh-proxy.com/https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs" \
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs"
[ "$?" = "10" ] && CHANGED_SB=1

fetch_rule "${HY_DIR}/geosite.dat" 100000 \
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" \
    "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat" \
    "https://gh-proxy.com/https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
[ "$?" = "10" ] && CHANGED_HY=1

fetch_rule "${HY_DIR}/geoip.dat" 100000 \
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" \
    "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat" \
    "https://gh-proxy.com/https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
[ "$?" = "10" ] && CHANGED_HY=1

if [ "$CHANGED_SB" = "1" ]; then
    for _svc in vless-server anytls-server proxy-server landing-server; do
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$_svc" 2>/dev/null; then
            systemctl restart "$_svc" 2>/dev/null || true
        elif command -v rc-service >/dev/null 2>&1 && rc-service "$_svc" status >/dev/null 2>&1; then
            rc-service "$_svc" restart >/dev/null 2>&1 || true
        fi
    done
fi
if [ "$CHANGED_HY" = "1" ]; then
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet hysteria-server 2>/dev/null; then
        systemctl restart hysteria-server 2>/dev/null || true
    elif command -v rc-service >/dev/null 2>&1 && rc-service hysteria-server status >/dev/null 2>&1; then
        rc-service hysteria-server restart >/dev/null 2>&1 || true
    fi
fi
RULES_EOF
        chmod +x "$RULES_AUTO_UPDATE_SCRIPT"
        _cur=$(crontab -l 2>/dev/null | grep -vF "$RULES_AUTO_UPDATE_SCRIPT" || true)
        { [ -n "$_cur" ] && printf '%s\n' "$_cur"; printf '%s\n' "$_cron_line"; } | crontab - 2>/dev/null || true
    else
        _cur=$(crontab -l 2>/dev/null | grep -vF "$RULES_AUTO_UPDATE_SCRIPT" || true)
        if [ -n "$_cur" ]; then
            printf '%s\n' "$_cur" | crontab - 2>/dev/null || true
        else
            crontab -r 2>/dev/null || true
        fi
    fi
}

apply_block_to_all_protocols() {
    local _applied=0 _failed=0
    if [ -f /etc/sing-box/vless.json ] && [ -f /etc/sing-box/vless-meta/config.env ]; then
        _applied=$((_applied + 1))
        run_script "VLESS" "$VLESS_URL" "apply-block" || _failed=$((_failed + 1))
    fi
    if [ -f /etc/sing-box/anytls.json ] && [ -f /etc/sing-box/anytls-meta/config.env ]; then
        _applied=$((_applied + 1))
        run_script "AnyTLS" "$ANYTLS_URL" "apply-block" || _failed=$((_failed + 1))
    fi
    if [ -f /etc/sing-box/proxy.json ] && [ -f /etc/sing-box/proxy-meta/config.env ]; then
        _applied=$((_applied + 1))
        run_script "HTTP/SOCKS" "$PROXY_URL" "apply-block" || _failed=$((_failed + 1))
    fi
    if [ -f /etc/sing-box/landing.json ] && [ -f /etc/sing-box/landing-meta/config.env ]; then
        _applied=$((_applied + 1))
        run_script "家宽 / 落地中转" "$LANDING_URL" "apply-block" || _failed=$((_failed + 1))
    fi
    if [ -f /etc/hysteria/config.yaml ] && [ -d /etc/hysteria/meta ]; then
        _applied=$((_applied + 1))
        run_script "Hysteria2" "$HY2_URL" "apply-block" || _failed=$((_failed + 1))
    fi
    echo ""
    if [ "$_applied" -eq 0 ]; then
        echo -e "  ${GREEN}[OK] 拦截策略已保存；后续安装协议将自动继承当前规则。${PLAIN}"
    elif [ "$_failed" -eq 0 ]; then
        echo -e "  ${GREEN}[OK] 已同步生效到 ${_applied} 个已安装协议（重装或改配置将自动继承）。${PLAIN}"
    else
        echo -e "  ${YELLOW}[WARN] ${_applied} 个协议中有 ${_failed} 个同步失败（失败项已自动回滚原配置）。${PLAIN}"
    fi
}

manage_domain_list() {
    local _mode="$1" _file _title _desc _list_hdr _add_prompt _clear_label
    if [ "$_mode" = "allow" ]; then
        _file="$ALLOW_DOMAINS_FILE"
        _title="自定义域名白名单（优先放行）"
        _desc="优先于「屏蔽中国大陆 / 广告 / 黑名单」直接从本机/落地出口放行（仍受内网防扫描保护）。"
        _list_hdr="当前优先放行域名"
        _add_prompt="请输入要优先放行的域名（多个用空格或逗号分隔，0 取消）: "
        _clear_label="清空自定义白名单"
    else
        _file="$BLOCK_DOMAINS_FILE"
        _title="自定义域名黑名单（服务端拒绝）"
        _desc="按域名后缀匹配（如填 baidu.com 会同时拒绝 *.baidu.com），增删后立即热同步生效。"
        _list_hdr="当前已屏蔽域名"
        _add_prompt="请输入要屏蔽的域名（多个用空格或逗号分隔，0 取消）: "
        _clear_label="清空自定义黑名单"
    fi
    while true; do
        show_header
        echo -e "  ${WHITE}${BOLD}${_title}${PLAIN}"
        echo -e "  ${DIM}${_desc}${PLAIN}"
        echo -e "  ${DIM}提示：测试拦截/放行请将客户端切到「全局模式 / Global」，规则模式命中直连不会经过本机 VPS。${PLAIN}"
        echo ""
        local -a _domains=()
        local _line _d _i=0
        if [ -f "$_file" ]; then
            while IFS= read -r _line || [ -n "$_line" ]; do
                _d=$(normalize_block_domain "$_line" 2>/dev/null || true)
                [ -n "$_d" ] && _domains+=("$_d")
            done < "$_file"
        fi
        if [ "${#_domains[@]}" -eq 0 ]; then
            echo -e "  ${DIM}当前列表为空${PLAIN}"
        else
            echo -e "  ${YELLOW}${_list_hdr}（共 ${#_domains[@]} 条）：${PLAIN}"
            while [ "$_i" -lt "${#_domains[@]}" ]; do
                echo -e "    $((_i + 1)). ${_domains[$_i]}"
                _i=$((_i + 1))
            done
        fi
        echo ""
        menu_item 1 "添加域名" "支持空格或逗号分隔多个，添加后立即生效"
        menu_item 2 "删除域名" "输入编号或域名，删除后立即生效"
        menu_item 3 "${_clear_label}"
        menu_item 0 "返回上一级"
        echo ""
        read -r -p "  请选择 [0-3]: " _dopt
        case "$_dopt" in
            1)
                local _raw_in _tok _norm _added=0 _tmp_f
                read -r -p "  ${_add_prompt}" _raw_in
                case "$_raw_in" in ""|0|q|Q) continue ;; esac
                mkdir -p "$BLOCK_POLICY_DIR"
                _tmp_f=$(mktemp "${_file}.new.XXXXXX" 2>/dev/null) || continue
                [ -f "$_file" ] && cp -f "$_file" "$_tmp_f"
                while IFS= read -r _tok; do
                    [ -n "$_tok" ] || continue
                    _norm=$(normalize_block_domain "$_tok" 2>/dev/null || true)
                    if [ -z "$_norm" ]; then
                        echo -e "  ${YELLOW}跳过无效域名: ${_tok}${PLAIN}"
                        continue
                    fi
                    if grep -qxF "$_norm" "$_tmp_f" 2>/dev/null; then
                        echo -e "  ${DIM}已存在: ${_norm}${PLAIN}"
                        continue
                    fi
                    printf '%s\n' "$_norm" >> "$_tmp_f"
                    _added=$((_added + 1))
                done <<EOF
$(printf '%s\n' "$_raw_in" | tr ',; \t' '\n')
EOF
                if [ "$_added" -gt 0 ]; then
                    chmod 600 "$_tmp_f" && mv -f "$_tmp_f" "$_file"
                    echo -e "  ${GREEN}已新增 ${_added} 条域名，正在立即同步到已安装协议...${PLAIN}"
                    read_block_policy
                    apply_block_to_all_protocols
                    pause_return
                else
                    rm -f "$_tmp_f"
                    sleep 1
                fi
                ;;
            2)
                [ "${#_domains[@]}" -eq 0 ] && { echo -e "  ${YELLOW}列表为空${PLAIN}"; sleep 1; continue; }
                local _del_in _del_target="" _tmp_f
                read -r -p "  请输入要删除的编号或域名（0 取消）: " _del_in
                case "$_del_in" in ""|0|q|Q) continue ;; esac
                if printf '%s\n' "$_del_in" | grep -qE '^[0-9]+$' && [ "$_del_in" -ge 1 ] && [ "$_del_in" -le "${#_domains[@]}" ]; then
                    _del_target="${_domains[$((_del_in - 1))]}"
                else
                    _del_target=$(normalize_block_domain "$_del_in" 2>/dev/null || true)
                fi
                if [ -z "$_del_target" ]; then
                    echo -e "  ${RED}未匹配到有效编号或域名${PLAIN}"; sleep 1; continue
                fi
                _tmp_f=$(mktemp "${_file}.new.XXXXXX" 2>/dev/null) || continue
                local _removed=0 _orig_line _norm_line
                if [ -f "$_file" ]; then
                    while IFS= read -r _orig_line || [ -n "$_orig_line" ]; do
                        _norm_line=$(normalize_block_domain "$_orig_line" 2>/dev/null || true)
                        if [ -n "$_norm_line" ] && [ "$_norm_line" = "$_del_target" ]; then
                            _removed=1
                            continue
                        fi
                        printf '%s\n' "$_orig_line" >> "$_tmp_f"
                    done < "$_file"
                fi
                if [ "$_removed" -eq 0 ]; then
                    rm -f "$_tmp_f"
                    echo -e "  ${YELLOW}列表中未找到: ${_del_target}${PLAIN}"
                    sleep 1
                    continue
                fi
                chmod 600 "$_tmp_f" && mv -f "$_tmp_f" "$_file"
                echo -e "  ${GREEN}已移除: ${_del_target}，正在立即同步到已安装协议...${PLAIN}"
                read_block_policy
                apply_block_to_all_protocols
                pause_return
                ;;
            3)
                rm -f "$_file"
                echo -e "  ${GREEN}已清空，正在立即同步到已安装协议...${PLAIN}"
                read_block_policy
                apply_block_to_all_protocols
                pause_return
                ;;
            0|q|Q) return 0 ;;
            *) echo -e "  ${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

manage_block_domains() { manage_domain_list block; }
manage_allow_domains() { manage_domain_list allow; }

block_toggle_chip() {
    if [ "$1" = "1" ]; then
        printf '%b%s 已开启%b' "$GREEN" "$GLYPH_DOT" "$PLAIN"
    else
        printf '%b%s 未开启%b' "$DIM" "$GLYPH_HOLLOW" "$PLAIN"
    fi
}

block_rules_status_line() {
    local _f _cnt=0 _latest="" _mtime="" _cron_txt="未启用"
    for _f in \
        "${SING_BOX_RULES_DIR}/geosite-cn.srs" \
        "${SING_BOX_RULES_DIR}/geoip-cn.srs" \
        "${SING_BOX_RULES_DIR}/geosite-category-ads-all.srs" \
        "${HY2_RULES_DIR}/geosite.dat" \
        "${HY2_RULES_DIR}/geoip.dat"; do
        [ -s "$_f" ] || continue
        _cnt=$((_cnt + 1))
        _mtime=$(date -r "$_f" '+%Y-%m-%d %H:%M' 2>/dev/null || true)
        if [ -n "$_mtime" ] && { [ -z "$_latest" ] || [ "$_mtime" \> "$_latest" ]; }; then
            _latest="$_mtime"
        fi
    done
    if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -qF "$RULES_AUTO_UPDATE_SCRIPT"; then
        _cron_txt="${GREEN}每周一 03:47 自动更新${PLAIN}"
    elif [ "$BLOCK_CN" = "1" ] || [ "$BLOCK_ADS" = "1" ]; then
        _cron_txt="${YELLOW}未检测到 crontab（可手动点 [8] 更新）${PLAIN}"
    else
        _cron_txt="${DIM}未启用（开启 CN/广告屏蔽后自动注册）${PLAIN}"
    fi
    if [ "$_cnt" -gt 0 ]; then
        echo -e "    本地规则库文件    : ${GREEN}已缓存 ${_cnt} 个${PLAIN}${_latest:+ ${DIM}(最近更新 ${_latest})${PLAIN}}  ${DIM}${GLYPH_MID}${PLAIN}  ${_cron_txt}"
    else
        echo -e "    本地规则库文件    : ${DIM}未下载${PLAIN}  ${DIM}${GLYPH_MID}${PLAIN}  ${_cron_txt}"
    fi
}

block_policy_menu() {
    while true; do
        read_block_policy
        show_header
        echo -e "  ${WHITE}${BOLD}服务端拦截 / 屏蔽管理${PLAIN}  ${DIM}Sing-box 全家桶 + Hysteria 2${PLAIN}"
        echo -e "  ${DIM}默认全部关闭；开启后所有已装协议即时同步，后续重装或改配置自动继承。${PLAIN}"
        echo ""
        echo -e "  ${BOLD}当前拦截状态${PLAIN}"
        echo -e "    中国大陆域名 + IP : $(block_toggle_chip "$BLOCK_CN")    ${DIM}防国内 App / 全局漏流回国${PLAIN}"
        echo -e "    BT / PT 种子下载  : $(block_toggle_chip "$BLOCK_BT")    ${DIM}防 DMCA / 版权投诉封机${PLAIN}"
        echo -e "    内网 / 私有 IP    : $(block_toggle_chip "$BLOCK_PRIVATE")    ${DIM}防扫描宿主机与云 Metadata${PLAIN}"
        echo -e "    广告与追踪域名    : $(block_toggle_chip "$BLOCK_ADS")    ${DIM}geosite-category-ads-all${PLAIN}"
        echo -e "    自定义域名黑名单  : ${WHITE}${BLOCK_DOMAINS_COUNT} 条${PLAIN}    ${DIM}经节点访问时服务端直接拒绝${PLAIN}"
        echo -e "    自定义域名白名单  : ${WHITE}${ALLOW_DOMAINS_COUNT} 条${PLAIN}    ${DIM}优先于以上屏蔽规则放行走出口${PLAIN}"
        block_rules_status_line
        echo ""
        menu_item 1 "切换：屏蔽中国大陆域名 + IP" "geosite-cn + geoip-cn 双重拦截"
        menu_item 2 "切换：屏蔽 BT / PT 种子下载" "sing-box 协议嗅探 + HY2 BT 端口"
        menu_item 3 "切换：屏蔽内网 / 私有 IP" "拦截 127/10/172.16/192.168/169.254"
        menu_item 4 "切换：屏蔽广告与追踪域名" "geosite-category-ads-all"
        menu_item 5 "管理自定义域名黑名单" "当前 ${BLOCK_DOMAINS_COUNT} 条 · 增删即时生效"
        menu_item 6 "管理自定义域名白名单" "当前 ${ALLOW_DOMAINS_COUNT} 条 · 优先放行"
        menu_item 7 "立即同步到全部已装协议" "校验配置并热重启，失败自动回滚"
        menu_item 8 "更新本地规则库（.srs / .dat）" "多源下载并校验，失败保留旧版"
        menu_item 9 "一键全部关闭并恢复直连"
        menu_item 0 "返回主菜单"
        echo ""
        read -r -p "  请选择 [0-9]: " _bopt
        case "$_bopt" in
            1)
                local _prev="$BLOCK_CN"
                [ "$BLOCK_CN" = "1" ] && BLOCK_CN=0 || BLOCK_CN=1
                if [ "$BLOCK_CN" = "1" ] && ! ensure_block_rules 0; then
                    BLOCK_CN="$_prev"
                    echo -e "  ${RED}规则文件下载失败，已取消开启（原有配置未受影响）${PLAIN}"
                    pause_return
                    continue
                fi
                write_block_policy && sync_rules_cron && apply_block_to_all_protocols
                pause_return
                ;;
            2)
                [ "$BLOCK_BT" = "1" ] && BLOCK_BT=0 || BLOCK_BT=1
                write_block_policy && apply_block_to_all_protocols
                pause_return
                ;;
            3)
                [ "$BLOCK_PRIVATE" = "1" ] && BLOCK_PRIVATE=0 || BLOCK_PRIVATE=1
                write_block_policy && apply_block_to_all_protocols
                pause_return
                ;;
            4)
                local _prev="$BLOCK_ADS"
                [ "$BLOCK_ADS" = "1" ] && BLOCK_ADS=0 || BLOCK_ADS=1
                if [ "$BLOCK_ADS" = "1" ] && ! ensure_block_rules 0; then
                    BLOCK_ADS="$_prev"
                    echo -e "  ${RED}广告规则文件下载失败，已取消开启（原有配置未受影响）${PLAIN}"
                    pause_return
                    continue
                fi
                write_block_policy && sync_rules_cron && apply_block_to_all_protocols
                pause_return
                ;;
            5) manage_block_domains ;;
            6) manage_allow_domains ;;
            7)
                if ! ensure_block_rules 0; then
                    echo -e "  ${YELLOW}[WARN] 部分规则文件未就绪，将按已存在的本地规则同步${PLAIN}"
                fi
                sync_rules_cron
                apply_block_to_all_protocols
                pause_return
                ;;
            8)
                if [ "$BLOCK_CN" != "1" ] && [ "$BLOCK_ADS" != "1" ]; then
                    echo -e "  ${YELLOW}当前未开启中国大陆或广告规则屏蔽，无需更新规则库。${PLAIN}"
                    pause_return
                    continue
                fi
                if ensure_block_rules 1; then
                    echo -e "  ${GREEN}[OK] 本地规则库已更新${PLAIN}"
                    apply_block_to_all_protocols
                else
                    echo -e "  ${YELLOW}[WARN] 部分规则库更新失败（失败项已保留旧版），正在同步已更新的规则...${PLAIN}"
                    apply_block_to_all_protocols
                fi
                pause_return
                ;;
            9)
                BLOCK_CN=0; BLOCK_BT=0; BLOCK_PRIVATE=0; BLOCK_ADS=0
                rm -f "$BLOCK_DOMAINS_FILE" "$ALLOW_DOMAINS_FILE"
                write_block_policy && sync_rules_cron && apply_block_to_all_protocols
                pause_return
                ;;
            0|q|Q) return 0 ;;
            *) echo -e "  ${RED}无效选项${PLAIN}"; sleep 1 ;;
        esac
    done
}

main_menu() {
    local MENU_KEY_WIDTH=2
    while true; do
        # 先统计状态，标题行的运行 / 未装计数才是本轮的；网络信息走缓存，不会每次联网。
        get_status
        show_header
        show_status_summary
        echo -e "  ${YELLOW}${BOLD}主菜单${PLAIN}"
        echo -e "  ${DIM}快捷命令: ${GREEN}px${PLAIN}${DIM} 可直接打开本菜单（兼容 sb） ${GLYPH_MID} 输入 r 刷新 IP 与地区${PLAIN}"
        echo ""
        echo -e "  ${YELLOW}${BOLD}部署与分享${PLAIN}"
        menu_item 1 "安装 / 重装协议" "八个协议，含家宽与 Realm"
        menu_item 2 "查看节点信息" "链接、证书与节点参数"
        menu_item 3 "导出客户端配置" "URI、Mihomo 与各客户端"
        menu_item 4 "生成二维码" "终端里直接扫码"
        echo ""
        echo -e "  ${YELLOW}${BOLD}运维与安全${PLAIN}"
        menu_item 5 "服务管理" "启停、日志、端口、改配置"
        menu_item 6 "服务端拦截 / 屏蔽" "屏蔽回国、BT、内网、广告与黑名单"
        menu_item 7 "系统检测 / BBR 优化" "网络、内核与拥塞控制"
        menu_item 8 "备份 / 恢复" "配置归档，失败可回滚"
        menu_item 9 "更新 / 升级中心" "脚本缓存与协议核心"
        menu_item 10 "卸载 / 清理中心" "按协议移除，或清空配置"
        menu_item 0 "退出"
        echo ""
        printf '  %b请输入选项 [0-10 / r]: %b' "$YELLOW" "$PLAIN"
        read -r choice

        case "$choice" in
            r|R) load_net_info 1 ;;
            1) install_menu ;;
            2) node_info_menu ;;
            3) export_config_menu ;;
            4) qrcode_menu ;;
            5) service_management_menu ;;
            6) block_policy_menu ;;
            7) system_tools_menu ;;
            8) backup_restore_menu ;;
            9) update_menu ;;
            10) uninstall_menu ;;
            0|q|quit|exit)
                echo ""
                echo -e "${DIM}感谢使用 Proxy Suite，再见！${PLAIN}"
                echo ""
                exit 0
                ;;
            *) echo -e "${RED}无效选项，请输入 0-10 或 r${PLAIN}"; sleep 1 ;;
        esac
    done
}

init_ui
check_root
install_shortcut_command || true
main_menu
