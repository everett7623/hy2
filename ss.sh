#!/bin/bash
#====================================================================================
# 项目：Shadowsocks-Rust Management Script
# 版本：v2.6.4
# GitHub: https://github.com/everett7623/hy2
# VPS 测评: https://vpsknow.com
# 更新日期: 2026-12-26
#
# 支持系统: 完美兼容 Debian, Ubuntu, CentOS, Rocky, Alma, Alpine, Arch 等
# 支持环境: 标准 VPS / NAT 机器 / 极简系统环境 / GLIBC 免疫
#
# v1.0.0: IPv6优先+WARP过滤+IP切换 + 升级/BBR/QR/连接测试
#====================================================================================

# ============================================================
# 自举：确保以 bash 运行
# Alpine 等系统默认 sh 为 busybox，不支持 bash 语法
# 注意：仅支持已保存到磁盘后执行，不可通过 curl | sh 管道运行（$0 不是文件路径）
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

if [ "${EXPORT_LIB_ONLY:-0}" != "1" ] && [ ! -t 0 ]; then
    [ -c /dev/tty ] && exec < /dev/tty
fi

if [ "${EXPORT_LIB_ONLY:-0}" != "1" ] && [ -f "$0" ] && grep -q $'\r' "$0" 2>/dev/null; then
    sed -i 's/\r$//' "$0"
    exec bash "$0" "$@"
fi

# --- 颜色 ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
SKYBLUE='\033[0;36m'
PLAIN='\033[0m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

clear_screen() {
    [ -t 1 ] || return 0
    command -v clear >/dev/null 2>&1 && clear 2>/dev/null && return 0
    printf '\033[2J\033[H'
}

disk_tmp_dir() {
    if [ -d /var/tmp ] && [ -w /var/tmp ]; then
        printf '%s' /var/tmp
    else
        printf '%s' "${TMPDIR:-/tmp}"
    fi
}

# --- 路径 ---
SS_BIN="/usr/local/bin/ssserver"
SS_CONFIG="/etc/shadowsocks-rust/config.json"
SS_META="/etc/shadowsocks-rust/meta"
SERVICE_FILE="/etc/systemd/system/shadowsocks-server.service"
OPENRC_SERVICE="/etc/init.d/shadowsocks-server"
AUTO_UPDATE_SCRIPT="/usr/local/bin/ss-autoupdate.sh"
AUTO_UPDATE_LOG="/var/log/ss-autoupdate.log"
INSTALL_BACKUP_DIR=""
INSTALL_ROLLBACK_ARMED=0
INSTALL_PREV_INT_TRAP=""
INSTALL_PREV_TERM_TRAP=""
UPGRADE_LOCK_FILE="${UPGRADE_LOCK_FILE:-/var/lock/ss-upgrade.lock}"
UPGRADE_LOCK_MODE=""

# --- 运行时变量 ---
NAT_MODE=0
IPV4_UNVERIFIED=0
INGRESS_IP=""
EGRESS_IP=""
IPV6_ONLY=0
HAS_IPV4=0
HAS_IPV6=0
PUBLIC_IP=""
PUBLIC_IPV6=""
DEFAULT_EGRESS_IPV4=""
WARP_ACTIVE=0
LISTEN_PORT=""
EXT_PORT=""

# ============================================================
# 环境检测
# ============================================================

check_root() {
    [ "$EUID" -ne 0 ] && echo -e "${RED}错误: 请以 root 权限运行${PLAIN}" && exit 1
}

check_sys() {
    if [ -f /etc/alpine-release ]; then
        RELEASE="alpine"
    elif [ -f /etc/os-release ]; then
        . /etc/os-release
        case "$ID" in
            debian|ubuntu|linuxmint|kali) RELEASE="debian" ;;
            centos|rhel)                  RELEASE="centos" ;;
            fedora)                       RELEASE="fedora" ;;
            rocky|almalinux|ol)           RELEASE="rocky"  ;;
            arch|manjaro|endeavouros)     RELEASE="arch"   ;;
            *)
                case "${ID_LIKE:-}" in
                    *rhel*|*centos*|*fedora*) RELEASE="rocky"  ;;
                    *debian*|*ubuntu*)        RELEASE="debian" ;;
                    *)                        RELEASE="unknown" ;;
                esac
                ;;
        esac
    else
        RELEASE="unknown"
    fi
}

detect_init() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        INIT_SYS="systemd"
    elif command -v rc-service >/dev/null 2>&1; then
        INIT_SYS="openrc"
    else
        INIT_SYS="none"
    fi
}

is_valid_ipv4() {
    echo "$1" | awk -F. 'NF != 4 { exit 1 } { for (i=1; i<=4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }'
}

# 校验 IPv6 字面量语法。只做“含冒号且全为十六进制”会放行 ::、:、1:2:3:4:5:6:7:8:9
# 这类非法值，而外网探测结果会直接进入分享链接，因此需要完整的分组与 :: 规则校验。
is_valid_ipv6() {
    case "$1" in
        *:*) ;;
        *) return 1 ;;
    esac
    printf '%s' "$1" | awk '
        {
            s = $0
            if (s !~ /^[0-9A-Fa-f:]+$/) exit 1
            if (s ~ /:::/) exit 1
            if (gsub(/::/, "::") > 1) exit 1
            if (s ~ /^:[^:]/ || s ~ /[^:]:$/) exit 1
            n = split(s, g, ":")
            groups = 0
            for (i = 1; i <= n; i++) {
                if (g[i] == "") continue
                if (length(g[i]) > 4) exit 1
                groups++
            }
            if (groups == 0) exit 1
            if (s ~ /::/) { if (groups > 7) exit 1 }
            else if (groups != 8) exit 1
            exit 0
        }
    '
}

detect_warp() {
    if command -v ip >/dev/null 2>&1 && ip link show 2>/dev/null | grep -qE '^[0-9]+: (wgcf|warp|wg)[^:]*:'; then
        return 0
    fi
    command -v warp-cli >/dev/null 2>&1 && warp-cli status 2>/dev/null | grep -qiE 'connected|已连接'
}

# 公网 IP 探测站。混合不同 ASN，并各放一个免 DNS 的字面量地址端点：
# 原表三个站点同在 Cloudflare 之后且全部依赖 DNS，会一起失败，
# 导致有公网 IPv4 的机器退化到本机路由兜底甚至被误判。
IPV4_PROBE_URLS="${IPV4_PROBE_URLS:-https://api.ipify.org https://1.1.1.1/cdn-cgi/trace https://checkip.amazonaws.com https://ip.gs https://ipv4.icanhazip.com}"
IPV6_PROBE_URLS="${IPV6_PROBE_URLS:-https://api6.ipify.org https://[2606:4700:4700::1111]/cdn-cgi/trace https://ipv6.icanhazip.com}"

# 探测响应可能是纯地址，也可能是 Cloudflare trace 的 key=value 多行文本。
extract_probe_ip() {
    awk '
        /^ip=/ { sub(/^ip=/, ""); print; found = 1; exit }
        NR == 1 && $0 !~ /=/ { first = $0 }
        END { if (!found && first != "") print first }
    ' | tr -d ' \t\r\n'
}

get_native_public_ipv4() {
    command -v ip >/dev/null 2>&1 || return 1
    local _iface _local_ip _ip _url
    _iface=$(ip -4 route show default 2>/dev/null | awk '/default/ { for(i=1;i<=NF;i++) if($i=="dev" && $(i+1) !~ /wgcf|warp|^tun|^wg|tailscale|zt/) { print $(i+1); exit } }')
    [ -n "$_iface" ] || return 1
    _local_ip=$(ip -4 addr show dev "$_iface" scope global 2>/dev/null | awk '/inet / { sub(/\/.*/, "", $2); print $2; exit }')
    [ -n "$_local_ip" ] || return 1
    for _url in $IPV4_PROBE_URLS; do
        _ip=$(curl -s4 --interface "$_local_ip" --connect-timeout 3 --max-time 5 "$_url" 2>/dev/null | extract_probe_ip)
        is_valid_ipv4 "$_ip" && { printf '%s' "$_ip"; return 0; }
    done
    return 1
}

get_default_public_ipv6() {
    local _ip _url
    for _url in $IPV6_PROBE_URLS; do
        _ip=$(curl -s6 --connect-timeout 3 --max-time 5 "$_url" 2>/dev/null | extract_probe_ip)
        if is_valid_ipv6 "$_ip"; then
            printf '%s' "$_ip"
            return 0
        fi
    done
    return 1
}

get_default_public_ipv4() {
    local _ip _url
    for _url in $IPV4_PROBE_URLS; do
        _ip=$(curl -s4 --connect-timeout 3 --max-time 5 "$_url" 2>/dev/null | extract_probe_ip)
        is_valid_ipv4 "$_ip" && { printf '%s' "$_ip"; return 0; }
    done
    return 1
}

warn_streaming_egress() {
    if [ "${WARP_ACTIVE:-0}" = "1" ] && [ -n "${DEFAULT_EGRESS_IPV4:-}" ] && [ -n "${PUBLIC_IP:-}" ] && \
        [ "$DEFAULT_EGRESS_IPV4" != "$PUBLIC_IP" ]; then
        echo -e "${RED}[WARN] 默认出站 IP (${DEFAULT_EGRESS_IPV4}) 与节点 IP (${PUBLIC_IP}) 不一致。${PLAIN}"
        echo -e "${RED}        流媒体（如 Netflix）可能提示 proxy/VPN；SS 无法绑定出站网卡，请关闭 WARP。${PLAIN}"
    fi
    if [ -n "${PUBLIC_IP:-}" ] && [ -n "${PUBLIC_IPV6:-}" ]; then
        echo -e "${YELLOW}提示: 流媒体/解锁请优先使用 IPv4 节点，并确保客户端 DNS 走代理。${PLAIN}"
    elif [ -n "${PUBLIC_IP:-}" ] || [ -n "${PUBLIC_IPV6:-}" ]; then
        echo -e "${YELLOW}提示: 流媒体请确保客户端 DNS 走代理。${PLAIN}"
    fi
}

# 私网 / 共享地址段 IPv4。这类地址不能写进分享链接，
# 命中时必须按 NAT 处理，公网地址交给用户确认。
is_private_ipv4() {
    case "$1" in
        10.*|127.*|169.254.*|192.168.*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
        *) return 1 ;;
    esac
}

# 是否存在默认 IPv4 路由。用于在公网 IP 探测站不可达时，
# 仍能确认本机具备 IPv4 出网能力。
has_default_ipv4_route() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -4 route show default 2>/dev/null | grep -q .
}

# 原生出站网卡上的全局 IPv4（排除 WARP/隧道网卡）。
# 仅在公网 IP 探测站全部不可达时，作为“本机有 IPv4”的兜底证据。
get_native_local_ipv4() {
    command -v ip >/dev/null 2>&1 || return 1
    local _iface
    _iface=$(ip -4 route show default 2>/dev/null | awk '/default/ { for(i=1;i<=NF;i++) if($i=="dev" && $(i+1) !~ /wgcf|warp|^tun|^wg|tailscale|zt/) { print $(i+1); exit } }')
    [ -n "$_iface" ] || return 1
    ip -4 addr show dev "$_iface" scope global 2>/dev/null | awk '
        /inet / { addr=$2; sub(/\/.*/, "", addr); print addr; exit }
    '
}

list_local_public_ipv4s() {
    command -v ip >/dev/null 2>&1 || return 0
    local _ip _iface _seen=""
    while read -r _ip _iface; do
        [ -n "$_ip" ] || continue
        is_valid_ipv4 "$_ip" || continue
        is_private_ipv4 "$_ip" && continue
        case " $_seen " in
            *" $_ip "*) continue ;;
        esac
        _seen="${_seen} ${_ip}"
        printf '%s %s\n' "$_ip" "$_iface"
    done <<EOF
$(ip -4 addr show scope global 2>/dev/null | awk '
    /^[0-9]+:/ { iface=$2; sub(/:.*/, "", iface) }
    /inet / && iface !~ /^(lo|wgcf|warp|tun|wg|tailscale|zt|docker|br-|veth|virbr|cni|flannel)/ {
        addr=$2; sub(/\/.*/, "", addr);
        print addr, iface
    }
')
EOF
}

is_local_ipv4() {
    local _target="$1"
    is_valid_ipv4 "$_target" || return 1
    command -v ip >/dev/null 2>&1 || return 1
    ip -4 addr show 2>/dev/null | awk '
        /inet / { addr=$2; sub(/\/.*/, "", addr); print addr }
    ' | grep -qxF "$_target"
}

get_ipv4_label() {
    local _ip="$1" _json="" _cc="" _org="" _cn_name="" _route="普通"
    is_valid_ipv4 "$_ip" || return 1
    _json=$(curl -s --connect-timeout 3 --max-time 5 "https://ipinfo.io/${_ip}/json" 2>/dev/null || true)
    if [ -n "$_json" ]; then
        _cc=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"country"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"country"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
        _org=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"org"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"org"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
    fi
    if [ -z "$_cc" ] && [ -z "$_org" ]; then
        _json=$(curl -s --connect-timeout 3 --max-time 5 "http://ip-api.com/json/${_ip}?fields=status,countryCode,as,isp" 2>/dev/null || true)
        if [ -n "$_json" ] && printf '%s\n' "$_json" | grep -q '"status"[[:space:]]*:[[:space:]]*"success"'; then
            _cc=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"countryCode"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"countryCode"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
            _org=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"as"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"as"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
            if [ -z "$_org" ]; then
                _org=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"isp"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"isp"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
            fi
        fi
    fi
    if [ -z "$_cc" ] && [ -z "$_org" ]; then
        _json=$(curl -s --connect-timeout 3 --max-time 5 "https://ipapi.co/${_ip}/json/" 2>/dev/null || true)
        if [ -n "$_json" ]; then
            _cc=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"country_code"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"country_code"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
            _org=$(printf '%s\n' "$_json" | awk '{ if (match($0, /"org"[[:space:]]*:[[:space:]]*"[^"]*"/)) { s = substr($0, RSTART, RLENGTH); sub(/^.*"org"[[:space:]]*:[[:space:]]*"/, "", s); sub(/"$/, "", s); print s; exit } }')
        fi
    fi
    _cc=$(printf '%s' "$_cc" | tr -cd 'A-Za-z' | tr '[:lower:]' '[:upper:]')
    _org=$(printf '%s' "$_org" | tr -cd ' -~' | tr '|' ' ' | sed 's/  */ /g; s/^ //; s/ $//' | cut -c1-40)
    case "$_cc" in
        CN) _cn_name="中国" ;;
        KR) _cn_name="韩国" ;;
        JP) _cn_name="日本" ;;
        HK) _cn_name="香港" ;;
        TW) _cn_name="台湾" ;;
        SG) _cn_name="新加坡" ;;
        US) _cn_name="美国" ;;
        GB) _cn_name="英国" ;;
        DE) _cn_name="德国" ;;
        FR) _cn_name="法国" ;;
        NL) _cn_name="荷兰" ;;
        CA) _cn_name="加拿大" ;;
        AU) _cn_name="澳大利亚" ;;
        "") _cn_name="" ;;
        *)  _cn_name="$_cc" ;;
    esac
    if [ "$_cc" = "CN" ] || printf '%s\n' "$_org" | grep -qiE 'CN2|CTGNet|CTG|CMIN2|CMI|9929|CUG|China Telecom|China Unicom|China Mobile|AS4809|AS138415|AS4134|AS9929|AS10099|AS58807|AS58453|AS23764'; then
        _route="优化"
    fi
    if [ -n "$_cn_name" ] || [ -n "$_org" ]; then
        printf '%s|%s|%s' "$_cn_name" "$_org" "$_route"
    fi
}

# 仅当本机检测到 >=2 个公网 IPv4 时询问是否启用双 IP 入出分离（单 IP 机器无任何额外提示）。
prompt_dualip_split() {
    local -a _ips=() _ifaces=() _labels=()
    local _ip _iface _i=0 _def_in="" _def_out="" _ans _input _sel _dstep=1
    while read -r _ip _iface; do
        [ -n "$_ip" ] || continue
        _ips+=("$_ip")
        _ifaces+=("$_iface")
    done <<EOF
$(list_local_public_ipv4s)
EOF
    [ "${#_ips[@]}" -ge 2 ] || return 0

    echo -e "\n${SKYBLUE}--- 检测到多公网 IPv4（支持双 IP 入出分离）---${PLAIN}"
    echo -e "  ${DIM}· 入口 IP ＝ 你的手机/电脑连它（选优化线路/CN2，晚高峰不卡）${PLAIN}"
    echo -e "  ${DIM}· 出口 IP ＝ 访问网站时显示的 IP（选住宅/家宽主 IP，解锁流媒体/AI）${PLAIN}"
    echo -e "  ${DIM}正在识别本机各公网 IPv4 的地区与用途...${PLAIN}"
    while [ "$_i" -lt "${#_ips[@]}" ]; do
        _labels+=("$(get_ipv4_label "${_ips[$_i]}" 2>/dev/null || true)")
        if [ -n "${DEFAULT_EGRESS_IPV4:-}" ] && [ "${_ips[$_i]}" = "$DEFAULT_EGRESS_IPV4" ]; then
            [ -z "$_def_out" ] && _def_out=$((_i + 1))
        elif [ -z "$_def_in" ]; then
            _def_in=$((_i + 1))
        fi
        _i=$((_i + 1))
    done
    [ -n "$_def_out" ] || _def_out=1
    if [ -z "$_def_in" ] || [ "$_def_in" = "$_def_out" ]; then
        [ "$_def_out" = "1" ] && _def_in=2 || _def_in=1
    fi
    _i=0
    while [ "$_i" -lt "${#_ips[@]}" ]; do
        local _idx=$((_i + 1)) _cn="" _org="" _route="普通" _prefix="" _tag="" _org_text=""
        if [ -n "${_labels[$_i]}" ]; then
            IFS='|' read -r _cn _org _route <<EOF
${_labels[$_i]}
EOF
        fi
        [ -n "$_route" ] || _route="普通"
        [ -n "$_cn" ] && _prefix="${_cn} · "
        if [ "$_idx" = "$_def_out" ]; then
            _tag="  ${GREEN}${BOLD}[${_prefix}主IP · 推荐出口（ISP）]${PLAIN}"
        elif [ "$_idx" = "$_def_in" ]; then
            _tag="  ${YELLOW}${BOLD}[${_prefix}副IP · 推荐入口（${_route}）]${PLAIN}"
        elif [ -n "$_cn" ]; then
            _tag="  ${SKYBLUE}[${_cn} · 副IP]${PLAIN}"
        fi
        [ -n "$_org" ] && _org_text="  ${DIM}${_org}${PLAIN}"
        echo -e "  ${_idx}) ${_ips[$_i]} (${_ifaces[$_i]})${_tag}${_org_text}"
        _i=$((_i + 1))
    done

    read -r -p "是否启用「双 IP 入出分离」（选 y 后直接连按两次回车即可）？[y/N]: " _ans
    case "$_ans" in
        [yY]*) ;;
        *) return 0 ;;
    esac

    while true; do
        if [ "$_dstep" = "1" ]; then
            while true; do
                read -r -p "第 1 步｜入口 IP（设备连接）[直接回车=选 ${_def_in}: ${_ips[$((_def_in - 1))]}，0 取消]: " _input
                [ -z "$_input" ] && _input="$_def_in"
                _input=$(printf '%s' "$_input" | tr -d ' \t\r\n')
                case "$_input" in
                    0|q|Q) INGRESS_IP=""; EGRESS_IP=""; return 0 ;;
                esac
                if printf '%s\n' "$_input" | grep -qE '^[0-9]+$' && [ "$_input" -ge 1 ] && [ "$_input" -le "${#_ips[@]}" ]; then
                    _sel="${_ips[$((_input - 1))]}"
                else
                    _sel="$_input"
                fi
                if is_valid_ipv4 "$_sel"; then
                    INGRESS_IP="$_sel"
                    _dstep=2
                    break
                fi
                echo -e "${RED}入口 IP 无效，请输入编号、合法 IPv4 或 0 取消${PLAIN}"
            done
            continue
        fi
        local _egress_back=0
        while true; do
            if [ "${_ips[$((_def_out - 1))]}" != "$INGRESS_IP" ]; then
                read -r -p "第 2 步｜出口 IP（访问网站）[直接回车=选 ${_def_out}: ${_ips[$((_def_out - 1))]}，0 返回]: " _input
                [ -z "$_input" ] && _input="$_def_out"
            else
                read -r -p "第 2 步｜出口 IP（访问网站，可填编号/本机 IPv4，0 返回）: " _input
            fi
            _input=$(printf '%s' "$_input" | tr -d ' \t\r\n')
            case "$_input" in
                0|q|Q) _egress_back=1; break ;;
            esac
            if printf '%s\n' "$_input" | grep -qE '^[0-9]+$' && [ "$_input" -ge 1 ] && [ "$_input" -le "${#_ips[@]}" ]; then
                _sel="${_ips[$((_input - 1))]}"
            else
                _sel="$_input"
            fi
            if ! is_valid_ipv4 "$_sel" || [ "$_sel" = "$INGRESS_IP" ]; then
                echo -e "${RED}出口 IP 无效或与入口 IP 相同${PLAIN}"
                continue
            fi
            if ! is_local_ipv4 "$_sel"; then
                echo -e "${RED}出口 IP (${_sel}) 不在本机网卡上，无法绑定源地址${PLAIN}"
                continue
            fi
            EGRESS_IP="$_sel"
            break
        done
        if [ "$_egress_back" = "1" ]; then
            _dstep=1
            continue
        fi
        break
    done

    if is_local_ipv4 "$INGRESS_IP"; then
        NAT_MODE=0
    else
        NAT_MODE=1
    fi
    PUBLIC_IP="$INGRESS_IP"
    PUBLIC_IPV6=""
    IPV6_ONLY=0
    echo -e "${GREEN}✓ 已启用双 IP 入出分离：入口 ${INGRESS_IP} → 出口源 IP ${EGRESS_IP}${PLAIN}"
    return 0
}

detect_network() {
    echo -e "${YELLOW}正在检测网络环境...${PLAIN}"
    NAT_MODE=0; IPV6_ONLY=0; HAS_IPV4=0; HAS_IPV6=0; PUBLIC_IP=""; PUBLIC_IPV6=""; DEFAULT_EGRESS_IPV4=""; WARP_ACTIVE=0; IPV4_UNVERIFIED=0
    local _ip _url

    detect_warp && WARP_ACTIVE=1 || true
    DEFAULT_EGRESS_IPV4=$(get_default_public_ipv4 2>/dev/null || true)

    # IPv6 优先探测
    for _url in $IPV6_PROBE_URLS; do
        _ip=$(curl -s6 --connect-timeout 3 --max-time 5 "$_url" 2>/dev/null | extract_probe_ip)
        if is_valid_ipv6 "$_ip"; then
            PUBLIC_IPV6="$_ip"; HAS_IPV6=1; break
        fi
    done

    _ip=$(get_native_public_ipv4 2>/dev/null || true)
    if is_valid_ipv4 "$_ip"; then
        PUBLIC_IP="$_ip"; HAS_IPV4=1
    elif [ "$WARP_ACTIVE" = "0" ] && is_valid_ipv4 "$DEFAULT_EGRESS_IPV4"; then
        PUBLIC_IP="$DEFAULT_EGRESS_IPV4"; HAS_IPV4=1
    else
        # 公网 IP 探测站全部不可达（被墙、限速或临时故障）时不能断定“本机没有 IPv4”。
        # 原生网卡有全局 IPv4 且存在默认 IPv4 路由即认定具备 IPv4；
        # 缺少这个兜底会把双栈机误判为纯 IPv6，节点只写 IPv6 地址，IPv4 客户端全部连不上。
        local _local_ipv4
        _local_ipv4=$(get_native_local_ipv4 2>/dev/null || true)
        if is_valid_ipv4 "$_local_ipv4" && has_default_ipv4_route; then
            HAS_IPV4=1
            IPV4_UNVERIFIED=1
            if is_private_ipv4 "$_local_ipv4"; then
                # 私网地址只能证明有 IPv4 出网，不能作为节点地址。
                NAT_MODE=1
            else
                PUBLIC_IP="$_local_ipv4"
            fi
        fi
    fi

    # PUBLIC_IP 为空表示公网地址未确认，此时不做 NAT 比对（NAT_MODE 已在兜底分支置位）。
    if [ "$HAS_IPV4" = "1" ] && [ -n "$PUBLIC_IP" ] && command -v ip >/dev/null 2>&1; then
        local _local_ips
        _local_ips=$(ip addr show 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -v '^127\.' | grep -v '^169\.254\.')
        echo "$_local_ips" | grep -q "^${PUBLIC_IP}$" || NAT_MODE=1
    fi

    [ "$HAS_IPV4" = "0" ] && [ "$HAS_IPV6" = "1" ] && IPV6_ONLY=1

    if   [ "$NAT_MODE" = "1" ] && [ -z "$PUBLIC_IP" ]; then echo -e "  机器类型: ${YELLOW}NAT 机器${PLAIN}（公网 IPv4 未确认，请手动指定节点地址）"
    elif [ "$NAT_MODE"  = "1" ]; then echo -e "  机器类型: ${YELLOW}NAT 机器${PLAIN}（公网 IPv4: ${PUBLIC_IP}）"
    elif [ "$IPV6_ONLY" = "1" ]; then echo -e "  机器类型: ${YELLOW}纯 IPv6${PLAIN}（IPv6: ${PUBLIC_IPV6}）"
    elif [ "$HAS_IPV6"  = "1" ]; then echo -e "  机器类型: ${GREEN}双栈${PLAIN}（IPv6: ${PUBLIC_IPV6} | IPv4: ${PUBLIC_IP}）"
    elif [ "$HAS_IPV4"  = "1" ]; then echo -e "  机器类型: ${GREEN}标准 IPv4${PLAIN}（IP: ${PUBLIC_IP}）"
    else                               echo -e "  机器类型: ${RED}无法检测，请手动输入${PLAIN}"
    fi
    if [ "${IPV4_UNVERIFIED:-0}" = "1" ]; then
        echo -e "  ${YELLOW}提示: 公网 IP 探测站不可达，已按本机默认路由确认 IPv4 可用${PLAIN}"
    fi
    if [ "$WARP_ACTIVE" = "1" ]; then
        echo -e "  WARP 状态: ${YELLOW}已检测到${PLAIN}（仅作为出站，不用于节点入口）"
        [ -n "$DEFAULT_EGRESS_IPV4" ] && echo -e "  默认出口 IPv4: ${YELLOW}${DEFAULT_EGRESS_IPV4}${PLAIN}"
        if [ -n "$PUBLIC_IP" ] && [ -n "$DEFAULT_EGRESS_IPV4" ] && [ "$DEFAULT_EGRESS_IPV4" != "$PUBLIC_IP" ]; then
            echo -e "  原生入口 IPv4: ${GREEN}${PUBLIC_IP}${PLAIN}"
            echo -e "  ${RED}注意: 默认出站与节点 IP 不一致，流媒体可能判 VPN；SS 无法绑定出站网卡，请关闭 WARP 或修正路由${PLAIN}"
        fi
    fi

    if [ "$HAS_IPV6" = "0" ]; then
        echo -e "\n${RED}==========================================================${PLAIN}"
        echo -e "${RED}警告：未检测到公网 IPv6 地址！${PLAIN}"
        echo -e "${RED}Shadowsocks 协议在纯 IPv4 环境下较易被识别并封锁。${PLAIN}"
        echo -e "${YELLOW}建议在 双栈(IPv4+IPv6) 或 纯 IPv6 的 VPS 上使用。${PLAIN}"
        echo -e "${RED}==========================================================${PLAIN}"
        read -r -p "是否强制继续安装？(风险自负) [y/N]: " _force
        [[ "$_force" =~ ^[yY]$ ]] || { echo "已取消。"; return 1; }
    fi
}

# ============================================================
# 防火墙端口放行
# ============================================================

open_ports() {
    local _port="$1" _fw_meta="$SS_META/firewall" _proto
    valid_port "$_port" || { echo -e "${RED}无效的防火墙端口: ${_port}${PLAIN}"; return 1; }
    mkdir -p "$_fw_meta" 2>/dev/null || {
        echo -e "${RED}无法创建防火墙规则记录目录，已取消放行${PLAIN}"
        return 1
    }
    echo -e "${YELLOW}正在自动放行 Linux 系统防火墙端口 ${_port}...${PLAIN}"

    # firewalld：用 --state 判断运行状态（比 is-active 更可靠）
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        for _proto in tcp udp; do
            if ! firewall-cmd --permanent --query-port="${_port}/${_proto}" >/dev/null 2>&1; then
                if ! firewall-cmd --permanent --add-port="${_port}/${_proto}" >/dev/null 2>&1; then
                    close_ports "$_port"
                    echo -e "${RED}firewalld 放行 ${_proto}/${_port} 失败${PLAIN}"
                    return 1
                fi
                : > "$_fw_meta/firewalld-${_port}-${_proto}"
            fi
        done
        if ! firewall-cmd --reload >/dev/null 2>&1; then
            close_ports "$_port"
            echo -e "${RED}firewalld 重载失败${PLAIN}"
            return 1
        fi
        for _proto in tcp udp; do
            firewall-cmd --query-port="${_port}/${_proto}" >/dev/null 2>&1 || {
                close_ports "$_port"
                echo -e "${RED}firewalld 未能应用 ${_proto}/${_port}${PLAIN}"
                return 1
            }
        done
        echo -e "  ${GREEN}✓ firewalld 已放行 tcp+udp/${_port}${PLAIN}"
        return 0
    fi

    # ufw：用 ufw status 判断 active（比 is-active 更可靠）
    if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qE '^Status:[[:space:]]+active[[:space:]]*$'; then
        for _proto in tcp udp; do
            if ! LC_ALL=C ufw status 2>/dev/null | grep -qE "^${_port}/${_proto}[[:space:]]+ALLOW"; then
                if ! LC_ALL=C ufw allow "${_port}/${_proto}" >/dev/null || \
                    ! LC_ALL=C ufw status 2>/dev/null | grep -qE "^${_port}/${_proto}[[:space:]]+ALLOW"; then
                    close_ports "$_port"
                    echo -e "${RED}ufw 放行 ${_proto}/${_port} 失败${PLAIN}"
                    return 1
                fi
                : > "$_fw_meta/ufw-${_port}-${_proto}"
            fi
        done
        echo -e "  ${GREEN}✓ ufw 已放行 tcp+udp/${_port}${PLAIN}"
        return 0
    fi

    if command -v iptables >/dev/null 2>&1; then
        for _proto in tcp udp; do
            if ! iptables -C INPUT -p "$_proto" --dport "${_port}" -j ACCEPT >/dev/null 2>&1; then
                if ! iptables -I INPUT -p "$_proto" --dport "${_port}" -j ACCEPT >/dev/null 2>&1 || \
                    ! iptables -C INPUT -p "$_proto" --dport "${_port}" -j ACCEPT >/dev/null 2>&1; then
                    close_ports "$_port"
                    echo -e "${RED}iptables 放行 ${_proto}/${_port} 失败${PLAIN}"
                    return 1
                fi
                : > "$_fw_meta/iptables4-${_port}-${_proto}"
            fi
        done
        if [ "$HAS_IPV6" = "1" ] && command -v ip6tables >/dev/null 2>&1; then
            for _proto in tcp udp; do
                if ! ip6tables -C INPUT -p "$_proto" --dport "${_port}" -j ACCEPT >/dev/null 2>&1; then
                    if ! ip6tables -I INPUT -p "$_proto" --dport "${_port}" -j ACCEPT >/dev/null 2>&1 || \
                        ! ip6tables -C INPUT -p "$_proto" --dport "${_port}" -j ACCEPT >/dev/null 2>&1; then
                        close_ports "$_port"
                        echo -e "${RED}ip6tables 放行 ${_proto}/${_port} 失败${PLAIN}"
                        return 1
                    fi
                    : > "$_fw_meta/iptables6-${_port}-${_proto}"
                fi
            done
        fi
        if command -v netfilter-persistent >/dev/null 2>&1; then
            netfilter-persistent save >/dev/null 2>&1 || echo -e "  ${YELLOW}! 规则已生效，但持久化保存失败${PLAIN}"
        elif [ -f /etc/sysconfig/iptables ] && command -v service >/dev/null 2>&1; then
            service iptables save >/dev/null 2>&1 || echo -e "  ${YELLOW}! 规则已生效，但持久化保存失败${PLAIN}"
        fi
        echo -e "  ${GREEN}✓ iptables 已放行 tcp+udp/${_port}${PLAIN}"
        return 0
    fi

    echo -e "  ${YELLOW}! 未检测到启用的本机防火墙；请确认云安全组已放行 tcp+udp/${_port}${PLAIN}"
    return 0
}

close_ports() {
    local _port="$1" _fw_meta="$SS_META/firewall" _backend _proto
    valid_port "$_port" || return 0
    for _proto in tcp udp; do
        if [ -f "$_fw_meta/firewalld-${_port}-${_proto}" ] && command -v firewall-cmd >/dev/null 2>&1; then
            firewall-cmd --permanent --remove-port="${_port}/${_proto}" >/dev/null 2>&1 || true
            rm -f "$_fw_meta/firewalld-${_port}-${_proto}"
        fi
        if [ -f "$_fw_meta/ufw-${_port}-${_proto}" ] && command -v ufw >/dev/null 2>&1; then
            ufw delete allow "${_port}/${_proto}" >/dev/null 2>&1 || true
            rm -f "$_fw_meta/ufw-${_port}-${_proto}"
        fi
        for _backend in iptables4 iptables6; do
            [ -f "$_fw_meta/${_backend}-${_port}-${_proto}" ] || continue
            if [ "$_backend" = "iptables4" ] && command -v iptables >/dev/null 2>&1; then
                iptables -D INPUT -p "$_proto" --dport "$_port" -j ACCEPT >/dev/null 2>&1 || true
            elif [ "$_backend" = "iptables6" ] && command -v ip6tables >/dev/null 2>&1; then
                ip6tables -D INPUT -p "$_proto" --dport "$_port" -j ACCEPT >/dev/null 2>&1 || true
            fi
            rm -f "$_fw_meta/${_backend}-${_port}-${_proto}"
        done
    done
    command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 || true
    command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
}

# ============================================================
# 服务管理
# ============================================================

service_start() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl start shadowsocks-server
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-service shadowsocks-server start
    else
        nohup "$SS_BIN" -c "$SS_CONFIG" >/var/log/ssserver.log 2>&1 & echo $! > /var/run/ssserver.pid
    fi
}

service_stop() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl stop shadowsocks-server 2>/dev/null
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-service shadowsocks-server stop 2>/dev/null
    else
        [ -f /var/run/ssserver.pid ] && kill "$(cat /var/run/ssserver.pid)" 2>/dev/null && rm -f /var/run/ssserver.pid
        pkill -f "ssserver" 2>/dev/null
    fi
}

service_restart() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl restart shadowsocks-server
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-service shadowsocks-server restart
    else
        service_stop
        sleep 1
        service_start
    fi
}

service_enable() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl daemon-reload
        systemctl enable shadowsocks-server >/dev/null 2>&1
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-update add shadowsocks-server default >/dev/null 2>&1
    fi
}

service_disable() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl disable shadowsocks-server 2>/dev/null
        systemctl daemon-reload
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-update del shadowsocks-server default 2>/dev/null
    fi
}

service_is_active() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl is-active --quiet shadowsocks-server
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-service shadowsocks-server status 2>/dev/null | grep -q "started"
    else
        [ -f /var/run/ssserver.pid ] && kill -0 "$(cat /var/run/ssserver.pid)" 2>/dev/null
    fi
}

service_is_healthy() {
    service_is_active || return 1
    valid_port "${LISTEN_PORT:-}" || return 1
    command -v ss >/dev/null 2>&1 || return 1
    ss -lntu 2>/dev/null | awk -v port="$LISTEN_PORT" '
        NR > 1 { addr=$5; if (addr == "") addr=$4; if (addr ~ (":" port "$")) found=1 }
        END { exit(found ? 0 : 1) }
    '
}

wait_for_health() {
    local _attempts="${1:-12}" _i=0
    while [ "$_i" -lt "$_attempts" ]; do
        service_is_healthy && return 0
        _i=$((_i + 1))
        [ "$_i" -lt "$_attempts" ] && sleep 1
    done
    return 1
}

has_free_space_mb() {
    local _path="$1" _required="$2" _available
    command -v df >/dev/null 2>&1 || return 0
    _available=$(df -Pk "$_path" 2>/dev/null | awk 'NR == 2 { print $4; exit }')
    [ -z "$_available" ] && return 0
    [ "$_available" -ge $((_required * 1024)) ]
}

check_download_space() {
    has_free_space_mb "$(disk_tmp_dir)" 128 && has_free_space_mb "$(dirname "$SS_BIN")" 32 || {
        echo -e "${RED}磁盘空间不足：下载并解压 Shadowsocks 至少需要临时分区 128MB、目标分区 32MB${PLAIN}"
        return 1
    }
}

service_is_enabled() {
    if [ "$INIT_SYS" = "systemd" ]; then
        systemctl is-enabled --quiet shadowsocks-server 2>/dev/null
    elif [ "$INIT_SYS" = "openrc" ]; then
        rc-update show default 2>/dev/null | grep -qE '(^|[[:space:]])shadowsocks-server([[:space:]]|$)'
    else
        return 1
    fi
}

service_logs() {
    if [ "$INIT_SYS" = "systemd" ]; then
        journalctl -u shadowsocks-server -n 50 --no-pager
    else
        tail -n 50 /var/log/ssserver.log 2>/dev/null || echo -e "${YELLOW}暂无日志${PLAIN}"
    fi
}

setup_systemd_service() {
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Shadowsocks-Rust Server
After=network.target

[Service]
Type=simple
User=root
ExecStart=${SS_BIN} -c ${SS_CONFIG}
Restart=on-failure
RestartSec=5s
LimitNOFILE=512000

[Install]
WantedBy=multi-user.target
EOF
}

setup_openrc_service() {
    cat > "$OPENRC_SERVICE" <<'SVCHEAD'
#!/sbin/openrc-run

name="shadowsocks-server"
description="Shadowsocks-Rust Server"
SVCHEAD
    cat >> "$OPENRC_SERVICE" <<EOF
command="${SS_BIN}"
command_args="-c ${SS_CONFIG}"
command_background=true
pidfile="/var/run/ssserver.pid"
output_log="/var/log/ssserver.log"
error_log="/var/log/ssserver.log"

depend() {
    need net
    after firewall
}
EOF
    chmod +x "$OPENRC_SERVICE"
}

backup_current_install() {
    INSTALL_BACKUP_DIR=$(mktemp -d "$(disk_tmp_dir)/ss-install-backup-XXXXXX" 2>/dev/null) || return 1
    [ ! -f "$SS_BIN" ] || cp -a "$SS_BIN" "$INSTALL_BACKUP_DIR/bin" || { discard_install_backup; return 1; }
    [ ! -f "$SS_CONFIG" ] || cp -a "$SS_CONFIG" "$INSTALL_BACKUP_DIR/config" || { discard_install_backup; return 1; }
    [ ! -d "$SS_META" ] || cp -a "$SS_META" "$INSTALL_BACKUP_DIR/meta" || { discard_install_backup; return 1; }
    [ ! -f "$SERVICE_FILE" ] || cp -a "$SERVICE_FILE" "$INSTALL_BACKUP_DIR/systemd-service" || { discard_install_backup; return 1; }
    [ ! -f "$OPENRC_SERVICE" ] || cp -a "$OPENRC_SERVICE" "$INSTALL_BACKUP_DIR/openrc-service" || { discard_install_backup; return 1; }
    service_is_active && : > "$INSTALL_BACKUP_DIR/was-active" || true
    service_is_enabled && : > "$INSTALL_BACKUP_DIR/was-enabled" || true
    arm_install_rollback
}

arm_install_rollback() {
    [ "$INSTALL_ROLLBACK_ARMED" = "0" ] || return 0
    INSTALL_PREV_INT_TRAP=$(trap -p INT)
    INSTALL_PREV_TERM_TRAP=$(trap -p TERM)
    trap 'rollback_install_on_signal 130' INT
    trap 'rollback_install_on_signal 143' TERM
    INSTALL_ROLLBACK_ARMED=1
}

disarm_install_rollback() {
    [ "$INSTALL_ROLLBACK_ARMED" = "1" ] || return 0
    trap - INT TERM
    [ -z "$INSTALL_PREV_INT_TRAP" ] || eval "$INSTALL_PREV_INT_TRAP"
    [ -z "$INSTALL_PREV_TERM_TRAP" ] || eval "$INSTALL_PREV_TERM_TRAP"
    INSTALL_PREV_INT_TRAP=""
    INSTALL_PREV_TERM_TRAP=""
    INSTALL_ROLLBACK_ARMED=0
}

rollback_install_on_signal() {
    local _status="$1"
    trap - INT TERM
    echo -e "\n${YELLOW}安装被中断，正在恢复原配置和服务...${PLAIN}" >&2
    restore_current_install
    exit "$_status"
}

discard_install_backup() {
    [ -n "$INSTALL_BACKUP_DIR" ] && rm -rf "$INSTALL_BACKUP_DIR"
    INSTALL_BACKUP_DIR=""
    disarm_install_rollback
}

restore_current_install() {
    local _marker
    [ -n "$INSTALL_BACKUP_DIR" ] && [ -d "$INSTALL_BACKUP_DIR" ] || return 0
    service_stop
    service_disable
    for _marker in "$INSTALL_BACKUP_DIR"/meta/firewall/*; do
        [ -f "$_marker" ] || continue
        rm -f "$SS_META/firewall/$(basename "$_marker")"
    done
    close_ports "${LISTEN_PORT:-}"
    rm -f "$SS_BIN" "$SS_CONFIG" "$SERVICE_FILE" "$OPENRC_SERVICE"
    rm -rf "$SS_META"
    [ -f "$INSTALL_BACKUP_DIR/bin" ] && cp -a "$INSTALL_BACKUP_DIR/bin" "$SS_BIN"
    [ -f "$INSTALL_BACKUP_DIR/config" ] && cp -a "$INSTALL_BACKUP_DIR/config" "$SS_CONFIG"
    [ -d "$INSTALL_BACKUP_DIR/meta" ] && cp -a "$INSTALL_BACKUP_DIR/meta" "$SS_META"
    [ -f "$INSTALL_BACKUP_DIR/systemd-service" ] && cp -a "$INSTALL_BACKUP_DIR/systemd-service" "$SERVICE_FILE"
    [ -f "$INSTALL_BACKUP_DIR/openrc-service" ] && cp -a "$INSTALL_BACKUP_DIR/openrc-service" "$OPENRC_SERVICE"
    [ "$INIT_SYS" = "systemd" ] && systemctl daemon-reload
    [ -f "$INSTALL_BACKUP_DIR/was-enabled" ] && service_enable >/dev/null 2>&1 || true
    [ -f "$INSTALL_BACKUP_DIR/was-active" ] && service_start >/dev/null 2>&1 || true
    discard_install_backup
}

close_replaced_install_port() {
    local _old_port=""
    [ -f "$INSTALL_BACKUP_DIR/meta/listen_port" ] || return 0
    _old_port=$(cat "$INSTALL_BACKUP_DIR/meta/listen_port" 2>/dev/null || true)
    valid_port "$_old_port" || return 0
    [ "$_old_port" = "$LISTEN_PORT" ] || close_ports "$_old_port"
}

# ============================================================
# 依赖安装
# ============================================================

retry_command() {
    local _attempt=1 _max=3 _delay=2
    while [ "$_attempt" -le "$_max" ]; do
        "$@" && return 0
        [ "$_attempt" -ge "$_max" ] && break
        echo -e "${YELLOW}命令执行失败或包管理器被占用，${_delay} 秒后重试 (${_attempt}/${_max})...${PLAIN}" >&2
        sleep "$_delay"
        _attempt=$((_attempt + 1)); _delay=$((_delay * 2))
    done
    return 1
}

install_dependencies() {
    local _cmd _ready=1
    for _cmd in curl openssl tar xz ip ss; do
        command -v "$_cmd" >/dev/null 2>&1 || _ready=0
    done
    if [ "$_ready" = "1" ]; then
        echo -e "${GREEN}✓ 核心依赖已就绪，跳过软件源刷新${PLAIN}"
        return 0
    fi

    echo -e "${YELLOW}正在补齐必要依赖...${PLAIN}"

    if command -v apt-get >/dev/null 2>&1; then
        retry_command apt-get update -qq >/dev/null 2>&1
        # qrencode 用于终端内渲染二维码
        retry_command apt-get install -y -qq curl wget ca-certificates openssl tar xz-utils iproute2 procps >/dev/null 2>&1
        apt-get install -y -qq qrencode >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        retry_command dnf install -y curl wget ca-certificates openssl tar xz iproute procps-ng >/dev/null 2>&1
        dnf install -y qrencode >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        retry_command yum install -y curl wget ca-certificates openssl tar xz iproute procps-ng >/dev/null 2>&1
        yum install -y qrencode >/dev/null 2>&1 || true
    elif command -v pacman >/dev/null 2>&1; then
        retry_command pacman -Sy --noconfirm curl wget ca-certificates openssl tar xz iproute2 procps-ng >/dev/null 2>&1
        pacman -S --noconfirm qrencode >/dev/null 2>&1 || true
    elif command -v apk >/dev/null 2>&1; then
        retry_command apk update -q >/dev/null 2>&1
        retry_command apk add --no-cache bash curl wget ca-certificates openssl tar xz iproute2 procps >/dev/null 2>&1
        apk add --no-cache libqrencode >/dev/null 2>&1 || true
    fi

    local _missing=0
    for _cmd in curl openssl tar xz ip ss; do
        if ! command -v "$_cmd" >/dev/null 2>&1; then
            echo -e "${RED}致命错误: 系统中缺少组件 [ $_cmd ]${PLAIN}"
            _missing=1
        fi
    done
    [ "$_missing" -eq 1 ] && return 1
    return 0
}

download_file() {
    local _url="$1" _dest="$2" _attempt=1 _delay=2
    while [ "$_attempt" -le 3 ]; do
        if command -v curl >/dev/null 2>&1 && curl -fL --connect-timeout 10 --max-time 120 -o "$_dest" "$_url" 2>/dev/null; then return 0; fi
        if command -v wget >/dev/null 2>&1 && wget -q --timeout=60 -O "$_dest" "$_url" 2>/dev/null; then return 0; fi
        rm -f "$_dest"
        [ "$_attempt" -ge 3 ] && break
        sleep "$_delay"; _attempt=$((_attempt + 1)); _delay=$((_delay * 2))
    done
    return 1
}

valid_port() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

port_is_listening() {
    local _port="$1"
    if command -v ss >/dev/null 2>&1; then
        ss -lntu 2>/dev/null | awk -v port="$_port" '
            NR > 1 { for (i=4; i<=NF; i++) if ($i ~ (":" port "$")) found=1 }
            END { exit(found ? 0 : 1) }
        '
    elif command -v netstat >/dev/null 2>&1; then
        netstat -lntu 2>/dev/null | awk -v port="$_port" '
            NR > 1 { for (i=4; i<=NF; i++) if ($i ~ (":" port "$")) found=1 }
            END { exit(found ? 0 : 1) }
        '
    else
        return 1
    fi
}

generate_random_port() {
    local _attempt=0 _number _port
    while [ "$_attempt" -lt 32 ]; do
        _number=$(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d ' ')
        [ -n "$_number" ] || _number=$(($(date +%s) + $$ + _attempt))
        _port=$((10000 + (_number % 55536)))
        if ! port_is_listening "$_port"; then
            printf '%s' "$_port"
            return 0
        fi
        _attempt=$((_attempt + 1))
    done
    return 1
}

valid_json_secret() {
    ! echo "$1" | grep -qE '["\\]|[[:cntrl:]]'
}

# ============================================================
# 获取最新版本 & 下载二进制
# ============================================================

# 校验并规范化 shadowsocks-rust 版本 tag（形如 v1.23.1）。
# 重定向兜底失败时 curl 仍会输出原始请求 URL，裸 sed 抽不出 tag 就会把整条
# URL 当成版本号并拼进下载 URL 与压缩包文件名，非空检查拦不住。
normalize_ss_tag() {
    local _tag="$1"
    _tag=$(printf '%s' "$_tag" | tr -d '[:space:]' | sed -E 's#^.*/tag/##; s#^.*/download/##; s#[?].*$##')
    [ -n "$_tag" ] || return 1
    case "$_tag" in
        v*) ;;
        *) _tag="v${_tag}" ;;
    esac
    printf '%s\n' "$_tag" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+$' || return 1
    printf '%s' "$_tag"
}

set_ss_version_tag() {
    local _candidate _normalized
    for _candidate in "$@"; do
        _normalized=$(normalize_ss_tag "$_candidate" 2>/dev/null || true)
        if [ -n "$_normalized" ]; then
            LAST_VERSION="$_normalized"
            return 0
        fi
    done
    return 1
}

get_latest_version() {
    echo -e "${YELLOW}正在获取最新版本...${PLAIN}"
    LAST_VERSION=""
    local _candidate _page _url

    _candidate=$(curl -fsSL --connect-timeout 8 --max-time 15 \
        "https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest" 2>/dev/null \
        | awk -F'"' '/"tag_name":/ { print $4; exit }' 2>/dev/null || true)
    set_ss_version_tag "$_candidate" || true

    # GitHub API 限频或被阻断时改走重定向；镜像用于 github.com 不可达的网络。
    if [ -z "$LAST_VERSION" ]; then
        for _url in \
            "https://github.com/shadowsocks/shadowsocks-rust/releases/latest" \
            "https://kkgithub.com/shadowsocks/shadowsocks-rust/releases/latest" \
            "https://gh-proxy.com/https://github.com/shadowsocks/shadowsocks-rust/releases/latest"
        do
            _candidate=$(curl -Ls --connect-timeout 8 --max-time 15 -o /dev/null -w "%{url_effective}" "$_url" 2>/dev/null || true)
            set_ss_version_tag "$_candidate" && break
        done
    fi

    if [ -z "$LAST_VERSION" ]; then
        for _url in \
            "https://github.com/shadowsocks/shadowsocks-rust/releases" \
            "https://kkgithub.com/shadowsocks/shadowsocks-rust/releases"
        do
            _page=$(curl -fsSL --connect-timeout 8 --max-time 15 "$_url" 2>/dev/null || true)
            _candidate=$(printf '%s\n' "$_page" \
                | grep -oE 'shadowsocks/shadowsocks-rust/releases/(tag|download)/v[0-9]+\.[0-9]+\.[0-9]+' \
                | sed -E 's#.*/(tag|download)/##' | head -1)
            set_ss_version_tag "$_candidate" && break
        done
    fi

    if [ -z "$LAST_VERSION" ]; then
        echo -e "${RED}获取版本失败，请检查网络（可能被 GitHub API 限频）${PLAIN}"
        return 1
    fi

    echo -e "${GREEN}最新版本: ${LAST_VERSION}${PLAIN}"
}

download_ss() {
    check_download_space || return 1
    local _arch
    case $(uname -m) in
        x86_64)          _arch="x86_64-unknown-linux-musl" ;;
        aarch64|arm64)   _arch="aarch64-unknown-linux-musl" ;;
        armv7l|armv7)    _arch="armv7-unknown-linux-musl"  ;;
        s390x)           _arch="s390x-unknown-linux-musl"  ;;
        loongarch64)     _arch="loongarch64-unknown-linux-musl" ;;
        *) echo -e "${RED}不支持的架构: $(uname -m)${PLAIN}" && return 1 ;;
    esac

    echo -e "${SKYBLUE}>>> 已强制使用 musl 静态编译库，彻底免疫一切 GLIBC 报错！ <<<${PLAIN}"

    local _url="https://github.com/shadowsocks/shadowsocks-rust/releases/download/${LAST_VERSION}/shadowsocks-${LAST_VERSION}.${_arch}.tar.xz"
    local _tmp_archive _tmp_dir
    _tmp_archive=$(mktemp "$(disk_tmp_dir)/ss-rust-archive-XXXXXX" 2>/dev/null) || {
        echo -e "${RED}无法创建下载临时文件${PLAIN}"
        return 1
    }
    _tmp_dir=$(mktemp -d "$(disk_tmp_dir)/ss-rust-XXXXXX" 2>/dev/null) || {
        rm -f "$_tmp_archive"
        echo -e "${RED}无法创建解压临时目录${PLAIN}"
        return 1
    }

    echo -e "${YELLOW}正在下载 shadowsocks-rust ${LAST_VERSION} (${_arch})...${PLAIN}"
    download_file "$_url" "$_tmp_archive" \
        || { echo -e "${RED}下载失败，请检查网络${PLAIN}"; rm -f "$_tmp_archive"; rm -rf "$_tmp_dir"; return 1; }
    tar -xf "$_tmp_archive" -C "$_tmp_dir" ssserver \
        || { echo -e "${RED}解压失败${PLAIN}"; rm -f "$_tmp_archive"; rm -rf "$_tmp_dir"; return 1; }
    chmod +x "$_tmp_dir/ssserver"
    local _downloaded_raw _downloaded_version
    _downloaded_raw=$("$_tmp_dir/ssserver" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$_downloaded_raw" ] && _downloaded_version="v${_downloaded_raw}"
    if [ "${_downloaded_version:-}" != "$LAST_VERSION" ]; then
        echo -e "${RED}下载的二进制版本校验失败（期望 ${LAST_VERSION}，得到 ${_downloaded_version:-未知}）${PLAIN}"
        rm -f "$_tmp_archive"; rm -rf "$_tmp_dir"
        return 1
    fi
    mv -f "$_tmp_dir/ssserver" "$SS_BIN"
    rm -f "$_tmp_archive"; rm -rf "$_tmp_dir"
    echo -e "${GREEN}下载完成${PLAIN}"
}

# ============================================================
# 安装
# ============================================================

install_ss() {
    local _default_port
    install_dependencies || return
    INGRESS_IP=""; EGRESS_IP=""
    detect_network || return
    prompt_dualip_split || return
    get_latest_version || return
    backup_current_install || { echo -e "${RED}无法创建重装备份，已取消安装${PLAIN}"; return; }
    download_ss || { restore_current_install; return; }

    mkdir -p /etc/shadowsocks-rust "$SS_META"

    _default_port=$(generate_random_port) || { echo -e "${RED}无法生成可用随机端口${PLAIN}"; restore_current_install; return; }
    echo -e "\n${SKYBLUE}--- 配置 Shadowsocks 协议 ---${PLAIN}"
    if [ "$NAT_MODE" = "1" ]; then
        read -r -p "请输入本机监听端口 [随机默认 ${_default_port}]: " LISTEN_PORT
        [[ -z "$LISTEN_PORT" ]] && LISTEN_PORT="$_default_port"
        valid_port "$LISTEN_PORT" || { echo -e "${RED}端口必须为 1-65535 的整数${PLAIN}"; restore_current_install; return; }
        read -r -p "请输入对外转发端口 [留空=与监听端口相同]: " EXT_PORT
        [[ -z "$EXT_PORT" ]] && EXT_PORT="$LISTEN_PORT"
        valid_port "$EXT_PORT" || { echo -e "${RED}对外端口必须为 1-65535 的整数${PLAIN}"; restore_current_install; return; }
    else
        read -r -p "请输入端口 [随机默认 ${_default_port}]: " LISTEN_PORT
        [[ -z "$LISTEN_PORT" ]] && LISTEN_PORT="$_default_port"
        valid_port "$LISTEN_PORT" || { echo -e "${RED}端口必须为 1-65535 的整数${PLAIN}"; restore_current_install; return; }
        EXT_PORT="$LISTEN_PORT"
    fi

    _select_cipher || { restore_current_install; return; }
    _write_config || {
        echo -e "${RED}配置文件写入失败${PLAIN}"
        restore_current_install
        return
    }
    _save_meta

    open_ports "$LISTEN_PORT" || { restore_current_install; return; }

    if   [ "$INIT_SYS" = "systemd" ]; then setup_systemd_service
    elif [ "$INIT_SYS" = "openrc"  ]; then setup_openrc_service
    fi

    service_enable || { echo -e "${RED}Shadowsocks 服务开机启动设置失败${PLAIN}"; restore_current_install; return; }
    if service_is_active; then
        service_restart || { restore_current_install; return; }
    else
        service_start || { restore_current_install; return; }
    fi

    if wait_for_health; then
        echo -e "${GREEN}✓ Shadowsocks 服务端启动成功${PLAIN}"
    else
        echo -e "${RED}✗ 启动失败，请查看以下日志排查原因：${PLAIN}"
        service_logs
        restore_current_install
        echo -e "${YELLOW}已恢复安装前的 Shadowsocks 配置和服务${PLAIN}"
        read -r -p "按回车键返回主菜单..." _tmp
        return
    fi

    close_replaced_install_port
    discard_install_backup
    show_config
}

# 协议选择（安装 & 修改配置 共用）
_select_cipher() {
    echo -e "\n${YELLOW}请选择要使用的加密协议：${PLAIN}"
    echo -e " 1. ${GREEN}aes-256-gcm${PLAIN} (经典原版协议，100% 兼容全平台，【默认推荐】)"
    echo -e " 2. ${RED}2022-blake3-aes-256-gcm${PLAIN} (SS-2022 协议，强抗封锁，但要求时间极其准确)"
    read -r -p "请输入选项 [1 或 2，默认 1]: " _cipher_opt

    if [ "$_cipher_opt" = "2" ]; then
        METHOD="2022-blake3-aes-256-gcm"
        PASSWORD=$(openssl rand -base64 32 | tr -d ' \n\r')
        echo -e "${YELLOW}已启用 SS-2022，系统已自动生成 32 字节规范密钥 -> ${PASSWORD}${PLAIN}"
        echo -e "${YELLOW}正在尝试同步服务器时间以防连接超时...${PLAIN}"
        command -v timedatectl >/dev/null 2>&1 && timedatectl set-ntp true >/dev/null 2>&1
    else
        METHOD="aes-256-gcm"
        read -r -p "请设置连接密码 [留空自动生成]: " PASSWORD
        [[ -z "$PASSWORD" ]] && PASSWORD=$(openssl rand -base64 16 | tr -d ' \n\r')
        valid_json_secret "$PASSWORD" || {
            echo -e "${RED}密码不能包含双引号、反斜杠或控制字符${PLAIN}"
            return 1
        }
        echo -e "${GREEN}已启用经典 aes-256-gcm 协议，保证最高连通率！${PLAIN}"
    fi
}

# 写入 config.json
_write_config() {
    local LISTEN_ADDR="0.0.0.0" _config_dir _tmp_config _egress_line=""
    if [ -n "${INGRESS_IP:-}" ] && is_local_ipv4 "$INGRESS_IP"; then
        LISTEN_ADDR="$INGRESS_IP"
    elif [ "$HAS_IPV6" = "1" ] && [ -z "${INGRESS_IP:-}" ]; then
        LISTEN_ADDR="::"
    fi
    if [ -n "${EGRESS_IP:-}" ]; then
        _egress_line="
    \"outbound_bind_addr\": \"${EGRESS_IP}\","
    fi

    _config_dir=$(dirname "$SS_CONFIG")
    _tmp_config=$(mktemp "${_config_dir}/config.json.XXXXXX" 2>/dev/null) || return 1
    if ! cat > "$_tmp_config" <<EOF
{
    "server": "$LISTEN_ADDR",
    "server_port": $LISTEN_PORT,
    "password": "$PASSWORD",
    "method": "$METHOD",
    "mode": "tcp_and_udp",${_egress_line}
    "timeout": 300
}
EOF
    then
        rm -f "$_tmp_config"
        return 1
    fi
    chmod 600 "$_tmp_config" || { rm -f "$_tmp_config"; return 1; }
    mv -f "$_tmp_config" "$SS_CONFIG"
}

# 写入 meta 目录
_save_meta() {
    echo "$NAT_MODE"    > "$SS_META/nat_mode"
    echo "$EXT_PORT"    > "$SS_META/ext_port"
    echo "$LISTEN_PORT" > "$SS_META/listen_port"
    echo "$PASSWORD"    > "$SS_META/password"
    echo "$METHOD"      > "$SS_META/method"
    [ -n "$PUBLIC_IP"   ] && echo "$PUBLIC_IP"   > "$SS_META/public_ip"
    if [ -n "$PUBLIC_IPV6" ]; then
        echo "$PUBLIC_IPV6" > "$SS_META/public_ipv6"
    else
        rm -f "$SS_META/public_ipv6"
    fi
    if [ -n "${INGRESS_IP:-}" ] && [ -n "${EGRESS_IP:-}" ]; then
        echo "$INGRESS_IP" > "$SS_META/ingress_ip"
        echo "$EGRESS_IP"  > "$SS_META/egress_ip"
    else
        rm -f "$SS_META/ingress_ip" "$SS_META/egress_ip"
    fi
}

# ============================================================
# 升级（保留配置，仅替换二进制）
# ============================================================

acquire_upgrade_lock() {
    local _lock_dir="${UPGRADE_LOCK_FILE}.d" _owner=""
    mkdir -p "$(dirname "$UPGRADE_LOCK_FILE")" 2>/dev/null || return 1
    if command -v flock >/dev/null 2>&1; then
        exec 8>"$UPGRADE_LOCK_FILE" || return 1
        flock -n 8 || { exec 8>&-; return 1; }
        UPGRADE_LOCK_MODE="flock"
        return 0
    fi
    if ! mkdir "$_lock_dir" 2>/dev/null; then
        _owner=$(cat "$_lock_dir/pid" 2>/dev/null || true)
        # 无 pid 说明持有者在写 pid 前就被杀死；锁目录超过 5 分钟未更新才判定为陈旧并回收，
        # 避免抢走正处于"已建目录、尚未写 pid"这一瞬间的正常持有者。
        if { [ -n "$_owner" ] && ! kill -0 "$_owner" 2>/dev/null; } || \
            { [ -z "$_owner" ] && [ -z "$(find "$_lock_dir" -maxdepth 0 -mmin -5 2>/dev/null)" ]; }; then
            rm -rf "$_lock_dir"
            mkdir "$_lock_dir" 2>/dev/null || return 1
        else
            return 1
        fi
    fi
    printf '%s' "$$" > "$_lock_dir/pid"
    UPGRADE_LOCK_MODE="mkdir"
}

release_upgrade_lock() {
    if [ "$UPGRADE_LOCK_MODE" = "flock" ]; then
        flock -u 8 2>/dev/null || true
        exec 8>&-
    elif [ "$UPGRADE_LOCK_MODE" = "mkdir" ]; then
        rm -rf "${UPGRADE_LOCK_FILE}.d"
    fi
    UPGRADE_LOCK_MODE=""
}

upgrade_ss() {
    acquire_upgrade_lock || { echo -e "${YELLOW}另一个 Shadowsocks 升级任务正在运行，请稍后重试${PLAIN}"; return 1; }
    local _status=0
    _upgrade_ss_locked || _status=$?
    release_upgrade_lock
    return "$_status"
}

_upgrade_ss_locked() {
    if [ ! -f "$SS_BIN" ]; then
        echo -e "${RED}未检测到已安装的 Shadowsocks-Rust，请先安装${PLAIN}"
        sleep 2; return
    fi

    local _cur_raw _cur_ver=""
    _cur_raw=$("$SS_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$_cur_raw" ] && _cur_ver="v${_cur_raw}"
    echo -e "  当前版本: ${YELLOW}${_cur_ver:-未知}${PLAIN}"

    get_latest_version || return

    if [ -n "$_cur_ver" ] && [ "$_cur_ver" = "$LAST_VERSION" ]; then
        echo -e "${GREEN}已是最新版本，无需升级${PLAIN}"
        sleep 2; return
    fi

    echo -e "${YELLOW}开始升级: ${_cur_ver:-未知} → ${LAST_VERSION}${PLAIN}"

    local _was_active=0 _upgrade_rc=0
    read_config_vars >/dev/null 2>&1 || true
    service_is_active && _was_active=1 || true

    # 备份旧二进制，下载/启动失败时回滚
    cp "$SS_BIN" "${SS_BIN}.bak" 2>/dev/null || {
        echo -e "${RED}无法备份当前二进制，取消升级${PLAIN}"
        return 1
    }

    if download_ss; then
        [ "$_was_active" = "0" ] || service_restart || true

        if [ "$_was_active" = "0" ] || wait_for_health; then
            local _new_raw _new_ver=""
            _new_raw=$("$SS_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
            [ -n "$_new_raw" ] && _new_ver="v${_new_raw}"
            echo -e "${GREEN}✓ 升级成功，当前版本: ${_new_ver:-未知}${PLAIN}"
            rm -f "${SS_BIN}.bak"
        else
            echo -e "${RED}✗ 升级后服务启动失败，回滚中...${PLAIN}"
            mv "${SS_BIN}.bak" "$SS_BIN"
            [ "$_was_active" = "0" ] || service_restart || true
            echo -e "${YELLOW}已回滚至旧版本 ${_cur_ver}${PLAIN}"
            service_logs
            _upgrade_rc=1
        fi
    else
        echo -e "${RED}✗ 下载失败，回滚中...${PLAIN}"
        mv "${SS_BIN}.bak" "$SS_BIN"
        [ "$_was_active" = "0" ] || service_restart || true
        echo -e "${YELLOW}已回滚至旧版本 ${_cur_ver}${PLAIN}"
        _upgrade_rc=1
    fi
    sleep 2
    return "$_upgrade_rc"
}

# ============================================================
# 修改配置（端口 / 密码 / 加密方式）
# ============================================================

modify_config() {
    read_config_vars
    if [ -z "$EXT_PORT" ]; then
        echo -e "${RED}未找到有效配置，请先安装${PLAIN}"
        sleep 2; return
    fi

    local _old_listen_port="$LISTEN_PORT"
    echo -e "\n${SKYBLUE}--- 修改配置 ---${PLAIN}"
    echo -e "  当前端口: ${YELLOW}${EXT_PORT}${PLAIN}  密码: ${YELLOW}${PASSWORD}${PLAIN}  加密: ${YELLOW}${METHOD}${PLAIN}"
    echo ""
    echo -e " 1. 修改端口"
    echo -e " 2. 修改密码"
    echo -e " 3. 修改加密方式（重新选择协议）"
    echo -e " 0. 返回"
    read -r -p "请选择: " _mod_opt

    case "$_mod_opt" in
        1)
            if [ "$NAT_MODE" = "1" ]; then
                read -r -p "请输入新的本机监听端口: " LISTEN_PORT
                [[ -z "$LISTEN_PORT" ]] && { echo -e "${RED}端口不能为空${PLAIN}"; sleep 1; return; }
                valid_port "$LISTEN_PORT" || { echo -e "${RED}端口必须为 1-65535 的整数${PLAIN}"; sleep 1; return; }
                read -r -p "请输入新的对外转发端口 [留空=同监听端口]: " EXT_PORT
                [[ -z "$EXT_PORT" ]] && EXT_PORT="$LISTEN_PORT"
                valid_port "$EXT_PORT" || { echo -e "${RED}对外端口必须为 1-65535 的整数${PLAIN}"; sleep 1; return; }
            else
                read -r -p "请输入新端口: " LISTEN_PORT
                [[ -z "$LISTEN_PORT" ]] && { echo -e "${RED}端口不能为空${PLAIN}"; sleep 1; return; }
                valid_port "$LISTEN_PORT" || { echo -e "${RED}端口必须为 1-65535 的整数${PLAIN}"; sleep 1; return; }
                EXT_PORT="$LISTEN_PORT"
            fi
            ;;
        2)
            if echo "$METHOD" | grep -q "2022"; then
                echo -e "${YELLOW}SS-2022 协议需要 32 字节规范密钥，将自动生成${PLAIN}"
                PASSWORD=$(openssl rand -base64 32 | tr -d ' \n\r')
                echo -e "  新密钥: ${GREEN}${PASSWORD}${PLAIN}"
            else
                read -r -p "请输入新密码 [留空自动生成]: " PASSWORD
                [[ -z "$PASSWORD" ]] && PASSWORD=$(openssl rand -base64 16 | tr -d ' \n\r')
                valid_json_secret "$PASSWORD" || {
                    echo -e "${RED}密码不能包含双引号、反斜杠或控制字符${PLAIN}"
                    sleep 1
                    return
                }
                echo -e "  新密码: ${GREEN}${PASSWORD}${PLAIN}"
            fi
            ;;
        3)
            # 保持安装时的 HAS_IPV6 不变（不重新探测，避免网络抖动误降级为纯 IPv4）
            _select_cipher || return
            ;;
        0) return ;;
        *) echo -e "${RED}输入错误${PLAIN}"; sleep 1; return ;;
    esac

    local _config_backup _meta_backup
    _config_backup=$(mktemp /tmp/ss-config-XXXXXX 2>/dev/null) || {
        echo -e "${RED}无法创建配置备份${PLAIN}"
        return
    }
    _meta_backup=$(mktemp -d /tmp/ss-meta-XXXXXX 2>/dev/null) || {
        rm -f "$_config_backup"
        echo -e "${RED}无法创建元数据备份${PLAIN}"
        return
    }
    cp "$SS_CONFIG" "$_config_backup"
    cp -a "$SS_META"/. "$_meta_backup"/ 2>/dev/null || true

    if ! _write_config; then
        rm -f "$_config_backup"
        rm -rf "$_meta_backup"
        echo -e "${RED}配置文件写入失败，原配置未改变${PLAIN}"
        return
    fi
    _save_meta
    if [ "$_old_listen_port" != "$LISTEN_PORT" ] && ! open_ports "$LISTEN_PORT"; then
        cp "$_config_backup" "$SS_CONFIG"
        rm -rf "$SS_META"
        mkdir -p "$SS_META"
        cp -a "$_meta_backup"/. "$SS_META"/ 2>/dev/null || true
        rm -f "$_config_backup"
        rm -rf "$_meta_backup"
        echo -e "${RED}防火墙放行失败，配置已回滚${PLAIN}"
        return
    fi
    service_restart || true

    if wait_for_health; then
        [ "$_old_listen_port" = "$LISTEN_PORT" ] || close_ports "$_old_listen_port"
        rm -f "$_config_backup"
        rm -rf "$_meta_backup"
        echo -e "${GREEN}✓ 配置已更新，服务已重启${PLAIN}"
        sleep 1
        show_config
    else
        [ "$_old_listen_port" = "$LISTEN_PORT" ] || close_ports "$LISTEN_PORT"
        cp "$_config_backup" "$SS_CONFIG"
        rm -rf "$SS_META"
        mkdir -p "$SS_META"
        cp -a "$_meta_backup"/. "$SS_META"/ 2>/dev/null || true
        service_restart
        rm -f "$_config_backup"
        rm -rf "$_meta_backup"
        echo -e "${RED}✗ 服务重启失败，配置已回滚${PLAIN}"
        service_logs
        read -r -p "按回车继续..." _tmp
    fi
}

# ============================================================
# URL 编码（python3 优先，纯 bash 降级）
# ============================================================

uri_encode() {
    local _in="$1"
    if command -v python3 >/dev/null 2>&1; then
        if printf '%s' "$_in" | python3 -c \
            "import sys,urllib.parse; print(urllib.parse.quote(sys.stdin.read(), safe=''), end='')" 2>/dev/null; then
            return
        fi
    fi
    local _out="" _i=0 _c _hex _byte
    local _len=${#_in}
    while [ $_i -lt $_len ]; do
        _c="${_in:_i:1}"
        case "$_c" in
            [a-zA-Z0-9.~_-]) _out+="$_c" ;;
            *)
                _hex=$(printf '%s' "$_c" | od -An -tx1 | awk '{ for (i=1; i<=NF; i++) printf "%%%s", toupper($i) }')
                _out="${_out}${_hex}"
                ;;
        esac
        _i=$((_i + 1))
    done
    printf '%s' "$_out"
}

trim_string() {
    printf '%s' "$1" | tr -d '\r\n\t' | awk '{$1=$1; print}'
}

print_copy_block() {
    printf '%s\n' "$1"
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

get_country_code() {
    local _ipv4="$1" _ipv6="$2" _code=""
    [ -n "$_ipv4" ] && _code=$(get_ip_country "$_ipv4" 2>/dev/null || true)
    [ -z "$_code" ] && [ -n "$_ipv6" ] && _code=$(get_ip_country "$_ipv6" 2>/dev/null || true)
    [ -z "$_code" ] && _code="UN"
    printf '%s' "$_code"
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

get_country_flag() {
    case "$1" in
        US) printf '🇺🇸' ;; DE) printf '🇩🇪' ;; JP) printf '🇯🇵' ;; SG) printf '🇸🇬' ;;
        HK) printf '🇭🇰' ;; TW) printf '🇹🇼' ;; KR) printf '🇰🇷' ;; GB) printf '🇬🇧' ;;
        FR) printf '🇫🇷' ;; NL) printf '🇳🇱' ;; CA) printf '🇨🇦' ;; AU) printf '🇦🇺' ;;
        RU) printf '🇷🇺' ;; IN) printf '🇮🇳' ;; VN) printf '🇻🇳' ;; TH) printf '🇹🇭' ;;
        *) printf '🌐' ;;
    esac
}

generate_server_name() {
    local _name
    _name=$(hostname 2>/dev/null | tr -d '\n\r\t')
    _name=$(trim_string "$_name")
    [ -z "$_name" ] && _name="server.$(printf '%06X' "$(( (RANDOM << 1) ^ RANDOM ))")"
    printf '%s' "$_name"
}

generate_node_name() {
    local _country _flag _server _protocol _ip_type
    _country=$(printf '%s' "${1:-UN}" | tr '[:lower:]' '[:upper:]')
    case "$_country" in [A-Z][A-Z]) ;; *) _country="UN" ;; esac
    _flag=$(get_country_flag "$_country")
    _server=$(trim_string "${2:-}")
    [ -z "$_server" ] && _server=$(generate_server_name)
    _protocol=$(trim_string "${3:-Shadowsocks}")
    _ip_type=$(trim_string "${4:-IPv4}")
    printf '%s %s | %s | %s | %s' "$_flag" "$_country" "$_server" "$_protocol" "$_ip_type" | tr -d '\r\n\t'
}

format_ipv6_for_uri() {
    echo "$1" | grep -q ':' && printf '[%s]' "$1" || printf '%s' "$1"
}

format_server_for_yaml() {
    echo "$1" | grep -q ':' && printf "'%s'" "$1" || printf '%s' "$1"
}

shell_json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

yaml_single_quote_escape() {
    printf '%s' "$1" | sed "s/'/''/g"
}

generate_terminal_qrcode() {
    local _data="$1"
    command -v qrencode >/dev/null 2>&1 || return 1
    qrencode -t ANSIUTF8 -m 2 "$_data"
}

generate_local_qrcode_png() {
    local _data="$1" _protocol="$2" _ip_type="$3" _dir="/root/singbox-tools/qrcode" _slug _file
    command -v qrencode >/dev/null 2>&1 || return 1
    _slug=$(printf '%s' "$_protocol" | tr '[:upper:]' '[:lower:]' | tr ' ' '-' | tr -cd 'a-z0-9-')
    mkdir -p "$_dir" 2>/dev/null || return 1
    _file="${_dir}/${_slug}-${_ip_type}.png"
    qrencode -o "$_file" "$_data" 2>/dev/null || return 1
    printf '%s' "$_file"
}

generate_online_qrcode_url() {
    local _data="$1" _encoded
    _encoded=$(uri_encode "$_data")
    printf 'https://api.qrserver.com/v1/create-qr-code/?size=400x400&data=%s' "$_encoded"
}

export_uri_ss() {
    local _server="$1" _port="$2" _node="$3" _host _credentials _node_encoded
    _host=$(format_ipv6_for_uri "$_server")
    _credentials=$(printf "%s:%s" "$METHOD" "$PASSWORD" | base64 | tr -d ' \n\r')
    _node_encoded=$(uri_encode "$_node")
    printf 'ss://%s@%s:%s#%s' "$_credentials" "$_host" "$_port" "$_node_encoded"
}

export_mihomo_ss() {
    local _server="$1" _port="$2" _node="$3" _yaml_server _pass _safe_node
    _yaml_server=$(format_server_for_yaml "$_server")
    _pass=$(yaml_single_quote_escape "$PASSWORD")
    _safe_node=$(yaml_single_quote_escape "$_node")
    printf '%s' "- {name: '${_safe_node}', type: ss, server: ${_yaml_server}, port: ${_port}, cipher: ${METHOD}, password: '${_pass}', udp: true}"
}

export_loon_ss() {
    local _server="$1" _port="$2" _node="$3"
    printf "%s = Shadowsocks, %s, %s, %s, '%s'" "$_node" "$_server" "$_port" "$METHOD" "$PASSWORD"
}

export_surfboard_ss() {
    local _server="$1" _port="$2" _node="$3"
    printf '%s = ss, %s, %s, encrypt-method=%s, password=%s, udp-relay=true' "$_node" "$_server" "$_port" "$METHOD" "$PASSWORD"
}

export_shadowrocket_ss() {
    export_uri_ss "$1" "$2" "$3"
}

export_quantumultx_ss() {
    local _server="$1" _port="$2" _node="$3" _host
    _host=$(format_ipv6_for_uri "$_server")
    printf 'shadowsocks=%s:%s, method=%s, password=%s, fast-open=false, udp-relay=true, tag=%s' "$_host" "$_port" "$METHOD" "$PASSWORD" "$_node"
}

# ============================================================
# 读取配置变量
# ============================================================

read_config_vars() {
    [ ! -f "$SS_CONFIG" ] && return 1

    INGRESS_IP=""
    EGRESS_IP=""
    if [ -d "$SS_META" ]; then
        NAT_MODE=$(cat "$SS_META/nat_mode"       2>/dev/null || true); NAT_MODE=${NAT_MODE:-0}
        EXT_PORT=$(cat "$SS_META/ext_port"       2>/dev/null || true)
        LISTEN_PORT=$(cat "$SS_META/listen_port" 2>/dev/null || true)
        PASSWORD=$(cat "$SS_META/password"       2>/dev/null || true)
        METHOD=$(cat "$SS_META/method"           2>/dev/null || true)
        PUBLIC_IP=$(cat "$SS_META/public_ip"     2>/dev/null || true)
        PUBLIC_IPV6=$(cat "$SS_META/public_ipv6" 2>/dev/null || true)
        INGRESS_IP=$(cat "$SS_META/ingress_ip"   2>/dev/null || true)
        EGRESS_IP=$(cat "$SS_META/egress_ip"     2>/dev/null || true)
    fi

    # 兜底：从配置文件解析
    [[ -z "$EXT_PORT"    ]] && EXT_PORT=$(grep '"server_port"' "$SS_CONFIG" | grep -oE '[0-9]+' | head -1)
    [[ -z "$LISTEN_PORT" ]] && LISTEN_PORT=$(grep '"server_port"' "$SS_CONFIG" | grep -oE '[0-9]+' | head -1)
    [[ -z "$PASSWORD"    ]] && PASSWORD=$(grep '"password"' "$SS_CONFIG" | awk -F'"' '{print $4}' | head -1)
    [[ -z "$METHOD"      ]] && METHOD=$(grep '"method"' "$SS_CONFIG" | awk -F'"' '{print $4}' | head -1)
    [ -z "$INGRESS_IP" ] || is_valid_ipv4 "$INGRESS_IP" || INGRESS_IP=""
    [ -z "$EGRESS_IP" ] || is_valid_ipv4 "$EGRESS_IP" || EGRESS_IP=""

    # 恢复双栈/IPv6 标记，避免 modify_config 重写配置时将 "::" 误降级为 "0.0.0.0" 或漏写 ip6tables
    if [ -z "${INGRESS_IP:-}" ] && { [ -n "${PUBLIC_IPV6:-}" ] || grep -qE '"server"[[:space:]]*:[[:space:]]*"::"' "$SS_CONFIG" 2>/dev/null; }; then
        HAS_IPV6=1
    fi

    WARP_ACTIVE=0
    DEFAULT_EGRESS_IPV4=""
    if [ -n "${INGRESS_IP:-}" ]; then
        PUBLIC_IP="$INGRESS_IP"
        PUBLIC_IPV6=""
    elif detect_warp; then
        WARP_ACTIVE=1
        local _native_ipv4 _default_ipv4
        _native_ipv4=$(get_native_public_ipv4 2>/dev/null || true)
        _default_ipv4=$(get_default_public_ipv4 2>/dev/null || true)
        DEFAULT_EGRESS_IPV4="$_default_ipv4"
        if is_valid_ipv4 "$_native_ipv4"; then
            PUBLIC_IP="$_native_ipv4"
            [ ! -d "$SS_META" ] || printf '%s' "$PUBLIC_IP" > "$SS_META/public_ip"
        elif is_valid_ipv4 "$_default_ipv4" && [ "$PUBLIC_IP" = "$_default_ipv4" ]; then
            PUBLIC_IP=""
            [ ! -d "$SS_META" ] || : > "$SS_META/public_ip"
        fi
    fi

    # IP 兜底
    if [ -z "$PUBLIC_IP" ] && [ -z "$PUBLIC_IPV6" ]; then
        detect_warp || PUBLIC_IP=$(get_default_public_ipv4 2>/dev/null || true)
        PUBLIC_IPV6=$(get_default_public_ipv6 2>/dev/null || true)
    fi
}

# ============================================================
# 展示单个节点（含终端二维码）
# ============================================================

should_show_output() {
    local _mode="${1:-all}" _section="$2"
    [ "$_mode" = "all" ] || [ "$_mode" = "$_section" ]
}

show_node() {
    local _ip="$1" _port="$2" _tag="$3" _mode="${4:-all}"
    local _ip_type _country _server_name _node _uri _qr_url _png
    case "$_tag" in
        v6|IPv6|ipv6) _ip_type="IPv6" ;;
        *)            _ip_type="IPv4" ;;
    esac
    _country=$(get_country_code "${EGRESS_IP:-$PUBLIC_IP}" "$PUBLIC_IPV6")
    _server_name=$(generate_server_name)
    _node=$(generate_node_name "$_country" "$_server_name" "Shadowsocks" "$_ip_type")
    _uri=$(export_uri_ss "$_ip" "$_port" "$_node")
    _qr_url=$(generate_online_qrcode_url "$_uri")

    echo -e "${YELLOW}节点名称:${PLAIN}"
    print_copy_block "$_node"
    echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"

    if should_show_output "$_mode" "uri"; then
        echo -e "${GREEN}URI 分享链接:${PLAIN}"
        print_copy_block "$_uri"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi

    if should_show_output "$_mode" "mihomo"; then
        echo -e "${GREEN}Mihomo / Clash Meta / Clash Verge 单行配置:${PLAIN}"
        print_copy_block "$(export_mihomo_ss "$_ip" "$_port" "$_node")"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi

    if should_show_output "$_mode" "surfboard"; then
        echo -e "${GREEN}Surfboard 配置:${PLAIN}"
        print_copy_block "$(export_surfboard_ss "$_ip" "$_port" "$_node")"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi

    if should_show_output "$_mode" "shadowrocket"; then
        echo -e "${GREEN}Shadowrocket 配置:${PLAIN}"
        print_copy_block "$(export_shadowrocket_ss "$_ip" "$_port" "$_node")"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi

    if should_show_output "$_mode" "loon"; then
        echo -e "${GREEN}Loon 配置:${PLAIN}"
        print_copy_block "$(export_loon_ss "$_ip" "$_port" "$_node")"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi

    if should_show_output "$_mode" "quantumult"; then
        echo -e "${GREEN}Quantumult X 配置:${PLAIN}"
        print_copy_block "$(export_quantumultx_ss "$_ip" "$_port" "$_node")"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi

    if should_show_output "$_mode" "qrcode"; then
        echo -e "${GREEN}二维码:${PLAIN}"
        if generate_terminal_qrcode "$_uri"; then
            echo -e "${GREEN}[OK] 终端二维码已生成${PLAIN}"
            _png=$(generate_local_qrcode_png "$_uri" "shadowsocks" "$_ip_type" 2>/dev/null || true)
            [ -n "$_png" ] && echo -e "本地二维码图片: ${YELLOW}${_png}${PLAIN}"
        else
            echo -e "${YELLOW}[WARN] 未安装 qrencode，跳过终端和本地 PNG 二维码。${PLAIN}"
        fi
        echo -e "${YELLOW}[WARN] 在线二维码会把节点链接提交给第三方服务，不建议公开节点使用。${PLAIN}"
        print_copy_block "$_qr_url"
        echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    fi
}

# ============================================================
# 显示配置
# ============================================================

show_config() {
    local _mode="${1:-all}"
    read_config_vars
    if [ -z "$EXT_PORT" ]; then
        echo -e "${RED}未找到有效配置${PLAIN}"
        read -r -p "按回车返回..." _tmp
        return
    fi

    local _country _server_name
    _country=$(get_country_code "${EGRESS_IP:-$PUBLIC_IP}" "$PUBLIC_IPV6")
    _server_name=$(generate_server_name)

    echo -e "\n${GREEN}Shadowsocks 配置详情${PLAIN}"
    echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    echo -e "服务器名称: ${YELLOW}${_server_name}${PLAIN}"
    echo -e "国家/地区: ${YELLOW}${_country} / $(get_country_name "$_country")${PLAIN}"
    if [ -n "${INGRESS_IP:-}" ] && [ -n "${EGRESS_IP:-}" ]; then
        echo -e "入口 IPv4 : ${YELLOW}${INGRESS_IP}${PLAIN}（客户端连接）"
        echo -e "出口绑定  : ${YELLOW}${EGRESS_IP}${PLAIN}（outbound_bind_addr）"
    else
        [ -n "$PUBLIC_IP"   ] && echo -e "IPv4 地址 : ${YELLOW}${PUBLIC_IP}${PLAIN}"
        [ -n "$PUBLIC_IPV6" ] && echo -e "IPv6 地址 : ${YELLOW}${PUBLIC_IPV6}${PLAIN} ${GREEN}(推荐)${PLAIN}"
    fi
    warn_streaming_egress

    if [ "$NAT_MODE" = "1" ] && [ "$EXT_PORT" != "$LISTEN_PORT" ]; then
        echo -e "监听端口 : ${YELLOW}${LISTEN_PORT}${PLAIN}  ${RED}← 本机监听${PLAIN}"
        echo -e "对外端口 : ${YELLOW}${EXT_PORT}${PLAIN}  ${RED}← 客户端连接此端口${PLAIN}"
    else
        echo -e "端口 Port : ${YELLOW}${EXT_PORT}${PLAIN}"
    fi

    echo -e "密码 Pass : ${YELLOW}${PASSWORD}${PLAIN}"
    echo -e "加密方式 : ${YELLOW}${METHOD}${PLAIN}"
    [ "$NAT_MODE" = "1" ] && echo -e "机器类型 : ${YELLOW}NAT 机器${PLAIN}"

    if echo "$METHOD" | grep -q "2022"; then
        echo -e "\n${RED}⚠️ 注意：您开启了 SS-2022 协议，对时间误差极其敏感！${PLAIN}"
        echo -e "${YELLOW}如果配置全对依然连不上（超时），请务必校准您的手机和电脑时间！${PLAIN}"
    fi
    echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"

    if [ -n "$PUBLIC_IP" ]; then
        echo -e "${YELLOW}▼ IPv4 节点配置${PLAIN}"
        show_node "$PUBLIC_IP" "$EXT_PORT" "v4" "$_mode"
    fi
    if [ -n "$PUBLIC_IPV6" ]; then
        echo -e "${YELLOW}▼ IPv6 节点配置${PLAIN}"
        show_node "$PUBLIC_IPV6" "$EXT_PORT" "v6" "$_mode"
    fi

    echo ""
    read -r -p "按回车键返回主菜单..." _tmp
}

# ============================================================
# 连接测试（本机端口监听验证）
# ============================================================

test_connection() {
    read_config_vars
    if [ -z "$LISTEN_PORT" ]; then
        echo -e "${RED}未找到配置，请先安装${PLAIN}"
        read -r -p "按回车继续..." _tmp; return
    fi

    echo -e "\n${SKYBLUE}--- 连接测试 ---${PLAIN}"

    # 服务状态
    echo -ne "  服务状态: "
    if service_is_active; then
        echo -e "${GREEN}运行中${PLAIN}"
    else
        echo -e "${RED}未运行${PLAIN}"
        read -r -p "按回车继续..." _tmp; return
    fi

    # 端口监听检测
    echo -ne "  端口监听 (TCP ${LISTEN_PORT}): "
    if command -v ss >/dev/null 2>&1; then
        ss -tlnp 2>/dev/null | grep -q ":${LISTEN_PORT} " \
            && echo -e "${GREEN}正常${PLAIN}" || echo -e "${RED}未检测到${PLAIN}"
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tlnp 2>/dev/null | grep -q ":${LISTEN_PORT} " \
            && echo -e "${GREEN}正常${PLAIN}" || echo -e "${RED}未检测到${PLAIN}"
    else
        echo -e "${YELLOW}无法检测（ss/netstat 未安装）${PLAIN}"
    fi

    echo -ne "  端口监听 (UDP ${LISTEN_PORT}): "
    if command -v ss >/dev/null 2>&1; then
        ss -ulnp 2>/dev/null | grep -q ":${LISTEN_PORT} " \
            && echo -e "${GREEN}正常${PLAIN}" || echo -e "${RED}未检测到${PLAIN}"
    elif command -v netstat >/dev/null 2>&1; then
        netstat -ulnp 2>/dev/null | grep -q ":${LISTEN_PORT} " \
            && echo -e "${GREEN}正常${PLAIN}" || echo -e "${RED}未检测到${PLAIN}"
    else
        echo -e "${YELLOW}无法检测${PLAIN}"
    fi

    # 本机连通测试（双 IP 绑定入口地址时探测 INGRESS_IP，纯 IPv6 时探测 ::1）
    local _probe_host="127.0.0.1"
    if [ -n "${INGRESS_IP:-}" ]; then
        _probe_host="$INGRESS_IP"
    elif [ -z "${PUBLIC_IP:-}" ] && [ -n "${PUBLIC_IPV6:-}" ]; then
        _probe_host="::1"
    fi
    echo -ne "  本机回环连通 (TCP ${_probe_host}:${LISTEN_PORT}): "
    if command -v nc >/dev/null 2>&1; then
        nc -z -w3 "$_probe_host" "$LISTEN_PORT" 2>/dev/null \
            && echo -e "${GREEN}通${PLAIN}" || echo -e "${RED}不通${PLAIN}"
    elif [ "$_probe_host" != "::1" ] && command -v bash >/dev/null 2>&1; then
        (echo >/dev/tcp/"$_probe_host"/"$LISTEN_PORT") 2>/dev/null \
            && echo -e "${GREEN}通${PLAIN}" || echo -e "${RED}不通${PLAIN}"
    else
        echo -e "${YELLOW}无法检测${PLAIN}"
    fi

    echo ""
    echo -e "${YELLOW}提示：若本机检测正常但客户端无法连接，请检查云服务商安全组/防火墙是否放行端口 ${LISTEN_PORT}${PLAIN}"
    echo ""
    read -r -p "按回车继续..." _tmp
}

# ============================================================
# 管理子菜单
# ============================================================

manage_ss() {
    while true; do
        clear_screen
        echo -e "\n${SKYBLUE}--- 管理 Shadowsocks ---${PLAIN}"
        echo -e "1. 查看配置 (全客户端兼容)"
        echo -e "2. 重启服务"
        echo -e "3. 停止服务"
        echo -e "4. 启动服务"
        echo -e "5. 查看日志"
        echo -e "6. 修改配置（端口 / 密码 / 加密）"
        echo -e "7. 连接测试"
        echo -e "0. 返回"
        read -r -p "请选择: " opt
        case $opt in
            1) show_config ;;
            2) service_restart && echo -e "${GREEN}服务已重启${PLAIN}" && sleep 1 ;;
            3) service_stop    && echo -e "${YELLOW}服务已停止${PLAIN}" && sleep 1 ;;
            4) service_start   && echo -e "${GREEN}服务已启动${PLAIN}" && sleep 1 ;;
            5) service_logs; read -r -p "按回车继续..." _tmp ;;
            6) modify_config ;;
            7) test_connection ;;
            0) return ;;
            *) echo -e "${RED}输入错误${PLAIN}"; sleep 1 ;;
        esac
    done
}

# ============================================================
# 卸载
# ============================================================

uninstall_ss() {
    read -r -p "确定卸载? [y/N]: " confirm
    if [[ "$confirm" =~ ^[yY]$ ]]; then
        read_config_vars 2>/dev/null || true
        service_stop
        service_disable
        close_ports "${LISTEN_PORT:-}"
        rm -f "$SERVICE_FILE" "$OPENRC_SERVICE" "$SS_BIN"
        rm -rf /etc/shadowsocks-rust
        remove_auto_update_quiet
        echo -e "${GREEN}已卸载完成${PLAIN}"
        sleep 1
    fi
}

# ============================================================
# BBR
# ============================================================

enable_bbr() {
    echo -e "\n${SKYBLUE}--- 一键开启 BBR ---${PLAIN}"

    local _kver _kmaj _kmin
    _kver=$(uname -r)
    _kmaj=$(echo "$_kver" | cut -d. -f1)
    _kmin=$(echo "$_kver" | cut -d. -f2)

    echo -e "  当前内核: ${YELLOW}${_kver}${PLAIN}"

    if [ "$_kmaj" -lt 4 ] || { [ "$_kmaj" -eq 4 ] && [ "$_kmin" -lt 9 ]; }; then
        echo -e "${RED}内核版本过低（< 4.9），不支持 BBR，请升级内核后重试${PLAIN}"
        sleep 3; return
    fi

    local _cur_cc
    _cur_cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    echo -e "  当前拥塞控制: ${YELLOW}${_cur_cc:-未知}${PLAIN}"

    local _cc="bbr"
    echo -e "${YELLOW}将启用标准 ${_cc} + fq 队列调度...${PLAIN}"
    modprobe tcp_bbr 2>/dev/null || true

    local _sysctl_conf="/etc/sysctl.d/99-ss-bbr.conf"
    cat > "$_sysctl_conf" <<EOF
# Shadowsocks-Rust 脚本写入 - 标准 BBR 优化
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = ${_cc}
EOF

    sysctl -p "$_sysctl_conf" >/dev/null 2>&1

    local _result
    _result=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    if [ "$_result" = "$_cc" ]; then
        echo -e "${GREEN}✓ 标准 BBR (${_cc}) 已成功启用${PLAIN}"
        echo -e "${GREEN}✓ 队列调度: $(sysctl -n net.core.default_qdisc 2>/dev/null)${PLAIN}"
        echo -e "${GREEN}✓ 配置已写入 ${_sysctl_conf}，重启后生效${PLAIN}"
    else
        echo -e "${RED}✗ BBR 启用失败，请手动检查内核是否支持 tcp_bbr${PLAIN}"
    fi
    sleep 3
}

check_bbr_status() {
    local _cc _qdisc
    _cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
    _qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null)

    echo -e "  拥塞控制算法: ${YELLOW}${_cc:-未知}${PLAIN}"
    echo -e "  队列调度算法: ${YELLOW}${_qdisc:-未知}${PLAIN}"

    if echo "${_cc:-}" | grep -qi "bbr"; then
        echo -e "  BBR 状态: ${GREEN}已启用${PLAIN}"
    else
        echo -e "  BBR 状态: ${RED}未启用${PLAIN}"
    fi

    local _avail
    _avail=$(cat /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null)
    echo -e "  可用算法: ${SKYBLUE}${_avail}${PLAIN}"
}

# ============================================================
# 自动更新
# ============================================================

install_auto_update() {
    echo -e "\n${SKYBLUE}--- 配置自动更新 ---${PLAIN}"

    if [ ! -f "$SS_BIN" ]; then
        echo -e "${RED}未安装 Shadowsocks-Rust，请先安装${PLAIN}"
        sleep 2; return
    fi

    cat > "$AUTO_UPDATE_SCRIPT" <<'AUTOUPDATE_EOF'
#!/bin/bash
# Shadowsocks-Rust 自动更新脚本（由 ss.sh 生成）
SS_BIN="/usr/local/bin/ssserver"
LOG="/var/log/ss-autoupdate.log"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
LOCK_FILE="/var/lock/ss-upgrade.lock"
LOCK_MODE=""

acquire_lock() {
    local _dir="${LOCK_FILE}.d" _owner=""
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || return 1
    if command -v flock >/dev/null 2>&1; then
        exec 8>"$LOCK_FILE" || return 1
        flock -n 8 || { exec 8>&-; return 1; }
        LOCK_MODE="flock"; return 0
    fi
    if ! mkdir "$_dir" 2>/dev/null; then
        _owner=$(cat "$_dir/pid" 2>/dev/null || true)
        # 无 pid 说明持有者在写 pid 前就被杀死；锁目录超过 5 分钟未更新才判定为陈旧并回收，
        # 避免抢走正处于"已建目录、尚未写 pid"这一瞬间的正常持有者。
        if { [ -n "$_owner" ] && kill -0 "$_owner" 2>/dev/null; } || \
            { [ -z "$_owner" ] && [ -n "$(find "$_dir" -maxdepth 0 -mmin -5 2>/dev/null)" ]; }; then
            return 1
        fi
        rm -rf "$_dir"; mkdir "$_dir" 2>/dev/null || return 1
    fi
    printf '%s' "$$" > "$_dir/pid"
    LOCK_MODE="mkdir"
}

release_lock() {
    [ "$LOCK_MODE" != "flock" ] || { flock -u 8 2>/dev/null || true; exec 8>&-; }
    [ "$LOCK_MODE" != "mkdir" ] || rm -rf "${LOCK_FILE}.d"
    LOCK_MODE=""
}

# 校验版本 tag 格式。重定向兜底失败时 curl 仍会输出原始请求 URL，
# 裸 sed 抽不出 tag 就把整条 URL 当版本号并拼进下载 URL 与压缩包名。
_norm_tag() {
    local _t
    _t=$(printf '%s' "$1" | tr -d '[:space:]' | sed -E 's#^.*/tag/##; s#^.*/download/##; s#[?].*$##')
    [ -n "$_t" ] || return 1
    case "$_t" in v*) ;; *) _t="v${_t}" ;; esac
    printf '%s\n' "$_t" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+$' || return 1
    printf '%s' "$_t"
}

get_latest() {
    local _raw="" _cand="" _u
    _cand=$(curl -fsSL --connect-timeout 8 --max-time 15 \
        "https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest" 2>/dev/null \
        | awk -F'"' '/"tag_name":/ { print $4; exit }' 2>/dev/null)
    _raw=$(_norm_tag "$_cand" 2>/dev/null) || _raw=""
    # GitHub API 限频（每 IP 每小时 60 次）或被阻断时改走重定向，镜像用于
    # github.com 不可达的网络。缺少这层兜底会让自动更新长期静默跳过，
    # 而用户以为它在工作。
    if [ -z "$_raw" ]; then
        for _u in \
            "https://github.com/shadowsocks/shadowsocks-rust/releases/latest" \
            "https://kkgithub.com/shadowsocks/shadowsocks-rust/releases/latest" \
            "https://gh-proxy.com/https://github.com/shadowsocks/shadowsocks-rust/releases/latest"
        do
            _cand=$(curl -Ls --connect-timeout 8 --max-time 15 -o /dev/null -w "%{url_effective}" "$_u" 2>/dev/null)
            _raw=$(_norm_tag "$_cand" 2>/dev/null) && break
            _raw=""
        done
    fi
    printf '%s' "$_raw"
}

get_current() {
    local _raw
    _raw=$("$SS_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$_raw" ] && echo "v${_raw}" || echo ""
}

detect_arch() {
    case $(uname -m) in
        x86_64)        echo "x86_64-unknown-linux-musl"  ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl" ;;
        armv7l|armv7)  echo "armv7-unknown-linux-musl" ;;
        s390x)         echo "s390x-unknown-linux-musl" ;;
        loongarch64)   echo "loongarch64-unknown-linux-musl" ;;
        *) echo "" ;;
    esac
}

restart_service() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl restart shadowsocks-server
    elif command -v rc-service >/dev/null 2>&1; then
        rc-service shadowsocks-server restart 2>/dev/null
    fi
}

download_file() {
    local _url="$1" _dest="$2" _attempt=1 _delay=2
    while [ "$_attempt" -le 3 ]; do
        if command -v curl >/dev/null 2>&1 && curl -fL --connect-timeout 10 --max-time 120 -o "$_dest" "$_url" 2>/dev/null; then return 0; fi
        if command -v wget >/dev/null 2>&1 && wget -q --timeout=60 -O "$_dest" "$_url" 2>/dev/null; then return 0; fi
        rm -f "$_dest"
        [ "$_attempt" -ge 3 ] && break
        sleep "$_delay"; _attempt=$((_attempt + 1)); _delay=$((_delay * 2))
    done
    return 1
}

disk_tmp_dir() {
    [ -d /var/tmp ] && [ -w /var/tmp ] && { printf '%s' /var/tmp; return; }
    printf '%s' "${TMPDIR:-/tmp}"
}

main() {
    acquire_lock || { echo "[$TIMESTAMP] 另一个升级任务正在运行，跳过本次更新" >> "$LOG"; return; }
    trap release_lock EXIT INT TERM
    local _latest _current _arch _url
    local _tmp_a _tmp_dir _candidate _backup _was_active=0
    _latest=$(get_latest)
    _current=$(get_current)
    _arch=$(detect_arch)

    if [ -z "$_latest" ] || [ -z "$_arch" ]; then
        echo "[$TIMESTAMP] 获取版本或架构失败，跳过更新" >> "$LOG"
        return
    fi

    if [ "$_current" = "$_latest" ]; then
        echo "[$TIMESTAMP] 已是最新版本 $_current，无需更新" >> "$LOG"
        return
    fi

    echo "[$TIMESTAMP] 发现新版本: $_current → $_latest，开始更新..." >> "$LOG"

    _url="https://github.com/shadowsocks/shadowsocks-rust/releases/download/${_latest}/shadowsocks-${_latest}.${_arch}.tar.xz"
    _tmp_a=$(mktemp "$(disk_tmp_dir)/ss-rust-archive-XXXXXX" 2>/dev/null)
    _tmp_dir=$(mktemp -d "$(disk_tmp_dir)/ss-rust-XXXXXX" 2>/dev/null)
    if [ -n "$_tmp_a" ] && [ -n "$_tmp_dir" ] && \
       download_file "$_url" "$_tmp_a" && \
       tar -xf "$_tmp_a" -C "$_tmp_dir" ssserver 2>/dev/null; then
        _candidate="$_tmp_dir/ssserver"
        chmod +x "$_candidate"
        if ! "$_candidate" --version >/dev/null 2>&1; then
            rm -f "$_tmp_a"; rm -rf "$_tmp_dir"
            echo "[$TIMESTAMP] 下载文件校验失败，当前版本保持不变" >> "$LOG"
            return
        fi

        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet shadowsocks-server; then
            _was_active=1
        elif command -v rc-service >/dev/null 2>&1 && rc-service shadowsocks-server status 2>/dev/null | grep -q started; then
            _was_active=1
        fi

        _backup="${SS_BIN}.autoupdate.bak"
        cp "$SS_BIN" "$_backup" 2>/dev/null || {
            rm -f "$_tmp_a"; rm -rf "$_tmp_dir"
            echo "[$TIMESTAMP] 备份当前版本失败，取消更新" >> "$LOG"
            return
        }
        mv -f "$_candidate" "$SS_BIN"
        rm -f "$_tmp_a"; rm -rf "$_tmp_dir"

        if [ "$_was_active" -eq 1 ]; then
            restart_service
            sleep 2
            if command -v systemctl >/dev/null 2>&1; then
                systemctl is-active --quiet shadowsocks-server || {
                    mv -f "$_backup" "$SS_BIN"
                    restart_service
                    echo "[$TIMESTAMP] 新版本启动失败，已回滚至 $_current" >> "$LOG"
                    return
                }
            elif command -v rc-service >/dev/null 2>&1; then
                rc-service shadowsocks-server status 2>/dev/null | grep -q started || {
                    mv -f "$_backup" "$SS_BIN"
                    restart_service
                    echo "[$TIMESTAMP] 新版本启动失败，已回滚至 $_current" >> "$LOG"
                    return
                }
            fi
        fi
        rm -f "$_backup"
        echo "[$TIMESTAMP] 更新成功，当前版本: $(get_current)" >> "$LOG"
    else
        rm -f "$_tmp_a"; rm -rf "$_tmp_dir"
        echo "[$TIMESTAMP] 更新下载失败，当前版本保持不变" >> "$LOG"
    fi

    # 保留最近 500 行日志
    tail -n 500 "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
}

main
AUTOUPDATE_EOF

    chmod +x "$AUTO_UPDATE_SCRIPT"

    if ! command -v crontab >/dev/null 2>&1; then
        echo -e "${YELLOW}正在安装 cron...${PLAIN}"
        case "$RELEASE" in
            alpine) apk add --no-cache dcron >/dev/null 2>&1; rc-update add dcron default >/dev/null 2>&1; rc-service dcron start >/dev/null 2>&1 ;;
            arch)   pacman -Sy --noconfirm cronie >/dev/null 2>&1 ;;
            centos|rocky|fedora) dnf install -y cronie >/dev/null 2>&1 || yum install -y cronie >/dev/null 2>&1 ;;
            *)      apt-get install -y -qq cron >/dev/null 2>&1 ;;
        esac
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now cron >/dev/null 2>&1 || \
            systemctl enable --now crond >/dev/null 2>&1 || true
    fi
    command -v crontab >/dev/null 2>&1 || {
        echo -e "${RED}cron 安装失败，无法配置自动更新${PLAIN}"
        sleep 2
        return
    }

    local _cron_entry="0 3 * * * /bin/bash ${AUTO_UPDATE_SCRIPT} >> ${AUTO_UPDATE_LOG} 2>&1"
    ( crontab -l 2>/dev/null | grep -v "ss-autoupdate"; echo "$_cron_entry" ) | crontab -

    echo -e "${GREEN}✓ 自动更新已配置${PLAIN}"
    echo -e "  执行时间: ${YELLOW}每天 03:00${PLAIN}"
    echo -e "  更新日志: ${YELLOW}${AUTO_UPDATE_LOG}${PLAIN}"
    echo -e "  更新脚本: ${YELLOW}${AUTO_UPDATE_SCRIPT}${PLAIN}"
    sleep 3
}

remove_auto_update() {
    remove_auto_update_quiet
    echo -e "${GREEN}✓ 自动更新已移除${PLAIN}"
    sleep 2
}

remove_auto_update_quiet() {
    ( crontab -l 2>/dev/null | grep -v "ss-autoupdate" ) | crontab - 2>/dev/null
    rm -f "$AUTO_UPDATE_SCRIPT"
}

check_auto_update_status() {
    if crontab -l 2>/dev/null | grep -q "ss-autoupdate"; then
        echo -e "  自动更新: ${GREEN}已启用（每天 03:00）${PLAIN}"
    else
        echo -e "  自动更新: ${RED}未启用${PLAIN}"
    fi

    if [ -f "$AUTO_UPDATE_LOG" ]; then
        echo -e "\n  ${SKYBLUE}最近更新记录（最后5条）:${PLAIN}"
        tail -n 5 "$AUTO_UPDATE_LOG" 2>/dev/null | while IFS= read -r line; do
            echo -e "    ${line}"
        done
    fi
}

view_auto_update_log() {
    if [ -f "$AUTO_UPDATE_LOG" ]; then
        echo -e "\n${SKYBLUE}--- 自动更新日志（最近 30 条）---${PLAIN}"
        tail -n 30 "$AUTO_UPDATE_LOG"
    else
        echo -e "${YELLOW}暂无更新日志${PLAIN}"
    fi
    echo ""
    read -r -p "按回车继续..." _tmp
}

# ============================================================
# 系统信息
# ============================================================

show_system_info() {
    echo -e "\n${SKYBLUE}--- 系统信息 ---${PLAIN}"
    echo -e "  系统: ${YELLOW}$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2 || uname -s)${PLAIN}"
    echo -e "  内核: ${YELLOW}$(uname -r)${PLAIN}"
    echo -e "  架构: ${YELLOW}$(uname -m)${PLAIN}"

    local _cpu_model _cpu_cores
    _cpu_model=$(grep "model name" /proc/cpuinfo 2>/dev/null | head -1 | cut -d: -f2 | xargs)
    _cpu_cores=$(nproc 2>/dev/null || grep -c "processor" /proc/cpuinfo 2>/dev/null)
    echo -e "  CPU: ${YELLOW}${_cpu_model:-未知} × ${_cpu_cores:-?}${PLAIN}"

    local _mem_total _mem_free _mem_used
    _mem_total=$(awk '/MemTotal/ {printf "%.0f", $2/1024}' /proc/meminfo 2>/dev/null)
    _mem_free=$(awk '/MemAvailable/ {printf "%.0f", $2/1024}' /proc/meminfo 2>/dev/null)
    _mem_used=$(( ${_mem_total:-0} - ${_mem_free:-0} ))
    echo -e "  内存: ${YELLOW}${_mem_used}MB / ${_mem_total}MB${PLAIN}"

    local _disk
    _disk=$(df -h / 2>/dev/null | awk 'NR==2 {print $3" / "$2" ("$5" used)"}')
    echo -e "  磁盘: ${YELLOW}${_disk:-未知}${PLAIN}"

    local _load
    _load=$(uptime 2>/dev/null | awk -F'load average:' '{print $2}' | xargs)
    echo -e "  负载: ${YELLOW}${_load:-未知}${PLAIN}"

    local _uptime
    _uptime=$(uptime -p 2>/dev/null || uptime 2>/dev/null | awk -F'up ' '{print $2}' | cut -d, -f1-2)
    echo -e "  运行时间: ${YELLOW}${_uptime:-未知}${PLAIN}"

    echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    check_bbr_status
    echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"
    check_auto_update_status
    echo -e "${SKYBLUE}─────────────────────────────────────────────${PLAIN}"

    echo ""
    read -r -p "按回车返回..." _tmp
}

# ============================================================
# 服务器工具子菜单
# ============================================================

server_tools_menu() {
    while true; do
        clear_screen
        echo -e "\n${SKYBLUE}--- 服务器工具 ---${PLAIN}"
        echo -e "1. 开启标准 BBR + fq"
        echo -e "2. 查看 BBR 状态"
        echo -e "3. 开启自动更新（每天 03:00）"
        echo -e "4. 关闭自动更新"
        echo -e "5. 查看自动更新日志"
        echo -e "6. 系统信息总览"
        echo -e "0. 返回"
        read -r -p "请选择: " opt
        case $opt in
            1) enable_bbr ;;
            2) echo ""; check_bbr_status; echo ""; read -r -p "按回车继续..." _tmp ;;
            3) install_auto_update ;;
            4) remove_auto_update ;;
            5) view_auto_update_log ;;
            6) show_system_info ;;
            0) return ;;
            *) echo -e "${RED}输入错误${PLAIN}"; sleep 1 ;;
        esac
    done
}

# ============================================================
# 主菜单
# ============================================================

main_menu() {
    while true; do
        clear_screen

        local STATUS
        if [ -f "$SS_BIN" ]; then
            service_is_active && STATUS="${GREEN}运行中${PLAIN}" || STATUS="${RED}已停止${PLAIN}"
        else
            STATUS="${RED}未安装${PLAIN}"
        fi

        local _ver_line=""
        if [ -f "$SS_BIN" ]; then
            local _ver
            _ver=$("$SS_BIN" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
            [ -n "$_ver" ] && _ver_line=" (v${_ver})"
        fi

        echo -e "${SKYBLUE}===============================================${PLAIN}"
        echo -e "${GREEN}  Shadowsocks-Rust Management Script v2.6.4${PLAIN}"
        echo -e "${SKYBLUE}===============================================${PLAIN}"
        echo -e " 项目地址: ${YELLOW}https://github.com/everett7623/hy2${PLAIN}"
        echo -e "${SKYBLUE}───────────────────────────────────────────────${PLAIN}"
        echo -e " VPS 测评 : https://vpsknow.com"
        echo -e "${SKYBLUE}===============================================${PLAIN}"
        echo -e " 当前状态: $STATUS${_ver_line}"
        echo -e "${SKYBLUE}───────────────────────────────────────────────${PLAIN}"
        echo -e " 1. 安装 Shadowsocks"
        echo -e " 2. 管理 Shadowsocks"
        echo -e " 3. 升级 Shadowsocks"
        echo -e " 4. 卸载 Shadowsocks"
        echo -e " 5. 服务器工具 (BBR / 自动更新 / 系统信息)"
        echo -e " 0. 退出"
        echo -e "${SKYBLUE}===============================================${PLAIN}"

        read -r -p "请输入选项 [0-5]: " choice
        case $choice in
            1) install_ss ;;
            2) manage_ss ;;
            3) upgrade_ss ;;
            4) uninstall_ss ;;
            5) server_tools_menu ;;
            0|q|quit|exit) exit 0 ;;
            *) echo -e "${RED}无效选项，请输入 0-5${PLAIN}"; sleep 1 ;;
        esac
    done
}

# ============================================================
# 入口
# ============================================================

if [ "${EXPORT_LIB_ONLY:-0}" != "1" ]; then
    check_root
    check_sys
    detect_init
    case "${1:-menu}" in
        install) install_ss ;;
        info|node|export|all) show_config ;;
        uri|link) show_config uri ;;
        mihomo|clash) show_config mihomo ;;
        surfboard) show_config surfboard ;;
        shadowrocket) show_config shadowrocket ;;
        loon) show_config loon ;;
        quantumult|quantumultx) show_config quantumult ;;
        qrcode|qr) show_config qrcode ;;
        manage|service|config) manage_ss ;;
        upgrade|update) upgrade_ss ;;
        uninstall|remove) uninstall_ss ;;
        menu|"") main_menu ;;
        *)
            echo -e "${RED}未知命令: ${1}${PLAIN}"
            echo "可用命令: install | info | manage | upgrade | uninstall"
            exit 1
            ;;
    esac
fi
