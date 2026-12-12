#!/bin/bash
set -eu
trap 'echo "VLESS validation failed at line $LINENO" >&2' ERR

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

bash tests/validate_recovery.sh vless

VLESS_LIB_ONLY=1 . ./vless.sh

TEST_UUID=bf000d23-0752-40b4-affe-68f7707a9661
TEST_PRIVATE_KEY=UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc
TEST_PUBLIC_KEY=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0
TEST_SHORT_ID=0123456789abcdef

validate_port 1
validate_port 65535
! validate_port 0
! validate_port 65536
! validate_port abc
random_port=$(generate_random_port)
validate_port "$random_port"
[ "$random_port" -ge 10000 ]
validate_uuid "$TEST_UUID"
! validate_uuid bad-uuid
validate_reality_key "$TEST_PRIVATE_KEY"
validate_reality_key "$TEST_PUBLIC_KEY"
! validate_reality_key short
validate_short_id 01
validate_short_id "$TEST_SHORT_ID"
! validate_short_id 0
! validate_short_id 0123456789abcdef00
! validate_short_id z1
validate_server_name www.example.com
! validate_server_name localhost
! validate_server_name bad..example.com
validate_server_address 192.0.2.1
validate_server_address 2001:db8::1
! validate_server_address 'bad"address'
! reality_target_candidates | grep -qE '(^|\.)(cn)$|github|bing'
# 大厂候选不含 Microsoft 与 Cloudflare；random_sni 每个分支都必须落在候选列表内。
! reality_target_candidates | grep -qiE 'microsoft|cloudflare'
[ "$(reality_target_candidates | wc -l | tr -d ' ')" = 6 ]
for _n in 0 1 2 3 4 5; do
    od() { printf ' %s\n' "$_n"; }
    reality_target_candidates | grep -qxF "$(random_sni)"
done
unset -f od
[ "$(for _n in 0 1 2 3 4 5; do od() { printf ' %s\n' "$_n"; }; random_sni; done | sort -u | wc -l | tr -d ' ')" = 6 ]
unset -f od
ss() { printf '%s\n' 'Netid State Recv-Q Send-Q Local Address:Port' 'tcp LISTEN 0 128 0.0.0.0:45678'; }
port_is_listening 45678
! port_is_listening 45679
unset -f ss
curl() {
    case "$*" in
        '--help all') printf '%s\n' '--tls-max' ;;
        *'www.apple.com'*) return 0 ;;
        *) return 1 ;;
    esac
}
reality_target_usable www.apple.com 443
! reality_target_usable www.microsoft.com 443
unset -f curl
(
BIND_FAMILY=v4
reality_target_usable_v4() { [ "$1" = 'www.apple.com' ]; }
[ "$(select_reality_target 443)" = 'www.apple.com' ]
)
[ "$(BIND_FAMILY=v4 reality_domain_strategy)" = 'ipv4_only' ]
[ "$(BIND_FAMILY=v6 reality_domain_strategy)" = 'ipv6_only' ]

# SNI 来源 1 保留大厂候选自动探测，来源 2 接受格式合法且 TLS 可达的自定义域名。
(
select_reality_target() { printf 'www.apple.com'; }
SERVER_NAME=""
choose_reality_target 443 >/dev/null <<'EOF'
1
EOF
[ "$SERVER_NAME" = 'www.apple.com' ]
)
(
PUBLIC_IP=192.0.2.10
PUBLIC_IPV6=2001:db8::10
BIND_FAMILY=v4
reality_target_usable_for_family() { [ "$1" = 'neighbor.example' ] && [ "$2" = '443' ]; }
get_bgp_tools_prefix() {
    [ "$1" = '192.0.2.10' ] && printf '192.0.2.0/24'
}
SERVER_NAME=""
choose_reality_target 443 >/dev/null <<'EOF'
2
https://bad.example/path
unreachable.example
neighbor.example
EOF
[ "$SERVER_NAME" = 'neighbor.example' ]
grep -Fq '2. 自定义 SNI（手动输入并验证，可用 bgp.tools 辅助筛选）' vless.sh
_lookup_output=$(show_bgp_tools_lookup_links)
printf '%s\n' "$_lookup_output" | grep -q 'https://bgp.tools/prefix/192.0.2.0/24'
printf '%s\n' "$_lookup_output" | grep -q 'https://bgp.tools/search?q=2001:db8::10'
)

[ "$(detect_arch x86_64)" = amd64 ]
[ "$(detect_arch aarch64)" = arm64 ]
[ "$(detect_arch armv7l)" = armv7 ]
! detect_arch mips >/dev/null 2>&1
[ "$(build_release_url v1.13.14 amd64)" = "https://github.com/SagerNet/sing-box/releases/download/v1.13.14/sing-box-1.13.14-linux-amd64.tar.gz" ]
version_at_least 1.12.0 1.12.0
version_at_least 1.13.1 1.12.0
! version_at_least 1.11.9 1.12.0
[ "$(printf '%s\n' '{"assets":[{"name":"sing-box-test.tar.gz","digest":"sha256:ABCDEF1234"}]}' | parse_release_asset_sha256 sing-box-test.tar.gz)" = 'abcdef1234' ]

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# AnyTLS 与 VLESS 共用核心，升级锁必须拒绝并发任务。
UPGRADE_LOCK_FILE="$tmp/sing-box-tools-upgrade.lock"
lock_busy=0
flock() { [ "$1" = '-u' ] && return 0; [ "$lock_busy" = '0' ]; }
acquire_upgrade_lock
release_upgrade_lock
lock_busy=1
! acquire_upgrade_lock
lock_busy=0
unset -f flock

SING_BOX_BIN="$tmp/sing-box"
cat > "$SING_BOX_BIN" <<'EOF'
#!/bin/sh
case "${1:-} ${2:-}" in
  "generate uuid") echo "bf000d23-0752-40b4-affe-68f7707a9661" ;;
  "generate reality-keypair")
    echo "PrivateKey: UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc"
    echo "PublicKey: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
    ;;
  "check -c") exit 0 ;;
  *) echo "sing-box version 1.13.14" ;;
esac
EOF
chmod +x "$SING_BOX_BIN"

[ "$(generate_uuid)" = "$TEST_UUID" ]
REALITY_PRIVATE_KEY=""
REALITY_PUBLIC_KEY=""
generate_reality_keypair
[ "$REALITY_PRIVATE_KEY" = "$TEST_PRIVATE_KEY" ]
[ "$REALITY_PUBLIC_KEY" = "$TEST_PUBLIC_KEY" ]
generated_short_id=$(generate_short_id)
validate_short_id "$generated_short_id"

generate_uuid() { printf '%s' "$TEST_UUID"; }
generate_reality_keypair() {
    REALITY_PRIVATE_KEY="$TEST_PRIVATE_KEY"
    REALITY_PUBLIC_KEY="$TEST_PUBLIC_KEY"
}
generate_short_id() { printf '%s' "$TEST_SHORT_ID"; }
generate_random_port() { printf '45678'; }
select_reality_target() { printf 'www.apple.com'; }
NAT_MODE=0
configure_vless >/dev/null <<'EOF'




EOF
[ "$LISTEN_PORT:$EXT_PORT:$UUID:$SERVER_NAME:$HANDSHAKE_PORT:$SHORT_ID" = "45678:45678:$TEST_UUID:www.apple.com:443:$TEST_SHORT_ID" ]
unset -f generate_random_port select_reality_target

curl() { printf '1250000'; }
[ "$(probe_vps_download_mbps)" = '10.0' ]
unset -f curl

LISTEN_PORT=8443
BIND_FAMILY=v6
[ "$(listen_address)" = "[::]:8443" ]
uri=$(render_uri 2001:db8::1 8443 "$TEST_UUID" "VLESS Test" www.example.com "$TEST_PUBLIC_KEY" "$TEST_SHORT_ID")
[ "$uri" = "vless://$TEST_UUID@[2001:db8::1]:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=$TEST_PUBLIC_KEY&sid=$TEST_SHORT_ID&type=tcp#VLESS%20Test" ]

UUID="$TEST_UUID"
REALITY_PRIVATE_KEY="$TEST_PRIVATE_KEY"
REALITY_PUBLIC_KEY="$TEST_PUBLIC_KEY"
SHORT_ID="$TEST_SHORT_ID"
SERVER_NAME=www.example.com
HANDSHAKE_PORT=443

mihomo=$(export_mihomo_vless 192.0.2.1 8443 "VLESS Test")
echo "$mihomo" | grep -q "type: vless"
echo "$mihomo" | grep -q "uuid: '$TEST_UUID'"
echo "$mihomo" | grep -q "flow: xtls-rprx-vision"
echo "$mihomo" | grep -q "packet-encoding: xudp"
echo "$mihomo" | grep -q "public-key: '$TEST_PUBLIC_KEY'"
echo "$mihomo" | grep -q "short-id: '$TEST_SHORT_ID'"
loon=$(export_loon_vless 192.0.2.1 8443 "VLESS Test")
echo "$loon" | grep -q 'transport=tcp'
echo "$loon" | grep -q 'flow=xtls-rprx-vision'
quantumult=$(export_quantumultx_vless 2001:db8::1 8443 "VLESS Test")
echo "$quantumult" | grep -q "^vless=\[2001:db8::1\]:8443"
echo "$quantumult" | grep -q "reality-base64-pubkey=$TEST_PUBLIC_KEY"
echo "$quantumult" | grep -q "vless-flow=xtls-rprx-vision"
export_surfboard_vless | grep -q '暂无经官方文档确认'

VLESS_DIR="$tmp/etc"
VLESS_CONFIG="$VLESS_DIR/vless.json"
VLESS_META="$VLESS_DIR/vless-meta"
SING_BOX_MANAGED_MARKER="$VLESS_DIR/.singbox-tools-managed"
VLESS_BIN="$tmp/vless-server"
SYSTEMD_SERVICE="$tmp/vless.service"
OPENRC_SERVICE="$tmp/vless-openrc"
AUTO_UPDATE_SCRIPT="$tmp/vless-autoupdate.sh"
AUTO_UPDATE_LOG="$tmp/vless-autoupdate.log"
LISTEN_PORT=8443
EXT_PORT=9443
NAT_MODE=1
BIND_FAMILY=v6
LISTEN_HOST=::
MANAGED_SING_BOX=1
PUBLIC_IP=""
PUBLIC_IPV6=""

# 防火墙后端失败时必须返回非零，不能打印成功或留下规则记录。
(
firewall-cmd() {
    case "$*" in
        '--state') return 0 ;;
        '--permanent --query-port='*) return 1 ;;
        *) return 1 ;;
    esac
}
rm -rf "$VLESS_META/firewall"
! open_ports 8443 >/dev/null 2>&1
[ ! -e "$VLESS_META/firewall/firewalld-8443-tcp" ]
unset -f firewall-cmd
)

write_config
grep -q '"type": "vless"' "$VLESS_CONFIG"
grep -q '"uuid": "'"$TEST_UUID"'"' "$VLESS_CONFIG"

if [ -n "${REAL_SING_BOX_BIN:-}" ] && [ -x "$REAL_SING_BOX_BIN" ]; then
    "$REAL_SING_BOX_BIN" check -c "$VLESS_CONFIG"
fi
grep -q '"flow": "xtls-rprx-vision"' "$VLESS_CONFIG"
grep -q '"enabled": true' "$VLESS_CONFIG"
grep -q '"server": "www.example.com"' "$VLESS_CONFIG"
grep -q '"server_port": 443' "$VLESS_CONFIG"
grep -q '"type": "local", "tag": "reality-local"' "$VLESS_CONFIG"
grep -q '"domain_resolver"' "$VLESS_CONFIG"
grep -q '"server": "reality-local"' "$VLESS_CONFIG"
grep -q '"strategy": "ipv6_only"' "$VLESS_CONFIG"
! grep -q '"domain_strategy"' "$VLESS_CONFIG"
grep -q '"private_key": "'"$TEST_PRIVATE_KEY"'"' "$VLESS_CONFIG"
grep -q '"short_id": \["'"$TEST_SHORT_ID"'"\]' "$VLESS_CONFIG"
! grep -q "$TEST_PUBLIC_KEY" "$VLESS_CONFIG"
[ -z "$(find "$VLESS_DIR" -type f -name '*.new.*' -print -quit)" ]

# 旧元数据没有 schema 标记时，迁移必须保留凭据并写入当前配置结构。
sed -i '/^CONFIG_SCHEMA=/d' "$VLESS_META/config.env"
CONFIG_SCHEMA=0
migrate_vless_config
grep -q '^CONFIG_SCHEMA=2$' "$VLESS_META/config.env"
grep -q '"domain_resolver"' "$VLESS_CONFIG"
grep -q '"strategy": "ipv6_only"' "$VLESS_CONFIG"
grep -q '"uuid": "'"$TEST_UUID"'"' "$VLESS_CONFIG"

# 同端口重装回滚时，不得删除旧安装已经拥有的防火墙规则。
(
firewall_rule=0
firewall_log="$tmp/rollback-firewall.log"
iptables() {
    case "$1" in
        -C) [ "$firewall_rule" = '1' ] ;;
        -I) firewall_rule=1 ;;
        -D) firewall_rule=0; echo delete >> "$firewall_log" ;;
    esac
}
HAS_IPV6=0
open_ports "$LISTEN_PORT" >/dev/null
service_is_active() { return 1; }
service_is_enabled() { return 1; }
service_stop() { :; }
service_disable() { :; }
backup_current_install
restore_current_install
[ "$firewall_rule" = '1' ]
[ ! -s "$firewall_log" ]
[ -f "$VLESS_META/firewall/iptables4-${LISTEN_PORT}-tcp" ]
)

config_before=$(cat "$VLESS_CONFIG")
mktemp() { return 1; }
! write_config
unset -f mktemp
[ "$(cat "$VLESS_CONFIG")" = "$config_before" ]

LISTEN_PORT=""
EXT_PORT=""
UUID=""
REALITY_PRIVATE_KEY=""
REALITY_PUBLIC_KEY=""
SHORT_ID=""
NAT_MODE=0
BIND_FAMILY=v4
LISTEN_HOST=""
SERVER_NAME=""
HANDSHAKE_PORT=""
MANAGED_SING_BOX=0
read_config
[ "$LISTEN_PORT:$EXT_PORT:$UUID:$SHORT_ID:$NAT_MODE:$BIND_FAMILY:$LISTEN_HOST:$SERVER_NAME:$HANDSHAKE_PORT:$MANAGED_SING_BOX" = "8443:9443:$TEST_UUID:$TEST_SHORT_ID:1:v6::::www.example.com:443:1" ]

# 诊断正常路径：报告握手地址族、per-family 可达性、入站探针及本机 TCP/网卡/队列状态。
(
read_config() { return 0; }
check_config() { return 0; }
service_is_active() { return 0; }
ss() {
    case "$*" in
        '-lnt') printf '%s\n' 'State Recv-Q Send-Q Local Address:Port' 'LISTEN 0 128 0.0.0.0:8443' ;;
        '-tn state established') printf '%s\n' 'Recv-Q Send-Q Local Address:Port Peer Address:Port' '0 0 0.0.0.0:8443 192.0.2.50:50000' ;;
        *) return 1 ;;
    esac
}
reality_target_usable_v4() { return 0; }
reality_target_usable_v6() { return 0; }
probe_vps_download_mbps() { printf '123.4'; }
sysctl() {
    case "$*" in
        '-n net.ipv4.tcp_congestion_control') printf 'bbr' ;;
        '-n net.core.default_qdisc') printf 'fq' ;;
        *) return 1 ;;
    esac
}
nstat() {
    printf '%s\n' \
        'TcpRetransSegs 12 0.0' \
        'TcpExtTCPTimeouts 3 0.0' \
        'TcpExtTCPSynRetrans 2 0.0' \
        'IpInDiscards 1 0.0' \
        'IpOutDiscards 4 0.0'
}
ip() {
    case "$*" in
        '-6 route show default') printf 'default via 2001:db8::1 dev eth0\n' ;;
        '-4 route show default') printf 'default via 192.0.2.1 dev eth4\n' ;;
        '-s link show dev eth0')
            printf '%s\n' \
                '2: eth0: <UP>' \
                '    RX: bytes packets errors dropped missed mcast' \
                '    1000 10 1 2 0 0' \
                '    TX: bytes packets errors dropped carrier collsns' \
                '    2000 20 3 4 0 0'
            ;;
        *) return 1 ;;
    esac
}
tc() {
    printf '%s\n' \
        'qdisc fq 0: root refcnt 2' \
        ' Sent 1000 bytes 10 pkt (dropped 5, overlimits 0 requeues 0)'
}
diagnose_output=$(diagnose_vless)
grep -q 'sing-box 配置有效' <<EOF
$diagnose_output
EOF
grep -q 'REALITY 握手目标' <<EOF
$diagnose_output
EOF
grep -q '监听地址' <<EOF
$diagnose_output
EOF
grep -q 'REALITY 握手地址族已限制为 ipv6_only' <<EOF
$diagnose_output
EOF
grep -q '外部测速源 → VPS 入站下载探测: 123.4 Mbps' <<EOF
$diagnose_output
EOF
grep -q 'TCP 拥塞控制: bbr | 默认队列: fq' <<EOF
$diagnose_output
EOF
grep -q '当前 VLESS TCP 已建立连接: 1' <<EOF
$diagnose_output
EOF
grep -q '内核累计 TCP: 重传 12 | 超时 3 | SYN 重传 2' <<EOF
$diagnose_output
EOF
grep -q '内核累计 IP 丢弃: 入站 1 | 出站 4' <<EOF
$diagnose_output
EOF
grep -q '网卡 eth0: RX errors=1 dropped=2 | TX errors=3 dropped=4' <<EOF
$diagnose_output
EOF
grep -q '活动队列 eth0: fq | 累计丢弃 5' <<EOF
$diagnose_output
EOF
)

# 独立 VLESS 工具提供标准 BBR + fq，并在实时参数未完整生效时恢复配置。
(
BBR_SYSCTL_CONF="$tmp/bbr.conf"
_test_cc=cubic
_test_qdisc=fq_codel
uname() { printf '6.1.0-test'; }
modprobe() { :; }
sysctl() {
    case "$*" in
        '-n net.ipv4.tcp_congestion_control') printf '%s' "$_test_cc" ;;
        '-n net.core.default_qdisc') printf '%s' "$_test_qdisc" ;;
        '-p '*) _test_cc=bbr; _test_qdisc=fq ;;
        '-w net.core.default_qdisc='*) _test_qdisc="${2#*=}" ;;
        '-w net.ipv4.tcp_congestion_control='*) _test_cc="${2#*=}" ;;
        *) return 1 ;;
    esac
}
printf 'old-setting\n' > "$BBR_SYSCTL_CONF"
printf 'y\n' | enable_standard_bbr >/dev/null
grep -q 'net.core.default_qdisc = fq' "$BBR_SYSCTL_CONF"
grep -q 'net.ipv4.tcp_congestion_control = bbr' "$BBR_SYSCTL_CONF"
)

(
BBR_SYSCTL_CONF="$tmp/bbr-rollback.conf"
_test_cc=cubic
_test_qdisc=fq_codel
uname() { printf '6.1.0-test'; }
modprobe() { :; }
sysctl() {
    case "$*" in
        '-n net.ipv4.tcp_congestion_control') printf '%s' "$_test_cc" ;;
        '-n net.core.default_qdisc') printf '%s' "$_test_qdisc" ;;
        '-p '*) return 1 ;;
        '-w '*) return 0 ;;
        *) return 1 ;;
    esac
}
printf 'old-setting\n' > "$BBR_SYSCTL_CONF"
before=$(cat "$BBR_SYSCTL_CONF")
! printf 'y\n' | enable_standard_bbr >/dev/null
[ "$(cat "$BBR_SYSCTL_CONF")" = "$before" ]
)

# 诊断：config 和 meta 均缺失时报告"均缺失"。
(
VLESS_CONFIG="$tmp/no-config.json"
VLESS_META="$tmp/no-meta-dir"
out=$(diagnose_vless 2>&1 || true)
grep -q '均缺失' <<EOF
$out
EOF
)

# 诊断：仅 config 缺失（meta 存在）时报告"配置文件缺失"。
(
VLESS_CONFIG="$tmp/no-config.json"
out=$(diagnose_vless 2>&1 || true)
grep -q '配置文件缺失' <<EOF
$out
EOF
)

# 诊断：仅 meta 缺失（config 存在）时报告"元数据缺失"。
(
VLESS_META="$tmp/no-meta-dir"
out=$(diagnose_vless 2>&1 || true)
grep -q '元数据缺失' <<EOF
$out
EOF
)

# 诊断：元数据字段校验失败时报告具体字段名（非密钥字段显示原值）。
(
_bad_meta="$tmp/bad-meta"
mkdir -p "$_bad_meta"
printf 'LISTEN_PORT=not_a_port\n' > "$_bad_meta/config.env"
touch "$tmp/dummy-vless.json"
VLESS_CONFIG="$tmp/dummy-vless.json"
VLESS_META="$_bad_meta"
out=$(diagnose_vless 2>&1 || true)
grep -q 'LISTEN_PORT' <<EOF
$out
EOF
)

# 诊断握手不可达时走双 SNI 来源，写回前备份，失败则回滚。
(
_diag_dir="$tmp/diagnose-reselect"
mkdir -p "$_diag_dir/meta"
VLESS_CONFIG="$_diag_dir/vless.json"
VLESS_META="$_diag_dir/meta"
read_config() { return 0; }
check_config() { return 0; }
service_is_active() { return 1; }
wait_for_health() { return 0; }
probe_vps_download_mbps() { return 1; }
ss() { return 1; }
sysctl() { return 1; }
nstat() { return 1; }
ip() { return 1; }
tc() { return 1; }
reality_target_usable_v4() { return 1; }
reality_target_usable_v6() { return 1; }
reality_target_usable_for_family() { [ "$1" = 'neighbor.example' ]; }
choose_reality_target() { SERVER_NAME='neighbor.example'; return 0; }
write_config() { printf '%s' "$SERVER_NAME" > "$_diag_dir/wrote-sni"; return 0; }
printf 'old-json\n' > "$VLESS_CONFIG"
printf 'old-meta\n' > "$VLESS_META/config.env"
SERVER_NAME=unreachable.example
HANDSHAKE_PORT=443
BIND_FAMILY=v4
LISTEN_PORT=8443
out=$(printf 'y\n' | diagnose_vless)
grep -q '已更新 REALITY 目标为 neighbor.example:443' <<EOF
$out
EOF
[ "$(cat "$_diag_dir/wrote-sni")" = 'neighbor.example' ]
[ ! -f "${VLESS_CONFIG}.bak" ]
[ ! -f "$VLESS_META/config.env.bak" ]
)

(
_diag_dir="$tmp/diagnose-skip"
mkdir -p "$_diag_dir/meta"
VLESS_CONFIG="$_diag_dir/vless.json"
VLESS_META="$_diag_dir/meta"
read_config() { return 0; }
check_config() { return 0; }
service_is_active() { return 1; }
probe_vps_download_mbps() { return 1; }
ss() { return 1; }
sysctl() { return 1; }
nstat() { return 1; }
ip() { return 1; }
tc() { return 1; }
reality_target_usable_v4() { return 1; }
reality_target_usable_v6() { return 1; }
reality_target_usable_for_family() { return 1; }
choose_reality_target() { SERVER_NAME='random.example'; return 0; }
write_config() { printf 'should-not-write' > "$_diag_dir/wrote-sni"; return 0; }
printf 'old-json\n' > "$VLESS_CONFIG"
printf 'old-meta\n' > "$VLESS_META/config.env"
SERVER_NAME=unreachable.example
HANDSHAKE_PORT=443
BIND_FAMILY=v4
LISTEN_PORT=8443
out=$(printf 'y\n' | diagnose_vless)
grep -q '仍不可达，已取消写回' <<EOF
$out
EOF
[ ! -f "$_diag_dir/wrote-sni" ]
[ "$SERVER_NAME" = 'unreachable.example' ]
)

(
_diag_dir="$tmp/diagnose-rollback"
mkdir -p "$_diag_dir/meta"
VLESS_CONFIG="$_diag_dir/vless.json"
VLESS_META="$_diag_dir/meta"
read_config() { return 0; }
check_config() { return 0; }
service_is_active() { return 1; }
probe_vps_download_mbps() { return 1; }
ss() { return 1; }
sysctl() { return 1; }
nstat() { return 1; }
ip() { return 1; }
tc() { return 1; }
reality_target_usable_v4() { return 1; }
reality_target_usable_v6() { return 1; }
reality_target_usable_for_family() { [ "$1" = 'neighbor.example' ]; }
choose_reality_target() { SERVER_NAME='neighbor.example'; return 0; }
write_config() { printf 'new-json\n' > "$VLESS_CONFIG"; return 1; }
printf 'old-json\n' > "$VLESS_CONFIG"
printf 'old-meta\n' > "$VLESS_META/config.env"
SERVER_NAME=unreachable.example
HANDSHAKE_PORT=443
BIND_FAMILY=v4
LISTEN_PORT=8443
out=$(printf 'y\n' | diagnose_vless)
grep -q '写回配置失败，已回滚' <<EOF
$out
EOF
[ "$(cat "$VLESS_CONFIG")" = 'old-json' ]
)

# wait_for_health：第三次才成功时应正常返回，且恰好尝试了三次。
(
_attempt=0
service_is_healthy() { _attempt=$((_attempt + 1)); [ "$_attempt" -ge 3 ]; }
sleep() { :; }
wait_for_health 5
[ "$_attempt" = "3" ]
)

# wait_for_health：达到轮询上限仍失败时返回非零。
(
service_is_healthy() { return 1; }
sleep() { :; }
! wait_for_health 3
)

# wait_for_health：第二参数可传自定义判定函数（升级路径给共享 AnyTLS 用）。
(
_shared_attempt=0
shared_anytls_service_is_active() { _shared_attempt=$((_shared_attempt + 1)); [ "$_shared_attempt" -ge 2 ]; }
service_is_healthy() { return 1; }   # 确认走的是自定义判定而非默认
sleep() { :; }
wait_for_health 5 shared_anytls_service_is_active
[ "$_shared_attempt" = "2" ]
)

# reality_target_usable_v4 和 _v6 分别透传 -4 / -6 旗标给 curl。
(
curl() {
    case "$*" in
        '--help all') printf '%s\n' '--tls-max' ;;
        *'-4'*'www.apple.com'*) return 0 ;;
        *'-6'*'www.apple.com'*) return 1 ;;
        *) return 1 ;;
    esac
}
reality_target_usable_v4 www.apple.com 443
! reality_target_usable_v6 www.apple.com 443
! reality_target_usable_v4 www.microsoft.com 443
unset -f curl
)

# has_default_ipv6_route：有默认 IPv6 路由为真，无输出为假。
(
ip() { case "$*" in '-6 route show default') printf 'default via fe80::1 dev eth0\n' ;; *) return 0 ;; esac; }
has_default_ipv6_route
unset -f ip
ip() { return 0; }
! has_default_ipv6_route
unset -f ip
)

# detect_network：接口有全局 IPv6 但外网不可达且无默认路由 → 判纯 IPv4，
# 避免向客户端下发死 IPv6 节点、避免 sing-box 握手拨向死 IPv6。
(
detect_warp() { return 1; }
get_default_public_ipv4() { printf '203.0.113.5'; }
get_native_public_ipv4() { printf '203.0.113.5'; }
curl() { return 1; }
has_default_ipv6_route() { return 1; }
ip() {
    case "$*" in
        '-6 addr show scope global') printf '2: eth0\n    inet6 2001:db8::5/64 scope global\n' ;;
        '-4 addr show scope global') printf '2: eth0\n    inet 203.0.113.5/24 scope global\n' ;;
        'addr show') printf '    inet 203.0.113.5/24\n' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null 2>&1
[ "$HAS_IPV6" = "0" ]
[ "$HAS_IPV4" = "1" ]
[ "$LISTEN_HOST" = "0.0.0.0" ]
[ "$BIND_FAMILY" = "v4" ]
[ -z "$PUBLIC_IPV6" ]
)

# detect_network：接口有全局 IPv6 且存在默认路由 → 仍判双栈（正常机不受影响）。
(
detect_warp() { return 1; }
get_default_public_ipv4() { printf '203.0.113.5'; }
get_native_public_ipv4() { printf '203.0.113.5'; }
curl() { return 1; }
has_default_ipv6_route() { return 0; }
ip() {
    case "$*" in
        '-6 addr show scope global') printf '2: eth0\n    inet6 2001:db8::5/64 scope global\n' ;;
        '-4 addr show scope global') printf '2: eth0\n    inet 203.0.113.5/24 scope global\n' ;;
        'addr show') printf '    inet 203.0.113.5/24\n' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null 2>&1
[ "$HAS_IPV6" = "1" ]
[ "$PUBLIC_IPV6" = "2001:db8::5" ]
[ "$BIND_FAMILY" = "v4" ]
)

# 最新版不重复替换；候选核心导致配置校验失败时必须恢复旧二进制。
get_latest_version() { LAST_VERSION_TAG=v1.13.14; }
upgrade_output=$(upgrade_core)
echo "$upgrade_output" | grep -q '已是最新版本 1.13.14'
get_latest_version() { LAST_VERSION_TAG=v1.13.15; }
download_vless() {
    printf '#!/bin/sh\necho "sing-box version 1.13.15"\n' > "$SING_BOX_BIN"
    chmod +x "$SING_BOX_BIN"
    MANAGED_SING_BOX=1
}
check_config() { return 1; }
! upgrade_core >/dev/null 2>&1
grep -q 'sing-box version 1.13.14' "$SING_BOX_BIN"
check_config() { return 0; }
shared_anytls_service_is_active() { return 0; }
shared_anytls_service_restart() { : > "$tmp/shared-anytls-restarted"; }
shared_proxy_service_is_active() { return 0; }
shared_proxy_service_restart() { : > "$tmp/shared-proxy-restarted"; }
upgrade_core >/dev/null
[ -f "$tmp/shared-anytls-restarted" ]
[ -f "$tmp/shared-proxy-restarted" ]
grep -q 'sing-box version 1.13.15' "$SING_BOX_BIN"

get_country_code() { printf 'UN'; }
generate_server_name() { printf 'test-host'; }
node_output=$(show_node 192.0.2.1 9443 v4)
echo "$node_output" | grep -q 'URI 分享链接'
echo "$node_output" | grep -q 'Mihomo / Clash Meta'
echo "$node_output" | grep -q 'Quantumult X 配置'
echo "$node_output" | grep -q "公钥 Public Key: $TEST_PUBLIC_KEY"
echo "$node_output" | grep -q "Short ID: $TEST_SHORT_ID"
! echo "$node_output" | grep -q "$TEST_PRIVATE_KEY"

write_wrapper
grep -q '^exec "'"$SING_BOX_BIN"'" run -c ' "$VLESS_BIN"
write_systemd_service
grep -q '^ExecStart='"$VLESS_BIN"'$' "$SYSTEMD_SERVICE"
write_openrc_service
grep -q '^name="vless-server"$' "$OPENRC_SERVICE"

cat > "$tmp/check-bin" <<'EOF'
#!/bin/sh
case "$1" in
  check) ! grep -q '"invalid": true' "$3" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$tmp/check-bin"
validate_shared_configs_with_bin "$tmp/check-bin"
printf '{"invalid": true}\n' > "$VLESS_DIR/other.json"
! validate_shared_configs_with_bin "$tmp/check-bin" >/dev/null 2>&1
printf '{}\n' > "$VLESS_DIR/other.json"

service_is_active() { return 0; }
service_stop() { :; }
service_disable() { :; }
close_ports() { :; }
sleep() { :; }
: > "$SING_BOX_MANAGED_MARKER"
printf 'y\n' | uninstall_vless >/dev/null
[ -f "$VLESS_DIR/other.json" ]
[ -f "$SING_BOX_BIN" ]
[ -f "$SING_BOX_MANAGED_MARKER" ]
[ ! -e "$VLESS_CONFIG" ]
[ ! -e "$VLESS_META" ]

rm -f "$VLESS_DIR/other.json"
printf 'y\n' | uninstall_vless >/dev/null
[ ! -e "$SING_BOX_BIN" ]
[ ! -e "$SING_BOX_MANAGED_MARKER" ]

printf '\177ELFtest' > "$tmp/server"
validate_elf "$tmp/server"
printf 'html' > "$tmp/bad"
! validate_elf "$tmp/bad"

# is_valid_ipv6 必须拒绝结构非法的字面量：旧实现只检查“含冒号且全为十六进制”，
# 会放行 ::、:、超长分组等值，而外网探测结果会直接进入分享链接。
! is_valid_ipv6 '::'
! is_valid_ipv6 ':'
! is_valid_ipv6 '::::'
! is_valid_ipv6 '2001:db8:::1'
! is_valid_ipv6 '1:2:3:4:5:6:7:8:9'
! is_valid_ipv6 '1:2:3:4:5:6:7'
! is_valid_ipv6 '12345::1'
! is_valid_ipv6 'gggg::1'
! is_valid_ipv6 '1:2:'
! is_valid_ipv6 ':1:2'
! is_valid_ipv6 ''
! is_valid_ipv6 '1.2.3.4'
is_valid_ipv6 '::1'
is_valid_ipv6 '2001:db8::1'
is_valid_ipv6 '1:2:3:4:5:6:7:8'
is_valid_ipv6 'fe80::1'
is_valid_ipv6 'abcd::'
is_valid_ipv6 '2606:4700:4700::1111'
is_valid_ipv6 '2001:0db8:0000:0000:0000:0000:0000:0001'


# ---------------------------------------------------------------------------
# 公网 IP 探测站不可达时的 IPv4 兜底判定
# ---------------------------------------------------------------------------
# is_private_ipv4 边界：私网/CGNAT 端点必须命中，相邻公网段不得误判，
# 否则要么把私网地址写进分享链接，要么把正常公网 IP 当成 NAT。
is_private_ipv4 10.0.0.1
is_private_ipv4 192.168.1.1
is_private_ipv4 172.16.0.1
is_private_ipv4 172.31.255.254
is_private_ipv4 100.64.0.1
is_private_ipv4 100.127.255.254
! is_private_ipv4 172.15.0.1
! is_private_ipv4 172.32.0.1
! is_private_ipv4 100.63.255.255
! is_private_ipv4 100.128.0.1
! is_private_ipv4 203.0.113.5
! is_private_ipv4 198.51.100.38

# 双栈机的 IPv4 探测站全部不可达时，必须按“本机全局 IPv4 + 默认 IPv4 路由”认定 IPv4 可用。
# 缺少这个兜底会误判纯 IPv6，节点只下发 IPv6 地址，IPv4 客户端全部连不上。
(
VLESS_LIB_ONLY=1 . ./vless.sh
detect_warp() { return 1; }
curl() { case " $* " in *' -s6 '*) printf '2001:db8::5' ;; *) return 1 ;; esac; }
ip() {
    case "$*" in
        '-4 route show default') printf 'default via 203.0.113.1 dev eth0\n' ;;
        '-6 route show default') printf 'default via fe80::1 dev eth0\n' ;;
        '-4 addr show dev eth0 scope global') printf '    inet 203.0.113.5/24 scope global eth0\n' ;;
        '-4 addr show scope global') printf '2: eth0\n    inet 203.0.113.5/24 scope global eth0\n' ;;
        '-6 addr show scope global') printf '2: eth0\n    inet6 2001:db8::5/64 scope global\n' ;;
        'addr show') printf '    inet 203.0.113.5/24\n' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null 2>&1
[ "$HAS_IPV4" = "1" ]
[ "$HAS_IPV6" = "1" ]
[ "$PUBLIC_IP" = "203.0.113.5" ]
[ "$NAT_MODE" = "0" ]
[ "$BIND_FAMILY" = "v4" ]
[ "$IPV4_UNVERIFIED" = "1" ]
)

# 同样探测失败，但本机只有私网 IPv4：认定有 IPv4 并按 NAT 处理，
# 且绝不能把私网地址写进 PUBLIC_IP —— 它会直接进入分享链接。
(
VLESS_LIB_ONLY=1 . ./vless.sh
detect_warp() { return 1; }
curl() { return 1; }
ip() {
    case "$*" in
        '-4 route show default') printf 'default via 10.0.0.1 dev eth0\n' ;;
        '-4 addr show dev eth0 scope global') printf '    inet 10.0.0.5/24 scope global eth0\n' ;;
        '-4 addr show scope global') printf '2: eth0\n    inet 10.0.0.5/24 scope global eth0\n' ;;
        'addr show') printf '    inet 10.0.0.5/24\n' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null 2>&1
[ "$HAS_IPV4" = "1" ]
[ "$NAT_MODE" = "1" ]
[ -z "$PUBLIC_IP" ]
)

# WARP 网卡持有的 IPv4 不是原生 IPv4，探测失败时不得当作可用 IPv4 兜底。
(
VLESS_LIB_ONLY=1 . ./vless.sh
detect_warp() { return 0; }
curl() { return 1; }
ip() {
    case "$*" in
        '-4 route show default') printf 'default dev warp0\n' ;;
        '-4 addr show scope global') printf '3: warp0\n    inet 172.16.0.2/32 scope global warp0\n' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null 2>&1
[ "$HAS_IPV4" = "0" ]
[ -z "$PUBLIC_IP" ]
)

# 无 IPv4 地址也无 IPv4 默认路由 → 仍判纯 IPv6，兜底不得放宽真实的纯 IPv6 机。
(
VLESS_LIB_ONLY=1 . ./vless.sh
detect_warp() { return 1; }
curl() { case " $* " in *' -s6 '*) printf '2001:db8::5' ;; *) return 1 ;; esac; }
ip() {
    case "$*" in
        '-6 route show default') printf 'default via fe80::1 dev eth0\n' ;;
        '-6 addr show scope global') printf '2: eth0\n    inet6 2001:db8::5/64 scope global\n' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null 2>&1
[ "$HAS_IPV4" = "0" ]
[ "$HAS_IPV6" = "1" ]
[ "$BIND_FAMILY" = "v6" ]
)


# ---------------------------------------------------------------------------
# 公网 IP 探测：响应解析与多站点回退
# ---------------------------------------------------------------------------
# 探测站响应有两种形态：纯地址，以及 Cloudflare trace 的 key=value 多行文本。
[ "$(printf '203.0.113.5\n' | extract_probe_ip)" = '203.0.113.5' ]
[ "$(printf '  203.0.113.5  \r\n' | extract_probe_ip)" = '203.0.113.5' ]
[ "$(printf 'fl=abc\nh=1.1.1.1\nip=203.0.113.5\nts=1\n' | extract_probe_ip)" = '203.0.113.5' ]
[ "$(printf 'fl=abc\nip=2001:db8::5\nts=1\n' | extract_probe_ip)" = '2001:db8::5' ]
[ -z "$(printf '' | extract_probe_ip)" ]
# HTML 错误页不得被当成地址，必须留给 is_valid_* 拦截。
! is_valid_ipv4 "$(printf '<html>\n<body>x</body>\n' | extract_probe_ip)"

# 探测站清单必须含免 DNS 的字面量地址端点：DNS 故障时仍能取到公网地址。
case "$IPV4_PROBE_URLS" in *'https://1.1.1.1/cdn-cgi/trace'*) ;; *) exit 1 ;; esac
case "$IPV6_PROBE_URLS" in *'https://[2606:4700:4700::1111]/cdn-cgi/trace'*) ;; *) exit 1 ;; esac
# 清单不能全部落在同一个 CDN 之后，否则单点故障会让所有探测一起失败。
case "$IPV4_PROBE_URLS" in *'checkip.amazonaws.com'*) ;; *) exit 1 ;; esac

# 前面的站点全部失败时必须继续尝试后面的站点，而不是直接放弃。
(
VLESS_LIB_ONLY=1 . ./vless.sh
IPV4_PROBE_URLS="https://probe-a.invalid https://probe-b.invalid https://probe-c.invalid"
probe_log=$(mktemp)
curl() {
    echo x >> "$probe_log"
    case " $* " in *' https://probe-c.invalid '*) printf '203.0.113.9' ;; *) return 1 ;; esac
}
[ "$(get_default_public_ipv4)" = '203.0.113.9' ]
[ "$(wc -l < "$probe_log")" -eq 3 ]
rm -f "$probe_log"
)

# 全部站点失败时返回非零，由调用方走本机路由兜底。
(
VLESS_LIB_ONLY=1 . ./vless.sh
IPV4_PROBE_URLS="https://probe-a.invalid https://probe-b.invalid"
curl() { return 1; }
! get_default_public_ipv4
)

# IPv6 探测同样支持多站点回退，且只接受合法 IPv6 字面量。
(
VLESS_LIB_ONLY=1 . ./vless.sh
IPV6_PROBE_URLS="https://probe-a.invalid https://probe-b.invalid"
curl() { case " $* " in *' https://probe-b.invalid '*) printf 'fl=x\nip=2001:db8::9\n' ;; *) return 1 ;; esac; }
[ "$(get_default_public_ipv6)" = '2001:db8::9' ]
)
(
VLESS_LIB_ONLY=1 . ./vless.sh
IPV6_PROBE_URLS="https://probe-a.invalid"
curl() { printf 'upstream error'; }
! get_default_public_ipv6
)

# ---------------------------------------------------------------------------
# 双 IP 入出分离（同网卡多公网 IPv4，入站绑入口 IP，直连与 REALITY 握手绑出口源 IP）
# ---------------------------------------------------------------------------
(
VLESS_LIB_ONLY=1 . ./vless.sh
_d=$(mktemp -d)
trap 'rm -rf "$_d"' EXIT
VLESS_DIR="$_d/sb"; VLESS_CONFIG="$VLESS_DIR/vless.json"; VLESS_META="$VLESS_DIR/meta"
LISTEN_PORT=24444; EXT_PORT=24444; UUID="$TEST_UUID"
REALITY_PRIVATE_KEY="$TEST_PRIVATE_KEY"; REALITY_PUBLIC_KEY="$TEST_PUBLIC_KEY"; SHORT_ID="$TEST_SHORT_ID"
SERVER_NAME=www.apple.com; HANDSHAKE_PORT=443; NAT_MODE=0; BIND_FAMILY=v4; BIND_INTERFACE=eth0
INGRESS_IP=198.51.100.30; EGRESS_IP=203.0.113.20; LISTEN_HOST=198.51.100.30; PUBLIC_IP=198.51.100.30; PUBLIC_IPV6=""
MANAGED_SING_BOX=1
write_config
grep -q '"listen": "198.51.100.30"' "$VLESS_CONFIG"
[ "$(grep -c '"inet4_bind_address": "203.0.113.20"' "$VLESS_CONFIG")" = "2" ]
( ! grep -q '"bind_interface"' "$VLESS_CONFIG" )
LISTEN_HOST=""; INGRESS_IP=""; EGRESS_IP=""; PUBLIC_IP=""
read_config
[ "$LISTEN_HOST" = "198.51.100.30" ]
[ "$INGRESS_IP" = "198.51.100.30" ]
[ "$EGRESS_IP" = "203.0.113.20" ]
[ "$PUBLIC_IP" = "198.51.100.30" ]
get_native_egress_interface() { printf 'eth0'; }
ensure_outbound_bind rewrite
[ "$(grep -c '"inet4_bind_address": "203.0.113.20"' "$VLESS_CONFIG")" = "2" ]
( ! grep -q '"bind_interface"' "$VLESS_CONFIG" )
)

echo "VLESS behavior validation passed."
