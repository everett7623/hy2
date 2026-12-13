#!/bin/bash
set -eu
trap 'echo "AnyTLS validation failed at line $LINENO" >&2' ERR

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

bash tests/validate_recovery.sh anytls

ANYTLS_LIB_ONLY=1 . ./anytls.sh

validate_port 1
validate_port 65535
! validate_port 0
! validate_port 65536
! validate_port abc
random_port=$(generate_random_port)
validate_port "$random_port"
[ "$random_port" -ge 10000 ]

validate_password Abcdef12._~-
! validate_password short
! validate_password 'bad password'
validate_server_name www.example.com
! validate_server_name localhost
! validate_server_name bad..example.com
! validate_server_name -bad.example.com
validate_server_address 192.0.2.1
validate_server_address 2001:db8::1
! validate_server_address 'bad"address'

# 默认 SNI 只从大厂候选中取，不含 Microsoft 与 Cloudflare；逐个覆盖 random_sni 的每个分支。
for _n in 0 1 2 3 4 5; do
    od() { printf ' %s\n' "$_n"; }
    case "$(random_sni)" in
        www.apple.com|www.amazon.com|www.amd.com|www.mozilla.org|www.nvidia.com|www.samsung.com) ;;
        *) exit 1 ;;
    esac
done
unset -f od
[ "$(for _n in 0 1 2 3 4 5; do od() { printf ' %s\n' "$_n"; }; random_sni; done | sort -u | wc -l | tr -d ' ')" = 6 ]
unset -f od

NAT_MODE=0
generate_random_port() { printf '45679'; }
configure_anytls >/dev/null <<'EOF'



EOF
[ "$LISTEN_PORT:$EXT_PORT" = '45679:45679' ]
unset -f generate_random_port

[ "$(detect_arch x86_64)" = amd64 ]
[ "$(detect_arch aarch64)" = arm64 ]
[ "$(detect_arch armv7l)" = armv7 ]
! detect_arch mips >/dev/null 2>&1

[ "$(build_release_url v1.13.12 amd64)" = "https://github.com/SagerNet/sing-box/releases/download/v1.13.12/sing-box-1.13.12-linux-amd64.tar.gz" ]
! build_release_url latest amd64 >/dev/null 2>&1
! build_release_url v1.13.12 mips >/dev/null 2>&1
version_at_least 1.12.0 1.12.0
version_at_least 1.13.1 1.12.0
! version_at_least 1.11.9 1.12.0
[ "$(printf '%s\n' '{"assets":[{"name":"sing-box-test.tar.gz","digest":"sha256:ABCDEF1234"}]}' | parse_release_asset_sha256 sing-box-test.tar.gz)" = 'abcdef1234' ]
[ "$(normalize_version_tag 'https://github.com/SagerNet/sing-box/releases/tag/v1.13.14')" = "v1.13.14" ]
[ "$(normalize_version_tag '1.13.14')" = "v1.13.14" ]
! normalize_version_tag latest >/dev/null 2>&1
curl() { return 1; }
LAST_VERSION_TAG=""
get_latest_version >/dev/null
[ "$LAST_VERSION_TAG" = "$SING_BOX_STABLE_FALLBACK_TAG" ]
unset -f curl

# 临时网络故障应自动重试，且包管理命令采用相同的有界退避策略。
download_tmp=$(mktemp)
download_attempts=0
sleep() { :; }
curl() {
    local _dest=""
    download_attempts=$((download_attempts + 1))
    [ "$download_attempts" -lt 3 ] && return 1
    while [ "$#" -gt 0 ]; do
        [ "$1" = '-o' ] && { shift; _dest="$1"; }
        shift
    done
    printf '%s' 'curl-download' > "$_dest"
}
wget() { return 1; }
download_file 'https://example.invalid/sing-box' "$download_tmp"
[ "$(cat "$download_tmp")" = 'curl-download' ]
[ "$download_attempts" -eq 3 ]
rm -f "$download_tmp"
retry_attempts=0
eventually_succeeds() { retry_attempts=$((retry_attempts + 1)); [ "$retry_attempts" -ge 3 ]; }
retry_command eventually_succeeds
[ "$retry_attempts" -eq 3 ]
unset -f curl wget eventually_succeeds

# 公网地址接口返回格式异常时不得作为节点 IPv4。
is_valid_ipv4 '0.0.0.0'
is_valid_ipv4 '203.0.113.10'
is_valid_ipv4 '255.255.255.255'
! is_valid_ipv4 '256.0.0.1'
! is_valid_ipv4 '999.999.999.999'
! is_valid_ipv4 '1.2.3'
! is_valid_ipv4 '1.2.3.4.example'
is_valid_ipv6 '2001:db8::10'
! is_valid_ipv6 'upstream:error'
! is_valid_ipv6 '<html>:error'

# WARP 开启时必须绑定原生网卡查询公网入口，不能导出 WARP 出口地址。
ip() {
    case "$*" in
        '-4 route show default') printf '%s\n' 'default dev warp0' 'default via 192.0.2.1 dev eth0' ;;
        '-4 addr show dev eth0 scope global') printf '%s\n' '    inet 192.0.2.10/24 scope global eth0' ;;
        '-4 addr show scope global') printf '%s\n' '2: eth0: <UP>' '    inet 203.0.113.10/24 scope global eth0' ;;
        '-6 addr show scope global') return 0 ;;
        'addr show') printf '%s\n' '2: eth0    inet 203.0.113.10/24 scope global eth0' ;;
        'link show') printf '%s\n' '1: lo: <UP>' '3: warp0: <UP>' ;;
        *) return 0 ;;
    esac
}
curl() {
    case " $* " in
        *' --interface 192.0.2.10 '*) printf '%s' '203.0.113.10' ;;
        *' -s4 '*) printf '%s' '104.28.195.185' ;;
        *) return 1 ;;
    esac
}
detect_network >/dev/null
[ "$PUBLIC_IP" = "203.0.113.10" ]
[ "$PUBLIC_IP" != "104.28.195.185" ]
[ "$DEFAULT_EGRESS_IPV4" = "104.28.195.185" ]
[ "$WARP_ACTIVE" = "1" ]
[ "$NAT_MODE" = "0" ]
unset -f ip curl

LISTEN_PORT=8443; BIND_FAMILY=v6
[ "$(listen_address)" = "[::]:8443" ]
[ "$(render_uri '2001:db8::1' 8443 'Abcdef12' 'AnyTLS Test' 'www.example.com')" = "anytls://Abcdef12@[2001:db8::1]:8443?security=tls&sni=www.example.com&insecure=1#AnyTLS%20Test" ]
CERT_MODE=existing
[ "$(render_uri '2001:db8::1' 8443 'Abcdef12' 'AnyTLS Test' 'www.example.com')" = "anytls://Abcdef12@[2001:db8::1]:8443?security=tls&sni=www.example.com#AnyTLS%20Test" ]
echo "$(export_mihomo_anytls 192.0.2.1 8443 'AnyTLS Test')" | grep -q 'skip-cert-verify: false'
CERT_MODE=self_signed

PASSWORD=Abcdef12; SERVER_NAME=www.example.com
shadowrocket_uri=$(export_shadowrocket_anytls 192.0.2.1 8443 'AnyTLS Test' 'TestPin+/=')
[ "$shadowrocket_uri" = "anytls://Abcdef12@192.0.2.1:8443?security=tls&sni=www.example.com&insecure=1#AnyTLS%20Test" ]
test_fingerprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
certificate_public_key_sha256() { printf 'TestPin+/='; }
certificate_fingerprint_sha256() { printf '%s' "$test_fingerprint"; }
node_output=$(show_node 192.0.2.1 8443 v4)
echo "$node_output" | grep -q 'URI 分享链接'
! echo "$node_output" | grep -q 'Throne URI'
! echo "$node_output" | grep -q 'tls_certificate_public_key_sha256='
echo "$node_output" | grep -q 'type: anytls, server: 192.0.2.1, port: 8443'
echo "$node_output" | grep -q "password: 'Abcdef12'"
echo "$node_output" | grep -q "sni: 'www.example.com'"
echo "$node_output" | grep -q "skip-cert-verify: false, fingerprint: '${test_fingerprint}'"
! echo "$node_output" | grep -q 'password: "Abcdef12"'
[ "$(yaml_single_quote_escape "a'b")" = "a''b" ]
echo "$node_output" | grep -q '证书校验'
echo "$node_output" | grep -q '公钥 SHA256 Pin: TestPin+/='
echo "$node_output" | grep -q "证书 SHA256 指纹: ${test_fingerprint}"
echo "$node_output" | grep -q '严格模式: Mihomo / Surfboard / Loon 使用证书指纹'
echo "$node_output" | grep -q '兼容模式: URI / Shadowrocket 使用 skip-cert-verify=true'
# 自签 + insecure=1 时 v2rayN 必然提示 AllowInsecure（链接格式无法传完整证书）。
# 「证书指纹【仅 Xray】」对 AnyTLS 无效；「获取证书」对自签常失败，且可能固定攻击者证书。
echo "$node_output" | grep -q '提示「AllowInsecure 已启用，但未提供证书」时请务必完成，否则可能被中间人攻击'
echo "$node_output" | grep -q '不要只填「证书指纹（SHA-256）【仅 Xray】」'
echo "$node_output" | grep -q '粘贴到「完整证书（链），PEM 格式」'
echo "$node_output" | grep -qF "「证书指纹（SHA-256）」必须是 $(printf '\033[0;33m')0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
echo "$node_output" | grep -q '不一致说明被劫持，不要保存'
( ! echo "$node_output" | grep -q '属正常，编辑节点点「获取证书」即改为严格校验' )
# 每个节点块只给指纹与步骤，证书原文只在 show_config 打印一次。
( ! echo "$node_output" | grep -q 'BEGIN CERTIFICATE' )
! echo "$node_output" | grep -q '当前模式: skip-cert-verify=true'
! echo "$node_output" | grep -q 'Sing-box'
! echo "$node_output" | grep -q '"outbounds"'
! echo "$node_output" | grep -q '完整 Sing-box / SFA TUN'
echo "$node_output" | grep -q 'Shadowrocket 配置'
! echo "$node_output" | grep -q 'Shadowrocket 暂不支持 AnyTLS URI 导入格式'
! echo "$node_output" | grep -q '"listen_port": 2080'

# Surfboard / Loon 按官方文档输出：可选参数写成 key=value，Loon 密码用双引号；
# 自签证书读到指纹时钉住证书并严格校验，读不到才退回 skip-cert-verify=true。
echo "$node_output" | grep -qF "skip-cert-verify=true, sni=www.example.com, server-cert-fingerprint-sha256=${test_fingerprint}"
echo "$node_output" | grep -qF ",\"Abcdef12\",skip-cert-verify=false,sni=www.example.com,tls-cert-sha256=${test_fingerprint}"
[ "$(export_surfboard_anytls 192.0.2.1 8443 'AnyTLS Test' "$test_fingerprint")" = "AnyTLS Test = anytls, 192.0.2.1, 8443, Abcdef12, skip-cert-verify=true, sni=www.example.com, server-cert-fingerprint-sha256=${test_fingerprint}" ]
[ "$(export_surfboard_anytls 192.0.2.1 8443 'AnyTLS Test')" = 'AnyTLS Test = anytls, 192.0.2.1, 8443, Abcdef12, skip-cert-verify=true, sni=www.example.com' ]
[ "$(export_loon_anytls 192.0.2.1 8443 'AnyTLS Test' "$test_fingerprint")" = "AnyTLS Test = AnyTLS,192.0.2.1,8443,\"Abcdef12\",skip-cert-verify=false,sni=www.example.com,tls-cert-sha256=${test_fingerprint}" ]
[ "$(export_loon_anytls 192.0.2.1 8443 'AnyTLS Test')" = 'AnyTLS Test = AnyTLS,192.0.2.1,8443,"Abcdef12",skip-cert-verify=true,sni=www.example.com' ]
# URI 与 Mihomo 不带 uTLS 指纹：fp=chrome / client-fingerprint: chrome 会让客户端新建会话偶发
# “tls: first record does not look like a TLS handshake”（v2rayN 实际报错，本机压测约 1.6%）。
[ "$(export_mihomo_anytls 192.0.2.1 8443 'AnyTLS Test' "$test_fingerprint")" = "- {name: 'AnyTLS Test', type: anytls, server: 192.0.2.1, port: 8443, password: 'Abcdef12', udp: true, idle-session-check-interval: 30, idle-session-timeout: 30, min-idle-session: 0, sni: 'www.example.com', skip-cert-verify: false, fingerprint: '${test_fingerprint}'}" ]
[ "$(export_mihomo_anytls 192.0.2.1 8443 'AnyTLS Test')" = "- {name: 'AnyTLS Test', type: anytls, server: 192.0.2.1, port: 8443, password: 'Abcdef12', udp: true, idle-session-check-interval: 30, idle-session-timeout: 30, min-idle-session: 0, sni: 'www.example.com', skip-cert-verify: true}" ]
( ! printf '%s\n' "$node_output" | grep -qE 'fp=|client-fingerprint' )
# 域名证书走系统信任链，不得钉住续期后就会变化的证书指纹。
CERT_MODE=existing
[ "$(export_surfboard_anytls 192.0.2.1 8443 'AnyTLS Test' "$test_fingerprint")" = 'AnyTLS Test = anytls, 192.0.2.1, 8443, Abcdef12, skip-cert-verify=false, sni=www.example.com' ]
[ "$(export_loon_anytls 192.0.2.1 8443 'AnyTLS Test' "$test_fingerprint")" = 'AnyTLS Test = AnyTLS,192.0.2.1,8443,"Abcdef12",skip-cert-verify=false,sni=www.example.com' ]
[ "$(export_mihomo_anytls 192.0.2.1 8443 'AnyTLS Test' "$test_fingerprint")" = "- {name: 'AnyTLS Test', type: anytls, server: 192.0.2.1, port: 8443, password: 'Abcdef12', udp: true, idle-session-check-interval: 30, idle-session-timeout: 30, min-idle-session: 0, sni: 'www.example.com', skip-cert-verify: false}" ]
# 域名证书链接不带 insecure，v2rayN 不会提示，也就不显示「获取证书」说明。
( ! print_certificate_verification_status | grep -q '获取证书' )
CERT_MODE=self_signed

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 证书原文只输出第一张证书，不带私钥或其他内容。
_saved_cert_path="$CERT_PATH"
CERT_PATH="$tmp/v2rayn-cert.pem"
printf 'junk\n-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nsecret\n' > "$CERT_PATH"
_guide=$(print_certificate_verification_status 'TestPin+/=' "$test_fingerprint" 1)
[ "$(printf '%s\n' "$_guide" | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/')" = "$(printf -- '-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----')" ]
( ! printf '%s\n' "$_guide" | grep -qE 'PRIVATE KEY|secret|junk' )
# 读不到指纹时不给 v2rayN 核对步骤，避免让用户核对空指纹。
( ! print_certificate_verification_status '' '' 1 | grep -q 'v2rayN 证书校验' )
CERT_PATH="$_saved_cert_path"

# 证书指纹统一为 64 位小写十六进制、不带冒号；openssl 输出异常时不得导出半截指纹。
(
fingerprint_cert="$tmp/fingerprint-cert.pem"
ANYTLS_LIB_ONLY=1 . ./anytls.sh
printf '%s\n' 'mock certificate' > "$fingerprint_cert"
CERT_PATH="$fingerprint_cert"
openssl() { printf '%s\n' 'sha256 Fingerprint=FA:C2:6F:65:C0:34:82:9D:A4:2D:74:0D:23:C4:A7:20:24:75:A3:83:4F:0E:BA:EC:AE:5F:93:4A:DB:BF:D6:40'; }
[ "$(certificate_fingerprint_sha256)" = 'fac26f65c034829da42d740d23c4a7202475a3834f0ebaecae5f934adbbfd640' ]
openssl() { printf '%s\n' 'SHA256 Fingerprint=FA:C2:6F'; }
( ! certificate_fingerprint_sha256 >/dev/null )
openssl() { return 1; }
( ! certificate_fingerprint_sha256 >/dev/null )
)

# 升级锁必须拒绝并发任务，并在释放后允许重试。
UPGRADE_LOCK_FILE="$tmp/anytls-upgrade.lock"; lock_busy=0
flock() { [ "$1" = '-u' ] && return 0; [ "$lock_busy" = '0' ]; }
acquire_upgrade_lock
release_upgrade_lock
lock_busy=1
! acquire_upgrade_lock
lock_busy=0
acquire_upgrade_lock
release_upgrade_lock
unset -f flock

# active 但无 TCP 监听不得判定健康；低磁盘空间必须提前拒绝。
LISTEN_PORT=8443
service_is_active() { return 0; }
ss() { printf '%s\n' 'State Recv-Q Send-Q Local Address:Port' 'LISTEN 0 128 0.0.0.0:8443'; }
service_is_healthy
ss() { printf '%s\n' 'State Recv-Q Send-Q Local Address:Port' 'LISTEN 0 128 0.0.0.0:9443'; }
! service_is_healthy
(
health_attempt=0
service_is_healthy() { health_attempt=$((health_attempt + 1)); [ "$health_attempt" -ge 3 ]; }
sleep() { :; }
wait_for_health 5
[ "$health_attempt" = '3' ]
)
df() { printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' 'mock 200000 1 200000 1% /'; }
has_free_space_mb "$tmp" 160
df() { printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' 'mock 100000 99999 1 99% /'; }
! has_free_space_mb "$tmp" 160
unset -f ss df service_is_active
ANYTLS_DIR="$tmp/etc"; ANYTLS_CONFIG="$ANYTLS_DIR/anytls.json"
ANYTLS_META="$ANYTLS_DIR/anytls-meta"; ANYTLS_CERT_DIR="$ANYTLS_DIR/anytls-cert"
SING_BOX_MANAGED_MARKER="$ANYTLS_DIR/.singbox-tools-managed"
ANYTLS_CERT="$ANYTLS_CERT_DIR/cert.pem"; ANYTLS_KEY="$ANYTLS_CERT_DIR/private.key"
CERT_MODE=self_signed; CERT_PATH="$ANYTLS_CERT"; KEY_PATH="$ANYTLS_KEY"; ACME_EMAIL=""
LISTEN_PORT=8443; EXT_PORT=9443; PASSWORD=Abcdef12; NAT_MODE=1; BIND_FAMILY=v6
LISTEN_HOST=::; SERVER_NAME=www.example.com; MANAGED_SING_BOX=1; PUBLIC_IP=""; PUBLIC_IPV6=""

# 只删除脚本实际创建的防火墙规则，保留用户预先存在的规则。
firewall_log="$tmp/firewall.log"; firewall_state="$tmp/firewall-state"; firewall_existing=0; firewall_fail=0; HAS_IPV6=0
mkdir -p "$firewall_state"
iptables() {
    local _action="$1" _port=""
    shift
    while [ "$#" -gt 0 ]; do
        [ "$1" = '--dport' ] && { shift; _port="$1"; break; }
        shift
    done
    case "$_action" in
        -C) [ "$firewall_existing" = '1' ] || [ -f "$firewall_state/$_port" ] ;;
        -I) [ "$firewall_fail" = '0' ] || return 1; : > "$firewall_state/$_port"; echo "add $_port" >> "$firewall_log" ;;
        -D) rm -f "$firewall_state/$_port"; echo "delete $_port" >> "$firewall_log" ;;
    esac
}
open_ports 8443 >/dev/null
[ -f "$ANYTLS_META/firewall/iptables4-8443-tcp" ]
close_ports 8443
grep -q '^delete 8443$' "$firewall_log"
: > "$firewall_log"; firewall_existing=1
open_ports 9443 >/dev/null
[ ! -e "$ANYTLS_META/firewall/iptables4-9443-tcp" ]
close_ports 9443
[ ! -s "$firewall_log" ]
firewall_existing=0; CERT_MODE=acme
open_acme_challenge_ports >/dev/null
[ -f "$ANYTLS_META/firewall/iptables4-80-tcp" ]
[ -f "$ANYTLS_META/firewall/iptables4-443-tcp" ]
close_acme_challenge_ports
grep -q '^delete 80$' "$firewall_log"
grep -q '^delete 443$' "$firewall_log"

# 从 ACME 切换到其他证书模式时必须清理项目创建的 80/443 规则。
firewall_existing=0; CERT_MODE=acme
sync_acme_challenge_ports >/dev/null
[ -f "$ANYTLS_META/firewall/iptables4-80-tcp" ]
[ -f "$ANYTLS_META/firewall/iptables4-443-tcp" ]
CERT_MODE=existing
sync_acme_challenge_ports
[ ! -e "$ANYTLS_META/firewall/iptables4-80-tcp" ]
[ ! -e "$ANYTLS_META/firewall/iptables4-443-tcp" ]
CERT_MODE=self_signed
firewall_fail=1
! open_ports 10443 >/dev/null 2>&1
[ ! -e "$ANYTLS_META/firewall/iptables4-10443-tcp" ]
unset -f iptables
has_control_chars $'/tmp/cert\nMANAGED_SING_BOX=1'
has_control_chars $'/tmp/cert\tpath'
! has_control_chars '/etc/letsencrypt/live/example.com/fullchain.pem'
stat() { printf '%s\n' '0 600'; }
validate_private_key_permissions /tmp/mock-private-key
stat() { printf '%s\n' '0 640'; }
! validate_private_key_permissions /tmp/mock-private-key
stat() { printf '%s\n' '1000 600'; }
! validate_private_key_permissions /tmp/mock-private-key
unset -f stat
case "$(uname -s)" in
    MINGW*|MSYS*) ;;
    *)
        generate_certificate force
        [ -s "$ANYTLS_CERT" ] && [ -s "$ANYTLS_KEY" ]
        openssl x509 -in "$ANYTLS_CERT" -noout -checkend 60 >/dev/null 2>&1
        stat() { printf '%s\n' '0 600'; }
        validate_certificate_pair "$ANYTLS_CERT" "$ANYTLS_KEY"
        openssl() {
            if [ "${1:-} ${2:-}" = 'x509 -help' ]; then return 0; fi
            command openssl "$@"
        }
        certificate_matches_server_name "$ANYTLS_CERT"
        unset -f openssl stat
        # 真实 openssl 下导出的指纹必须等于证书 DER 的 SHA-256。
        cert_file="$ANYTLS_CERT"
        real_fingerprint=$(ANYTLS_LIB_ONLY=1 . ./anytls.sh; CERT_PATH="$cert_file"; certificate_fingerprint_sha256)
        [ "$real_fingerprint" = "$(openssl x509 -in "$cert_file" -outform DER | openssl dgst -sha256 | awk '{ print $NF }')" ]
        ;;
esac
write_config
grep -q '"type": "anytls"' "$ANYTLS_CONFIG"
grep -q '"listen_port": 8443' "$ANYTLS_CONFIG"
grep -q '"listen": "::"' "$ANYTLS_CONFIG"
grep -q '"server_name": "www.example.com"' "$ANYTLS_CONFIG"
grep -q '"certificate_path":' "$ANYTLS_CONFIG"
[ -z "$(find "$ANYTLS_DIR" -type f -name '*.new.*' -print -quit)" ]

# 已有证书走文件路径；ACME 只使用 1.14+ Certificate Provider 新格式。
CERT_MODE=existing; CERT_PATH="$ANYTLS_CERT"; KEY_PATH="$ANYTLS_KEY"; ACME_EMAIL=""
write_config
grep -q '"certificate_path":' "$ANYTLS_CONFIG"
! grep -q '"certificate_provider"' "$ANYTLS_CONFIG"
CERT_MODE=acme; CERT_PATH=""; KEY_PATH=""; ACME_EMAIL=admin@example.com
write_config
grep -q '"certificate_provider": {' "$ANYTLS_CONFIG"
grep -q '"type": "acme"' "$ANYTLS_CONFIG"
grep -q '"domain": \["www.example.com"\]' "$ANYTLS_CONFIG"
! grep -q '"acme": {' "$ANYTLS_CONFIG"
CERT_MODE=self_signed; CERT_PATH="$ANYTLS_CERT"; KEY_PATH="$ANYTLS_KEY"; ACME_EMAIL=""
write_config

# 诊断必须检查当前证书模式的实际路径；ACME 不应误查自签证书文件。
(
read_config() { return 0; }
check_config() { return 0; }
service_is_active() { return 0; }
ss() { printf '%s\n' 'LISTEN 0 128 0.0.0.0:8443'; }
openssl_log="$tmp/diagnose-openssl.log"
openssl() { printf '%s\n' "$*" >> "$openssl_log"; return 0; }
existing_cert="$tmp/existing-fullchain.pem"
printf '%s\n' 'mock certificate' > "$existing_cert"
CERT_MODE=existing; CERT_PATH="$existing_cert"
diagnose_output=$(diagnose_anytls)
grep -q "$existing_cert" <<EOF
$diagnose_output
EOF
grep -q -- "-in $existing_cert" "$openssl_log"
: > "$openssl_log"
CERT_MODE=acme; CERT_PATH=""
diagnose_output=$(diagnose_anytls)
grep -q 'ACME Certificate Provider' <<EOF
$diagnose_output
EOF
[ ! -s "$openssl_log" ]
)

# 候选核心必须能加载共享目录内的全部 JSON，任一失败都要拒绝替换。
cat > "$tmp/shared-check-bin" <<'EOF'
#!/bin/sh
case "$1" in
  check) ! grep -q '"invalid": true' "$3" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$tmp/shared-check-bin"
validate_shared_configs_with_bin "$tmp/shared-check-bin"
printf '{"invalid": true}\n' > "$ANYTLS_DIR/vless.json"
! validate_shared_configs_with_bin "$tmp/shared-check-bin" >/dev/null 2>&1
rm -f "$ANYTLS_DIR/vless.json"

# 临时文件创建失败时不得截断当前可用配置。
config_before=$(cat "$ANYTLS_CONFIG")
mktemp() { return 1; }
! write_config
unset -f mktemp
[ "$(cat "$ANYTLS_CONFIG")" = "$config_before" ]
LISTEN_PORT=""; EXT_PORT=""; PASSWORD=""; NAT_MODE=0; BIND_FAMILY=v4; LISTEN_HOST=""; SERVER_NAME=""; CERT_MODE=""; CERT_PATH=""; KEY_PATH=""; ACME_EMAIL=""; MANAGED_SING_BOX=0
read_config
[ "$LISTEN_PORT:$EXT_PORT:$PASSWORD:$NAT_MODE:$BIND_FAMILY:$LISTEN_HOST:$SERVER_NAME:$CERT_MODE:$MANAGED_SING_BOX" = "8443:9443:Abcdef12:1:v6::::www.example.com:self_signed:1" ]
PUBLIC_IP=192.0.2.1; PUBLIC_IPV6=2001:db8::1
read_config

# 升级后读取旧元数据时，应自动修正曾保存的 WARP 出口地址。
printf '%s' '104.28.195.185' > "$ANYTLS_META/public_ip"
PUBLIC_IP=""; PUBLIC_IPV6=""
detect_warp() { return 0; }
get_native_public_ipv4() { printf '%s' '203.0.113.10'; }
get_default_public_ipv4() { printf '%s' '104.28.195.185'; }
read_config_live
[ "$PUBLIC_IP" = '203.0.113.10' ]
[ "$(cat "$ANYTLS_META/public_ip")" = '203.0.113.10' ]

# 原生入口查询失败时，不得继续导出已确认的 WARP 出口。
printf '%s' '104.28.195.185' > "$ANYTLS_META/public_ip"
PUBLIC_IP=""; PUBLIC_IPV6=""
get_native_public_ipv4() { return 1; }
read_config_live
[ -z "$PUBLIC_IP" ]
[ ! -s "$ANYTLS_META/public_ip" ]
unset -f detect_warp get_native_public_ipv4 get_default_public_ipv4

SYSTEMD_SERVICE="$tmp/anytls.service"; ANYTLS_BIN=/usr/local/bin/anytls-server
write_systemd_service
grep -q '^ExecStart=/usr/local/bin/anytls-server$' "$SYSTEMD_SERVICE"

SING_BOX_BIN=/usr/local/bin/sing-box; ANYTLS_BIN="$tmp/anytls-server"
write_wrapper
grep -q '^exec "/usr/local/bin/sing-box" run -c ' "$ANYTLS_BIN"

# 重装备份必须能恢复原配置和二进制。
INIT_SYS=none
SING_BOX_BIN="$tmp/sing-box"
printf '#!/bin/sh\necho "sing-box version 1.13.14"\n' > "$SING_BOX_BIN"
chmod +x "$SING_BOX_BIN"
ANYTLS_BIN="$tmp/anytls-server"
write_wrapper
service_is_active() { return 0; }
service_is_enabled() { return 0; }
service_stop() { : > "$tmp/stopped"; }
service_disable() { : > "$tmp/disabled"; }
service_enable() { : > "$tmp/enabled"; }
service_start() { : > "$tmp/restarted"; }
trap -p INT > "$tmp/int-trap-before"
backup_current_install
printf 'broken' > "$ANYTLS_CONFIG"
printf 'broken' > "$SING_BOX_BIN"
restore_current_install
grep -q '"type": "anytls"' "$ANYTLS_CONFIG"
grep -q 'sing-box version 1.13.14' "$SING_BOX_BIN"
[ -f "$tmp/disabled" ]
[ -f "$tmp/enabled" ]
[ -f "$tmp/restarted" ]
trap -p INT > "$tmp/int-trap-after"
cmp -s "$tmp/int-trap-before" "$tmp/int-trap-after"

# Ctrl+C/TERM 处理器必须回滚半成品并保留标准退出码。
rm -f "$tmp/stopped" "$tmp/disabled" "$tmp/enabled" "$tmp/restarted"
backup_current_install
printf 'interrupted' > "$ANYTLS_CONFIG"
trap - ERR
set +e
(rollback_install_on_signal 130) 2>/dev/null
rollback_status=$?
set -e
trap 'echo "AnyTLS validation failed at line $LINENO" >&2' ERR
[ "$rollback_status" = '130' ]
grep -q '"type": "anytls"' "$ANYTLS_CONFIG"
[ -f "$tmp/enabled" ]
[ -f "$tmp/restarted" ]
INSTALL_BACKUP_DIR=""
disarm_install_rollback

# 已是最新版时不得重复下载或替换二进制。
get_latest_version() { LAST_VERSION_TAG=v1.13.14; return 0; }
upgrade_output=$(upgrade_core)
echo "$upgrade_output" | grep -q '已是最新版本 1.13.14'

# 替换共享核心后，原本运行中的 VLESS 与 HTTP/SOCKS 也必须重启并加载同一新版本。
get_latest_version() { LAST_VERSION_TAG=v1.13.15; return 0; }
download_anytls() {
    printf '#!/bin/sh\necho "sing-box version 1.13.15"\n' > "$SING_BOX_BIN"
    chmod +x "$SING_BOX_BIN"
    MANAGED_SING_BOX=1
}
service_is_healthy() { return 0; }
shared_vless_service_is_active() { return 0; }
shared_vless_service_restart() { : > "$tmp/shared-vless-restarted"; }
shared_proxy_service_is_active() { return 0; }
shared_proxy_service_restart() { : > "$tmp/shared-proxy-restarted"; }
upgrade_core >/dev/null
[ -f "$tmp/shared-vless-restarted" ]
[ -f "$tmp/shared-proxy-restarted" ]
grep -q 'sing-box version 1.13.15' "$SING_BOX_BIN"

# AnyTLS 最低核心 1.12.10：之前的 sing-anytls 在会话接收循环里阻塞回写 FIN、控制帧写入没有超时，
# 一条连接写阻塞就让整条复用会话卡住。已有核心低于下限时安装必须升级，达到下限则不重复下载。
(
    get_latest_version() { LAST_VERSION_TAG=v1.14.4; return 0; }
    download_anytls() { echo dl >> "$tmp/anytls-core-dl"; }
    : > "$tmp/anytls-core-dl"
    SING_BOX_BIN="$tmp/old-sing-box"
    printf '#!/bin/sh\necho "sing-box version 1.12.9"\n' > "$SING_BOX_BIN"
    chmod +x "$SING_BOX_BIN"
    ensure_anytls_bin > "$tmp/anytls-core.out"
    [ "$(wc -l < "$tmp/anytls-core-dl" | tr -d ' ')" = 1 ]
    grep -q '会话卡死' "$tmp/anytls-core.out"
    : > "$tmp/anytls-core-dl"
    printf '#!/bin/sh\necho "sing-box version 1.12.10"\n' > "$SING_BOX_BIN"
    ensure_anytls_bin > /dev/null
    [ ! -s "$tmp/anytls-core-dl" ]
)

# 卸载只能删除 AnyTLS 产物，存在其他 sing-box 配置时必须保留目录与核心。
printf '{}' > "$ANYTLS_DIR/other.json"
SYSTEMD_SERVICE="$tmp/anytls.service"
OPENRC_SERVICE="$tmp/anytls-openrc"
AUTO_UPDATE_SCRIPT="$tmp/anytls-autoupdate.sh"
AUTO_UPDATE_LOG="$tmp/anytls-autoupdate.log"
MANAGED_SING_BOX=1
sleep() { :; }
service_stop() { :; }
service_disable() { :; }
close_ports() { :; }
printf 'y\n' | uninstall_anytls >/dev/null
[ -f "$ANYTLS_DIR/other.json" ]
[ -f "$SING_BOX_BIN" ]
[ -f "$SING_BOX_MANAGED_MARKER" ]
[ ! -e "$ANYTLS_CONFIG" ]
[ ! -e "$ANYTLS_META" ]
[ ! -e "$ANYTLS_CERT_DIR" ]

rm -f "$ANYTLS_DIR/other.json"
printf 'y\n' | uninstall_anytls >/dev/null
[ ! -e "$SING_BOX_BIN" ]
[ ! -e "$SING_BOX_MANAGED_MARKER" ]

printf '\177ELFtest' > "$tmp/server"
validate_elf "$tmp/server"
printf 'html' > "$tmp/bad"
! validate_elf "$tmp/bad"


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
ANYTLS_LIB_ONLY=1 . ./anytls.sh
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
ANYTLS_LIB_ONLY=1 . ./anytls.sh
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
ANYTLS_LIB_ONLY=1 . ./anytls.sh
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
ANYTLS_LIB_ONLY=1 . ./anytls.sh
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
ANYTLS_LIB_ONLY=1 . ./anytls.sh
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
ANYTLS_LIB_ONLY=1 . ./anytls.sh
IPV4_PROBE_URLS="https://probe-a.invalid https://probe-b.invalid"
curl() { return 1; }
! get_default_public_ipv4
)

# IPv6 探测同样支持多站点回退，且只接受合法 IPv6 字面量。
(
ANYTLS_LIB_ONLY=1 . ./anytls.sh
IPV6_PROBE_URLS="https://probe-a.invalid https://probe-b.invalid"
curl() { case " $* " in *' https://probe-b.invalid '*) printf 'fl=x\nip=2001:db8::9\n' ;; *) return 1 ;; esac; }
[ "$(get_default_public_ipv6)" = '2001:db8::9' ]
)
(
ANYTLS_LIB_ONLY=1 . ./anytls.sh
IPV6_PROBE_URLS="https://probe-a.invalid"
curl() { printf 'upstream error'; }
! get_default_public_ipv6
)

# ---------------------------------------------------------------------------
# 双 IP 入出分离（同网卡多公网 IPv4，源地址绑定且不被 ensure_outbound_bind 覆盖）
# ---------------------------------------------------------------------------
(
ANYTLS_LIB_ONLY=1 . ./anytls.sh
_d=$(mktemp -d)
trap 'rm -rf "$_d"' EXIT
ANYTLS_DIR="$_d/sb"; ANYTLS_CONFIG="$ANYTLS_DIR/anytls.json"; ANYTLS_META="$ANYTLS_DIR/meta"; ANYTLS_CERT_DIR="$ANYTLS_DIR/cert"
LISTEN_PORT=24443; EXT_PORT=24443; PASSWORD=DualIpPass1234; NAT_MODE=0; BIND_FAMILY=v4; BIND_INTERFACE=eth0
INGRESS_IP=198.51.100.30; EGRESS_IP=203.0.113.20; LISTEN_HOST=198.51.100.30; PUBLIC_IP=198.51.100.30; PUBLIC_IPV6=""
SERVER_NAME=www.amd.com; CERT_MODE=self_signed; CERT_PATH="$ANYTLS_CERT_DIR/cert.pem"; KEY_PATH="$ANYTLS_CERT_DIR/key.pem"; MANAGED_SING_BOX=1
write_config
grep -q '"listen": "198.51.100.30"' "$ANYTLS_CONFIG"
grep -q '"inet4_bind_address": "203.0.113.20"' "$ANYTLS_CONFIG"
( ! grep -q '"bind_interface"' "$ANYTLS_CONFIG" )
LISTEN_HOST=""; INGRESS_IP=""; EGRESS_IP=""; PUBLIC_IP=""
read_config
[ "$LISTEN_HOST" = "198.51.100.30" ]
[ "$INGRESS_IP" = "198.51.100.30" ]
[ "$EGRESS_IP" = "203.0.113.20" ]
[ "$PUBLIC_IP" = "198.51.100.30" ]
get_native_egress_interface() { printf 'eth0'; }
ensure_outbound_bind rewrite
grep -q '"inet4_bind_address": "203.0.113.20"' "$ANYTLS_CONFIG"
( ! grep -q '"bind_interface"' "$ANYTLS_CONFIG" )
)

# ---------------------------------------------------------------------------
# 服务端拦截 / 屏蔽策略：默认关闭不生成 route；开启后输出合法 sing-box 1.12+ 规则且缺失 .srs 时不误引用
# ---------------------------------------------------------------------------
(
ANYTLS_LIB_ONLY=1 . ./anytls.sh
_d=$(mktemp -d)
trap 'rm -rf "$_d"' EXIT
ANYTLS_DIR="$_d/sb"; ANYTLS_CONFIG="$ANYTLS_DIR/anytls.json"; ANYTLS_META="$ANYTLS_DIR/meta"; ANYTLS_CERT_DIR="$ANYTLS_DIR/cert"
BLOCK_POLICY_DIR="$_d/policy"; BLOCK_POLICY_FILE="$BLOCK_POLICY_DIR/block.env"; BLOCK_DOMAINS_FILE="$BLOCK_POLICY_DIR/block-domains.txt"
SING_BOX_RULES_DIR="$_d/rules"
mkdir -p "$BLOCK_POLICY_DIR" "$SING_BOX_RULES_DIR"
LISTEN_PORT=24443; EXT_PORT=24443; PASSWORD=BlockTest1234; NAT_MODE=0; BIND_FAMILY=v4; BIND_INTERFACE=eth0
INGRESS_IP=""; EGRESS_IP=""; LISTEN_HOST=0.0.0.0; PUBLIC_IP=203.0.113.20; PUBLIC_IPV6=""
SERVER_NAME=www.amd.com; CERT_MODE=self_signed; CERT_PATH="$ANYTLS_CERT_DIR/cert.pem"; KEY_PATH="$ANYTLS_CERT_DIR/key.pem"; MANAGED_SING_BOX=1

# 1. 默认未配置策略文件：不输出 route / rule_set
write_config
( ! grep -q '"route"' "$ANYTLS_CONFIG" )

# 2. 开启 CN/ADS 但磁盘无 .srs 文件：不得引用不存在的 .srs，仅生效 BT/PRIVATE/自定义域名
printf 'BLOCK_CN=1\nBLOCK_BT=1\nBLOCK_PRIVATE=1\nBLOCK_ADS=1\n' > "$BLOCK_POLICY_FILE"
printf 'baidu.com\n# 注释\nEXAMPLE.ORG\ninvalid_no_dot\n' > "$BLOCK_DOMAINS_FILE"
write_config
grep -q '"protocol": \["bittorrent"\]' "$ANYTLS_CONFIG"
grep -q '"ip_is_private": true' "$ANYTLS_CONFIG"
grep -q '"domain_suffix": \["baidu.com", "example.org"\]' "$ANYTLS_CONFIG"
( ! grep -q '"rule_set"' "$ANYTLS_CONFIG" )

# 3. 规则 .srs 就绪后：输出完整 local binary rule_set 与 sniff/resolve/reject，且白名单优先于屏蔽规则放行
ALLOW_DOMAINS_FILE="$BLOCK_POLICY_DIR/allow-domains.txt"
printf '1vps.top\n' > "$ALLOW_DOMAINS_FILE"
printf 'dummy' > "$SING_BOX_RULES_DIR/geosite-cn.srs"
printf 'dummy' > "$SING_BOX_RULES_DIR/geoip-cn.srs"
printf 'dummy' > "$SING_BOX_RULES_DIR/geosite-category-ads-all.srs"
write_config
grep -q '"action": "sniff"' "$ANYTLS_CONFIG"
grep -q '"domain_suffix": \["1vps.top"\], "action": "route", "outbound": "direct"' "$ANYTLS_CONFIG"
grep -q '"rule_set": \["geosite-cn"\]' "$ANYTLS_CONFIG"
grep -q '"rule_set": \["geoip-cn"\]' "$ANYTLS_CONFIG"
grep -q '"rule_set": \["geosite-category-ads-all"\]' "$ANYTLS_CONFIG"
grep -q '"type": "local", "format": "binary"' "$ANYTLS_CONFIG"
grep -q '"action": "resolve", "server": "local"' "$ANYTLS_CONFIG"
_ln_priv=$(grep -n '"ip_is_private": true' "$ANYTLS_CONFIG" | head -1 | cut -d: -f1)
_ln_allow=$(grep -n '"domain_suffix": \["1vps.top"\]' "$ANYTLS_CONFIG" | head -1 | cut -d: -f1)
_ln_block=$(grep -n '"domain_suffix": \["baidu.com"' "$ANYTLS_CONFIG" | head -1 | cut -d: -f1)
_ln_cn=$(grep -n '"rule_set": \["geosite-cn"\]' "$ANYTLS_CONFIG" | head -1 | cut -d: -f1)
[ "$_ln_priv" -lt "$_ln_allow" ]
[ "$_ln_allow" -lt "$_ln_block" ]
[ "$_ln_allow" -lt "$_ln_cn" ]
if python3 -c 'import json' >/dev/null 2>&1; then
    python3 -m json.tool "$ANYTLS_CONFIG" >/dev/null
fi
)

echo "AnyTLS behavior validation passed."
