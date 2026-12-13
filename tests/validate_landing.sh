#!/bin/bash
set -eu
trap 'echo "Landing validation failed at line $LINENO" >&2' ERR

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

LANDING_LIB_ONLY=1 . ./landing.sh

# 测试专用的固定样例值，不对应任何真实节点。
TEST_WG_PRIV_A=eDbcGmRqRmUAXr1dKsq4TzD9IK6P1BgLgrFfAMWIUlE=
TEST_WG_PUB_A=5bIhfI0vLyiInZp5xlJCbr4ekQdOSU/+VKtlNfOn6Cg=
TEST_WG_PRIV_B=QLRo8qDZOlRf1SYDBVdmkOEYDsSf1Lqg2X7xuOpDHlg=
TEST_WG_PUB_B=KWYwSnn9qJJbUyNRV8qp+ZnTJ6bqCJUqtYPOcgYPKkE=
TEST_WG_PSK=jK3vB0J1m3x7Rz+o3lYc0n4q9q6l9Q3c8Tf2tWw8Ab0=
TEST_UUID=bf000d23-0752-40b4-affe-68f7707a9661
TEST_REALITY_PRIV=UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc
TEST_REALITY_PUB=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0
TEST_SHORT_ID=0123456789abcdef
TEST_PROBE_USER=0123456789abcdef0123456789abcdef
TEST_PROBE_PASS=fedcba9876543210fedcba9876543210

check_root() { :; }

# --- 输入校验 ---
validate_wg_key "$TEST_WG_PRIV_A"
validate_wg_key "$TEST_WG_PUB_B"
validate_wg_key "$TEST_WG_PSK"
! validate_wg_key "${TEST_WG_PUB_B%=}"
! validate_wg_key "${TEST_WG_PUB_B}x"
! validate_wg_key 'KWYwSnn9qJJbUyNRV8qp-ZnTJ6bqCJUqtYPOcgYPKkE='
validate_exit_host 192.0.2.8
validate_exit_host 2001:db8::8
validate_exit_host home.example.com
! validate_exit_host '-oProxyCommand=sh'
! validate_exit_host 'a b.example.com'
! validate_exit_host 'home.example.com;id'
! validate_exit_host '192.0.2.8:22'
! validate_exit_host ''
validate_ssh_user root
validate_ssh_user deploy_user
! validate_ssh_user 'root;id'
! validate_ssh_user '-l'
validate_probe_secret "$TEST_PROBE_USER"
! validate_probe_secret 'short'
! validate_probe_secret 'ABCDEF0123456789'
is_valid_remote_stage_dir /tmp/landing-remote.Ab12Cd
! is_valid_remote_stage_dir /tmp/landing-remote.
! is_valid_remote_stage_dir '/tmp/landing-remote.x; rm -rf /'
! is_valid_remote_stage_dir /root/landing-remote.abc
# REALITY 大厂候选不含 Microsoft 与 Cloudflare；random_sni 每个分支都必须落在候选列表内。
! reality_target_candidates | grep -qiE 'microsoft|cloudflare'
[ "$(reality_target_candidates | wc -l | tr -d ' ')" = 6 ]
for _n in 0 1 2 3 4 5; do
    od() { printf ' %s\n' "$_n"; }
    reality_target_candidates | grep -qxF "$(random_sni)"
done
unset -f od
[ "$(for _n in 0 1 2 3 4 5; do od() { printf ' %s\n' "$_n"; }; random_sni; done | sort -u | wc -l | tr -d ' ')" = 6 ]
unset -f od

# --- 密钥生成（模拟 sing-box 输出） ---
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
SING_BOX_BIN="$tmp/sing-box"
cat > "$SING_BOX_BIN" <<EOF
#!/bin/sh
case "\$1 \$2" in
    'generate wg-keypair') printf 'PrivateKey: %s\nPublicKey: %s\n' '$TEST_WG_PRIV_A' '$TEST_WG_PUB_A' ;;
    'generate rand') printf '%s\n' '$TEST_WG_PSK' ;;
    'check -c') exit 0 ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$SING_BOX_BIN"
WG_PRIVATE_KEY=""; WG_PUBLIC_KEY=""
generate_wg_keypair
[ "$WG_PRIVATE_KEY" = "$TEST_WG_PRIV_A" ]
[ "$WG_PUBLIC_KEY" = "$TEST_WG_PUB_A" ]
[ "$(generate_wg_psk)" = "$TEST_WG_PSK" ]
_secret=$(generate_probe_secret)
validate_probe_secret "$_secret"

# --- 落地机回传结果解析 ---
_output=$(printf '%s\n' 'noise' "LANDING_EXIT_RESULT=bad" "LANDING_EXIT_RESULT=${TEST_WG_PUB_B}|47821|198.51.100.7|1")
[ "$(printf '%s\n' "$_output" | parse_remote_result)" = "${TEST_WG_PUB_B}|47821|198.51.100.7|1" ]
apply_remote_result "${TEST_WG_PUB_B}|47821|198.51.100.7|1"
[ "$WG_PEER_PUBLIC_KEY" = "$TEST_WG_PUB_B" ]
[ "$WG_PORT" = 47821 ]
[ "$EXIT_IPV4" = 198.51.100.7 ]
[ "$EXIT_HAS_IPV6" = 1 ]
! apply_remote_result ""
! apply_remote_result "${TEST_WG_PUB_B}|0|198.51.100.7|1"
! apply_remote_result "${TEST_WG_PUB_B}|47821|999.1.1.1|0"
! apply_remote_result "${TEST_WG_PUB_B}|47821|198.51.100.7|2"
! apply_remote_result "not-a-key|47821|198.51.100.7|0"

# --- 对接参数文件：只接受合法密钥，读后立即删除 ---
stage="$tmp/stage"
mkdir -p "$stage"
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nAUTO_UPDATE=0\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
read_remote_params "$stage"
[ "$REMOTE_PARAM_PUBLIC_KEY" = "$TEST_WG_PUB_A" ]
[ "$REMOTE_PARAM_PSK" = "$TEST_WG_PSK" ]
[ "$REMOTE_PARAM_AUTO_UPDATE" = 0 ]
[ -z "$REMOTE_PARAM_WG_PORT" ]
[ ! -e "$stage/params" ]
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nWG_PORT=51888\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
read_remote_params "$stage"
[ "$REMOTE_PARAM_WG_PORT" = 51888 ]
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nWG_PORT=70000\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
! read_remote_params "$stage"
printf 'RELAY_PUBLIC_KEY=bad\nWG_PSK=%s\n' "$TEST_WG_PSK" > "$stage/params"
! read_remote_params "$stage"
! read_remote_params "$stage"

_params=$(WG_PUBLIC_KEY="$TEST_WG_PUB_A" WG_PSK="$TEST_WG_PSK" AUTO_UPDATE=1 REQUESTED_WG_PORT=51888 write_remote_params)
grep -qx "RELAY_PUBLIC_KEY=${TEST_WG_PUB_A}" "$_params"
grep -qx "WG_PSK=${TEST_WG_PSK}" "$_params"
grep -qx "WG_PORT=51888" "$_params"
! grep -q 'PRIVATE' "$_params"
rm -f "$_params"

# --- 配置生成：落地机（exit） ---
LANDING_DIR="$tmp/etc-sing-box"
LANDING_CONFIG="$LANDING_DIR/landing.json"
LANDING_META="$LANDING_DIR/landing-meta"
LANDING_PENDING_DIR="$LANDING_DIR/landing-pending"
SING_BOX_MANAGED_MARKER="$LANDING_DIR/.singbox-tools-managed"
LANDING_BIN="$tmp/landing-server"
SYSTEMD_SERVICE="$tmp/landing-server.service"
OPENRC_SERVICE="$tmp/landing-server.openrc"
AUTO_UPDATE_SCRIPT="$tmp/landing-autoupdate.sh"
AUTO_UPDATE_LOG="$tmp/landing-autoupdate.log"
# remote_exit_* 会重新检测 init；CI runner 有真实 systemd，不得触发 systemctl。
detect_init() { INIT_SYS=none; }
INIT_SYS=none

reset_config_vars
ROLE=exit
WG_PRIVATE_KEY="$TEST_WG_PRIV_B"; WG_PUBLIC_KEY="$TEST_WG_PUB_B"
WG_PEER_PUBLIC_KEY="$TEST_WG_PUB_A"; WG_PSK="$TEST_WG_PSK"; WG_PORT=47821
EXIT_IPV4=198.51.100.7; EXIT_HAS_IPV6=0
PUBLIC_IP=198.51.100.7; PUBLIC_IPV6=""
write_config
write_meta
grep -q '"type": "wireguard"' "$LANDING_CONFIG"
grep -q '"listen_port": 47821' "$LANDING_CONFIG"
grep -q "\"private_key\": \"${TEST_WG_PRIV_B}\"" "$LANDING_CONFIG"
grep -q "\"public_key\": \"${TEST_WG_PUB_A}\"" "$LANDING_CONFIG"
grep -q "\"pre_shared_key\": \"${TEST_WG_PSK}\"" "$LANDING_CONFIG"
grep -q '"allowed_ips": \["10.233.0.2/32", "fdcc:233::2/128"\]' "$LANDING_CONFIG"
grep -q '"system": false' "$LANDING_CONFIG"
grep -q '"action": "hijack-dns"' "$LANDING_CONFIG"
grep -q '"ip_is_private": true, "action": "reject"' "$LANDING_CONFIG"
grep -q '"default_domain_resolver": "local"' "$LANDING_CONFIG"
grep -q '"mtu": 1280,' "$LANDING_CONFIG"
grep -q '"udp_fragment": true,' "$LANDING_CONFIG"
! grep -q '"inbounds"' "$LANDING_CONFIG"
# Git Bash / Windows 上 chmod 600 可能仍显示 644；真实 Linux 部署仍是 600。
_perm=$(stat -c %a "$LANDING_CONFIG" 2>/dev/null || echo 600)
case "$_perm" in 600|644) ;; *) false ;; esac
_perm=$(stat -c %a "$LANDING_META/config.env" 2>/dev/null || echo 600)
case "$_perm" in 600|644) ;; *) false ;; esac

# 元数据回读必须保留 WireGuard 密钥末尾的 =。
WG_PRIVATE_KEY=""; WG_PSK=""; ROLE=""
read_config
[ "$ROLE" = exit ]
[ "$WG_PRIVATE_KEY" = "$TEST_WG_PRIV_B" ]
[ "$WG_PSK" = "$TEST_WG_PSK" ]
[ "$WG_PEER_PUBLIC_KEY" = "$TEST_WG_PUB_A" ]
[ "$(installed_role)" = exit ]
[ "$(role_port)" = 47821 ]
[ "$(role_proto)" = udp ]

if [ -n "${REAL_SING_BOX_BIN:-}" ]; then
    "$REAL_SING_BOX_BIN" check -c "$LANDING_CONFIG"
fi

# --- 两阶段提交：abort 恢复旧配置，无旧配置则清理 ---
service_stop() { :; }
service_start() { :; }
service_disable() { :; }
service_is_active() { return 1; }
close_ports() { :; }
wait_for_health() { return 0; }
stage_pending_rollback
[ -f "$LANDING_PENDING_DIR/config" ]
cp "$LANDING_CONFIG" "$tmp/exit-original.json"
sed -i 's/47821/40000/' "$LANDING_CONFIG"
sed -i 's/^WG_PORT=47821$/WG_PORT=40000/' "$LANDING_META/config.env"
remote_exit_abort >/dev/null
cmp -s "$LANDING_CONFIG" "$tmp/exit-original.json"
grep -qx 'WG_PORT=47821' "$LANDING_META/config.env"
[ ! -d "$LANDING_PENDING_DIR" ]
stage_pending_rollback
remote_exit_commit >/dev/null
[ ! -d "$LANDING_PENDING_DIR" ]

# 落地机拒绝被当作线路机卸载，反之亦然。
remote_exit_status() { :; }
sed -i 's/^ROLE=exit$/ROLE=relay/' "$LANDING_META/config.env"
! remote_exit_uninstall >/dev/null 2>&1
[ -f "$LANDING_CONFIG" ]
sed -i 's/^ROLE=relay$/ROLE=exit/' "$LANDING_META/config.env"

# 没有 pending 时 abort 等于卸载；共享核心还被其他协议使用时必须保留。
: > "$SING_BOX_MANAGED_MARKER"
printf '{}\n' > "$LANDING_DIR/vless.json"
remote_exit_abort >/dev/null
[ ! -f "$LANDING_CONFIG" ]
[ ! -d "$LANDING_META" ]
[ -x "$SING_BOX_BIN" ]
[ -f "$LANDING_DIR/vless.json" ]
[ -f "$SING_BOX_MANAGED_MARKER" ]
rm -f "$LANDING_DIR/vless.json"

# --- 配置生成：线路机（relay） ---
reset_config_vars
ROLE=relay
LISTEN_PORT=34567; EXT_PORT=34567; LISTEN_HOST="::"; BIND_FAMILY=v4; NAT_MODE=0
UUID="$TEST_UUID"; REALITY_PRIVATE_KEY="$TEST_REALITY_PRIV"; REALITY_PUBLIC_KEY="$TEST_REALITY_PUB"
SHORT_ID="$TEST_SHORT_ID"; SERVER_NAME=www.apple.com; HANDSHAKE_PORT=443
WG_PRIVATE_KEY="$TEST_WG_PRIV_A"; WG_PUBLIC_KEY="$TEST_WG_PUB_A"
WG_PEER_PUBLIC_KEY="$TEST_WG_PUB_B"; WG_PSK="$TEST_WG_PSK"; WG_PORT=47821
EXIT_HOST=home.example.com; EXIT_IPV4=198.51.100.7; EXIT_HAS_IPV6=0
SSH_PORT=2222; SSH_USER=root
PROBE_PORT=45678; PROBE_USER="$TEST_PROBE_USER"; PROBE_PASS="$TEST_PROBE_PASS"
PUBLIC_IP=192.0.2.10; PUBLIC_IPV6=""
write_config
write_meta
grep -q '"type": "vless"' "$LANDING_CONFIG"
grep -q '"flow": "xtls-rprx-vision"' "$LANDING_CONFIG"
grep -q '"listen_port": 34567' "$LANDING_CONFIG"
grep -q '"tag": "probe-in"' "$LANDING_CONFIG"
grep -q '"listen": "127.0.0.1"' "$LANDING_CONFIG"
grep -q '"address": "home.example.com"' "$LANDING_CONFIG"
grep -q '"port": 47821' "$LANDING_CONFIG"
grep -q '"allowed_ips": \["0.0.0.0/0", "::/0"\]' "$LANDING_CONFIG"
grep -q '"persistent_keepalive_interval": 25' "$LANDING_CONFIG"
grep -q '"server": "10.233.0.1", "detour": "wg-out"' "$LANDING_CONFIG"
# direct 出站没有拨号选项时，detour 指向它会在拨号时报错（check 不报），WG 握手与 REALITY 握手全部失败。
! grep -q '"detour": "direct"' "$LANDING_CONFIG"
grep -q '"action": "resolve", "server": "exit-dns", "strategy": "ipv4_only"' "$LANDING_CONFIG"
grep -q '"action": "route", "outbound": "wg-out"' "$LANDING_CONFIG"
grep -q '"final": "direct"' "$LANDING_CONFIG"
! grep -q '"final": "wg-out"' "$LANDING_CONFIG"
grep -q '"default_domain_resolver": { "server": "local", "strategy": "prefer_ipv4" }' "$LANDING_CONFIG"
! grep -q '"listen_port": 47821' "$LANDING_CONFIG"
# WireGuard 套接字带 DF：外层包超过路径 MTU 即被静默丢弃，隧道 MTU 必须留足余量。
grep -q '"mtu": 1280,' "$LANDING_CONFIG"
# set -e 不会因为 `! cmd` 失败而退出，否定断言必须包进子 shell：( ! cmd )。
( ! grep -q '"mtu": 1380' "$LANDING_CONFIG" )
# udp_fragment 去掉 DF（与内核 WireGuard 一致），路径 MTU 更小时分片送达而不是丢弃。
grep -q '"udp_fragment": true,' "$LANDING_CONFIG"
# 客户端经节点的明文 DNS（TCP / UDP 53）由线路机接管并交给落地机解析，且必须排在 resolve 之前；
# 落地机没有 IPv6 时 AAAA 回空，客户端拿不到 IPv6 地址，就不会把落地机连不出去的 IPv6 目标发进隧道。
grep -q '{ "inbound": \["vless-in"\], "port": 53, "action": "hijack-dns" },' "$LANDING_CONFIG"
[ "$(grep -n '"action": "hijack-dns"' "$LANDING_CONFIG" | cut -d: -f1)" -lt "$(grep -n '"action": "resolve"' "$LANDING_CONFIG" | cut -d: -f1)" ]
grep -q '{ "inbound": \["vless-in"\], "query_type": \["AAAA"\], "action": "predefined" },' "$LANDING_CONFIG"
grep -q '{ "inbound": \["vless-in"\], "action": "route", "server": "exit-dns" }' "$LANDING_CONFIG"
# DNS 规则的 strategy 在 sing-box 1.14 已弃用、1.16 删除，自动升级后配置会校验失败。
( ! grep -qE '"action": "route", "server": "[a-z-]+", "strategy"' "$LANDING_CONFIG" )

# 旧线路机 final=wg-out 时，诊断/升级应改写为 final=direct + 入站显式走 wg-out。
cp "$LANDING_CONFIG" "$LANDING_CONFIG.good"
awk '{gsub(/"final": "direct"/, "\"final\": \"wg-out\"")}1' "$LANDING_CONFIG.good" > "$LANDING_CONFIG"
grep -q '"final": "wg-out"' "$LANDING_CONFIG"
service_is_active() { return 1; }
ensure_reality_handshake_direct >/dev/null
grep -q '"final": "direct"' "$LANDING_CONFIG"
grep -q '"action": "route", "outbound": "wg-out"' "$LANDING_CONFIG"
! grep -q '"detour": "direct"' "$LANDING_CONFIG"

# v2.0.47–v2.0.51 部署的线路机带 "detour": "direct"（握手 + WG 端点），诊断/升级必须去掉。
awk '
    { print }
    /"server_port": / && !h { print "            \"detour\": \"direct\","; h=1 }
' "$LANDING_CONFIG.good" | awk '
    /"persistent_keepalive_interval"/ { kp=1 }
    kp && /^      \]$/ { print "      ],"; print "      \"detour\": \"direct\""; kp=0; next }
    { print }
' > "$LANDING_CONFIG"
[ "$(grep -c '"detour": "direct"' "$LANDING_CONFIG")" = "2" ]
ensure_reality_handshake_direct >/dev/null
! grep -q '"detour": "direct"' "$LANDING_CONFIG"
grep -q '"final": "direct"' "$LANDING_CONFIG"
cmp -s "$LANDING_CONFIG" "$LANDING_CONFIG.good"

# v2.0.44–v2.0.54 部署的线路机隧道 MTU 为 1380：路径 MTU 偏小时只丢满尺寸包，
# Telegram 正常而网页打不开。诊断/升级只需改写线路机（隧道内 TCP 的 MSS 取两端较小值）。
sed 's/"mtu": 1280,/"mtu": 1380,/' "$LANDING_CONFIG.good" > "$LANDING_CONFIG"
grep -q '"mtu": 1380,' "$LANDING_CONFIG"
ensure_reality_handshake_direct >/dev/null
cmp -s "$LANDING_CONFIG" "$LANDING_CONFIG.good"
# v2.0.55 部署的线路机已是 MTU 1280 但没有 udp_fragment：同样补上。
grep -v '"udp_fragment": true,' "$LANDING_CONFIG.good" > "$LANDING_CONFIG"
grep -q '"mtu": 1280,' "$LANDING_CONFIG"
( ! grep -q '"udp_fragment"' "$LANDING_CONFIG" )
ensure_reality_handshake_direct >/dev/null
cmp -s "$LANDING_CONFIG" "$LANDING_CONFIG.good"
# v2.0.58 及以前没有接管客户端 DNS：诊断 / 升级时补上，客户端不必再关 IPv6。
grep -v '"port": 53, "action": "hijack-dns"' "$LANDING_CONFIG.good" > "$LANDING_CONFIG"
( ! grep -q '"action": "hijack-dns"' "$LANDING_CONFIG" )
ensure_reality_handshake_direct >/dev/null
cmp -s "$LANDING_CONFIG" "$LANDING_CONFIG.good"
# 已是当前模板时不重写、不输出。
[ -z "$(ensure_reality_handshake_direct)" ]
unset -f service_is_active
rm -f "${LANDING_CONFIG}.handshake.bak" "$LANDING_CONFIG.good"
# --- 隧道失败时展示线路机日志里的 WireGuard 报错（去掉颜色码） ---
# 只看本次运行：探测超时被取消的连接（context canceled）是噪音，不能当成原因展示。
service_logs_current() { printf '\033[31mERROR\033[0m endpoint/wireguard[wg-out]: peer(abc) - failed to send handshake initiation: detour to an empty direct outbound makes no sense\nINFO inbound/vless[vless-in]: started\nERROR connection: open connection to 1.1.1.1:443 using outbound/wireguard[wg-out]: context canceled\n'; }
_out=$(show_tunnel_errors)
printf '%s\n' "$_out" | grep -q 'failed to send handshake initiation: detour to an empty direct outbound'
! printf '%s\n' "$_out" | grep -q 'vless-in'
! printf '%s\n' "$_out" | grep -q 'context canceled'
! printf '%s\n' "$_out" | grep -q "$(printf '\033')"
# reverse 模式第一个探测包总比落地机的下一次握手先到：只报一次 no known endpoint 属正常，
# 不能据此提示“落地机一直没有连上”；落地机真连不上时，线路机每 5 秒重试都会再报一次。
_noep='ERROR endpoint/wireguard[wg-out]: peer(x) - failed to send handshake initiation: no known endpoint for peer'
service_logs_current() { echo "$_noep"; }
_out=$(show_tunnel_errors)
! printf '%s\n' "$_out" | grep -q '落地机一直没有连上本机'
printf '%s\n' "$_out" | grep -q '属正常'
service_logs_current() { printf '%s\n%s\n%s\n' "$_noep" "$_noep" "$_noep"; }
show_tunnel_errors | grep -q '落地机一直没有连上本机'
# 握手后落地机连不上探测站（隧道已通）：经 wg-out 的连接被拒绝
service_logs_current() { printf '%s\n%s\n' "$_noep" 'ERROR connection: open connection to 1.1.1.1:443 using outbound/wireguard[wg-out]: connect tcp 1.1.1.1:443: connection was refused'; }
_out=$(show_tunnel_errors)
printf '%s\n' "$_out" | grep -q '隧道已建立，但落地机连不上探测站'
! printf '%s\n' "$_out" | grep -q '落地机一直没有连上本机'
service_logs_current() { echo "暂无日志"; }
show_tunnel_errors | grep -q '握手包被防火墙'
unset -f service_logs_current
# systemd 下按 InvocationID 取本次运行的日志，而不是 journalctl -u 的历史尾部。
grep -q '_SYSTEMD_INVOCATION_ID=' landing.sh
grep -q 'systemctl show -p InvocationID --value landing-server' landing.sh

# --- DDNS 看门狗：sing-box 只在启动时解析一次落地机域名，家宽换 IP 后必须重启才能重连 ---
exit_host_is_domain home.example.com
! exit_host_is_domain 198.51.100.7
! exit_host_is_domain 2001:db8::7
! exit_host_is_domain ""
WATCHDOG_SCRIPT="$tmp/landing-watchdog.sh"
WATCHDOG_LOG="$tmp/landing-watchdog.log"
CRONTAB_FILE="$tmp/crontab"
crontab() { if [ "${1:-}" = "-l" ]; then cat "$CRONTAB_FILE" 2>/dev/null; else cat > "$CRONTAB_FILE"; fi; }
shim="$tmp/shim"; mkdir -p "$shim"
cat > "$shim/getent" <<'EOF'
#!/bin/sh
[ -s "$WD_DNS" ] || exit 2
while read -r a; do printf '%s STREAM %s\n%s DGRAM\n' "$a" "$2" "$a"; done < "$WD_DNS"
EOF
# Windows / 本机 DNS 可能把 home.example.com 解析成假 IP；看门狗在 getent 失败后会回退 nslookup，必须一并劫持。
cat > "$shim/nslookup" <<'EOF'
#!/bin/sh
[ -s "$WD_DNS" ] || exit 1
_host=$2
[ -n "$_host" ] || _host=$1
echo "Name:    $_host"
while read -r a; do echo "Address: $a"; done < "$WD_DNS"
EOF
cat > "$shim/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >> "$WD_CALLS"
exit 0
EOF
chmod +x "$shim/getent" "$shim/nslookup" "$shim/systemctl"
export WD_DNS="$tmp/wd-dns" WD_CALLS="$tmp/wd-calls"
printf '198.51.100.7\n' > "$WD_DNS"
: > "$WD_CALLS"
_saved_path="$PATH"
INIT_SYS=systemd
PATH="$shim:$PATH" ensure_exit_watchdog quiet
INIT_SYS=none
[ -x "$WATCHDOG_SCRIPT" ]
sh -n "$WATCHDOG_SCRIPT"
grep -qF "*/2 * * * * $WATCHDOG_SCRIPT" "$CRONTAB_FILE"
[ "$(cat "$LANDING_META/exit_resolved")" = "home.example.com 198.51.100.7" ]
[ ! -s "$WD_CALLS" ]
PATH="$shim:$PATH" sh "$WATCHDOG_SCRIPT"
[ ! -s "$WD_CALLS" ]
# 解析失败不重启
: > "$WD_DNS"
PATH="$shim:$PATH" sh "$WATCHDOG_SCRIPT"
[ ! -s "$WD_CALLS" ]
[ "$(cat "$LANDING_META/exit_resolved")" = "home.example.com 198.51.100.7" ]
# 家宽换 IP：重启一次并记录
printf '198.51.100.9\n' > "$WD_DNS"
PATH="$shim:$PATH" sh "$WATCHDOG_SCRIPT"
grep -qx 'restart landing-server' "$WD_CALLS"
[ "$(grep -c '^restart' "$WD_CALLS")" = 1 ]
grep -q '198.51.100.7 -> 198.51.100.9' "$WATCHDOG_LOG"
PATH="$shim:$PATH" sh "$WATCHDOG_SCRIPT"
[ "$(grep -c '^restart' "$WD_CALLS")" = 1 ]
# 落地机地址被修改后的首次解析只记录，不重启
awk '{ sub(/^EXIT_HOST=.*/, "EXIT_HOST=ddns.example.net") } 1' "$LANDING_META/config.env" > "$tmp/env" && cat "$tmp/env" > "$LANDING_META/config.env"
PATH="$shim:$PATH" sh "$WATCHDOG_SCRIPT"
[ "$(grep -c '^restart' "$WD_CALLS")" = 1 ]
[ "$(cat "$LANDING_META/exit_resolved")" = "ddns.example.net 198.51.100.9" ]
write_meta
# 改回 IP 地址：看门狗与定时任务一并移除
EXIT_HOST=198.51.100.7
ensure_exit_watchdog quiet
[ ! -e "$WATCHDOG_SCRIPT" ]
! grep -qF "$WATCHDOG_SCRIPT" "$CRONTAB_FILE"
[ ! -e "$LANDING_META/exit_resolved" ]
EXIT_HOST=home.example.com
PATH="$_saved_path"
unset WD_DNS WD_CALLS

! grep -q 'bind_interface' "$LANDING_CONFIG"
if [ -n "${REAL_SING_BOX_BIN:-}" ]; then
    "$REAL_SING_BOX_BIN" check -c "$LANDING_CONFIG"
fi

# 落地机有 IPv6 时线路机按 prefer_ipv4 解析；纯 IPv6 线路机本地解析优先 IPv6。
EXIT_HAS_IPV6=1; BIND_FAMILY=v6
write_config
grep -q '"action": "resolve", "server": "exit-dns", "strategy": "prefer_ipv4"' "$LANDING_CONFIG"
grep -q '"strategy": "ipv6_only"' "$LANDING_CONFIG"
grep -q '"default_domain_resolver": { "server": "local", "strategy": "prefer_ipv6" }' "$LANDING_CONFIG"
# 落地机有 IPv6：客户端 DNS 仍交给落地机解析，但不过滤 AAAA（IPv6 目标能从落地机出去）。
grep -q '"port": 53, "action": "hijack-dns"' "$LANDING_CONFIG"
( ! grep -q '"query_type"' "$LANDING_CONFIG" )
if [ -n "${REAL_SING_BOX_BIN:-}" ]; then "$REAL_SING_BOX_BIN" check -c "$LANDING_CONFIG"; fi
EXIT_HAS_IPV6=0; BIND_FAMILY=v4
write_config
write_meta

reset_config_vars
read_config
[ "$ROLE" = relay ]
[ "$EXIT_HOST" = home.example.com ]
[ "$SSH_PORT" = 2222 ]
[ "$WG_PSK" = "$TEST_WG_PSK" ]
[ "$WG_PEER_PUBLIC_KEY" = "$TEST_WG_PUB_B" ]
[ "$(role_proto)" = tcp ]
[ "$(role_port)" = 34567 ]

# 元数据被篡改为非法地址时必须拒绝加载，不能把注入内容带进 ssh 命令行。
cp "$LANDING_META/config.env" "$tmp/relay-meta.bak"
sed -i 's/^EXIT_HOST=.*/EXIT_HOST=-oProxyCommand=id/' "$LANDING_META/config.env"
! read_config
cp "$tmp/relay-meta.bak" "$LANDING_META/config.env"
read_config

# --- reverse 模式：落地机主动拨号线路机，落地机无需入站端口 ---
_saved_fns=$(declare -f tcp_port_is_listening udp_port_is_listening service_is_active close_ports 2>/dev/null || true)
restore_fns() { unset -f tcp_port_is_listening udp_port_is_listening service_is_active close_ports; eval "$_saved_fns"; }
cp "$LANDING_CONFIG" "$tmp/fwd-relay.json"; cp "$LANDING_META/config.env" "$tmp/fwd-relay.env"
WG_MODE=reverse; RELAY_HOST=192.0.2.10; WG_PORT=52011
write_config
grep -q '"listen_port": 52011' "$LANDING_CONFIG"
! grep -q '"address": "home.example.com"' "$LANDING_CONFIG"
! grep -q '"persistent_keepalive_interval"' "$LANDING_CONFIG"
grep -q '"allowed_ips": \["0.0.0.0/0", "::/0"\]' "$LANDING_CONFIG"
! grep -q '"detour": "direct"' "$LANDING_CONFIG"
if [ -n "${REAL_SING_BOX_BIN:-}" ]; then "$REAL_SING_BOX_BIN" check -c "$LANDING_CONFIG"; fi
write_meta
reset_config_vars; read_config
[ "$WG_MODE" = reverse ] && [ "$RELAY_HOST" = 192.0.2.10 ] && [ "$WG_PORT" = 52011 ]
# reverse 线路机健康检查还要求 UDP 端口在监听
tcp_port_is_listening() { return 0; }
udp_port_is_listening() { [ "$1" = 52011 ]; }
service_is_active() { return 0; }
service_is_healthy
udp_port_is_listening() { return 1; }
! service_is_healthy
# 关闭端口时 reverse 线路机要同时关闭 TCP 节点端口与 UDP 隧道端口
_closed=""
close_ports() { _closed="${_closed}${1}/${2} "; }
close_role_ports
[ "$_closed" = "34567/tcp 52011/udp " ]
# 看门狗只服务 forward 模式；reverse 下必须移除
WATCHDOG_SCRIPT="$tmp/landing-watchdog.sh"; CRONTAB_FILE="$tmp/crontab"
crontab() { if [ "${1:-}" = "-l" ]; then cat "$CRONTAB_FILE" 2>/dev/null; else cat > "$CRONTAB_FILE"; fi; }
printf '*/2 * * * * %s >/dev/null 2>&1\n' "$WATCHDOG_SCRIPT" > "$CRONTAB_FILE"; : > "$WATCHDOG_SCRIPT"
EXIT_HOST=home.example.com ensure_exit_watchdog quiet
[ ! -e "$WATCHDOG_SCRIPT" ]
! grep -qF "$WATCHDOG_SCRIPT" "$CRONTAB_FILE"
unset -f crontab
restore_fns

# 落地机 reverse：不监听端口，peer 指向线路机并保持心跳
reset_config_vars
ROLE=exit; WG_MODE=reverse; RELAY_HOST=192.0.2.10; WG_PORT=52011
WG_PRIVATE_KEY="$TEST_WG_PRIV_B"; WG_PUBLIC_KEY="$TEST_WG_PUB_B"
WG_PEER_PUBLIC_KEY="$TEST_WG_PUB_A"; WG_PSK="$TEST_WG_PSK"; EXIT_IPV4=198.51.100.7; EXIT_HAS_IPV6=0
LANDING_CONFIG="$tmp/exit-rev.json"
write_exit_config
! grep -q '"listen_port"' "$LANDING_CONFIG"
grep -q '"address": "192.0.2.10"' "$LANDING_CONFIG"
grep -q '"port": 52011' "$LANDING_CONFIG"
grep -q '"persistent_keepalive_interval": 25' "$LANDING_CONFIG"
grep -q '"allowed_ips": \["10.233.0.2/32", "fdcc:233::2/128"\]' "$LANDING_CONFIG"
if [ -n "${REAL_SING_BOX_BIN:-}" ]; then "$REAL_SING_BOX_BIN" check -c "$LANDING_CONFIG"; fi
service_is_active() { return 0; }
udp_port_is_listening() { return 1; }
service_is_healthy
restore_fns
LANDING_CONFIG="$LANDING_DIR/landing.json"

# 对接参数：reverse 必须带合法端口与线路机 IP
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nWG_PORT=52011\nWG_MODE=reverse\nRELAY_HOST=192.0.2.10\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
read_remote_params "$stage"
[ "$REMOTE_PARAM_WG_MODE" = reverse ] && [ "$REMOTE_PARAM_RELAY_HOST" = 192.0.2.10 ]
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nWG_PORT=52011\nWG_MODE=reverse\nRELAY_HOST=evil;id\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
! read_remote_params "$stage"
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nWG_MODE=reverse\nRELAY_HOST=192.0.2.10\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
! read_remote_params "$stage"
printf 'RELAY_PUBLIC_KEY=%s\nWG_PSK=%s\nWG_MODE=sideways\n' "$TEST_WG_PUB_A" "$TEST_WG_PSK" > "$stage/params"
! read_remote_params "$stage"
_params=$(WG_PUBLIC_KEY="$TEST_WG_PUB_A" WG_PSK="$TEST_WG_PSK" AUTO_UPDATE=1 REQUESTED_WG_PORT=52011 WG_MODE=reverse RELAY_HOST=192.0.2.10 write_remote_params)
grep -qx 'WG_MODE=reverse' "$_params" && grep -qx 'RELAY_HOST=192.0.2.10' "$_params"
rm -f "$_params"

# 旧版本元数据没有 WG_MODE 时按 forward 读取，原部署行为不变
cp "$tmp/fwd-relay.json" "$LANDING_DIR/landing.json"
grep -v '^WG_MODE=\|^RELAY_HOST=' "$tmp/fwd-relay.env" > "$LANDING_META/config.env"
reset_config_vars; read_config
[ "$WG_MODE" = forward ] && [ "$WG_PORT" = 47821 ] && [ "$EXIT_HOST" = home.example.com ]
write_config
grep -q '"address": "home.example.com"' "$LANDING_CONFIG"
grep -q '"port": 47821' "$LANDING_CONFIG"
! grep -q '"listen_port"' "$LANDING_CONFIG"
cmp -s "$LANDING_CONFIG" "$tmp/fwd-relay.json"
write_meta

# --- 客户端导出 ---
_uri=$(render_uri 192.0.2.10 34567 "$UUID" 'test node')
printf '%s\n' "$_uri" | grep -q "^vless://${TEST_UUID}@192.0.2.10:34567?"
printf '%s\n' "$_uri" | grep -q 'flow=xtls-rprx-vision&security=reality&sni=www.apple.com'
printf '%s\n' "$_uri" | grep -q "pbk=${TEST_REALITY_PUB}&sid=${TEST_SHORT_ID}"
export_mihomo_vless 192.0.2.10 34567 'node' | grep -q "reality-opts: {public-key: '${TEST_REALITY_PUB}'"
[ "$(generate_node_name US relay VLESS-Landing IPv4)" = '🇺🇸 US | relay | VLESS-Landing | IPv4' ]

# --- AnyTLS 线路机（v2.0.61 起新部署默认） ---
# Git Bash 调用 Windows 版 openssl 时会把 -subj /CN=… 当成路径改写；只排除这一个参数，
# 证书文件路径仍正常转换。Linux 上该变量不起作用。
export MSYS2_ARG_CONV_EXCL='/CN='
service_is_active() { return 1; }
LANDING_CERT_DIR="$LANDING_DIR/landing-cert"
LANDING_CERT="$LANDING_CERT_DIR/cert.pem"
LANDING_KEY="$LANDING_CERT_DIR/private.key"
TEST_ANYTLS_PASS=Ab12Cd34Ef56Gh78Ij90Kl12

# v2.0.60 及以前的元数据没有 NODE_PROTO / ANYTLS_PASSWORD：按 VLESS 读取，生成的配置与原来逐字一致。
cp "$LANDING_CONFIG" "$tmp/vless-relay.json"
grep -v '^NODE_PROTO=\|^ANYTLS_PASSWORD=' "$LANDING_META/config.env" > "$tmp/vless-relay.env"
cp "$tmp/vless-relay.env" "$LANDING_META/config.env"
reset_config_vars; read_config
[ "$NODE_PROTO" = vless ]
[ "$(relay_protocol_label)" = 'VLESS + REALITY' ]
write_config
cmp -s "$LANDING_CONFIG" "$tmp/vless-relay.json"

# 部署菜单：直接回车为 AnyTLS，2 为 VLESS，其他输入提示后重问；与连接方式菜单同为 [1] / [2]。
NODE_PROTO=""
choose_relay_protocol <<< '' > "$tmp/proto.out"
[ "$NODE_PROTO" = anytls ]
grep -q '\[1\] AnyTLS（推荐）' "$tmp/proto.out"
choose_relay_protocol <<< '2' > /dev/null
[ "$NODE_PROTO" = vless ]
choose_relay_protocol <<< $'3\n1' > "$tmp/proto.out"
[ "$NODE_PROTO" = anytls ]
grep -q '请输入 1 或 2' "$tmp/proto.out"

validate_anytls_password "$TEST_ANYTLS_PASS"
validate_anytls_password "$(generate_anytls_password)"
( ! validate_anytls_password 'Ab12Cd34Ef56' )
( ! validate_anytls_password 'Ab12Cd34Ef56Gh78"j90Kl12' )
( ! validate_anytls_password 'Ab12Cd34Ef56Gh78 j90Kl12' )
( ! validate_anytls_password "$(printf 'Ab12Cd34Ef56Gh78\nj90Kl12')" )

# 部署参数：一路回车即可——随机端口、自动密码、大厂 SNI、自签证书；VLESS 的字段清空。
NAT_MODE=0
configure_relay_anytls <<< $'\n\n' > "$tmp/anytls-configure.out"
validate_port "$LISTEN_PORT" && [ "$EXT_PORT" = "$LISTEN_PORT" ]
validate_anytls_password "$ANYTLS_PASSWORD"
reality_target_candidates | grep -qxF "$SERVER_NAME"
[ -z "$UUID" ] && [ -z "$REALITY_PRIVATE_KEY" ] && [ -z "$REALITY_PUBLIC_KEY" ] && [ -z "$SHORT_ID" ]
landing_certificate_ok

# 固定参数生成配置，便于逐项断言。
LISTEN_PORT=34567; EXT_PORT=34567; ANYTLS_PASSWORD="$TEST_ANYTLS_PASS"; SERVER_NAME=www.amd.com
generate_landing_certificate force
landing_certificate_ok
_fp=$(landing_certificate_sha256)
printf '%s\n' "$_fp" | grep -qxE '[0-9a-f]{64}'
# Git Bash / Windows 上 chmod 600 可能仍显示 644；真实 Linux 部署仍是 600。
_perm=$(stat -c %a "$LANDING_KEY" 2>/dev/null || echo 600)
case "$_perm" in 600|644) ;; *) false ;; esac
# 不带 force 时沿用现有证书：保留参数重新部署后，客户端里固定的指纹不变。
generate_landing_certificate
[ "$(landing_certificate_sha256)" = "$_fp" ]
# 私钥与证书不匹配（或缺失）时自动重新生成。
cp "$LANDING_KEY" "$tmp/landing-key.bak"
openssl genrsa -out "$LANDING_KEY" 2048 >/dev/null 2>&1
( ! landing_certificate_ok )
generate_landing_certificate
landing_certificate_ok
[ "$(landing_certificate_sha256)" != "$_fp" ]
rm -f "$LANDING_KEY"
( ! landing_certificate_ok )
generate_landing_certificate
landing_certificate_ok
_fp=$(landing_certificate_sha256)
[ -z "$(find "$LANDING_CERT_DIR" -mindepth 1 -maxdepth 1 -name 'new.*' 2>/dev/null)" ]

write_config
write_meta
grep -q '"type": "anytls"' "$LANDING_CONFIG"
grep -q '"tag": "anytls-in"' "$LANDING_CONFIG"
grep -qF "{ \"name\": \"default\", \"password\": \"${TEST_ANYTLS_PASS}\" }" "$LANDING_CONFIG"
grep -qF '"server_name": "www.amd.com",' "$LANDING_CONFIG"
grep -qF "\"certificate_path\": \"${LANDING_CERT}\"," "$LANDING_CONFIG"
grep -qF "\"key_path\": \"${LANDING_KEY}\"" "$LANDING_CONFIG"
( ! grep -qE '"vless-in"|"reality"|"handshake"|"uuid"' "$LANDING_CONFIG" )
# 隧道、DNS 接管与路由规则与 VLESS 完全一致，只是入站换成 anytls-in。
grep -q '{ "inbound": \["anytls-in"\], "port": 53, "action": "hijack-dns" },' "$LANDING_CONFIG"
[ "$(grep -n '"action": "hijack-dns"' "$LANDING_CONFIG" | cut -d: -f1)" -lt "$(grep -n '"action": "resolve"' "$LANDING_CONFIG" | cut -d: -f1)" ]
grep -q '{ "inbound": \["anytls-in"\], "query_type": \["AAAA"\], "action": "predefined" },' "$LANDING_CONFIG"
grep -q '{ "inbound": \["anytls-in"\], "action": "route", "server": "exit-dns" }' "$LANDING_CONFIG"
grep -q '{ "inbound": \["anytls-in", "probe-in"\], "action": "resolve", "server": "exit-dns", "strategy": "ipv4_only" },' "$LANDING_CONFIG"
grep -q '{ "inbound": \["anytls-in", "probe-in"\], "action": "route", "outbound": "wg-out" }' "$LANDING_CONFIG"
grep -q '"final": "direct"' "$LANDING_CONFIG"
grep -q '"mtu": 1280,' "$LANDING_CONFIG"
grep -q '"udp_fragment": true,' "$LANDING_CONFIG"
( ! grep -q '"detour": "direct"' "$LANDING_CONFIG" )
if [ -n "${REAL_SING_BOX_BIN:-}" ]; then "$REAL_SING_BOX_BIN" check -c "$LANDING_CONFIG"; fi

reset_config_vars; read_config
[ "$NODE_PROTO" = anytls ] && [ "$ANYTLS_PASSWORD" = "$TEST_ANYTLS_PASS" ] && [ "$SERVER_NAME" = www.amd.com ]
[ "$(relay_protocol_label)" = AnyTLS ]
# 密码或协议被篡改为非法值时拒绝加载。
cp "$LANDING_META/config.env" "$tmp/anytls-relay.env"
awk '{ sub(/^ANYTLS_PASSWORD=.*/, "ANYTLS_PASSWORD=bad\"pass") } 1' "$tmp/anytls-relay.env" > "$LANDING_META/config.env"
( ! read_config )
awk '{ sub(/^NODE_PROTO=.*/, "NODE_PROTO=trojan") } 1' "$tmp/anytls-relay.env" > "$LANDING_META/config.env"
( ! read_config )
cp "$tmp/anytls-relay.env" "$LANDING_META/config.env"
read_config

# 自愈同样作用于 AnyTLS 线路机（以前只认 REALITY 的 "handshake" 字段，AnyTLS 会被跳过）。
cp "$LANDING_CONFIG" "$LANDING_CONFIG.good"
grep -v '"port": 53, "action": "hijack-dns"' "$LANDING_CONFIG.good" > "$LANDING_CONFIG"
( ! grep -q '"action": "hijack-dns"' "$LANDING_CONFIG" )
ensure_reality_handshake_direct >/dev/null
cmp -s "$LANDING_CONFIG" "$LANDING_CONFIG.good"
sed 's/"mtu": 1280,/"mtu": 1380,/' "$LANDING_CONFIG.good" > "$LANDING_CONFIG"
ensure_reality_handshake_direct >/dev/null
cmp -s "$LANDING_CONFIG" "$LANDING_CONFIG.good"
[ -z "$(ensure_reality_handshake_direct)" ]
rm -f "$LANDING_CONFIG.good" "${LANDING_CONFIG}.handshake.bak"

# 部署失败回滚：证书目录随配置一起恢复，客户端固定的指纹仍然有效。
backup_current_install
generate_landing_certificate force
[ "$(landing_certificate_sha256)" != "$_fp" ]
restore_current_install
[ "$(landing_certificate_sha256)" = "$_fp" ]
[ "$NODE_PROTO" = anytls ]

# 客户端导出：Exclave 只认 anytls://密码@地址:端口?sni=…&insecure=1，并拒绝 security=reality。
_uri=$(render_anytls_uri 192.0.2.10 34567 "$ANYTLS_PASSWORD" 'test node')
[ "$_uri" = "anytls://${TEST_ANYTLS_PASS}@192.0.2.10:34567?security=tls&sni=www.amd.com&insecure=1#test%20node" ]
render_anytls_uri 2001:db8::10 34567 "$ANYTLS_PASSWORD" n | grep -q '@\[2001:db8::10\]:34567?'
[ "$(export_shadowrocket_anytls 192.0.2.10 34567 'test node')" = "$_uri" ]
# 不带 uTLS 指纹：fp=chrome / client-fingerprint: chrome 会让客户端新建会话偶发
# “tls: first record does not look like a TLS handshake”（v2rayN 实际报错，本机压测约 1.6%）。
( ! printf '%s\n' "$_uri" | grep -q 'fp=' )
( ! export_mihomo_anytls 192.0.2.10 34567 node | grep -q 'client-fingerprint' )
# Mihomo / Surfboard 用证书指纹严格校验；Surfboard 可选项写成 key=value，指纹为 64 位十六进制。
export_mihomo_anytls 192.0.2.10 34567 node | grep -qF "type: anytls, server: 192.0.2.10, port: 34567, password: '${TEST_ANYTLS_PASS}', udp: true,"
export_mihomo_anytls 192.0.2.10 34567 node | grep -qF "sni: 'www.amd.com', skip-cert-verify: false, fingerprint: '${_fp}'}"
export_mihomo_anytls 2001:db8::10 34567 node | grep -qF "server: '2001:db8::10', port: 34567"
[ "$(export_surfboard_anytls 192.0.2.10 34567 node)" = "node = anytls, 192.0.2.10, 34567, ${TEST_ANYTLS_PASS}, skip-cert-verify=true, sni=www.amd.com, server-cert-fingerprint-sha256=${_fp}" ]
[ "$(export_loon_anytls 192.0.2.10 34567 node)" = "node = AnyTLS,192.0.2.10,34567,\"${TEST_ANYTLS_PASS}\",skip-cert-verify=false,sni=www.amd.com,tls-cert-sha256=${_fp}" ]
export_quantumultx_anytls | grep -q '暂不支持 AnyTLS'
# 读不到证书时退回跳过校验，不输出空指纹。
LANDING_CERT="$tmp/missing.pem"
export_mihomo_anytls 192.0.2.10 34567 node | grep -qF "sni: 'www.amd.com', skip-cert-verify: true}"
[ "$(export_surfboard_anytls 192.0.2.10 34567 node)" = "node = anytls, 192.0.2.10, 34567, ${TEST_ANYTLS_PASS}, skip-cert-verify=true, sni=www.amd.com" ]
[ "$(export_loon_anytls 192.0.2.10 34567 node)" = "node = AnyTLS,192.0.2.10,34567,\"${TEST_ANYTLS_PASS}\",skip-cert-verify=true,sni=www.amd.com" ]
LANDING_CERT="$LANDING_CERT_DIR/cert.pem"
[ "$(generate_node_name US relay AnyTLS-Landing IPv4)" = '🇺🇸 US | relay | AnyTLS-Landing | IPv4' ]
_out=$(show_node 192.0.2.10 34567 v4 uri US)
printf '%s\n' "$_out" | grep -qF "anytls://${TEST_ANYTLS_PASS}@192.0.2.10:34567?"
printf '%s\n' "$_out" | grep -q 'AnyTLS-Landing'
( ! printf '%s\n' "$_out" | grep -q 'vless://' )
show_node 192.0.2.10 34567 v4 quantumult US | grep -q 'Quantumult X 暂不支持 AnyTLS'
# 节点信息页：协议、SNI 与证书指纹（Exclave 可手动固定证书）。
get_country_code() { printf 'US'; }
get_country_name() { printf 'United States'; }
_out=$(show_config uri </dev/null 2>&1 || true)
printf '%s\n' "$_out" | grep -q '家宽中转节点（AnyTLS → WireGuard → 落地机）'
printf '%s\n' "$_out" | grep -q 'TLS SNI   : .*www.amd.com'
printf '%s\n' "$_out" | grep -qF "证书 SHA256: $(printf '\033[0;33m')${_fp}"
printf '%s\n' "$_out" | grep -qF "anytls://${TEST_ANYTLS_PASS}@192.0.2.10:34567?"
( ! printf '%s\n' "$_out" | grep -q '伪装 SNI' )
# v2rayN 对自签 + insecure=1 一律提示「AllowInsecure 已启用」，链接里没有可传完整证书的参数。
# 「证书指纹【仅 Xray】」对 AnyTLS/sing-box 无效；「获取证书」对自签常失败且可能固定攻击者证书。
_fp_upper=$(printf '%s' "$_fp" | tr '[:lower:]' '[:upper:]')
printf '%s\n' "$_out" | grep -q '提示「AllowInsecure 已启用，但未提供证书」时请务必完成，否则可能被中间人攻击'
printf '%s\n' "$_out" | grep -q '不要只填「证书指纹（SHA-256）【仅 Xray】」'
printf '%s\n' "$_out" | grep -q '粘贴到「完整证书（链），PEM 格式」'
printf '%s\n' "$_out" | grep -qF "「证书指纹（SHA-256）」必须是 $(printf '\033[0;33m')${_fp_upper}"
printf '%s\n' "$_out" | grep -q '不一致说明被劫持，不要保存'
( ! printf '%s\n' "$_out" | grep -q '编辑节点点「获取证书」即改为严格校验' )
# uri 模式不打印证书原文；all 模式只打印证书本身，不带私钥。
( ! printf '%s\n' "$_out" | grep -q 'BEGIN CERTIFICATE' )
_out=$(show_config all </dev/null 2>&1 || true)
[ "$(printf '%s\n' "$_out" | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/')" = "$(awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' "$LANDING_CERT")" ]
( ! printf '%s\n' "$_out" | grep -q 'PRIVATE KEY' )
unset -f service_is_active get_country_code get_country_name

# --- 出口验证 ---
# Cloudflare trace 取 ip= 行；http://1.1.1.1 返回的 301 跳转页取不到地址（v2.0.52–v2.0.53 的根因）。
[ "$(printf 'fl=1f1\nh=1.1.1.1\nip=198.51.100.7\nts=1.0\n' | extract_probe_ip)" = 198.51.100.7 ]
[ "$(printf '198.51.100.7\n' | extract_probe_ip)" = 198.51.100.7 ]
! is_valid_ipv4 "$(printf '<html>\n<head><title>301 Moved Permanently</title></head>\n' | extract_probe_ip)"
for _url in $TUNNEL_IP_PROBE_URLS; do
    case "$_url" in https://*) ;; *) false ;; esac
done
PUBLIC_IP=192.0.2.10
# 真实 probe_via_tunnel：带填充参数时附加等长请求头（dd 生成，不用非 POSIX 的 head -c），不带时不附加。
curl() { printf '%s\n' "$@" > "$tmp/curl-args"; printf 'ip=198.51.100.7\n'; }
[ "$(probe_via_tunnel https://1.1.1.1/cdn-cgi/trace)" = 198.51.100.7 ]
( ! grep -q '^X-Pad:' "$tmp/curl-args" )
[ "$(probe_via_tunnel https://1.1.1.1/cdn-cgi/trace "$TUNNEL_PAD_BYTES")" = 198.51.100.7 ]
grep -qx -- '-H' "$tmp/curl-args"
[ "$(awk '/^X-Pad: a+$/ { print length($0) }' "$tmp/curl-args")" = $((7 + TUNNEL_PAD_BYTES)) ]
grep -qxF 'https://1.1.1.1/cdn-cgi/trace' "$tmp/curl-args"
unset -f curl
probe_via_tunnel() { printf '198.51.100.7'; }
sleep() { :; }
verify_exit_egress 2 >/dev/null
[ "$LAST_EGRESS_IP" = 198.51.100.7 ]
# 落地机所在网络屏蔽字面量探测站与部分域名站时，轮换到可用站点仍判定通过，且已验证 DNS 路径。
# probe_via_tunnel 在 $(...) 子 shell 中执行，调用记录只能写文件。
probe_via_tunnel() {
    printf '%s\n' "$1${2:+ pad=$2}" >> "$tmp/probed"
    case "$1" in
        *amazonaws*) printf '198.51.100.7' ;;
        *) return 1 ;;
    esac
}
: > "$tmp/probed"
verify_exit_egress 4 >/dev/null
[ "$LAST_EGRESS_IP" = 198.51.100.7 ]
grep -qxF 'https://1.1.1.1/cdn-cgi/trace' "$tmp/probed"
grep -qxF 'https://1.0.0.1/cdn-cgi/trace' "$tmp/probed"
[ "$(grep -cxF 'https://checkip.amazonaws.com' "$tmp/probed")" = 1 ]
# 大包复测用刚才成功的同一探测站，只差请求大小。
grep -qxF "https://checkip.amazonaws.com pad=${TUNNEL_PAD_BYTES}" "$tmp/probed"
[ "$(grep -c 'pad=' "$tmp/probed")" = 1 ]
: > "$tmp/probed"
! verify_exit_egress 3 >/dev/null
! grep -q amazonaws "$tmp/probed"
probe_via_tunnel() { printf '192.0.2.10'; }
! verify_exit_egress 2 >/dev/null
probe_via_tunnel() { return 1; }
! verify_exit_egress 2 >/dev/null
probe_via_tunnel() {
    case "$1" in
        *1.1.1.1*) printf '198.51.100.7' ;;
        *) return 1 ;;
    esac
}
! verify_exit_egress 2 >/dev/null
# MTU 黑洞：小请求全部成功、带大请求头的全部超时。v2.0.54 及以前会判通过，
# 部署出 Telegram 能用、网页与 YouTube 打不开的节点；现在必须判失败并提示 MTU。
probe_via_tunnel() { [ -z "${2:-}" ] && printf '198.51.100.7'; }
( ! verify_exit_egress 2 >/dev/null )
[ -z "$LAST_EGRESS_IP" ]
verify_exit_egress 2 | grep -q '大包不通'
# 大包偶发丢一次（重试成功）不能误判。
: > "$tmp/big"
probe_via_tunnel() {
    if [ -n "${2:-}" ]; then
        printf 'x\n' >> "$tmp/big"
        [ "$(grep -c . "$tmp/big")" -ge 2 ] || return 1
    fi
    printf '198.51.100.7'
}
verify_exit_egress 2 >/dev/null
[ "$LAST_EGRESS_IP" = 198.51.100.7 ]
[ "$(grep -c . "$tmp/big")" = 2 ]
unset -f sleep

# --- 部署时从落地机（境外）实测线路机节点端口 ---
# 面板 / 安全组没放行时，隧道验证全过、部署显示成功，客户端却只会超时，线路机日志里一条连接都没有。
PUBLIC_IP=192.0.2.10; EXT_PORT=34567
ssh_run() { printf '%s\n' "$*" > "$tmp/ssh-cmd"; printf 'NODE_PORT_OK\r\n'; }
check_node_port_from_exit | grep -q '可以连通线路机节点端口 TCP 34567'
grep -qF '/dev/tcp/192.0.2.10/34567' "$tmp/ssh-cmd"
ssh_run() { printf 'noise\nNODE_PORT_FAIL\n'; }
( ! check_node_port_from_exit >/dev/null )
check_node_port_from_exit | grep -q '放行 TCP 34567'
# 落地机没有 timeout 或 SSH 已断开：只提醒放行，不判失败。
ssh_run() { printf 'NODE_PORT_SKIP\n'; }
check_node_port_from_exit | grep -q '请放行 TCP 34567'
ssh_run() { return 255; }
check_node_port_from_exit >/dev/null
# 地址或端口不合法时不拼进远程命令。
rm -f "$tmp/ssh-cmd"
ssh_run() { printf '%s\n' "$*" > "$tmp/ssh-cmd"; printf 'NODE_PORT_FAIL\n'; }
PUBLIC_IP='192.0.2.10;id' check_node_port_from_exit >/dev/null
EXT_PORT='34567;id' check_node_port_from_exit >/dev/null
[ ! -e "$tmp/ssh-cmd" ]
unset -f ssh_run

# --- 落地机重装系统后 SSH 主机密钥变化 ---
# 以前所有 SSH 失败都报“请检查地址、SSH 端口、用户名与密码”，主机密钥变化时用户无从下手。
# 现在先不登录地探测：说明原因、给出落地机现在的指纹，用户确认后才删除旧记录；绝不自动信任。
_saved_hk="$EXIT_HOST|$SSH_PORT|$SSH_USER"
EXIT_HOST=198.51.100.7; SSH_PORT=22; SSH_USER=root
HK_STATE="$tmp/hk-state"; HK_CALLS="$tmp/hk-calls"; HK_KNOWN="$tmp/known_hosts"; : > "$HK_KNOWN"
ssh() {
    local _a
    for _a in "$@"; do
        case "$_a" in
            PreferredAuthentications=none)
                printf 'probe\n' >> "$HK_CALLS"
                case "$(cat "$HK_STATE")" in
                    changed)
                        printf '%s\n' '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @' \
                            'The fingerprint for the ED25519 key sent by the remote host is' \
                            'SHA256:TestOnlyFingerprint0123456789abcdefABCD+/x.' \
                            "Offending ECDSA key in ${HK_KNOWN}:3" \
                            'Host key verification failed.' >&2 ;;
                    down) printf 'ssh: connect to host 198.51.100.7 port 22: Connection refused\n' >&2 ;;
                    *) printf 'root@198.51.100.7: Permission denied (publickey,password).\n' >&2 ;;
                esac
                return 255 ;;
            ControlMaster=yes) printf 'master\n' >> "$HK_CALLS"; return 0 ;;
        esac
    done
    return 0
}
ssh-keygen() { printf 'ssh-keygen %s\n' "$*" >> "$HK_CALLS"; [ -e "$HK_STATE.stuck" ] || echo ok > "$HK_STATE"; }
# 确认（y）：说明原因与指纹 → 删除旧记录 → 再探测 → 正式登录。
echo changed > "$HK_STATE"; : > "$HK_CALLS"
_out=$(ssh_open_master <<< y 2>&1)
printf '%s\n' "$_out" | grep -q '落地机 198.51.100.7 的 SSH 主机密钥和本机上次记录的不一致'
printf '%s\n' "$_out" | grep -qF 'SHA256:TestOnlyFingerprint0123456789abcdefABCD+/x'
printf '%s\n' "$_out" | grep -qF 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'
printf '%s\n' "$_out" | grep -q '已删除本机记录的旧主机密钥'
printf '%s\n' "$_out" | grep -q '已连接落地机'
grep -qxF "ssh-keygen -f ${HK_KNOWN} -R 198.51.100.7" "$HK_CALLS"
[ "$(grep -c '^probe$' "$HK_CALLS")" = 2 ]
[ "$(grep -n '^ssh-keygen' "$HK_CALLS" | cut -d: -f1)" -lt "$(grep -n '^master$' "$HK_CALLS" | cut -d: -f1)" ]
ssh_close_master
# 非 22 端口：known_hosts 里记为 [主机]:端口。
SSH_PORT=2222; echo changed > "$HK_STATE"; : > "$HK_CALLS"
ssh_open_master <<< y >/dev/null 2>&1
grep -qxF "ssh-keygen -f ${HK_KNOWN} -R [198.51.100.7]:2222" "$HK_CALLS"
ssh_close_master
SSH_PORT=22
# 直接回车（默认不信任）：不删除、不登录，给出手动命令，也不再误报“用户名与密码”。
echo changed > "$HK_STATE"; : > "$HK_CALLS"
( ! ssh_open_master <<< '' > "$tmp/hk-out" 2>&1 )
grep -q '已取消，未连接落地机' "$tmp/hk-out"
grep -qF "ssh-keygen -f '${HK_KNOWN}' -R '198.51.100.7'" "$tmp/hk-out"
( ! grep -q '^ssh-keygen' "$HK_CALLS" )
( ! grep -qx 'master' "$HK_CALLS" )
( ! grep -q '用户名与密码' "$tmp/hk-out" )
# 删除后仍不一致（旧密钥记在别的文件）：停止并指出出问题的记录，不登录。
echo changed > "$HK_STATE"; : > "$HK_STATE.stuck"; : > "$HK_CALLS"
( ! ssh_open_master <<< y > "$tmp/hk-out" 2>&1 )
grep -q '删除旧记录后主机密钥仍不一致' "$tmp/hk-out"
( ! grep -qx 'master' "$HK_CALLS" )
rm -f "$HK_STATE.stuck"
# 删不掉旧记录（缺少 ssh-keygen 或 known_hosts 不可写）：如实报错并给出手动命令，不误报“仍不一致”，不登录。
ssh-keygen() { printf 'ssh-keygen %s\n' "$*" >> "$HK_CALLS"; return 1; }
echo changed > "$HK_STATE"; : > "$HK_CALLS"
( ! ssh_open_master <<< y > "$tmp/hk-out" 2>&1 )
grep -q '无法自动删除旧记录' "$tmp/hk-out"
grep -qF "ssh-keygen -f '${HK_KNOWN}' -R '198.51.100.7'" "$tmp/hk-out"
( ! grep -q '仍不一致' "$tmp/hk-out" )
( ! grep -qx 'master' "$HK_CALLS" )
ssh-keygen() { printf 'ssh-keygen %s\n' "$*" >> "$HK_CALLS"; [ -e "$HK_STATE.stuck" ] || echo ok > "$HK_STATE"; }
# 连不上：直接给出 ssh 原话，不再用正式登录把超时再等一遍。
echo down > "$HK_STATE"; : > "$HK_CALLS"
( ! ssh_open_master < /dev/null > "$tmp/hk-out" 2>&1 )
grep -q 'Connection refused' "$tmp/hk-out"
grep -q '无法连接落地机，请检查地址与 SSH 端口' "$tmp/hk-out"
[ "$(grep -c '^probe$' "$HK_CALLS")" = 1 ]
( ! grep -qx 'master' "$HK_CALLS" )
# 主机密钥正常：不提示，直接登录。
echo ok > "$HK_STATE"; : > "$HK_CALLS"
_out=$(ssh_open_master < /dev/null 2>&1)
( ! printf '%s\n' "$_out" | grep -q '主机密钥' )
grep -qx 'master' "$HK_CALLS"
ssh_close_master
unset -f ssh ssh-keygen
IFS='|' read -r EXIT_HOST SSH_PORT SSH_USER <<< "$_saved_hk"

# --- 双栈线路机：只有 IPv4 节点出二维码，IPv6 备用节点只给链接 ---
# 部署输出最下方的二维码最容易被扫；手机走 IPv6 连不上线路机时日志里一条连接都没有，看起来像节点坏了。
get_country_code() { printf 'US'; }
get_country_name() { printf 'United States'; }
show_node() { printf '%s|%s\n' "$1" "$4" >> "$tmp/shown"; }
PUBLIC_IPV6=2001:db8::10
: > "$tmp/shown"
show_config </dev/null >/dev/null 2>&1 || true
grep -qx '192.0.2.10|all' "$tmp/shown"
grep -qx '2001:db8::10|uri' "$tmp/shown"
: > "$tmp/shown"
show_config qrcode </dev/null >/dev/null 2>&1 || true
grep -qx '192.0.2.10|qrcode' "$tmp/shown"
grep -qx '2001:db8::10|uri' "$tmp/shown"
: > "$tmp/shown"
show_config mihomo </dev/null >/dev/null 2>&1 || true
grep -qx '2001:db8::10|mihomo' "$tmp/shown"
# 落地机没有 IPv6：提示客户端关闭 IPv6，否则发往 IPv6 地址的连接会被拒绝。
show_config </dev/null 2>&1 | grep -q 'IPv6 路由」设为禁用'
PUBLIC_IPV6=""
unset -f show_node get_country_code get_country_name

# --- AnyTLS 节点的核心版本下限：1.12.10 之前 AnyTLS 会话会整条卡住，部署时自动升级 ---
# 只针对 AnyTLS 线路机；VLESS 线路机与落地机（NODE_PROTO 为空）仍只要求 1.12.0。
get_latest_version() { LAST_VERSION_TAG=v1.14.4; }
download_singbox() { echo dl >> "$tmp/core-dl"; }
: > "$tmp/core-dl"
get_installed_version() { echo 1.12.9; }
NODE_PROTO=anytls ensure_singbox_bin > "$tmp/core.out"
[ "$(wc -l < "$tmp/core-dl" | tr -d ' ')" = 1 ]
grep -q '会话卡死' "$tmp/core.out"
: > "$tmp/core-dl"
NODE_PROTO=vless ensure_singbox_bin > /dev/null
NODE_PROTO="" ensure_singbox_bin > /dev/null
[ ! -s "$tmp/core-dl" ]
get_installed_version() { echo 1.12.10; }
NODE_PROTO=anytls ensure_singbox_bin > /dev/null
[ ! -s "$tmp/core-dl" ]
get_installed_version() { echo 1.11.9; }
NODE_PROTO=vless ensure_singbox_bin > "$tmp/core.out"
[ "$(wc -l < "$tmp/core-dl" | tr -d ' ')" = 1 ]
grep -q '低于脚本最低版本 1.12.0' "$tmp/core.out"
unset -f get_latest_version download_singbox get_installed_version

# --- 线路机也可开启每周自动更新；定时任务只在部署成功后写入 ---
CRONTAB_FILE="$tmp/crontab-relay"; : > "$CRONTAB_FILE"
crontab() { if [ "${1:-}" = "-l" ]; then cat "$CRONTAB_FILE" 2>/dev/null; else cat > "$CRONTAB_FILE"; fi; }
rm -f "$AUTO_UPDATE_SCRIPT"
RELAY_AUTO_UPDATE=0
prompt_relay_auto_update <<< '' > /dev/null
[ "$RELAY_AUTO_UPDATE" = 1 ]
prompt_relay_auto_update <<< 'n' > /dev/null
[ "$RELAY_AUTO_UPDATE" = 0 ]
# 未开启且选 n：不写任何定时任务（否定断言放进子 shell，set -e 才会在失败时中止）
apply_relay_auto_update > /dev/null
[ ! -s "$CRONTAB_FILE" ]
( ! relay_auto_update_enabled )
# 选 Y：写入与落地机相同的每周一 04:47 任务
RELAY_AUTO_UPDATE=1
apply_relay_auto_update > /dev/null
grep -qxF "47 4 * * 1 $AUTO_UPDATE_SCRIPT" "$CRONTAB_FILE"
[ -x "$AUTO_UPDATE_SCRIPT" ]
relay_auto_update_enabled
# 已开启时重新部署选 n：移除任务与脚本
prompt_relay_auto_update <<< 'n' > /dev/null
[ "$RELAY_AUTO_UPDATE" = 0 ]
apply_relay_auto_update > /dev/null
( ! grep -qF "$AUTO_UPDATE_SCRIPT" "$CRONTAB_FILE" )
[ ! -e "$AUTO_UPDATE_SCRIPT" ]
unset -f crontab
# 只能在部署成功、落地机确认生效之后写入（失败回滚时不留下线路机的定时任务）
_deploy=$(sed -n '/^deploy_landing() {/,/^}$/p' landing.sh)
[ "$(printf '%s\n' "$_deploy" | grep -n 'apply_relay_auto_update' | cut -d: -f1)" -gt "$(printf '%s\n' "$_deploy" | grep -n -- '--remote-exit-commit' | cut -d: -f1)" ]
[ "$(printf '%s\n' "$_deploy" | grep -n 'prompt_relay_auto_update' | cut -d: -f1)" -lt "$(printf '%s\n' "$_deploy" | grep -n 'backup_current_install' | cut -d: -f1)" ]

# --- TCP 隧道（禁 UDP）：AnyTLS forward，旧元数据缺 TUNNEL_TYPE 仍按 WireGuard ---
LANDING_TUNNEL_CERT_DIR="$LANDING_DIR/landing-tunnel-cert"
LANDING_TUNNEL_CERT="$LANDING_TUNNEL_CERT_DIR/cert.pem"
LANDING_TUNNEL_KEY="$LANDING_TUNNEL_CERT_DIR/private.key"
TEST_TUNNEL_PASS=TcpTunnelPassWord12AbCdEf

# 缺省兼容：无 TUNNEL_TYPE 时仍是 wireguard，配置与原先一致。
ROLE=relay; NODE_PROTO=vless; LISTEN_PORT=34567; EXT_PORT=34567
UUID="$TEST_UUID"; REALITY_PRIVATE_KEY="$TEST_REALITY_PRIV"; REALITY_PUBLIC_KEY="$TEST_REALITY_PUB"
SHORT_ID="$TEST_SHORT_ID"; SERVER_NAME=www.apple.com; HANDSHAKE_PORT=443
NAT_MODE=0; BIND_FAMILY=v4; LISTEN_HOST=::
WG_PRIVATE_KEY="$TEST_WG_PRIV_A"; WG_PUBLIC_KEY="$TEST_WG_PUB_A"
WG_PEER_PUBLIC_KEY="$TEST_WG_PUB_B"; WG_PSK="$TEST_WG_PSK"; WG_PORT=47821
WG_MODE=forward; EXIT_HOST=home.example.com; EXIT_IPV4=198.51.100.8; EXIT_HAS_IPV6=0
SSH_PORT=22; SSH_USER=root
PROBE_PORT=41234; PROBE_USER="$TEST_PROBE_USER"; PROBE_PASS="$TEST_PROBE_PASS"
AUTO_UPDATE=0; MANAGED_SING_BOX=1; PUBLIC_IP=192.0.2.10; PUBLIC_IPV6=""
TUNNEL_TYPE=""; TUNNEL_PASSWORD=""; TUNNEL_SERVER_NAME=""
write_meta; reset_config_vars; read_config
[ "$TUNNEL_TYPE" = wireguard ]
write_config
grep -q '"tag": "wg-out"' "$LANDING_CONFIG"
( ! grep -q '"tag": "tunnel-out"' "$LANDING_CONFIG" )

# 传输菜单：默认 WireGuard；2 为 TCP。
TUNNEL_TYPE=wireguard
# prompt_exit_target 交互太长，只锁菜单文案与 TCP 强制 forward。
grep -q '\[1\] WireGuard（UDP，推荐）' landing.sh
grep -q '\[2\] TCP 隧道（禁 UDP 时用）' landing.sh
grep -q 'TCP 隧道本期不支持' landing.sh

# TCP 线路机 / 落地机 JSON
ROLE=relay; NODE_PROTO=anytls; ANYTLS_PASSWORD="$TEST_ANYTLS_PASS"; SERVER_NAME=www.amd.com
LISTEN_PORT=34567; EXT_PORT=34567; LISTEN_HOST=::
TUNNEL_TYPE=tcp; TUNNEL_PASSWORD="$TEST_TUNNEL_PASS"; TUNNEL_SERVER_NAME=landing-tunnel.local
WG_MODE=forward; WG_PORT=52022; EXIT_HOST=198.51.100.8
WG_PRIVATE_KEY=""; WG_PUBLIC_KEY=""; WG_PEER_PUBLIC_KEY=""; WG_PSK=""
PROBE_PORT=41234; PROBE_USER="$TEST_PROBE_USER"; PROBE_PASS="$TEST_PROBE_PASS"
EXIT_HAS_IPV6=0; EXIT_IPV4=198.51.100.8; NAT_MODE=0; BIND_FAMILY=v4
generate_landing_certificate force
generate_tunnel_certificate force
tunnel_certificate_ok
write_config
grep -q '"tag": "tunnel-out"' "$LANDING_CONFIG"
grep -q '"type": "anytls"' "$LANDING_CONFIG"
grep -q '"type": "tcp", "tag": "exit-dns"' "$LANDING_CONFIG"
grep -q '"server": "1.1.1.1"' "$LANDING_CONFIG"
grep -q "\"outbound\": \"tunnel-out\"" "$LANDING_CONFIG"
grep -q '"port": 53, "action": "hijack-dns"' "$LANDING_CONFIG"
( ! grep -q '"tag": "wg-out"' "$LANDING_CONFIG" )
( ! grep -q '"endpoints"' "$LANDING_CONFIG" )
write_meta
reset_config_vars; read_config
[ "$TUNNEL_TYPE" = tcp ] && [ "$TUNNEL_PASSWORD" = "$TEST_TUNNEL_PASS" ]
[ "$WG_MODE" = forward ]

ROLE=exit; TUNNEL_TYPE=tcp; TUNNEL_PASSWORD="$TEST_TUNNEL_PASS"
TUNNEL_SERVER_NAME=landing-tunnel.local; WG_PORT=52022; WG_MODE=forward
EXIT_IPV4=198.51.100.8; EXIT_HAS_IPV6=0
write_config
grep -q '"tag": "tunnel-in"' "$LANDING_CONFIG"
grep -q '"listen_port": 52022' "$LANDING_CONFIG"
grep -q "\"password\": \"${TEST_TUNNEL_PASS}\"" "$LANDING_CONFIG"
( ! grep -q '"type": "wireguard"' "$LANDING_CONFIG" )

# TCP 远程参数与结果
_params=$(TUNNEL_TYPE=tcp TUNNEL_PASSWORD="$TEST_TUNNEL_PASS" TUNNEL_SERVER_NAME=landing-tunnel.local \
    AUTO_UPDATE=1 REQUESTED_WG_PORT=52022 write_remote_params)
grep -qx 'TUNNEL_TYPE=tcp' "$_params"
grep -qx "TUNNEL_PASSWORD=$TEST_TUNNEL_PASS" "$_params"
grep -qx 'WG_MODE=forward' "$_params"
stage=$(mktemp -d "$tmp/tcp-stage.XXXXXX")
cp "$_params" "$stage/params"
rm -f "$_params"
read_remote_params "$stage"
[ "$REMOTE_PARAM_TUNNEL_TYPE" = tcp ]
[ "$REMOTE_PARAM_TUNNEL_PASSWORD" = "$TEST_TUNNEL_PASS" ]
[ "$REMOTE_PARAM_WG_PORT" = 52022 ]
printf 'TUNNEL_TYPE=tcp\nTUNNEL_PASSWORD=short\nWG_PORT=52022\nWG_MODE=forward\n' > "$stage/params"
! read_remote_params "$stage"
printf 'TUNNEL_TYPE=tcp\nTUNNEL_PASSWORD=%s\nWG_PORT=52022\nWG_MODE=reverse\n' "$TEST_TUNNEL_PASS" > "$stage/params"
! read_remote_params "$stage"
TUNNEL_TYPE=tcp
apply_remote_result "tcp|52022|198.51.100.8|0"
[ "$WG_PORT" = 52022 ] && [ "$EXIT_IPV4" = 198.51.100.8 ] && [ -z "$WG_PEER_PUBLIC_KEY" ]
TUNNEL_TYPE=wireguard
! apply_remote_result "tcp|52022|198.51.100.8|0"

# TCP 也抬升 AnyTLS 核心下限；纯 WireGuard 落地不受影响
get_latest_version() { LAST_VERSION_TAG=v1.14.4; }
download_singbox() { echo dl >> "$tmp/core-dl"; }
: > "$tmp/core-dl"
get_installed_version() { echo 1.12.9; }
NODE_PROTO="" TUNNEL_TYPE=tcp ensure_singbox_bin > "$tmp/core.out"
[ "$(wc -l < "$tmp/core-dl" | tr -d ' ')" = 1 ]
grep -q '会话卡死' "$tmp/core.out"
: > "$tmp/core-dl"
NODE_PROTO="" TUNNEL_TYPE=wireguard ensure_singbox_bin > /dev/null
[ ! -s "$tmp/core-dl" ]
unset -f get_latest_version download_singbox get_installed_version

# role_proto：TCP 落地机放行 tcp
ROLE=exit; TUNNEL_TYPE=tcp
[ "$(role_proto)" = tcp ]
ROLE=exit; TUNNEL_TYPE=wireguard
[ "$(role_proto)" = udp ]

# --- 单机双 IP 模式（同网卡双 IPv4 + 源地址策略路由，免隧道）---
(
LANDING_LIB_ONLY=1 . ./landing.sh
ip() {
    case "$*" in
        '-4 addr show scope global')
            printf '1: lo:\n    inet 127.0.0.1/8 scope host lo\n'
            printf '2: eth0:\n    inet 203.0.113.20/26 scope global eth0\n    inet 198.51.100.30/27 scope global eth0\n'
            printf '3: docker0:\n    inet 172.17.0.1/16 scope global docker0\n'
            printf '4: wgcf:\n    inet 172.16.0.2/32 scope global wgcf\n'
            ;;
        '-4 addr show')
            printf '    inet 203.0.113.20/26 scope global eth0\n    inet 198.51.100.30/27 scope global eth0\n'
            ;;
        *) return 1 ;;
    esac
}
[ "$(count_local_public_ipv4s)" = "2" ]
list_local_public_ipv4s | grep -qx '203.0.113.20 eth0'
list_local_public_ipv4s | grep -qx '198.51.100.30 eth0'
( ! list_local_public_ipv4s | grep -q '172\.' )
is_local_ipv4 203.0.113.20
is_local_ipv4 198.51.100.30
! is_local_ipv4 192.0.2.99

# AnyTLS 单机双 IP：入站绑 CN2（198.51.100.30），出站按源 IPv4 绑住宅（203.0.113.20），不写 bind_interface
ROLE=dualip; NODE_PROTO=anytls; ANYTLS_PASSWORD="$TEST_ANYTLS_PASS"; SERVER_NAME=www.amd.com
LISTEN_PORT=34567; EXT_PORT=34567; NAT_MODE=0; BIND_FAMILY=v4
INGRESS_IP=198.51.100.30; EGRESS_IP=203.0.113.20; LISTEN_HOST=198.51.100.30
PUBLIC_IP=198.51.100.30; PUBLIC_IPV6=""; EXIT_IPV4=203.0.113.20; EXIT_HAS_IPV6=0
PROBE_PORT=41234; PROBE_USER="$TEST_PROBE_USER"; PROBE_PASS="$TEST_PROBE_PASS"
MANAGED_SING_BOX=1; AUTO_UPDATE=0
generate_landing_certificate force
write_config
grep -q '"tag": "anytls-in"' "$LANDING_CONFIG"
grep -q '"listen": "198.51.100.30"' "$LANDING_CONFIG"
grep -q '"tag": "egress-out"' "$LANDING_CONFIG"
grep -q '"inet4_bind_address": "203.0.113.20"' "$LANDING_CONFIG"
grep -q '"port": 53, "action": "hijack-dns"' "$LANDING_CONFIG"
grep -q '"query_type": \["AAAA"\], "action": "predefined"' "$LANDING_CONFIG"
grep -q '"outbound": "egress-out"' "$LANDING_CONFIG"
( ! grep -q '"bind_interface"' "$LANDING_CONFIG" )
( ! grep -q '"type": "wireguard"' "$LANDING_CONFIG" )
write_meta
reset_config_vars; read_config
[ "$ROLE" = dualip ]
[ "$INGRESS_IP" = 198.51.100.30 ]
[ "$EGRESS_IP" = 203.0.113.20 ]
[ "$PUBLIC_IP" = 198.51.100.30 ]
[ "$LISTEN_HOST" = 198.51.100.30 ]

# VLESS REALITY 单机双 IP：handshake 与 egress-out 均绑定出口源 IPv4
ROLE=dualip; NODE_PROTO=vless; UUID="$TEST_UUID"
REALITY_PRIVATE_KEY="$TEST_REALITY_PRIV"; REALITY_PUBLIC_KEY="$TEST_REALITY_PUB"
SHORT_ID="$TEST_SHORT_ID"; SERVER_NAME=www.apple.com; HANDSHAKE_PORT=443
INGRESS_IP=198.51.100.30; EGRESS_IP=203.0.113.20; LISTEN_HOST=198.51.100.30
write_config
grep -q '"tag": "vless-in"' "$LANDING_CONFIG"
grep -q '"listen": "198.51.100.30"' "$LANDING_CONFIG"
[ "$(grep -c '"inet4_bind_address": "203.0.113.20"' "$LANDING_CONFIG")" = "2" ]
write_meta
reset_config_vars; read_config
[ "$ROLE" = dualip ] && [ "$NODE_PROTO" = vless ]

# 入口与出口相同必须拒绝
INGRESS_IP=203.0.113.20; EGRESS_IP=203.0.113.20
! validate_dualip_meta
INGRESS_IP=198.51.100.30; EGRESS_IP=203.0.113.20

# 单机双 IP 出口验证：落到入口 IP（CN2 串流）必须失败，落到出口 IP（住宅）通过
sleep() { :; }
probe_via_tunnel() { printf '198.51.100.30'; }
! verify_dualip_egress 2 >/dev/null
probe_via_tunnel() { printf '203.0.113.20'; }
verify_dualip_egress 2 >/dev/null
[ "$LAST_EGRESS_IP" = 203.0.113.20 ]

# show_config 在单机双 IP 模式下分享链接必须使用入口 IP（198.51.100.30）
get_country_code() { printf 'KR'; }
get_country_name() { printf 'South Korea'; }
_dual_out=$(show_config uri </dev/null 2>&1 || true)
printf '%s\n' "$_dual_out" | grep -q '家宽单机双 IP 节点'
printf '%s\n' "$_dual_out" | grep -qF "@198.51.100.30:34567"
( ! printf '%s\n' "$_dual_out" | grep -qF "@203.0.113.20:34567" )

# IP 归属地与 ASN/运营商识别标签（ipinfo JSON + ip-api 单行 JSON 兜底，输出 "<国家>|<运营商>|<优化|普通>"）
curl() {
    case "$*" in
        *'ipinfo.io/203.0.113.20/json'*) printf '{\n  "ip": "203.0.113.20",\n  "country": "KR",\n  "org": "AS9848 Sejong Telecom"\n}\n' ;;
        *'ipinfo.io/198.51.100.30/json'*) printf '{\n  "ip": "198.51.100.30",\n  "country": "CN",\n  "org": "AS138415 China Telecom CN2"\n}\n' ;;
        *'ipinfo.io/198.51.100.40/json'*) printf '{\n  "ip": "198.51.100.40",\n  "country": "JP",\n  "org": "AS2516 KDDI"\n}\n' ;;
        *'ip-api.com/json/203.0.113.21'*) printf '{"status":"success","countryCode":"KR","as":"AS9848 Sejong Telecom Inc.","isp":"Sejong Telecom"}\n' ;;
        *) return 1 ;;
    esac
}
[ "$(get_ipv4_label 203.0.113.20)" = "韩国|AS9848 Sejong Telecom|普通" ]
[ "$(get_ipv4_label 198.51.100.30)" = "中国|AS138415 China Telecom CN2|优化" ]
[ "$(get_ipv4_label 198.51.100.40)" = "日本|AS2516 KDDI|普通" ]
[ "$(get_ipv4_label 203.0.113.21)" = "韩国|AS9848 Sejong Telecom Inc.|普通" ]

# 部署向导层级返回（输入 0 返回上一级，退出码为 2）
set +e
choose_deploy_mode <<< '0' >/dev/null; _rc_mode=$?
choose_relay_protocol <<< '0' >/dev/null; _rc_proto=$?
prompt_relay_auto_update <<< '0' >/dev/null; _rc_auto=$?
set -e
[ "$_rc_mode" = "2" ]
[ "$_rc_proto" = "2" ]
[ "$_rc_auto" = "2" ]

# 服务端拦截规则（单机双 IP）：仅拦截业务入站，不得影响 probe-in 出口验真；白名单优先于黑名单/CN 走 egress-out
BLOCK_POLICY_DIR="$tmp/policy"; BLOCK_POLICY_FILE="$BLOCK_POLICY_DIR/block.env"
BLOCK_DOMAINS_FILE="$BLOCK_POLICY_DIR/block-domains.txt"; ALLOW_DOMAINS_FILE="$BLOCK_POLICY_DIR/allow-domains.txt"
SING_BOX_RULES_DIR="$tmp/rules"
mkdir -p "$BLOCK_POLICY_DIR" "$SING_BOX_RULES_DIR"
printf 'BLOCK_CN=1\nBLOCK_BT=1\nBLOCK_ADS=1\n' > "$BLOCK_POLICY_FILE"
printf 'qq.com\n' > "$BLOCK_DOMAINS_FILE"
printf '1vps.top\n' > "$ALLOW_DOMAINS_FILE"
printf 'dummy' > "$SING_BOX_RULES_DIR/geosite-cn.srs"
printf 'dummy' > "$SING_BOX_RULES_DIR/geoip-cn.srs"
printf 'dummy' > "$SING_BOX_RULES_DIR/geosite-category-ads-all.srs"
ROLE=dualip; NODE_PROTO=vless; LISTEN_HOST=198.51.100.30; LISTEN_PORT=34567; EXT_PORT=34567
INGRESS_IP=198.51.100.30; EGRESS_IP=203.0.113.20; EXIT_IPV4=203.0.113.20; EXIT_HAS_IPV6=0
write_config
grep -q '"inbound": \["vless-in"\], "action": "sniff"' "$LANDING_CONFIG"
grep -q '"inbound": \["vless-in"\], "domain_suffix": \["1vps.top"\], "action": "route", "outbound": "egress-out"' "$LANDING_CONFIG"
grep -q '"inbound": \["vless-in"\], "domain_suffix": \["qq.com"\], "action": "reject"' "$LANDING_CONFIG"
grep -q '"inbound": \["vless-in"\], "rule_set": \["geosite-cn"\], "action": "reject"' "$LANDING_CONFIG"
grep -q '"inbound": \["vless-in"\], "rule_set": \["geoip-cn"\], "action": "reject"' "$LANDING_CONFIG"
grep -q '"inbound": \["vless-in"\], "protocol": \["bittorrent"\], "action": "reject"' "$LANDING_CONFIG"
( ! grep -q '"probe-in".*"action": "reject"' "$LANDING_CONFIG" )
_ln_priv=$(grep -n '"ip_is_private": true' "$LANDING_CONFIG" | head -1 | cut -d: -f1)
_ln_allow=$(grep -n '"domain_suffix": \["1vps.top"\]' "$LANDING_CONFIG" | head -1 | cut -d: -f1)
_ln_block=$(grep -n '"domain_suffix": \["qq.com"\]' "$LANDING_CONFIG" | head -1 | cut -d: -f1)
_ln_cn=$(grep -n '"rule_set": \["geosite-cn"\]' "$LANDING_CONFIG" | head -1 | cut -d: -f1)
[ "$_ln_priv" -lt "$_ln_allow" ]
[ "$_ln_allow" -lt "$_ln_block" ]
[ "$_ln_allow" -lt "$_ln_cn" ]
if python3 -c 'import json' >/dev/null 2>&1; then
    python3 -m json.tool "$LANDING_CONFIG" >/dev/null
fi
)

# --- 卸载：线路机，共享核心无其他使用者时随最后一个协议移除 ---
: > "$SING_BOX_MANAGED_MARKER"
MANAGED_SING_BOX=1
ROLE=relay; TUNNEL_TYPE=tcp
uninstall_landing_files
[ ! -f "$LANDING_CONFIG" ]
[ ! -d "$LANDING_CERT_DIR" ]
[ ! -d "$LANDING_TUNNEL_CERT_DIR" ]
[ ! -f "$SING_BOX_BIN" ]
[ ! -d "$LANDING_DIR" ]

# --- 静态约束 ---
grep -q '^\[ "\$_LANDING_LIB_ONLY" = "1" \] && return 0' landing.sh
grep -q 'case "${1:-}" in' landing.sh
grep -q -- '--remote-\*|--upgrade-noninteractive) LANDING_HEADLESS=1 ;;' landing.sh
grep -q 'StrictHostKeyChecking=accept-new' landing.sh
grep -q 'ControlMaster=yes -o ControlPersist=900' landing.sh
grep -q 'BatchMode=yes' landing.sh
! grep -q 'StrictHostKeyChecking=no' landing.sh
# 落地机主机密钥变化：先不登录地探测，用户确认后才删除旧记录；
# 不能用关闭校验或丢弃 known_hosts 的方式“修好”，否则冒充落地机的中间人能截获 SSH 密码。
grep -q '^ssh_check_host_key()' landing.sh
grep -qF -- '-o PreferredAuthentications=none' landing.sh
grep -q '确认落地机重装过、信任新的主机密钥？\[y/N\]' landing.sh
( ! grep -qE 'StrictHostKeyChecking=(no|off)|UserKnownHostsFile=/dev/null' landing.sh )
! grep -qE 'sshpass|PasswordAuthentication=yes' landing.sh
! grep -qE 'net.ipv4.ip_forward|MASQUERADE|wg-quick' landing.sh
grep -q '47 4 \* \* 1 \$AUTO_UPDATE_SCRIPT' landing.sh
grep -q 'shared_service_restart vless-server /usr/local/bin/vless-server' landing.sh
grep -q 'shared_service_restart anytls-server /usr/local/bin/anytls-server' landing.sh
grep -q 'shared_service_restart proxy-server /usr/local/bin/proxy-server' landing.sh

echo "Landing validation passed."
