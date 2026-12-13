# AI Agent Development Guide

This file provides unified guidance for AI coding agents working in this repository.

## Start here

Read `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, and the relevant sections of `docs/TESTING.md` before editing. Follow `docs/RELEASE.md` for versioned releases and `docs/MAINTENANCE.md` for security, external dependency, and handoff boundaries.

## Current version

v2.6.3 (2026-12-14)

## Project overview

Proxy Suite is a collection of standalone Bash scripts for one-click deployment, management, client export, QR generation, server-side traffic blocking, diagnostics, backup and recovery for VLESS + REALITY + Vision, Hysteria 2, Shadowsocks-Rust, AnyTLS via sing-box, HTTP/SOCKS (sing-box mixed) for residential IP use cases, a relay + landing (dual-machine tunnel or single-machine dual-IP) scheme, a separate Realm TCP mid-relay (node on landing, realm forward on relay), and EUserv IPv6-only Hysteria 2 on Linux VPS. There is no build system; lightweight static validation runs locally and in GitHub Actions. Scripts are deployed via `curl | bash` from `https://raw.githubusercontent.com/everett7623/hy2/main/`; the repository slug remains `hy2` for compatibility with existing raw URLs.

## Unified entry point

After first installation, users can invoke the unified menu via the `px` command (with `sb` preserved as a compatibility symlink; never use `ps`, which shadows Linux `procps`). This shortcut is created by `install.sh` and always fetches the latest menu from GitHub `main`, falling back to local cache only when remote fetch fails.

When testing local changes to `install.sh`, run it directly (`bash install.sh`) — the `px`/`sb` command bypasses local edits.

## Script relationships

- **`install.sh`** — Remote launcher/menu and unified Server-Side Blocking Center (`block_policy_menu`). Downloads sub-scripts from the GitHub `main` branch and pipes to bash. Does NOT use local files. Bug fixes in local scripts won't take effect until pushed.
- **`hy2.sh`** — Hysteria 2 management script. Full-featured: install/upgrade/uninstall, service management, dual-IP split (`bindIPv4`), ACL server-side blocking (`apply-block`), BBR tuning, auto-update cron, firewall auto-ports, modify bandwidth/config, terminal QR codes, server tools.
- **`ss.sh`** — Shadowsocks-Rust management script. Full-featured: install/upgrade/uninstall, dual-IP split (`outbound_bind_addr`), service management, BBR tuning, auto-update cron, modify config, terminal QR codes, connection test, server tools. IPv6-first detection with WARP filtering.
- **`anytls.sh`** — Standalone shell management around sing-box >= 1.12.10 (`ANYTLS_MIN_SING_BOX`) native AnyTLS inbound. 1.12.0–1.12.9 bundle sing-anytls v0.0.8, whose session receive loop writes FIN back with a blocking control-frame write that has no deadline, so one stuck connection freezes every stream on that multiplexed session (fixed in v0.0.11 / sing-box 1.12.10); `ensure_anytls_bin` upgrades such cores. Supports dual-IP split (`inet4_bind_address`) and server-side blocking (`apply-block`). Its URI (also used for Shadowrocket and QR codes) and Mihomo exports must not carry a uTLS fingerprint (no `fp=`, no `client-fingerprint`; removed in v2.1.3) for the same client-side uTLS Chrome failure described under `landing.sh`. Only VLESS REALITY exports keep `fp=chrome`, because REALITY requires uTLS.
- **`vless.sh`** — Standalone shell management around sing-box >= 1.12.0 native VLESS inbound with TCP, REALITY, and `xtls-rprx-vision`. Supports dual-IP split (`inet4_bind_address`) and server-side blocking (`apply-block`). Generates UUID, REALITY key pair, short ID, JSON, wrapper and service files without Python.
- **`proxy.sh`** — Standalone shell management around sing-box >= 1.12.0 native `mixed` inbound (HTTP + SOCKS5 on one port). Supports dual-IP split (`inet4_bind_address`) and server-side blocking (`apply-block`). Intended as an independent protocol for residential IP / streaming-friendly egress.
- **`landing.sh`** — Relay + landing ("家宽 / 落地中转") node scheme on sing-box >= 1.12.0 (`ANYTLS_MIN_SING_BOX` 1.12.10 when `NODE_PROTO=anytls` or `TUNNEL_TYPE=tcp`). Supports three roles in `landing-meta/config.env`:
  - `ROLE=relay` / `ROLE=exit` (dual-machine tunnel via userspace WireGuard `WG_MTU=1280` + `udp_fragment: true` or TCP AnyTLS tunnel; `WG_MODE=reverse|forward`; no kernel WireGuard, `ip_forward`, iptables NAT, or system route changes).
  - `ROLE=dualip` (single-machine dual-IP mode, v2.5.0+): no tunnel or SSH; inbound listens on `INGRESS_IP` (e.g. CN2 secondary IP, exported in share links) and routes to `egress-out` (`direct` outbound with `"inet4_bind_address": "${EGRESS_IP}"`, no `bind_interface`), naturally hitting Linux source-based policy routing without modifying `ip rule`/`ip route`, verified via loopback `probe-in` (`verify_dualip_egress`).
  - Supports server-side blocking (`apply-block`) strictly scoped to the client-facing inbound (`anytls-in` / `vless-in`), never blocking `probe-in`.
  - Keep `NODE_PROTO` (`anytls` default / `vless`) and `TUNNEL_TYPE` / `WG_MODE` as separate `[1]`/`[2]` menus (never merge into a `[3]` list), keep `prompt_relay_auto_update` before `backup_current_install`, keep `StrictHostKeyChecking=accept-new` with `ssh_check_host_key` (never `StrictHostKeyChecking=no|off` or `UserKnownHostsFile=/dev/null`), never add `"detour": "direct"`, keep `TUNNEL_IP_PROBE_URLS` on HTTPS, and use `predefined` empty AAAA answers when `EXIT_HAS_IPV6=0` (never deprecated DNS rule `strategy`).
- **`realm.sh`** — Independent one-click Realm TCP mid-relay (v2.3.0): runs on relay; SSH into landing to install a sing-box AnyTLS or VLESS node; installs zhboner/realm locally for pure TCP forward (`use_udp = false`). Paths are isolated (`/etc/realm/`, `/etc/sing-box/realm-node*`, `/etc/sing-box/realm-cert/`).
- **`euservhy2.sh`** — Standalone EUserv IPv6-only Hysteria 2 script (inherits `/etc/proxy-suite/block.env` ACL rules on install). Does NOT share code with `hy2.sh`.

## `install.sh` UI and menu ordering

- `init_ui` runs once at startup: single sky-blue `TITLE_COLOR`, pure `█` 5-row `PROXY SUITE` big title (no shadow box-drawing chars `╗ ═ ║ ╚`), full `NO_COLOR` / non-TTY / `SB_ASCII` / CJK width fallback.
- Every menu entry goes through `menu_item N "text"`; menus with a `[10]` set `local MENU_KEY_WIDTH=2`.
- `get_status` must never probe the network itself (uses `/root/singbox-tools/cache/netinfo` with 30-min TTL); only main-menu `r` and `system_detect` force re-probe.
- **Main menu ordering (`main_menu()`)**: whenever adding new items, always re-sort semantically — everyday operations first (`部署与分享` → `服务管理` → `服务端拦截 / 屏蔽` → `系统检测 / BBR 优化`), periodic maintenance next (`备份 / 恢复` → `更新 / 升级中心`), and destructive `卸载 / 清理中心` strictly at the bottom right above `0 退出`. Never append new features below `卸载 / 清理中心`.

## Server-side blocking architecture (`v2.6.0+`)

- Declarative state lives in `/etc/proxy-suite/block.env` (`BLOCK_CN`, `BLOCK_BT`, `BLOCK_PRIVATE`, `BLOCK_ADS`, all `0` by default), `/etc/proxy-suite/block-domains.txt` (blacklist reject), and `/etc/proxy-suite/allow-domains.txt` (whitelist priority allow).
- Local rule files live in `/etc/sing-box/rules/` (`geosite-cn.srs`, `geoip-cn.srs`, `geosite-category-ads-all.srs` from `SagerNet/sing-geosite` & `SagerNet/sing-geoip` `rule-set` branches) and `/etc/hysteria/rules/` (`geosite.dat`, `geoip.dat` from `Loyalsoldier/v2ray-rules-dat` latest release), fetched via 3-mirror fallback with minimum byte-size validation.
- Sing-box scripts ALWAYS use `type: "local", format: "binary"` `rule_set` (never deprecated `geoip`/`geosite` fields and never bare `type: "remote"` URLs that break offline restarts). Missing `.srs`/`.dat` files are safely skipped during `write_config` so configs never fail validation.
- Weekly cron (`/usr/local/bin/proxy-suite-update-rules.sh`, Mondays 03:47) refreshes existing rule files and only restarts active services when `cmp -s` detects an actual update.

## No shared library

Common helpers (color vars, system detection, service wrappers, block policy readers) are duplicated across each script. There is no `source` or `include`. When adding a utility, replicate it — do not refactor into a shared runtime file.

## Every script has these quirks (don't remove them)

1. **Bash bootstrap**: re-execs via `exec bash "$0" "$@"` to ensure bash (Alpine ships `sh` by default).
2. **CRLF guard**: `grep -q $'\r' "$0"` → `sed -i 's/\r$//'` → re-exec.
3. **TTY fix**: `[ ! -t 0 ] && [ -c /dev/tty ] && exec < /dev/tty` — required when piped via `curl | bash`.
4. **No `grep -oP` anywhere** — all extraction uses POSIX `awk`/`cut`/`sed` for BusyBox compatibility.
5. **No `${var,,}` / `${var^^}` bash4+ syntax** — use `tr '[:upper:]' '[:lower:]'` for bash 3.x compatibility.
6. **`check_root()`** — every script exits if not running as root.
7. **`change_password()` / config mutation** — never use bare `sed -i 's|password:.*|...|'`; scope edits with block-aware `awk`.
8. **`service_restart()` must dispatch on `$INIT_SYS`** — use `systemctl restart` / `rc-service restart` when available.
9. **NAT detection requires `command -v ip` guard**.
10. **`head -c` is non-POSIX** — use `dd bs=N count=1 2>/dev/null`.
11. **`euservhy2.sh` must keep its bash bootstrap** and uses `NC` instead of `PLAIN`.

## Version synchronization requirement

Every commit that changes code, tests, or documentation MUST increment the unified project version (`PATCH` / `MINOR` / `MAJOR`) and synchronize ALL of the following locations before pushing:

- File headers (version and date) in all nine scripts
- Menu display versions in `install.sh`, `hy2.sh`, `ss.sh`, `anytls.sh`, `vless.sh`, `proxy.sh`, `landing.sh`, `realm.sh`
- `script_version` metadata written by `install.sh` backup
- `SCRIPT_VERSION` in `euservhy2.sh`
- `EXPECTED_VERSION` in `tests/validate_scripts.sh`
- Current version, date, and update summary in `README.md`
- Top entry in `CHANGELOG.md`
- Current version in `AGENTS.md`

Fastest way to verify no stale version string remains:

```bash
grep -rnF "v2.6.3" --include="*.sh" --include="*.md" --include="*.bash" . | grep -v CHANGELOG.md
```

## Testing and validation

One command runs everything (no VPS, root, or real services required; runs on Linux and Windows Git Bash):

```bash
bash tests/validate_scripts.sh
git diff --check  # detect trailing whitespace and CRLF
```

`tests/validate_scripts.sh` is a strict regression lock:
- Renaming functions, reordering menus, or changing pinned Chinese strings requires updating the matching assertion in the same commit.
- Never delete a `! grep -q` negative assertion without reading its Chinese comment explaining the past bug it prevents.
- Extracts and syntax-checks generated cron/wrapper heredocs (`SB_EOF`, `RULES_EOF`, `AUTOUPDATE_EOF`).
- Asserts `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, all four `docs/*.md`, and all seven referenced screenshots exist.
- Library mode (`EXPORT_LIB_ONLY=1` for `hy2.sh`/`ss.sh`/`euservhy2.sh`, `<PROTO>_LIB_ONLY=1` for `anytls.sh`/`vless.sh`/`proxy.sh`/`landing.sh`) must remain intact for hermetic testing.

## CLI action arguments

Protocol scripts dispatch `$1`:
```
install | info|node|export|all | uri|link | mihomo|clash | surfboard | shadowrocket
| loon | quantumult|quantumultx | qrcode|qr | manage|service|config | apply-block
| upgrade|update | uninstall|remove | menu|""
```
(`vless.sh`, `proxy.sh`, `landing.sh` also support `diagnose`; `anytls.sh`, `vless.sh`, `proxy.sh`, `landing.sh` also handle `--upgrade-noninteractive` before the main `case` block.)

## Shared sing-box core coordination (anytls / vless / proxy / landing)

- Mutual exclusion via `/var/lock/sing-box-tools-upgrade.lock` (flock + mkdir fallback); staggered Monday cron minutes: rules 03:47, AnyTLS 04:17, VLESS 04:27, proxy 04:37, landing 04:47.
- Pre-flight `sing-box check` against *every* `/etc/sing-box/*.json` before replacing `/usr/local/bin/sing-box`.
- Cross-restart every active consumer after core replacement, rolling back all on any failure.
- Ownership tracked via `/etc/sing-box/.singbox-tools-managed`.
- `ensure_outbound_bind()` preserves explicit `inet4_bind_address` (dual-IP mode) and only refreshes `bind_interface`.

## Git commit guidelines

- Do NOT add `Co-Authored-By:` or any AI attribution to commit messages.
- Commit subject and body should use Simplified Chinese; type prefixes (`feat:`, `fix:`, `chore:`, `docs:`) remain in English.
- One commit per logical change.
- Never commit credentials, real IPs, VPS logs, private keys, or `public/`.
