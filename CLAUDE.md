# AI Development Guide

This file provides guidance to AI development assistants (Claude Code, Cursor, GitHub Copilot, Windsurf, etc.) when working with code in this repository.

## Start here

Read `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, and the relevant sections of `docs/TESTING.md` before editing. Follow `docs/RELEASE.md` for versioned releases and `docs/MAINTENANCE.md` for security, external dependency, and handoff boundaries.

## Current version

v2.5.6 (2026-12-12)

## Project overview

Sing-box Multi-Protocol Tools is a collection of standalone Bash scripts for one-click deployment, management, client export, QR generation, diagnostics, backup and recovery for VLESS + REALITY + Vision, Hysteria 2, Shadowsocks-Rust, AnyTLS via sing-box, HTTP/SOCKS (sing-box mixed) for residential IP use cases, a relay + landing (residential exit) scheme over userspace WireGuard or TCP AnyTLS tunnel, a separate Realm TCP mid-relay (node on landing, realm forward on relay), and EUserv IPv6-only Hysteria 2 on Linux VPS. There is no build system; lightweight static validation runs locally and in GitHub Actions. Scripts are deployed via `curl | bash` from `https://raw.githubusercontent.com/everett7623/hy2/main/`; the repository slug remains `hy2` for compatibility with existing raw URLs.

## Unified entry point

After first installation, users can invoke the unified menu via `sb` command. This shortcut is created by `install.sh` and always fetches the latest menu from GitHub `main`, falling back to local cache only when remote fetch fails.

When testing local changes to `install.sh`, run it directly (`bash install.sh`) — the `sb` command bypasses local edits.

## Script relationships

- **`install.sh`** — Remote launcher/menu. Downloads sub-scripts from the GitHub `main` branch and pipes to bash. Does NOT use local files. Bug fixes in local scripts won't take effect until pushed.
- **`hy2.sh`** — Hysteria 2 management script. Full-featured: install/upgrade/uninstall, service management, BBR tuning, auto-update cron, firewall auto-ports, modify bandwidth/config, terminal QR codes, server tools.
- **`ss.sh`** — Shadowsocks-Rust management script. Full-featured: install/upgrade/uninstall, service management, BBR tuning, auto-update cron, modify config, terminal QR codes, connection test, server tools. IPv6-first detection with WARP filtering.
- **`anytls.sh`** — Standalone shell management around sing-box >= 1.12.10 (`ANYTLS_MIN_SING_BOX`) native AnyTLS inbound. 1.12.0–1.12.9 bundle sing-anytls v0.0.8, whose session receive loop writes FIN back with a blocking control-frame write that has no deadline, so one stuck connection freezes every stream on that multiplexed session (fixed in v0.0.11 / sing-box 1.12.10); `ensure_anytls_bin` upgrades such cores. Generates JSON, TLS certificates, wrapper and service files without Python. Its URI (also used for Shadowrocket and QR codes) and Mihomo exports must not carry a uTLS fingerprint (no `fp=`, no `client-fingerprint`; removed in v2.1.3) for the same client-side uTLS Chrome failure described under `landing.sh`. Only VLESS REALITY exports keep `fp=chrome`, because REALITY requires uTLS.
- **`vless.sh`** — Standalone shell management around sing-box >= 1.12.0 native VLESS inbound with TCP, REALITY, and `xtls-rprx-vision`. Generates UUID, REALITY key pair, short ID, JSON, wrapper and service files without Python.
- **`proxy.sh`** — Standalone shell management around sing-box >= 1.12.0 native `mixed` inbound (HTTP + SOCKS5 on one port). Generates JSON with username/password users, optional `bind_interface` direct outbound, wrapper and service files without Python. Intended as an independent protocol for residential IP / streaming-friendly egress.
- **`landing.sh`** — Relay + landing ("线路机 + 落地机 / 家宽机") node scheme on sing-box >= 1.12.0; `singbox_min_version` raises that to `ANYTLS_MIN_SING_BOX` (1.12.10, same reason as `anytls.sh`) when `NODE_PROTO=anytls` or `TUNNEL_TYPE=tcp`. Tunnel transport is `TUNNEL_TYPE` in `landing-meta/config.env`: `wireguard` (default / missing key) or `tcp` (v2.3.0 AnyTLS tunnel for UDP-blocked VPS; forward-only this release). The deploy menu asks transport first (`[1]` WireGuard / `[2]` TCP), then connection mode. The relay asks about its own weekly core auto-update (`prompt_relay_auto_update`, default yes, asked before `backup_current_install`) and only writes the cron after `--remote-exit-commit` (`apply_relay_auto_update`), so a rolled-back deploy never leaves one; the landing side's `AUTO_UPDATE` choice is separate. The relay runs one client-facing node inbound chosen at deploy time by `NODE_PROTO` in `landing-meta/config.env`: `anytls` (default for new deploys since v2.0.61; tag `anytls-in`, generated alphanumeric `ANYTLS_PASSWORD`, self-signed cert in `/etc/sing-box/landing-cert/` that a keep-parameters redeploy reuses so pinned fingerprints stay valid) or `vless` (VLESS REALITY Vision, tag `vless-in`; a missing key means vless, for old deploys). The protocol menu is its own `[1]`/`[2]` step before the connection-mode menu — protocol (client → relay) and `WG_MODE` / `TUNNEL_TYPE` (relay ↔ landing) are independent, so never merge them into one list. Only the inbound block differs; the DNS / route rules reference `${_node_tag}`, and the VLESS output must stay byte-identical to pre-v2.0.61 configs. Exclave's `anytls://` parser reads only `sni` and `insecure=1` and rejects `security=reality`, so AnyTLS over REALITY is not an option. AnyTLS exports must not carry a uTLS fingerprint (no `fp=` in the URI, no `client-fingerprint` in Mihomo): with uTLS Chrome, new AnyTLS sessions intermittently fail with "failed to create session: tls: first record does not look like a TLS handshake" (~1.6% locally on sing-box 1.14.3, 0 with standard TLS; seen in v2rayN), and v2rayN only enables uTLS when the link has `fp`. v2rayN's "AllowInsecure 已启用，但未提供证书" warning for self-signed `insecure=1` links cannot be fixed by the link: for the sing-box core (AnyTLS) v2rayN only drops `insecure` when the node stores a full PEM (`NodeValidator`, `SingboxOutboundService`), no URI parameter fills that field, and `pcs` only reaches Xray's `pinnedPeerCertSha256`. 「获取证书」 fetches the cert over the network (trust on first use — a MITM at that moment gets pinned), so `print_v2rayn_certificate_guide` (both `anytls.sh` and `landing.sh`) prints the fingerprint in v2rayN's display format (uppercase hex, no colons) to compare against, and the server's own PEM (first certificate only, `all` mode only) to paste into 「完整证书（链）」. Never tell users the fetch alone makes the node safe. An empty `padding_scheme` equals the default and fixes nothing. The node inbound's traffic (plus the loopback probe inbound) is explicitly routed to a userspace WireGuard endpoint (`system: false`) to the landing machine, with route `final` = `direct`. Tunnel direction is `WG_MODE` in `landing-meta/config.env`: `reverse` (default for new deploys when the relay has a non-NAT public IPv4) makes the relay listen on `WG_PORT`/UDP with a peer that has no address, and the landing machine dials `RELAY_HOST:WG_PORT` with keepalive — no inbound port or port forwarding on the landing side, IP changes are handled by WireGuard roaming; `forward` (missing key = forward, for old deploys) is the original relay-dials-landing layout. Never add `"detour": "direct"` to dial fields: the `direct` outbound has no options, and sing-box fails such dials at runtime with "detour to an empty direct outbound" while `sing-box check` still passes. Keep the tunnel egress probes (`TUNNEL_IP_PROBE_URLS`) on HTTPS: `http://1.1.1.1` always 301-redirects and never yields `ip=`, which rolled back every deploy in v2.0.52–v2.0.53 even though the tunnel worked (its certificate carries IP SANs, so normal verification is fine). Keep `WG_MTU=1280`: sing-box sets DF (`IP_PMTUDISC_DO`) on WireGuard sockets unless `udp_fragment` is enabled, so with the old 1380 (outer packet ~1420 bytes) any smaller path MTU silently dropped full-size packets — Telegram, latency tests and the small deploy probes all passed while browsers' two-packet ClientHellos and uploads stalled (v2.0.44–v2.0.54). `verify_exit_egress` therefore re-probes the URL that just succeeded with a `TUNNEL_PAD_BYTES` request header, and `ensure_reality_handshake_direct` (name kept from the VLESS era; it detects relay configs by `"tag": "wg-out"`, never by REALITY's `"handshake"`, so AnyTLS relays heal too) rewrites relays whose `"mtu"` differs or that lack `"udp_fragment": true`; changing only the relay is enough because in-tunnel TCP MSS takes the smaller side. Both endpoint templates set `"udp_fragment": true` (v2.0.56): it clears DF like kernel WireGuard does (which is why provider guides get away with MTU 1420), so paths smaller than the ~1324-byte outer packet fragment instead of black-holing. Keep both — do not raise the MTU just because fragmentation is allowed. The deploy menu has exactly two connection modes (`[1]` reverse, `[2]` forward; cloud-panel vs router port-forward are the same forward mode). After egress verification, `check_node_port_from_exit` has the landing machine (outside China) TCP-connect to the relay's node port: a panel / security group that blocks it otherwise yields a "successful" deploy whose clients just time out with nothing in the relay log. It only warns (no rollback). On dual-stack relays `show_config` gives only the IPv4 node a QR code; the IPv6 node is a labelled backup link. The relay hijacks clients' plaintext DNS (`{ "inbound": ["${_node_tag}"], "port": 53, "action": "hijack-dns" }`, TCP and UDP, placed before `resolve`) and DNS-routes it to `exit-dns`; when `EXIT_HAS_IPV6=0` a DNS rule answers `query_type: AAAA` with an empty `predefined` response. This is the real fix for "Telegram works, web/YouTube don't": IPv6-enabled clients (Exclave's default remote DNS is `tcp://1.1.1.1`) otherwise connect to IPv6 literals that the IPv4-only exit refuses, and a destination IP can't be turned back into a domain on the server (sing-box removed `sniff_override_destination` in 1.13). Never use the DNS rule action `strategy` for this: it is deprecated in 1.14 and removed in 1.16, so the weekly core auto-update would break the config. Lookups with an explicit server (REALITY `domain_resolver`, the `resolve` action) bypass DNS rules and are unaffected. In `reverse` mode a single "no known endpoint for peer" on the relay is normal (first packet beats the landing machine's next handshake). After a relay restart (menu restart, core upgrade, reboot), repeats every ~5 s are also expected until the landing machine's next WireGuard handshake. The restarted relay has no endpoint for the peer and cannot initiate. Persistent keepalives never trigger a handshake, so the landing machine only re-handshakes on its rekey timer: recovery took 19 s and 125 s locally on 1.14.4, typically ≤ 2 min and at worst ~3 min. A landing-machine restart recovers at once because it dials on start. Outside that window, repeats mean the landing machine never connected. When the landing address is a hostname, a cron watchdog (`/usr/local/bin/landing-watchdog.sh`, every 2 min) restarts the relay on DNS change, because sing-box resolves WireGuard peer hostnames only at startup; the landing machine runs a WireGuard endpoint inbound with a `direct` outbound. No kernel WireGuard, `ip_forward`, iptables NAT or system route changes on either side. Run only on the relay: it SSHes (OpenSSH ControlMaster, password read by ssh itself) into the landing machine, uploads itself and runs `--remote-exit-install|commit|abort|uninstall|upgrade|status`. `ssh_open_master` first runs `ssh_check_host_key`, a no-login probe (`BatchMode=yes`, `PreferredAuthentications=none`, stderr captured): when the landing machine was reinstalled (`REMOTE HOST IDENTIFICATION HAS CHANGED`) it shows the new fingerprint and removes the stale `known_hosts` entry (`ssh-keygen -R`, `[host]:port` for non-22 ports, `.old` backup) only after the user answers y. Never auto-trust: `StrictHostKeyChecking=no|off` and `UserKnownHostsFile=/dev/null` are test-forbidden, because a host impersonating the landing machine would capture the SSH password. Connection errors (`ssh: connect to host…`) fail fast from the probe instead of timing out twice. The landing side keeps a pending rollback until the relay has verified the egress IP through a loopback-only authenticated `mixed` probe inbound. One service `landing-server`; the role is stored as `ROLE=relay|exit|dualip` in `landing-meta/config.env`. In `ROLE=dualip` (single-machine dual-IP mode, v2.5.0), no tunnel or SSH is needed: the inbound listens on `INGRESS_IP` (e.g. CN2 secondary IP, also exported in share links) and routes to `egress-out` (`direct` outbound with `"inet4_bind_address": "${EGRESS_IP}"`, no `bind_interface`), naturally hitting Linux source-based policy routing on single-NIC or multi-NIC dual-IP VPS without modifying `ip rule`/`ip route`, verified via loopback `probe-in` (`verify_dualip_egress`). Standalone scripts (`anytls.sh`, `vless.sh`, `proxy.sh`, `hy2.sh`, `ss.sh`) also offer optional dual-IP split (`prompt_dualip_split`) only when ≥2 local public IPv4 addresses are detected, using `inet4_bind_address` / `bindIPv4` / `outbound_bind_addr` (with `ensure_outbound_bind` preserving `inet4_bind_address`).
- **`realm.sh`** — Independent one-click Realm TCP mid-relay (v2.3.0): run on the relay; SSH into the landing machine to install a sing-box AnyTLS or VLESS node; install zhboner/realm locally for pure TCP forward (`use_udp = false`). Share links use the relay public IP + `RELAY_LISTEN_PORT`; egress is the landing machine. Paths are isolated (`/etc/realm/`, `/etc/sing-box/realm-node*`, `/etc/sing-box/realm-cert/`). Same SSH host-key probe as `landing.sh` (`ssh_check_host_key`, `StrictHostKeyChecking=accept-new` only). Not a substitute for `landing.sh` WireGuard/TCP tunnel — menu item is separate.
- **`euservhy2.sh`** — Standalone EUserv IPv6-only script. Does NOT share code with hy2.sh.

## `install.sh` references

`install.sh` points to `hy2.sh`, `ss.sh`, `anytls.sh`, `vless.sh`, `proxy.sh`, `landing.sh`, `realm.sh`, and `euservhy2.sh` on the GitHub `main` branch. `landing.sh` / `realm.sh` are reached from `select_protocol_and_run` as `[6]`/`[7]` (shifted when HTTP/SOCKS is hidden), service management `[10]`/`[11]`, update centre and uninstall centre; both are intentionally not part of the batch upgrade/uninstall loops because upgrade/uninstall can prompt for the landing machine's SSH password.

`install.sh` downloads sub-scripts to a temp file (`mktemp /tmp/hy2_sub_XXXXXX.sh`) then runs `bash "$_tmp"` — it never sources local files. To test local edits, run the sub-script directly (e.g., `bash hy2.sh`) rather than going through `install.sh`.

`install.sh` UI (v2.1.0): `init_ui` runs once at startup. It sets the colour-block variables and a single `TITLE_COLOR` (sky blue, 256-colour 39). The user rejected the v2.1.0 per-row gradient as banded and ugly, and the title font uses only `█`, because shadow strokes (`╗ ═ ║`) render as broken lines in common terminal fonts; tests lock both. It also clears every colour for `NO_COLOR` or non-TTY output, and switches the `GLYPH_*` box/dot characters to ASCII when `SB_ASCII=1` or when `terminal_ambiguous_wide` (a DSR cursor-position probe) finds them rendered double-width, as CJK-configured terminals do. Every menu entry goes through `menu_item N "text"`, never a raw `echo -e "  [N] …"`; tests pin the `menu_item` strings, and menus with a `[10]` set `local MENU_KEY_WIDTH=2`. Separators come from `print_rule`, which counts iterations rather than using `${#var}` because C-locale bash counts bytes. `get_status` must never probe the network itself: it calls `load_net_info`, which serves public IP / country from `/root/singbox-tools/cache/netinfo` (30-minute TTL, validated before display). Only the main-menu `r` key and `system_detect` force a re-probe. `main_menu` calls `get_status` before `show_header`, because the header's running/stopped/not-installed counts come from it. The version-display assertion pins the `PROXY SUITE … ${EXPECTED_VERSION}` header line.

## No shared library

Common helpers (color vars, system detection, service wrappers) are copy-pasted across every script. There is no `source` or `include`. When adding a utility, replicate it — do not refactor into a shared file.

## Every script has these quirks (don't remove them)

1. **Bash bootstrap**: re-execs via `exec bash "$0" "$@"` to ensure bash (Alpine ships `sh` by default).
2. **CRLF guard**: `grep -q $'\r' "$0"` → `sed -i 's/\r$//'` → re-exec. Any edit introducing CRLF will auto-fix at runtime on Linux.
3. **TTY fix**: `[ ! -t 0 ] && [ -c /dev/tty ] && exec < /dev/tty` — required when piped via `curl | bash`.
4. **No `grep -oP` anywhere** — all extraction uses `awk`/`cut` for busybox grep compatibility.
5. **No `${var,,}` bash4+ syntax** — use `tr '[:upper:]' '[:lower:]'` or dual-condition checks for bash 3.x compatibility.
6. **`check_root()`** — every script exits if not running as root.
7. **`change_password()` / config mutation** — never use bare `sed -i 's|password:.*|...|'` for config edits. Always scope with `awk` using block-detection (`/^auth:/` → `in_auth=1`, `/^[^[:space:]]/` → `in_auth=0`) to avoid corrupting other sections that may add password fields in future Hysteria versions.
8. **`service_restart()` must dispatch on `$INIT_SYS`** — use `systemctl restart` / `rc-service restart` when available instead of stop+sleep+start. The sleep-based approach is racy on slow VPS.
9. **NAT detection requires `command -v ip` guard** — without it, missing `iproute2` causes false NAT positives.
10. **`head -c` is non-POSIX** — use `dd bs=N count=1 2>/dev/null` for portable byte-limited reads.
11. **`euservhy2.sh` must keep its bash bootstrap** — don't let it regress.

## Feature matrix

| Feature | hy2.sh | ss.sh | anytls.sh | vless.sh | proxy.sh | euservhy2.sh |
|---------|--------|-------|-----------|----------|----------|-------------|
| Install / upgrade / uninstall | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Service management (start/stop/restart) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| View logs | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Node info / share links | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Client export | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| BBR tuning | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Auto-update | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| Firewall auto-ports | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Modify bandwidth/config | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Terminal QR code (qrencode) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Server tools sub-menu | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| IPv4/IPv6 switch | — | ✅ | — | — | — | — |
| Connection test | — | ✅ | — | — | — | — |

## Installation port defaults

| Protocol | Default | NAT support |
|----------|-------------|-------------|
| VLESS REALITY | Random unused `10000-65535/TCP` | Custom external port supported |
| AnyTLS | Random unused `10000-65535/TCP` | Uses the configured public port |
| Hysteria 2 | Random unused `10000-65535/UDP` | Custom external port supported |
| Shadowsocks | Random unused `10000-65535/TCP+UDP` | Custom external port supported |
| HTTP/SOCKS | Random unused `10000-65535/TCP` | Custom external port supported |

The generated value is only the interactive default. Users can still enter an explicit port, and NAT VPS external mappings remain provider-controlled.

## VLESS REALITY target selection

During installation, `vless.sh` offers two SNI sources. The default keeps the existing random Apple, Amazon, AMD, Mozilla, NVIDIA, and Samsung candidate pool with parallel reachability probes (Microsoft and Cloudflare were removed in v2.0.60; `landing.sh` and AnyTLS's default SNI use the same six). The optional custom SNI flow accepts any user-entered domain and validates syntax plus TLS 1.3 reachability over the active address-family strategy. It also provides `bgp.tools` lookup links as an optional way to find candidates; do not scrape its HTML or trust datacenter-default PTR names automatically.

REALITY targets are only used for handshake camouflage — they do NOT carry client download traffic after the handshake. Users can manually specify alternative valid domains and ports during installation or config modification.

The script also provides a diagnostic entry point. When the current REALITY target is unreachable under the active address-family strategy, it can interactively re-select a big-tech or custom SNI and write it back with backup/rollback:
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/everett7623/hy2/main/vless.sh) diagnose
```


### Version increment policy

Choose the next version from the user-visible scope of the change:

- `PATCH` (`v2.0.x+1`): bug fixes, compatibility fixes, formatting corrections, tests, and documentation updates that do not add behavior.
- `MINOR` (`v2.x+1.0`): backward-compatible user-facing features, new protocol/export modes, or new operational flows.
- `MAJOR` (`v3.0.0`): breaking changes to commands, configuration, exports, compatibility, or removal of supported behavior.

If one change spans categories, use the highest applicable level. Every release commit must update the current version and date in all synchronized locations, add a top `CHANGELOG.md` entry, and update the README summary. Run the repository version grep and `bash tests/validate_scripts.sh` before pushing.
## Version synchronization requirement

Every commit that changes code, tests, or documentation MUST increment the unified project version and synchronize ALL of the following locations before pushing — do NOT defer version updates until a GitHub Release is created:

- File headers (version and date) in all nine scripts
- Menu display versions in `install.sh`, `hy2.sh`, `ss.sh`, `anytls.sh`, `vless.sh`, `proxy.sh`, `landing.sh`
- `script_version` metadata written by `install.sh` backup
- `SCRIPT_VERSION` in `euservhy2.sh`
- `EXPECTED_VERSION` in `tests/validate_scripts.sh`
- Current version, date, and update summary in `README.md`
- Top entry in `CHANGELOG.md`
- Protocol-specific test expectations when changing AnyTLS (`validate_anytls.sh`), VLESS (`validate_vless.sh`), HTTP/SOCKS (`validate_proxy.sh`), or landing relay (`validate_landing.sh`)
- `.github/copilot-instructions.md` and `.windsurfrules` restate the version inline; `.cursorrules` does not. `validate_scripts.sh` does NOT check these three files, so they drift silently — grep for the old version string across the repo before committing.

See `CONTRIBUTING.md` and `docs/RELEASE.md` for the complete checklist.

Fastest way to find every location that still holds the old version:

```bash
grep -rnF "v2.5.6" --include="*.sh" --include="*.md" --include="*.bash" . | grep -v CHANGELOG.md
```

## Testing and validation

One command runs everything:
```bash
bash tests/validate_scripts.sh
git diff --check  # detect trailing whitespace and CRLF
```

`tests/validate_scripts.sh` is the single entry point and its final section invokes every other
validator (`validate_recovery.sh dns`, `validate_restore.sh`, `validate_anytls.sh`,
`validate_autoupdate.sh`, `validate_vless.sh`, `validate_proxy.sh`, `validate_landing.sh`, `validate_hy2_network.sh`,
`validate_ss_network.sh`).
Running the sub-scripts directly is only useful for faster iteration on one protocol.

**None of these need a VPS, a running service, root, or a real config.** Every validator sources
its target in library mode (see below) and mocks `ip`, `curl`, `systemctl`, `cp` and friends, so
the whole suite completes in seconds on any machine — including Windows git-bash. There is no
excuse for skipping it.

```bash
bash tests/validate_recovery.sh              # all subsets: anytls, vless, proxy, dns
bash tests/validate_recovery.sh vless        # bind-refresh + rollback for one protocol
bash tests/validate_restore.sh               # backup-archive validation for restore_config
bash tests/validate_autoupdate.sh            # generated cron scripts: mirror fallback, tag validation
bash tests/validate_anytls.sh                # AnyTLS config structure, cert paths, wrapper
bash tests/validate_vless.sh                 # VLESS UUID, REALITY keys, JSON, shared core
bash tests/validate_proxy.sh                 # mixed inbound, users, bind_interface, wrapper
bash tests/validate_landing.sh               # relay/exit JSON, WireGuard keys, egress check, 2-phase rollback
bash tests/validate_hy2_network.sh           # hy2 IP validation, WARP filtering, downloader
bash tests/validate_ss_network.sh            # ss IP validation, WARP filtering, downloader

# Optional: also run `sing-box check` on the generated VLESS JSON
REAL_SING_BOX_BIN=/path/to/sing-box bash tests/validate_vless.sh
```

GitHub Actions (`.github/workflows/shell-checks.yml`) runs `bash tests/validate_scripts.sh` on
every push and PR — that is the entire CI. `.gitattributes` forces `eol=lf` on `*.sh`, `*.bash`,
`*.md`, `*.yml`, `*.yaml`.

VPS integration tests (install, upgrade, rollback, uninstall, firewall, service) must be run
manually on disposable instances — no CI automation exists for runtime behavior.

## The test suite is a regression lock, not a linter

This is the highest-friction fact about the repo. `tests/validate_scripts.sh` contains ~244
`grep -q` assertions and ~40 negative `! grep -q` assertions pinned to **literal source text**:
function names, Chinese menu strings, menu item numbering, cron minute fields, prompt ordering,
and heredoc bodies. It is a change-detector by design.

Consequences when editing:

- Renaming a function, reordering a menu, or rewording a Chinese UI string **will fail the
  build**. Update the matching assertion in `tests/validate_scripts.sh` in the same commit.
- The `! grep -q` assertions forbid re-introducing specific past bugs (dead-IPv6 dialing, stale
  `mkdir` upgrade locks, `exec` in the `sb` wrapper leaking temp files, NAT64 DNS that cannot roll
  back, `upgrade_core || true` swallowing failures). Each carries a Chinese comment explaining the
  original bug — **read that comment before "fixing" a failing negative assertion.** If one fires,
  you almost certainly reintroduced the bug rather than found a stale test.
- It also asserts that `README.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `CHANGELOG.md` and all four
  `docs/*.md` exist and are non-empty, and that the seven `docs/assets/screenshots/*.png` files
  exist **and are referenced from `README.md`**. Deleting or renaming a doc or screenshot breaks CI.
  Screenshots go into the public repo: crop out node links / QR codes and solid-mask every IP,
  hostname and key before adding one (raw captures in a local `public/img` are never committed).
- It extracts the auto-update heredoc from each protocol script and the `sb` shortcut heredoc from
  `install.sh`, then runs `bash -n` on the extracted text — generated scripts are syntax-checked too.
- `tests/helpers/validators.bash` and `tests/helpers/generators.bash` are bats-core style helper
  libraries (no `.bats` files exist yet). They are still syntax- and CRLF-checked as
  `HELPER_SCRIPTS`, so they must stay valid bash.

## Library mode (`*_LIB_ONLY`) — how the scripts stay testable

Every script can be `source`d as a pure function library with no side effects, which is the only
reason hermetic tests are possible. The guard also suppresses the TTY fix and CRLF guard.

Two naming conventions coexist — **do not unify them**, `validate_scripts.sh` greps for the
per-protocol tokens:

| Script | Variable | Guard style |
|--------|----------|-------------|
| `hy2.sh`, `ss.sh`, `euservhy2.sh` | `EXPORT_LIB_ONLY=1` | entry block wrapped in `if [ "${EXPORT_LIB_ONLY:-0}" != "1" ]; then … fi` |
| `anytls.sh` | `ANYTLS_LIB_ONLY=1` | `[ "$_ANYTLS_LIB_ONLY" = "1" ] && return 0` before the entry block |
| `vless.sh` | `VLESS_LIB_ONLY=1` | `[ "$_VLESS_LIB_ONLY" = "1" ] && return 0` |
| `proxy.sh` | `PROXY_LIB_ONLY=1` | `[ "$_PROXY_LIB_ONLY" = "1" ] && return 0` |
| `landing.sh` | `LANDING_LIB_ONLY=1` | `[ "$_LANDING_LIB_ONLY" = "1" ] && return 0` |

```bash
VLESS_LIB_ONLY=1 . ./vless.sh   # functions available, nothing executed
```

Tests override path constants after sourcing (`VLESS_CONFIG`, `VLESS_META`, …) and redefine
functions like `service_restart`, `check_config`, `get_native_egress_interface` to drive failure
paths. Keep new logic in named functions and read paths from the module-level constants, or it
becomes untestable.

## CLI action arguments

`install.sh` does not drop users into sub-script menus — it passes an action as `$1`. Every
protocol script dispatches the same verb set, so keep the `case` block in sync when adding one:

```
install | info|node|export|all | uri|link | mihomo|clash | surfboard | shadowrocket
| loon | quantumult|quantumultx | qrcode|qr | manage|service|config
| upgrade|update | uninstall|remove | menu|""
```

`vless.sh` adds `diagnose|check|health`. `euservhy2.sh` uses `do_install` / `show_node_info`
instead of the `install_*` / `show_config` names. Unknown verbs must exit 1 with the usage line.

`landing.sh` adds `diagnose|check|health` and the SSH-only `--remote-exit-*` verbs, which skip the TTY fix and must stay non-interactive.

`anytls.sh`, `vless.sh`, `proxy.sh` and `landing.sh` also accept **`--upgrade-noninteractive`**, handled by a
dedicated branch *before* the normal `case` dispatch. Their auto-update cron re-downloads the
latest script from GitHub and invokes exactly this flag — deleting or renaming it silently
breaks unattended updates for all three protocols.

The two auto-update architectures differ, and this matters when fixing upgrade logic:

| Scripts | Cron does | Consequence |
|---------|-----------|-------------|
| `anytls.sh`, `vless.sh`, `proxy.sh` | downloads latest script, runs `--upgrade-noninteractive` | always picks up main-script fixes |
| `hy2.sh`, `ss.sh` | runs a self-contained snapshot written into `/usr/local/bin/*-autoupdate.sh` at install time | **frozen** — main-script fixes never reach it; patch the `AUTOUPDATE_EOF` heredoc too |

## Shared sing-box core coordination (anytls / vless / proxy / landing)

The four sing-box scripts share one `/usr/local/bin/sing-box` binary and one `/etc/sing-box`
directory, so upgrading any one of them can break the others. This is the most dangerous area
in the repo. The protocol is:

- **Mutual exclusion** — all three take `/var/lock/sing-box-tools-upgrade.lock` (flock, with a
  `${LOCK}.d` mkdir fallback that reclaims a stale directory via `find -maxdepth 0 -mmin -5`).
  Auto-update cron minutes are deliberately staggered: AnyTLS 04:17, VLESS 04:27, proxy 04:37, landing 04:47 Mon.
- **Pre-flight validation** — a candidate binary must pass `check` against *every* existing
  `/etc/sing-box/*.json`, not just the caller's own, before the atomic replace.
- **Cross-restart** — after replacing the core, restart every consumer that was running before the
  upgrade, via `shared_vless_service_restart()` / `shared_anytls_service_restart()` /
  `shared_proxy_service_restart()` / `shared_landing_service_restart()` (proxy.sh and landing.sh use
 the generic `shared_service_restart <name> <bin>`). If any fails, roll the core back and restore prior states.
- **Ownership** — `/etc/sing-box/.singbox-tools-managed` marks the core as project-installed so
  the *last* protocol uninstalled can remove it, in any uninstall order. Never delete shared files
  another protocol still owns.
- **`ensure_outbound_bind()`** — present in all three; refreshes/heals `bind_interface` on install,
  upgrade and from the tools menu, with its own backup, config check, health check and rollback.
  It runs even when the core is already at the latest version. Rollback failure must preserve the
  `.bind.*` backup and report its path rather than claim success.

## Client export formats

Each protocol script generates different client config formats. Use the protocol menu's "Client export" or "Node info" option.

| Format | HY2 | SS | AnyTLS | VLESS | Proxy |
|--------|-----|----|---------| ------|-------|
| URI | ✅ | ✅ | ✅ | ✅ | HTTP + SOCKS5 |
| Mihomo / Clash Meta | ✅ | ✅ | ✅ | ✅ | — |
| Surfboard | ✅ | ✅ | ✅ | — | — |
| Shadowrocket | ✅ | ✅ | ✅ | ✅ URI only | URI |
| Loon | ✅ | ✅ | ✅ | ✅ | — |
| Quantumult X | — | ✅ | — | ✅ | — |
| Terminal QR code | ✅ | ✅ | ✅ | ✅ | SOCKS5 only |

"✅" indicates the script provides that format or compatible URI — it does NOT guarantee support across all historical client versions. Throne and Sing-box/SFA client JSON exports are not currently provided.

## SS-2022 clock caveat

`2022-blake3-aes-256-gcm` requires accurate system time. If users report timeout issues, the likely cause is clock drift, not a bug. The script attempts `ntpdate` but does not enforce it.

## EUserv script unique patterns

- Temporary NAT64 DNS swap (`2001:67c:2b0::4`) to pull IPv4 resources from IPv6-only VPS.
- Multi-tier download fallback: GitHub CDN → official → IPv6 direct → NAT64+GitHub → ghproxy mirror.
- Post-download ELF binary validation to prevent segfault from corrupted downloads.
- `trap restore_dns EXIT INT TERM` set inside `enable_nat64_dns()` — DNS always recovers on interrupt.
- Uses `NC` (No Color) for reset instead of `PLAIN` — don't mix color var naming when copy-pasting from this script.

## Installation artifacts (Linux VPS paths)

| Component | Path |
|-----------|------|
| Hysteria 2 binary | `/usr/local/bin/hysteria` |
| Hysteria 2 config | `/etc/hysteria/config.yaml` |
| Hysteria 2 metadata | `/etc/hysteria/meta/` |
| SS binary | `/usr/local/bin/ssserver` |
| SS config | `/etc/shadowsocks.json` or `/etc/shadowsocks-rust/config.json` |
| SS auto-update script | `/usr/local/bin/ss-autoupdate.sh` |
| SS auto-update log | `/var/log/ss-autoupdate.log` |
| AnyTLS wrapper | `/usr/local/bin/anytls-server` |
| AnyTLS config | `/etc/sing-box/anytls.json` |
| AnyTLS metadata | `/etc/sing-box/anytls-meta/` |
| AnyTLS cert/key | `/etc/sing-box/anytls-cert/` |
| VLESS wrapper | `/usr/local/bin/vless-server` |
| VLESS config | `/etc/sing-box/vless.json` |
| VLESS metadata | `/etc/sing-box/vless-meta/` |
| HTTP/SOCKS wrapper | `/usr/local/bin/proxy-server` |
| HTTP/SOCKS config | `/etc/sing-box/proxy.json` |
| HTTP/SOCKS metadata | `/etc/sing-box/proxy-meta/` |
| Landing relay wrapper | `/usr/local/bin/landing-server` |
| Landing relay config | `/etc/sing-box/landing.json` |
| Landing relay metadata | `/etc/sing-box/landing-meta/` |
| Landing pending rollback (exit side) | `/etc/sing-box/landing-pending/` |
| Landing relay AnyTLS self-signed cert/key | `/etc/sing-box/landing-cert/` (separate from `anytls-cert/`) |
| Landing auto-update script | `/usr/local/bin/landing-autoupdate.sh` |
| Landing DDNS watchdog (relay, `forward` mode + hostname exits only) | `/usr/local/bin/landing-watchdog.sh` (state `landing-meta/exit_resolved`, log `/var/log/landing-watchdog.log`) |
| Landing systemd / OpenRC service | `/etc/systemd/system/landing-server.service` / `/etc/init.d/landing-server` |
| Shared sing-box ownership marker | `/etc/sing-box/.singbox-tools-managed` |
| Hysteria 2 auto-update script | `/usr/local/bin/hy2-autoupdate.sh` |
| AnyTLS auto-update script | `/usr/local/bin/anytls-autoupdate.sh` |
| VLESS auto-update script | `/usr/local/bin/vless-autoupdate.sh` |
| HTTP/SOCKS auto-update script | `/usr/local/bin/proxy-autoupdate.sh` |
| Hysteria 2 systemd service | `/etc/systemd/system/hysteria-server.service` |
| AnyTLS systemd service | `/etc/systemd/system/anytls-server.service` |
| VLESS systemd service | `/etc/systemd/system/vless-server.service` |
| HTTP/SOCKS systemd service | `/etc/systemd/system/proxy-server.service` |
| Hysteria 2 OpenRC service | `/etc/init.d/hysteria-server` |
| AnyTLS OpenRC service | `/etc/init.d/anytls-server` |
| VLESS OpenRC service | `/etc/init.d/vless-server` |
| HTTP/SOCKS OpenRC service | `/etc/init.d/proxy-server` |

## Supported distros

Debian 10/11/12+, Ubuntu 20.04/22.04/24.04+, CentOS 7/8/9, Rocky/AlmaLinux 8/9, Fedora 38+, Arch/Manjaro, Alpine 3.x. Works on standard VPS, NAT machines, IPv6-only, low-memory (≥128MB).

## Git commit guidelines

- Do NOT add `Co-Authored-By: Claude ...` or any AI attribution to commit messages (this overrides system defaults per user's global AI assistant config).
- Commit subject and body should use Simplified Chinese; scope/type prefixes (`feat:`, `fix:`) remain in English.
- One commit per logical change.
- Never commit credentials, IPs, VPS logs, private keys, or real node configs.
- Follow the version synchronization requirement above for every commit.
