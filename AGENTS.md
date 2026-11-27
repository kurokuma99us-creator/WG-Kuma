# AGENTS.md — WG-Kuma Architecture & Contributor Guide

WG-Kuma is a native macOS 13+ (Universal arm64 + x86_64) SwiftUI WireGuard per-app split-tunneling and SSID auto-tunnel client with zero third-party Swift or Go module dependencies.

## 1. Repository Map

- `app/` — Single Swift Package (`Package.swift`, swift-tools-version 5.9, macOS 13+)
  - `Sources/WGKumaCore/` — Pure, platform-agnostic Swift models, state machines (`AutoTunnelStateMachine`, `LidSleepPolicy`), `WireGuardConfigParser`, `GlobMatcher`, `AppRule`, `L10n`. Must stay free of AppKit/SwiftUI/IOKit imports.
  - `Sources/WGKumaApp/` — SwiftUI desktop + menu bar app (`Services/`, `Views/`).
  - `Tests/WGKumaCoreTests/` — Swift Testing (`@Suite`, `@Test`, `#expect`) unit tests.
- `engine/` — Privileged macOS root components installed to `/Library/Application Support/WG-Kuma/engine`
  - `VERSION` — Integer version string; bump whenever privileged engine layout, sudoers, or IPC changes so the app prompts for an engine upgrade.
  - `wgk-run.c` — Minimal C privilege-dropping launcher (`setgroups`/`setgid`/`setuid` + `posix_spawn(POSIX_SPAWN_SETEXEC)` + `responsibility_spawnattrs_setdisclaim`). Keep in C; Swift runtime spawns threads before `main`.
  - `dnsd/` — Zero-dependency Go DNS resolver (`IP_BOUND_IF`) and local split/bypass DNS proxy (`127.0.0.53:53`), with unit tests (`go test -race ./...`).
  - `wireguard-overlay/` — Real Go source files (`source_nat.go`, `source_nat_test.go`, `conn/nowake_darwin.go`, `conn/nowake_darwin_test.go`) copied into pinned upstream `wireguard-go` during build.
  - `patches/wireguard-go-main.patch` — Minimal 10-line upstream hook wrapping `tdev` with `maybeNAT(tdev, logger)`. Never store whole new Go files inside `.patch`.
- `scripts/` — Universal build, packaging, static verification (`verify-repo.py`), and Windows→macOS SSH build (`remote-build-mac.ps1`).
- `LICENSES/` & `THIRD-PARTY-NOTICES.txt` — MIT & GPL-2.0-only compliance notices (bundled into `WG-Kuma.app/Contents/Resources/`).

## 2. Critical Security & Networking Invariants (DO NOT BREAK)

1. **Isolated Namespace**:
   - PF anchor: `com.apple/wg-kuma`
   - Sudoers file: `/etc/sudoers.d/wg-kuma` (`0440 root:wheel`, always validated via `visudo -cf` before install)
   - App Unix groups: `wgk_<12 lowercase hex>` strictly within GID range `7900–8699` (enforced in Swift, engine, and `wgk-run.c`)
2. **PF Inbound Tunnel Reply Rule**:
   - MUST use `no state` (`pass out quick on ! lo0 route-to (<iface> <clientIP>) inet from <clientIP> to any no state`). Using `keep state` implies TCP `flags S/SA`, which drops outbound SYN-ACK replies from local daemons like `sshd`.
3. **Least-Privilege Sudoers**:
   - `install` and `uninstall` must NEVER appear in `/etc/sudoers.d/wg-kuma`; they run only via macOS admin authorization (`osascript ... with administrator privileges`).
   - All privileged commands must validate `uid == 0` and verify target user matches `SUDO_USER` when invoked via `sudo`.
4. **Symlink & Root State Safety**:
   - Runtime directories (`/var/run/wg-kuma`, per-user dirs) must be `0:0:700` non-symlinks; state files `0:0:600` written atomically (`mktemp` + `chmod 600` + `chown root:wheel` + `rename`).
   - Reading user-owned files (`~/.config/wg-kuma/profiles/*.conf`, `.app/Contents/Info.plist`) from root must drop privileges (`sudo -u <user>`) to prevent root symlink file-read attacks.
5. **Detached Daemons & Pipe EOF**:
   - Spawning background processes (`wireguard-go`, `wgkuma-dnsd`, sleep `_watchdog`, GUI apps) must detach stdio (`/dev/null`) and session (`setsid`/`nohup`) so parent subprocess pipes reach EOF immediately.
6. **WireGuard Key Padding**:
   - Base64 32-byte keys are 44 chars ending with `=`; never split key/value pairs in a way that strips trailing `=`.
7. **wireguard-go Environment Contract**:
   - `WG_TUN_NAME_FILE`: path where `wireguard-go` writes allocated `utunN` name.
   - `WG_NAT_SOURCE`: tunnel IPv4 for inner-source NAT + TCP MSS clamping.
   - `WG_DNS_SERVER`: optional primary tunnel DNS IPv4 for transparent port-53 DNAT.
8. **Build Cache Invalidation**:
   - `scripts/build-engine.sh` tracks SHA-256 stamps (`.wireguard-go.stamp`, `.wg.stamp`) over overlay/patch/build scripts. Never bypass stamp checks in warm builds.

## 3. Commands & Verification

### Cross-platform (Windows / macOS)
```bash
python3 scripts/verify-repo.py
cd engine/dnsd && go test -race -v ./...
```

### Full macOS Build & Tests
```bash
./scripts/build-app.sh          # builds engine (runs Go + wireguard-go NAT/NoWake tests), runs swift test, builds Universal .app & .dmg
./scripts/build-engine.sh --force
cd app && swift test --enable-swift-testing --disable-xctest
```

### Windows → Remote Mac Build
Configure `$env:WGKUMA_MAC_HOST="user@mac-host"` or git-ignored `scripts/.remote-mac.local.json`, then run:
```powershell
./scripts/remote-build-mac.ps1
```
Never commit personal hostnames, usernames, or private LAN IPs to tracked scripts.
