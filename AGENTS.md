# AGENTS.md — WG-Kuma Architecture & Contributor Guide

WG-Kuma is a native macOS 13+ (Universal arm64 + x86_64) SwiftUI WireGuard per-app split-tunneling and SSID auto-tunnel client with zero third-party Swift or Go module dependencies.

## 1. Repository Map (v6 Unified Swift Control Plane + Go/C Data Plane)

- `app/` — Single Swift Package (`Package.swift`, swift-tools-version 5.9, macOS 13+)
  - `Sources/WGKumaCore/` — **Single Source of Truth** (zero AppKit/SwiftUI/IOKit imports):
    - `Models/` (`AppRule`, `AppSettings`, `AutoTunnelConfig`, `TunnelStatus`, `WireGuardProfile` with `clientCIDR`)
    - `Logic/` (`AutoTunnelStateMachine`, `LidSleepPolicy`, `GlobMatcher`, `WireGuardConfigParser` + `renderSetConf`)
    - `Protocol/` (`EngineConstants`, `EngineProtocol` strongly-typed `Codable` JSON DTOs + `EngineJSONCodec`)
    - `Presentation/` (`TunnelPresentation` shared pure badge/title/network/power formatting)
    - `Localization/` (`L10n`)
  - `Sources/WGKumaEngineCore/` — Testable privileged engine core (replaces all legacy `engine/*.sh` & `wgkparse.swift`):
    - `System/` (`CommandRunning` + `PosixCommandRunner` with concurrent pipe draining & `posix_spawn` detached daemon spawning, `RootFileSystem`, `OperationLock`, `ProcessInspector`, `EngineValidators`)
    - `State/` (`EngineStateStore` — atomic `state.json`, `pf-state.json`, `sleep-state.json`, `DNSDProxyConfig`)
    - `Network/` (`CIDRMath`, `PhysicalNetworkDetector`, `RouteAndDNSManager`)
    - `Commands/` (`TunnelCommands`, `RoutePFCommand` + `PFPolicyBuilder`, `GroupAndRunCommands`, `SleepPolicyCommand`, `InstallCommands`, `EngineRouter`)
  - `Sources/WGKumaEngineCLI/` — Thin root CLI entrypoint (`wgkuma-engine`) emitting single-line JSON to stdout.
  - `Sources/WGKumaApp/` — SwiftUI desktop + menu bar app:
    - `Services/` (`EngineClient`, `ProfileStore`, `AppDiscoveryService`, `NetworkMonitor`, `PowerMonitor`, `DDNSMonitor`, `LaunchAtLoginService`, `Protocols/AppServiceProtocols.swift`)
    - `Coordinators/` (`SettingsStore`, `TunnelLifecycleCoordinator`, `AutoTunnelCoordinator`, `SplitAppsCoordinator`, `SleepPolicyCoordinator`)
    - `Services/TunnelController.swift` — Thin `@MainActor` facade exposing unidirectional intent methods to Views.
    - `Views/` — SwiftUI views consuming `TunnelController` intents & `TunnelPresentation` (never mutate `controller.settings` directly!).
  - `Tests/WGKumaCoreTests/` & `Tests/WGKumaEngineTests/` — Swift Testing (`@Suite`, `@Test`, `#expect`) unit test suites.
- `engine/` — Privileged non-Swift components & version metadata:
  - `VERSION` — Integer version string (`6`); bump whenever engine binary layout, sudoers, or JSON IPC changes.
  - `wgk-run.c` — Minimal C privilege-dropping launcher (`setgroups`/`setgid`/`setuid` + `posix_spawn(POSIX_SPAWN_SETEXEC)` + `responsibility_spawnattrs_setdisclaim`). Keep in C; Swift runtime spawns threads before `main`.
  - `dnsd/` — Zero-dependency Go DNS resolver (`IP_BOUND_IF`, `--json`) and local split/bypass DNS proxy (`127.0.0.53:53`), with race-checked unit tests (`go test -race ./...`).
  - `wireguard-overlay/` — Real Go source files (`source_nat.go`, `source_nat_test.go`, `conn/nowake_darwin.go`, `conn/nowake_darwin_test.go`) copied into pinned upstream `wireguard-go` during build.
  - `patches/wireguard-go-main.patch` — Minimal 10-line upstream hook wrapping `tdev` with `maybeNAT(tdev, logger)`. Never put whole new Go files inside `.patch`.
- `scripts/` — Universal build (`build-app.sh`, `build-engine.sh`, `build-wg.sh`, `build-wireguard-go.sh`), icon generator (`generate-icon.swift`), static verifier (`verify-repo.py`), and Windows→macOS SSH build (`remote-build-mac.ps1`).
- `LICENSES/` & `THIRD-PARTY-NOTICES.txt` — MIT & GPL-2.0-only notices bundled into `WG-Kuma.app/Contents/Resources/`.

## 2. Critical Security & Networking Invariants (DO NOT BREAK)

1. **Isolated Namespace** (defined once in `EngineConstants.swift`):
   - PF anchor: `com.apple/wg-kuma`
   - Sudoers file: `/etc/sudoers.d/wg-kuma` (`0440 root:wheel`, validated via `/usr/sbin/visudo -cf`)
   - App Unix groups: `wgk_<12 lowercase hex>` strictly within GID `7900..<8700` (enforced in `AppRule`, `WGKumaEngineCore`, and `wgk-run.c`)
2. **PF Inbound Tunnel Reply Rule**:
   - `PFPolicyBuilder.buildRules` MUST emit `no state` (`pass out quick on ! lo0 route-to (<iface> <clientIP>) inet from <clientIP> to any no state`). Using `keep state` implies TCP `flags S/SA` and drops outbound SYN-ACK replies from local daemons like `sshd`.
3. **Least-Privilege Sudoers**:
   - Only the 9 runtime subcommands in `EngineConstants.allowedSudoSubcommands` may appear in `/etc/sudoers.d/wg-kuma`.
   - `install`, `uninstall`, and internal `_watchdog` MUST NEVER appear in sudoers. `_watchdog` additionally rejects non-root `SUDO_USER`.
   - All privileged commands validate `effectiveUID == 0` and verify target user matches `SUDO_USER`.
4. **Symlink & Root State Safety**:
   - Runtime directories (`/var/run/wg-kuma`, per-user dirs) must be `0:0:700` non-symlinks; atomic JSON state files (`state.json`, `pf-state.json`, `sleep-state.json`) are `0:0:600` written via `mkstemp` + `fchmod` + `fchown` + `rename`.
   - Reading user-owned files (`~/.config/wg-kuma/profiles/*.conf`, `.app/Contents/Info.plist`) from root MUST drop privileges via `/usr/bin/sudo -u <user>`.
5. **Detached Daemons & Concurrent Pipe Draining**:
   - Background processes (`wireguard-go`, `wgkuma-dnsd`, sleep `_watchdog`, GUI apps) MUST spawn via `spawnDetached` (`posix_spawn` + `/dev/null` on fds 0/1/2 + `POSIX_SPAWN_CLOEXEC_DEFAULT` + `POSIX_SPAWN_SETSID`).
   - `EngineClient.runProcess` and `PosixCommandRunner.run` MUST drain stdout and stderr concurrently to avoid pipe-buffer deadlocks.
6. **wireguard-go Environment Contract**:
   - `WG_TUN_NAME_FILE`, `WG_NAT_SOURCE`, `WG_DNS_SERVER`.
7. **Build Cache Invalidation**:
   - `scripts/build-engine.sh` tracks SHA-256 stamps (`.wireguard-go.stamp`, `.wg.stamp`) over overlay/patch/build scripts. Never bypass stamp checks in warm builds.

## 3. Commands & Verification

### Cross-platform (Windows / macOS)
```bash
python3 scripts/verify-repo.py
cd engine/dnsd && go test -race -v ./...
```

### Full macOS Build & Tests
```bash
./scripts/build-app.sh          # builds C/Go binaries, runs swift test (Core + Engine), compiles Universal WG-Kuma + wgkuma-engine, signs .app & creates .dmg
./scripts/build-engine.sh --force
cd app && swift test --enable-swift-testing --disable-xctest
```

### Windows → Remote Mac Build
Configure `$env:WGKUMA_MAC_HOST="user@mac-host"` or git-ignored `scripts/.remote-mac.local.json`, then run:
```powershell
./scripts/remote-build-mac.ps1
```
Never commit personal hostnames, usernames, or private LAN IPs to tracked files.
