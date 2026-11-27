# AGENTS.md — WG-Kuma Architecture & Contributor Guide

WG-Kuma is a native macOS 13+ (Universal arm64 + x86_64) SwiftUI WireGuard per-app split-tunneling and SSID auto-tunnel client with zero third-party Swift or Go module dependencies.

## 1. Repository Map (v7 Symmetrical Swift Control Plane + Go/C Data Plane)

Every production source file is kept `<= 600` lines so AI coding agents can read and reason about any file in a single tool pass.

- `app/` — Single Swift Package (`app/Package.swift`, swift-tools-version 5.9, macOS 13+)
  - `app/Sources/WGKumaCore/` — **Pure Shared Foundation Core** (zero `Darwin`, `AppKit`, `SwiftUI`, or `IOKit` imports):
    - `Models/`: `AppRule.swift`, `AppSettings.swift`, `AutoTunnelConfig.swift`, `TunnelStatus.swift`, `WireGuardProfile.swift`
    - `Logic/`: `AutoTunnelStateMachine.swift`, `LidSleepPolicy.swift`, `GlobMatcher.swift`, `WireGuardConfigParser.swift` (pure-Swift IPv4/IPv6 + `renderSetConf`)
    - `Protocol/`: `EngineConstants.swift`, `EngineProtocol.swift` (bidirectional v7 `Codable` Request, Response & `EngineErrorPayload` JSON DTOs + `EngineJSONCodec`)
    - `System/`: `SubprocessRunner.swift` (shared concurrent pipe-draining `Process` runner)
    - `Presentation/`: `TunnelPresentation.swift` (pure badge/title/network/power formatting)
    - `Localization/`: `Strings.swift` (`L10n`)
  - `app/Sources/WGKumaEngineCore/` — Testable privileged engine library:
    - `System/`: `SystemExecutor.swift` (`CommandRunning`, `PosixCommandRunner`, `EngineClock`, `ProcessSignaling`), `SecurityGuards.swift` (`EngineCommandError`, `EnginePaths`, `EngineValidators`, `RootFileSystem`, `OperationLock`, `ProcessInspector`)
    - `State/`: `EngineStateStore.swift` (atomic `state.json`, `pf-state.json`, `sleep-state.json`, `DNSDProxyConfig`)
    - `Network/`: `CIDRMath.swift`, `PhysicalNetworkDetector.swift`, `RouteAndDNSManager.swift`
    - `Commands/`: `EngineContextAndProbe.swift`, `TunnelUpDownCommand.swift`, `TunnelModeAndDDNSCommand.swift`, `RoutePFCommand.swift` (`PFPolicyBuilder`), `GroupAndRunCommands.swift`, `SleepPolicyCommand.swift`, `InstallCommands.swift`, `EngineRouter.swift`
  - `app/Sources/WGKumaEngineCLI/` — Root CLI entrypoint (`main.swift` → `wgkuma-engine`), emitting single-line JSON on stdout and `EngineErrorPayload` JSON on stderr.
  - `app/Sources/WGKumaAppCore/` — Testable unprivileged app & coordinator library (zero `SwiftUI` view imports):
    - `Protocols/`: `AppServiceProtocols.swift` (`EngineControlling`, `ProfileStoring`, `AppDiscovering`, `NetworkMonitoring`, `PowerMonitoring`, `DDNSMonitoring`, `LaunchAtLoginManaging`)
    - `Services/`: `EngineClient.swift`, `ProfileStore.swift`, `AppDiscoveryService.swift`, `NetworkMonitor.swift`, `PowerMonitor.swift`, `DDNSMonitor.swift`, `LaunchAtLoginService.swift`
    - `Coordinators/`: `SettingsStore.swift`, `LogStore.swift`, `ProfileCoordinator.swift`, `AutoTunnelCoordinator.swift`, `SplitAppsCoordinator.swift`, `SleepPolicyCoordinator.swift`, `TunnelLifecycleCoordinator.swift`, `HealthAndWakeCoordinator.swift`
    - `TunnelController.swift` & `TunnelController+Intents.swift` — `@MainActor` unidirectional state facade and intent extensions for Views.
  - `app/Sources/WGKumaApp/` — Thin `@main` SwiftUI executable (`WGKumaApp.swift`) + `Views/` (`MainWindowView.swift`, `DashboardView.swift`, `MenuBarView.swift`, `AppsSplitView.swift`, `AutoTunnelView.swift`, `ProfilesView.swift`, `SettingsView.swift`, `LogsView.swift`, `PresentationTone+SwiftUI.swift`).
  - `app/Tests/` — Swift Testing (`@Suite`, `@Test`, `#expect`) suites: `WGKumaCoreTests/`, `WGKumaEngineTests/`, and `WGKumaAppTests/`.
- `engine/` — Privileged non-Swift components & version metadata:
  - `engine/VERSION` — Integer version string (`7`), enforced equal to `EngineConstants.engineVersion` by `scripts/verify-repo.py`.
  - `engine/wgk-run.c` — Minimal C privilege-dropping launcher (`setgroups`/`setgid`/`setuid` + `posix_spawn(POSIX_SPAWN_SETEXEC)` + `responsibility_spawnattrs_setdisclaim`). Keep in C; Swift runtime spawns threads before `main`.
  - `engine/dnsd/` — Zero-dependency Go DNS resolver (`main.go`, `resolver.go`, `proxy.go`, `dnswire.go`, `bind_darwin.go`, `bind_other.go`) with race-checked tests (`go test -race ./...`).
  - `engine/wireguard-overlay/` — Real Go files (`source_nat.go`, `source_nat_test.go`, `conn/nowake_darwin.go`, `conn/nowake_darwin_test.go`) copied into pinned upstream `wireguard-go` during build.
  - `engine/patches/wireguard-go-main.patch` — Minimal 11-line upstream hook wrapping `tdev` with `maybeNAT(tdev, logger)`. Never put whole new Go files inside `.patch`.
- `scripts/` — Universal build (`scripts/build-app.sh`, `scripts/build-engine.sh`, `scripts/build-wg.sh`, `scripts/build-wireguard-go.sh`), icon generator (`scripts/generate-icon.swift`), static & cross-language contract verifier (`scripts/verify-repo.py`), and Windows→macOS SSH build (`scripts/remote-build-mac.ps1`).
- `LICENSE`, `THIRD-PARTY-NOTICES.txt`, & `LICENSES/GPL-2.0-only.txt` — MIT & GPL-2.0-only notices bundled into `WG-Kuma.app/Contents/Resources/`.

## 2. Critical Security, Networking & AI-Maintainability Invariants (DO NOT BREAK)

1. **Isolated Namespace** (defined once in `EngineConstants.swift` and cross-checked against `engine/wgk-run.c`):
   - PF anchor: `com.apple/wg-kuma`
   - Sudoers file: `/etc/sudoers.d/wg-kuma` (`0440 root:wheel`, validated via `/usr/sbin/visudo -cf`)
   - App Unix groups: `wgk_<12 lowercase hex>` (length `16`) strictly within GID `7900..<8700`
2. **PF Inbound Tunnel Reply Rule**:
   - `PFPolicyBuilder.buildRules` MUST emit `no state` (`pass out quick on ! lo0 route-to (<iface> <clientIP>) inet from <clientIP> to any no state`). Using `keep state` implies TCP `flags S/SA` and drops outbound SYN-ACK replies from local daemons like `sshd`.
3. **Least-Privilege Sudoers**:
   - Only the 9 runtime subcommands in `EngineConstants.allowedSudoSubcommands` may appear in `/etc/sudoers.d/wg-kuma`.
   - `install`, `uninstall`, and internal `_watchdog` MUST NEVER appear in sudoers. `_watchdog` additionally rejects non-root `SUDO_USER`.
   - All privileged commands validate `effectiveUID == 0` and verify target user matches `SUDO_USER`.
4. **Symlink, Filesystem DI & Root State Safety**:
   - Runtime directories (`/var/run/wg-kuma`, per-user dirs) must be `0:0:700` non-symlinks; atomic JSON state files (`state.json`, `pf-state.json`, `sleep-state.json`) are `0:0:600` written via `mkstemp` + `fchmod` + `fchown` + `rename`.
   - Reading user-owned files (`~/.config/wg-kuma/profiles/*.conf`, `.app/Contents/Info.plist`) from root MUST drop privileges via `/usr/bin/sudo -u <user>`.
   - Engine commands MUST access paths/executables through `EnginePaths` and `RootFileSystem` (never hardcoding `/etc/resolver` or `/var/run/wireguard` directly) so mock tests remain 100% hermetic.
5. **Detached Daemons & Shared Concurrent Pipe Draining**:
   - Background processes (`wireguard-go`, `wgkuma-dnsd`, sleep `_watchdog`, GUI apps) MUST spawn via `spawnDetached` (`posix_spawn` + `/dev/null` on fds 0/1/2 + `POSIX_SPAWN_CLOEXEC_DEFAULT` + `POSIX_SPAWN_SETSID`).
   - Synchronous/async subprocess calls MUST route through `SubprocessRunner` so `stdout` and `stderr` drain concurrently.
6. **Cross-Language Contracts**:
   - `wireguard-go` env contract: `WG_TUN_NAME_FILE`, `WG_NAT_SOURCE`, `WG_DNS_SERVER`.
   - `DNSDProxyConfig` ↔ `ProxyConfig` (`proxy.go`) and `DNSDResolveOutput` ↔ `ResolveResult` (`resolver.go`) JSON keys must stay 1-to-1 (enforced by `scripts/verify-repo.py`).
7. **Build Cache Invalidation & File Size Budget**:
   - `scripts/build-engine.sh` tracks SHA-256 stamps (`.wireguard-go.stamp`, `.wg.stamp`). Never bypass stamp checks in warm builds.
   - Keep every non-test production source file `<= 600` lines (enforced by `scripts/verify-repo.py`).

## 3. Commands & Verification

### Cross-platform Static & Contract Verification (Windows / Linux / macOS)
```bash
python3 scripts/verify-repo.py
cd engine/dnsd && go test -race -v ./...
```

### Full macOS Build & Tests (Core + Engine + App)
```bash
./scripts/build-app.sh          # builds C/Go binaries, runs swift test (Core + Engine + App), compiles Universal WG-Kuma + wgkuma-engine, signs .app & creates .dmg
./scripts/build-engine.sh --force
cd app && swift test --enable-swift-testing --disable-xctest
```

### Windows → Remote Mac Build
Configure `$env:WGKUMA_MAC_HOST="user@mac-host"` or git-ignored `scripts/.remote-mac.local.json`, then run:
```powershell
./scripts/remote-build-mac.ps1
```
Never commit personal hostnames, usernames, or private LAN IPs to tracked files.
