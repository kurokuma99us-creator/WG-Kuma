import Foundation
import AppKit
import SwiftUI
import WGKumaCore

struct PendingRelaunchPrompt: Identifiable {
    let id = UUID()
    let rule: AppRule
}

@MainActor
final class TunnelController: ObservableObject {
    @Published var settings: AppSettings
    @Published var profiles: [WireGuardProfile] = []
    @Published var discoveredApps: [DiscoveredApp] = []
    @Published var tunnelState: TunnelState = .disconnected
    @Published var metrics: LiveTunnelMetrics = LiveTunnelMetrics()
    @Published var engineInstalled: Bool = false
    @Published var engineNeedsUpgrade: Bool = false
    @Published var sleepPolicySupported: Bool = false
    @Published var powerSnapshot: PowerSnapshot = PowerSnapshot()
    @Published var lidSleepPreventionActive: Bool = false
    @Published var isUpdatingSleepPolicy: Bool = false
    @Published var logs: [LogEntry] = []
    @Published var isBusy: Bool = false
    @Published var lastErrorMessage: String?
    @Published var pendingRelaunch: PendingRelaunchPrompt?
    @Published var runningAppStatuses: [String: RunningAppStatus] = [:]

    let engine = EngineClient()
    let profileStore = ProfileStore()
    let appDiscovery = AppDiscoveryService()
    let networkMonitor = NetworkMonitor()
    let powerMonitor = PowerMonitor()
    let ddnsMonitor = DDNSMonitor()

    @Published private(set) var autoTunnelSM = AutoTunnelStateMachine()

    private let settingsURL: URL
    private var statusPollTask: Task<Void, Never>?
    private var isCheckingDDNS = false
    private var lastStaleCheckAt: Date = .distantPast
    private var needsSleepPolicyReconcile = false
    private var pendingPreviousPowerSource: PowerSource?
    private var terminateObserver: NSObjectProtocol?

    var l10n: L10n { L10n(language: settings.language) }

    var selectedProfile: WireGuardProfile? {
        if let id = settings.selectedProfileId, let p = profiles.first(where: { $0.id == id }) {
            return p
        }
        return profiles.first
    }

    var enabledAppRules: [AppRule] {
        settings.appRules.filter(\.enabled)
    }

    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("WG-Kuma", isDirectory: true)
        try? FileManager.default.createDirectory(at: appSupport, withIntermediateDirectories: true)
        self.settingsURL = appSupport.appendingPathComponent("settings.json")

        if let data = try? Data(contentsOf: settingsURL),
           let decoded = try? JSONDecoder().decode(AppSettings.self, from: data) {
            self.settings = decoded
        } else {
            self.settings = AppSettings()
        }

        refreshEngineInstallation()
        reloadProfiles()
        refreshInstalledApps()
        configureMonitors()
        registerTerminationCleanup()

        Task {
            await syncInitialStatus()
            startStatusPolling()
        }
    }

    func saveSettings() {
        if let data = try? JSONEncoder().encode(settings) {
            try? data.write(to: settingsURL, options: .atomic)
        }
        networkMonitor.debounceSeconds = settings.autoTunnel.debounceSeconds
        ddnsMonitor.updateInterval(settings.ddnsCheckIntervalSeconds)
    }

    func log(_ category: LogCategory, _ level: LogLevel = .info, _ message: String) {
        let entry = LogEntry(category: category, level: level, message: message)
        logs.append(entry)
        if logs.count > 500 {
            logs.removeFirst(logs.count - 500)
        }
    }

    func refreshEngineInstallation() {
        engineInstalled = engine.isEngineInstalled()
        engineNeedsUpgrade = engine.needsEngineUpgrade()
        sleepPolicySupported = engine.supportsSleepPolicy()
    }

    func reloadProfiles() {
        profiles = profileStore.loadAll()
        if settings.selectedProfileId == nil || !profiles.contains(where: { $0.id == settings.selectedProfileId }) {
            settings.selectedProfileId = profiles.first?.id
        }
        if settings.autoTunnel.defaultProfileId == nil {
            settings.autoTunnel.defaultProfileId = settings.selectedProfileId
        }
        saveSettings()
    }

    func refreshInstalledApps() {
        discoveredApps = appDiscovery.discoverInstalledApps()
        refreshRunningAppStatuses()
    }

    func refreshRunningAppStatuses() {
        var map: [String: RunningAppStatus] = [:]
        for rule in settings.appRules {
            map[rule.path] = appDiscovery.runningStatus(for: rule)
        }
        runningAppStatuses = map
    }

    private func configureMonitors() {
        networkMonitor.debounceSeconds = settings.autoTunnel.debounceSeconds
        networkMonitor.onEnvironmentDebounced = { [weak self] env in
            guard let self else { return }
            Task { @MainActor in
                await self.handleNetworkChange(env)
            }
        }
        networkMonitor.onSystemWake = { [weak self] in
            guard let self else { return }
            Task { @MainActor in
                self.log(.autoTunnel, .info, "System woke from sleep; verifying tunnel & DDNS")
                self.powerMonitor.refreshNow()
                self.powerSnapshot = self.powerMonitor.snapshot
                await self.reconcileLidSleepPolicy(previousPowerSource: nil)
                if self.tunnelState.isConnected {
                    await self.checkDDNSNow(reason: "wake")
                }
                await self.evaluateAutoTunnel(for: self.networkMonitor.environment)
            }
        }
        networkMonitor.start()

        powerSnapshot = powerMonitor.snapshot
        powerMonitor.onSnapshotUpdated = { [weak self] newSnapshot, previousSource in
            guard let self else { return }
            self.powerSnapshot = newSnapshot
            if newSnapshot.source != previousSource {
                self.log(.power, .info, "Power source changed: \(previousSource.rawValue) -> \(newSnapshot.source.rawValue)")
                Task { @MainActor in
                    await self.reconcileLidSleepPolicy(previousPowerSource: previousSource)
                }
            }
        }
        powerMonitor.start()
    }

    private func registerTerminationCleanup() {
        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            MainActor.assumeIsolated {
                if self.lidSleepPreventionActive || self.settings.preventLidSleepOnAC {
                    self.engine.disableLidSleepPreventionSynchronously()
                }
            }
        }
    }

    private func syncInitialStatus() async {
        guard engineInstalled else { return }
        await syncSleepPolicyStatus()
        do {
            let st = try await engine.fetchStatus()
            metrics = st
            if st.tunnelUp {
                tunnelState = .connected
                settings.routingMode = st.routingMode
                settings.dnsMode = st.dnsMode
                startDDNSMonitor()
                log(.tunnel, .info, "Adopted active tunnel \(st.interfaceName) (\(st.endpointHost) -> \(st.endpointIP))")
            } else {
                tunnelState = .disconnected
                await evaluateAutoTunnel(for: networkMonitor.environment)
            }
        } catch {
            log(.tunnel, .warning, "Initial status check skipped: \(error.localizedDescription)")
        }
    }

    private func startStatusPolling() {
        statusPollTask?.cancel()
        statusPollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000)
                guard !Task.isCancelled, let self else { break }
                await self.pollTunnelHealth()
            }
        }
    }

    private func pollTunnelHealth() async {
        refreshRunningAppStatuses()
        let prevPowerSource = powerSnapshot.source
        powerMonitor.refreshNow()
        powerSnapshot = powerMonitor.snapshot
        if powerSnapshot.source == prevPowerSource,
           engineInstalled && sleepPolicySupported && !isUpdatingSleepPolicy && (settings.preventLidSleepOnAC || lidSleepPreventionActive) {
            await syncSleepPolicyStatus()
        }
        guard engineInstalled, !isBusy else { return }
        do {
            let st = try await engine.fetchStatus()
            let prevLastDDNS = metrics.lastDDNSCheck
            let prevDDNSMessage = metrics.lastDDNSMessage
            metrics = st
            metrics.lastDDNSCheck = prevLastDDNS
            metrics.lastDDNSMessage = prevDDNSMessage

            if tunnelState.isConnected && !st.tunnelUp {
                // Unexpected drop! Activate Kill Switch immediately and try recovering.
                log(.tunnel, .error, "Tunnel dropped unexpectedly; enforcing Kill Switch")
                await enforceKillSwitch(reason: l10n.t("隧道意外中斷，已啟動斷網保護", "Tunnel dropped unexpectedly; Kill Switch active"))
                await attemptAutoReconnect()
                return
            }

            if st.tunnelUp && tunnelState.isConnected {
                // Detect stale WireGuard handshake (>150s) -> trigger DDNS endpoint refresh
                if let hs = st.latestHandshake,
                   Date().timeIntervalSince(hs) > 150,
                   Date().timeIntervalSince(lastStaleCheckAt) > 30 {
                    lastStaleCheckAt = Date()
                    log(.ddns, .warning, "WireGuard handshake stale (>150s); checking Endpoint DDNS")
                    await checkDDNSNow(reason: "stale-handshake")
                }

                // Re-assert PF rules if external tool disabled PF while per-app mode needs PF
                let needsPF = !enabledAppRules.isEmpty || settings.allowInboundTunnel
                if settings.routingMode == .perApp && needsPF && (!st.pfEnabled || (!enabledAppRules.isEmpty && st.anchorGroups.isEmpty)) {
                    log(.pf, .warning, "PF policy drift detected; re-applying split-tunnel rules")
                    try? await applyCurrentPFRules(blocksOnly: false)
                }
            }
        } catch {
            // Silent on transient status poll failures
        }
    }

    // MARK: - Engine Install / Uninstall

    func installEngine() async {
        isBusy = true
        lastErrorMessage = nil
        defer { isBusy = false }
        do {
            let out = try await engine.installEngine()
            refreshEngineInstallation()
            log(.app, .info, "Engine installed: \(out)")
            await syncSleepPolicyStatus()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Engine install failed: \(error.localizedDescription)")
        }
    }

    func uninstallEngine() async {
        isBusy = true
        lastErrorMessage = nil
        defer { isBusy = false }
        ddnsMonitor.stop()
        do {
            let out = try await engine.uninstallEngine()
            tunnelState = .disconnected
            metrics = LiveTunnelMetrics()
            lidSleepPreventionActive = false
            refreshEngineInstallation()
            log(.app, .info, "Engine uninstalled: \(out)")
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Engine uninstall failed: \(error.localizedDescription)")
        }
    }

    // MARK: - Lid-Close Sleep Prevention (AC Power)

    func setPreventLidSleepOnAC(_ enabled: Bool) async {
        if enabled && !engineInstalled {
            lastErrorMessage = l10n.t("請先安裝特權引擎", "Please install the privileged engine first.")
            return
        }
        if enabled && !sleepPolicySupported {
            lastErrorMessage = l10n.t(
                "請先更新特權引擎以啟用「接通電源時防止合蓋休眠」功能",
                "Please upgrade the privileged engine first to enable AC lid-close sleep prevention."
            )
            return
        }
        settings.preventLidSleepOnAC = enabled
        saveSettings()
        powerMonitor.refreshNow()
        powerSnapshot = powerMonitor.snapshot
        await reconcileLidSleepPolicy(previousPowerSource: nil)
    }

    func syncSleepPolicyStatus() async {
        guard engineInstalled, sleepPolicySupported else {
            lidSleepPreventionActive = false
            return
        }
        do {
            let st = try await engine.fetchSleepPolicyStatus()
            // Treat as active only when SleepDisabled=1, managed by WG-Kuma, AND watchdog is alive
            // (so a missing watchdog on AC triggers a clean re-enable with fresh watchdog).
            if (st.isManagedAndActive || st.managed) && (!settings.preventLidSleepOnAC || powerSnapshot.source != .ac) {
                lidSleepPreventionActive = true
            } else {
                lidSleepPreventionActive = st.isManagedAndActive && st.watchdogRunning
            }
            await reconcileLidSleepPolicy(previousPowerSource: nil)
        } catch {
            // Silent on transient status query failures
        }
    }

    func reconcileLidSleepPolicy(previousPowerSource: PowerSource?) async {
        guard engineInstalled, sleepPolicySupported else {
            lidSleepPreventionActive = false
            return
        }
        if isUpdatingSleepPolicy {
            needsSleepPolicyReconcile = true
            if previousPowerSource != nil {
                pendingPreviousPowerSource = previousPowerSource
            }
            return
        }

        isUpdatingSleepPolicy = true
        defer { isUpdatingSleepPolicy = false }

        var prevSource = previousPowerSource
        while true {
            needsSleepPolicyReconcile = false
            let currentSource = powerSnapshot.source
            let action = LidSleepPolicy.evaluate(
                featureEnabled: settings.preventLidSleepOnAC,
                powerSource: currentSource,
                currentlyActive: lidSleepPreventionActive,
                previousPowerSource: prevSource
            )

            switch action {
            case .noChange:
                break

            case .enable(let reason):
                do {
                    let st = try await engine.enableLidSleepPrevention(appPID: ProcessInfo.processInfo.processIdentifier)
                    lidSleepPreventionActive = st.isManagedAndActive
                    if st.isManagedAndActive {
                        log(.power, .info, "Lid-close sleep prevention enabled on AC power (\(reason))")
                    } else {
                        log(.power, .info, "Lid-close sleep prevention skipped (power=\(st.powerSource.rawValue))")
                    }
                } catch {
                    lastErrorMessage = error.localizedDescription
                    log(.power, .error, "Enable lid-sleep prevention failed: \(error.localizedDescription)")
                }

            case .disable(let sleepIfLidClosed, let reason):
                do {
                    let st = try await engine.disableLidSleepPrevention(sleepIfLidClosed: sleepIfLidClosed)
                    lidSleepPreventionActive = st.isManagedAndActive
                    log(.power, .info, "Normal lid-close sleep restored (\(reason)\(sleepIfLidClosed ? ", sleep-if-closed" : ""))")
                } catch {
                    lastErrorMessage = error.localizedDescription
                    log(.power, .error, "Disable lid-sleep prevention failed: \(error.localizedDescription)")
                }
            }

            if needsSleepPolicyReconcile {
                prevSource = pendingPreviousPowerSource
                pendingPreviousPowerSource = nil
                continue
            }
            break
        }
    }

    // MARK: - Connect / Disconnect

    func toggleManualConnection() async {
        if tunnelState.isConnected || tunnelState.isTransitioning {
            await disconnectManual()
        } else {
            await connectManual()
        }
    }

    func connectManual(profileId: String? = nil) async {
        if settings.autoTunnel.enabled {
            autoTunnelSM.recordManualOverride(for: networkMonitor.environment)
        }
        let targetId = profileId ?? selectedProfile?.id
        guard let targetId else {
            lastErrorMessage = l10n.t("請先匯入至少一個 WireGuard 配置檔", "Please import at least one WireGuard profile first.")
            return
        }
        settings.selectedProfileId = targetId
        saveSettings()
        await connectInternal(profileId: targetId, reason: "manual")
    }

    func disconnectManual() async {
        if settings.autoTunnel.enabled {
            autoTunnelSM.recordManualOverride(for: networkMonitor.environment)
        }
        let releaseDirect = (settings.manualDisconnectPolicy == .releaseDirect)
        await disconnectInternal(
            releaseDirect: releaseDirect,
            trustedSSID: nil,
            reason: releaseDirect ? "manual-direct" : "manual-killswitch"
        )
    }

    private func connectInternal(profileId: String, reason: String) async {
        guard engineInstalled else {
            lastErrorMessage = l10n.t("請先安裝特權引擎", "Please install the privileged engine first.")
            return
        }
        guard !isBusy else { return }
        isBusy = true
        lastErrorMessage = nil
        tunnelState = .connecting
        defer { isBusy = false }

        do {
            log(.tunnel, .info, "Connecting profile '\(profileId)' (\(reason)) mode=\(settings.routingMode.rawValue) dns=\(settings.dnsMode.rawValue)")

            // Ensure Unix groups exist for enabled apps before bringing up PF rules
            for rule in enabledAppRules {
                _ = try await engine.ensureGroup(rule.groupName)
            }

            let out = try await engine.up(
                profileId: profileId,
                mode: settings.routingMode,
                dnsMode: settings.dnsMode,
                splitDomains: settings.splitDNSDomains,
                bypassDomains: settings.bypassDNSDomains,
                tunnelSubnets: settings.tunnelSubnets
            )
            log(.tunnel, .info, out.trimmingCharacters(in: .whitespacesAndNewlines))

            try await applyCurrentPFRules(blocksOnly: false)
            metrics = try await engine.fetchStatus()
            tunnelState = .connected
            startDDNSMonitor()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.tunnel, .error, "Connect failed: \(error.localizedDescription)")
            tunnelState = .error(error.localizedDescription)
        }
    }

    private func disconnectInternal(releaseDirect: Bool, trustedSSID: String?, reason: String) async {
        guard engineInstalled else { return }
        guard !isBusy else { return }
        isBusy = true
        lastErrorMessage = nil
        tunnelState = .disconnecting
        ddnsMonitor.stop()
        defer { isBusy = false }

        do {
            // If keeping Kill Switch, lock PF to --blocks-only BEFORE taking down utunN so no packet leaks
            if !releaseDirect && settings.routingMode == .perApp && !enabledAppRules.isEmpty {
                try await applyCurrentPFRules(blocksOnly: true)
            }

            let out = try await engine.down()
            log(.tunnel, .info, "Disconnected (\(reason)): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")

            if releaseDirect {
                // Release PF anchor so already-open tagged apps seamlessly use direct Wi-Fi!
                _ = try await engine.applyRoutes(groups: [], blocksOnly: false, localNetwork: false)
                log(.pf, .info, "PF anchor cleared; tagged apps switched to direct network")
            }

            metrics = (try? await engine.fetchStatus()) ?? LiveTunnelMetrics()
            if let trustedSSID {
                tunnelState = .pausedTrustedWiFi(ssid: trustedSSID)
            } else if !releaseDirect && !enabledAppRules.isEmpty {
                tunnelState = .killSwitchActive(reason: l10n.t("手動斷線並維持斷網保護", "Manually disconnected with Kill Switch active"))
            } else {
                tunnelState = .disconnected
            }
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.tunnel, .error, "Disconnect failed: \(error.localizedDescription)")
            tunnelState = .error(error.localizedDescription)
        }
    }

    private func enforceKillSwitch(reason: String) async {
        ddnsMonitor.stop()
        if settings.routingMode == .perApp && !enabledAppRules.isEmpty {
            try? await applyCurrentPFRules(blocksOnly: true)
        }
        tunnelState = .killSwitchActive(reason: reason)
    }

    private func attemptAutoReconnect() async {
        guard let pid = selectedProfile?.id else { return }
        // Don't fight a trusted Wi-Fi transition
        if settings.autoTunnel.enabled {
            let env = networkMonitor.environment
            if let ssid = env.currentSSID,
               GlobMatcher.matchesAny(ssid, patterns: settings.autoTunnel.trustedSSIDs, caseInsensitive: settings.autoTunnel.caseInsensitiveMatching) {
                await disconnectInternal(releaseDirect: true, trustedSSID: ssid, reason: "trusted-wifi-recovery")
                return
            }
        }
        try? await Task.sleep(nanoseconds: 2_000_000_000)
        await connectInternal(profileId: pid, reason: "auto-reconnect")
    }

    // MARK: - Routing Mode, DNS Mode & PF Rules

    func setRoutingMode(_ newMode: RoutingMode) async {
        guard newMode != settings.routingMode else { return }
        settings.routingMode = newMode
        saveSettings()
        guard tunnelState.isConnected else { return }

        isBusy = true
        defer { isBusy = false }
        do {
            let out = try await engine.setMode(
                mode: newMode,
                dnsMode: settings.dnsMode,
                splitDomains: settings.splitDNSDomains,
                bypassDomains: settings.bypassDNSDomains,
                tunnelSubnets: settings.tunnelSubnets
            )
            log(.tunnel, .info, out.trimmingCharacters(in: .whitespacesAndNewlines))
            try await applyCurrentPFRules(blocksOnly: false)
            metrics = try await engine.fetchStatus()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.tunnel, .error, "Mode switch failed: \(error.localizedDescription)")
        }
    }

    func setDNSMode(_ newDNSMode: DNSMode) async {
        guard newDNSMode != settings.dnsMode else { return }
        settings.dnsMode = newDNSMode
        saveSettings()
        await applyLiveDNSConfig()
    }

    func applyLiveDNSConfig() async {
        saveSettings()
        guard tunnelState.isConnected else { return }
        do {
            let out = try await engine.setMode(
                mode: settings.routingMode,
                dnsMode: settings.dnsMode,
                splitDomains: settings.splitDNSDomains,
                bypassDomains: settings.bypassDNSDomains,
                tunnelSubnets: settings.tunnelSubnets
            )
            log(.ddns, .info, "DNS settings updated: \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
            metrics = try await engine.fetchStatus()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.ddns, .error, "DNS update failed: \(error.localizedDescription)")
        }
    }

    func setAllowLocalNetwork(_ allow: Bool) async {
        settings.allowLocalNetwork = allow
        saveSettings()
        guard tunnelState.isConnected && settings.routingMode == .perApp else { return }
        try? await applyCurrentPFRules(blocksOnly: false)
    }

    func setAllowInboundTunnel(_ allow: Bool) async {
        settings.allowInboundTunnel = allow
        saveSettings()
        guard tunnelState.isConnected && settings.routingMode == .perApp else { return }
        try? await applyCurrentPFRules(blocksOnly: false)
    }

    func applyCurrentPFRules(blocksOnly: Bool) async throws {
        guard engineInstalled else { return }
        if settings.routingMode == .global && !blocksOnly {
            // In Global mode the default route carries all traffic through utunN; clear per-app PF anchor.
            _ = try await engine.applyRoutes(groups: [], blocksOnly: false, localNetwork: false, tunnelInbound: false)
            return
        }
        let groups = enabledAppRules.map(\.groupName)
        let out = try await engine.applyRoutes(
            groups: groups,
            blocksOnly: blocksOnly,
            localNetwork: settings.allowLocalNetwork,
            tunnelInbound: !blocksOnly && settings.allowInboundTunnel
        )
        log(.pf, .info, out.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    // MARK: - DDNS Endpoint Monitoring

    private func startDDNSMonitor() {
        ddnsMonitor.start(intervalSeconds: settings.ddnsCheckIntervalSeconds) { [weak self] in
            await self?.checkDDNSNow(reason: "periodic")
        }
    }

    func checkDDNSNow(reason: String = "manual") async {
        guard engineInstalled, tunnelState.isConnected, !isCheckingDDNS else { return }
        isCheckingDDNS = true
        defer { isCheckingDDNS = false }

        do {
            let res = try await engine.updateEndpoint()
            metrics.lastDDNSCheck = Date()
            switch res.kind {
            case .updated(let oldIP, let newIP):
                metrics.endpointIP = newIP
                metrics.lastDDNSMessage = "\(oldIP) → \(newIP)"
                log(.ddns, .info, "[\(reason)] Endpoint DDNS updated: \(oldIP) -> \(newIP)")
            case .unchanged(let ip):
                metrics.lastDDNSMessage = "\(ip) (\(l10n.t("無變更", "unchanged")))"
                if reason != "periodic" {
                    log(.ddns, .info, "[\(reason)] Endpoint unchanged: \(ip)")
                }
            case .notRunning:
                metrics.lastDDNSMessage = l10n.t("隧道未執行", "Not running")
            }
        } catch {
            metrics.lastDDNSCheck = Date()
            metrics.lastDDNSMessage = error.localizedDescription
            log(.ddns, .warning, "[\(reason)] DDNS check error: \(error.localizedDescription)")
        }
    }

    // MARK: - Auto-Tunneling (SSID-Based)

    private func handleNetworkChange(_ env: NetworkEnvironment) async {
        let desc: String
        switch env.kind {
        case .wifi(let ssid): desc = "Wi-Fi (\(ssid ?? "<redacted>"))"
        case .ethernet: desc = "Ethernet (\(env.interfaceName ?? ""))"
        case .other: desc = "Other (\(env.interfaceName ?? ""))"
        case .offline: desc = "Offline"
        }
        log(.autoTunnel, .info, "Network changed -> \(desc)")

        // If already connected on an untrusted network, trigger immediate DDNS & physical route check
        if tunnelState.isConnected && env.kind != .offline {
            await checkDDNSNow(reason: "network-change")
        }
        await evaluateAutoTunnel(for: env)
    }

    func evaluateAutoTunnel(for env: NetworkEnvironment) async {
        guard engineInstalled else { return }
        let decision = autoTunnelSM.evaluate(
            environment: env,
            config: settings.autoTunnel,
            fallbackProfileId: selectedProfile?.id,
            isCurrentlyConnected: tunnelState.isConnected
        )

        switch decision {
        case .connect(let profileId, let reason):
            log(.autoTunnel, .info, "Auto-Tunnel -> CONNECT (\(reason)) using '\(profileId)'")
            settings.selectedProfileId = profileId
            saveSettings()
            await connectInternal(profileId: profileId, reason: reason)

        case .disconnectDirect(let reason, let trustedSSID):
            log(.autoTunnel, .info, "Auto-Tunnel -> DISCONNECT DIRECT (\(reason))")
            await disconnectInternal(releaseDirect: true, trustedSSID: trustedSSID, reason: reason)

        case .keepCurrent(let reason):
            if let ssid = env.currentSSID,
               settings.autoTunnel.enabled,
               !tunnelState.isConnected,
               !autoTunnelSM.isManualOverrideActive,
               GlobMatcher.matchesAny(ssid, patterns: settings.autoTunnel.trustedSSIDs, caseInsensitive: settings.autoTunnel.caseInsensitiveMatching) {
                tunnelState = .pausedTrustedWiFi(ssid: ssid)
            } else if reason == "auto-tunnel-disabled", case .pausedTrustedWiFi = tunnelState {
                tunnelState = .disconnected
            }
        }
    }

    func resumeAutoTunnelOverride() async {
        autoTunnelSM.clearManualOverride()
        log(.autoTunnel, .info, "Manual override cleared; re-evaluating network")
        await evaluateAutoTunnel(for: networkMonitor.environment)
    }

    func addTrustedSSID(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if !settings.autoTunnel.trustedSSIDs.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            settings.autoTunnel.trustedSSIDs.append(trimmed)
            saveSettings()
            Task { await evaluateAutoTunnel(for: networkMonitor.environment) }
        }
    }

    func removeTrustedSSID(_ ssid: String) {
        settings.autoTunnel.trustedSSIDs.removeAll { $0 == ssid }
        saveSettings()
        Task { await evaluateAutoTunnel(for: networkMonitor.environment) }
    }

    // MARK: - App Split-Tunneling Management

    func rule(for app: DiscoveredApp) -> AppRule {
        if let existing = settings.appRules.first(where: { $0.path == app.path }) {
            return existing
        }
        return AppRule(bundleIdentifier: app.bundleIdentifier, name: app.name, path: app.path, isCLI: app.isCLI, enabled: false)
    }

    func setAppEnabled(_ app: DiscoveredApp, enabled: Bool) async {
        var r = rule(for: app)
        r.enabled = enabled
        upsertRule(r)
        await applyRuleToggle(r, enabled: enabled)
    }

    func toggleRule(_ rule: AppRule, enabled: Bool) async {
        var updated = rule
        updated.enabled = enabled
        upsertRule(updated)
        await applyRuleToggle(updated, enabled: enabled)
    }

    func addCustomTarget(url: URL) async {
        let path = url.standardizedFileURL.path
        let isBundle = url.pathExtension.lowercased() == "app"
        let bundle = isBundle ? Bundle(url: url) : nil
        let name = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? url.deletingPathExtension().lastPathComponent
        let rule = AppRule(
            bundleIdentifier: bundle?.bundleIdentifier,
            name: name,
            path: path,
            isCLI: !isBundle,
            enabled: true
        )
        upsertRule(rule)
        await applyRuleToggle(rule, enabled: true)
    }

    func removeCustomRule(_ rule: AppRule) async {
        settings.appRules.removeAll { $0.path == rule.path }
        saveSettings()
        if tunnelState.isConnected && settings.routingMode == .perApp {
            try? await applyCurrentPFRules(blocksOnly: false)
        }
    }

    private func upsertRule(_ rule: AppRule) {
        if let idx = settings.appRules.firstIndex(where: { $0.path == rule.path }) {
            settings.appRules[idx] = rule
        } else {
            settings.appRules.append(rule)
        }
        saveSettings()
    }

    private func applyRuleToggle(_ rule: AppRule, enabled: Bool) async {
        guard engineInstalled else { return }
        do {
            if enabled {
                _ = try await engine.ensureGroup(rule.groupName)
            }
            if tunnelState.isConnected && settings.routingMode == .perApp {
                try await applyCurrentPFRules(blocksOnly: false)
            }
            refreshRunningAppStatuses()

            if enabled && !rule.isCLI {
                let status = appDiscovery.runningStatus(for: rule)
                if status.isRunning && !status.isInVPNGroup {
                    if settings.autoRelaunchRunningApps {
                        await relaunchAppInTunnel(rule)
                    } else {
                        pendingRelaunch = PendingRelaunchPrompt(rule: rule)
                    }
                }
            }
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Failed updating app rule '\(rule.name)': \(error.localizedDescription)")
        }
    }

    func relaunchAppInTunnel(_ rule: AppRule) async {
        pendingRelaunch = nil
        guard engineInstalled else { return }
        do {
            _ = try await engine.ensureGroup(rule.groupName)
            await appDiscovery.terminateAppAndWait(for: rule)
            let out = try await engine.launchApp(groupName: rule.groupName, appPath: rule.path)
            log(.app, .info, "Relaunched '\(rule.name)' inside group \(rule.groupName): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
            try? await Task.sleep(nanoseconds: 500_000_000)
            refreshRunningAppStatuses()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Relaunch '\(rule.name)' failed: \(error.localizedDescription)")
        }
    }

    func launchAppInTunnel(_ rule: AppRule) async {
        guard engineInstalled else { return }
        do {
            _ = try await engine.ensureGroup(rule.groupName)
            let out = try await engine.launchApp(groupName: rule.groupName, appPath: rule.path)
            log(.app, .info, "Launched '\(rule.name)' inside group \(rule.groupName): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
            try? await Task.sleep(nanoseconds: 500_000_000)
            refreshRunningAppStatuses()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Launch '\(rule.name)' failed: \(error.localizedDescription)")
        }
    }

    // MARK: - Profile CRUD

    func importProfile(url: URL) {
        do {
            let created = try profileStore.importFile(url: url)
            reloadProfiles()
            settings.selectedProfileId = created.id
            if settings.autoTunnel.defaultProfileId == nil {
                settings.autoTunnel.defaultProfileId = created.id
            }
            saveSettings()
            log(.app, .info, "Imported profile '\(created.name)' (\(created.parsed.endpointDisplay))")
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Import profile failed: \(error.localizedDescription)")
        }
    }

    func saveProfile(name: String, rawConfig: String, existingId: String? = nil) throws {
        let saved = try profileStore.save(name: name, rawConfig: rawConfig, existingId: existingId)
        reloadProfiles()
        settings.selectedProfileId = saved.id
        if settings.autoTunnel.defaultProfileId == nil {
            settings.autoTunnel.defaultProfileId = saved.id
        }
        saveSettings()
        log(.app, .info, "Saved profile '\(saved.name)' (\(saved.parsed.endpointDisplay))")
    }

    func deleteProfile(id: String) {
        do {
            try profileStore.delete(id: id)
            if settings.autoTunnel.defaultProfileId == id {
                settings.autoTunnel.defaultProfileId = nil
            }
            reloadProfiles()
            log(.app, .info, "Deleted profile '\(id)'")
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Delete profile failed: \(error.localizedDescription)")
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            try LaunchAtLoginService.setEnabled(enabled)
            settings.launchAtLogin = enabled
            saveSettings()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .warning, "Launch at login update failed: \(error.localizedDescription)")
        }
    }

    func exportLogsText() -> String {
        let fmt = ISO8601DateFormatter()
        return logs.map { "[\(fmt.string(from: $0.timestamp))] [\($0.category.rawValue)] [\($0.level.rawValue)] \($0.message)" }
            .joined(separator: "\n")
    }
}
