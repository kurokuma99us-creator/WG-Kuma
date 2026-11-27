import Foundation
import AppKit
import SwiftUI
import WGKumaCore

struct PendingRelaunchPrompt: Identifiable {
    let id = UUID()
    let rule: AppRule
}

/// Thin `@MainActor` facade coordinating WG-Kuma's domain coordinators and exposing
/// unidirectional intent methods for SwiftUI views.
@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var settings: AppSettings
    @Published private(set) var profiles: [WireGuardProfile] = []
    @Published private(set) var discoveredApps: [DiscoveredApp] = []
    @Published private(set) var tunnelState: TunnelState = .disconnected
    @Published private(set) var metrics: LiveTunnelMetrics = LiveTunnelMetrics()
    @Published private(set) var engineInstalled: Bool = false
    @Published private(set) var engineNeedsUpgrade: Bool = false
    @Published private(set) var sleepPolicySupported: Bool = false
    @Published private(set) var powerSnapshot: PowerSnapshot = PowerSnapshot()
    @Published private(set) var lidSleepPreventionActive: Bool = false
    @Published private(set) var isUpdatingSleepPolicy: Bool = false
    @Published private(set) var logs: [LogEntry] = []
    @Published private(set) var isBusy: Bool = false
    @Published var lastErrorMessage: String?
    @Published var pendingRelaunch: PendingRelaunchPrompt?
    @Published private(set) var runningAppStatuses: [String: RunningAppStatus] = [:]
    @Published private(set) var isManualAutoTunnelOverrideActive: Bool = false

    let engine: EngineControlling
    let profileStore: ProfileStoring
    let appDiscovery: AppDiscovering
    let networkMonitor: NetworkMonitor
    let powerMonitor: PowerMonitor

    private let settingsStore: SettingsStore
    private let lifecycle: TunnelLifecycleCoordinator
    private let autoTunnel: AutoTunnelCoordinator
    private let splitApps: SplitAppsCoordinator
    private let sleepPolicy: SleepPolicyCoordinator
    private var terminateObserver: NSObjectProtocol?

    private static let isoFormatter = ISO8601DateFormatter()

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

    init(
        engine: EngineControlling = EngineClient(),
        profileStore: ProfileStoring = ProfileStore(),
        appDiscovery: AppDiscovering = AppDiscoveryService(),
        networkMonitor: NetworkMonitor? = nil,
        powerMonitor: PowerMonitor? = nil,
        ddnsMonitor: DDNSMonitor? = nil,
        settingsStore: SettingsStore? = nil
    ) {
        let netMon = networkMonitor ?? NetworkMonitor()
        let pwrMon = powerMonitor ?? PowerMonitor()
        let ddnsMon = ddnsMonitor ?? DDNSMonitor()
        let store = settingsStore ?? SettingsStore()
        self.engine = engine
        self.profileStore = profileStore
        self.appDiscovery = appDiscovery
        self.networkMonitor = netMon
        self.powerMonitor = pwrMon
        self.settingsStore = store
        self.lifecycle = TunnelLifecycleCoordinator(engine: engine, ddnsMonitor: ddnsMon)
        self.autoTunnel = AutoTunnelCoordinator()
        self.splitApps = SplitAppsCoordinator(engine: engine, appDiscovery: appDiscovery)
        self.sleepPolicy = SleepPolicyCoordinator(engine: engine)
        self.settings = store.load()

        self.sleepPolicy.onStateChanged = { [weak self] active, updating in
            self?.lidSleepPreventionActive = active
            self?.isUpdatingSleepPolicy = updating
        }

        refreshEngineInstallation()
        reloadProfiles()
        refreshInstalledApps()
        configureMonitors()
        registerTerminationCleanup()

        Task { [weak self] in
            guard let controller = self else { return }
            await controller.syncInitialStatus()
            controller.lifecycle.startStatusPolling { [weak controller] in
                await controller?.pollTunnelHealth()
            }
        }
    }

    // MARK: - Persistence & Logging

    private func persistSettings() {
        do {
            try settingsStore.save(settings)
        } catch {
            log(.app, .warning, "Failed saving settings: \(error.localizedDescription)")
        }
        networkMonitor.debounceSeconds = settings.autoTunnel.debounceSeconds
        lifecycle.updateDDNSInterval(settings.ddnsCheckIntervalSeconds)
    }

    func log(_ category: LogCategory, _ level: LogLevel = .info, _ message: String) {
        logs.append(LogEntry(category: category, level: level, message: message))
        if logs.count > 500 {
            logs.removeFirst(logs.count - 500)
        }
    }

    func clearLogs() {
        logs.removeAll()
    }

    func dismissError() {
        lastErrorMessage = nil
    }

    func exportLogsText() -> String {
        logs.map { "[\(Self.isoFormatter.string(from: $0.timestamp))] [\($0.category.rawValue)] [\($0.level.rawValue)] \($0.message)" }
            .joined(separator: "\n")
    }

    // MARK: - Unidirectional Settings Intents

    func selectProfile(_ profileId: String) {
        settings.selectedProfileId = profileId
        persistSettings()
    }

    func setAutoRelaunchRunningApps(_ enabled: Bool) {
        settings.autoRelaunchRunningApps = enabled
        persistSettings()
    }

    func setDDNSCheckInterval(_ seconds: Int) {
        settings.ddnsCheckIntervalSeconds = max(15, min(3600, seconds))
        persistSettings()
    }

    func setManualDisconnectPolicy(_ policy: ManualDisconnectPolicy) {
        settings.manualDisconnectPolicy = policy
        persistSettings()
    }

    func setLanguage(_ language: AppLanguage) {
        settings.language = language
        persistSettings()
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            try LaunchAtLoginService.setEnabled(enabled)
            settings.launchAtLogin = enabled
            persistSettings()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .warning, "Launch at login update failed: \(error.localizedDescription)")
        }
    }

    func setAutoTunnelEnabled(_ enabled: Bool) {
        settings.autoTunnel.enabled = enabled
        persistSettings()
        Task { await evaluateAutoTunnel(for: networkMonitor.environment) }
    }

    func setAutoTunnelDefaultProfile(_ profileId: String) {
        settings.autoTunnel.defaultProfileId = profileId
        persistSettings()
    }

    func setAutoTunnelConnectOnEthernet(_ enabled: Bool) {
        settings.autoTunnel.connectOnEthernet = enabled
        persistSettings()
        Task { await evaluateAutoTunnel(for: networkMonitor.environment) }
    }

    func setAutoTunnelCaseInsensitive(_ enabled: Bool) {
        settings.autoTunnel.caseInsensitiveMatching = enabled
        persistSettings()
    }

    func updateSplitDNSDomains(_ domains: [String]) async {
        settings.splitDNSDomains = domains
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    func updateBypassDNSDomains(_ domains: [String]) async {
        settings.bypassDNSDomains = domains
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    func updateTunnelSubnets(_ subnets: [String]) async {
        settings.tunnelSubnets = subnets
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    // MARK: - Bootstrap & Monitors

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
        persistSettings()
    }

    func refreshInstalledApps() {
        discoveredApps = splitApps.discoverInstalledApps()
        refreshRunningAppStatuses()
    }

    func refreshRunningAppStatuses() {
        runningAppStatuses = splitApps.runningStatuses(for: settings.appRules)
    }

    private func configureMonitors() {
        networkMonitor.debounceSeconds = settings.autoTunnel.debounceSeconds
        networkMonitor.onEnvironmentDebounced = { [weak self] env in
            guard let self else { return }
            Task { @MainActor in await self.handleNetworkChange(env) }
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
                log(.tunnel, .error, "Tunnel dropped unexpectedly; enforcing Kill Switch")
                await enforceKillSwitch(reason: l10n.t("隧道意外中斷，已啟動斷網保護", "Tunnel dropped unexpectedly; Kill Switch active"))
                await attemptAutoReconnect()
                return
            }

            if st.tunnelUp && tunnelState.isConnected {
                if lifecycle.shouldTriggerStaleHandshakeCheck(latestHandshake: st.latestHandshake) {
                    log(.ddns, .warning, "WireGuard handshake stale (>150s); checking Endpoint DDNS")
                    await checkDDNSNow(reason: "stale-handshake")
                }

                let needsPF = !enabledAppRules.isEmpty || settings.allowInboundTunnel
                if settings.routingMode == .perApp && needsPF && (!st.pfEnabled || (!enabledAppRules.isEmpty && st.anchorGroups.isEmpty)) {
                    log(.pf, .warning, "PF policy drift detected; re-applying split-tunnel rules")
                    try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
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
        lifecycle.stopDDNSMonitor()
        do {
            let out = try await engine.uninstallEngine()
            tunnelState = .disconnected
            metrics = LiveTunnelMetrics()
            sleepPolicy.resetLocalState()
            refreshEngineInstallation()
            log(.app, .info, "Engine uninstalled: \(out)")
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Engine uninstall failed: \(error.localizedDescription)")
        }
    }

    // MARK: - Lid-Close Sleep Prevention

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
        persistSettings()
        powerMonitor.refreshNow()
        powerSnapshot = powerMonitor.snapshot
        await reconcileLidSleepPolicy(previousPowerSource: nil)
    }

    func syncSleepPolicyStatus() async {
        await sleepPolicy.syncStatus(
            featureEnabled: settings.preventLidSleepOnAC,
            currentPowerSource: powerSnapshot.source,
            log: log,
            onError: { [weak self] msg in self?.lastErrorMessage = msg }
        )
    }

    func reconcileLidSleepPolicy(previousPowerSource: PowerSource?) async {
        await sleepPolicy.reconcile(
            featureEnabled: settings.preventLidSleepOnAC,
            powerSourceProvider: { [weak self] in self?.powerSnapshot.source ?? .unknown },
            previousPowerSource: previousPowerSource,
            log: log,
            onError: { [weak self] msg in self?.lastErrorMessage = msg }
        )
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
            autoTunnel.recordManualOverride(for: networkMonitor.environment)
            isManualAutoTunnelOverrideActive = autoTunnel.isManualOverrideActive
        }
        let targetId = profileId ?? selectedProfile?.id
        guard let targetId else {
            lastErrorMessage = l10n.t("請先匯入至少一個 WireGuard 配置檔", "Please import at least one WireGuard profile first.")
            return
        }
        settings.selectedProfileId = targetId
        persistSettings()
        await connectInternal(profileId: targetId, reason: "manual")
    }

    func disconnectManual() async {
        if settings.autoTunnel.enabled {
            autoTunnel.recordManualOverride(for: networkMonitor.environment)
            isManualAutoTunnelOverrideActive = autoTunnel.isManualOverrideActive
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
            metrics = try await lifecycle.connect(
                profileId: profileId,
                reason: reason,
                settings: settings,
                enabledRules: enabledAppRules,
                log: log
            )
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
        defer { isBusy = false }

        do {
            metrics = try await lifecycle.disconnect(
                releaseDirect: releaseDirect,
                reason: reason,
                settings: settings,
                enabledRules: enabledAppRules,
                log: log
            )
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
        lifecycle.stopDDNSMonitor()
        if settings.routingMode == .perApp && !enabledAppRules.isEmpty {
            try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: true, log: log)
        }
        tunnelState = .killSwitchActive(reason: reason)
    }

    private func attemptAutoReconnect() async {
        guard let pid = selectedProfile?.id else { return }
        if let ssid = networkMonitor.environment.currentSSID,
           autoTunnel.isTrustedWiFi(ssid, config: settings.autoTunnel) {
            await disconnectInternal(releaseDirect: true, trustedSSID: ssid, reason: "trusted-wifi-recovery")
            return
        }
        try? await Task.sleep(nanoseconds: 2_000_000_000)
        await connectInternal(profileId: pid, reason: "auto-reconnect")
    }

    // MARK: - Routing Mode, DNS & DDNS

    func setRoutingMode(_ newMode: RoutingMode) async {
        guard newMode != settings.routingMode else { return }
        settings.routingMode = newMode
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: true)
    }

    func setDNSMode(_ newDNSMode: DNSMode) async {
        guard newDNSMode != settings.dnsMode else { return }
        settings.dnsMode = newDNSMode
        persistSettings()
        await applyLiveRoutingAndDNSConfig(reapplyPF: false)
    }

    func applyLiveRoutingAndDNSConfig(reapplyPF: Bool = false) async {
        guard tunnelState.isConnected else { return }
        isBusy = reapplyPF ? true : isBusy
        defer { if reapplyPF { isBusy = false } }
        do {
            metrics = try await lifecycle.applyLiveRoutingAndDNSConfig(
                settings: settings,
                enabledRules: enabledAppRules,
                reapplyPF: reapplyPF,
                log: log
            )
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.ddns, .error, "Routing/DNS update failed: \(error.localizedDescription)")
        }
    }

    func setAllowLocalNetwork(_ allow: Bool) async {
        settings.allowLocalNetwork = allow
        persistSettings()
        guard tunnelState.isConnected && settings.routingMode == .perApp else { return }
        try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
    }

    func setAllowInboundTunnel(_ allow: Bool) async {
        settings.allowInboundTunnel = allow
        persistSettings()
        guard tunnelState.isConnected && settings.routingMode == .perApp else { return }
        try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
    }

    private func startDDNSMonitor() {
        lifecycle.startDDNSMonitor(intervalSeconds: settings.ddnsCheckIntervalSeconds) { [weak self] in
            await self?.checkDDNSNow(reason: "periodic")
        }
    }

    func checkDDNSNow(reason: String = "manual") async {
        guard tunnelState.isConnected else { return }
        if let outcome = await lifecycle.checkDDNS(reason: reason, l10n: l10n, log: log) {
            metrics.lastDDNSCheck = outcome.checkedAt
            if let updatedIP = outcome.updatedEndpointIP {
                metrics.endpointIP = updatedIP
            }
            metrics.lastDDNSMessage = outcome.message
        }
    }

    // MARK: - Auto-Tunneling

    private func handleNetworkChange(_ env: NetworkEnvironment) async {
        let desc = TunnelPresentation.networkSummary(for: env, l10n: L10n(language: .en))
        log(.autoTunnel, .info, "Network changed -> \(desc)")
        if tunnelState.isConnected && env.kind != .offline {
            await checkDDNSNow(reason: "network-change")
        }
        await evaluateAutoTunnel(for: env)
    }

    func evaluateAutoTunnel(for env: NetworkEnvironment) async {
        guard engineInstalled else { return }
        let decision = autoTunnel.evaluate(
            environment: env,
            config: settings.autoTunnel,
            fallbackProfileId: selectedProfile?.id,
            isCurrentlyConnected: tunnelState.isConnected
        )
        isManualAutoTunnelOverrideActive = autoTunnel.isManualOverrideActive

        switch decision {
        case .connect(let profileId, let reason):
            log(.autoTunnel, .info, "Auto-Tunnel -> CONNECT (\(reason)) using '\(profileId)'")
            settings.selectedProfileId = profileId
            persistSettings()
            await connectInternal(profileId: profileId, reason: reason)

        case .disconnectDirect(let reason, let trustedSSID):
            log(.autoTunnel, .info, "Auto-Tunnel -> DISCONNECT DIRECT (\(reason))")
            await disconnectInternal(releaseDirect: true, trustedSSID: trustedSSID, reason: reason)

        case .keepCurrent(let reason):
            if let ssid = env.currentSSID,
               !tunnelState.isConnected,
               !autoTunnel.isManualOverrideActive,
               autoTunnel.isTrustedWiFi(ssid, config: settings.autoTunnel) {
                tunnelState = .pausedTrustedWiFi(ssid: ssid)
            } else if reason == "auto-tunnel-disabled", case .pausedTrustedWiFi = tunnelState {
                tunnelState = .disconnected
            }
        }
    }

    func resumeAutoTunnelOverride() async {
        autoTunnel.clearManualOverride()
        isManualAutoTunnelOverrideActive = false
        log(.autoTunnel, .info, "Manual override cleared; re-evaluating network")
        await evaluateAutoTunnel(for: networkMonitor.environment)
    }

    func addTrustedSSID(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if !settings.autoTunnel.trustedSSIDs.contains(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            settings.autoTunnel.trustedSSIDs.append(trimmed)
            persistSettings()
            Task { await evaluateAutoTunnel(for: networkMonitor.environment) }
        }
    }

    func removeTrustedSSID(_ ssid: String) {
        settings.autoTunnel.trustedSSIDs.removeAll { $0 == ssid }
        persistSettings()
        Task { await evaluateAutoTunnel(for: networkMonitor.environment) }
    }

    // MARK: - Split-Tunneling Apps

    func rule(for app: DiscoveredApp) -> AppRule {
        splitApps.rule(for: app, in: settings.appRules)
    }

    func setAppEnabled(_ app: DiscoveredApp, enabled: Bool) async {
        var r = rule(for: app)
        r.enabled = enabled
        splitApps.upsertRule(r, into: &settings.appRules)
        persistSettings()
        await applyRuleToggle(r, enabled: enabled)
    }

    func toggleRule(_ rule: AppRule, enabled: Bool) async {
        var updated = rule
        updated.enabled = enabled
        splitApps.upsertRule(updated, into: &settings.appRules)
        persistSettings()
        await applyRuleToggle(updated, enabled: enabled)
    }

    func addCustomTarget(url: URL) async {
        let rule = splitApps.makeCustomRule(for: url)
        splitApps.upsertRule(rule, into: &settings.appRules)
        persistSettings()
        await applyRuleToggle(rule, enabled: true)
    }

    func removeCustomRule(_ rule: AppRule) async {
        settings.appRules.removeAll { $0.path == rule.path }
        persistSettings()
        if tunnelState.isConnected && settings.routingMode == .perApp {
            try? await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
        }
    }

    private func applyRuleToggle(_ rule: AppRule, enabled: Bool) async {
        guard engineInstalled else { return }
        do {
            if enabled {
                _ = try await engine.ensureGroup(rule.groupName)
            }
            if tunnelState.isConnected && settings.routingMode == .perApp {
                try await lifecycle.applyPFRules(settings: settings, enabledGroups: enabledAppRules.map(\.groupName), blocksOnly: false, log: log)
            }
            refreshRunningAppStatuses()

            if enabled && splitApps.needsRelaunchPrompt(for: rule) {
                if settings.autoRelaunchRunningApps {
                    await relaunchAppInTunnel(rule)
                } else {
                    pendingRelaunch = PendingRelaunchPrompt(rule: rule)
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
            let out = try await splitApps.relaunchInTunnel(rule)
            log(.app, .info, "Relaunched '\(rule.name)' inside group \(rule.groupName): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
            refreshRunningAppStatuses()
        } catch {
            lastErrorMessage = error.localizedDescription
            log(.app, .error, "Relaunch '\(rule.name)' failed: \(error.localizedDescription)")
        }
    }

    func launchAppInTunnel(_ rule: AppRule) async {
        guard engineInstalled else { return }
        do {
            let out = try await splitApps.launchInTunnel(rule)
            log(.app, .info, "Launched '\(rule.name)' inside group \(rule.groupName): \(out.trimmingCharacters(in: .whitespacesAndNewlines))")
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
            persistSettings()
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
        persistSettings()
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
}
