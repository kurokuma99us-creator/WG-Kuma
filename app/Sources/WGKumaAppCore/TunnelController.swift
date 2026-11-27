import Foundation
import AppKit
import Combine
import WGKumaCore

public struct PendingRelaunchPrompt: Identifiable, Equatable, Sendable {
    public let id = UUID()
    public let rule: AppRule

    public init(rule: AppRule) {
        self.rule = rule
    }
}

/// `@MainActor` unidirectional state facade coordinating WG-Kuma's domain coordinators.
/// User-facing settings, Auto-Tunnel, Split-Apps, and Profile intents live in `TunnelController+Intents.swift`.
@MainActor
public final class TunnelController: ObservableObject {
    @Published public internal(set) var settings: AppSettings
    @Published public internal(set) var profiles: [WireGuardProfile] = []
    @Published public internal(set) var discoveredApps: [DiscoveredApp] = []
    @Published public internal(set) var tunnelState: TunnelState = .disconnected
    @Published public internal(set) var metrics: LiveTunnelMetrics = LiveTunnelMetrics()
    @Published public internal(set) var engineInstalled: Bool = false
    @Published public internal(set) var engineNeedsUpgrade: Bool = false
    @Published public internal(set) var networkEnvironment: NetworkEnvironment = NetworkEnvironment(kind: .offline)
    @Published public internal(set) var locationAuthState: LocationAuthState = .notDetermined
    @Published public internal(set) var isSSIDRedacted: Bool = false
    @Published public internal(set) var powerSnapshot: PowerSnapshot = PowerSnapshot()
    @Published public internal(set) var lidSleepPreventionActive: Bool = false
    @Published public internal(set) var isUpdatingSleepPolicy: Bool = false
    @Published public internal(set) var logs: [LogEntry] = []
    @Published public internal(set) var isBusy: Bool = false
    @Published public var lastErrorMessage: String?
    @Published public var pendingRelaunch: PendingRelaunchPrompt?
    @Published public internal(set) var runningAppStatuses: [String: RunningAppStatus] = [:]
    @Published public internal(set) var isManualAutoTunnelOverrideActive: Bool = false

    let engine: EngineControlling
    let appDiscovery: AppDiscovering
    let networkMonitor: NetworkMonitoring
    let powerMonitor: PowerMonitoring
    let launchAtLoginService: LaunchAtLoginManaging
    let settingsStore: SettingsStore
    let logStore: LogStore
    let profileCoordinator: ProfileCoordinator
    let lifecycle: TunnelLifecycleCoordinator
    let healthCoordinator: HealthAndWakeCoordinator
    let autoTunnel: AutoTunnelCoordinator
    let splitApps: SplitAppsCoordinator
    let sleepPolicy: SleepPolicyCoordinator
    private var terminateObserver: NSObjectProtocol?

    public var l10n: L10n { L10n(language: settings.language) }
    public var installedEngineVersion: String? { engine.installedVersion() }
    public var isEngineReady: Bool { engineInstalled && !engineNeedsUpgrade }
    public var enabledAppRules: [AppRule] { settings.appRules.filter(\.enabled) }

    public var selectedProfile: WireGuardProfile? {
        if let id = settings.selectedProfileId, let p = profiles.first(where: { $0.id == id }) {
            return p
        }
        return profiles.first
    }

    public init(
        engine: EngineControlling = EngineClient(),
        profileStore: ProfileStoring = ProfileStore(),
        appDiscovery: AppDiscovering = AppDiscoveryService(),
        networkMonitor: NetworkMonitoring? = nil,
        powerMonitor: PowerMonitoring? = nil,
        ddnsMonitor: DDNSMonitoring? = nil,
        launchAtLoginService: LaunchAtLoginManaging = LaunchAtLoginService(),
        settingsStore: SettingsStore? = nil,
        reconnectDelayNanoseconds: UInt64 = 2_000_000_000,
        autoStartBackgroundLoops: Bool = true
    ) {
        let netMon = networkMonitor ?? NetworkMonitor()
        let pwrMon = powerMonitor ?? PowerMonitor()
        let ddnsMon = ddnsMonitor ?? DDNSMonitor()
        let store = settingsStore ?? SettingsStore()
        let lifecycleCoord = TunnelLifecycleCoordinator(engine: engine, ddnsMonitor: ddnsMon)

        self.engine = engine
        self.appDiscovery = appDiscovery
        self.networkMonitor = netMon
        self.powerMonitor = pwrMon
        self.launchAtLoginService = launchAtLoginService
        self.settingsStore = store
        self.logStore = LogStore()
        self.profileCoordinator = ProfileCoordinator(store: profileStore)
        self.lifecycle = lifecycleCoord
        self.healthCoordinator = HealthAndWakeCoordinator(
            lifecycle: lifecycleCoord,
            reconnectDelayNanoseconds: reconnectDelayNanoseconds
        )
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
        configureMonitors(startMonitors: autoStartBackgroundLoops)
        registerTerminationCleanup()

        if autoStartBackgroundLoops {
            Task { [weak self] in
                guard let controller = self else { return }
                await controller.syncInitialStatus()
                controller.lifecycle.startStatusPolling { [weak controller] in
                    await controller?.pollTunnelHealth()
                }
            }
        }
    }

    // MARK: - Persistence & Logging

    func persistSettings() {
        do {
            try settingsStore.save(settings)
        } catch {
            log(.app, .warning, "Failed saving settings: \(error.localizedDescription)")
        }
        networkMonitor.debounceSeconds = settings.autoTunnel.debounceSeconds
        lifecycle.updateDDNSInterval(settings.ddnsCheckIntervalSeconds)
    }

    public func log(_ category: LogCategory, _ level: LogLevel = .info, _ message: String) {
        logStore.append(category: category, level: level, message: message)
        logs = logStore.entries
    }

    public func clearLogs() {
        logStore.clear()
        logs = []
    }

    public func dismissError() {
        lastErrorMessage = nil
    }

    public func exportLogsText() -> String {
        logStore.exportText()
    }

    public func appIcon(for path: String) -> NSImage {
        appDiscovery.icon(for: path)
    }

    // MARK: - Bootstrap, Monitors & Health Polling

    public func refreshEngineInstallation() {
        engineInstalled = engine.isEngineInstalled()
        engineNeedsUpgrade = engine.needsEngineUpgrade()
    }

    public func reloadProfiles() {
        profiles = profileCoordinator.reload(settings: &settings)
        persistSettings()
    }

    public func refreshInstalledApps() {
        discoveredApps = splitApps.discoverInstalledApps()
        refreshRunningAppStatuses()
    }

    public func refreshRunningAppStatuses() {
        runningAppStatuses = splitApps.runningStatuses(for: settings.appRules)
    }

    func syncNetworkMirror() {
        networkEnvironment = networkMonitor.environment
        locationAuthState = networkMonitor.locationAuthState
        isSSIDRedacted = networkMonitor.isSSIDRedacted
    }

    private func configureMonitors(startMonitors: Bool) {
        networkMonitor.debounceSeconds = settings.autoTunnel.debounceSeconds
        networkMonitor.onStateChanged = { [weak self] in
            self?.syncNetworkMirror()
        }
        networkMonitor.onEnvironmentDebounced = { [weak self] env in
            guard let self else { return }
            self.syncNetworkMirror()
            Task { @MainActor in await self.handleNetworkChange(env) }
        }
        networkMonitor.onSystemWake = { [weak self] in
            guard let self else { return }
            Task { @MainActor in await self.handleSystemWake() }
        }
        if startMonitors {
            networkMonitor.start()
        }
        syncNetworkMirror()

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
        if startMonitors {
            powerMonitor.start()
        }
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

    public func syncInitialStatus() async {
        guard isEngineReady else { return }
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
                await evaluateAutoTunnel(for: networkEnvironment)
            }
        } catch {
            log(.tunnel, .warning, "Initial status check skipped: \(error.localizedDescription)")
        }
    }

    public func handleSystemWake() async {
        log(.autoTunnel, .info, "System woke from sleep; verifying tunnel & DDNS")
        powerMonitor.refreshNow()
        powerSnapshot = powerMonitor.snapshot
        syncNetworkMirror()
        await reconcileLidSleepPolicy(previousPowerSource: nil)
        if tunnelState.isConnected {
            await checkDDNSNow(reason: "wake")
        }
        await evaluateAutoTunnel(for: networkEnvironment)
    }

    public func pollTunnelHealth() async {
        refreshRunningAppStatuses()
        let prevPowerSource = powerSnapshot.source
        powerMonitor.refreshNow()
        powerSnapshot = powerMonitor.snapshot
        if powerSnapshot.source == prevPowerSource,
           isEngineReady && !isUpdatingSleepPolicy && (settings.preventLidSleepOnAC || lidSleepPreventionActive) {
            await syncSleepPolicyStatus()
        }
        guard isEngineReady, !isBusy else { return }
        do {
            let st = try await engine.fetchStatus()
            let prevLastDDNS = metrics.lastDDNSCheck
            let prevDDNSMessage = metrics.lastDDNSMessage
            metrics = st
            metrics.lastDDNSCheck = prevLastDDNS
            metrics.lastDDNSMessage = prevDDNSMessage

            let reactions = healthCoordinator.evaluatePollSnapshot(
                wasConnected: tunnelState.isConnected,
                liveStatus: st,
                settings: settings,
                enabledRules: enabledAppRules
            )
            for reaction in reactions {
                switch reaction {
                case .none:
                    break
                case .tunnelDroppedUnexpectedly:
                    log(.tunnel, .error, "Tunnel dropped unexpectedly; enforcing Kill Switch")
                    await healthCoordinator.enforceKillSwitch(settings: settings, enabledRules: enabledAppRules, log: log)
                    tunnelState = .killSwitchActive(
                        reason: l10n.t("隧道意外中斷，已啟動斷網保護", "Tunnel dropped unexpectedly; Kill Switch active")
                    )
                    await attemptAutoReconnect()
                    return
                case .checkStaleHandshakeDDNS:
                    log(.ddns, .warning, "WireGuard handshake stale (>150s); checking Endpoint DDNS")
                    await checkDDNSNow(reason: "stale-handshake")
                case .healPFDrift:
                    log(.pf, .warning, "PF policy drift detected; re-applying split-tunnel rules")
                    try? await lifecycle.applyPFRules(
                        settings: settings,
                        enabledGroups: enabledAppRules.map(\.groupName),
                        blocksOnly: false,
                        log: log
                    )
                }
            }
        } catch {
            // Silent on transient status poll failures
        }
    }

    // MARK: - Engine Install / Uninstall & Lid-Sleep Policy

    public func installEngine() async {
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

    public func uninstallEngine() async {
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

    public func syncSleepPolicyStatus() async {
        await sleepPolicy.syncStatus(
            featureEnabled: settings.preventLidSleepOnAC,
            currentPowerSource: powerSnapshot.source,
            log: log,
            onError: { [weak self] msg in self?.lastErrorMessage = msg }
        )
    }

    public func reconcileLidSleepPolicy(previousPowerSource: PowerSource?) async {
        await sleepPolicy.reconcile(
            featureEnabled: settings.preventLidSleepOnAC,
            powerSourceProvider: { [weak self] in self?.powerSnapshot.source ?? .unknown },
            previousPowerSource: previousPowerSource,
            log: log,
            onError: { [weak self] msg in self?.lastErrorMessage = msg }
        )
    }

    // MARK: - Core Tunnel Lifecycle & DDNS

    public func toggleManualConnection() async {
        if tunnelState.isConnected || tunnelState.isTransitioning {
            await disconnectManual()
        } else {
            await connectManual()
        }
    }

    public func connectManual(profileId: String? = nil) async {
        if settings.autoTunnel.enabled {
            autoTunnel.recordManualOverride(for: networkEnvironment)
            isManualAutoTunnelOverrideActive = autoTunnel.isManualOverrideActive
        }
        guard let targetId = profileId ?? selectedProfile?.id else {
            lastErrorMessage = l10n.t("請先匯入至少一個 WireGuard 配置檔", "Please import at least one WireGuard profile first.")
            return
        }
        settings.selectedProfileId = targetId
        persistSettings()
        await connectInternal(profileId: targetId, reason: "manual")
    }

    public func disconnectManual() async {
        if settings.autoTunnel.enabled {
            autoTunnel.recordManualOverride(for: networkEnvironment)
            isManualAutoTunnelOverrideActive = autoTunnel.isManualOverrideActive
        }
        let releaseDirect = (settings.manualDisconnectPolicy == .releaseDirect)
        await disconnectInternal(
            releaseDirect: releaseDirect,
            trustedSSID: nil,
            reason: releaseDirect ? "manual-direct" : "manual-killswitch"
        )
    }

    func connectInternal(profileId: String, reason: String) async {
        guard isEngineReady else {
            lastErrorMessage = l10n.t("請先安裝或更新特權引擎", "Please install or upgrade the privileged engine first.")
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

    func disconnectInternal(releaseDirect: Bool, trustedSSID: String?, reason: String) async {
        guard isEngineReady, !isBusy else { return }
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

    private func attemptAutoReconnect() async {
        guard let pid = selectedProfile?.id else { return }
        if let ssid = networkEnvironment.currentSSID,
           autoTunnel.isTrustedWiFi(ssid, config: settings.autoTunnel) {
            await disconnectInternal(releaseDirect: true, trustedSSID: ssid, reason: "trusted-wifi-recovery")
            return
        }
        await healthCoordinator.waitBeforeAutoReconnect()
        await connectInternal(profileId: pid, reason: "auto-reconnect")
    }

    func startDDNSMonitor() {
        lifecycle.startDDNSMonitor(intervalSeconds: settings.ddnsCheckIntervalSeconds) { [weak self] in
            await self?.checkDDNSNow(reason: "periodic")
        }
    }

    public func checkDDNSNow(reason: String = "manual") async {
        guard tunnelState.isConnected else { return }
        if let outcome = await lifecycle.checkDDNS(reason: reason, l10n: l10n, log: log) {
            metrics.lastDDNSCheck = outcome.checkedAt
            if let updatedIP = outcome.updatedEndpointIP {
                metrics.endpointIP = updatedIP
            }
            metrics.lastDDNSMessage = outcome.message
        }
    }
}
