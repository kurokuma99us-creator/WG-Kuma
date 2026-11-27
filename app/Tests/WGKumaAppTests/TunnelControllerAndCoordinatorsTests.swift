import Foundation
import AppKit
import Testing
@testable import WGKumaCore
@testable import WGKumaAppCore

private final class MockEngine: EngineControlling, @unchecked Sendable {
    var installed = true
    var needsUpgrade = false
    var statusToReturn = LiveTunnelMetrics()
    var ddnsResult = DDNSUpdateResult(kind: .unchanged(ip: "198.51.100.9"), rawOutput: "UNCHANGED")
    var sleepStatus = SleepPolicyStatus(sleepDisabled: false, managed: false, powerSource: .ac, lidClosed: false, watchdogRunning: false)

    private(set) var upCalls: [String] = []
    private(set) var downCalls = 0
    private(set) var routeCalls: [(groups: [String], blocksOnly: Bool, localNetwork: Bool, inbound: Bool)] = []
    private(set) var sleepEnableCalls = 0
    private(set) var sleepDisableCalls: [Bool] = []

    func bundledVersion() -> String? { "\(EngineConstants.engineVersion)" }
    func installedVersion() -> String? { needsUpgrade ? "1" : "\(EngineConstants.engineVersion)" }
    func isEngineInstalled() -> Bool { installed }
    func needsEngineUpgrade() -> Bool { needsUpgrade }
    func installEngine() async throws -> String { installed = true; needsUpgrade = false; return "INSTALLED" }
    func uninstallEngine() async throws -> String { installed = false; return "UNINSTALLED" }

    func up(profileId: String, mode: RoutingMode, dnsMode: DNSMode, splitDomains: [String], bypassDomains: [String], tunnelSubnets: [String]) async throws -> String {
        upCalls.append(profileId)
        statusToReturn.tunnelUp = true
        statusToReturn.profileId = profileId
        statusToReturn.interfaceName = "utun7"
        statusToReturn.routingMode = mode
        statusToReturn.dnsMode = dnsMode
        statusToReturn.pfEnabled = true
        return "CONNECTED"
    }

    func down() async throws -> String {
        downCalls += 1
        statusToReturn.tunnelUp = false
        return "DISCONNECTED"
    }

    func updateEndpoint() async throws -> DDNSUpdateResult { ddnsResult }

    func setMode(mode: RoutingMode, dnsMode: DNSMode, splitDomains: [String], bypassDomains: [String], tunnelSubnets: [String]) async throws -> String {
        statusToReturn.routingMode = mode
        statusToReturn.dnsMode = dnsMode
        return "MODE_UPDATED"
    }

    func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool, tunnelInbound: Bool) async throws -> String {
        routeCalls.append((groups, blocksOnly, localNetwork, tunnelInbound))
        statusToReturn.pfEnabled = !groups.isEmpty || tunnelInbound
        statusToReturn.anchorGroups = groups
        return "ROUTED"
    }

    func ensureGroup(_ groupName: String) async throws -> Int { 7900 }
    func launchApp(groupName: String, appPath: String, extraArgs: [String]) async throws -> String { "LAUNCHED" }
    func fetchStatus() async throws -> LiveTunnelMetrics { statusToReturn }
    func fetchSleepPolicyStatus() async throws -> SleepPolicyStatus { sleepStatus }

    func enableLidSleepPrevention(appPID: Int32) async throws -> SleepPolicyStatus {
        sleepEnableCalls += 1
        sleepStatus = SleepPolicyStatus(sleepDisabled: true, managed: true, powerSource: .ac, lidClosed: false, watchdogRunning: true)
        return sleepStatus
    }

    func disableLidSleepPrevention(sleepIfLidClosed: Bool) async throws -> SleepPolicyStatus {
        sleepDisableCalls.append(sleepIfLidClosed)
        sleepStatus = SleepPolicyStatus(sleepDisabled: false, managed: false, powerSource: .battery, lidClosed: false, watchdogRunning: false)
        return sleepStatus
    }

    func disableLidSleepPreventionSynchronously() {}
}

private final class MockProfileStore: ProfileStoring {
    var profiles: [WireGuardProfile] = []

    func loadAll() -> [WireGuardProfile] { profiles }

    func save(name: String, rawConfig: String, existingId: String?) throws -> WireGuardProfile {
        let parsed = try WireGuardConfigParser.parse(rawConfig)
        let id = existingId ?? WireGuardConfigParser.sanitizeProfileId(name)
        let p = WireGuardProfile(id: id, name: name, rawConfig: rawConfig, parsed: parsed)
        profiles.removeAll { $0.id == id }
        profiles.append(p)
        return p
    }

    func importFile(url: URL) throws -> WireGuardProfile {
        let raw = try String(contentsOf: url, encoding: .utf8)
        return try save(name: url.deletingPathExtension().lastPathComponent, rawConfig: raw, existingId: nil)
    }

    func delete(id: String) throws {
        profiles.removeAll { $0.id == id }
    }
}

private final class MockAppDiscovery: AppDiscovering {
    var apps: [DiscoveredApp] = []
    var statuses: [String: RunningAppStatus] = [:]

    func discoverInstalledApps() -> [DiscoveredApp] { apps }
    func icon(for path: String) -> NSImage { NSImage() }
    func runningStatus(for rule: AppRule) -> RunningAppStatus {
        statuses[rule.path] ?? RunningAppStatus(isRunning: false, isInVPNGroup: false)
    }
    func terminateAppAndWait(for rule: AppRule, timeoutSeconds: Double) async {}
    func openNormally(path: String) {}
}

@MainActor
private final class MockNetworkMonitor: NetworkMonitoring {
    var environment: NetworkEnvironment = NetworkEnvironment(kind: .wifi(ssid: "CafeWiFi"), interfaceName: "en0")
    var locationAuthState: LocationAuthState = .authorized
    var isSSIDRedacted: Bool = false
    var debounceSeconds: Double = 2.5
    var onStateChanged: (() -> Void)?
    var onEnvironmentDebounced: ((NetworkEnvironment) -> Void)?
    var onSystemWake: (() -> Void)?

    func start() {}
    func stop() {}
    func refreshNow() { onStateChanged?() }
    func requestLocationPermission() {}
    func openLocationSettings() {}
}

@MainActor
private final class MockPowerMonitor: PowerMonitoring {
    var snapshot: PowerSnapshot = PowerSnapshot(source: .ac, hasBattery: true, batteryPercent: 85, isCharging: true)
    var onSnapshotUpdated: ((PowerSnapshot, PowerSource) -> Void)?

    func start() {}
    func stop() {}
    func refreshNow() {}
}

@MainActor
private final class MockDDNSMonitor: DDNSMonitoring {
    func start(intervalSeconds: Int, onTick: @escaping () async -> Void) {}
    func updateInterval(_ seconds: Int) {}
    func stop() {}
}

private struct MockLaunchAtLogin: LaunchAtLoginManaging {
    var isEnabled: Bool { false }
    func setEnabled(_ enabled: Bool) throws {}
}

@Suite("TunnelControllerAndCoordinators")
@MainActor
struct TunnelControllerAndCoordinatorsTests {
    private let sampleConf = """
    [Interface]
    PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=
    Address = 10.66.66.2/32
    DNS = 10.66.66.1

    [Peer]
    PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
    Endpoint = vpn.example.com:51820
    AllowedIPs = 0.0.0.0/0
    """

    private func makeFixture() throws -> (
        controller: TunnelController,
        engine: MockEngine,
        net: MockNetworkMonitor,
        pwr: MockPowerMonitor,
        cleanup: () -> Void
    ) {
        let tmpDir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("wgkuma-app-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)

        let engine = MockEngine()
        let profileStore = MockProfileStore()
        _ = try profileStore.save(name: "Home", rawConfig: sampleConf, existingId: "home")
        let discovery = MockAppDiscovery()
        let net = MockNetworkMonitor()
        let pwr = MockPowerMonitor()
        let ddns = MockDDNSMonitor()
        let settingsStore = SettingsStore(settingsURL: tmpDir.appendingPathComponent("settings.json"))

        let controller = TunnelController(
            engine: engine,
            profileStore: profileStore,
            appDiscovery: discovery,
            networkMonitor: net,
            powerMonitor: pwr,
            ddnsMonitor: ddns,
            launchAtLoginService: MockLaunchAtLogin(),
            settingsStore: settingsStore,
            reconnectDelayNanoseconds: 0,
            autoStartBackgroundLoops: false
        )
        return (controller, engine, net, pwr, { try? FileManager.default.removeItem(at: tmpDir) })
    }

    @Test("Manual connect, Kill Switch manual disconnect, and unexpected drop auto-reconnect")
    func lifecycleAndKillSwitchRecovery() async throws {
        let (controller, engine, _, _, cleanup) = try makeFixture()
        defer { cleanup() }

        let curlRule = AppRule(bundleIdentifier: nil, name: "curl", path: "/usr/bin/curl", isCLI: true, enabled: true)
        await controller.toggleRule(curlRule, enabled: true)
        controller.setManualDisconnectPolicy(.keepKillSwitch)

        await controller.connectManual()
        #expect(controller.tunnelState == .connected)
        #expect(engine.upCalls == ["home"])

        // Simulate unexpected tunnel drop during health poll -> locks PF blocksOnly and auto-reconnects
        engine.statusToReturn.tunnelUp = false
        await controller.pollTunnelHealth()
        #expect(engine.routeCalls.contains { $0.blocksOnly && $0.groups == [curlRule.groupName] })
        #expect(controller.tunnelState == .connected)
        #expect(engine.upCalls == ["home", "home"])

        // Manual disconnect with keepKillSwitch policy retains Kill Switch state
        await controller.disconnectManual()
        if case .killSwitchActive = controller.tunnelState {
            // expected
        } else {
            Issue.record("Expected killSwitchActive after manual disconnect with keepKillSwitch")
        }
    }

    @Test("PF drift detection heals missing anchor groups automatically during health poll")
    func pfDriftSelfHealing() async throws {
        let (controller, engine, _, _, cleanup) = try makeFixture()
        defer { cleanup() }

        let appRule = AppRule(bundleIdentifier: "org.mozilla.firefox", name: "Firefox", path: "/Applications/Firefox.app", enabled: true)
        await controller.toggleRule(appRule, enabled: true)
        await controller.connectManual()
        let countBefore = engine.routeCalls.count

        // Simulate external pfctl flush wiping anchorGroups while tunnel stays up
        engine.statusToReturn.anchorGroups = []
        await controller.pollTunnelHealth()
        #expect(engine.routeCalls.count == countBefore + 1)
        #expect(engine.routeCalls.last?.blocksOnly == false)
        #expect(engine.routeCalls.last?.groups == [appRule.groupName])
    }

    @Test("Auto-Tunnel respects manual override until SSID changes and pauses on Trusted Wi-Fi")
    func autoTunnelAndManualOverride() async throws {
        let (controller, _, net, _, cleanup) = try makeFixture()
        defer { cleanup() }

        controller.addTrustedSSID("Home-*")
        controller.setAutoTunnelEnabled(true)
        await controller.evaluateAutoTunnel(for: NetworkEnvironment(kind: .wifi(ssid: "Airport"), interfaceName: "en0"))
        #expect(controller.tunnelState == .connected)

        // User manually disconnects on Airport -> override suppresses auto-reconnect on Airport
        net.environment = NetworkEnvironment(kind: .wifi(ssid: "Airport"), interfaceName: "en0")
        controller.refreshNetworkState()
        await controller.disconnectManual()
        #expect(controller.isManualAutoTunnelOverrideActive)

        await controller.evaluateAutoTunnel(for: net.environment)
        #expect(controller.tunnelState == .disconnected)

        // Switching to Home-5G clears override and transitions to pausedTrustedWiFi
        await controller.handleNetworkChange(NetworkEnvironment(kind: .wifi(ssid: "Home-5G"), interfaceName: "en0"))
        #expect(!controller.isManualAutoTunnelOverrideActive)
        #expect(controller.tunnelState == .pausedTrustedWiFi(ssid: "Home-5G"))
    }

    @Test("Lid-sleep prevention enables on AC and disables with sleep-if-closed on battery transition")
    func lidSleepACToBatteryReconciliation() async throws {
        let (controller, engine, _, pwr, cleanup) = try makeFixture()
        defer { cleanup() }

        await controller.setPreventLidSleepOnAC(true)
        #expect(controller.lidSleepPreventionActive)
        #expect(engine.sleepEnableCalls == 1)

        let batterySnap = PowerSnapshot(source: .battery, hasBattery: true, batteryPercent: 80, isCharging: false)
        pwr.snapshot = batterySnap
        pwr.onSnapshotUpdated?(batterySnap, .ac)
        for _ in 0..<20 where controller.lidSleepPreventionActive || controller.isUpdatingSleepPolicy {
            await Task.yield()
        }

        #expect(!controller.lidSleepPreventionActive)
        #expect(engine.sleepDisableCalls == [true])
    }

    @Test("LogStore ring buffer caps entries and ProfileCoordinator reassigns deleted active profile")
    func logRingBufferAndProfileFallback() throws {
        let logStore = LogStore(maxEntries: 12)
        for i in 1...20 {
            logStore.append(category: .app, level: .info, message: "msg-\(i)")
        }
        #expect(logStore.entries.count == 12)
        #expect(logStore.entries.first?.message == "msg-9")
        #expect(logStore.exportText().contains("[APP] [INFO] msg-20"))

        let (controller, _, _, _, cleanup) = try makeFixture()
        defer { cleanup() }
        try controller.saveProfile(name: "Backup", rawConfig: sampleConf, existingId: "backup")
        #expect(controller.settings.selectedProfileId == "backup")
        controller.deleteProfile(id: "backup")
        #expect(controller.settings.selectedProfileId == "home")
    }
}
