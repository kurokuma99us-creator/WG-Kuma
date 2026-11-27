import Foundation
import AppKit
import WGKumaCore

public enum LocationAuthState: Equatable, Sendable {
    case authorized
    case notDetermined
    case denied
}

public struct DiscoveredApp: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let bundleIdentifier: String?
    public let path: String
    public let isCLI: Bool
    public let isUnsupportedWebKit: Bool

    public init(
        id: String,
        name: String,
        bundleIdentifier: String?,
        path: String,
        isCLI: Bool,
        isUnsupportedWebKit: Bool
    ) {
        self.id = id
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.path = path
        self.isCLI = isCLI
        self.isUnsupportedWebKit = isUnsupportedWebKit
    }
}

public struct RunningAppStatus: Equatable, Sendable {
    public let isRunning: Bool
    public let isInVPNGroup: Bool
    public let pids: [pid_t]

    public init(isRunning: Bool, isInVPNGroup: Bool, pids: [pid_t] = []) {
        self.isRunning = isRunning
        self.isInVPNGroup = isInVPNGroup
        self.pids = pids
    }
}

public struct DDNSUpdateResult: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case updated(oldIP: String, newIP: String)
        case unchanged(ip: String)
        case notRunning
    }
    public let kind: Kind
    public let rawOutput: String

    public init(kind: Kind, rawOutput: String) {
        self.kind = kind
        self.rawOutput = rawOutput
    }
}

public protocol EngineControlling: Sendable {
    func bundledVersion() -> String?
    func installedVersion() -> String?
    func isEngineInstalled() -> Bool
    func needsEngineUpgrade() -> Bool
    func installEngine() async throws -> String
    func uninstallEngine() async throws -> String
    func up(
        profileId: String,
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String
    func down() async throws -> String
    func updateEndpoint() async throws -> DDNSUpdateResult
    func setMode(
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String
    func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool, tunnelInbound: Bool) async throws -> String
    @discardableResult
    func ensureGroup(_ groupName: String) async throws -> Int
    func launchApp(groupName: String, appPath: String, extraArgs: [String]) async throws -> String
    func fetchStatus() async throws -> LiveTunnelMetrics
    func fetchSleepPolicyStatus() async throws -> SleepPolicyStatus
    func enableLidSleepPrevention(appPID: Int32) async throws -> SleepPolicyStatus
    func disableLidSleepPrevention(sleepIfLidClosed: Bool) async throws -> SleepPolicyStatus
    func disableLidSleepPreventionSynchronously()
}

public extension EngineControlling {
    func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool) async throws -> String {
        try await applyRoutes(groups: groups, blocksOnly: blocksOnly, localNetwork: localNetwork, tunnelInbound: false)
    }

    func launchApp(groupName: String, appPath: String) async throws -> String {
        try await launchApp(groupName: groupName, appPath: appPath, extraArgs: [])
    }
}

public protocol ProfileStoring {
    func loadAll() -> [WireGuardProfile]
    @discardableResult
    func save(name: String, rawConfig: String, existingId: String?) throws -> WireGuardProfile
    @discardableResult
    func importFile(url: URL) throws -> WireGuardProfile
    func delete(id: String) throws
}

public protocol AppDiscovering {
    func discoverInstalledApps() -> [DiscoveredApp]
    func icon(for path: String) -> NSImage
    func runningStatus(for rule: AppRule) -> RunningAppStatus
    func terminateAppAndWait(for rule: AppRule, timeoutSeconds: Double) async
    func openNormally(path: String)
}

public extension AppDiscovering {
    func terminateAppAndWait(for rule: AppRule) async {
        await terminateAppAndWait(for: rule, timeoutSeconds: 3.5)
    }
}

@MainActor
public protocol NetworkMonitoring: AnyObject {
    var environment: NetworkEnvironment { get }
    var locationAuthState: LocationAuthState { get }
    var isSSIDRedacted: Bool { get }
    var debounceSeconds: Double { get set }
    var onStateChanged: (() -> Void)? { get set }
    var onEnvironmentDebounced: ((NetworkEnvironment) -> Void)? { get set }
    var onSystemWake: (() -> Void)? { get set }

    func start()
    func stop()
    func refreshNow()
    func requestLocationPermission()
    func openLocationSettings()
}

@MainActor
public protocol PowerMonitoring: AnyObject {
    var snapshot: PowerSnapshot { get }
    var onSnapshotUpdated: ((PowerSnapshot, PowerSource) -> Void)? { get set }

    func start()
    func stop()
    func refreshNow()
}

@MainActor
public protocol DDNSMonitoring: AnyObject {
    func start(intervalSeconds: Int, onTick: @escaping () async -> Void)
    func updateInterval(_ seconds: Int)
    func stop()
}

public protocol LaunchAtLoginManaging: Sendable {
    var isEnabled: Bool { get }
    func setEnabled(_ enabled: Bool) throws
}
