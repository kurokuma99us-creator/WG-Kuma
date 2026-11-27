import Foundation
import AppKit
import SwiftUI
import WGKumaCore

extension PresentationTone {
    var swiftUIColor: Color {
        switch self {
        case .green: return .green
        case .orange: return .orange
        case .blue: return .blue
        case .red: return .red
        case .gray: return .gray
        case .secondary: return .secondary
        }
    }
}

protocol EngineControlling: Sendable {
    func bundledVersion() -> String?
    func installedVersion() -> String?
    func isEngineInstalled() -> Bool
    func needsEngineUpgrade() -> Bool
    func supportsSleepPolicy() -> Bool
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

extension EngineControlling {
    func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool) async throws -> String {
        try await applyRoutes(groups: groups, blocksOnly: blocksOnly, localNetwork: localNetwork, tunnelInbound: false)
    }

    func launchApp(groupName: String, appPath: String) async throws -> String {
        try await launchApp(groupName: groupName, appPath: appPath, extraArgs: [])
    }
}

extension EngineClient: EngineControlling {}

protocol ProfileStoring {
    func loadAll() -> [WireGuardProfile]
    @discardableResult
    func save(name: String, rawConfig: String, existingId: String?) throws -> WireGuardProfile
    @discardableResult
    func importFile(url: URL) throws -> WireGuardProfile
    func delete(id: String) throws
}

extension ProfileStore: ProfileStoring {}

protocol AppDiscovering {
    func discoverInstalledApps() -> [DiscoveredApp]
    func icon(for path: String) -> NSImage
    func runningStatus(for rule: AppRule) -> RunningAppStatus
    func terminateAppAndWait(for rule: AppRule, timeoutSeconds: Double) async
    func openNormally(path: String)
}

extension AppDiscovering {
    func terminateAppAndWait(for rule: AppRule) async {
        await terminateAppAndWait(for: rule, timeoutSeconds: 3.5)
    }
}

extension AppDiscoveryService: AppDiscovering {}
