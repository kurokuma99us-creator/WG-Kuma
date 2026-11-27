import Foundation
import WGKumaCore

/// Owns per-app discovery, rule persistence helpers, Unix group creation, and tunnel relaunch workflow.
@MainActor
final class SplitAppsCoordinator {
    private let engine: EngineControlling
    private let appDiscovery: AppDiscovering

    init(engine: EngineControlling, appDiscovery: AppDiscovering) {
        self.engine = engine
        self.appDiscovery = appDiscovery
    }

    func discoverInstalledApps() -> [DiscoveredApp] {
        appDiscovery.discoverInstalledApps()
    }

    func runningStatuses(for rules: [AppRule]) -> [String: RunningAppStatus] {
        var map: [String: RunningAppStatus] = [:]
        for rule in rules {
            map[rule.path] = appDiscovery.runningStatus(for: rule)
        }
        return map
    }

    func rule(for app: DiscoveredApp, in rules: [AppRule]) -> AppRule {
        if let existing = rules.first(where: { $0.path == app.path }) {
            return existing
        }
        return AppRule(
            bundleIdentifier: app.bundleIdentifier,
            name: app.name,
            path: app.path,
            isCLI: app.isCLI,
            enabled: false
        )
    }

    func makeCustomRule(for url: URL) -> AppRule {
        let path = url.standardizedFileURL.path
        let isBundle = url.pathExtension.lowercased() == "app"
        let bundle = isBundle ? Bundle(url: url) : nil
        let name = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? url.deletingPathExtension().lastPathComponent
        return AppRule(
            bundleIdentifier: bundle?.bundleIdentifier,
            name: name,
            path: path,
            isCLI: !isBundle,
            enabled: true
        )
    }

    func upsertRule(_ rule: AppRule, into rules: inout [AppRule]) {
        if let idx = rules.firstIndex(where: { $0.path == rule.path }) {
            rules[idx] = rule
        } else {
            rules.append(rule)
        }
    }

    func relaunchInTunnel(_ rule: AppRule) async throws -> String {
        _ = try await engine.ensureGroup(rule.groupName)
        await appDiscovery.terminateAppAndWait(for: rule)
        let out = try await engine.launchApp(groupName: rule.groupName, appPath: rule.path)
        try? await Task.sleep(nanoseconds: 500_000_000)
        return out
    }

    func launchInTunnel(_ rule: AppRule) async throws -> String {
        _ = try await engine.ensureGroup(rule.groupName)
        let out = try await engine.launchApp(groupName: rule.groupName, appPath: rule.path)
        try? await Task.sleep(nanoseconds: 500_000_000)
        return out
    }

    func needsRelaunchPrompt(for rule: AppRule) -> Bool {
        guard !rule.isCLI else { return false }
        let status = appDiscovery.runningStatus(for: rule)
        return status.isRunning && !status.isInVPNGroup
    }
}
