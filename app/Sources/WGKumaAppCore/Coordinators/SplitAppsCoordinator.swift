import Foundation
import WGKumaCore

/// Owns per-app discovery, rule persistence helpers, Unix group creation, and tunnel relaunch workflow.
@MainActor
public final class SplitAppsCoordinator {
    private let engine: EngineControlling
    private let appDiscovery: AppDiscovering

    public init(engine: EngineControlling, appDiscovery: AppDiscovering) {
        self.engine = engine
        self.appDiscovery = appDiscovery
    }

    public func discoverInstalledApps() -> [DiscoveredApp] {
        appDiscovery.discoverInstalledApps()
    }

    public func runningStatuses(for rules: [AppRule]) -> [String: RunningAppStatus] {
        var map: [String: RunningAppStatus] = [:]
        for rule in rules {
            map[rule.path] = appDiscovery.runningStatus(for: rule)
        }
        return map
    }

    public func rule(for app: DiscoveredApp, in rules: [AppRule]) -> AppRule {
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

    public func makeCustomRule(for url: URL) -> AppRule {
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

    public func upsertRule(_ rule: AppRule, into rules: inout [AppRule]) {
        if let idx = rules.firstIndex(where: { $0.path == rule.path }) {
            rules[idx] = rule
        } else {
            rules.append(rule)
        }
    }

    public func relaunchInTunnel(_ rule: AppRule, settleDelayNanoseconds: UInt64 = 500_000_000) async throws -> String {
        _ = try await engine.ensureGroup(rule.groupName)
        await appDiscovery.terminateAppAndWait(for: rule)
        let out = try await engine.launchApp(groupName: rule.groupName, appPath: rule.path)
        if settleDelayNanoseconds > 0 {
            try? await Task.sleep(nanoseconds: settleDelayNanoseconds)
        }
        return out
    }

    public func launchInTunnel(_ rule: AppRule, settleDelayNanoseconds: UInt64 = 500_000_000) async throws -> String {
        _ = try await engine.ensureGroup(rule.groupName)
        let out = try await engine.launchApp(groupName: rule.groupName, appPath: rule.path)
        if settleDelayNanoseconds > 0 {
            try? await Task.sleep(nanoseconds: settleDelayNanoseconds)
        }
        return out
    }

    public func needsRelaunchPrompt(for rule: AppRule) -> Bool {
        guard !rule.isCLI else { return false }
        let status = appDiscovery.runningStatus(for: rule)
        return status.isRunning && !status.isInVPNGroup
    }
}
