import Foundation
import AppKit
import WGKumaCore

struct DiscoveredApp: Identifiable, Hashable {
    let id: String
    let name: String
    let bundleIdentifier: String?
    let path: String
    let isCLI: Bool
    let isUnsupportedWebKit: Bool
}

struct RunningAppStatus: Equatable {
    let isRunning: Bool
    let isInVPNGroup: Bool
    let pids: [pid_t]
}

final class AppDiscoveryService {
    private var iconCache: [String: NSImage] = [:]

    func discoverInstalledApps() -> [DiscoveredApp] {
        let fm = FileManager.default
        let searchRoots: [URL] = [
            URL(fileURLWithPath: "/Applications"),
            URL(fileURLWithPath: "/Applications/Utilities"),
            URL(fileURLWithPath: "/System/Applications"),
            fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications")
        ]

        var seenPaths = Set<String>()
        var results: [DiscoveredApp] = []
        let selfBundle = Bundle.main.bundleIdentifier?.lowercased()

        for root in searchRoots {
            guard let items = try? fm.contentsOfDirectory(
                at: root,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ) else { continue }

            for item in items where item.pathExtension == "app" {
                let path = item.standardizedFileURL.path
                guard !seenPaths.contains(path) else { continue }
                seenPaths.insert(path)

                let bundle = Bundle(url: item)
                let bundleId = bundle?.bundleIdentifier
                if let bid = bundleId?.lowercased(), let selfBundle, bid == selfBundle {
                    continue
                }
                if item.lastPathComponent.lowercased() == "wg-kuma.app" {
                    continue
                }

                let displayName = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                    ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
                    ?? item.deletingPathExtension().lastPathComponent

                results.append(DiscoveredApp(
                    id: path,
                    name: displayName,
                    bundleIdentifier: bundleId,
                    path: path,
                    isCLI: false,
                    isUnsupportedWebKit: AppRule.isUnsupportedWebKitApp(bundleIdentifier: bundleId)
                ))
            }
        }

        return results.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func icon(for path: String) -> NSImage {
        if let cached = iconCache[path] {
            return cached
        }
        let img = NSWorkspace.shared.icon(forFile: path)
        img.size = NSSize(width: 28, height: 28)
        iconCache[path] = img
        return img
    }

    func runningStatus(for rule: AppRule) -> RunningAppStatus {
        let running = matchingRunningApplications(for: rule)
        guard !running.isEmpty else {
            return RunningAppStatus(isRunning: false, isInVPNGroup: false, pids: [])
        }
        let pids = running.map(\.processIdentifier)
        let targetGid = lookupGroupGID(rule.groupName)
        let inGroup: Bool
        if let targetGid {
            inGroup = pids.contains { processGID(pid: $0) == targetGid }
        } else {
            inGroup = false
        }
        return RunningAppStatus(isRunning: true, isInVPNGroup: inGroup, pids: pids)
    }

    func matchingRunningApplications(for rule: AppRule) -> [NSRunningApplication] {
        NSWorkspace.shared.runningApplications.filter { app in
            if let ruleBid = rule.bundleIdentifier, let appBid = app.bundleIdentifier,
               !ruleBid.isEmpty, ruleBid.caseInsensitiveCompare(appBid) == .orderedSame {
                return true
            }
            if let appPath = app.bundleURL?.standardizedFileURL.path,
               appPath == URL(fileURLWithPath: rule.path).standardizedFileURL.path {
                return true
            }
            return false
        }
    }

    func terminateAppAndWait(for rule: AppRule, timeoutSeconds: Double = 3.5) async {
        let apps = await MainActor.run { matchingRunningApplications(for: rule) }
        guard !apps.isEmpty else { return }

        await MainActor.run {
            for app in apps {
                app.terminate()
            }
        }

        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            let stillAlive = await MainActor.run {
                apps.contains { !$0.isTerminated }
            }
            if !stillAlive { return }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }
        await MainActor.run {
            for app in apps where !app.isTerminated {
                app.forceTerminate()
            }
        }
        try? await Task.sleep(nanoseconds: 250_000_000)
    }

    func openNormally(path: String) {
        let url = URL(fileURLWithPath: path)
        let cfg = NSWorkspace.OpenConfiguration()
        NSWorkspace.shared.openApplication(at: url, configuration: cfg, completionHandler: nil)
    }

    private func lookupGroupGID(_ groupName: String) -> gid_t? {
        guard let grp = getgrnam(groupName) else { return nil }
        return grp.pointee.gr_gid
    }

    private func processGID(pid: pid_t) -> gid_t? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/ps")
        proc.arguments = ["-o", "rgid=", "-p", "\(pid)"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if let val = UInt32(text) {
                return gid_t(val)
            }
        } catch {}
        return nil
    }
}
