import Foundation
import WGKumaCore

struct CommandOutput: Sendable {
    let exitCode: Int32
    let stdout: String
    let stderr: String
}

enum EngineError: Error, LocalizedError {
    case engineNotInstalled
    case bundledEngineMissing
    case commandFailed(code: Int32, message: String)

    var errorDescription: String? {
        switch self {
        case .engineNotInstalled:
            return "Privileged engine is not installed yet."
        case .bundledEngineMissing:
            return "Bundled engine directory was not found inside WG-Kuma.app."
        case .commandFailed(let code, let message):
            return message.isEmpty ? "Engine command failed (exit \(code))." : message
        }
    }
}

struct DDNSUpdateResult: Sendable {
    enum Kind: Sendable {
        case updated(oldIP: String, newIP: String)
        case unchanged(ip: String)
        case notRunning
    }
    let kind: Kind
    let rawOutput: String
}

final class EngineClient: @unchecked Sendable {
    static let installedRoot = "/Library/Application Support/WG-Kuma/engine"
    static let sudoersPath = "/etc/sudoers.d/wg-kuma"

    let currentUser: String

    init() {
        self.currentUser = NSUserName()
    }

    var bundledEnginePath: String? {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("engine").path,
           FileManager.default.fileExists(atPath: "\(res)/install.sh") {
            return res
        }
        // Dev-mode fallback when launched via `swift run`
        let cwd = FileManager.default.currentDirectoryPath
        for rel in ["engine", "../engine"] {
            let candidate = URL(fileURLWithPath: cwd).appendingPathComponent(rel).standardizedFileURL.path
            if FileManager.default.fileExists(atPath: "\(candidate)/install.sh") {
                return candidate
            }
        }
        return nil
    }

    func bundledVersion() -> String? {
        guard let path = bundledEnginePath else { return nil }
        return try? String(contentsOfFile: "\(path)/VERSION", encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func installedVersion() -> String? {
        try? String(contentsOfFile: "\(Self.installedRoot)/VERSION", encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func isEngineInstalled() -> Bool {
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: "\(Self.installedRoot)/up.sh"),
              fm.isExecutableFile(atPath: "\(Self.installedRoot)/down.sh"),
              fm.isExecutableFile(atPath: "\(Self.installedRoot)/route.sh"),
              fm.isExecutableFile(atPath: "\(Self.installedRoot)/update-endpoint.sh"),
              fm.fileExists(atPath: Self.sudoersPath) else {
            return false
        }
        return true
    }

    func needsEngineUpgrade() -> Bool {
        guard isEngineInstalled(),
              let bundled = bundledVersion(),
              let installed = installedVersion() else {
            return false
        }
        return bundled != installed
    }

    func supportsSleepPolicy() -> Bool {
        let fm = FileManager.default
        return fm.isExecutableFile(atPath: "\(Self.installedRoot)/sleep-policy.sh")
            && fm.fileExists(atPath: Self.sudoersPath)
    }

    /// Runs install.sh once with native macOS administrator privileges dialog.
    func installEngine() async throws -> String {
        guard let src = bundledEnginePath else {
            throw EngineError.bundledEngineMissing
        }
        let escapedSrc = src.replacingOccurrences(of: "'", with: "'\\''")
        let escapedUser = currentUser.replacingOccurrences(of: "'", with: "'\\''")
        let shellCmd = "'\(escapedSrc)/install.sh' '\(escapedUser)'"
        return try await runWithAdminPrompt(shellCmd)
    }

    /// Removes the privileged engine, PF rules, groups, and sudoers entry.
    func uninstallEngine() async throws -> String {
        let scriptPath = FileManager.default.isExecutableFile(atPath: "\(Self.installedRoot)/uninstall.sh")
            ? "\(Self.installedRoot)/uninstall.sh"
            : (bundledEnginePath.map { "\($0)/uninstall.sh" } ?? "")
        guard !scriptPath.isEmpty else {
            throw EngineError.bundledEngineMissing
        }
        let escapedScript = scriptPath.replacingOccurrences(of: "'", with: "'\\''")
        let escapedUser = currentUser.replacingOccurrences(of: "'", with: "'\\''")
        let shellCmd = "'\(escapedScript)' '\(escapedUser)'"
        return try await runWithAdminPrompt(shellCmd)
    }

    func up(
        profileId: String,
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String {
        var args = [
            "\(Self.installedRoot)/up.sh",
            currentUser,
            profileId,
            "--mode", mode.rawValue,
            "--dns-mode", dnsMode.rawValue
        ]
        if !splitDomains.isEmpty {
            args += ["--split-domains", splitDomains.joined(separator: ",")]
        }
        if !bypassDomains.isEmpty {
            args += ["--bypass-domains", bypassDomains.joined(separator: ",")]
        }
        if !tunnelSubnets.isEmpty {
            args += ["--tunnel-subnets", tunnelSubnets.joined(separator: ",")]
        }
        let out = try await runSudo(args)
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return out.stdout
    }

    func down() async throws -> String {
        let out = try await runSudo(["\(Self.installedRoot)/down.sh", currentUser])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return out.stdout
    }

    func updateEndpoint() async throws -> DDNSUpdateResult {
        let out = try await runSudo(["\(Self.installedRoot)/update-endpoint.sh", currentUser])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        let text = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("NOT_RUNNING") {
            return DDNSUpdateResult(kind: .notRunning, rawOutput: text)
        }
        let kv = parseKeyValues(text)
        if text.hasPrefix("UPDATED") {
            return DDNSUpdateResult(
                kind: .updated(oldIP: kv["old_ip"] ?? "", newIP: kv["new_ip"] ?? ""),
                rawOutput: text
            )
        }
        return DDNSUpdateResult(kind: .unchanged(ip: kv["ip"] ?? ""), rawOutput: text)
    }

    func setMode(
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String {
        let args = [
            "\(Self.installedRoot)/set-mode.sh",
            currentUser,
            "--mode", mode.rawValue,
            "--dns-mode", dnsMode.rawValue,
            "--split-domains", splitDomains.joined(separator: ","),
            "--bypass-domains", bypassDomains.joined(separator: ","),
            "--tunnel-subnets", tunnelSubnets.joined(separator: ",")
        ]
        let out = try await runSudo(args)
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return out.stdout
    }

    func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool, tunnelInbound: Bool = false) async throws -> String {
        var args = ["\(Self.installedRoot)/route.sh", currentUser]
        if blocksOnly { args.append("--blocks-only") }
        if localNetwork { args.append("--local-network") }
        if tunnelInbound { args.append("--tunnel-inbound") }
        args.append(contentsOf: groups)
        let out = try await runSudo(args)
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return out.stdout
    }

    @discardableResult
    func ensureGroup(_ groupName: String) async throws -> Int {
        let out = try await runSudo(["\(Self.installedRoot)/group.sh", currentUser, groupName])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        let parts = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ")
        if parts.count >= 2, let gid = Int(parts[1]) {
            return gid
        }
        return 0
    }

    func launchApp(groupName: String, appPath: String, extraArgs: [String] = []) async throws -> String {
        var args = ["\(Self.installedRoot)/run.sh", currentUser, groupName, appPath]
        args.append(contentsOf: extraArgs)
        let out = try await runSudo(args)
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return out.stdout
    }

    func fetchStatus() async throws -> LiveTunnelMetrics {
        let out = try await runSudo(["\(Self.installedRoot)/status.sh", currentUser])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        let kv = parseKeyValues(out.stdout)
        let tunnelUp = kv["tunnel"] == "1"
        let hsEpoch = TimeInterval(kv["latest_handshake"] ?? "0") ?? 0
        let hsDate: Date? = hsEpoch > 0 ? Date(timeIntervalSince1970: hsEpoch) : nil
        let anchorRaw = kv["anchor"] ?? "none"
        let anchorList = (anchorRaw == "none" || anchorRaw == "unknown")
            ? []
            : anchorRaw.split(separator: ",").map(String.init)

        return LiveTunnelMetrics(
            tunnelUp: tunnelUp,
            interfaceName: kv["interface"] ?? "none",
            profileId: kv["profile"] ?? "none",
            routingMode: RoutingMode(rawValue: kv["mode"] ?? "per-app") ?? .perApp,
            dnsMode: DNSMode(rawValue: kv["dns_mode"] ?? "split") ?? .split,
            endpointHost: kv["endpoint_host"] ?? "none",
            endpointIP: kv["endpoint_ip"] ?? "none",
            latestHandshake: hsDate,
            rxBytes: UInt64(kv["rx_bytes"] ?? "0") ?? 0,
            txBytes: UInt64(kv["tx_bytes"] ?? "0") ?? 0,
            pfEnabled: kv["pf"] == "enabled",
            anchorGroups: anchorList
        )
    }

    // MARK: - Lid-Close Sleep Policy

    func fetchSleepPolicyStatus() async throws -> SleepPolicyStatus {
        guard supportsSleepPolicy() else {
            throw EngineError.commandFailed(code: 1, message: "Privileged engine upgrade required for lid-sleep policy.")
        }
        let out = try await runSudo(["\(Self.installedRoot)/sleep-policy.sh", currentUser, "status"])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return LidSleepPolicy.parseStatusOutput(out.stdout)
    }

    func enableLidSleepPrevention(appPID: Int32) async throws -> SleepPolicyStatus {
        guard supportsSleepPolicy() else {
            throw EngineError.commandFailed(code: 1, message: "Privileged engine upgrade required for lid-sleep policy.")
        }
        let out = try await runSudo([
            "\(Self.installedRoot)/sleep-policy.sh",
            currentUser,
            "enable",
            String(appPID)
        ])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return LidSleepPolicy.parseStatusOutput(out.stdout)
    }

    func disableLidSleepPrevention(sleepIfLidClosed: Bool) async throws -> SleepPolicyStatus {
        guard supportsSleepPolicy() else {
            throw EngineError.commandFailed(code: 1, message: "Privileged engine upgrade required for lid-sleep policy.")
        }
        var args = ["\(Self.installedRoot)/sleep-policy.sh", currentUser, "disable"]
        if sleepIfLidClosed {
            args.append("--sleep-if-closed")
        }
        let out = try await runSudo(args)
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return LidSleepPolicy.parseStatusOutput(out.stdout)
    }

    func disableLidSleepPreventionSynchronously() {
        guard supportsSleepPolicy() else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        proc.arguments = ["-n", "\(Self.installedRoot)/sleep-policy.sh", currentUser, "disable"]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            // Root watchdog also restores disablesleep=0 automatically once this PID exits.
        }
    }

    // MARK: - Subprocess runners

    private func runSudo(_ args: [String]) async throws -> CommandOutput {
        guard isEngineInstalled() else {
            throw EngineError.engineNotInstalled
        }
        return try await runProcess("/usr/bin/sudo", arguments: ["-n"] + args)
    }

    private func runWithAdminPrompt(_ shellCommand: String) async throws -> String {
        let escapedForAppleScript = shellCommand
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escapedForAppleScript)\" with administrator privileges"
        let out = try await runProcess("/usr/bin/osascript", arguments: ["-e", script])
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        return out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func runProcess(_ executable: String, arguments: [String]) async throws -> CommandOutput {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: executable)
                proc.arguments = arguments

                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe

                do {
                    try proc.run()
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    proc.waitUntilExit()
                    let stdout = String(data: outData, encoding: .utf8) ?? ""
                    let stderr = String(data: errData, encoding: .utf8) ?? ""
                    continuation.resume(returning: CommandOutput(
                        exitCode: proc.terminationStatus,
                        stdout: stdout,
                        stderr: stderr
                    ))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func firstNonEmpty(_ a: String, _ b: String) -> String {
        let ta = a.trimmingCharacters(in: .whitespacesAndNewlines)
        return ta.isEmpty ? b.trimmingCharacters(in: .whitespacesAndNewlines) : ta
    }

    private func parseKeyValues(_ line: String) -> [String: String] {
        var result: [String: String] = [:]
        for token in line.split(whereSeparator: \.isWhitespace) {
            guard let eq = token.firstIndex(of: "=") else { continue }
            let k = String(token[..<eq])
            let v = String(token[token.index(after: eq)...])
            result[k] = v
        }
        return result
    }
}
