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
    case invalidEngineResponse(String)

    var errorDescription: String? {
        switch self {
        case .engineNotInstalled:
            return "Privileged engine is not installed or needs upgrade to v\(EngineConstants.engineVersion)."
        case .bundledEngineMissing:
            return "Bundled engine directory was not found inside WG-Kuma.app."
        case .commandFailed(let code, let message):
            return message.isEmpty ? "Engine command failed (exit \(code))." : message
        case .invalidEngineResponse(let detail):
            return "Invalid JSON response from privileged engine: \(detail)"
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

/// Pure `Sendable` client communicating with the root-owned `wgkuma-engine` Swift CLI
/// over least-privilege `sudo -n` and strongly-typed JSON (`WGKumaCore.EngineProtocol`).
final class EngineClient: Sendable {
    static let installedRoot = EngineConstants.installedEngineDir
    static let installedBinary = EngineConstants.installedEngineBinary
    static let sudoersPath = EngineConstants.sudoersPath

    let currentUser: String

    init(currentUser: String = NSUserName()) {
        self.currentUser = currentUser
    }

    var bundledEnginePath: String? {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("engine").path,
           FileManager.default.isExecutableFile(atPath: "\(res)/bin/\(EngineConstants.engineBinaryName)") {
            return res
        }
        // Dev-mode fallback when launched via `swift run`
        let cwd = FileManager.default.currentDirectoryPath
        for rel in ["engine", "../engine"] {
            let candidate = URL(fileURLWithPath: cwd).appendingPathComponent(rel).standardizedFileURL.path
            if FileManager.default.isExecutableFile(atPath: "\(candidate)/bin/\(EngineConstants.engineBinaryName)") {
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

    /// True only when the v6+ compiled `wgkuma-engine` binary and sudoers entry are installed.
    func isEngineInstalled() -> Bool {
        let fm = FileManager.default
        return fm.isExecutableFile(atPath: Self.installedBinary)
            && fm.fileExists(atPath: Self.sudoersPath)
    }

    /// True if an older installed engine (including legacy v5 shell scripts) needs upgrade.
    func needsEngineUpgrade() -> Bool {
        let fm = FileManager.default
        let hasLegacyV5 = fm.isExecutableFile(atPath: "\(Self.installedRoot)/up.sh")
            && !fm.isExecutableFile(atPath: Self.installedBinary)
        if hasLegacyV5 {
            return true
        }
        guard isEngineInstalled(),
              let bundled = bundledVersion(),
              let installed = installedVersion() else {
            return false
        }
        return bundled != installed
    }

    func supportsSleepPolicy() -> Bool {
        isEngineInstalled()
    }

    /// Runs `wgkuma-engine install <user>` once with native macOS administrator authorization.
    func installEngine() async throws -> String {
        guard let src = bundledEnginePath else {
            throw EngineError.bundledEngineMissing
        }
        let binPath = "\(src)/bin/\(EngineConstants.engineBinaryName)"
        let escapedBin = binPath.replacingOccurrences(of: "'", with: "'\\''")
        let escapedUser = currentUser.replacingOccurrences(of: "'", with: "'\\''")
        let shellCmd = "'\(escapedBin)' install '\(escapedUser)'"
        let raw = try await runWithAdminPrompt(shellCmd)
        if let decoded = try? EngineJSONCodec.decode(EngineInstallResponse.self, from: raw) {
            return "INSTALLED version=\(decoded.version) user=\(decoded.user)"
        }
        return raw
    }

    /// Removes the privileged engine, PF rules, groups, sleep markers, and sudoers entry.
    func uninstallEngine() async throws -> String {
        let binPath: String
        if FileManager.default.isExecutableFile(atPath: Self.installedBinary) {
            binPath = Self.installedBinary
        } else if let bundled = bundledEnginePath {
            binPath = "\(bundled)/bin/\(EngineConstants.engineBinaryName)"
        } else {
            throw EngineError.bundledEngineMissing
        }
        let escapedBin = binPath.replacingOccurrences(of: "'", with: "'\\''")
        let escapedUser = currentUser.replacingOccurrences(of: "'", with: "'\\''")
        let shellCmd = "'\(escapedBin)' uninstall '\(escapedUser)'"
        let raw = try await runWithAdminPrompt(shellCmd)
        if let decoded = try? EngineJSONCodec.decode(EngineUninstallResponse.self, from: raw) {
            return "UNINSTALLED removed_groups=\(decoded.removedGroups.count)"
        }
        return raw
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
            "up",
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
        let res: EngineUpResponse = try await runEngineJSON(args)
        return "\(res.status.rawValue.uppercased()) interface=\(res.interfaceName) client_ip=\(res.clientIP) endpoint=\(res.endpointHost)(\(res.endpointIP)) mode=\(res.mode.rawValue) dns=\(res.dnsMode.rawValue)"
    }

    func down() async throws -> String {
        let res: EngineDownResponse = try await runEngineJSON(["down", currentUser])
        return res.status.uppercased()
    }

    func updateEndpoint() async throws -> DDNSUpdateResult {
        let res: EngineDDNSResponse = try await runEngineJSON(["update-endpoint", currentUser])
        switch res.kind {
        case .notRunning:
            return DDNSUpdateResult(kind: .notRunning, rawOutput: "NOT_RUNNING")
        case .updated:
            let oldIP = res.oldIP ?? ""
            let newIP = res.newIP ?? res.ip
            return DDNSUpdateResult(
                kind: .updated(oldIP: oldIP, newIP: newIP),
                rawOutput: "UPDATED \(oldIP) -> \(newIP)"
            )
        case .unchanged:
            return DDNSUpdateResult(
                kind: .unchanged(ip: res.ip),
                rawOutput: "UNCHANGED \(res.ip)"
            )
        }
    }

    func setMode(
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String {
        let args = [
            "set-mode",
            currentUser,
            "--mode", mode.rawValue,
            "--dns-mode", dnsMode.rawValue,
            "--split-domains", splitDomains.joined(separator: ","),
            "--bypass-domains", bypassDomains.joined(separator: ","),
            "--tunnel-subnets", tunnelSubnets.joined(separator: ",")
        ]
        let res: EngineModeResponse = try await runEngineJSON(args)
        return "\(res.status.uppercased()) mode=\(res.mode.rawValue) dns_mode=\(res.dnsMode.rawValue)"
    }

    func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool, tunnelInbound: Bool = false) async throws -> String {
        var args = ["route", currentUser]
        if blocksOnly { args.append("--blocks-only") }
        if localNetwork { args.append("--local-network") }
        if tunnelInbound { args.append("--tunnel-inbound") }
        args.append(contentsOf: groups)
        let res: EngineRouteResponse = try await runEngineJSON(args)
        return "ROUTED mode=\(res.mode) count=\(res.count) local_network=\(res.localNetwork ? 1 : 0) inbound=\(res.inbound ? 1 : 0)"
    }

    @discardableResult
    func ensureGroup(_ groupName: String) async throws -> Int {
        let res: EngineGroupResponse = try await runEngineJSON(["group", currentUser, groupName])
        return res.gid
    }

    func launchApp(groupName: String, appPath: String, extraArgs: [String] = []) async throws -> String {
        var args = ["run", currentUser, groupName, appPath]
        args.append(contentsOf: extraArgs)
        let res: EngineLaunchResponse = try await runEngineJSON(args)
        return "LAUNCHED pid=\(res.pid) bin=\(res.binaryPath)"
    }

    func fetchStatus() async throws -> LiveTunnelMetrics {
        let res: EngineStatusResponse = try await runEngineJSON(["status", currentUser])
        return res.toLiveTunnelMetrics()
    }

    // MARK: - Lid-Close Sleep Policy

    func fetchSleepPolicyStatus() async throws -> SleepPolicyStatus {
        guard supportsSleepPolicy() else {
            throw EngineError.commandFailed(code: 1, message: "Privileged engine upgrade required for lid-sleep policy.")
        }
        let res: EngineSleepResponse = try await runEngineJSON(["sleep-policy", currentUser, "status"])
        return res.toSleepPolicyStatus()
    }

    func enableLidSleepPrevention(appPID: Int32) async throws -> SleepPolicyStatus {
        guard supportsSleepPolicy() else {
            throw EngineError.commandFailed(code: 1, message: "Privileged engine upgrade required for lid-sleep policy.")
        }
        let res: EngineSleepResponse = try await runEngineJSON(["sleep-policy", currentUser, "enable", String(appPID)])
        return res.toSleepPolicyStatus()
    }

    func disableLidSleepPrevention(sleepIfLidClosed: Bool) async throws -> SleepPolicyStatus {
        guard supportsSleepPolicy() else {
            throw EngineError.commandFailed(code: 1, message: "Privileged engine upgrade required for lid-sleep policy.")
        }
        var args = ["sleep-policy", currentUser, "disable"]
        if sleepIfLidClosed {
            args.append("--sleep-if-closed")
        }
        let res: EngineSleepResponse = try await runEngineJSON(args)
        return res.toSleepPolicyStatus()
    }

    func disableLidSleepPreventionSynchronously() {
        guard supportsSleepPolicy() else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        proc.arguments = ["-n", Self.installedBinary, "sleep-policy", currentUser, "disable"]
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

    private func runEngineJSON<T: Decodable>(_ subcommandArgs: [String]) async throws -> T {
        let out = try await runSudo([Self.installedBinary] + subcommandArgs)
        if out.exitCode != 0 {
            throw EngineError.commandFailed(code: out.exitCode, message: firstNonEmpty(out.stderr, out.stdout))
        }
        do {
            return try EngineJSONCodec.decode(T.self, from: out.stdout)
        } catch {
            throw EngineError.invalidEngineResponse("\(error.localizedDescription) (raw: \(out.stdout.prefix(160)))")
        }
    }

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

    /// Runs a child process while draining stdout and stderr concurrently to eliminate pipe-buffer deadlocks.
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

                    let group = DispatchGroup()
                    let lock = NSLock()
                    var outData = Data()
                    var errData = Data()

                    group.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        let d = outPipe.fileHandleForReading.readDataToEndOfFile()
                        lock.lock(); outData = d; lock.unlock()
                        group.leave()
                    }

                    group.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        let d = errPipe.fileHandleForReading.readDataToEndOfFile()
                        lock.lock(); errData = d; lock.unlock()
                        group.leave()
                    }

                    group.wait()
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
}
