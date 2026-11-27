import Foundation
import WGKumaCore

public enum EngineError: Error, LocalizedError, Equatable, Sendable {
    case engineNotInstalled
    case bundledEngineMissing
    case engineFailure(EngineErrorPayload)
    case commandFailed(code: Int32, message: String)
    case invalidEngineResponse(String)

    public var errorTag: EngineErrorTag? {
        if case .engineFailure(let payload) = self {
            return payload.tag
        }
        return nil
    }

    public var errorDescription: String? {
        switch self {
        case .engineNotInstalled:
            return "Privileged engine is not installed or needs upgrade to v\(EngineConstants.engineVersion)."
        case .bundledEngineMissing:
            return "Bundled engine directory was not found inside WG-Kuma.app."
        case .engineFailure(let payload):
            return payload.errorDescription
        case .commandFailed(let code, let message):
            return message.isEmpty ? "Engine command failed (exit \(code))." : message
        case .invalidEngineResponse(let detail):
            return "Invalid JSON response from privileged engine: \(detail)"
        }
    }
}

/// Pure `Sendable` client communicating with the root-owned `wgkuma-engine` v7 Swift CLI
/// over least-privilege `sudo -n` and bidirectional strongly-typed JSON (`WGKumaCore.EngineProtocol`).
public final class EngineClient: EngineControlling, Sendable {
    public static let installedRoot = EngineConstants.installedEngineDir
    public static let installedBinary = EngineConstants.installedEngineBinary
    public static let sudoersPath = EngineConstants.sudoersPath

    public let currentUser: String

    public init(currentUser: String = NSUserName()) {
        self.currentUser = currentUser
    }

    public var bundledEnginePath: String? {
        if let res = Bundle.main.resourceURL?.appendingPathComponent("engine").path,
           FileManager.default.isExecutableFile(atPath: "\(res)/bin/\(EngineConstants.engineBinaryName)") {
            return res
        }
        let cwd = FileManager.default.currentDirectoryPath
        for rel in ["engine", "../engine"] {
            let candidate = URL(fileURLWithPath: cwd).appendingPathComponent(rel).standardizedFileURL.path
            if FileManager.default.isExecutableFile(atPath: "\(candidate)/bin/\(EngineConstants.engineBinaryName)") {
                return candidate
            }
        }
        return nil
    }

    public func bundledVersion() -> String? {
        guard let path = bundledEnginePath else { return nil }
        return try? String(contentsOfFile: "\(path)/VERSION", encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func installedVersion() -> String? {
        try? String(contentsOfFile: "\(Self.installedRoot)/VERSION", encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func isEngineInstalled() -> Bool {
        let fm = FileManager.default
        return fm.isExecutableFile(atPath: Self.installedBinary)
            && fm.fileExists(atPath: Self.sudoersPath)
    }

    public func needsEngineUpgrade() -> Bool {
        guard isEngineInstalled(),
              let installed = installedVersion(),
              let installedNum = Int(installed) else {
            return false
        }
        let expected = Int(bundledVersion() ?? "") ?? EngineConstants.engineVersion
        return installedNum != expected
    }

    public func installEngine() async throws -> String {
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

    public func uninstallEngine() async throws -> String {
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

    public func up(
        profileId: String,
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String {
        let req = EngineUpRequest(
            profileId: profileId,
            mode: mode,
            dnsMode: dnsMode,
            extraSplitDomains: splitDomains,
            extraBypassDomains: bypassDomains,
            extraTunnelSubnets: tunnelSubnets
        )
        let res: EngineUpResponse = try await runEngineRequest("up", request: req)
        return "\(res.status.rawValue.uppercased()) interface=\(res.interfaceName) client_ip=\(res.clientIP) endpoint=\(res.endpointHost)(\(res.endpointIP)) mode=\(res.mode.rawValue) dns=\(res.dnsMode.rawValue)"
    }

    public func down() async throws -> String {
        let res: EngineDownResponse = try await runEngineCommand(["down", currentUser])
        return res.status.uppercased()
    }

    public func updateEndpoint() async throws -> DDNSUpdateResult {
        let res: EngineDDNSResponse = try await runEngineCommand(["update-endpoint", currentUser])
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

    public func setMode(
        mode: RoutingMode,
        dnsMode: DNSMode,
        splitDomains: [String],
        bypassDomains: [String],
        tunnelSubnets: [String]
    ) async throws -> String {
        let req = EngineSetModeRequest(
            mode: mode,
            dnsMode: dnsMode,
            splitDomains: splitDomains,
            bypassDomains: bypassDomains,
            tunnelSubnets: tunnelSubnets
        )
        let res: EngineModeResponse = try await runEngineRequest("set-mode", request: req)
        return "\(res.status.uppercased()) mode=\(res.mode.rawValue) dns_mode=\(res.dnsMode.rawValue)"
    }

    public func applyRoutes(groups: [String], blocksOnly: Bool, localNetwork: Bool, tunnelInbound: Bool = false) async throws -> String {
        let req = EngineRouteRequest(
            blocksOnly: blocksOnly,
            localNetwork: localNetwork,
            tunnelInbound: tunnelInbound,
            groups: groups
        )
        let res: EngineRouteResponse = try await runEngineRequest("route", request: req)
        return "ROUTED mode=\(res.mode) count=\(res.count) local_network=\(res.localNetwork ? 1 : 0) inbound=\(res.inbound ? 1 : 0)"
    }

    @discardableResult
    public func ensureGroup(_ groupName: String) async throws -> Int {
        let res: EngineGroupResponse = try await runEngineRequest("group", request: EngineGroupRequest(groupName: groupName))
        return res.gid
    }

    public func launchApp(groupName: String, appPath: String, extraArgs: [String] = []) async throws -> String {
        let req = EngineLaunchRequest(groupName: groupName, targetPath: appPath, extraArgs: extraArgs)
        let res: EngineLaunchResponse = try await runEngineRequest("run", request: req)
        return "LAUNCHED pid=\(res.pid) bin=\(res.binaryPath)"
    }

    public func fetchStatus() async throws -> LiveTunnelMetrics {
        let res: EngineStatusResponse = try await runEngineCommand(["status", currentUser])
        return res.toLiveTunnelMetrics()
    }

    // MARK: - Lid-Close Sleep Policy

    public func fetchSleepPolicyStatus() async throws -> SleepPolicyStatus {
        let res: EngineSleepResponse = try await runEngineRequest("sleep-policy", request: EngineSleepRequest(action: .status))
        return res.toSleepPolicyStatus()
    }

    public func enableLidSleepPrevention(appPID: Int32) async throws -> SleepPolicyStatus {
        let res: EngineSleepResponse = try await runEngineRequest(
            "sleep-policy",
            request: EngineSleepRequest(action: .enable, appPID: appPID)
        )
        return res.toSleepPolicyStatus()
    }

    public func disableLidSleepPrevention(sleepIfLidClosed: Bool) async throws -> SleepPolicyStatus {
        let res: EngineSleepResponse = try await runEngineRequest(
            "sleep-policy",
            request: EngineSleepRequest(action: .disable, sleepIfClosed: sleepIfLidClosed)
        )
        return res.toSleepPolicyStatus()
    }

    public func disableLidSleepPreventionSynchronously() {
        guard isEngineInstalled(),
              let json = try? EngineJSONCodec.encodeLine(EngineSleepRequest(action: .disable)) else {
            return
        }
        _ = try? SubprocessRunner.runSync(
            executable: "/usr/bin/sudo",
            arguments: ["-n", Self.installedBinary, "sleep-policy", currentUser, json]
        )
    }

    // MARK: - Subprocess Transport

    private func runEngineRequest<Req: Encodable, Res: Decodable>(_ subcommand: String, request: Req) async throws -> Res {
        let json = try EngineJSONCodec.encodeLine(request)
        return try await runEngineCommand([subcommand, currentUser, json])
    }

    private func runEngineCommand<T: Decodable>(_ subcommandArgs: [String]) async throws -> T {
        guard isEngineInstalled(), !needsEngineUpgrade() else {
            throw EngineError.engineNotInstalled
        }
        let out = try await SubprocessRunner.runAsync(
            executable: "/usr/bin/sudo",
            arguments: ["-n", Self.installedBinary] + subcommandArgs
        )
        if out.exitCode != 0 {
            let errText = firstNonEmpty(out.stderr, out.stdout)
            if let payload = try? EngineJSONCodec.decode(EngineErrorPayload.self, from: errText) {
                throw EngineError.engineFailure(payload)
            }
            throw EngineError.commandFailed(code: out.exitCode, message: errText)
        }
        do {
            return try EngineJSONCodec.decode(T.self, from: out.stdout)
        } catch {
            throw EngineError.invalidEngineResponse("\(error.localizedDescription) (raw: \(out.stdout.prefix(160)))")
        }
    }

    private func runWithAdminPrompt(_ shellCommand: String) async throws -> String {
        let escapedForAppleScript = shellCommand
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escapedForAppleScript)\" with administrator privileges"
        let out = try await SubprocessRunner.runAsync(executable: "/usr/bin/osascript", arguments: ["-e", script])
        if out.exitCode != 0 {
            let errText = firstNonEmpty(out.stderr, out.stdout)
            if let payload = try? EngineJSONCodec.decode(EngineErrorPayload.self, from: errText) {
                throw EngineError.engineFailure(payload)
            }
            throw EngineError.commandFailed(code: out.exitCode, message: errText)
        }
        return out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func firstNonEmpty(_ a: String, _ b: String) -> String {
        let ta = a.trimmingCharacters(in: .whitespacesAndNewlines)
        return ta.isEmpty ? b.trimmingCharacters(in: .whitespacesAndNewlines) : ta
    }
}
