import Foundation
import Darwin
import WGKumaCore

public struct EngineContext: Sendable {
    public let paths: EnginePaths
    public let runner: CommandRunning
    public let fs: RootFileSystem
    public let clock: EngineClock
    public let signaler: ProcessSignaling
    public let effectiveUID: uid_t
    public let sudoUser: String?

    public init(
        paths: EnginePaths = EnginePaths(),
        runner: CommandRunning = PosixCommandRunner(),
        fs: RootFileSystem = RootFileSystem(requireRootOwnership: true),
        clock: EngineClock = SystemClock(),
        signaler: ProcessSignaling = PosixProcessSignaler(),
        effectiveUID: uid_t = geteuid(),
        sudoUser: String? = ProcessInfo.processInfo.environment["SUDO_USER"]
    ) {
        self.paths = paths
        self.runner = runner
        self.fs = fs
        self.clock = clock
        self.signaler = signaler
        self.effectiveUID = effectiveUID
        self.sudoUser = sudoUser
    }

    public var store: EngineStateStore {
        EngineStateStore(paths: paths, fs: fs)
    }

    public var inspector: ProcessInspector {
        ProcessInspector(runner: runner, paths: paths, clock: clock, signaler: signaler)
    }

    public var routeDNS: RouteAndDNSManager {
        RouteAndDNSManager(
            runner: runner,
            paths: paths,
            fs: fs,
            store: store,
            inspector: inspector,
            clock: clock
        )
    }
}

/// Strongly-typed JSON schema matching `engine/dnsd/resolver.go` `ResolveResult`.
public struct DNSDResolveOutput: Codable, Equatable, Sendable {
    public let host: String
    public let ip: String
    public let allIPs: [String]?
    public let ttl: UInt32
    public let server: String
    public let iface: String?

    enum CodingKeys: String, CodingKey {
        case host = "host"
        case ip = "ip"
        case allIPs = "all_ips"
        case ttl = "ttl"
        case server = "server"
        case iface = "iface"
    }
}

public enum TunnelProbe {
    public static func isTunnelAlive(_ state: TunnelRuntimeState, ctx: EngineContext) -> Bool {
        guard EngineValidators.isValidUtunInterface(state.interfaceName),
              EngineValidators.isValidPID(state.pid),
              WireGuardConfigParser.isValidIPv4(state.clientIP),
              ctx.inspector.isWireGuardProcess(state.pid),
              ctx.runner.run("/sbin/ifconfig", arguments: [state.interfaceName]).exitCode == 0,
              ctx.fs.safeRootSocket(ctx.paths.wireguardSocket(state.interfaceName)),
              ctx.runner.run(ctx.paths.wgBinary, arguments: ["show", state.interfaceName]).exitCode == 0 else {
            return false
        }
        return true
    }

    public static func waitInterfaceGone(_ iface: String, ctx: EngineContext, maxAttempts: Int = 25) {
        guard EngineValidators.isValidUtunInterface(iface) else { return }
        for _ in 0..<maxAttempts {
            if ctx.runner.run("/sbin/ifconfig", arguments: [iface]).exitCode != 0 {
                return
            }
            ctx.clock.sleep(milliseconds: 100)
        }
    }

    public static func queryLatestHandshake(interfaceName: String, ctx: EngineContext) -> Int64 {
        let out = ctx.runner.run(ctx.paths.wgBinary, arguments: ["show", interfaceName, "latest-handshakes"])
        guard out.exitCode == 0 else { return 0 }
        var latest: Int64 = 0
        for line in out.stdout.components(separatedBy: .newlines) {
            let cols = line.split(whereSeparator: \.isWhitespace)
            if cols.count == 2, let ts = Int64(cols[1]), ts > latest {
                latest = ts
            }
        }
        return latest
    }

    public static func queryTransfer(interfaceName: String, ctx: EngineContext) -> (rx: UInt64, tx: UInt64) {
        let out = ctx.runner.run(ctx.paths.wgBinary, arguments: ["show", interfaceName, "transfer"])
        guard out.exitCode == 0 else { return (0, 0) }
        var rx: UInt64 = 0
        var tx: UInt64 = 0
        for line in out.stdout.components(separatedBy: .newlines) {
            let cols = line.split(whereSeparator: \.isWhitespace)
            if cols.count == 3, let r = UInt64(cols[1]), let t = UInt64(cols[2]) {
                rx += r
                tx += t
            }
        }
        return (rx, tx)
    }

    public static func resolveEndpoint(
        host: String,
        physInterface: String,
        physDNS: [String],
        ctx: EngineContext
    ) throws -> DNSDResolveOutput {
        var args = ["resolve", "--host", host, "--timeout", "5", "--json"]
        if !physInterface.isEmpty { args += ["--iface", physInterface] }
        if !physDNS.isEmpty { args += ["--dns", physDNS.joined(separator: ",")] }

        let res = ctx.runner.run(ctx.paths.dnsdBinary, arguments: args)
        guard res.exitCode == 0 else {
            let errMsg = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw EngineCommandError(
                code: 10,
                tag: .dnsFailed,
                message: "cannot resolve endpoint '\(host)' via physical DNS (\(physDNS.joined(separator: ","))): \(errMsg)"
            )
        }
        guard let decoded = try? EngineJSONCodec.decode(DNSDResolveOutput.self, from: res.stdout),
              WireGuardConfigParser.isValidIPv4(decoded.ip) else {
            throw EngineCommandError(code: 10, tag: .dnsFailed, message: "resolved endpoint is not valid IPv4")
        }
        return decoded
    }
}

public enum TunnelStatusCommand {
    public static func execute(user: String, ctx: EngineContext) throws -> EngineStatusResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)

        let pfInfo = ctx.runner.run("/sbin/pfctl", arguments: ["-s", "info"])
        let pfEnabled = pfInfo.exitCode == 0 && pfInfo.stdout.components(separatedBy: .newlines).contains {
            $0.range(of: #"^Status:\s+Enabled"#, options: .regularExpression) != nil
        }

        let anchorOut = ctx.runner.run("/sbin/pfctl", arguments: ["-a", EngineConstants.pfAnchor, "-s", "rules"])
        var anchorGroups: [String] = []
        if anchorOut.exitCode == 0 {
            var seen = Set<Int>()
            for line in anchorOut.stdout.components(separatedBy: .newlines) {
                let toks = line.split(whereSeparator: \.isWhitespace).map(String.init)
                if toks.count >= 3 {
                    for i in 0..<(toks.count - 2) {
                        if toks[i] == "group", toks[i + 1] == "=", let gid = Int(toks[i + 2]) {
                            seen.insert(gid)
                        }
                    }
                }
            }
            anchorGroups = seen.sorted().map(String.init)
        }

        guard let st = ctx.store.loadTunnelState(for: user), TunnelProbe.isTunnelAlive(st, ctx: ctx) else {
            return EngineStatusResponse(
                tunnelUp: false,
                pfEnabled: pfEnabled,
                anchorGroups: anchorGroups
            )
        }

        let hs = TunnelProbe.queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
        let xfer = TunnelProbe.queryTransfer(interfaceName: st.interfaceName, ctx: ctx)

        return EngineStatusResponse(
            tunnelUp: true,
            interfaceName: st.interfaceName,
            profileId: st.profileId,
            routingMode: st.mode,
            dnsMode: st.dnsMode,
            endpointHost: st.endpointHost,
            endpointIP: st.endpointIP,
            latestHandshakeEpoch: hs,
            rxBytes: xfer.rx,
            txBytes: xfer.tx,
            pfEnabled: pfEnabled,
            anchorGroups: anchorGroups
        )
    }
}
