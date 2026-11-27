import Foundation
import Darwin
import WGKumaCore

public struct EngineContext: Sendable {
    public let paths: EnginePaths
    public let runner: CommandRunning
    public let fs: RootFileSystem
    public let clock: EngineClock
    public let effectiveUID: uid_t
    public let sudoUser: String?

    public init(
        paths: EnginePaths = EnginePaths(),
        runner: CommandRunning = PosixCommandRunner(),
        fs: RootFileSystem = RootFileSystem(requireRootOwnership: true),
        clock: EngineClock = SystemClock(),
        effectiveUID: uid_t = geteuid(),
        sudoUser: String? = ProcessInfo.processInfo.environment["SUDO_USER"]
    ) {
        self.paths = paths
        self.runner = runner
        self.fs = fs
        self.clock = clock
        self.effectiveUID = effectiveUID
        self.sudoUser = sudoUser
    }

    public var store: EngineStateStore {
        EngineStateStore(paths: paths, fs: fs)
    }

    public var inspector: ProcessInspector {
        ProcessInspector(runner: runner, paths: paths, clock: clock)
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

public struct DNSDResolveOutput: Codable, Sendable {
    public let host: String
    public let ip: String
    public let ttl: UInt32
    public let server: String
}

public enum TunnelCommands {
    // MARK: - Shared Verified Tunnel Helpers

    public static func isTunnelAlive(_ state: TunnelRuntimeState, ctx: EngineContext) -> Bool {
        guard EngineValidators.isValidUtunInterface(state.interfaceName),
              EngineValidators.isValidPID(state.pid),
              WireGuardConfigParser.isValidIPv4(state.clientIP),
              ctx.inspector.isWireGuardProcess(state.pid),
              ctx.runner.run("/sbin/ifconfig", arguments: [state.interfaceName]).exitCode == 0,
              ctx.fs.safeRootSocket("/var/run/wireguard/\(state.interfaceName).sock"),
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
                tag: "DNSFAIL",
                message: "cannot resolve endpoint '\(host)' via physical DNS (\(physDNS.joined(separator: ","))): \(errMsg)"
            )
        }
        guard let data = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
              let decoded = try? JSONDecoder().decode(DNSDResolveOutput.self, from: data),
              WireGuardConfigParser.isValidIPv4(decoded.ip) else {
            throw EngineCommandError(code: 10, tag: "DNSFAIL", message: "resolved endpoint is not valid IPv4")
        }
        return decoded
    }

    // MARK: - up

    public struct UpOptions: Sendable {
        public var user: String
        public var profileId: String
        public var mode: RoutingMode
        public var dnsMode: DNSMode
        public var extraSplitDomains: [String]
        public var extraBypassDomains: [String]
        public var extraTunnelSubnets: [String]

        public init(
            user: String,
            profileId: String,
            mode: RoutingMode = .perApp,
            dnsMode: DNSMode = .split,
            extraSplitDomains: [String] = [],
            extraBypassDomains: [String] = [],
            extraTunnelSubnets: [String] = []
        ) {
            self.user = user
            self.profileId = profileId
            self.mode = mode
            self.dnsMode = dnsMode
            self.extraSplitDomains = extraSplitDomains
            self.extraBypassDomains = extraBypassDomains
            self.extraTunnelSubnets = extraTunnelSubnets
        }
    }

    public static func up(_ opts: UpOptions, ctx: EngineContext) throws -> EngineUpResponse {
        try EngineValidators.validateInvokingUser(opts.user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        guard EngineValidators.isValidProfileId(opts.profileId) else {
            throw EngineCommandError(code: 7, tag: "BADPROFILE", message: "invalid profile id")
        }

        for bin in [ctx.paths.wgBinary, ctx.paths.wireguardGoBinary, ctx.paths.dnsdBinary] {
            guard FileManager.default.isExecutableFile(atPath: bin) else {
                throw EngineCommandError(code: 1, tag: "MISSING_BIN", message: "bundled binary missing: \(bin)")
            }
        }

        let homeOut = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-read", "/Users/\(opts.user)", "NFSHomeDirectory"])
        let homeCols = homeOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init)
        guard homeOut.exitCode == 0, homeCols.count >= 2 else {
            throw EngineCommandError(code: 7, tag: "NOPROFILE", message: "cannot resolve home directory for \(opts.user)")
        }
        let profilePath = "\(homeCols[1])/.config/wg-kuma/profiles/\(opts.profileId).conf"

        // Drop privileges via sudo -u <user> when reading user-owned .conf to prevent root symlink reads.
        let testRes = ctx.runner.run("/usr/bin/sudo", arguments: ["-u", opts.user, "/bin/test", "-f", profilePath])
        guard testRes.exitCode == 0 else {
            throw EngineCommandError(code: 7, tag: "NOPROFILE", message: "profile '\(opts.profileId)' is not readable")
        }
        let catRes = ctx.runner.run("/usr/bin/sudo", arguments: ["-u", opts.user, "/bin/cat", profilePath])
        guard catRes.exitCode == 0 else {
            throw EngineCommandError(code: 8, tag: "BADCONFIG", message: "profile could not be read safely")
        }

        let parsed: ParsedWireGuardConfig
        do {
            parsed = try WireGuardConfigParser.parse(catRes.stdout)
        } catch {
            throw EngineCommandError(code: 8, tag: "BADCONFIG", message: error.localizedDescription)
        }

        let lock = OperationLock(lockDir: ctx.paths.opLockDir(opts.user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        // Check existing state: return already_up if live, otherwise clean up stale state.
        let userDir = ctx.paths.userStateDir(opts.user)
        if ctx.fs.pathExistsOrSymlink(userDir) {
            guard ctx.fs.safeRootDir(userDir) else {
                throw EngineCommandError(code: 1, tag: "UNSAFE_DIR", message: "unsafe WG-Kuma user runtime directory")
            }
            if var old = ctx.store.loadTunnelState(for: opts.user) {
                if isTunnelAlive(old, ctx: ctx) {
                    return EngineUpResponse(
                        status: .alreadyUp,
                        interfaceName: old.interfaceName,
                        clientIP: old.clientIP,
                        endpointHost: old.endpointHost,
                        endpointIP: old.endpointIP,
                        mode: old.mode,
                        dnsMode: old.dnsMode,
                        physInterface: old.physInterface
                    )
                }
                ctx.routeDNS.teardownAllRoutesAndDNS(state: &old, user: opts.user)
                if ctx.inspector.isWireGuardProcess(old.pid) {
                    guard ctx.inspector.stopVerifiedProcess(old.pid, matcher: { ctx.inspector.isWireGuardProcess($0) }) else {
                        throw EngineCommandError(code: 1, tag: "STALE_TUNNEL", message: "failed to stop stale tunnel")
                    }
                    waitInterfaceGone(old.interfaceName, ctx: ctx)
                }
                let oldSock = "/var/run/wireguard/\(old.interfaceName).sock"
                if ctx.runner.run("/sbin/ifconfig", arguments: [old.interfaceName]).exitCode != 0,
                   ctx.fs.safeRootSocket(oldSock) {
                    _ = unlink(oldSock)
                }
            }
            ctx.store.clearTunnelStateDir(for: opts.user)
        }

        // Detect physical network & resolve Endpoint strictly via physical interface DNS.
        let phys = PhysicalNetworkDetector.detect(runner: ctx.runner)
        let resolved = try resolveEndpoint(
            host: parsed.endpointHost,
            physInterface: phys.interfaceName,
            physDNS: phys.dnsServers,
            ctx: ctx
        )
        let endpointIP = resolved.ip

        // Refuse to nest WG-Kuma inside another full-device VPN.
        let outerRoute = ctx.runner.run("/sbin/route", arguments: ["-n", "get", endpointIP])
        if let outerIf = PhysicalNetworkDetector.extractRouteField(outerRoute.stdout, named: "interface:") {
            if outerIf.hasPrefix("utun") || outerIf.hasPrefix("ppp") || outerIf.hasPrefix("ipsec") {
                throw EngineCommandError(
                    code: 11,
                    tag: "CONFLICTVPN",
                    message: "another VPN is currently routing \(endpointIP) via \(outerIf)"
                )
            }
        }

        let setConfText = try WireGuardConfigParser.renderSetConf(
            parsed,
            resolvedEndpoint: "\(endpointIP):\(parsed.endpointPort)"
        )
        let wgConfTmp = try ctx.fs.createPrivateTempFile(prefix: "wgset")
        defer { _ = unlink(wgConfTmp) }
        try ctx.fs.writePrivateText(setConfText, to: wgConfTmp, verifyParentSafeDir: false)

        try ctx.fs.ensureRootDir(userDir)
        let nameTmp = try ctx.fs.createPrivateTempFile(prefix: "interface-name", in: userDir)
        defer { _ = unlink(nameTmp) }

        var wgEnv: [String: String] = [
            "WG_TUN_NAME_FILE": nameTmp,
            "WG_NAT_SOURCE": parsed.clientIPv4
        ]
        if let primaryDNS = parsed.dnsServers.first, WireGuardConfigParser.isValidIPv4(primaryDNS) {
            wgEnv["WG_DNS_SERVER"] = primaryDNS
        }

        let newPID = try ctx.runner.spawnDetached(ctx.paths.wireguardGoBinary, arguments: ["-f", "utun"], environment: wgEnv)
        var newIf = ""
        var committed = false

        func rollbackNewTunnel(state: inout TunnelRuntimeState?) {
            guard !committed else { return }
            if var st = state {
                ctx.routeDNS.teardownAllRoutesAndDNS(state: &st, user: opts.user)
            }
            if ctx.inspector.isWireGuardProcess(newPID) {
                ctx.inspector.stopVerifiedProcess(newPID) { ctx.inspector.isWireGuardProcess($0) }
            }
            if EngineValidators.isValidUtunInterface(newIf) {
                waitInterfaceGone(newIf, ctx: ctx)
                let sock = "/var/run/wireguard/\(newIf).sock"
                if ctx.fs.safeRootSocket(sock) { _ = unlink(sock) }
            }
            ctx.store.clearTunnelStateDir(for: opts.user)
        }

        var draftState: TunnelRuntimeState? = nil
        do {
            for _ in 0..<50 {
                if let raw = try? String(contentsOfFile: nameTmp, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
                   !raw.isEmpty {
                    newIf = raw
                    break
                }
                if kill(newPID, 0) != 0 {
                    throw EngineCommandError(code: 1, tag: "WG_EXITED", message: "wireguard-go exited before creating interface")
                }
                ctx.clock.sleep(milliseconds: 100)
            }
            guard EngineValidators.isValidUtunInterface(newIf) else {
                throw EngineCommandError(code: 1, tag: "BAD_IFACE", message: "wireguard-go did not report a valid utun interface")
            }
            guard ctx.inspector.isWireGuardProcess(newPID) else {
                throw EngineCommandError(code: 1, tag: "WG_VERIFY", message: "wireguard-go identity verification failed")
            }

            let sockPath = "/var/run/wireguard/\(newIf).sock"
            var sockReady = false
            for _ in 0..<50 {
                if ctx.fs.safeRootSocket(sockPath),
                   ctx.runner.run("/sbin/ifconfig", arguments: [newIf]).exitCode == 0,
                   ctx.runner.run(ctx.paths.wgBinary, arguments: ["show", newIf]).exitCode == 0 {
                    sockReady = true
                    break
                }
                guard ctx.inspector.isWireGuardProcess(newPID) else {
                    throw EngineCommandError(code: 1, tag: "WG_STOPPED", message: "wireguard-go stopped during setup")
                }
                ctx.clock.sleep(milliseconds: 100)
            }
            guard sockReady else {
                throw EngineCommandError(code: 1, tag: "SOCK_TIMEOUT", message: "wireguard-go control socket not ready")
            }

            let setConfRes = ctx.runner.run(ctx.paths.wgBinary, arguments: ["setconf", newIf, wgConfTmp])
            guard setConfRes.exitCode == 0 else {
                throw EngineCommandError(code: 1, tag: "WG_SETCONF", message: setConfRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            let ifUpRes = ctx.runner.run("/sbin/ifconfig", arguments: [
                newIf, "inet", parsed.clientIPv4, parsed.clientIPv4,
                "netmask", "255.255.255.255", "mtu", "\(parsed.mtu)", "up"
            ])
            guard ifUpRes.exitCode == 0 else {
                throw EngineCommandError(code: 1, tag: "IFCONFIG", message: ifUpRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
            }

            // Force immediate handshake and wait up to 8s to confirm server reachability.
            _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", newIf, "peer", parsed.publicKey, "persistent-keepalive", "1"])
            var latestHS: Int64 = 0
            for _ in 0..<80 {
                latestHS = queryLatestHandshake(interfaceName: newIf, ctx: ctx)
                if latestHS > 0 { break }
                guard ctx.inspector.isWireGuardProcess(newPID) else {
                    throw EngineCommandError(code: 1, tag: "WG_STOPPED", message: "wireguard-go stopped while handshaking")
                }
                ctx.clock.sleep(milliseconds: 100)
            }
            guard latestHS > 0 else {
                throw EngineCommandError(
                    code: 12,
                    tag: "NOHANDSHAKE",
                    message: "WireGuard server \(parsed.endpointHost) (\(endpointIP):\(parsed.endpointPort)) did not answer"
                )
            }
            _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", newIf, "peer", parsed.publicKey, "persistent-keepalive", "\(parsed.persistentKeepalive)"])

            var splitDomains = parsed.searchDomains
            for d in opts.extraSplitDomains where !d.isEmpty && !splitDomains.contains(d) {
                splitDomains.append(d)
            }
            var bypassDomains: [String] = []
            if !WireGuardConfigParser.isValidIPv4(parsed.endpointHost) {
                bypassDomains.append(parsed.endpointHost)
            }
            for d in opts.extraBypassDomains where !d.isEmpty && !bypassDomains.contains(d) {
                bypassDomains.append(d)
            }

            var st = TunnelRuntimeState(
                interfaceName: newIf,
                pid: newPID,
                clientIP: parsed.clientIPv4,
                clientCIDR: parsed.clientCIDR,
                profileId: opts.profileId,
                mode: opts.mode,
                dnsMode: opts.dnsMode,
                endpointHost: parsed.endpointHost,
                endpointPort: parsed.endpointPort,
                endpointIP: endpointIP,
                peerPublicKey: parsed.publicKey,
                mtu: parsed.mtu,
                keepalive: parsed.persistentKeepalive,
                dnsIPs: parsed.dnsServers,
                allowedIPs: parsed.allowedIPs,
                extraTunnelSubnets: opts.extraTunnelSubnets,
                splitDomains: splitDomains,
                bypassDomains: bypassDomains,
                physInterface: phys.interfaceName,
                physGateway: phys.gateway,
                physService: phys.serviceUUID,
                physDNS: phys.dnsServers
            )

            ctx.routeDNS.applyDNSRoutes(state: &st)
            ctx.routeDNS.applyTunnelSubnets(state: &st)
            if opts.mode == .global {
                ctx.routeDNS.applyGlobalRoutes(state: &st)
            }
            if opts.dnsMode == .strict || opts.mode == .global {
                ctx.routeDNS.applyStrictDNS(state: &st, user: opts.user)
            } else {
                ctx.routeDNS.applySplitDNS(state: &st)
            }

            draftState = st
            try ctx.store.saveTunnelState(st, for: opts.user)
            committed = true

            return EngineUpResponse(
                status: .connected,
                interfaceName: newIf,
                clientIP: parsed.clientIPv4,
                endpointHost: parsed.endpointHost,
                endpointIP: endpointIP,
                mode: opts.mode,
                dnsMode: opts.dnsMode,
                physInterface: phys.interfaceName
            )
        } catch {
            rollbackNewTunnel(state: &draftState)
            throw error
        }
    }

    // MARK: - down

    public static func down(user: String, ctx: EngineContext) throws -> EngineDownResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        let lock = OperationLock(lockDir: ctx.paths.opLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        let userDir = ctx.paths.userStateDir(user)
        guard ctx.fs.pathExistsOrSymlink(userDir) else {
            return EngineDownResponse(status: "disconnected")
        }
        guard ctx.fs.safeRootDir(userDir) else {
            throw EngineCommandError(code: 1, tag: "UNSAFE_DIR", message: "unsafe WG-Kuma runtime state")
        }

        if var st = ctx.store.loadTunnelState(for: user) {
            ctx.routeDNS.teardownAllRoutesAndDNS(state: &st, user: user)
            if ctx.inspector.isWireGuardProcess(st.pid) {
                guard ctx.inspector.stopVerifiedProcess(st.pid, matcher: { ctx.inspector.isWireGuardProcess($0) }) else {
                    throw EngineCommandError(code: 1, tag: "STOP_FAIL", message: "WG-Kuma tunnel process did not stop")
                }
            }
            waitInterfaceGone(st.interfaceName, ctx: ctx)
            let sock = "/var/run/wireguard/\(st.interfaceName).sock"
            if ctx.runner.run("/sbin/ifconfig", arguments: [st.interfaceName]).exitCode != 0,
               ctx.fs.safeRootSocket(sock) {
                _ = unlink(sock)
            }
        }
        ctx.store.clearTunnelStateDir(for: user)
        return EngineDownResponse(status: "disconnected")
    }

    // MARK: - set-mode

    public struct SetModeOptions: Sendable {
        public var user: String
        public var mode: RoutingMode?
        public var dnsMode: DNSMode?
        public var splitDomains: [String]?
        public var bypassDomains: [String]?
        public var tunnelSubnets: [String]?

        public init(
            user: String,
            mode: RoutingMode? = nil,
            dnsMode: DNSMode? = nil,
            splitDomains: [String]? = nil,
            bypassDomains: [String]? = nil,
            tunnelSubnets: [String]? = nil
        ) {
            self.user = user
            self.mode = mode
            self.dnsMode = dnsMode
            self.splitDomains = splitDomains
            self.bypassDomains = bypassDomains
            self.tunnelSubnets = tunnelSubnets
        }
    }

    public static func setMode(_ opts: SetModeOptions, ctx: EngineContext) throws -> EngineModeResponse {
        try EngineValidators.validateInvokingUser(opts.user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        let lock = OperationLock(lockDir: ctx.paths.opLockDir(opts.user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        guard var st = ctx.store.loadTunnelState(for: opts.user), isTunnelAlive(st, ctx: ctx) else {
            return EngineModeResponse(status: "not_running", mode: opts.mode ?? .perApp, dnsMode: opts.dnsMode ?? .split)
        }

        let newMode = opts.mode ?? st.mode
        let newDNSMode = opts.dnsMode ?? st.dnsMode
        if let split = opts.splitDomains { st.splitDomains = split }
        if let subnets = opts.tunnelSubnets { st.extraTunnelSubnets = subnets }
        if let bypass = opts.bypassDomains {
            var merged = bypass
            if !WireGuardConfigParser.isValidIPv4(st.endpointHost), !st.endpointHost.isEmpty,
               !merged.contains(where: { $0.caseInsensitiveCompare(st.endpointHost) == .orderedSame }) {
                merged.append(st.endpointHost)
            }
            st.bypassDomains = merged
        }

        let phys = PhysicalNetworkDetector.detect(runner: ctx.runner)
        if !phys.interfaceName.isEmpty { st.physInterface = phys.interfaceName }
        if !phys.gateway.isEmpty { st.physGateway = phys.gateway }
        if !phys.serviceUUID.isEmpty { st.physService = phys.serviceUUID }
        if !phys.dnsServers.isEmpty { st.physDNS = phys.dnsServers }

        st.mode = newMode
        st.dnsMode = newDNSMode

        ctx.routeDNS.applyTunnelSubnets(state: &st)
        if newMode == .global {
            ctx.routeDNS.applyGlobalRoutes(state: &st)
        } else {
            ctx.routeDNS.clearGlobalRoutes(state: &st)
        }

        if newDNSMode == .strict || newMode == .global {
            ctx.routeDNS.clearSplitDNS(state: &st)
            ctx.routeDNS.applyStrictDNS(state: &st, user: opts.user)
        } else {
            ctx.routeDNS.clearStrictDNS(state: &st, user: opts.user)
            if !st.dnsIPs.isEmpty && !st.splitDomains.isEmpty {
                ctx.routeDNS.applySplitDNS(state: &st)
            } else {
                ctx.routeDNS.clearSplitDNS(state: &st)
            }
        }

        try ctx.store.saveTunnelState(st, for: opts.user)
        return EngineModeResponse(status: "mode_updated", mode: newMode, dnsMode: newDNSMode)
    }

    // MARK: - update-endpoint (DDNS)

    public static func updateEndpoint(user: String, ctx: EngineContext) throws -> EngineDDNSResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        let lock = OperationLock(lockDir: ctx.paths.opLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        guard var st = ctx.store.loadTunnelState(for: user), isTunnelAlive(st, ctx: ctx) else {
            return EngineDDNSResponse(kind: .notRunning)
        }

        let phys = PhysicalNetworkDetector.detect(runner: ctx.runner)
        let newPhysIf = phys.interfaceName.isEmpty ? st.physInterface : phys.interfaceName
        let newPhysGW = phys.gateway.isEmpty ? st.physGateway : phys.gateway
        let newPhysDNS = phys.dnsServers.isEmpty ? st.physDNS : phys.dnsServers

        if newPhysIf != st.physInterface || newPhysDNS != st.physDNS || newPhysGW != st.physGateway {
            st.physInterface = newPhysIf
            st.physGateway = newPhysGW
            st.physDNS = newPhysDNS
            ctx.routeDNS.reloadDNSDIfRunning(state: st, user: user)
        }

        // Literal IPv4 endpoints never change via DDNS.
        if WireGuardConfigParser.isValidIPv4(st.endpointHost) {
            try? ctx.store.saveTunnelState(st, for: user)
            let hs = queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
            return EngineDDNSResponse(
                kind: .unchanged,
                host: st.endpointHost,
                ip: st.endpointIP,
                server: "literal",
                handshakeEpoch: hs
            )
        }

        let resolved = try resolveEndpoint(
            host: st.endpointHost,
            physInterface: st.physInterface,
            physDNS: st.physDNS,
            ctx: ctx
        )

        if resolved.ip == st.endpointIP {
            if st.mode == .global, WireGuardConfigParser.isValidIPv4(st.physGateway) {
                let chg = ctx.runner.run("/sbin/route", arguments: ["-n", "change", "-host", st.endpointIP, st.physGateway])
                if chg.exitCode != 0 {
                    _ = ctx.runner.run("/sbin/route", arguments: ["-n", "add", "-host", st.endpointIP, st.physGateway])
                }
            }
            try? ctx.store.saveTunnelState(st, for: user)
            let hs = queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
            return EngineDDNSResponse(
                kind: .unchanged,
                host: st.endpointHost,
                ip: resolved.ip,
                ttl: resolved.ttl,
                server: resolved.server,
                handshakeEpoch: hs
            )
        }

        let oldIP = st.endpointIP
        let newIP = resolved.ip

        if st.mode == .global, WireGuardConfigParser.isValidIPv4(st.physGateway) {
            _ = ctx.runner.run("/sbin/route", arguments: ["-n", "delete", "-host", newIP])
            _ = ctx.runner.run("/sbin/route", arguments: ["-n", "add", "-host", newIP, st.physGateway])
        }

        let setRes = ctx.runner.run(ctx.paths.wgBinary, arguments: [
            "set", st.interfaceName, "peer", st.peerPublicKey, "endpoint", "\(newIP):\(st.endpointPort)"
        ])
        guard setRes.exitCode == 0 else {
            throw EngineCommandError(code: 1, tag: "WG_SET_ENDPOINT", message: setRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        st.endpointIP = newIP

        if st.mode == .global {
            st.globalEndpointRoute = newIP
            if WireGuardConfigParser.isValidIPv4(oldIP) {
                _ = ctx.runner.run("/sbin/route", arguments: ["-n", "delete", "-host", oldIP])
            }
        }
        try ctx.store.saveTunnelState(st, for: user)

        // Trigger quick handshake refresh on the new endpoint.
        _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", st.interfaceName, "peer", st.peerPublicKey, "persistent-keepalive", "1"])
        ctx.clock.sleep(milliseconds: 1000)
        _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", st.interfaceName, "peer", st.peerPublicKey, "persistent-keepalive", "\(st.keepalive)"])

        let hs = queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
        return EngineDDNSResponse(
            kind: .updated,
            host: st.endpointHost,
            ip: newIP,
            oldIP: oldIP,
            newIP: newIP,
            ttl: resolved.ttl,
            server: resolved.server,
            handshakeEpoch: hs
        )
    }

    // MARK: - status

    public static func status(user: String, ctx: EngineContext) throws -> EngineStatusResponse {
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

        guard let st = ctx.store.loadTunnelState(for: user), isTunnelAlive(st, ctx: ctx) else {
            return EngineStatusResponse(
                tunnelUp: false,
                pfEnabled: pfEnabled,
                anchorGroups: anchorGroups
            )
        }

        let hs = queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
        let xfer = queryTransfer(interfaceName: st.interfaceName, ctx: ctx)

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
