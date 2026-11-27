import Foundation
import Darwin
import WGKumaCore

public enum TunnelUpDownCommand {
    public static func up(user: String, request: EngineUpRequest, ctx: EngineContext) throws -> EngineUpResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        guard EngineValidators.isValidProfileId(request.profileId) else {
            throw EngineCommandError(code: 7, tag: .badProfile, message: "invalid profile id")
        }

        for bin in [ctx.paths.wgBinary, ctx.paths.wireguardGoBinary, ctx.paths.dnsdBinary] {
            guard ctx.fs.isExecutable(bin) else {
                throw EngineCommandError(code: 1, tag: .missingBinary, message: "bundled binary missing: \(bin)")
            }
        }

        let homeOut = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-read", "/Users/\(user)", "NFSHomeDirectory"])
        let homeCols = homeOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init)
        guard homeOut.exitCode == 0, homeCols.count >= 2 else {
            throw EngineCommandError(code: 7, tag: .noProfile, message: "cannot resolve home directory for \(user)")
        }
        let profilePath = "\(homeCols[1])/.config/wg-kuma/profiles/\(request.profileId).conf"

        // Drop privileges via sudo -u <user> when reading user-owned .conf to prevent root symlink reads.
        let testRes = ctx.runner.run("/usr/bin/sudo", arguments: ["-u", user, "/bin/test", "-f", profilePath])
        guard testRes.exitCode == 0 else {
            throw EngineCommandError(code: 7, tag: .noProfile, message: "profile '\(request.profileId)' is not readable")
        }
        let catRes = ctx.runner.run("/usr/bin/sudo", arguments: ["-u", user, "/bin/cat", profilePath])
        guard catRes.exitCode == 0 else {
            throw EngineCommandError(code: 8, tag: .badConfig, message: "profile could not be read safely")
        }

        let parsed: ParsedWireGuardConfig
        do {
            parsed = try WireGuardConfigParser.parse(catRes.stdout)
        } catch {
            throw EngineCommandError(code: 8, tag: .badConfig, message: error.localizedDescription)
        }

        let lock = OperationLock(lockDir: ctx.paths.opLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        let userDir = ctx.paths.userStateDir(user)
        if ctx.fs.pathExistsOrSymlink(userDir) {
            guard ctx.fs.safeRootDir(userDir) else {
                throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "unsafe WG-Kuma user runtime directory")
            }
            if var old = ctx.store.loadTunnelState(for: user) {
                if TunnelProbe.isTunnelAlive(old, ctx: ctx) {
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
                ctx.routeDNS.teardownAllRoutesAndDNS(state: &old, user: user)
                if ctx.inspector.isWireGuardProcess(old.pid) {
                    guard ctx.inspector.stopVerifiedProcess(old.pid, matcher: { ctx.inspector.isWireGuardProcess($0) }) else {
                        throw EngineCommandError(code: 1, tag: .staleTunnel, message: "failed to stop stale tunnel")
                    }
                    TunnelProbe.waitInterfaceGone(old.interfaceName, ctx: ctx)
                }
                let oldSock = ctx.paths.wireguardSocket(old.interfaceName)
                if ctx.runner.run("/sbin/ifconfig", arguments: [old.interfaceName]).exitCode != 0,
                   ctx.fs.safeRootSocket(oldSock) {
                    _ = unlink(oldSock)
                }
            }
            ctx.store.clearTunnelStateDir(for: user)
        }

        let phys = PhysicalNetworkDetector.detect(runner: ctx.runner)
        let resolved = try TunnelProbe.resolveEndpoint(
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
                    tag: .conflictVPN,
                    message: "another VPN is currently routing \(endpointIP) via \(outerIf)"
                )
            }
        }

        try ctx.fs.ensureRootDir(ctx.paths.stateRoot)
        try ctx.fs.ensureRootDir(userDir)

        let setConfText = try WireGuardConfigParser.renderSetConf(
            parsed,
            resolvedEndpoint: "\(endpointIP):\(parsed.endpointPort)"
        )
        let wgConfTmp = try ctx.fs.createPrivateTempFile(prefix: "wgset", in: userDir)
        defer { _ = unlink(wgConfTmp) }
        try ctx.fs.writePrivateText(setConfText, to: wgConfTmp, verifyParentSafeDir: true)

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
                ctx.routeDNS.teardownAllRoutesAndDNS(state: &st, user: user)
            }
            if ctx.inspector.isWireGuardProcess(newPID) {
                ctx.inspector.stopVerifiedProcess(newPID) { ctx.inspector.isWireGuardProcess($0) }
            }
            if EngineValidators.isValidUtunInterface(newIf) {
                TunnelProbe.waitInterfaceGone(newIf, ctx: ctx)
                let sock = ctx.paths.wireguardSocket(newIf)
                if ctx.fs.safeRootSocket(sock) { _ = unlink(sock) }
            }
            ctx.store.clearTunnelStateDir(for: user)
        }

        var draftState: TunnelRuntimeState? = nil
        do {
            for _ in 0..<50 {
                if let raw = try? String(contentsOfFile: nameTmp, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
                   !raw.isEmpty {
                    newIf = raw
                    break
                }
                if !ctx.inspector.isWireGuardProcess(newPID) && !ctx.signaler.isAlive(newPID) {
                    throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: "wireguard-go exited before creating interface")
                }
                ctx.clock.sleep(milliseconds: 100)
            }
            guard EngineValidators.isValidUtunInterface(newIf) else {
                throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: "wireguard-go did not report a valid utun interface")
            }
            guard ctx.inspector.isWireGuardProcess(newPID) else {
                throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: "wireguard-go identity verification failed")
            }

            let sockPath = ctx.paths.wireguardSocket(newIf)
            var sockReady = false
            for _ in 0..<50 {
                if ctx.fs.safeRootSocket(sockPath),
                   ctx.runner.run("/sbin/ifconfig", arguments: [newIf]).exitCode == 0,
                   ctx.runner.run(ctx.paths.wgBinary, arguments: ["show", newIf]).exitCode == 0 {
                    sockReady = true
                    break
                }
                guard ctx.inspector.isWireGuardProcess(newPID) else {
                    throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: "wireguard-go stopped during setup")
                }
                ctx.clock.sleep(milliseconds: 100)
            }
            guard sockReady else {
                throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: "wireguard-go control socket not ready")
            }

            let setConfRes = ctx.runner.run(ctx.paths.wgBinary, arguments: ["setconf", newIf, wgConfTmp])
            guard setConfRes.exitCode == 0 else {
                throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: setConfRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            let ifUpRes = ctx.runner.run("/sbin/ifconfig", arguments: [
                newIf, "inet", parsed.clientIPv4, parsed.clientIPv4,
                "netmask", "255.255.255.255", "mtu", "\(parsed.mtu)", "up"
            ])
            guard ifUpRes.exitCode == 0 else {
                throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: ifUpRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
            }

            _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", newIf, "peer", parsed.publicKey, "persistent-keepalive", "1"])
            var latestHS: Int64 = 0
            for _ in 0..<80 {
                latestHS = TunnelProbe.queryLatestHandshake(interfaceName: newIf, ctx: ctx)
                if latestHS > 0 { break }
                guard ctx.inspector.isWireGuardProcess(newPID) else {
                    throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: "wireguard-go stopped while handshaking")
                }
                ctx.clock.sleep(milliseconds: 100)
            }
            guard latestHS > 0 else {
                throw EngineCommandError(
                    code: 12,
                    tag: .noHandshake,
                    message: "WireGuard server \(parsed.endpointHost) (\(endpointIP):\(parsed.endpointPort)) did not answer"
                )
            }
            _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", newIf, "peer", parsed.publicKey, "persistent-keepalive", "\(parsed.persistentKeepalive)"])

            var splitDomains = parsed.searchDomains
            for d in request.extraSplitDomains where !d.isEmpty && !splitDomains.contains(d) {
                splitDomains.append(d)
            }
            var bypassDomains: [String] = []
            if !WireGuardConfigParser.isValidIPv4(parsed.endpointHost) {
                bypassDomains.append(parsed.endpointHost)
            }
            for d in request.extraBypassDomains where !d.isEmpty && !bypassDomains.contains(d) {
                bypassDomains.append(d)
            }

            var st = TunnelRuntimeState(
                interfaceName: newIf,
                pid: newPID,
                clientIP: parsed.clientIPv4,
                clientCIDR: parsed.clientCIDR,
                profileId: request.profileId,
                mode: request.mode,
                dnsMode: request.dnsMode,
                endpointHost: parsed.endpointHost,
                endpointPort: parsed.endpointPort,
                endpointIP: endpointIP,
                peerPublicKey: parsed.publicKey,
                mtu: parsed.mtu,
                keepalive: parsed.persistentKeepalive,
                dnsIPs: parsed.dnsServers,
                allowedIPs: parsed.allowedIPs,
                extraTunnelSubnets: request.extraTunnelSubnets,
                splitDomains: splitDomains,
                bypassDomains: bypassDomains,
                physInterface: phys.interfaceName,
                physGateway: phys.gateway,
                physService: phys.serviceUUID,
                physDNS: phys.dnsServers
            )

            ctx.routeDNS.applyDNSRoutes(state: &st)
            ctx.routeDNS.applyTunnelSubnets(state: &st)
            if request.mode == .global {
                ctx.routeDNS.applyGlobalRoutes(state: &st)
            }
            if request.dnsMode == .strict || request.mode == .global {
                ctx.routeDNS.applyStrictDNS(state: &st, user: user)
            } else {
                ctx.routeDNS.applySplitDNS(state: &st)
            }

            draftState = st
            try ctx.store.saveTunnelState(st, for: user)
            committed = true

            return EngineUpResponse(
                status: .connected,
                interfaceName: newIf,
                clientIP: parsed.clientIPv4,
                endpointHost: parsed.endpointHost,
                endpointIP: endpointIP,
                mode: request.mode,
                dnsMode: request.dnsMode,
                physInterface: phys.interfaceName
            )
        } catch {
            rollbackNewTunnel(state: &draftState)
            throw error
        }
    }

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
            throw EngineCommandError(code: 1, tag: .unsafeDirectory, message: "unsafe WG-Kuma runtime state")
        }

        if var st = ctx.store.loadTunnelState(for: user) {
            ctx.routeDNS.teardownAllRoutesAndDNS(state: &st, user: user)
            if ctx.inspector.isWireGuardProcess(st.pid) {
                guard ctx.inspector.stopVerifiedProcess(st.pid, matcher: { ctx.inspector.isWireGuardProcess($0) }) else {
                    throw EngineCommandError(code: 1, tag: .stopFailed, message: "WG-Kuma tunnel process did not stop")
                }
            }
            TunnelProbe.waitInterfaceGone(st.interfaceName, ctx: ctx)
            let sock = ctx.paths.wireguardSocket(st.interfaceName)
            if ctx.runner.run("/sbin/ifconfig", arguments: [st.interfaceName]).exitCode != 0,
               ctx.fs.safeRootSocket(sock) {
                _ = unlink(sock)
            }
        }
        ctx.store.clearTunnelStateDir(for: user)
        return EngineDownResponse(status: "disconnected")
    }
}
