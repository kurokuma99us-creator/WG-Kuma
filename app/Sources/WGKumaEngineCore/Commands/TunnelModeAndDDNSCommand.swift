import Foundation
import WGKumaCore

public enum TunnelModeAndDDNSCommand {
    public static func setMode(user: String, request: EngineSetModeRequest, ctx: EngineContext) throws -> EngineModeResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        let lock = OperationLock(lockDir: ctx.paths.opLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        guard var st = ctx.store.loadTunnelState(for: user), TunnelProbe.isTunnelAlive(st, ctx: ctx) else {
            return EngineModeResponse(status: "not_running", mode: request.mode ?? .perApp, dnsMode: request.dnsMode ?? .split)
        }

        let newMode = request.mode ?? st.mode
        let newDNSMode = request.dnsMode ?? st.dnsMode
        if let split = request.splitDomains { st.splitDomains = split }
        if let subnets = request.tunnelSubnets { st.extraTunnelSubnets = subnets }
        if let bypass = request.bypassDomains {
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
            ctx.routeDNS.applyStrictDNS(state: &st, user: user)
        } else {
            ctx.routeDNS.clearStrictDNS(state: &st, user: user)
            if !st.dnsIPs.isEmpty && !st.splitDomains.isEmpty {
                ctx.routeDNS.applySplitDNS(state: &st)
            } else {
                ctx.routeDNS.clearSplitDNS(state: &st)
            }
        }

        try ctx.store.saveTunnelState(st, for: user)
        return EngineModeResponse(status: "mode_updated", mode: newMode, dnsMode: newDNSMode)
    }

    public static func updateEndpoint(user: String, ctx: EngineContext) throws -> EngineDDNSResponse {
        try EngineValidators.validateInvokingUser(user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)
        let lock = OperationLock(lockDir: ctx.paths.opLockDir(user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        guard var st = ctx.store.loadTunnelState(for: user), TunnelProbe.isTunnelAlive(st, ctx: ctx) else {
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

        if WireGuardConfigParser.isValidIPv4(st.endpointHost) {
            try? ctx.store.saveTunnelState(st, for: user)
            let hs = TunnelProbe.queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
            return EngineDDNSResponse(
                kind: .unchanged,
                host: st.endpointHost,
                ip: st.endpointIP,
                server: "literal",
                handshakeEpoch: hs
            )
        }

        let resolved = try TunnelProbe.resolveEndpoint(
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
            let hs = TunnelProbe.queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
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
            throw EngineCommandError(code: 1, tag: .wireguardSetupFailed, message: setRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        st.endpointIP = newIP

        if st.mode == .global {
            st.globalEndpointRoute = newIP
            if WireGuardConfigParser.isValidIPv4(oldIP) {
                _ = ctx.runner.run("/sbin/route", arguments: ["-n", "delete", "-host", oldIP])
            }
        }
        try ctx.store.saveTunnelState(st, for: user)

        _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", st.interfaceName, "peer", st.peerPublicKey, "persistent-keepalive", "1"])
        ctx.clock.sleep(milliseconds: 1000)
        _ = ctx.runner.run(ctx.paths.wgBinary, arguments: ["set", st.interfaceName, "peer", st.peerPublicKey, "persistent-keepalive", "\(st.keepalive)"])

        let hs = TunnelProbe.queryLatestHandshake(interfaceName: st.interfaceName, ctx: ctx)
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
}
