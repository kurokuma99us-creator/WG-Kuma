import Foundation
import Darwin
import WGKumaCore

public struct RouteAndDNSManager: Sendable {
    public let runner: CommandRunning
    public let paths: EnginePaths
    public let fs: RootFileSystem
    public let store: EngineStateStore
    public let inspector: ProcessInspector
    public let clock: EngineClock

    public init(
        runner: CommandRunning,
        paths: EnginePaths,
        fs: RootFileSystem,
        store: EngineStateStore,
        inspector: ProcessInspector,
        clock: EngineClock
    ) {
        self.runner = runner
        self.paths = paths
        self.fs = fs
        self.store = store
        self.inspector = inspector
        self.clock = clock
    }

    public func flushDNSCache() {
        _ = runner.run("/usr/bin/dscacheutil", arguments: ["-flushcache"])
        _ = runner.run("/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
    }

    // MARK: - Routes

    public func applyDNSRoutes(state: inout TunnelRuntimeState) {
        clearDNSRoutes(state: &state)
        var applied: [String] = []
        for ip in state.dnsIPs where WireGuardConfigParser.isValidIPv4(ip) {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-host", ip])
            let addRes = runner.run("/sbin/route", arguments: ["-n", "add", "-host", ip, "-interface", state.interfaceName])
            if addRes.exitCode == 0 {
                applied.append(ip)
            }
        }
        state.appliedDNSRoutes = applied
    }

    public func clearDNSRoutes(state: inout TunnelRuntimeState) {
        for ip in state.appliedDNSRoutes where WireGuardConfigParser.isValidIPv4(ip) {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-host", ip])
        }
        state.appliedDNSRoutes = []
    }

    public func applyTunnelSubnets(state: inout TunnelRuntimeState) {
        clearTunnelSubnets(state: &state)
        let subnets = CIDRMath.mergeTunnelSubnets(
            extraSubnets: state.extraTunnelSubnets,
            clientCIDR: state.clientCIDR,
            allowedIPs: state.allowedIPs
        )
        var applied: [String] = []
        for cidr in subnets {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-net", cidr])
            let addRes = runner.run("/sbin/route", arguments: ["-n", "add", "-net", cidr, "-interface", state.interfaceName])
            if addRes.exitCode == 0 {
                applied.append(cidr)
            }
        }
        state.appliedSubnetRoutes = applied
    }

    public func clearTunnelSubnets(state: inout TunnelRuntimeState) {
        for cidr in state.appliedSubnetRoutes where WireGuardConfigParser.isValidIPv4CIDR(cidr) {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-net", cidr])
        }
        state.appliedSubnetRoutes = []
    }

    public func applyGlobalRoutes(state: inout TunnelRuntimeState) {
        if WireGuardConfigParser.isValidIPv4(state.endpointIP),
           WireGuardConfigParser.isValidIPv4(state.physGateway) {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-host", state.endpointIP])
            _ = runner.run("/sbin/route", arguments: ["-n", "add", "-host", state.endpointIP, state.physGateway])
            state.globalEndpointRoute = state.endpointIP
        }
        _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-net", "0.0.0.0/1"])
        _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-net", "128.0.0.0/1"])
        _ = runner.run("/sbin/route", arguments: ["-n", "add", "-net", "0.0.0.0/1", "-interface", state.interfaceName])
        _ = runner.run("/sbin/route", arguments: ["-n", "add", "-net", "128.0.0.0/1", "-interface", state.interfaceName])
        state.globalRoutesApplied = true
    }

    public func clearGlobalRoutes(state: inout TunnelRuntimeState) {
        if state.globalRoutesApplied {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-net", "0.0.0.0/1"])
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-net", "128.0.0.0/1"])
            state.globalRoutesApplied = false
        }
        if let epIP = state.globalEndpointRoute, WireGuardConfigParser.isValidIPv4(epIP) {
            _ = runner.run("/sbin/route", arguments: ["-n", "delete", "-host", epIP])
        }
        state.globalEndpointRoute = nil
    }

    // MARK: - Split DNS (/etc/resolver)

    public func clearSplitDNS(state: inout TunnelRuntimeState) {
        guard !state.appliedResolvers.isEmpty else { return }
        for dom in state.appliedResolvers where EngineValidators.isValidDomain(dom) {
            let path = "/etc/resolver/\(dom)"
            if !fs.isSymlink(path),
               let content = try? String(contentsOfFile: path, encoding: .utf8),
               content.components(separatedBy: .newlines).contains("# managed-by: wg-kuma") {
                fs.removeIfNotSymlink(path)
            }
        }
        state.appliedResolvers = []
        flushDNSCache()
    }

    public func applySplitDNS(state: inout TunnelRuntimeState) {
        clearSplitDNS(state: &state)
        let validDNS = state.dnsIPs.filter(WireGuardConfigParser.isValidIPv4)
        guard !validDNS.isEmpty, !state.splitDomains.isEmpty else { return }

        try? FileManager.default.createDirectory(atPath: "/etc/resolver", withIntermediateDirectories: true)
        _ = chmod("/etc/resolver", 0o755)

        var written: [String] = []
        for rawDom in state.splitDomains {
            var dom = rawDom.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if dom.hasPrefix("*.") { dom = String(dom.dropFirst(2)) }
            guard EngineValidators.isValidDomain(dom), !written.contains(dom) else { continue }

            let target = "/etc/resolver/\(dom)"
            // Never overwrite an existing user-managed resolver file.
            if fs.pathExistsOrSymlink(target) {
                if fs.isSymlink(target) { continue }
                let existing = (try? String(contentsOfFile: target, encoding: .utf8)) ?? ""
                if !existing.components(separatedBy: .newlines).contains("# managed-by: wg-kuma") {
                    continue
                }
            }

            var lines = ["# managed-by: wg-kuma"]
            for ip in validDNS {
                lines.append("nameserver \(ip)")
            }
            let payload = lines.joined(separator: "\n") + "\n"
            do {
                try fs.atomicWrite(Data(payload.utf8), to: target, mode: 0o644, verifyParentSafeDir: false)
                written.append(dom)
            } catch {
                continue
            }
        }

        if !written.isEmpty {
            state.appliedResolvers = written
            flushDNSCache()
        }
    }

    // MARK: - Strict DNS (127.0.0.53 + wgkuma-dnsd + scutil)

    public func clearStrictDNS(state: inout TunnelRuntimeState, user: String) {
        if let dpid = state.dnsdPID {
            inspector.stopVerifiedProcess(dpid) { inspector.isDNSDProcess($0) }
            state.dnsdPID = nil
            fs.removeIfNotSymlink(paths.userDNSDConfigFile(user))
        }
        if state.dnsAliasSet {
            _ = runner.run("/sbin/ifconfig", arguments: ["lo0", "-alias", EngineConstants.dnsAlias])
            state.dnsAliasSet = false
        }
        if let svc = state.origDNSService, !svc.isEmpty {
            let orig = state.origDNSServers ?? []
            let script: String
            if !orig.isEmpty {
                script = """
                get State:/Network/Service/\(svc)/DNS
                d.add ServerAddresses * \(orig.joined(separator: " "))
                set State:/Network/Service/\(svc)/DNS
                """
            } else {
                script = """
                get State:/Network/Service/\(svc)/DNS
                d.remove ServerAddresses
                set State:/Network/Service/\(svc)/DNS
                """
            }
            _ = runner.run("/usr/sbin/scutil", arguments: [], stdin: script + "\n")
            state.origDNSService = nil
            state.origDNSServers = nil
            flushDNSCache()
        }
    }

    public func applyStrictDNS(state: inout TunnelRuntimeState, user: String) {
        let validDNS = state.dnsIPs.filter(WireGuardConfigParser.isValidIPv4)
        guard !validDNS.isEmpty, !state.physService.isEmpty else { return }

        // Snapshot original scutil DNS servers only once before modifying.
        if state.origDNSService == nil {
            let curOut = runner.run("/usr/sbin/scutil", arguments: [], stdin: "show State:/Network/Service/\(state.physService)/DNS\n")
            let curIPs = PhysicalNetworkDetector.parseScutilServerAddresses(curOut.stdout)
                .filter { $0 != EngineConstants.dnsAlias }
            state.origDNSService = state.physService
            state.origDNSServers = curIPs
        }

        // Stop any prior dnsd before starting fresh
        if let oldPID = state.dnsdPID {
            inspector.stopVerifiedProcess(oldPID) { inspector.isDNSDProcess($0) }
            state.dnsdPID = nil
        }

        var targetDNSServers: [String] = []
        if FileManager.default.isExecutableFile(atPath: paths.dnsdBinary) {
            _ = runner.run("/sbin/ifconfig", arguments: ["lo0", "alias", EngineConstants.dnsAlias, "up"])
            state.dnsAliasSet = true

            let proxyCfg = DNSDProxyConfig(
                tunnelInterface: state.interfaceName,
                tunnelIP: state.clientIP,
                tunnelDNS: validDNS,
                physInterface: state.physInterface,
                physDNS: state.physDNS,
                bypassDomains: state.bypassDomains
            )
            if let cfgPath = try? store.writeDNSDConfig(proxyCfg, for: user),
               let dpid = try? runner.spawnDetached(paths.dnsdBinary, arguments: ["proxy", "--config", cfgPath], environment: nil) {
                clock.sleep(milliseconds: 250)
                if inspector.isDNSDProcess(dpid) {
                    state.dnsdPID = dpid
                    targetDNSServers = [EngineConstants.dnsAlias]
                } else {
                    _ = runner.run("/sbin/ifconfig", arguments: ["lo0", "-alias", EngineConstants.dnsAlias])
                    state.dnsAliasSet = false
                }
            }
        }

        // Graceful fallback if 127.0.0.53:53 is occupied by another local DNS daemon
        if targetDNSServers.isEmpty {
            targetDNSServers = validDNS
        }

        let scutilScript = """
        d.init
        get State:/Network/Service/\(state.physService)/DNS
        d.add ServerAddresses * \(targetDNSServers.joined(separator: " "))
        set State:/Network/Service/\(state.physService)/DNS
        """
        _ = runner.run("/usr/sbin/scutil", arguments: [], stdin: scutilScript + "\n")
        flushDNSCache()
    }

    public func reloadDNSDIfRunning(state: TunnelRuntimeState, user: String) {
        guard let dpid = state.dnsdPID, inspector.isDNSDProcess(dpid) else { return }
        let proxyCfg = DNSDProxyConfig(
            tunnelInterface: state.interfaceName,
            tunnelIP: state.clientIP,
            tunnelDNS: state.dnsIPs.filter(WireGuardConfigParser.isValidIPv4),
            physInterface: state.physInterface,
            physDNS: state.physDNS,
            bypassDomains: state.bypassDomains
        )
        if (try? store.writeDNSDConfig(proxyCfg, for: user)) != nil {
            _ = kill(dpid, SIGHUP)
        }
    }

    public func teardownAllRoutesAndDNS(state: inout TunnelRuntimeState, user: String) {
        clearStrictDNS(state: &state, user: user)
        clearSplitDNS(state: &state)
        clearGlobalRoutes(state: &state)
        clearTunnelSubnets(state: &state)
        clearDNSRoutes(state: &state)
    }
}
