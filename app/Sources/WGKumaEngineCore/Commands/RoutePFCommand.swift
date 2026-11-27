import Foundation
import Darwin
import WGKumaCore

public struct LocalLANContext: Equatable, Sendable {
    public struct AddressSubnet: Equatable, Sendable {
        public let address: String
        public let cidr: String
        public init(address: String, cidr: String) {
            self.address = address
            self.cidr = cidr
        }
    }

    public struct AddressRouter: Equatable, Sendable {
        public let address: String
        public let gateway: String
        public init(address: String, gateway: String) {
            self.address = address
            self.gateway = gateway
        }
    }

    public var pairs: [AddressSubnet]
    public var subnets: [String]
    public var routers: [AddressRouter]
    public var gateways: [String]

    public init(
        pairs: [AddressSubnet] = [],
        subnets: [String] = [],
        routers: [AddressRouter] = [],
        gateways: [String] = []
    ) {
        self.pairs = pairs
        self.subnets = subnets
        self.routers = routers
        self.gateways = gateways
    }
}

/// Pure, unit-testable PF anchor rule generator for `com.apple/wg-kuma`.
public enum PFPolicyBuilder {
    public static func buildRules(
        groups: [String],
        routeThrough: Bool,
        tunnelInterface: String?,
        clientIP: String?,
        inboundActive: Bool,
        localNetwork: Bool,
        lan: LocalLANContext
    ) -> [String] {
        var rules: [String] = []

        if inboundActive, let iface = tunnelInterface, let ip = clientIP {
            // CRITICAL INVARIANT: Must use `no state` (NOT `keep state`, which implies TCP `flags S/SA`
            // and drops outbound SYN-ACK replies from local daemons like sshd).
            rules.append("pass out quick on ! lo0 route-to (\(iface) \(ip)) inet from \(ip) to any no state")
        }

        for group in groups {
            if localNetwork {
                for r in lan.routers {
                    rules.append("pass out quick on ! lo0 inet proto { tcp udp } from \(r.address) to \(r.gateway) port { 53 80 443 } group \(group) keep state")
                }
                for gw in lan.gateways {
                    rules.append("block return out quick on ! lo0 inet from any to \(gw) group \(group)")
                }
                for net in lan.subnets + ["169.254.0.0/16", "224.0.0.0/24"] {
                    rules.append("block return out quick on ! lo0 inet proto { tcp udp } from any to \(net) port { 1900 5351 } group \(group)")
                }
                for pair in lan.pairs {
                    rules.append("pass out quick on ! lo0 inet proto { tcp udp } from \(pair.address) to \(pair.cidr) group \(group) keep state")
                }
                rules.append("pass out quick on ! lo0 inet proto { tcp udp } from 169.254.0.0/16 to 169.254.0.0/16 group \(group) keep state")
                rules.append("pass out quick on ! lo0 inet proto { tcp udp } from any to 224.0.0.0/24 group \(group) keep state")
            }
            if routeThrough, let iface = tunnelInterface, let ip = clientIP {
                rules.append("pass out quick on ! lo0 route-to (\(iface) \(ip)) inet proto { tcp udp } from any to any group \(group) keep state")
            }
            rules.append("block return out quick on ! lo0 from any to any group \(group)")
        }

        return rules
    }

    public static func isSystemProxyActive(scutilProxyOutput: String) -> Bool {
        guard scutilProxyOutput.hasPrefix("<dictionary> {") else { return true }
        let flags = [
            "HTTPEnable", "HTTPSEnable", "SOCKSEnable",
            "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"
        ]
        for line in scutilProxyOutput.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            for flag in flags {
                if trimmed == "\(flag) : 1" { return true }
            }
        }
        return false
    }

    public static func parseLocalInterfaceEntries(ifconfigOutput: String) -> [(iface: String, addr: String, hexMask: String)] {
        var entries: [(String, String, String)] = []
        var currentIf = ""
        for line in ifconfigOutput.components(separatedBy: .newlines) {
            if let first = line.first, !first.isWhitespace {
                currentIf = String(line.prefix(while: { $0 != ":" }))
                continue
            }
            guard EngineValidators.isValidPhysicalInterface(currentIf) else { continue }
            let toks = line.split(whereSeparator: \.isWhitespace).map(String.init)
            if toks.count >= 4, toks[0] == "inet", toks[2] == "netmask" {
                entries.append((currentIf, toks[1], toks[3]))
            }
        }
        return entries
    }

    public static func referenceTokenIsActive(_ token: String, pfctlReferences: String) -> Bool {
        guard !token.isEmpty else { return false }
        for line in pfctlReferences.components(separatedBy: .newlines) {
            let toks = line.split(whereSeparator: \.isWhitespace).map(String.init)
            if toks.count >= 2, toks[0].allSatisfy(\.isNumber), toks.contains(token) {
                return true
            }
        }
        return false
    }
}

public enum RoutePFCommand {
    public struct Options: Sendable {
        public var user: String
        public var blocksOnly: Bool
        public var localNetwork: Bool
        public var tunnelInbound: Bool
        public var groups: [String]

        public init(
            user: String,
            blocksOnly: Bool = false,
            localNetwork: Bool = false,
            tunnelInbound: Bool = false,
            groups: [String] = []
        ) {
            self.user = user
            self.blocksOnly = blocksOnly
            self.localNetwork = localNetwork
            self.tunnelInbound = tunnelInbound
            self.groups = groups
        }
    }

    public static func execute(_ opts: Options, ctx: EngineContext) throws -> EngineRouteResponse {
        try EngineValidators.validateInvokingUser(opts.user, effectiveUID: ctx.effectiveUID, sudoUser: ctx.sudoUser, runner: ctx.runner)

        // Validate every group name & GID strictly within private range 7900..<8700.
        for group in opts.groups {
            guard AppRule.isValidGroupName(group) else {
                throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "invalid WG-Kuma group: \(group)")
            }
            let dsclOut = ctx.runner.run("/usr/bin/dscl", arguments: [".", "-read", "/Groups/\(group)", "PrimaryGroupID"])
            let cols = dsclOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init)
            guard dsclOut.exitCode == 0, cols.count >= 2, let gid = Int(cols[1]) else {
                throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "unknown WG-Kuma group: \(group)")
            }
            guard EngineConstants.gidRange.contains(gid) else {
                throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "WG-Kuma group id outside private range (7900-8699)")
            }
        }

        let lock = OperationLock(lockDir: ctx.paths.opLockDir(opts.user), fs: ctx.fs, clock: ctx.clock)
        try lock.acquire(stateRoot: ctx.paths.stateRoot)
        defer { lock.release() }

        try ctx.fs.ensureRootDir(ctx.paths.pfStateDir(opts.user))

        let liveTunnel: TunnelRuntimeState?
        if let st = ctx.store.loadTunnelState(for: opts.user), TunnelCommands.isTunnelAlive(st, ctx: ctx) {
            liveTunnel = st
        } else {
            liveTunnel = nil
        }

        var localNetwork = opts.localNetwork
        if localNetwork {
            let proxyOut = ctx.runner.run("/usr/sbin/scutil", arguments: ["--proxy"])
            if PFPolicyBuilder.isSystemProxyActive(scutilProxyOutput: proxyOut.stdout) {
                localNetwork = false
            }
        }

        var lan = LocalLANContext()
        if localNetwork {
            let ifOut = ctx.runner.run("/sbin/ifconfig", arguments: ["-a"])
            for entry in PFPolicyBuilder.parseLocalInterfaceEntries(ifconfigOutput: ifOut.stdout) {
                guard let addrU32 = CIDRMath.ipv4ToUInt32(entry.addr),
                      let prefix = CIDRMath.prefixFromHexNetmask(entry.hexMask),
                      prefix >= 16 else { continue }
                let mask = CIDRMath.maskForPrefix(prefix)
                let net = addrU32 & mask
                guard CIDRMath.isRFC1918(net) else { continue }
                let cidr = "\(CIDRMath.uint32ToIPv4(net))/\(prefix)"
                let pair = LocalLANContext.AddressSubnet(address: entry.addr, cidr: cidr)
                if lan.pairs.contains(pair) { continue }
                if lan.pairs.count >= 16 { break }
                lan.pairs.append(pair)
                if !lan.subnets.contains(cidr) { lan.subnets.append(cidr) }

                let gwDHCP = ctx.runner.run("/usr/sbin/ipconfig", arguments: ["getoption", entry.iface, "router"])
                    .stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                let gwRoute = PhysicalNetworkDetector.extractRouteField(
                    ctx.runner.run("/sbin/route", arguments: ["-n", "get", "-ifscope", entry.iface, "default"]).stdout,
                    named: "gateway:"
                ) ?? ""

                for gw in [gwDHCP, gwRoute] where WireGuardConfigParser.isValidIPv4(gw) {
                    guard CIDRMath.isInSubnet(ip: gw, network: net, mask: mask) else { continue }
                    let r = LocalLANContext.AddressRouter(address: entry.addr, gateway: gw)
                    if !lan.routers.contains(r) { lan.routers.append(r) }
                    if !lan.gateways.contains(gw) { lan.gateways.append(gw) }
                }
            }
        }

        let routeThrough = !opts.blocksOnly && liveTunnel != nil && !opts.groups.isEmpty
        let inboundActive = opts.tunnelInbound && !opts.blocksOnly && liveTunnel != nil
        let needPF = !opts.groups.isEmpty || inboundActive

        if needPF {
            let mainFilter = ctx.runner.run("/sbin/pfctl", arguments: ["-s", "rules"])
            guard mainFilter.exitCode == 0,
                  mainFilter.stdout.components(separatedBy: .newlines).contains(where: {
                      $0.trimmingCharacters(in: .whitespaces) == #"anchor "com.apple/*" all"#
                  }) else {
                throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "active PF filter hook com.apple/* is missing")
            }
        }

        let rules = PFPolicyBuilder.buildRules(
            groups: opts.groups,
            routeThrough: routeThrough,
            tunnelInterface: liveTunnel?.interfaceName,
            clientIP: liveTunnel?.clientIP,
            inboundActive: inboundActive,
            localNetwork: localNetwork,
            lan: lan
        )
        let pfText = rules.isEmpty ? "" : rules.joined(separator: "\n") + "\n"

        let pfConfPath = try ctx.fs.createPrivateTempFile(prefix: "wgkuma-pf", in: ctx.paths.pfStateDir(opts.user))
        let prevConfPath = try ctx.fs.createPrivateTempFile(prefix: "wgkuma-pf-prev", in: ctx.paths.pfStateDir(opts.user))
        defer {
            _ = unlink(pfConfPath)
            _ = unlink(prevConfPath)
        }
        try ctx.fs.writePrivateText(pfText, to: pfConfPath, verifyParentSafeDir: false)

        // Dry-run validate generated rules before touching active anchor.
        let dryRun = ctx.runner.run("/sbin/pfctl", arguments: ["-o", "none", "-n", "-a", EngineConstants.pfAnchor, "-f", pfConfPath])
        guard dryRun.exitCode == 0 else {
            throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "generated PF rules failed validation: \(dryRun.stderr)")
        }

        // Snapshot existing anchor rules for atomic rollback on error.
        let prevNat = ctx.runner.run("/sbin/pfctl", arguments: ["-a", EngineConstants.pfAnchor, "-s", "nat"]).stdout
        let prevRules = ctx.runner.run("/sbin/pfctl", arguments: ["-a", EngineConstants.pfAnchor, "-s", "rules"]).stdout
        try ctx.fs.writePrivateText(prevNat + prevRules, to: prevConfPath, verifyParentSafeDir: false)

        var pfState = ctx.store.loadPFState(for: opts.user)
        let removedAnyGroup = pfState.routedGroups.contains { !opts.groups.contains($0) }

        let refsOut = ctx.runner.run("/sbin/pfctl", arguments: ["-s", "References"])
        let infoOut = ctx.runner.run("/sbin/pfctl", arguments: ["-s", "info"])
        let pfCurrentlyEnabled = infoOut.stdout.components(separatedBy: .newlines).contains {
            $0.range(of: #"^Status:\s+Enabled"#, options: .regularExpression) != nil
        }

        var hasValidToken = false
        if let tok = pfState.pfToken,
           PFPolicyBuilder.referenceTokenIsActive(tok, pfctlReferences: refsOut.stdout),
           pfCurrentlyEnabled {
            hasValidToken = true
        } else {
            pfState.pfToken = nil
        }

        let loadRes = ctx.runner.run("/sbin/pfctl", arguments: ["-o", "none", "-q", "-a", EngineConstants.pfAnchor, "-f", pfConfPath])
        guard loadRes.exitCode == 0 else {
            throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "could not load WG-Kuma PF anchor")
        }

        if needPF && !hasValidToken {
            let enableRes = ctx.runner.run("/sbin/pfctl", arguments: ["-E"])
            guard enableRes.exitCode == 0 else {
                // Rollback anchor on failure to enable PF
                _ = ctx.runner.run("/sbin/pfctl", arguments: ["-o", "none", "-q", "-a", EngineConstants.pfAnchor, "-f", prevConfPath])
                throw EngineCommandError(code: 6, tag: "ROUTE_ERROR", message: "cannot enable PF")
            }
            let combined = enableRes.stdout + "\n" + enableRes.stderr
            for line in combined.components(separatedBy: .newlines) {
                if line.contains("Token"), let colon = line.firstIndex(of: ":") {
                    let tok = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if !tok.isEmpty { pfState.pfToken = tok; break }
                }
            }
        }

        // Flush states on utun when locking to blocks-only, releasing rules, or removing a group.
        if let st = liveTunnel, (opts.blocksOnly || removedAnyGroup || !needPF) {
            _ = ctx.runner.run("/sbin/pfctl", arguments: ["-i", st.interfaceName, "-F", "states"])
        }

        pfState.routedGroups = opts.groups
        try ctx.store.savePFState(pfState, for: opts.user)

        let modeStr: String
        if opts.blocksOnly {
            modeStr = "blocks-only"
        } else if !needPF {
            modeStr = "direct"
        } else {
            modeStr = "full"
        }
        return EngineRouteResponse(mode: modeStr, count: opts.groups.count, localNetwork: localNetwork, inbound: inboundActive)
    }
}
