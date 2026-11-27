import Foundation
import WGKumaCore

/// Single atomic runtime state for an active WG-Kuma tunnel (replaces 31 legacy flat files).
public struct TunnelRuntimeState: Codable, Equatable, Sendable {
    public var interfaceName: String
    public var pid: Int32
    public var clientIP: String
    public var clientCIDR: String
    public var profileId: String
    public var mode: RoutingMode
    public var dnsMode: DNSMode
    public var endpointHost: String
    public var endpointPort: Int
    public var endpointIP: String
    public var peerPublicKey: String
    public var mtu: Int
    public var keepalive: Int
    public var dnsIPs: [String]
    public var allowedIPs: [String]
    public var extraTunnelSubnets: [String]
    public var splitDomains: [String]
    public var bypassDomains: [String]
    public var physInterface: String
    public var physGateway: String
    public var physService: String
    public var physDNS: [String]

    // Managed OS resources tracked for deterministic cleanup
    public var appliedDNSRoutes: [String]
    public var appliedSubnetRoutes: [String]
    public var globalRoutesApplied: Bool
    public var globalEndpointRoute: String?
    public var appliedResolvers: [String]
    public var dnsdPID: Int32?
    public var dnsAliasSet: Bool
    public var origDNSService: String?
    public var origDNSServers: [String]?

    public init(
        interfaceName: String,
        pid: Int32,
        clientIP: String,
        clientCIDR: String,
        profileId: String,
        mode: RoutingMode,
        dnsMode: DNSMode,
        endpointHost: String,
        endpointPort: Int,
        endpointIP: String,
        peerPublicKey: String,
        mtu: Int,
        keepalive: Int,
        dnsIPs: [String],
        allowedIPs: [String],
        extraTunnelSubnets: [String],
        splitDomains: [String],
        bypassDomains: [String],
        physInterface: String,
        physGateway: String,
        physService: String,
        physDNS: [String],
        appliedDNSRoutes: [String] = [],
        appliedSubnetRoutes: [String] = [],
        globalRoutesApplied: Bool = false,
        globalEndpointRoute: String? = nil,
        appliedResolvers: [String] = [],
        dnsdPID: Int32? = nil,
        dnsAliasSet: Bool = false,
        origDNSService: String? = nil,
        origDNSServers: [String]? = nil
    ) {
        self.interfaceName = interfaceName
        self.pid = pid
        self.clientIP = clientIP
        self.clientCIDR = clientCIDR
        self.profileId = profileId
        self.mode = mode
        self.dnsMode = dnsMode
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
        self.endpointIP = endpointIP
        self.peerPublicKey = peerPublicKey
        self.mtu = mtu
        self.keepalive = keepalive
        self.dnsIPs = dnsIPs
        self.allowedIPs = allowedIPs
        self.extraTunnelSubnets = extraTunnelSubnets
        self.splitDomains = splitDomains
        self.bypassDomains = bypassDomains
        self.physInterface = physInterface
        self.physGateway = physGateway
        self.physService = physService
        self.physDNS = physDNS
        self.appliedDNSRoutes = appliedDNSRoutes
        self.appliedSubnetRoutes = appliedSubnetRoutes
        self.globalRoutesApplied = globalRoutesApplied
        self.globalEndpointRoute = globalEndpointRoute
        self.appliedResolvers = appliedResolvers
        self.dnsdPID = dnsdPID
        self.dnsAliasSet = dnsAliasSet
        self.origDNSService = origDNSService
        self.origDNSServers = origDNSServers
    }
}

public struct PFRuntimeState: Codable, Equatable, Sendable {
    public var routedGroups: [String]
    public var pfToken: String?

    public init(routedGroups: [String] = [], pfToken: String? = nil) {
        self.routedGroups = routedGroups
        self.pfToken = pfToken
    }
}

public struct SleepRuntimeState: Codable, Equatable, Sendable {
    public var appPID: Int32
    public var watchdogPID: Int32

    public init(appPID: Int32, watchdogPID: Int32) {
        self.appPID = appPID
        self.watchdogPID = watchdogPID
    }
}

/// Strongly-typed JSON schema matching `engine/dnsd/proxy.go` `ProxyConfig`.
public struct DNSDProxyConfig: Codable, Equatable, Sendable {
    public var listenAddr: String
    public var tunnelInterface: String
    public var tunnelIP: String
    public var tunnelDNS: [String]
    public var physInterface: String
    public var physDNS: [String]
    public var bypassDomains: [String]
    public var timeoutMs: Int

    enum CodingKeys: String, CodingKey {
        case listenAddr = "listen_addr"
        case tunnelInterface = "tunnel_interface"
        case tunnelIP = "tunnel_ip"
        case tunnelDNS = "tunnel_dns"
        case physInterface = "phys_interface"
        case physDNS = "phys_dns"
        case bypassDomains = "bypass_domains"
        case timeoutMs = "timeout_ms"
    }

    public init(
        listenAddr: String = "\(EngineConstants.dnsAlias):53",
        tunnelInterface: String,
        tunnelIP: String,
        tunnelDNS: [String],
        physInterface: String,
        physDNS: [String],
        bypassDomains: [String],
        timeoutMs: Int = 3500
    ) {
        self.listenAddr = listenAddr
        self.tunnelInterface = tunnelInterface
        self.tunnelIP = tunnelIP
        self.tunnelDNS = tunnelDNS
        self.physInterface = physInterface
        self.physDNS = physDNS
        self.bypassDomains = bypassDomains
        self.timeoutMs = timeoutMs
    }
}

public struct EngineStateStore: Sendable {
    public let paths: EnginePaths
    public let fs: RootFileSystem

    public init(paths: EnginePaths, fs: RootFileSystem) {
        self.paths = paths
        self.fs = fs
    }

    public func loadTunnelState(for user: String) -> TunnelRuntimeState? {
        guard fs.safeRootDir(paths.userStateDir(user)),
              let data = fs.readPrivateFile(paths.userStateFile(user)) else {
            return nil
        }
        return try? JSONDecoder().decode(TunnelRuntimeState.self, from: data)
    }

    public func saveTunnelState(_ state: TunnelRuntimeState, for user: String) throws {
        try fs.ensureRootDir(paths.stateRoot)
        try fs.ensureRootDir(paths.userStateDir(user))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(state)
        try fs.atomicWrite(data, to: paths.userStateFile(user))
    }

    public func clearTunnelStateDir(for user: String) {
        let dir = paths.userStateDir(user)
        guard fs.safeRootDir(dir) else { return }
        if let entries = try? FileManager.default.contentsOfDirectory(atPath: dir) {
            for entry in entries {
                fs.removeIfNotSymlink("\(dir)/\(entry)")
            }
        }
        fs.removeEmptyDir(dir)
    }

    public func loadPFState(for user: String) -> PFRuntimeState {
        guard fs.safeRootDir(paths.pfStateDir(user)),
              let data = fs.readPrivateFile(paths.pfStateFile(user)),
              let decoded = try? JSONDecoder().decode(PFRuntimeState.self, from: data) else {
            return PFRuntimeState()
        }
        return decoded
    }

    public func savePFState(_ state: PFRuntimeState, for user: String) throws {
        try fs.ensureRootDir(paths.stateRoot)
        try fs.ensureRootDir(paths.pfStateDir(user))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(state)
        try fs.atomicWrite(data, to: paths.pfStateFile(user))
    }

    public func loadSleepState(for user: String) -> SleepRuntimeState? {
        guard fs.safeRootDir(paths.sleepStateDir(user)),
              let data = fs.readPrivateFile(paths.sleepStateFile(user)) else {
            return nil
        }
        return try? JSONDecoder().decode(SleepRuntimeState.self, from: data)
    }

    public func saveSleepState(_ state: SleepRuntimeState, for user: String) throws {
        try fs.ensureRootDir(paths.stateRoot)
        try fs.ensureRootDir(paths.sleepStateDir(user))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(state)
        try fs.atomicWrite(data, to: paths.sleepStateFile(user))
    }

    public func clearSleepStateDir(for user: String) {
        let dir = paths.sleepStateDir(user)
        guard fs.safeRootDir(dir) else { return }
        fs.removeIfNotSymlink(paths.sleepStateFile(user))
        fs.removeEmptyDir(dir)
    }

    public func writeDNSDConfig(_ config: DNSDProxyConfig, for user: String) throws -> String {
        try fs.ensureRootDir(paths.stateRoot)
        try fs.ensureRootDir(paths.userStateDir(user))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(config)
        let path = paths.userDNSDConfigFile(user)
        try fs.atomicWrite(data, to: path)
        return path
    }
}
