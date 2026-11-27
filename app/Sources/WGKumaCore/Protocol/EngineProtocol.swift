import Foundation

// MARK: - Structured Engine v7 Error Contract

public enum EngineErrorTag: String, Codable, Equatable, Hashable, Sendable {
    case usage = "USAGE"
    case badArgument = "BADARG"
    case permissionDenied = "EPERM"
    case badUser = "BADUSER"
    case missingBinary = "MISSING_BIN"
    case badVersion = "BADVERSION"
    case badProfile = "BADPROFILE"
    case noProfile = "NOPROFILE"
    case badConfig = "BADCONFIG"
    case unsafeDirectory = "UNSAFE_DIR"
    case unsafeLock = "UNSAFE_LOCK"
    case fileOperationFailed = "FS_FAIL"
    case busy = "BUSY"
    case dnsFailed = "DNSFAIL"
    case conflictVPN = "CONFLICTVPN"
    case noHandshake = "NOHANDSHAKE"
    case staleTunnel = "STALE_TUNNEL"
    case wireguardSetupFailed = "WG_SETUP_FAIL"
    case stopFailed = "STOP_FAIL"
    case routeFailed = "ROUTE_ERROR"
    case badGroup = "BADGROUP"
    case gidCollision = "GID_COLLISION"
    case gidFull = "GID_FULL"
    case groupOperationFailed = "GROUP_FAIL"
    case badBundle = "BAD_BUNDLE"
    case notExecutable = "NOT_EXEC"
    case spawnFailed = "SPAWN_ERROR"
    case badPID = "BADPID"
    case pmsetFailed = "PMSET_FAIL"
    case visudoFailed = "VISUDO_FAIL"
    case installFailed = "INSTALL_FAIL"
    case internalError = "ENGINE_ERROR"
}

public struct EngineErrorPayload: Codable, Equatable, Error, LocalizedError, Sendable {
    public var code: Int32
    public var tag: EngineErrorTag
    public var message: String

    public init(code: Int32 = 1, tag: EngineErrorTag = .internalError, message: String) {
        self.code = code
        self.tag = tag
        self.message = message
    }

    public var errorDescription: String? {
        "\(tag.rawValue): \(message)"
    }
}

// MARK: - Strongly-Typed JSON IPC Request DTOs (Engine v7)

public struct EngineUpRequest: Codable, Equatable, Sendable {
    public var profileId: String
    public var mode: RoutingMode
    public var dnsMode: DNSMode
    public var extraSplitDomains: [String]
    public var extraBypassDomains: [String]
    public var extraTunnelSubnets: [String]

    public init(
        profileId: String,
        mode: RoutingMode = .perApp,
        dnsMode: DNSMode = .split,
        extraSplitDomains: [String] = [],
        extraBypassDomains: [String] = [],
        extraTunnelSubnets: [String] = []
    ) {
        self.profileId = profileId
        self.mode = mode
        self.dnsMode = dnsMode
        self.extraSplitDomains = extraSplitDomains
        self.extraBypassDomains = extraBypassDomains
        self.extraTunnelSubnets = extraTunnelSubnets
    }
}

public struct EngineSetModeRequest: Codable, Equatable, Sendable {
    public var mode: RoutingMode?
    public var dnsMode: DNSMode?
    public var splitDomains: [String]?
    public var bypassDomains: [String]?
    public var tunnelSubnets: [String]?

    public init(
        mode: RoutingMode? = nil,
        dnsMode: DNSMode? = nil,
        splitDomains: [String]? = nil,
        bypassDomains: [String]? = nil,
        tunnelSubnets: [String]? = nil
    ) {
        self.mode = mode
        self.dnsMode = dnsMode
        self.splitDomains = splitDomains
        self.bypassDomains = bypassDomains
        self.tunnelSubnets = tunnelSubnets
    }
}

public struct EngineRouteRequest: Codable, Equatable, Sendable {
    public var blocksOnly: Bool
    public var localNetwork: Bool
    public var tunnelInbound: Bool
    public var groups: [String]

    public init(
        blocksOnly: Bool = false,
        localNetwork: Bool = false,
        tunnelInbound: Bool = false,
        groups: [String] = []
    ) {
        self.blocksOnly = blocksOnly
        self.localNetwork = localNetwork
        self.tunnelInbound = tunnelInbound
        self.groups = groups
    }
}

public struct EngineGroupRequest: Codable, Equatable, Sendable {
    public var groupName: String

    public init(groupName: String) {
        self.groupName = groupName
    }
}

public struct EngineLaunchRequest: Codable, Equatable, Sendable {
    public var groupName: String
    public var targetPath: String
    public var extraArgs: [String]

    public init(groupName: String, targetPath: String, extraArgs: [String] = []) {
        self.groupName = groupName
        self.targetPath = targetPath
        self.extraArgs = extraArgs
    }
}

public struct EngineSleepRequest: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Equatable, Sendable {
        case status
        case enable
        case disable
    }

    public var action: Action
    public var appPID: Int32?
    public var sleepIfClosed: Bool
    public var force: Bool

    public init(
        action: Action,
        appPID: Int32? = nil,
        sleepIfClosed: Bool = false,
        force: Bool = false
    ) {
        self.action = action
        self.appPID = appPID
        self.sleepIfClosed = sleepIfClosed
        self.force = force
    }
}

// MARK: - Strongly-Typed JSON IPC Response DTOs

public struct EngineVersionResponse: Codable, Equatable, Sendable {
    public var version: Int

    public init(version: Int = EngineConstants.engineVersion) {
        self.version = version
    }
}

public struct EngineUpResponse: Codable, Equatable, Sendable {
    public enum Status: String, Codable, Sendable {
        case connected
        case alreadyUp = "already_up"
    }

    public var status: Status
    public var interfaceName: String
    public var clientIP: String
    public var endpointHost: String
    public var endpointIP: String
    public var mode: RoutingMode
    public var dnsMode: DNSMode
    public var physInterface: String

    public init(
        status: Status,
        interfaceName: String,
        clientIP: String,
        endpointHost: String,
        endpointIP: String,
        mode: RoutingMode,
        dnsMode: DNSMode,
        physInterface: String
    ) {
        self.status = status
        self.interfaceName = interfaceName
        self.clientIP = clientIP
        self.endpointHost = endpointHost
        self.endpointIP = endpointIP
        self.mode = mode
        self.dnsMode = dnsMode
        self.physInterface = physInterface
    }
}

public struct EngineDownResponse: Codable, Equatable, Sendable {
    public var status: String

    public init(status: String = "disconnected") {
        self.status = status
    }
}

public struct EngineStatusResponse: Codable, Equatable, Sendable {
    public var tunnelUp: Bool
    public var interfaceName: String
    public var profileId: String
    public var routingMode: RoutingMode
    public var dnsMode: DNSMode
    public var endpointHost: String
    public var endpointIP: String
    public var latestHandshakeEpoch: Int64
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var pfEnabled: Bool
    public var anchorGroups: [String]

    public init(
        tunnelUp: Bool = false,
        interfaceName: String = "none",
        profileId: String = "none",
        routingMode: RoutingMode = .perApp,
        dnsMode: DNSMode = .split,
        endpointHost: String = "none",
        endpointIP: String = "none",
        latestHandshakeEpoch: Int64 = 0,
        rxBytes: UInt64 = 0,
        txBytes: UInt64 = 0,
        pfEnabled: Bool = false,
        anchorGroups: [String] = []
    ) {
        self.tunnelUp = tunnelUp
        self.interfaceName = interfaceName
        self.profileId = profileId
        self.routingMode = routingMode
        self.dnsMode = dnsMode
        self.endpointHost = endpointHost
        self.endpointIP = endpointIP
        self.latestHandshakeEpoch = latestHandshakeEpoch
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.pfEnabled = pfEnabled
        self.anchorGroups = anchorGroups
    }

    public func toLiveTunnelMetrics() -> LiveTunnelMetrics {
        LiveTunnelMetrics(
            tunnelUp: tunnelUp,
            interfaceName: interfaceName,
            profileId: profileId,
            routingMode: routingMode,
            dnsMode: dnsMode,
            endpointHost: endpointHost,
            endpointIP: endpointIP,
            latestHandshake: latestHandshakeEpoch > 0 ? Date(timeIntervalSince1970: TimeInterval(latestHandshakeEpoch)) : nil,
            rxBytes: rxBytes,
            txBytes: txBytes,
            pfEnabled: pfEnabled,
            anchorGroups: anchorGroups
        )
    }
}

public struct EngineDDNSResponse: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case updated
        case unchanged
        case notRunning = "not_running"
    }

    public var kind: Kind
    public var host: String
    public var ip: String
    public var oldIP: String?
    public var newIP: String?
    public var ttl: UInt32
    public var server: String
    public var handshakeEpoch: Int64

    public init(
        kind: Kind,
        host: String = "",
        ip: String = "",
        oldIP: String? = nil,
        newIP: String? = nil,
        ttl: UInt32 = 0,
        server: String = "",
        handshakeEpoch: Int64 = 0
    ) {
        self.kind = kind
        self.host = host
        self.ip = ip
        self.oldIP = oldIP
        self.newIP = newIP
        self.ttl = ttl
        self.server = server
        self.handshakeEpoch = handshakeEpoch
    }
}

public struct EngineModeResponse: Codable, Equatable, Sendable {
    public var status: String
    public var mode: RoutingMode
    public var dnsMode: DNSMode

    public init(status: String, mode: RoutingMode, dnsMode: DNSMode) {
        self.status = status
        self.mode = mode
        self.dnsMode = dnsMode
    }
}

public struct EngineRouteResponse: Codable, Equatable, Sendable {
    public var mode: String
    public var count: Int
    public var localNetwork: Bool
    public var inbound: Bool

    public init(mode: String, count: Int, localNetwork: Bool, inbound: Bool) {
        self.mode = mode
        self.count = count
        self.localNetwork = localNetwork
        self.inbound = inbound
    }
}

public struct EngineGroupResponse: Codable, Equatable, Sendable {
    public var groupName: String
    public var gid: Int

    public init(groupName: String, gid: Int) {
        self.groupName = groupName
        self.gid = gid
    }
}

public struct EngineLaunchResponse: Codable, Equatable, Sendable {
    public var pid: Int32
    public var binaryPath: String

    public init(pid: Int32, binaryPath: String) {
        self.pid = pid
        self.binaryPath = binaryPath
    }
}

public struct EngineSleepResponse: Codable, Equatable, Sendable {
    public var action: String
    public var sleepDisabled: Bool
    public var managed: Bool
    public var powerSource: PowerSource
    public var lidClosed: Bool
    public var watchdogRunning: Bool

    public init(
        action: String,
        sleepDisabled: Bool,
        managed: Bool,
        powerSource: PowerSource,
        lidClosed: Bool,
        watchdogRunning: Bool
    ) {
        self.action = action
        self.sleepDisabled = sleepDisabled
        self.managed = managed
        self.powerSource = powerSource
        self.lidClosed = lidClosed
        self.watchdogRunning = watchdogRunning
    }

    public func toSleepPolicyStatus() -> SleepPolicyStatus {
        SleepPolicyStatus(
            sleepDisabled: sleepDisabled,
            managed: managed,
            powerSource: powerSource,
            lidClosed: lidClosed,
            watchdogRunning: watchdogRunning
        )
    }
}

public struct EngineInstallResponse: Codable, Equatable, Sendable {
    public var status: String
    public var version: Int
    public var user: String

    public init(status: String = "installed", version: Int, user: String) {
        self.status = status
        self.version = version
        self.user = user
    }
}

public struct EngineUninstallResponse: Codable, Equatable, Sendable {
    public var status: String
    public var removedGroups: [String]

    public init(status: String = "uninstalled", removedGroups: [String] = []) {
        self.status = status
        self.removedGroups = removedGroups
    }
}

// MARK: - Single-Line JSON Codec

public enum EngineJSONCodec {
    public static func encodeLine<T: Encodable>(_ value: T) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(value)
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    public static func decode<T: Decodable>(_ type: T.Type, from raw: String) throws -> T {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = trimmed.data(using: .utf8) else {
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "Non-UTF8 engine JSON"))
        }
        return try JSONDecoder().decode(type, from: data)
    }
}
