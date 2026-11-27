import Foundation

public enum TunnelState: Equatable, Sendable {
    case disconnected
    case connecting
    case connected
    case disconnecting
    case pausedTrustedWiFi(ssid: String)
    case killSwitchActive(reason: String)
    case error(String)

    public var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }

    public var isTransitioning: Bool {
        switch self {
        case .connecting, .disconnecting: return true
        default: return false
        }
    }
}

public struct LiveTunnelMetrics: Equatable, Sendable {
    public var tunnelUp: Bool
    public var interfaceName: String
    public var profileId: String
    public var routingMode: RoutingMode
    public var dnsMode: DNSMode
    public var endpointHost: String
    public var endpointIP: String
    public var latestHandshake: Date?
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var pfEnabled: Bool
    public var anchorGroups: [String]
    public var lastDDNSCheck: Date?
    public var lastDDNSMessage: String?

    public init(
        tunnelUp: Bool = false,
        interfaceName: String = "none",
        profileId: String = "none",
        routingMode: RoutingMode = .perApp,
        dnsMode: DNSMode = .split,
        endpointHost: String = "none",
        endpointIP: String = "none",
        latestHandshake: Date? = nil,
        rxBytes: UInt64 = 0,
        txBytes: UInt64 = 0,
        pfEnabled: Bool = false,
        anchorGroups: [String] = [],
        lastDDNSCheck: Date? = nil,
        lastDDNSMessage: String? = nil
    ) {
        self.tunnelUp = tunnelUp
        self.interfaceName = interfaceName
        self.profileId = profileId
        self.routingMode = routingMode
        self.dnsMode = dnsMode
        self.endpointHost = endpointHost
        self.endpointIP = endpointIP
        self.latestHandshake = latestHandshake
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.pfEnabled = pfEnabled
        self.anchorGroups = anchorGroups
        self.lastDDNSCheck = lastDDNSCheck
        self.lastDDNSMessage = lastDDNSMessage
    }

    public static func formatBytes(_ bytes: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(bytes)
        var idx = 0
        while value >= 1024 && idx < units.count - 1 {
            value /= 1024
            idx += 1
        }
        return idx == 0 ? "\(bytes) B" : String(format: "%.2f %@", value, units[idx])
    }
}

public enum LogCategory: String, Codable, CaseIterable, Sendable {
    case tunnel = "TUNNEL"
    case ddns = "DDNS"
    case autoTunnel = "AUTO"
    case pf = "PF"
    case power = "POWER"
    case app = "APP"
}

public enum LogLevel: String, Codable, CaseIterable, Sendable {
    case info = "INFO"
    case warning = "WARN"
    case error = "ERROR"
}

public struct LogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let category: LogCategory
    public let level: LogLevel
    public let message: String

    public init(id: UUID = UUID(), timestamp: Date = Date(), category: LogCategory, level: LogLevel = .info, message: String) {
        self.id = id
        self.timestamp = timestamp
        self.category = category
        self.level = level
        self.message = message
    }
}
