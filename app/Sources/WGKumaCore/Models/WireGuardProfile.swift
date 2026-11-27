import Foundation

public struct ParsedWireGuardConfig: Equatable, Hashable, Codable, Sendable {
    public var privateKey: String
    public var clientIPv4: String
    public var addresses: [String]
    public var dnsServers: [String]
    public var searchDomains: [String]
    public var mtu: Int
    public var publicKey: String
    public var presharedKey: String?
    public var endpointHost: String
    public var endpointPort: Int
    public var allowedIPs: [String]
    public var persistentKeepalive: Int

    public var endpointDisplay: String {
        if endpointHost.contains(":") {
            return "[\(endpointHost)]:\(endpointPort)"
        }
        return "\(endpointHost):\(endpointPort)"
    }

    public var isDomainEndpoint: Bool {
        !WireGuardConfigParser.isValidIPv4(endpointHost) && !endpointHost.contains(":")
    }

    public init(
        privateKey: String,
        clientIPv4: String,
        addresses: [String],
        dnsServers: [String],
        searchDomains: [String],
        mtu: Int,
        publicKey: String,
        presharedKey: String?,
        endpointHost: String,
        endpointPort: Int,
        allowedIPs: [String],
        persistentKeepalive: Int
    ) {
        self.privateKey = privateKey
        self.clientIPv4 = clientIPv4
        self.addresses = addresses
        self.dnsServers = dnsServers
        self.searchDomains = searchDomains
        self.mtu = mtu
        self.publicKey = publicKey
        self.presharedKey = presharedKey
        self.endpointHost = endpointHost
        self.endpointPort = endpointPort
        self.allowedIPs = allowedIPs
        self.persistentKeepalive = persistentKeepalive
    }
}

public struct WireGuardProfile: Identifiable, Equatable, Hashable, Codable, Sendable {
    public var id: String
    public var name: String
    public var rawConfig: String
    public var parsed: ParsedWireGuardConfig
    public var updatedAt: Date

    public init(id: String, name: String, rawConfig: String, parsed: ParsedWireGuardConfig, updatedAt: Date = Date()) {
        self.id = id
        self.name = name
        self.rawConfig = rawConfig
        self.parsed = parsed
        self.updatedAt = updatedAt
    }
}
