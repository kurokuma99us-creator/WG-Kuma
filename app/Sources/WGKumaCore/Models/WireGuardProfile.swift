import Foundation

public struct ParsedWireGuardConfig: Equatable, Hashable, Codable, Sendable {
    public var privateKey: String
    public var clientIPv4: String
    public var clientCIDR: String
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
        clientCIDR: String? = nil,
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
        self.clientCIDR = clientCIDR ?? "\(clientIPv4)/32"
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

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.privateKey = try c.decode(String.self, forKey: .privateKey)
        self.clientIPv4 = try c.decode(String.self, forKey: .clientIPv4)
        self.clientCIDR = try c.decodeIfPresent(String.self, forKey: .clientCIDR) ?? "\(self.clientIPv4)/32"
        self.addresses = try c.decode([String].self, forKey: .addresses)
        self.dnsServers = try c.decode([String].self, forKey: .dnsServers)
        self.searchDomains = try c.decode([String].self, forKey: .searchDomains)
        self.mtu = try c.decode(Int.self, forKey: .mtu)
        self.publicKey = try c.decode(String.self, forKey: .publicKey)
        self.presharedKey = try c.decodeIfPresent(String.self, forKey: .presharedKey)
        self.endpointHost = try c.decode(String.self, forKey: .endpointHost)
        self.endpointPort = try c.decode(Int.self, forKey: .endpointPort)
        self.allowedIPs = try c.decode([String].self, forKey: .allowedIPs)
        self.persistentKeepalive = try c.decode(Int.self, forKey: .persistentKeepalive)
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
