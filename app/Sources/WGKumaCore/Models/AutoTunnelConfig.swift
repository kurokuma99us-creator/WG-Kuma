import Foundation

public struct AutoTunnelConfig: Codable, Equatable, Hashable, Sendable {
    public var enabled: Bool
    public var defaultProfileId: String?
    public var trustedSSIDs: [String]
    public var caseInsensitiveMatching: Bool
    public var connectOnEthernet: Bool
    public var debounceSeconds: Double

    public init(
        enabled: Bool = false,
        defaultProfileId: String? = nil,
        trustedSSIDs: [String] = [],
        caseInsensitiveMatching: Bool = true,
        connectOnEthernet: Bool = true,
        debounceSeconds: Double = 2.5
    ) {
        self.enabled = enabled
        self.defaultProfileId = defaultProfileId
        self.trustedSSIDs = trustedSSIDs
        self.caseInsensitiveMatching = caseInsensitiveMatching
        self.connectOnEthernet = connectOnEthernet
        self.debounceSeconds = debounceSeconds
    }
}

public enum NetworkKind: Equatable, Hashable, Sendable {
    case wifi(ssid: String?)
    case ethernet
    case other
    case offline
}

public struct NetworkEnvironment: Equatable, Hashable, Sendable {
    public var kind: NetworkKind
    public var interfaceName: String?

    public init(kind: NetworkKind, interfaceName: String? = nil) {
        self.kind = kind
        self.interfaceName = interfaceName
    }

    public var currentSSID: String? {
        if case let .wifi(ssid) = kind {
            return ssid
        }
        return nil
    }

    /// Stable signature used for network-scoped manual override tracking.
    public var signature: String {
        switch kind {
        case .wifi(let ssid):
            return "wifi:\(ssid ?? "<redacted>"):\(interfaceName ?? "")"
        case .ethernet:
            return "ethernet:\(interfaceName ?? "")"
        case .other:
            return "other:\(interfaceName ?? "")"
        case .offline:
            return "offline"
        }
    }
}
