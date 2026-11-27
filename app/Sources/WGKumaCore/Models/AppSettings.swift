import Foundation

public enum RoutingMode: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case perApp = "per-app"
    case global = "global"
}

public enum DNSMode: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case split = "split"
    case strict = "strict"
}

public enum ManualDisconnectPolicy: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case releaseDirect = "release-direct"
    case keepKillSwitch = "keep-kill-switch"
}

public enum AppLanguage: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case system = "system"
    case zhHant = "zh-Hant"
    case en = "en"
}

public struct AppSettings: Codable, Equatable, Sendable {
    public var selectedProfileId: String?
    public var routingMode: RoutingMode
    public var dnsMode: DNSMode
    public var allowLocalNetwork: Bool
    public var allowInboundTunnel: Bool
    public var tunnelSubnets: [String]
    public var splitDNSDomains: [String]
    public var bypassDNSDomains: [String]
    public var ddnsCheckIntervalSeconds: Int
    public var manualDisconnectPolicy: ManualDisconnectPolicy
    public var autoRelaunchRunningApps: Bool
    public var launchAtLogin: Bool
    public var preventLidSleepOnAC: Bool
    public var language: AppLanguage
    public var autoTunnel: AutoTunnelConfig
    public var appRules: [AppRule]

    public init(
        selectedProfileId: String? = nil,
        routingMode: RoutingMode = .perApp,
        dnsMode: DNSMode = .split,
        allowLocalNetwork: Bool = true,
        allowInboundTunnel: Bool = true,
        tunnelSubnets: [String] = [],
        splitDNSDomains: [String] = [],
        bypassDNSDomains: [String] = [],
        ddnsCheckIntervalSeconds: Int = 60,
        manualDisconnectPolicy: ManualDisconnectPolicy = .releaseDirect,
        autoRelaunchRunningApps: Bool = false,
        launchAtLogin: Bool = false,
        preventLidSleepOnAC: Bool = false,
        language: AppLanguage = .system,
        autoTunnel: AutoTunnelConfig = AutoTunnelConfig(),
        appRules: [AppRule] = []
    ) {
        self.selectedProfileId = selectedProfileId
        self.routingMode = routingMode
        self.dnsMode = dnsMode
        self.allowLocalNetwork = allowLocalNetwork
        self.allowInboundTunnel = allowInboundTunnel
        self.tunnelSubnets = tunnelSubnets
        self.splitDNSDomains = splitDNSDomains
        self.bypassDNSDomains = bypassDNSDomains
        self.ddnsCheckIntervalSeconds = ddnsCheckIntervalSeconds
        self.manualDisconnectPolicy = manualDisconnectPolicy
        self.autoRelaunchRunningApps = autoRelaunchRunningApps
        self.launchAtLogin = launchAtLogin
        self.preventLidSleepOnAC = preventLidSleepOnAC
        self.language = language
        self.autoTunnel = autoTunnel
        self.appRules = appRules
    }

    // Backwards-compatible decoding so upgrading WG-Kuma preserves existing user settings.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.selectedProfileId = try c.decodeIfPresent(String.self, forKey: .selectedProfileId)
        self.routingMode = try c.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .perApp
        self.dnsMode = try c.decodeIfPresent(DNSMode.self, forKey: .dnsMode) ?? .split
        self.allowLocalNetwork = try c.decodeIfPresent(Bool.self, forKey: .allowLocalNetwork) ?? true
        self.allowInboundTunnel = try c.decodeIfPresent(Bool.self, forKey: .allowInboundTunnel) ?? true
        self.tunnelSubnets = try c.decodeIfPresent([String].self, forKey: .tunnelSubnets) ?? []
        self.splitDNSDomains = try c.decodeIfPresent([String].self, forKey: .splitDNSDomains) ?? []
        self.bypassDNSDomains = try c.decodeIfPresent([String].self, forKey: .bypassDNSDomains) ?? []
        self.ddnsCheckIntervalSeconds = try c.decodeIfPresent(Int.self, forKey: .ddnsCheckIntervalSeconds) ?? 60
        self.manualDisconnectPolicy = try c.decodeIfPresent(ManualDisconnectPolicy.self, forKey: .manualDisconnectPolicy) ?? .releaseDirect
        self.autoRelaunchRunningApps = try c.decodeIfPresent(Bool.self, forKey: .autoRelaunchRunningApps) ?? false
        self.launchAtLogin = try c.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? false
        self.preventLidSleepOnAC = try c.decodeIfPresent(Bool.self, forKey: .preventLidSleepOnAC) ?? false
        self.language = try c.decodeIfPresent(AppLanguage.self, forKey: .language) ?? .system
        self.autoTunnel = try c.decodeIfPresent(AutoTunnelConfig.self, forKey: .autoTunnel) ?? AutoTunnelConfig()
        self.appRules = try c.decodeIfPresent([AppRule].self, forKey: .appRules) ?? []
    }
}
