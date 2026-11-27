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
}
