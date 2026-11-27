import Foundation

public enum PowerSource: String, Codable, Equatable, Sendable {
    case ac
    case battery
    case unknown
}

public struct PowerSnapshot: Equatable, Sendable {
    public var source: PowerSource
    public var hasBattery: Bool
    public var batteryPercent: Int?
    public var isCharging: Bool

    public init(
        source: PowerSource = .unknown,
        hasBattery: Bool = false,
        batteryPercent: Int? = nil,
        isCharging: Bool = false
    ) {
        self.source = source
        self.hasBattery = hasBattery
        self.batteryPercent = batteryPercent
        self.isCharging = isCharging
    }
}

public struct SleepPolicyStatus: Equatable, Sendable {
    public var sleepDisabled: Bool
    public var managed: Bool
    public var powerSource: PowerSource
    public var lidClosed: Bool
    public var watchdogRunning: Bool

    public init(
        sleepDisabled: Bool = false,
        managed: Bool = false,
        powerSource: PowerSource = .unknown,
        lidClosed: Bool = false,
        watchdogRunning: Bool = false
    ) {
        self.sleepDisabled = sleepDisabled
        self.managed = managed
        self.powerSource = powerSource
        self.lidClosed = lidClosed
        self.watchdogRunning = watchdogRunning
    }

    public var isManagedAndActive: Bool {
        managed && sleepDisabled
    }
}

public enum LidSleepAction: Equatable, Sendable {
    case enable(reason: String)
    case disable(sleepIfLidClosed: Bool, reason: String)
    case noChange
}

/// Pure decision engine for AC-only MacBook lid-close sleep prevention.
public enum LidSleepPolicy {
    public static func evaluate(
        featureEnabled: Bool,
        powerSource: PowerSource,
        currentlyActive: Bool,
        previousPowerSource: PowerSource? = nil
    ) -> LidSleepAction {
        let shouldBeActive = featureEnabled && (powerSource == .ac)
        if shouldBeActive {
            return currentlyActive ? .noChange : .enable(reason: "ac-power-connected")
        }

        guard currentlyActive else {
            return .noChange
        }

        let lostAC = featureEnabled && powerSource == .battery && previousPowerSource == .ac
        let reason: String
        if !featureEnabled {
            reason = "toggle-disabled"
        } else if powerSource == .battery {
            reason = "switched-to-battery"
        } else {
            reason = "power-source-unknown"
        }
        return .disable(sleepIfLidClosed: lostAC, reason: reason)
    }

    /// Parses output lines emitted by `engine/sleep-policy.sh`:
    /// e.g. `SLEEP sleep_disabled=1 managed=1 power=ac lid_closed=0 watchdog=1`
    public static func parseStatusOutput(_ raw: String) -> SleepPolicyStatus {
        var kv: [String: String] = [:]
        for token in raw.split(whereSeparator: \.isWhitespace) {
            guard let eq = token.firstIndex(of: "=") else { continue }
            let k = String(token[..<eq])
            let v = String(token[token.index(after: eq)...])
            kv[k] = v
        }
        return SleepPolicyStatus(
            sleepDisabled: kv["sleep_disabled"] == "1",
            managed: kv["managed"] == "1",
            powerSource: PowerSource(rawValue: kv["power"] ?? "unknown") ?? .unknown,
            lidClosed: kv["lid_closed"] == "1",
            watchdogRunning: kv["watchdog"] == "1"
        )
    }
}
