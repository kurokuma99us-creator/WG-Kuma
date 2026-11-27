import Foundation
import WGKumaCore

public enum HealthPollReaction: Equatable, Sendable {
    case none
    case tunnelDroppedUnexpectedly
    case checkStaleHandshakeDDNS
    case healPFDrift
}

/// Evaluates periodic health poll snapshots (unexpected tunnel drop -> Kill Switch,
/// stale WireGuard handshake -> DDNS check, PF anchor drift -> self-healing).
@MainActor
public final class HealthAndWakeCoordinator {
    private let lifecycle: TunnelLifecycleCoordinator
    public var reconnectDelayNanoseconds: UInt64

    public init(
        lifecycle: TunnelLifecycleCoordinator,
        reconnectDelayNanoseconds: UInt64 = 2_000_000_000
    ) {
        self.lifecycle = lifecycle
        self.reconnectDelayNanoseconds = reconnectDelayNanoseconds
    }

    public func evaluatePollSnapshot(
        wasConnected: Bool,
        liveStatus: LiveTunnelMetrics,
        settings: AppSettings,
        enabledRules: [AppRule],
        now: Date = Date()
    ) -> [HealthPollReaction] {
        if wasConnected && !liveStatus.tunnelUp {
            return [.tunnelDroppedUnexpectedly]
        }
        guard liveStatus.tunnelUp && wasConnected else {
            return []
        }

        var reactions: [HealthPollReaction] = []
        if lifecycle.shouldTriggerStaleHandshakeCheck(latestHandshake: liveStatus.latestHandshake, now: now) {
            reactions.append(.checkStaleHandshakeDDNS)
        }

        let needsPF = !enabledRules.isEmpty || settings.allowInboundTunnel
        if settings.routingMode == .perApp && needsPF &&
            (!liveStatus.pfEnabled || (!enabledRules.isEmpty && liveStatus.anchorGroups.isEmpty)) {
            reactions.append(.healPFDrift)
        }
        return reactions
    }

    public func enforceKillSwitch(
        settings: AppSettings,
        enabledRules: [AppRule],
        log: (LogCategory, LogLevel, String) -> Void
    ) async {
        lifecycle.stopDDNSMonitor()
        if settings.routingMode == .perApp && !enabledRules.isEmpty {
            try? await lifecycle.applyPFRules(
                settings: settings,
                enabledGroups: enabledRules.map(\.groupName),
                blocksOnly: true,
                log: log
            )
        }
    }

    public func waitBeforeAutoReconnect() async {
        if reconnectDelayNanoseconds > 0 {
            try? await Task.sleep(nanoseconds: reconnectDelayNanoseconds)
        }
    }
}
