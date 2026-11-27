import Foundation
import WGKumaCore

/// Owns SSID-based Auto-Tunnel state machine transitions and manual override tracking.
@MainActor
public final class AutoTunnelCoordinator {
    public private(set) var stateMachine = AutoTunnelStateMachine()

    public init() {}

    public var isManualOverrideActive: Bool {
        stateMachine.isManualOverrideActive
    }

    public func recordManualOverride(for environment: NetworkEnvironment) {
        stateMachine.recordManualOverride(for: environment)
    }

    public func clearManualOverride() {
        stateMachine.clearManualOverride()
    }

    public func evaluate(
        environment: NetworkEnvironment,
        config: AutoTunnelConfig,
        fallbackProfileId: String?,
        isCurrentlyConnected: Bool
    ) -> AutoTunnelDecision {
        stateMachine.evaluate(
            environment: environment,
            config: config,
            fallbackProfileId: fallbackProfileId,
            isCurrentlyConnected: isCurrentlyConnected
        )
    }

    public func isTrustedWiFi(_ ssid: String?, config: AutoTunnelConfig) -> Bool {
        guard config.enabled, let ssid, !ssid.isEmpty else { return false }
        return GlobMatcher.matchesAny(ssid, patterns: config.trustedSSIDs, caseInsensitive: config.caseInsensitiveMatching)
    }
}
