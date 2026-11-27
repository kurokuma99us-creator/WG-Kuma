import Foundation
import WGKumaCore

/// Owns SSID-based Auto-Tunnel state machine transitions and manual override tracking.
@MainActor
final class AutoTunnelCoordinator {
    private(set) var stateMachine = AutoTunnelStateMachine()

    var isManualOverrideActive: Bool {
        stateMachine.isManualOverrideActive
    }

    func recordManualOverride(for environment: NetworkEnvironment) {
        stateMachine.recordManualOverride(for: environment)
    }

    func clearManualOverride() {
        stateMachine.clearManualOverride()
    }

    func evaluate(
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

    func isTrustedWiFi(_ ssid: String?, config: AutoTunnelConfig) -> Bool {
        guard config.enabled, let ssid, !ssid.isEmpty else { return false }
        return GlobMatcher.matchesAny(ssid, patterns: config.trustedSSIDs, caseInsensitive: config.caseInsensitiveMatching)
    }
}
