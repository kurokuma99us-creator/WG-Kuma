import Foundation

public enum AutoTunnelDecision: Equatable, Sendable {
    case connect(profileId: String, reason: String)
    case disconnectDirect(reason: String, trustedSSID: String?)
    case keepCurrent(reason: String)
}

/// SSID-based Auto-Tunnel decision engine with Trusted Wi-Fi matching,
/// Ethernet toggle, and Manual Override protection until the network changes.
public struct AutoTunnelStateMachine: Equatable, Sendable {
    public private(set) var manualOverrideSignature: String?

    public init(manualOverrideSignature: String? = nil) {
        self.manualOverrideSignature = manualOverrideSignature
    }

    public var isManualOverrideActive: Bool {
        manualOverrideSignature != nil
    }

    /// Called when the user manually clicks Connect or Disconnect while Auto-Tunnel is enabled.
    public mutating func recordManualOverride(for environment: NetworkEnvironment) {
        manualOverrideSignature = environment.signature
    }

    public mutating func clearManualOverride() {
        manualOverrideSignature = nil
    }

    public mutating func evaluate(
        environment: NetworkEnvironment,
        config: AutoTunnelConfig,
        fallbackProfileId: String?,
        isCurrentlyConnected: Bool
    ) -> AutoTunnelDecision {
        guard config.enabled else {
            manualOverrideSignature = nil
            return .keepCurrent(reason: "auto-tunnel-disabled")
        }

        // Respect manual override while staying on the exact same network signature.
        if let overrideSig = manualOverrideSignature {
            if overrideSig == environment.signature {
                return .keepCurrent(reason: "manual-override-active")
            }
            // The network actually changed — resume automated decisions.
            manualOverrideSignature = nil
        }

        let targetProfile = config.defaultProfileId ?? fallbackProfileId

        switch environment.kind {
        case .offline:
            return .keepCurrent(reason: "offline")

        case .wifi(let ssid):
            if let ssid, !ssid.isEmpty,
               GlobMatcher.matchesAny(ssid, patterns: config.trustedSSIDs, caseInsensitive: config.caseInsensitiveMatching) {
                if isCurrentlyConnected {
                    return .disconnectDirect(reason: "trusted-wifi:\(ssid)", trustedSSID: ssid)
                }
                return .keepCurrent(reason: "already-disconnected-trusted-wifi:\(ssid)")
            }
            // Untrusted Wi-Fi (or redacted SSID when user has not granted Location Services)
            guard let profileId = targetProfile else {
                return .keepCurrent(reason: "no-profile-selected")
            }
            if !isCurrentlyConnected {
                let label = ssid ?? "unknown-wifi"
                return .connect(profileId: profileId, reason: "untrusted-wifi:\(label)")
            }
            return .keepCurrent(reason: "already-connected-wifi")

        case .ethernet:
            if config.connectOnEthernet {
                guard let profileId = targetProfile else {
                    return .keepCurrent(reason: "no-profile-selected")
                }
                if !isCurrentlyConnected {
                    return .connect(profileId: profileId, reason: "ethernet-auto-connect")
                }
                return .keepCurrent(reason: "already-connected-ethernet")
            } else {
                if isCurrentlyConnected {
                    return .disconnectDirect(reason: "ethernet-trusted", trustedSSID: nil)
                }
                return .keepCurrent(reason: "already-disconnected-ethernet")
            }

        case .other:
            guard let profileId = targetProfile else {
                return .keepCurrent(reason: "no-profile-selected")
            }
            if !isCurrentlyConnected {
                return .connect(profileId: profileId, reason: "other-network-auto-connect")
            }
            return .keepCurrent(reason: "already-connected-other")
        }
    }
}
