import Foundation
import WGKumaCore

/// Serializes AC-only MacBook lid-close sleep policy reconciliation against the privileged engine.
@MainActor
public final class SleepPolicyCoordinator {
    private let engine: EngineControlling

    public private(set) var isActive: Bool = false
    public private(set) var isUpdating: Bool = false
    private var needsAnotherPass: Bool = false
    private var pendingPreviousSource: PowerSource?

    public var onStateChanged: ((_ isActive: Bool, _ isUpdating: Bool) -> Void)?

    public init(engine: EngineControlling) {
        self.engine = engine
    }

    public func resetLocalState() {
        isActive = false
        isUpdating = false
        needsAnotherPass = false
        pendingPreviousSource = nil
        onStateChanged?(isActive, isUpdating)
    }

    public func syncStatus(
        featureEnabled: Bool,
        currentPowerSource: PowerSource,
        log: (LogCategory, LogLevel, String) -> Void,
        onError: (String) -> Void
    ) async {
        guard engine.isEngineInstalled(), !engine.needsEngineUpgrade() else {
            if isActive {
                isActive = false
                onStateChanged?(isActive, isUpdating)
            }
            return
        }
        do {
            let st = try await engine.fetchSleepPolicyStatus()
            if (st.isManagedAndActive || st.managed) && (!featureEnabled || currentPowerSource != .ac) {
                isActive = true
            } else {
                isActive = st.isManagedAndActive && st.watchdogRunning
            }
            onStateChanged?(isActive, isUpdating)
            await reconcile(
                featureEnabled: featureEnabled,
                powerSourceProvider: { currentPowerSource },
                previousPowerSource: nil,
                log: log,
                onError: onError
            )
        } catch {
            // Silent on transient status query failures
        }
    }

    public func reconcile(
        featureEnabled: Bool,
        powerSourceProvider: () -> PowerSource,
        previousPowerSource: PowerSource?,
        log: (LogCategory, LogLevel, String) -> Void,
        onError: (String) -> Void
    ) async {
        guard engine.isEngineInstalled(), !engine.needsEngineUpgrade() else {
            isActive = false
            onStateChanged?(isActive, isUpdating)
            return
        }
        if isUpdating {
            needsAnotherPass = true
            if previousPowerSource != nil {
                pendingPreviousSource = previousPowerSource
            }
            return
        }

        isUpdating = true
        onStateChanged?(isActive, isUpdating)
        defer {
            isUpdating = false
            onStateChanged?(isActive, isUpdating)
        }

        var prevSource = previousPowerSource
        while true {
            needsAnotherPass = false
            let currentSource = powerSourceProvider()
            let action = LidSleepPolicy.evaluate(
                featureEnabled: featureEnabled,
                powerSource: currentSource,
                currentlyActive: isActive,
                previousPowerSource: prevSource
            )

            switch action {
            case .noChange:
                break

            case .enable(let reason):
                do {
                    let st = try await engine.enableLidSleepPrevention(appPID: ProcessInfo.processInfo.processIdentifier)
                    isActive = st.isManagedAndActive
                    onStateChanged?(isActive, isUpdating)
                    if st.isManagedAndActive {
                        log(.power, .info, "Lid-close sleep prevention enabled on AC power (\(reason))")
                    } else {
                        log(.power, .info, "Lid-close sleep prevention skipped (power=\(st.powerSource.rawValue))")
                    }
                } catch {
                    onError(error.localizedDescription)
                    log(.power, .error, "Enable lid-sleep prevention failed: \(error.localizedDescription)")
                }

            case .disable(let sleepIfLidClosed, let reason):
                do {
                    let st = try await engine.disableLidSleepPrevention(sleepIfLidClosed: sleepIfLidClosed)
                    isActive = st.isManagedAndActive
                    onStateChanged?(isActive, isUpdating)
                    log(.power, .info, "Normal lid-close sleep restored (\(reason)\(sleepIfLidClosed ? ", sleep-if-closed" : ""))")
                } catch {
                    onError(error.localizedDescription)
                    log(.power, .error, "Disable lid-sleep prevention failed: \(error.localizedDescription)")
                }
            }

            if needsAnotherPass {
                prevSource = pendingPreviousSource
                pendingPreviousSource = nil
                continue
            }
            break
        }
    }
}
