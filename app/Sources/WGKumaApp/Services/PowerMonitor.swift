import Foundation
import IOKit.ps
import WGKumaCore

private final class PowerNotificationHandle {
    let source: CFRunLoopSource

    init(source: CFRunLoopSource) {
        self.source = source
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
    }

    func invalidate() {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes)
    }

    deinit {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes)
    }
}

/// Real-time macOS AC / Battery power monitor powered by IOKit Power Sources notifications.
@MainActor
final class PowerMonitor: ObservableObject {
    @Published private(set) var snapshot: PowerSnapshot

    /// Fired whenever any power attribute changes, along with the previous `PowerSource`.
    var onSnapshotUpdated: ((PowerSnapshot, PowerSource) -> Void)?

    private var notificationHandle: PowerNotificationHandle?

    init() {
        self.snapshot = Self.readCurrentSnapshot()
    }

    func start() {
        guard notificationHandle == nil else { return }

        let context = Unmanaged.passUnretained(self).toOpaque()
        let callback: IOPowerSourceCallbackType = { rawContext in
            guard let rawContext else { return }
            let monitor = Unmanaged<PowerMonitor>.fromOpaque(rawContext).takeUnretainedValue()
            Task { @MainActor [monitor] in
                monitor.handlePowerNotification()
            }
        }

        if let runLoopSource = IOPSNotificationCreateRunLoopSource(callback, context)?.takeRetainedValue() {
            notificationHandle = PowerNotificationHandle(source: runLoopSource)
        }

        refreshNow()
    }

    func stop() {
        notificationHandle?.invalidate()
        notificationHandle = nil
    }

    func refreshNow() {
        let previousSource = snapshot.source
        let latest = Self.readCurrentSnapshot()
        let changed = latest != snapshot
        snapshot = latest
        if changed {
            onSnapshotUpdated?(latest, previousSource)
        }
    }

    private func handlePowerNotification() {
        refreshNow()
    }

    static func readCurrentSnapshot() -> PowerSnapshot {
        guard let rawBlob = IOPSCopyPowerSourcesInfo()?.takeRetainedValue() else {
            return PowerSnapshot(source: .unknown, hasBattery: false, batteryPercent: nil, isCharging: false)
        }

        var source: PowerSource = .unknown
        if let providing = IOPSGetProvidingPowerSourceType(rawBlob)?.takeUnretainedValue() as String? {
            if providing == kIOPSACPowerValue {
                source = .ac
            } else if providing == kIOPSBatteryPowerValue {
                source = .battery
            }
        }

        var hasBattery = false
        var batteryPercent: Int? = nil
        var isCharging = false

        if let list = IOPSCopyPowerSourcesList(rawBlob)?.takeRetainedValue() as? [CFTypeRef] {
            for item in list {
                guard let desc = IOPSGetPowerSourceDescription(rawBlob, item)?.takeUnretainedValue() as? [String: Any] else {
                    continue
                }
                let type = desc[kIOPSTypeKey] as? String
                if type == kIOPSInternalBatteryType {
                    hasBattery = true
                    if let current = desc[kIOPSCurrentCapacityKey] as? Int,
                       let maxCap = desc[kIOPSMaxCapacityKey] as? Int,
                       maxCap > 0 {
                        batteryPercent = max(0, min(100, (current * 100) / maxCap))
                    } else if let current = desc[kIOPSCurrentCapacityKey] as? Int {
                        batteryPercent = max(0, min(100, current))
                    }
                    isCharging = (desc[kIOPSIsChargingKey] as? Bool) ?? false

                    if source == .unknown, let state = desc[kIOPSPowerSourceStateKey] as? String {
                        if state == kIOPSACPowerValue {
                            source = .ac
                        } else if state == kIOPSBatteryPowerValue {
                            source = .battery
                        }
                    }
                }
            }
        }

        return PowerSnapshot(
            source: source,
            hasBattery: hasBattery,
            batteryPercent: batteryPercent,
            isCharging: isCharging
        )
    }
}
