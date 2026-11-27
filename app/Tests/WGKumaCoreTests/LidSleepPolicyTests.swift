import Foundation
import Testing
@testable import WGKumaCore

@Suite("LidSleepPolicy")
struct LidSleepPolicyTests {
    @Test("Enables lid-sleep prevention only when feature is ON and AC power is connected")
    func enablesOnlyOnAC() {
        #expect(
            LidSleepPolicy.evaluate(
                featureEnabled: true,
                powerSource: .ac,
                currentlyActive: false
            ) == .enable(reason: "ac-power-connected")
        )

        #expect(
            LidSleepPolicy.evaluate(
                featureEnabled: true,
                powerSource: .ac,
                currentlyActive: true
            ) == .noChange
        )

        #expect(
            LidSleepPolicy.evaluate(
                featureEnabled: true,
                powerSource: .battery,
                currentlyActive: false
            ) == .noChange
        )

        #expect(
            LidSleepPolicy.evaluate(
                featureEnabled: true,
                powerSource: .unknown,
                currentlyActive: false
            ) == .noChange
        )
    }

    @Test("Disables with sleepIfLidClosed when AC power is unplugged while active")
    func disablesOnUnplugWithLidClosedSafety() {
        let action = LidSleepPolicy.evaluate(
            featureEnabled: true,
            powerSource: .battery,
            currentlyActive: true,
            previousPowerSource: .ac
        )
        #expect(action == .disable(sleepIfLidClosed: true, reason: "switched-to-battery"))
    }

    @Test("Disables without forcing sleep when user turns off toggle on AC power")
    func disablesCleanlyWhenToggleTurnedOff() {
        let action = LidSleepPolicy.evaluate(
            featureEnabled: false,
            powerSource: .ac,
            currentlyActive: true,
            previousPowerSource: .ac
        )
        #expect(action == .disable(sleepIfLidClosed: false, reason: "toggle-disabled"))
    }

    @Test("Fail-safe disables when power source becomes unknown while active")
    func failSafeDisablesOnUnknownPower() {
        let action = LidSleepPolicy.evaluate(
            featureEnabled: true,
            powerSource: .unknown,
            currentlyActive: true,
            previousPowerSource: .ac
        )
        #expect(action == .disable(sleepIfLidClosed: false, reason: "power-source-unknown"))
    }

    @Test("Startup recovery disables stale active state when feature is off or on battery")
    func startupRecoveryDisablesStaleState() {
        #expect(
            LidSleepPolicy.evaluate(
                featureEnabled: false,
                powerSource: .battery,
                currentlyActive: true,
                previousPowerSource: nil
            ) == .disable(sleepIfLidClosed: false, reason: "toggle-disabled")
        )

        #expect(
            LidSleepPolicy.evaluate(
                featureEnabled: true,
                powerSource: .battery,
                currentlyActive: true,
                previousPowerSource: nil
            ) == .disable(sleepIfLidClosed: false, reason: "switched-to-battery")
        )
    }

    @Test("Parses sleep-policy.sh status output")
    func parsesSleepPolicyStatusOutput() {
        let active = LidSleepPolicy.parseStatusOutput(
            "ENABLED sleep_disabled=1 managed=1 power=ac lid_closed=1 watchdog=1\n"
        )
        #expect(active.sleepDisabled)
        #expect(active.managed)
        #expect(active.isManagedAndActive)
        #expect(active.powerSource == .ac)
        #expect(active.lidClosed)
        #expect(active.watchdogRunning)

        let inactive = LidSleepPolicy.parseStatusOutput(
            "DISABLED sleep_disabled=0 managed=0 power=battery lid_closed=0 watchdog=0"
        )
        #expect(!inactive.sleepDisabled)
        #expect(!inactive.managed)
        #expect(!inactive.isManagedAndActive)
        #expect(inactive.powerSource == .battery)
        #expect(!inactive.lidClosed)
        #expect(!inactive.watchdogRunning)
    }

    @Test("AppSettings backwards-compatible decoding defaults preventLidSleepOnAC to false")
    func appSettingsBackwardsCompatibleDecoding() throws {
        let legacyJSON = Data("""
        {
          "routingMode": "per-app",
          "dnsMode": "split",
          "allowLocalNetwork": true,
          "launchAtLogin": true
        }
        """.utf8)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: legacyJSON)
        #expect(!decoded.preventLidSleepOnAC)
        #expect(decoded.launchAtLogin)

        var updated = decoded
        updated.preventLidSleepOnAC = true
        let encoded = try JSONEncoder().encode(updated)
        let roundTripped = try JSONDecoder().decode(AppSettings.self, from: encoded)
        #expect(roundTripped.preventLidSleepOnAC)
    }
}
