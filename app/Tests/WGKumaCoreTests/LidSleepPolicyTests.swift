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

    @Test("EngineSleepResponse maps cleanly to SleepPolicyStatus and AppSettings round-trips via synthesized Codable")
    func sleepResponseMappingAndSettingsCodable() throws {
        let resp = EngineSleepResponse(
            action: "enabled",
            sleepDisabled: true,
            managed: true,
            powerSource: .ac,
            lidClosed: true,
            watchdogRunning: true
        )
        let status = resp.toSleepPolicyStatus()
        #expect(status.isManagedAndActive)
        #expect(status.lidClosed)
        #expect(status.watchdogRunning)

        var settings = AppSettings()
        #expect(!settings.preventLidSleepOnAC)
        settings.preventLidSleepOnAC = true
        settings.launchAtLogin = true
        let encoded = try JSONEncoder().encode(settings)
        let roundTripped = try JSONDecoder().decode(AppSettings.self, from: encoded)
        #expect(roundTripped == settings)
    }
}
