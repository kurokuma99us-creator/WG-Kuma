import Testing
@testable import WGKumaCore

@Suite("AutoTunnelStateMachine")
struct AutoTunnelStateMachineTests {
    @Test("Trusted Wi-Fi disconnects with wildcard and untrusted reconnects")
    func trustedWiFiDisconnectsWithWildcard() {
        var sm = AutoTunnelStateMachine()
        let cfg = AutoTunnelConfig(
            enabled: true,
            defaultProfileId: "home-wg",
            trustedSSIDs: ["Home-*", "Office_5G"],
            caseInsensitiveMatching: true,
            connectOnEthernet: true
        )

        let homeEnv = NetworkEnvironment(kind: .wifi(ssid: "home-5G"), interfaceName: "en0")
        let d1 = sm.evaluate(environment: homeEnv, config: cfg, fallbackProfileId: nil, isCurrentlyConnected: true)
        #expect(d1 == .disconnectDirect(reason: "trusted-wifi:home-5G", trustedSSID: "home-5G"))

        let cafeEnv = NetworkEnvironment(kind: .wifi(ssid: "Starbucks"), interfaceName: "en0")
        let d2 = sm.evaluate(environment: cafeEnv, config: cfg, fallbackProfileId: nil, isCurrentlyConnected: false)
        #expect(d2 == .connect(profileId: "home-wg", reason: "untrusted-wifi:Starbucks"))
    }

    @Test("Manual override pauses auto-tunnel until network actually changes")
    func manualOverridePausesUntilNetworkChanges() {
        var sm = AutoTunnelStateMachine()
        let cfg = AutoTunnelConfig(
            enabled: true,
            defaultProfileId: "home-wg",
            trustedSSIDs: ["HomeWiFi"],
            connectOnEthernet: true
        )

        let cafeEnv = NetworkEnvironment(kind: .wifi(ssid: "CafeWiFi"), interfaceName: "en0")
        sm.recordManualOverride(for: cafeEnv)
        #expect(sm.isManualOverrideActive)

        let d1 = sm.evaluate(environment: cafeEnv, config: cfg, fallbackProfileId: nil, isCurrentlyConnected: false)
        #expect(d1 == .keepCurrent(reason: "manual-override-active"))

        let hotspotEnv = NetworkEnvironment(kind: .wifi(ssid: "iPhone Hotspot"), interfaceName: "en0")
        let d2 = sm.evaluate(environment: hotspotEnv, config: cfg, fallbackProfileId: nil, isCurrentlyConnected: false)
        #expect(!sm.isManualOverrideActive)
        #expect(d2 == .connect(profileId: "home-wg", reason: "untrusted-wifi:iPhone Hotspot"))
    }

    @Test("Ethernet toggle controls auto-connect vs trusted disconnect")
    func ethernetToggleBehavior() {
        var sm = AutoTunnelStateMachine()
        let ethEnv = NetworkEnvironment(kind: .ethernet, interfaceName: "en5")

        let cfgConnect = AutoTunnelConfig(enabled: true, defaultProfileId: "wg0", connectOnEthernet: true)
        #expect(
            sm.evaluate(environment: ethEnv, config: cfgConnect, fallbackProfileId: nil, isCurrentlyConnected: false)
            == .connect(profileId: "wg0", reason: "ethernet-auto-connect")
        )

        let cfgTrustEth = AutoTunnelConfig(enabled: true, defaultProfileId: "wg0", connectOnEthernet: false)
        #expect(
            sm.evaluate(environment: ethEnv, config: cfgTrustEth, fallbackProfileId: nil, isCurrentlyConnected: true)
            == .disconnectDirect(reason: "ethernet-trusted", trustedSSID: nil)
        )
    }

    @Test("Glob matcher handles * and ? and case sensitivity")
    func globMatcherEdgeCases() {
        #expect(GlobMatcher.matches("Home-5G", pattern: "home-*", caseInsensitive: true))
        #expect(!GlobMatcher.matches("Home-5G", pattern: "home-*", caseInsensitive: false))
        #expect(GlobMatcher.matches("Lab-1", pattern: "Lab-?"))
        #expect(!GlobMatcher.matches("Lab-10", pattern: "Lab-?"))
    }
}
