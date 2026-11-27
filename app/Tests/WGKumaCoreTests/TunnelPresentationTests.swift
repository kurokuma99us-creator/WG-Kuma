import Foundation
import Testing
@testable import WGKumaCore

@Suite("TunnelPresentation")
struct TunnelPresentationTests {
    @Test("Maps tunnel states to consistent tones, icons, and bilingual titles")
    func tunnelStatePresentation() {
        let zh = L10n(language: .zhHant)
        let en = L10n(language: .en)

        #expect(TunnelPresentation.stateTone(for: .connected) == .green)
        #expect(TunnelPresentation.stateTone(for: .pausedTrustedWiFi(ssid: "Home")) == .blue)
        #expect(TunnelPresentation.stateTone(for: .killSwitchActive(reason: "drop")) == .red)
        #expect(TunnelPresentation.menuBarSymbol(for: .connected) == "shield.checkered")
        #expect(TunnelPresentation.stateTitle(for: .pausedTrustedWiFi(ssid: "Home"), l10n: en) == "Paused on Trusted Wi-Fi (Home)")
        #expect(TunnelPresentation.stateTitle(for: .connected, l10n: zh) == "WireGuard 隧道已連線")
    }

    @Test("Formats lid-sleep badges consistently across battery, AC, and upgrade states")
    func lidSleepBadgeStates() {
        let en = L10n(language: .en)

        let needUpgrade = TunnelPresentation.lidSleepBadge(
            engineInstalled: true, sleepPolicySupported: false,
            featureEnabled: false, active: false, powerSource: .ac, l10n: en
        )
        #expect(needUpgrade == BadgePresentation(text: "Upgrade Engine", tone: .orange))

        let active = TunnelPresentation.lidSleepBadge(
            engineInstalled: true, sleepPolicySupported: true,
            featureEnabled: true, active: true, powerSource: .ac, l10n: en
        )
        #expect(active == BadgePresentation(text: "Awake Active", tone: .green))

        let paused = TunnelPresentation.lidSleepBadge(
            engineInstalled: true, sleepPolicySupported: true,
            featureEnabled: true, active: false, powerSource: .battery, l10n: en
        )
        #expect(paused == BadgePresentation(text: "Paused on Battery", tone: .orange))
    }

    @Test("Formats relative handshake timestamps cleanly")
    func handshakeFormatting() {
        let en = L10n(language: .en)
        let now = Date(timeIntervalSince1970: 1000)
        #expect(TunnelPresentation.handshakeText(latestHandshake: nil, now: now, l10n: en) == "—")
        #expect(TunnelPresentation.handshakeText(latestHandshake: Date(timeIntervalSince1970: 958), now: now, l10n: en) == "42s ago")
        #expect(TunnelPresentation.handshakeText(latestHandshake: Date(timeIntervalSince1970: 865), now: now, l10n: en) == "2m 15s ago")
    }
}
