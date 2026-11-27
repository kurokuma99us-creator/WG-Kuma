import Foundation

/// Platform-agnostic semantic tone mapped to SwiftUI `Color` in `WGKumaApp`.
public enum PresentationTone: Equatable, Hashable, Sendable {
    case green
    case orange
    case blue
    case red
    case gray
    case secondary
}

public struct BadgePresentation: Equatable, Sendable {
    public let text: String
    public let tone: PresentationTone

    public init(text: String, tone: PresentationTone) {
        self.text = text
        self.tone = tone
    }
}

/// Shared, pure presentation formatting for Dashboard, MenuBar, AutoTunnel, and Settings views.
public enum TunnelPresentation {
    public static func stateTone(for state: TunnelState) -> PresentationTone {
        switch state {
        case .connected: return .green
        case .connecting, .disconnecting: return .orange
        case .pausedTrustedWiFi: return .blue
        case .killSwitchActive, .error: return .red
        case .disconnected: return .gray
        }
    }

    public static func stateIcon(for state: TunnelState) -> String {
        switch state {
        case .connected: return "shield.checkered"
        case .connecting, .disconnecting: return "arrow.triangle.2.circlepath"
        case .pausedTrustedWiFi: return "wifi"
        case .killSwitchActive: return "exclamationmark.shield.fill"
        case .error: return "xmark.octagon.fill"
        case .disconnected: return "shield.slash"
        }
    }

    public static func menuBarSymbol(for state: TunnelState) -> String {
        switch state {
        case .connected: return "shield.checkered"
        case .connecting, .disconnecting: return "arrow.triangle.2.circlepath.circle"
        case .pausedTrustedWiFi: return "wifi.circle"
        case .killSwitchActive: return "exclamationmark.shield.fill"
        case .error: return "xmark.shield"
        case .disconnected: return "shield.slash"
        }
    }

    public static func stateTitle(for state: TunnelState, l10n: L10n) -> String {
        switch state {
        case .connected: return l10n.t("WireGuard 隧道已連線", "Tunnel Connected")
        case .connecting: return l10n.t("正在建立 WireGuard 隧道...", "Connecting...")
        case .disconnecting: return l10n.t("正在關閉隧道...", "Disconnecting...")
        case .pausedTrustedWiFi(let ssid): return l10n.t("已於信任 Wi-Fi（\(ssid)）自動暫停", "Paused on Trusted Wi-Fi (\(ssid))")
        case .killSwitchActive: return l10n.t("斷網保護已啟動（Kill Switch）", "Kill Switch Active")
        case .error: return l10n.t("連線發生錯誤", "Connection Error")
        case .disconnected: return l10n.t("隧道未啟動", "Disconnected")
        }
    }

    public static func menuBarHeadline(
        for state: TunnelState,
        selectedProfileName: String?,
        metricsProfileId: String,
        l10n: L10n
    ) -> String {
        switch state {
        case .disconnected: return l10n.t("未連線", "Disconnected")
        case .connecting: return l10n.t("正在建立隧道...", "Connecting...")
        case .connected: return l10n.t("已連線 · ", "Connected · ") + (selectedProfileName ?? metricsProfileId)
        case .disconnecting: return l10n.t("正在斷開...", "Disconnecting...")
        case .pausedTrustedWiFi(let ssid): return l10n.t("信任 Wi-Fi（\(ssid)）已自動關閉", "Trusted Wi-Fi (\(ssid)) paused")
        case .killSwitchActive: return l10n.t("斷網保護啟用中", "Kill Switch Active")
        case .error(let msg): return msg
        }
    }

    public static func stateSubtitle(
        for state: TunnelState,
        routingMode: RoutingMode,
        enabledAppsCount: Int,
        metrics: LiveTunnelMetrics,
        selectedProfile: WireGuardProfile?,
        l10n: L10n
    ) -> String {
        switch state {
        case .connected:
            let modeStr = routingMode == .perApp
                ? l10n.t("按應用白名單分流（\(enabledAppsCount) 個應用）", "Per-App Split (\(enabledAppsCount) apps)")
                : l10n.t("全域隧道模式（全機流量）", "Global Mode (All Traffic)")
            return "\(metrics.interfaceName) · \(modeStr) · DNS: \(metrics.dnsMode.rawValue.uppercased())"
        case .pausedTrustedWiFi:
            return l10n.t(
                "分流應用已自動放行直連，離開此 Wi-Fi 後將自動恢復隧道。",
                "Tagged apps are routed directly; tunnel resumes automatically on other networks."
            )
        case .killSwitchActive(let reason):
            return reason
        case .error(let msg):
            return msg
        default:
            return selectedProfile.map { "\($0.name) · \($0.parsed.endpointDisplay)" }
                ?? l10n.t("請先匯入 WireGuard .conf 配置檔", "Import a WireGuard .conf profile to begin")
        }
    }

    public static func networkIcon(for env: NetworkEnvironment) -> String {
        switch env.kind {
        case .wifi: return "wifi"
        case .ethernet: return "cable.connector"
        case .other: return "network"
        case .offline: return "wifi.slash"
        }
    }

    public static func networkSummary(for env: NetworkEnvironment, compact: Bool = false, l10n: L10n) -> String {
        switch env.kind {
        case .wifi(let ssid):
            if let ssid {
                return compact ? "Wi-Fi (\(ssid))" : "Wi-Fi: \(ssid)"
            }
            return compact
                ? l10n.t("Wi-Fi（名稱受定位限制）", "Wi-Fi (Redacted)")
                : l10n.t("Wi-Fi（名稱被系統遮罩）", "Wi-Fi (<redacted>)")
        case .ethernet:
            return compact ? l10n.t("有線網路", "Ethernet") : l10n.t("有線網路 (Ethernet)", "Wired Ethernet")
        case .other:
            return compact ? l10n.t("其他網路", "Other") : l10n.t("其他網路 / 熱點", "Other / Hotspot")
        case .offline:
            return l10n.t("離線", "Offline")
        }
    }

    public static func handshakeText(latestHandshake: Date?, now: Date = Date(), l10n: L10n) -> String {
        guard let hs = latestHandshake else { return "—" }
        let sec = max(0, Int(now.timeIntervalSince(hs)))
        if sec < 60 { return l10n.t("\(sec) 秒前", "\(sec)s ago") }
        return l10n.t("\(sec / 60) 分 \(sec % 60) 秒前", "\(sec / 60)m \(sec % 60)s ago")
    }

    public static func lidSleepBadge(
        engineInstalled: Bool,
        engineNeedsUpgrade: Bool = false,
        featureEnabled: Bool,
        active: Bool,
        powerSource: PowerSource,
        l10n: L10n
    ) -> BadgePresentation {
        if !engineInstalled {
            return BadgePresentation(text: l10n.t("需安裝引擎", "Engine Required"), tone: .orange)
        }
        if engineNeedsUpgrade {
            return BadgePresentation(text: l10n.t("需更新引擎", "Upgrade Engine"), tone: .orange)
        }
        guard featureEnabled else {
            return BadgePresentation(text: l10n.t("正常休眠", "Off"), tone: .secondary)
        }
        if active {
            return BadgePresentation(text: l10n.t("防休眠生效中", "Awake Active"), tone: .green)
        }
        if powerSource == .battery {
            return BadgePresentation(text: l10n.t("電池模式已暫停", "Paused on Battery"), tone: .orange)
        }
        return BadgePresentation(text: l10n.t("等待接通電源", "Waiting for AC"), tone: .orange)
    }

    public static func lidSleepMenuBarNote(
        engineInstalled: Bool,
        engineNeedsUpgrade: Bool = false,
        featureEnabled: Bool,
        active: Bool,
        powerSource: PowerSource,
        l10n: L10n
    ) -> BadgePresentation? {
        if engineInstalled && engineNeedsUpgrade {
            return BadgePresentation(text: l10n.t("需更新特權引擎", "Engine update required"), tone: .orange)
        }
        guard featureEnabled else { return nil }
        if active {
            return BadgePresentation(text: l10n.t("生效中（已接電源）", "Active (AC Power)"), tone: .green)
        }
        if powerSource == .battery {
            return BadgePresentation(text: l10n.t("已暫停（使用電池）", "Paused (On Battery)"), tone: .orange)
        }
        return BadgePresentation(text: l10n.t("等待接通電源", "Waiting for AC Power"), tone: .orange)
    }

    public static func powerSourceIcon(for source: PowerSource) -> String {
        switch source {
        case .ac: return "bolt.fill"
        case .battery: return "battery.50"
        case .unknown: return "questionmark.circle"
        }
    }

    public static func powerSummary(
        snapshot: PowerSnapshot,
        includeRestoreHint: Bool,
        l10n: L10n
    ) -> String {
        switch snapshot.source {
        case .ac:
            let suffix = includeRestoreHint
                ? l10n.t(" · 拔除電源或結束程式將自動恢復正常休眠", " · Normal sleep is restored automatically on battery or quit")
                : ""
            if let pct = snapshot.batteryPercent, snapshot.hasBattery {
                return l10n.t("目前供電：電源轉接器 (AC · 電量 \(pct)%)", "Power: AC Adapter (\(pct)%)") + suffix
            }
            return l10n.t("目前供電：電源轉接器 (AC)", "Power: AC Adapter") + suffix
        case .battery:
            let suffix = includeRestoreHint
                ? l10n.t(" · 接上電源後才會套用防合蓋休眠", " · Lid-close wake lock activates only when AC is connected")
                : ""
            if let pct = snapshot.batteryPercent {
                return l10n.t("目前供電：電池 (\(pct)%)", "Power: Battery (\(pct)%)") + suffix
            }
            return l10n.t("目前供電：電池", "Power: Battery") + suffix
        case .unknown:
            return l10n.t("目前供電：狀態偵測中", "Power: Detecting source")
        }
    }
}
