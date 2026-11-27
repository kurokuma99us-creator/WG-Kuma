import SwiftUI
import WGKumaCore

struct DashboardView: View {
    @EnvironmentObject private var controller: TunnelController
    @Binding var selection: SidebarSection

    var body: some View {
        let t = controller.l10n.t
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Hero Connection Card
                HStack(spacing: 16) {
                    ZStack {
                        Circle()
                            .fill(stateColor.opacity(0.16))
                            .frame(width: 58, height: 58)
                        Image(systemName: stateIcon)
                            .font(.system(size: 26))
                            .foregroundStyle(stateColor)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(stateTitle)
                            .font(.title2.bold())
                        Text(stateSubtitle)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()

                    Button {
                        Task { await controller.toggleManualConnection() }
                    } label: {
                        HStack {
                            if controller.isBusy {
                                ProgressView().controlSize(.small)
                            }
                            Text(controller.tunnelState.isConnected
                                 ? t("斷開隧道", "Disconnect")
                                 : t("啟動隧道", "Connect"))
                                .fontWeight(.semibold)
                        }
                        .frame(minWidth: 110)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .tint(controller.tunnelState.isConnected ? .red : .accentColor)
                    .disabled(controller.isBusy || !controller.engineInstalled || controller.profiles.isEmpty)
                }
                .padding(18)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))

                // Quick Controls Bar
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(t("使用配置檔", "Active Profile"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if controller.profiles.isEmpty {
                            Button(t("+ 匯入 WireGuard 配置檔", "+ Import WireGuard .conf")) {
                                selection = .profiles
                            }
                        } else {
                            Picker("", selection: Binding(
                                get: { controller.settings.selectedProfileId ?? controller.profiles.first?.id ?? "" },
                                set: { newId in
                                    controller.settings.selectedProfileId = newId
                                    controller.saveSettings()
                                }
                            )) {
                                ForEach(controller.profiles) { p in
                                    Text("\(p.name) (\(p.parsed.endpointHost))").tag(p.id)
                                }
                            }
                            .labelsHidden()
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 6) {
                        Text(t("分流模式", "Routing Mode"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("", selection: Binding(
                            get: { controller.settings.routingMode },
                            set: { m in Task { await controller.setRoutingMode(m) } }
                        )) {
                            Text(t("按應用白名單", "Per-App Split")).tag(RoutingMode.perApp)
                            Text(t("全域隧道", "Global Tunnel")).tag(RoutingMode.global)
                        }
                        .pickerStyle(.segmented)
                    }
                    .frame(maxWidth: 260)

                    VStack(alignment: .leading, spacing: 6) {
                        Text(t("隧道內 DNS 策略", "Tunnel DNS"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Picker("", selection: Binding(
                            get: { controller.settings.routingMode == .global ? .strict : controller.settings.dnsMode },
                            set: { d in Task { await controller.setDNSMode(d) } }
                        )) {
                            Text("Split-DNS").tag(DNSMode.split)
                            Text(t("嚴格代理", "Strict")).tag(DNSMode.strict)
                        }
                        .pickerStyle(.segmented)
                        .disabled(controller.settings.routingMode == .global)
                    }
                    .frame(maxWidth: 200)
                }
                .padding(14)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                // 2x2 Metrics Cards
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 14) {
                    // Card 1: Endpoint & DDNS
                    cardBox(title: t("Endpoint 與 DDNS 監測", "Endpoint & DDNS"), icon: "globe.badge.chevron.backward") {
                        infoRow(t("配置域名", "Host"), controller.selectedProfile?.parsed.endpointDisplay ?? "—")
                        infoRow(t("解析 IP", "Resolved IP"), controller.tunnelState.isConnected ? controller.metrics.endpointIP : "—")
                        infoRow(t("檢查週期", "Interval"), "\(controller.settings.ddnsCheckIntervalSeconds)s")
                        if let msg = controller.metrics.lastDDNSMessage {
                            infoRow(t("上次檢查", "Last Check"), msg)
                        }
                        HStack {
                            Spacer()
                            Button(t("立即檢查域名", "Check DDNS Now")) {
                                Task { await controller.checkDDNSNow(reason: "dashboard") }
                            }
                            .controlSize(.small)
                            .disabled(!controller.tunnelState.isConnected)
                        }
                    }

                    // Card 2: Current Wi-Fi & Auto-Tunnel
                    cardBox(title: t("目前網路與自動隧道", "Network & Auto-Tunnel"), icon: "wifi") {
                        infoRow(t("網路環境", "Network"), currentNetworkLabel)
                        infoRow(t("自動開關", "Auto-Tunnel"), controller.settings.autoTunnel.enabled
                                ? t("已啟用（\(controller.settings.autoTunnel.trustedSSIDs.count) 個信任 Wi-Fi）", "Enabled (\(controller.settings.autoTunnel.trustedSSIDs.count) trusted)")
                                : t("未啟用", "Disabled"))
                        if controller.autoTunnelSM.isManualOverrideActive {
                            HStack {
                                Text(t("手動覆蓋暫停中", "Manual override active"))
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                                Spacer()
                                Button(t("恢復自動", "Resume")) {
                                    Task { await controller.resumeAutoTunnelOverride() }
                                }
                                .controlSize(.small)
                            }
                        } else {
                            HStack {
                                Spacer()
                                Button(t("管理 Wi-Fi 規則", "Manage Rules")) {
                                    selection = .autoTunnel
                                }
                                .controlSize(.small)
                            }
                        }
                    }

                    // Card 3: Traffic & Handshake
                    cardBox(title: t("隧道狀態與流量", "Tunnel Metrics"), icon: "waveform.path.ecg") {
                        infoRow(t("虛擬網卡", "Interface"), controller.tunnelState.isConnected ? controller.metrics.interfaceName : "—")
                        infoRow(t("下載流量 (RX)", "Received"), LiveTunnelMetrics.formatBytes(controller.metrics.rxBytes))
                        infoRow(t("上傳流量 (TX)", "Sent"), LiveTunnelMetrics.formatBytes(controller.metrics.txBytes))
                        infoRow(t("最新握手", "Handshake"), handshakeText)
                    }

                    // Card 4: Split Apps Summary
                    cardBox(title: t("分流應用狀態", "Split-Tunnel Apps"), icon: "square.grid.2x2") {
                        let enabled = controller.enabledAppRules
                        let activeCount = enabled.filter { controller.runningAppStatuses[$0.path]?.isInVPNGroup == true }.count
                        infoRow(t("已勾選應用", "Selected Apps"), "\(enabled.count)")
                        infoRow(t("目前執行於隧道群組", "Running in Group"), "\(activeCount)")
                        infoRow(t("區域網 (LAN) 直連", "Allow Local LAN"), controller.settings.allowLocalNetwork ? t("允許", "Allowed") : t("封鎖", "Blocked"))
                        HStack {
                            Spacer()
                            Button(t("設定分流應用", "Configure Apps")) {
                                selection = .apps
                            }
                            .controlSize(.small)
                        }
                    }
                }

                // Power & Lid-Close Sleep Quick Card
                HStack(spacing: 12) {
                    Image(systemName: controller.lidSleepPreventionActive ? "bolt.shield.fill" : "laptopcomputer")
                        .font(.title3)
                        .foregroundStyle(controller.lidSleepPreventionActive ? .green : .secondary)
                        .frame(width: 28)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(t("接通電源時防止 MacBook 合蓋休眠", "Prevent MacBook Lid-Close Sleep on AC Power"))
                                .font(.callout.weight(.medium))
                            Text(lidSleepBadgeText)
                                .font(.caption2)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(lidSleepBadgeColor.opacity(0.15), in: Capsule())
                                .foregroundStyle(lidSleepBadgeColor)
                        }
                        Text(powerSourceDetailText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Toggle("", isOn: Binding(
                        get: { controller.settings.preventLidSleepOnAC },
                        set: { on in Task { await controller.setPreventLidSleepOnAC(on) } }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(
                        controller.isUpdatingSleepPolicy ||
                        (!controller.settings.preventLidSleepOnAC && (!controller.engineInstalled || !controller.sleepPolicySupported))
                    )
                }
                .padding(14)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
            }
            .padding(20)
        }
    }

    @ViewBuilder
    private func cardBox<Content: View>(title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon)
                .font(.headline)
            Divider()
            content()
            Spacer(minLength: 0)
        }
        .padding(14)
        .frame(maxWidth: .infinity, minHeight: 155, alignment: .topLeading)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .lineLimit(1)
        }
    }

    private var stateColor: Color {
        switch controller.tunnelState {
        case .connected: return .green
        case .connecting, .disconnecting: return .orange
        case .pausedTrustedWiFi: return .blue
        case .killSwitchActive, .error: return .red
        case .disconnected: return .gray
        }
    }

    private var stateIcon: String {
        switch controller.tunnelState {
        case .connected: return "shield.checkered"
        case .connecting, .disconnecting: return "arrow.triangle.2.circlepath"
        case .pausedTrustedWiFi: return "wifi"
        case .killSwitchActive: return "exclamationmark.shield.fill"
        case .error: return "xmark.octagon.fill"
        case .disconnected: return "shield.slash"
        }
    }

    private var stateTitle: String {
        let t = controller.l10n.t
        switch controller.tunnelState {
        case .connected: return t("WireGuard 隧道已連線", "Tunnel Connected")
        case .connecting: return t("正在建立 WireGuard 隧道...", "Connecting...")
        case .disconnecting: return t("正在關閉隧道...", "Disconnecting...")
        case .pausedTrustedWiFi(let ssid): return t("已於信任 Wi-Fi（\(ssid)）自動暫停", "Paused on Trusted Wi-Fi (\(ssid))")
        case .killSwitchActive: return t("斷網保護已啟動（Kill Switch）", "Kill Switch Active")
        case .error: return t("連線發生錯誤", "Connection Error")
        case .disconnected: return t("隧道未啟動", "Disconnected")
        }
    }

    private var stateSubtitle: String {
        let t = controller.l10n.t
        switch controller.tunnelState {
        case .connected:
            let modeStr = controller.settings.routingMode == .perApp
                ? t("按應用白名單分流（\(controller.enabledAppRules.count) 個應用）", "Per-App Split (\(controller.enabledAppRules.count) apps)")
                : t("全域隧道模式（全機流量）", "Global Mode (All Traffic)")
            return "\(controller.metrics.interfaceName) · \(modeStr) · DNS: \(controller.metrics.dnsMode.rawValue.uppercased())"
        case .pausedTrustedWiFi:
            return t("分流應用已自動放行直連，離開此 Wi-Fi 後將自動恢復隧道。", "Tagged apps are routed directly; tunnel resumes automatically on other networks.")
        case .killSwitchActive(let reason):
            return reason
        case .error(let msg):
            return msg
        default:
            return controller.selectedProfile.map { "\($0.name) · \($0.parsed.endpointDisplay)" }
                ?? t("請先匯入 WireGuard .conf 配置檔", "Import a WireGuard .conf profile to begin")
        }
    }

    private var currentNetworkLabel: String {
        let t = controller.l10n.t
        switch controller.networkMonitor.environment.kind {
        case .wifi(let ssid): return ssid.map { "Wi-Fi (\($0))" } ?? t("Wi-Fi（名稱受定位限制）", "Wi-Fi (Redacted)")
        case .ethernet: return t("有線網路", "Ethernet")
        case .other: return t("其他網路", "Other")
        case .offline: return t("離線", "Offline")
        }
    }

    private var handshakeText: String {
        let t = controller.l10n.t
        guard let hs = controller.metrics.latestHandshake else { return "—" }
        let sec = max(0, Int(Date().timeIntervalSince(hs)))
        if sec < 60 { return t("\(sec) 秒前", "\(sec)s ago") }
        return t("\(sec / 60) 分 \(sec % 60) 秒前", "\(sec / 60)m \(sec % 60)s ago")
    }

    private var lidSleepBadgeText: String {
        let t = controller.l10n.t
        if !controller.engineInstalled {
            return t("需安裝引擎", "Engine Required")
        }
        if !controller.sleepPolicySupported {
            return t("需更新引擎", "Upgrade Engine")
        }
        guard controller.settings.preventLidSleepOnAC else {
            return t("未啟用", "Off")
        }
        if controller.lidSleepPreventionActive {
            return t("防休眠生效中", "Awake Active")
        }
        if controller.powerSnapshot.source == .battery {
            return t("電池模式已暫停", "Paused on Battery")
        }
        return t("等待接通電源", "Waiting for AC")
    }

    private var lidSleepBadgeColor: Color {
        if !controller.engineInstalled || !controller.sleepPolicySupported {
            return .orange
        }
        guard controller.settings.preventLidSleepOnAC else { return .secondary }
        return controller.lidSleepPreventionActive ? .green : .orange
    }

    private var powerSourceDetailText: String {
        let t = controller.l10n.t
        let ps = controller.powerSnapshot
        switch ps.source {
        case .ac:
            if let pct = ps.batteryPercent, ps.hasBattery {
                return t("目前供電：電源轉接器 (AC · 電量 \(pct)%) · 拔除電源或結束程式將自動恢復正常休眠",
                         "Power: AC Adapter (\(pct)%) · Normal sleep is restored automatically on battery or quit")
            }
            return t("目前供電：電源轉接器 (AC) · 拔除電源或結束程式將自動恢復正常休眠",
                     "Power: AC Adapter · Normal sleep is restored automatically on battery or quit")
        case .battery:
            if let pct = ps.batteryPercent {
                return t("目前供電：電池 (\(pct)%) · 接上電源後才會套用防合蓋休眠",
                         "Power: Battery (\(pct)%) · Lid-close wake lock activates only when AC is connected")
            }
            return t("目前供電：電池 · 接上電源後才會套用防合蓋休眠",
                     "Power: Battery · Lid-close wake lock activates only when AC is connected")
        case .unknown:
            return t("目前供電：狀態偵測中", "Power: Detecting source")
        }
    }
}
