import SwiftUI
import AppKit
import WGKumaCore

struct MenuBarView: View {
    @EnvironmentObject private var controller: TunnelController
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let t = controller.l10n.t
        VStack(alignment: .leading, spacing: 12) {
            // Header
            HStack(spacing: 10) {
                statusDot
                VStack(alignment: .leading, spacing: 2) {
                    Text("WG-Kuma")
                        .font(.headline)
                    Text(statusHeadline)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Button {
                    Task { await controller.toggleManualConnection() }
                } label: {
                    Text(controller.tunnelState.isConnected
                         ? t("斷開", "Disconnect")
                         : t("連線", "Connect"))
                        .frame(minWidth: 62)
                }
                .buttonStyle(.borderedProminent)
                .tint(controller.tunnelState.isConnected ? .red : .accentColor)
                .disabled(controller.isBusy || !controller.engineInstalled || controller.profiles.isEmpty)
            }

            if !controller.engineInstalled {
                HStack(spacing: 8) {
                    Image(systemName: "wrench.and.screwdriver.fill")
                        .foregroundStyle(.orange)
                    Text(t("尚未安裝特權引擎，請先授權安裝", "Privileged engine not installed yet"))
                        .font(.caption)
                    Spacer()
                    Button(t("安裝", "Install")) {
                        Task { await controller.installEngine() }
                    }
                    .controlSize(.small)
                }
                .padding(8)
                .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            // Network & Auto-Tunnel summary
            HStack(spacing: 8) {
                Image(systemName: networkIcon)
                    .foregroundStyle(.secondary)
                Text(networkSummary)
                    .font(.caption)
                    .lineLimit(1)
                Spacer()
                if controller.autoTunnelSM.isManualOverrideActive {
                    Button(t("恢復自動", "Resume Auto")) {
                        Task { await controller.resumeAutoTunnelOverride() }
                    }
                    .controlSize(.mini)
                } else if controller.settings.autoTunnel.enabled {
                    Text(t("自動中", "Auto"))
                        .font(.caption2)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.blue.opacity(0.15), in: Capsule())
                        .foregroundStyle(.blue)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))

            // Profile picker
            if !controller.profiles.isEmpty {
                HStack {
                    Text(t("配置檔", "Profile"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Picker("", selection: Binding(
                        get: { controller.settings.selectedProfileId ?? controller.profiles.first?.id ?? "" },
                        set: { newId in
                            controller.settings.selectedProfileId = newId
                            controller.saveSettings()
                        }
                    )) {
                        ForEach(controller.profiles) { p in
                            Text(p.name).tag(p.id)
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 185)
                }
            }

            // Routing mode + DNS quick toggles
            VStack(spacing: 8) {
                Picker("", selection: Binding(
                    get: { controller.settings.routingMode },
                    set: { newMode in Task { await controller.setRoutingMode(newMode) } }
                )) {
                    Text(t("按應用分流", "Per-App")).tag(RoutingMode.perApp)
                    Text(t("全域隧道", "Global")).tag(RoutingMode.global)
                }
                .pickerStyle(.segmented)

                HStack {
                    Text(t("嚴格隧道 DNS（防洩漏）", "Strict Tunnel DNS"))
                        .font(.caption)
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { controller.settings.dnsMode == .strict || controller.settings.routingMode == .global },
                        set: { on in Task { await controller.setDNSMode(on ? .strict : .split) } }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                    .disabled(controller.settings.routingMode == .global)
                }

                HStack(spacing: 6) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(t("接電時防止合蓋休眠", "Prevent Lid Sleep on AC"))
                            .font(.caption)
                        if let note = lidSleepMenuBarNote {
                            Text(note.text)
                                .font(.caption2)
                                .foregroundStyle(note.color)
                        }
                    }
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { controller.settings.preventLidSleepOnAC },
                        set: { on in Task { await controller.setPreventLidSleepOnAC(on) } }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                    .disabled(
                        controller.isUpdatingSleepPolicy ||
                        (!controller.settings.preventLidSleepOnAC && (!controller.engineInstalled || !controller.sleepPolicySupported))
                    )
                }
            }

            // Live Endpoint & Traffic when connected
            if controller.tunnelState.isConnected {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("\(controller.metrics.interfaceName) · \(controller.metrics.endpointIP)")
                            .font(.caption.monospaced())
                            .lineLimit(1)
                        Spacer()
                        Button {
                            Task { await controller.checkDDNSNow(reason: "menubar") }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .font(.caption)
                        }
                        .buttonStyle(.plain)
                        .help(t("立即檢查 Endpoint 域名", "Check Endpoint DDNS now"))
                    }
                    HStack(spacing: 12) {
                        Label(LiveTunnelMetrics.formatBytes(controller.metrics.rxBytes), systemImage: "arrow.down")
                        Label(LiveTunnelMetrics.formatBytes(controller.metrics.txBytes), systemImage: "arrow.up")
                    }
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                }
                .padding(8)
                .background(.green.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            // Enabled apps quick launcher
            if !controller.enabledAppRules.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    Text(t("分流應用（\(controller.enabledAppRules.count)）", "Routed Apps (\(controller.enabledAppRules.count))"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    ForEach(controller.enabledAppRules.prefix(5)) { rule in
                        HStack(spacing: 6) {
                            Image(nsImage: controller.appDiscovery.icon(for: rule.path))
                                .resizable()
                                .frame(width: 16, height: 16)
                            Text(rule.name)
                                .font(.caption)
                                .lineLimit(1)
                            Spacer()
                            let st = controller.runningAppStatuses[rule.path]
                            if st?.isInVPNGroup == true {
                                Circle().fill(.green).frame(width: 7, height: 7)
                            }
                            if !rule.isCLI {
                                Button(t("啟動", "Open")) {
                                    Task { await controller.launchAppInTunnel(rule) }
                                }
                                .controlSize(.mini)
                            }
                        }
                    }
                }
            }

            Divider()

            HStack {
                Button(t("開啟主管理視窗", "Open WG-Kuma")) {
                    NSApp.setActivationPolicy(.regular)
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.link)
                Spacer()
                Button(t("結束", "Quit")) {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
            }
            .font(.caption)
        }
        .padding(14)
        .frame(width: 320)
    }

    private var statusDot: some View {
        let color: Color
        switch controller.tunnelState {
        case .connected: color = .green
        case .connecting, .disconnecting: color = .orange
        case .pausedTrustedWiFi: color = .blue
        case .killSwitchActive, .error: color = .red
        case .disconnected: color = .gray
        }
        return Circle()
            .fill(color)
            .frame(width: 11, height: 11)
    }

    private var statusHeadline: String {
        let t = controller.l10n.t
        switch controller.tunnelState {
        case .disconnected: return t("未連線", "Disconnected")
        case .connecting: return t("正在建立隧道...", "Connecting...")
        case .connected: return t("已連線 · ", "Connected · ") + (controller.selectedProfile?.name ?? controller.metrics.profileId)
        case .disconnecting: return t("正在斷開...", "Disconnecting...")
        case .pausedTrustedWiFi(let ssid): return t("信任 Wi-Fi（\(ssid)）已自動關閉", "Trusted Wi-Fi (\(ssid)) paused")
        case .killSwitchActive: return t("斷網保護啟用中", "Kill Switch Active")
        case .error(let msg): return msg
        }
    }

    private var networkIcon: String {
        switch controller.networkMonitor.environment.kind {
        case .wifi: return "wifi"
        case .ethernet: return "cable.connector"
        case .other: return "network"
        case .offline: return "wifi.slash"
        }
    }

    private var networkSummary: String {
        let t = controller.l10n.t
        switch controller.networkMonitor.environment.kind {
        case .wifi(let ssid):
            if let ssid { return "Wi-Fi: \(ssid)" }
            return t("Wi-Fi（未授權定位，無法讀取名稱）", "Wi-Fi (Location permission needed)")
        case .ethernet:
            return t("有線網路 (Ethernet)", "Ethernet")
        case .other:
            return t("其他網路 / 熱點", "Other Network / Hotspot")
        case .offline:
            return t("離線", "Offline")
        }
    }

    private var lidSleepMenuBarNote: (text: String, color: Color)? {
        let t = controller.l10n.t
        if controller.engineInstalled && !controller.sleepPolicySupported {
            return (t("需更新特權引擎", "Engine update required"), .orange)
        }
        guard controller.settings.preventLidSleepOnAC else { return nil }
        if controller.lidSleepPreventionActive {
            return (t("生效中（已接電源）", "Active (AC Power)"), .green)
        }
        if controller.powerSnapshot.source == .battery {
            return (t("已暫停（使用電池）", "Paused (On Battery)"), .orange)
        }
        return (t("等待接通電源", "Waiting for AC Power"), .orange)
    }
}
