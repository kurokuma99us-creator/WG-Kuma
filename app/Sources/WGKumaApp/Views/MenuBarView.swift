import SwiftUI
import AppKit
import WGKumaCore

struct MenuBarView: View {
    @EnvironmentObject private var controller: TunnelController
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let l10n = controller.l10n
        let t = l10n.t
        let dotColor = TunnelPresentation.stateTone(for: controller.tunnelState).swiftUIColor
        let headline = TunnelPresentation.menuBarHeadline(
            for: controller.tunnelState,
            selectedProfileName: controller.selectedProfile?.name,
            metricsProfileId: controller.metrics.profileId,
            l10n: l10n
        )
        let lidNote = TunnelPresentation.lidSleepMenuBarNote(
            engineInstalled: controller.engineInstalled,
            sleepPolicySupported: controller.sleepPolicySupported,
            featureEnabled: controller.settings.preventLidSleepOnAC,
            active: controller.lidSleepPreventionActive,
            powerSource: controller.powerSnapshot.source,
            l10n: l10n
        )

        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 11, height: 11)
                VStack(alignment: .leading, spacing: 2) {
                    Text("WG-Kuma")
                        .font(.headline)
                    Text(headline)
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

            if !controller.engineInstalled || controller.engineNeedsUpgrade {
                HStack(spacing: 8) {
                    Image(systemName: "wrench.and.screwdriver.fill")
                        .foregroundStyle(.orange)
                    Text(controller.engineNeedsUpgrade
                         ? t("特權引擎需更新至 v\(EngineConstants.engineVersion)", "Privileged engine update available")
                         : t("尚未安裝特權引擎，請先授權安裝", "Privileged engine not installed yet"))
                        .font(.caption)
                    Spacer()
                    Button(controller.engineNeedsUpgrade ? t("更新", "Upgrade") : t("安裝", "Install")) {
                        Task { await controller.installEngine() }
                    }
                    .controlSize(.small)
                }
                .padding(8)
                .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            HStack(spacing: 8) {
                Image(systemName: TunnelPresentation.networkIcon(for: controller.networkMonitor.environment))
                    .foregroundStyle(.secondary)
                Text(TunnelPresentation.networkSummary(for: controller.networkMonitor.environment, l10n: l10n))
                    .font(.caption)
                    .lineLimit(1)
                Spacer()
                if controller.isManualAutoTunnelOverrideActive {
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

            if !controller.profiles.isEmpty {
                HStack {
                    Text(t("配置檔", "Profile"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Picker("", selection: Binding(
                        get: { controller.settings.selectedProfileId ?? controller.profiles.first?.id ?? "" },
                        set: { newId in controller.selectProfile(newId) }
                    )) {
                        ForEach(controller.profiles) { p in
                            Text(p.name).tag(p.id)
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 185)
                }
            }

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
                        if let note = lidNote {
                            Text(note.text)
                                .font(.caption2)
                                .foregroundStyle(note.tone.swiftUIColor)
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
}
