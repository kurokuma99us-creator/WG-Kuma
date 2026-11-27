import SwiftUI
import WGKumaCore

struct DashboardView: View {
    @EnvironmentObject private var controller: TunnelController
    @Binding var selection: SidebarSection

    var body: some View {
        let l10n = controller.l10n
        let t = l10n.t
        let stateColor = TunnelPresentation.stateTone(for: controller.tunnelState).swiftUIColor
        let stateIcon = TunnelPresentation.stateIcon(for: controller.tunnelState)
        let stateTitle = TunnelPresentation.stateTitle(for: controller.tunnelState, l10n: l10n)
        let stateSubtitle = TunnelPresentation.stateSubtitle(
            for: controller.tunnelState,
            routingMode: controller.settings.routingMode,
            enabledAppsCount: controller.enabledAppRules.count,
            metrics: controller.metrics,
            selectedProfile: controller.selectedProfile,
            l10n: l10n
        )
        let lidBadge = TunnelPresentation.lidSleepBadge(
            engineInstalled: controller.engineInstalled,
            sleepPolicySupported: controller.sleepPolicySupported,
            featureEnabled: controller.settings.preventLidSleepOnAC,
            active: controller.lidSleepPreventionActive,
            powerSource: controller.powerSnapshot.source,
            l10n: l10n
        )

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
                                set: { newId in controller.selectProfile(newId) }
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

                    cardBox(title: t("目前網路與自動隧道", "Network & Auto-Tunnel"), icon: "wifi") {
                        infoRow(t("網路環境", "Network"), TunnelPresentation.networkSummary(for: controller.networkMonitor.environment, compact: true, l10n: l10n))
                        infoRow(t("自動開關", "Auto-Tunnel"), controller.settings.autoTunnel.enabled
                                ? t("已啟用（\(controller.settings.autoTunnel.trustedSSIDs.count) 個信任 Wi-Fi）", "Enabled (\(controller.settings.autoTunnel.trustedSSIDs.count) trusted)")
                                : t("未啟用", "Disabled"))
                        if controller.isManualAutoTunnelOverrideActive {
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

                    cardBox(title: t("隧道狀態與流量", "Tunnel Metrics"), icon: "waveform.path.ecg") {
                        infoRow(t("虛擬網卡", "Interface"), controller.tunnelState.isConnected ? controller.metrics.interfaceName : "—")
                        infoRow(t("下載流量 (RX)", "Received"), LiveTunnelMetrics.formatBytes(controller.metrics.rxBytes))
                        infoRow(t("上傳流量 (TX)", "Sent"), LiveTunnelMetrics.formatBytes(controller.metrics.txBytes))
                        infoRow(t("最新握手", "Handshake"), TunnelPresentation.handshakeText(latestHandshake: controller.metrics.latestHandshake, l10n: l10n))
                    }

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
                            Text(lidBadge.text)
                                .font(.caption2)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(lidBadge.tone.swiftUIColor.opacity(0.15), in: Capsule())
                                .foregroundStyle(lidBadge.tone.swiftUIColor)
                        }
                        Text(TunnelPresentation.powerSummary(snapshot: controller.powerSnapshot, includeRestoreHint: true, l10n: l10n))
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
}
