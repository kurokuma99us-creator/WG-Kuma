import SwiftUI
import WGKumaCore

private final class SettingsUIState: ObservableObject {
    @Published var splitDomainsText: String = ""
    @Published var bypassDomainsText: String = ""
    @Published var tunnelSubnetsText: String = ""
    @Published var showUninstallConfirm: Bool = false
}

struct SettingsView: View {
    @EnvironmentObject private var controller: TunnelController
    @StateObject private var ui = SettingsUIState()

    var body: some View {
        let t = controller.l10n.t
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // DNS & DDNS Section
                VStack(alignment: .leading, spacing: 12) {
                    Label(t("DNS 分流與 Endpoint DDNS 更新", "DNS Routing & Endpoint DDNS"), systemImage: "network.badge.shield.half.filled")
                        .font(.headline)

                    Text(t(
                        "解析配置檔的 Endpoint 域名時，永遠透過底層物理網卡的系統 DNS（IP_BOUND_IF）；隧道內 App 直連的 53 埠查詢會於 wireguard-go 內自動導向 .conf DNS。",
                        "Endpoint hostnames are always resolved over the physical interface's system DNS (IP_BOUND_IF). Direct port-53 queries from routed apps are DNAT'd inside wireguard-go to the .conf DNS."
                    ))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                    HStack {
                        Text(t("系統 mDNSResponder 策略", "mDNSResponder DNS Policy"))
                        Spacer()
                        Picker("", selection: Binding(
                            get: { controller.settings.dnsMode },
                            set: { d in Task { await controller.setDNSMode(d) } }
                        )) {
                            Text(t("Split-DNS（推薦，不影響非隧道 App 速度）", "Split-DNS (Fast Local Apps)")).tag(DNSMode.split)
                            Text(t("嚴格隧道 DNS（127.0.0.53 全代理防洩漏）", "Strict Tunnel DNS (Zero Leak)")).tag(DNSMode.strict)
                        }
                        .labelsHidden()
                        .frame(maxWidth: 330)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(t("Split-DNS 額外走隧道 DNS 的網域後綴（以逗號分隔，如 home.arpa, corp.lan）", "Split-DNS domain suffixes (comma-separated, e.g. home.arpa, corp.lan)"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack {
                            TextField("home.arpa, corp.internal", text: $ui.splitDomainsText)
                                .textFieldStyle(.roundedBorder)
                            Button(t("套用", "Apply")) {
                                controller.settings.splitDNSDomains = parseCSV(ui.splitDomainsText)
                                Task { await controller.applyLiveDNSConfig() }
                            }
                        }
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(t("嚴格隧道 DNS 模式下繞過隧道走系統 DNS 的網域（Endpoint 域名會自動包含）", "Strict DNS bypass domains resolved via physical DNS (Endpoint host auto-included)"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack {
                            TextField("ddns.example.com, local", text: $ui.bypassDomainsText)
                                .textFieldStyle(.roundedBorder)
                            Button(t("套用", "Apply")) {
                                controller.settings.bypassDNSDomains = parseCSV(ui.bypassDomainsText)
                                Task { await controller.applyLiveDNSConfig() }
                            }
                        }
                    }

                    Divider()

                    HStack {
                        Text(t("Endpoint DDNS 定時檢查間隔（秒）", "Endpoint DDNS Check Interval (seconds)"))
                        Spacer()
                        Stepper(
                            "\(controller.settings.ddnsCheckIntervalSeconds)s",
                            value: Binding(
                                get: { controller.settings.ddnsCheckIntervalSeconds },
                                set: { val in
                                    controller.settings.ddnsCheckIntervalSeconds = val
                                    controller.saveSettings()
                                }
                            ),
                            in: 15...3600,
                            step: 15
                        )
                    }
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                // Kill Switch & General Preferences
                VStack(alignment: .leading, spacing: 12) {
                    Label(t("入站連入、內網網段與斷網保護", "Inbound Access, Subnets & Kill Switch"), systemImage: "gearshape.2")
                        .font(.headline)

                    Toggle(isOn: Binding(
                        get: { controller.settings.allowInboundTunnel },
                        set: { on in Task { await controller.setAllowInboundTunnel(on) } }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("允許透過隧道連入這台 Mac（SSH / 螢幕共享 / Ping）", "Allow Inbound Connections to This Mac via Tunnel (SSH / VNC / Ping)"))
                            Text(t(
                                "按應用分流模式下，自動將從本機隧道 IP 回覆的封包原路送回 utun，讓外部裝置（如你的 Windows）隨時可 SSH 連入這台 Mac。",
                                "Automatically routes replies from this Mac's tunnel IP back through utun in Per-App mode so remote peers can SSH/VNC into this Mac."
                            ))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(t("白名單模式額外走隧道的內網網段（選填，以逗號分隔，如 192.168.50.0/24, 10.6.0.0/24）", "Extra Tunnel Subnets in Per-App Mode (optional CIDRs, e.g. 192.168.50.0/24, 10.6.0.0/24)"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack {
                            TextField("192.168.50.0/24, 10.6.0.0/24", text: $ui.tunnelSubnetsText)
                                .textFieldStyle(.roundedBorder)
                            Button(t("套用", "Apply")) {
                                controller.settings.tunnelSubnets = parseCSV(ui.tunnelSubnetsText)
                                Task { await controller.applyLiveDNSConfig() }
                            }
                        }
                    }

                    Divider()

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("手動斷開隧道時的 App 網路行為", "Manual Disconnect Behavior"))
                            Text(t(
                                "註：意外斷線一律強制觸發 Kill Switch；進入信任 Wi-Fi 一律自動放行直連。",
                                "Note: Unexpected drops always trigger Kill Switch; Trusted Wi-Fi always releases to direct."
                            ))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("", selection: Binding(
                            get: { controller.settings.manualDisconnectPolicy },
                            set: { p in
                                controller.settings.manualDisconnectPolicy = p
                                controller.saveSettings()
                            }
                        )) {
                            Text(t("自動放行直連（免重開 App）", "Release to Direct")).tag(ManualDisconnectPolicy.releaseDirect)
                            Text(t("維持 Kill Switch 阻斷", "Keep Kill Switch")).tag(ManualDisconnectPolicy.keepKillSwitch)
                        }
                        .labelsHidden()
                        .frame(maxWidth: 230)
                    }

                    Toggle(t("登入 macOS 時自動啟動 WG-Kuma", "Launch WG-Kuma at Login"), isOn: Binding(
                        get: { controller.settings.launchAtLogin },
                        set: { on in controller.setLaunchAtLogin(on) }
                    ))

                    HStack {
                        Text(t("介面語言", "Interface Language"))
                        Spacer()
                        Picker("", selection: Binding(
                            get: { controller.settings.language },
                            set: { lang in
                                controller.settings.language = lang
                                controller.saveSettings()
                            }
                        )) {
                            Text(t("跟隨系統", "System Default")).tag(AppLanguage.system)
                            Text("繁體中文").tag(AppLanguage.zhHant)
                            Text("English").tag(AppLanguage.en)
                        }
                        .labelsHidden()
                        .frame(maxWidth: 180)
                    }
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                // Power & Clamshell Sleep Section
                VStack(alignment: .leading, spacing: 12) {
                    Label(t("電源與合蓋防休眠", "Power & Clamshell Sleep"), systemImage: "bolt.fill")
                        .font(.headline)

                    Toggle(isOn: Binding(
                        get: { controller.settings.preventLidSleepOnAC },
                        set: { on in Task { await controller.setPreventLidSleepOnAC(on) } }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("接通電源時防止 MacBook 合蓋休眠", "Prevent MacBook Lid-Close Sleep on AC Power"))
                            Text(t(
                                "僅在接通電源（AC）時透過 pmset disablesleep 阻止合蓋休眠，方便遠端 SSH 與維持隧道連線；拔除電源改用電池、關閉開關或結束 WG-Kuma 時皆會自動還原正常休眠（內建根權限看門狗防當機殘留）。",
                                "Uses pmset disablesleep only while AC power is connected so your MacBook stays reachable via SSH and WireGuard with the lid closed. Automatically restores normal sleep on battery power, when toggled off, or when WG-Kuma quits (backed by a root safety watchdog)."
                            ))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)
                    .disabled(
                        controller.isUpdatingSleepPolicy ||
                        (!controller.settings.preventLidSleepOnAC && (!controller.engineInstalled || !controller.sleepPolicySupported))
                    )

                    HStack(spacing: 10) {
                        Image(systemName: powerSourceIcon)
                            .foregroundStyle(controller.powerSnapshot.source == .ac ? .green : .orange)
                        Text(powerSourceStatusText)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(sleepPolicyStateLabel)
                            .font(.caption2)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(sleepPolicyStateColor.opacity(0.16), in: Capsule())
                            .foregroundStyle(sleepPolicyStateColor)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(.background.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))

                    if controller.engineInstalled && !controller.sleepPolicySupported {
                        HStack(spacing: 8) {
                            Image(systemName: "arrow.up.circle.fill")
                                .foregroundStyle(.orange)
                            Text(t("需要更新特權引擎至最新版本才能免密碼控制合蓋休眠策略。", "Upgrade the privileged engine to enable passwordless lid-close sleep control."))
                                .font(.caption)
                            Spacer()
                            Button(t("立即更新引擎", "Upgrade Engine")) {
                                Task { await controller.installEngine() }
                            }
                            .controlSize(.small)
                            .disabled(controller.isBusy)
                        }
                        .padding(10)
                        .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                // Privileged Engine Lifecycle
                VStack(alignment: .leading, spacing: 10) {
                    Label(t("特權引擎管理", "Privileged Engine"), systemImage: "lock.shield")
                        .font(.headline)

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(controller.engineInstalled
                                 ? t("狀態：已安裝（版本 \(controller.engine.installedVersion() ?? "?")）", "Status: Installed (v\(controller.engine.installedVersion() ?? "?"))")
                                 : t("狀態：尚未安裝", "Status: Not Installed"))
                                .font(.callout.weight(.medium))
                            Text("/Library/Application Support/WG-Kuma/engine · Anchor: com.apple/wg-kuma")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()

                        Button(controller.engineInstalled ? t("重新安裝引擎", "Reinstall") : t("安裝特權引擎", "Install Engine")) {
                            Task { await controller.installEngine() }
                        }
                        .disabled(controller.isBusy)

                        if controller.engineInstalled {
                            Button(t("徹底移除引擎", "Uninstall Engine"), role: .destructive) {
                                ui.showUninstallConfirm = true
                            }
                            .disabled(controller.isBusy)
                        }
                    }
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
            }
            .padding(20)
        }
        .onAppear {
            ui.splitDomainsText = controller.settings.splitDNSDomains.joined(separator: ", ")
            ui.bypassDomainsText = controller.settings.bypassDNSDomains.joined(separator: ", ")
            ui.tunnelSubnetsText = controller.settings.tunnelSubnets.joined(separator: ", ")
        }
        .alert(
            t("確定要徹底移除特權引擎？", "Uninstall Privileged Engine?"),
            isPresented: $ui.showUninstallConfirm
        ) {
            Button(t("移除", "Uninstall"), role: .destructive) {
                Task { await controller.uninstallEngine() }
            }
            Button(t("取消", "Cancel"), role: .cancel) {}
        } message: {
            Text(t(
                "這會關閉隧道、還原系統休眠設定與所有路由/DNS、清除 com.apple/wg-kuma 防火牆規則、移除 wgk_* 群組與 sudoers 規則（你儲存的 .conf 配置檔仍會保留在 ~/.config/wg-kuma）。",
                "This stops the tunnel, restores system sleep policy, routes and DNS, removes the com.apple/wg-kuma PF anchor, wgk_* groups, and sudoers entry. Your .conf files in ~/.config/wg-kuma are preserved."
            ))
        }
    }

    private func parseCSV(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
    }

    private var powerSourceIcon: String {
        switch controller.powerSnapshot.source {
        case .ac: return "bolt.fill"
        case .battery: return "battery.50"
        case .unknown: return "questionmark.circle"
        }
    }

    private var powerSourceStatusText: String {
        let t = controller.l10n.t
        let ps = controller.powerSnapshot
        switch ps.source {
        case .ac:
            if let pct = ps.batteryPercent, ps.hasBattery {
                return t("目前供電：已接通電源（AC · 電量 \(pct)%）", "Current Power: AC Adapter (\(pct)%)")
            }
            return t("目前供電：已接通電源（AC）", "Current Power: AC Adapter")
        case .battery:
            if let pct = ps.batteryPercent {
                return t("目前供電：電池供電（電量 \(pct)%）", "Current Power: Battery (\(pct)%)")
            }
            return t("目前供電：電池供電", "Current Power: Battery")
        case .unknown:
            return t("目前供電：未知", "Current Power: Unknown")
        }
    }

    private var sleepPolicyStateLabel: String {
        let t = controller.l10n.t
        if !controller.engineInstalled {
            return t("未安裝引擎", "No Engine")
        }
        if !controller.sleepPolicySupported {
            return t("需更新引擎", "Upgrade Required")
        }
        guard controller.settings.preventLidSleepOnAC else {
            return t("正常休眠", "Normal Sleep")
        }
        if controller.lidSleepPreventionActive {
            return t("防休眠生效中", "Awake Active")
        }
        if controller.powerSnapshot.source == .battery {
            return t("待機（電池模式已還原休眠）", "Standby (Battery)")
        }
        return t("等待接通電源", "Waiting for AC")
    }

    private var sleepPolicyStateColor: Color {
        if !controller.engineInstalled || !controller.sleepPolicySupported {
            return .orange
        }
        guard controller.settings.preventLidSleepOnAC else { return .secondary }
        return controller.lidSleepPreventionActive ? .green : .orange
    }
}
