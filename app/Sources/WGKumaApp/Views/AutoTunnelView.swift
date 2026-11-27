import SwiftUI
import WGKumaCore

private final class AutoTunnelUIState: ObservableObject {
    @Published var newSSID: String = ""
}

struct AutoTunnelView: View {
    @EnvironmentObject private var controller: TunnelController
    @StateObject private var ui = AutoTunnelUIState()

    var body: some View {
        let t = controller.l10n.t
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Master Switch Card
                VStack(alignment: .leading, spacing: 10) {
                    Toggle(isOn: Binding(
                        get: { controller.settings.autoTunnel.enabled },
                        set: { on in
                            controller.settings.autoTunnel.enabled = on
                            controller.saveSettings()
                            Task { await controller.evaluateAutoTunnel(for: controller.networkMonitor.environment) }
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(t("啟用特定 Wi-Fi 自動開關隧道（Auto-Tunnel）", "Enable Auto-Tunnel by Wi-Fi SSID"))
                                .font(.headline)
                            Text(t(
                                "連上「信任 Wi-Fi」清單時自動關閉隧道並放行直連；連上其他 Wi-Fi 或熱點時自動開啟預設隧道。",
                                "Automatically disconnects & switches apps to direct Wi-Fi on Trusted SSIDs, and auto-connects on untrusted networks."
                            ))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.switch)

                    if controller.autoTunnelSM.isManualOverrideActive {
                        HStack {
                            Image(systemName: "hand.raised.fill")
                                .foregroundStyle(.orange)
                            Text(t("已偵測到手動操作，目前網路下將暫停自動切換，直到網路/Wi-Fi 變更。", "Manual override active until network changes."))
                                .font(.caption)
                            Spacer()
                            Button(t("立即恢復自動控制", "Resume Auto Now")) {
                                Task { await controller.resumeAutoTunnelOverride() }
                            }
                            .controlSize(.small)
                        }
                        .padding(10)
                        .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                .padding(16)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))

                // Location Services & Current Wi-Fi Diagnostics
                VStack(alignment: .leading, spacing: 10) {
                    Label(t("目前 Wi-Fi 與 macOS 定位權限狀態", "Current Wi-Fi & Location Permission"), systemImage: "location.circle")
                        .font(.headline)

                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(t("目前偵測網路：", "Detected Network:") + " " + detectedNetworkDisplay)
                                .font(.callout.weight(.medium))
                            Text(locationHintText)
                                .font(.caption)
                                .foregroundStyle(controller.networkMonitor.isSSIDRedacted ? .orange : .secondary)
                        }
                        Spacer()

                        if let ssid = controller.networkMonitor.environment.currentSSID {
                            let alreadyAdded = controller.settings.autoTunnel.trustedSSIDs.contains {
                                $0.caseInsensitiveCompare(ssid) == .orderedSame
                            }
                            Button(alreadyAdded
                                   ? t("已在信任清單中", "Already Trusted")
                                   : t("+ 加入目前 Wi-Fi（\(ssid)）", "+ Trust \"\(ssid)\"")) {
                                controller.addTrustedSSID(ssid)
                            }
                            .disabled(alreadyAdded)
                        }

                        if controller.networkMonitor.locationAuthState != .authorized {
                            Button(t("請求定位權限", "Request Access")) {
                                controller.networkMonitor.requestLocationPermission()
                            }
                            Button(t("開啟系統定位設定", "Location Settings")) {
                                controller.networkMonitor.openLocationSettings()
                            }
                        }

                        Button {
                            controller.networkMonitor.refreshNow()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                // Trusted Wi-Fi SSID List
                VStack(alignment: .leading, spacing: 10) {
                    Label(t("信任 Wi-Fi 清單（連上時自動關閉隧道）", "Trusted Wi-Fi SSIDs (Auto-Disconnect)"), systemImage: "wifi.exclamationmark")
                        .font(.headline)

                    HStack {
                        TextField(t("輸入 Wi-Fi 名稱（支援萬用字元，例如 Home-* 或 Office_5G）", "Enter Wi-Fi SSID (wildcards supported, e.g. Home-*)"), text: $ui.newSSID)
                            .textFieldStyle(.roundedBorder)
                            .onSubmit {
                                controller.addTrustedSSID(ui.newSSID)
                                ui.newSSID = ""
                            }
                        Button(t("新增", "Add")) {
                            controller.addTrustedSSID(ui.newSSID)
                            ui.newSSID = ""
                        }
                        .disabled(ui.newSSID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    if controller.settings.autoTunnel.trustedSSIDs.isEmpty {
                        Text(t("目前清單為空。新增家裡或公司 Wi-Fi 名稱後，連上該網路便會自動關閉隧道。", "No trusted Wi-Fi networks added yet."))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 6)
                    } else {
                        VStack(spacing: 6) {
                            ForEach(controller.settings.autoTunnel.trustedSSIDs, id: \.self) { ssid in
                                HStack {
                                    Image(systemName: "wifi")
                                        .foregroundStyle(.blue)
                                    Text(ssid)
                                        .font(.body.monospaced())
                                    Spacer()
                                    if let cur = controller.networkMonitor.environment.currentSSID,
                                       GlobMatcher.matches(cur, pattern: ssid, caseInsensitive: controller.settings.autoTunnel.caseInsensitiveMatching) {
                                        Text(t("目前命中", "Matched"))
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(.green.opacity(0.16), in: Capsule())
                                            .foregroundStyle(.green)
                                    }
                                    Button(role: .destructive) {
                                        controller.removeTrustedSSID(ssid)
                                    } label: {
                                        Image(systemName: "minus.circle.fill")
                                            .foregroundStyle(.red)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(.background.opacity(0.7), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))

                // Additional Auto-Tunnel Options
                VStack(alignment: .leading, spacing: 12) {
                    Label(t("進階觸發條件", "Additional Triggers"), systemImage: "slider.horizontal.3")
                        .font(.headline)

                    if !controller.profiles.isEmpty {
                        HStack {
                            Text(t("自動開啟時使用的預設配置檔", "Default Auto-Tunnel Profile"))
                            Spacer()
                            Picker("", selection: Binding(
                                get: { controller.settings.autoTunnel.defaultProfileId ?? controller.profiles.first?.id ?? "" },
                                set: { id in
                                    controller.settings.autoTunnel.defaultProfileId = id
                                    controller.saveSettings()
                                }
                            )) {
                                ForEach(controller.profiles) { p in
                                    Text(p.name).tag(p.id)
                                }
                            }
                            .labelsHidden()
                            .frame(maxWidth: 220)
                        }
                    }

                    Toggle(t("使用有線網路（Ethernet）時自動開啟隧道", "Auto-connect on Wired Ethernet"), isOn: Binding(
                        get: { controller.settings.autoTunnel.connectOnEthernet },
                        set: { val in
                            controller.settings.autoTunnel.connectOnEthernet = val
                            controller.saveSettings()
                            Task { await controller.evaluateAutoTunnel(for: controller.networkMonitor.environment) }
                        }
                    ))

                    Toggle(t("比對 Wi-Fi 名稱時忽略大小寫", "Case-insensitive SSID matching"), isOn: Binding(
                        get: { controller.settings.autoTunnel.caseInsensitiveMatching },
                        set: { val in
                            controller.settings.autoTunnel.caseInsensitiveMatching = val
                            controller.saveSettings()
                        }
                    ))
                }
                .padding(16)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
            }
            .padding(20)
        }
    }

    private var detectedNetworkDisplay: String {
        let t = controller.l10n.t
        switch controller.networkMonitor.environment.kind {
        case .wifi(let ssid):
            return ssid.map { "Wi-Fi: \($0)" } ?? t("Wi-Fi（名稱被系統遮罩）", "Wi-Fi (<redacted>)")
        case .ethernet:
            return t("有線網路 (Ethernet)", "Wired Ethernet")
        case .other:
            return t("其他網路 / 熱點", "Other / Hotspot")
        case .offline:
            return t("離線", "Offline")
        }
    }

    private var locationHintText: String {
        let t = controller.l10n.t
        if controller.networkMonitor.locationAuthState == .authorized {
            return t("定位服務已授權，可即時讀取 Wi-Fi SSID 名稱。", "Location Services authorized; Wi-Fi SSID detection active.")
        }
        return t(
            "macOS 14+ 需要授權定位服務才能讀取 Wi-Fi 名稱；若顯示受遮罩，請至「系統設定 → 隱私權與安全性 → 定位服務」開啟 WG-Kuma。",
            "macOS 14+ requires Location Services permission to read Wi-Fi SSIDs. Enable WG-Kuma in System Settings → Privacy & Security → Location Services."
        )
    }
}
