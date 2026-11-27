import SwiftUI
import AppKit
import WGKumaCore

private final class AppsSplitState: ObservableObject {
    @Published var searchText = ""
    @Published var showEnabledOnly = false
}

struct AppsSplitView: View {
    @EnvironmentObject private var controller: TunnelController
    @StateObject private var ui = AppsSplitState()

    private var filteredApps: [DiscoveredApp] {
        let query = ui.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return controller.discoveredApps.filter { app in
            if ui.showEnabledOnly && !controller.rule(for: app).enabled {
                return false
            }
            if query.isEmpty { return true }
            return app.name.lowercased().contains(query) ||
                (app.bundleIdentifier?.lowercased().contains(query) ?? false)
        }
    }

    private var customRules: [AppRule] {
        let discoveredPaths = Set(controller.discoveredApps.map(\.path))
        return controller.settings.appRules.filter { !discoveredPaths.contains($0.path) }
    }

    var body: some View {
        let t = controller.l10n.t
        VStack(spacing: 0) {
            // Top Toolbar
            VStack(spacing: 10) {
                HStack {
                    TextField(t("搜尋應用程式名稱或 Bundle ID...", "Search apps..."), text: $ui.searchText)
                        .textFieldStyle(.roundedBorder)

                    Toggle(t("僅顯示已勾選", "Enabled Only"), isOn: $ui.showEnabledOnly)
                        .toggleStyle(.checkbox)

                    Button {
                        pickCustomBinaryOrApp()
                    } label: {
                        Label(t("新增自訂 App / CLI", "Add Custom App / CLI"), systemImage: "plus")
                    }

                    Button {
                        controller.refreshInstalledApps()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .help(t("重新掃描已安裝應用", "Rescan applications"))
                }

                HStack(spacing: 16) {
                    Toggle(t("允許隧道內 App 直連區域網路 (LAN / 印表機 / NAS)", "Allow Local Network (LAN) Access"), isOn: Binding(
                        get: { controller.settings.allowLocalNetwork },
                        set: { val in Task { await controller.setAllowLocalNetwork(val) } }
                    ))
                    .font(.caption)

                    Toggle(t("勾選執行中 App 時自動重啟進入群組（免詢問）", "Auto-restart running apps to join group"), isOn: Binding(
                        get: { controller.settings.autoRelaunchRunningApps },
                        set: { val in
                            controller.settings.autoRelaunchRunningApps = val
                            controller.saveSettings()
                        }
                    ))
                    .font(.caption)
                    Spacer()
                }
            }
            .padding(14)
            .background(.quaternary.opacity(0.25))

            Divider()

            List {
                if !customRules.isEmpty {
                    Section(t("自訂應用與 CLI 工具", "Custom Apps & CLI Binaries")) {
                        ForEach(customRules) { rule in
                            HStack(spacing: 10) {
                                Image(nsImage: controller.appDiscovery.icon(for: rule.path))
                                    .resizable()
                                    .frame(width: 26, height: 26)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(rule.name).font(.body.weight(.medium))
                                    Text("\(rule.path) · \(rule.groupName)")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Toggle("", isOn: Binding(
                                    get: { rule.enabled },
                                    set: { on in Task { await controller.toggleRule(rule, enabled: on) } }
                                ))
                                .labelsHidden()
                                .toggleStyle(.switch)

                                Button(role: .destructive) {
                                    Task { await controller.removeCustomRule(rule) }
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.plain)
                                .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                Section(t("已安裝的 macOS 應用程式", "Installed macOS Applications")) {
                    ForEach(filteredApps) { app in
                        let r = controller.rule(for: app)
                        let status = controller.runningAppStatuses[app.path]
                        HStack(spacing: 10) {
                            Image(nsImage: controller.appDiscovery.icon(for: app.path))
                                .resizable()
                                .frame(width: 28, height: 28)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(app.name)
                                        .font(.body.weight(.medium))
                                    if app.isUnsupportedWebKit {
                                        Text(t("僅全域模式支援", "Global Mode Only"))
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(.orange.opacity(0.16), in: Capsule())
                                            .foregroundStyle(.orange)
                                    } else if status?.isInVPNGroup == true {
                                        Text(t("已在分流群組中", "In VPN Group"))
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(.green.opacity(0.16), in: Capsule())
                                            .foregroundStyle(.green)
                                    } else if r.enabled && status?.isRunning == true {
                                        Text(t("需重啟一次套用", "Restart to Apply"))
                                            .font(.caption2)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(.yellow.opacity(0.22), in: Capsule())
                                            .foregroundStyle(.orange)
                                    }
                                }
                                Text(app.bundleIdentifier ?? app.path)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }

                            Spacer()

                            if r.enabled && !app.isUnsupportedWebKit {
                                if status?.isRunning == true && status?.isInVPNGroup == false {
                                    Button(t("重啟並分流", "Restart in VPN")) {
                                        Task { await controller.relaunchAppInTunnel(r) }
                                    }
                                    .controlSize(.small)
                                } else {
                                    Button(t("透過隧道啟動", "Launch")) {
                                        Task { await controller.launchAppInTunnel(r) }
                                    }
                                    .controlSize(.small)
                                }
                            }

                            Toggle("", isOn: Binding(
                                get: { r.enabled },
                                set: { on in Task { await controller.setAppEnabled(app, enabled: on) } }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .disabled(app.isUnsupportedWebKit || !controller.engineInstalled)
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
        }
    }

    private func pickCustomBinaryOrApp() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = controller.l10n.t("加入分流", "Add Target")
        if panel.runModal() == .OK, let url = panel.url {
            Task { await controller.addCustomTarget(url: url) }
        }
    }
}
