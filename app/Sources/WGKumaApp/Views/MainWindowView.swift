import SwiftUI
import WGKumaCore
import WGKumaAppCore

enum SidebarSection: String, CaseIterable, Identifiable {
    case dashboard
    case apps
    case profiles
    case autoTunnel
    case settings
    case logs

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .dashboard: return "gauge.with.dots.needle.33percent"
        case .apps: return "square.grid.2x2"
        case .profiles: return "doc.text"
        case .autoTunnel: return "wifi.router"
        case .settings: return "gearshape"
        case .logs: return "terminal"
        }
    }

    func title(_ l10n: L10n) -> String {
        switch self {
        case .dashboard: return l10n.t("總覽", "Dashboard")
        case .apps: return l10n.t("應用分流", "Split Apps")
        case .profiles: return l10n.t("配置檔", "Profiles")
        case .autoTunnel: return l10n.t("自動隧道", "Auto-Tunnel")
        case .settings: return l10n.t("DNS 與設定", "DNS & Settings")
        case .logs: return l10n.t("即時日誌", "Logs")
        }
    }
}

private final class MainWindowState: ObservableObject {
    @Published var selection: SidebarSection = .dashboard
}

struct MainWindowView: View {
    @EnvironmentObject private var controller: TunnelController
    @StateObject private var ui = MainWindowState()

    var body: some View {
        let l10n = controller.l10n
        NavigationSplitView {
            List(SidebarSection.allCases, selection: $ui.selection) { sec in
                Label(sec.title(l10n), systemImage: sec.icon)
                    .tag(sec)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 195)
            .listStyle(.sidebar)
        } detail: {
            VStack(spacing: 0) {
                if !controller.engineInstalled || controller.engineNeedsUpgrade {
                    engineInstallBanner
                }
                if let err = controller.lastErrorMessage {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                        Text(err)
                            .font(.callout)
                            .lineLimit(2)
                        Spacer()
                        Button {
                            controller.dismissError()
                        } label: {
                            Image(systemName: "xmark")
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(.red.opacity(0.1))
                }

                Group {
                    switch ui.selection {
                    case .dashboard: DashboardView(selection: $ui.selection)
                    case .apps: AppsSplitView()
                    case .profiles: ProfilesView()
                    case .autoTunnel: AutoTunnelView()
                    case .settings: SettingsView()
                    case .logs: LogsView()
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .alert(item: $controller.pendingRelaunch) { prompt in
            Alert(
                title: Text(l10n.t("需要重新啟動「\(prompt.rule.name)」一次", "Restart \(prompt.rule.name) Once")),
                message: Text(l10n.t(
                    "macOS 行程的 Unix 群組只能在啟動時套用。立即重啟一次後，該 App 就會進入分流群組，之後開關分流或進出信任 Wi-Fi 都不需再重啟。",
                    "macOS assigns Unix groups at launch. Restarting once tags the app into its split-tunnel group; future toggles and Trusted Wi-Fi switches are instant."
                )),
                primaryButton: .default(Text(l10n.t("立即重啟並分流", "Restart & Tunnel"))) {
                    Task { await controller.relaunchAppInTunnel(prompt.rule) }
                },
                secondaryButton: .cancel(Text(l10n.t("下次啟動再套用", "Apply on Next Launch")))
            )
        }
    }

    private var engineInstallBanner: some View {
        let t = controller.l10n.t
        return HStack(spacing: 12) {
            Image(systemName: "lock.shield.fill")
                .font(.title3)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text(controller.engineNeedsUpgrade
                     ? t("特權引擎有新版本（v\(EngineConstants.engineVersion)）可更新", "Privileged Engine v\(EngineConstants.engineVersion) Update Available")
                     : t("首次使用需安裝特權網路引擎", "One-Time Privileged Engine Setup Required"))
                    .font(.headline)
                Text(t(
                    "安裝至 /Library/Application Support/WG-Kuma/engine 並設定限定 sudoers，之後所有隧道操作、DDNS 更新與 Wi-Fi 自動切換皆免密碼。",
                    "Installs the native root-owned engine to /Library/Application Support/WG-Kuma/engine with a tightly scoped sudoers rule."
                ))
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer()
            Button(controller.engineNeedsUpgrade ? t("立即更新", "Upgrade") : t("授權安裝引擎", "Install Engine")) {
                Task { await controller.installEngine() }
            }
            .buttonStyle(.borderedProminent)
            .disabled(controller.isBusy)
        }
        .padding(12)
        .background(.orange.opacity(0.12))
    }
}
