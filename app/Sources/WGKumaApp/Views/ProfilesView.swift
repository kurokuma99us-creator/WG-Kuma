import SwiftUI
import AppKit
import UniformTypeIdentifiers
import WGKumaCore

private final class ProfilesUIState: ObservableObject {
    @Published var selectedId: String?
    @Published var editorName: String = ""
    @Published var editorRaw: String = ""
    @Published var isCreatingNew: Bool = false
    @Published var validationError: String?
    @Published var saveNotice: String?
}

struct ProfilesView: View {
    @EnvironmentObject private var controller: TunnelController
    @StateObject private var ui = ProfilesUIState()

    private var selectedProfile: WireGuardProfile? {
        controller.profiles.first { $0.id == ui.selectedId }
    }

    var body: some View {
        let t = controller.l10n.t
        HSplitView {
            // Left: profile list
            VStack(spacing: 0) {
                HStack {
                    Button {
                        importFromDisk()
                    } label: {
                        Label(t("匯入 .conf", "Import .conf"), systemImage: "square.and.arrow.down")
                    }
                    Button {
                        startNewProfile()
                    } label: {
                        Label(t("貼上新增", "New"), systemImage: "plus")
                    }
                    Spacer()
                }
                .padding(10)

                Divider()

                if controller.profiles.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "doc.badge.plus")
                            .font(.largeTitle)
                            .foregroundStyle(.secondary)
                        Text(t("尚未匯入任何 WireGuard 配置檔", "No WireGuard Profiles Yet"))
                            .font(.headline)
                        Text(t("點擊上方「匯入 .conf」或「貼上新增」加入自建伺服器設定。", "Import a standard .conf file or paste one directly."))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(24)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(controller.profiles, selection: $ui.selectedId) { profile in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(profile.name)
                                    .font(.headline)
                                Spacer()
                                if controller.settings.selectedProfileId == profile.id {
                                    Text(t("使用中", "Active"))
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(.blue.opacity(0.16), in: Capsule())
                                        .foregroundStyle(.blue)
                                }
                            }
                            Text(profile.parsed.endpointDisplay)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            HStack(spacing: 8) {
                                Text("IP: \(profile.parsed.clientIPv4)")
                                if !profile.parsed.dnsServers.isEmpty {
                                    Text("DNS: \(profile.parsed.dnsServers.joined(separator: ","))")
                                }
                            }
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                        .tag(profile.id)
                    }
                }
            }
            .frame(minWidth: 250, idealWidth: 280)

            // Right: editor & preview
            VStack(alignment: .leading, spacing: 12) {
                if ui.isCreatingNew || selectedProfile != nil {
                    HStack {
                        TextField(t("配置檔名稱（例如：家裡 WireGuard）", "Profile Name"), text: $ui.editorName)
                            .textFieldStyle(.roundedBorder)
                        if let current = selectedProfile, !ui.isCreatingNew {
                            Button(t("設為目前配置", "Set Active")) {
                                controller.settings.selectedProfileId = current.id
                                controller.saveSettings()
                            }
                            .disabled(controller.settings.selectedProfileId == current.id)

                            Button(role: .destructive) {
                                controller.deleteProfile(id: current.id)
                                ui.selectedId = controller.profiles.first?.id
                                syncEditorFromSelection()
                            } label: {
                                Image(systemName: "trash")
                            }
                        }
                    }

                    Text(t("標準 WireGuard 配置內容（私鑰僅以 chmod 600 儲存於 ~/.config/wg-kuma/profiles/）", "WireGuard .conf contents (stored with chmod 600 in ~/.config/wg-kuma/profiles/)"))
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    TextEditor(text: $ui.editorRaw)
                        .font(.system(.body, design: .monospaced))
                        .padding(6)
                        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator, lineWidth: 1))
                        .onChange(of: ui.editorRaw) { newVal in
                            validateLive(newVal)
                        }

                    if let err = ui.validationError {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    } else if let parsed = try? WireGuardConfigParser.parse(ui.editorRaw) {
                        HStack(spacing: 12) {
                            Label(t("配置格式正確", "Valid Config"), systemImage: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                            Text("Endpoint: \(parsed.endpointDisplay)")
                            if !parsed.dnsServers.isEmpty {
                                Text("DNS: \(parsed.dnsServers.joined(separator: ", "))")
                            }
                            if !parsed.searchDomains.isEmpty {
                                Text("Search: \(parsed.searchDomains.joined(separator: ", "))")
                            }
                        }
                        .font(.caption)
                    }

                    HStack {
                        if let notice = ui.saveNotice {
                            Text(notice)
                                .font(.caption)
                                .foregroundStyle(.green)
                        }
                        Spacer()
                        if ui.isCreatingNew {
                            Button(t("取消", "Cancel")) {
                                ui.isCreatingNew = false
                                syncEditorFromSelection()
                            }
                        }
                        Button(t("儲存配置檔", "Save Profile")) {
                            saveCurrentEditor()
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(ui.validationError != nil || ui.editorRaw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                } else {
                    VStack(spacing: 10) {
                        Text(t("選擇左側配置檔進行檢視或編輯，或直接匯入標準 .conf 檔。", "Select a profile to view/edit, or import a standard .conf file."))
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .padding(16)
        }
        .onAppear {
            if ui.selectedId == nil {
                ui.selectedId = controller.settings.selectedProfileId ?? controller.profiles.first?.id
            }
            syncEditorFromSelection()
        }
        .onChange(of: ui.selectedId) { _ in
            ui.isCreatingNew = false
            syncEditorFromSelection()
        }
    }

    private func syncEditorFromSelection() {
        ui.saveNotice = nil
        if let p = selectedProfile {
            ui.editorName = p.name
            ui.editorRaw = p.rawConfig
            validateLive(p.rawConfig)
        } else {
            ui.editorName = ""
            ui.editorRaw = ""
            ui.validationError = nil
        }
    }

    private func startNewProfile() {
        ui.isCreatingNew = true
        ui.saveNotice = nil
        ui.editorName = controller.l10n.t("自建 WireGuard", "My WireGuard")
        ui.editorRaw = """
        [Interface]
        PrivateKey =
        Address = 10.0.0.2/32
        DNS = 10.0.0.1

        [Peer]
        PublicKey =
        Endpoint = vpn.example.com:51820
        AllowedIPs = 0.0.0.0/0
        PersistentKeepalive = 25
        """
        validateLive(ui.editorRaw)
    }

    private func validateLive(_ raw: String) {
        do {
            _ = try WireGuardConfigParser.parse(raw)
            ui.validationError = nil
        } catch {
            ui.validationError = error.localizedDescription
        }
    }

    private func saveCurrentEditor() {
        do {
            let existingId = ui.isCreatingNew ? nil : selectedProfile?.id
            try controller.saveProfile(name: ui.editorName, rawConfig: ui.editorRaw, existingId: existingId)
            ui.isCreatingNew = false
            ui.selectedId = controller.settings.selectedProfileId
            ui.saveNotice = controller.l10n.t("已儲存配置檔", "Profile saved")
        } catch {
            ui.validationError = error.localizedDescription
        }
    }

    private func importFromDisk() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [UTType(filenameExtension: "conf") ?? .plainText, .plainText]
        if panel.runModal() == .OK, let url = panel.url {
            controller.importProfile(url: url)
            ui.selectedId = controller.settings.selectedProfileId
            syncEditorFromSelection()
        }
    }
}
