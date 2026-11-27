import Foundation
import WGKumaCore

/// Owns WireGuard `.conf` profile CRUD and maintains valid active/default profile selections.
@MainActor
public final class ProfileCoordinator {
    private let store: ProfileStoring

    public init(store: ProfileStoring) {
        self.store = store
    }

    public func reload(settings: inout AppSettings) -> [WireGuardProfile] {
        let loaded = store.loadAll()
        if settings.selectedProfileId == nil || !loaded.contains(where: { $0.id == settings.selectedProfileId }) {
            settings.selectedProfileId = loaded.first?.id
        }
        if settings.autoTunnel.defaultProfileId == nil || !loaded.contains(where: { $0.id == settings.autoTunnel.defaultProfileId }) {
            settings.autoTunnel.defaultProfileId = settings.selectedProfileId
        }
        return loaded
    }

    public func importFile(url: URL, settings: inout AppSettings) throws -> (created: WireGuardProfile, all: [WireGuardProfile]) {
        let created = try store.importFile(url: url)
        let all = reload(settings: &settings)
        settings.selectedProfileId = created.id
        if settings.autoTunnel.defaultProfileId == nil {
            settings.autoTunnel.defaultProfileId = created.id
        }
        return (created, all)
    }

    public func save(name: String, rawConfig: String, existingId: String?, settings: inout AppSettings) throws -> (saved: WireGuardProfile, all: [WireGuardProfile]) {
        let saved = try store.save(name: name, rawConfig: rawConfig, existingId: existingId)
        let all = reload(settings: &settings)
        settings.selectedProfileId = saved.id
        if settings.autoTunnel.defaultProfileId == nil {
            settings.autoTunnel.defaultProfileId = saved.id
        }
        return (saved, all)
    }

    public func delete(id: String, settings: inout AppSettings) throws -> [WireGuardProfile] {
        try store.delete(id: id)
        if settings.autoTunnel.defaultProfileId == id {
            settings.autoTunnel.defaultProfileId = nil
        }
        return reload(settings: &settings)
    }
}
