import Foundation
import WGKumaCore

final class ProfileStore {
    private struct ProfileMetadata: Codable {
        var displayNames: [String: String]
    }

    let configDir: URL
    let profilesDir: URL
    private let metaURL: URL

    init() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        self.configDir = home.appendingPathComponent(".config/wg-kuma", isDirectory: true)
        self.profilesDir = configDir.appendingPathComponent("profiles", isDirectory: true)
        self.metaURL = configDir.appendingPathComponent("profiles-meta.json")
        ensureDirectories()
    }

    private func ensureDirectories() {
        let fm = FileManager.default
        try? fm.createDirectory(at: profilesDir, withIntermediateDirectories: true)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: configDir.path)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: profilesDir.path)
    }

    private func loadMetadata() -> ProfileMetadata {
        guard let data = try? Data(contentsOf: metaURL),
              let meta = try? JSONDecoder().decode(ProfileMetadata.self, from: data) else {
            return ProfileMetadata(displayNames: [:])
        }
        return meta
    }

    private func saveMetadata(_ meta: ProfileMetadata) {
        ensureDirectories()
        if let data = try? JSONEncoder().encode(meta) {
            try? data.write(to: metaURL, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: metaURL.path)
        }
    }

    func loadAll() -> [WireGuardProfile] {
        ensureDirectories()
        let meta = loadMetadata()
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(at: profilesDir, includingPropertiesForKeys: [.contentModificationDateKey]) else {
            return []
        }

        var profiles: [WireGuardProfile] = []
        for url in files where url.pathExtension.lowercased() == "conf" {
            let id = url.deletingPathExtension().lastPathComponent
            guard let raw = try? String(contentsOf: url, encoding: .utf8),
                  let parsed = try? WireGuardConfigParser.parse(raw) else {
                continue
            }
            let modDate = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? Date()
            let displayName = meta.displayNames[id] ?? id
            profiles.append(WireGuardProfile(id: id, name: displayName, rawConfig: raw, parsed: parsed, updatedAt: modDate))
        }
        return profiles.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    @discardableResult
    func save(name: String, rawConfig: String, existingId: String? = nil) throws -> WireGuardProfile {
        ensureDirectories()
        let parsed = try WireGuardConfigParser.parse(rawConfig)

        var id: String
        if let existingId, !existingId.isEmpty {
            id = existingId
        } else {
            let base = WireGuardConfigParser.sanitizeProfileId(name)
            id = base
            var suffix = 2
            while FileManager.default.fileExists(atPath: profilesDir.appendingPathComponent("\(id).conf").path) {
                id = "\(base)-\(suffix)"
                suffix += 1
            }
        }

        let targetURL = profilesDir.appendingPathComponent("\(id).conf")
        let normalized = rawConfig.replacingOccurrences(of: "\r\n", with: "\n")
        try normalized.write(to: targetURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: targetURL.path)

        var meta = loadMetadata()
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        meta.displayNames[id] = cleanName.isEmpty ? id : cleanName
        saveMetadata(meta)

        return WireGuardProfile(id: id, name: meta.displayNames[id] ?? id, rawConfig: normalized, parsed: parsed, updatedAt: Date())
    }

    @discardableResult
    func importFile(url: URL) throws -> WireGuardProfile {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let raw = try String(contentsOf: url, encoding: .utf8)
        let defaultName = url.deletingPathExtension().lastPathComponent
        return try save(name: defaultName, rawConfig: raw, existingId: nil)
    }

    func delete(id: String) throws {
        let targetURL = profilesDir.appendingPathComponent("\(id).conf")
        if FileManager.default.fileExists(atPath: targetURL.path) {
            try FileManager.default.removeItem(at: targetURL)
        }
        var meta = loadMetadata()
        meta.displayNames.removeValue(forKey: id)
        saveMetadata(meta)
    }
}
