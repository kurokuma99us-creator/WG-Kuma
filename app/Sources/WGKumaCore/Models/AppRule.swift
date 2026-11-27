import Foundation
import CryptoKit

public struct AppRule: Identifiable, Codable, Equatable, Hashable, Sendable {
    public var id: String { path }
    public var bundleIdentifier: String?
    public var name: String
    public var path: String
    public var isCLI: Bool
    public var enabled: Bool
    public var groupName: String

    public init(
        bundleIdentifier: String?,
        name: String,
        path: String,
        isCLI: Bool = false,
        enabled: Bool = false,
        groupName: String? = nil
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.name = name
        self.path = path
        self.isCLI = isCLI
        self.enabled = enabled
        let key = (bundleIdentifier?.isEmpty == false ? bundleIdentifier! : path).lowercased()
        self.groupName = groupName ?? AppRule.makeGroupName(for: key)
    }

    /// Generates a deterministic WG-Kuma Unix group name `wgk_<12hex>` shared with
    /// `WGKumaEngineCore` and `engine/wgk-run.c`.
    public static func makeGroupName(for identifier: String) -> String {
        let digest = SHA256.hash(data: Data(identifier.utf8))
        let hex = digest.prefix(6).map { String(format: "%02x", $0) }.joined()
        return "\(EngineConstants.groupPrefix)\(hex)"
    }

    public static func isValidGroupName(_ name: String) -> Bool {
        guard name.count == EngineConstants.groupNameLength,
              name.hasPrefix(EngineConstants.groupPrefix) else {
            return false
        }
        return name.dropFirst(EngineConstants.groupPrefix.count).allSatisfy { ch in
            ("0"..."9").contains(ch) || ("a"..."f").contains(ch)
        }
    }

    public static func isUnsupportedWebKitApp(bundleIdentifier: String?) -> Bool {
        guard let bid = bundleIdentifier?.lowercased() else { return false }
        let blocked: Set<String> = [
            "com.apple.safari",
            "com.apple.safaritechnologypreview"
        ]
        return blocked.contains(bid)
    }
}
