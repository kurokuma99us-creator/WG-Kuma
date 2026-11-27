import Foundation

/// Single source of truth for WG-Kuma privileged engine paths, namespace isolation,
/// GID range, group naming rules, and least-privilege sudoers subcommand allowlist.
public enum EngineConstants {
    public static let engineVersion = 7
    public static let installRoot = "/Library/Application Support/WG-Kuma"
    public static let installedEngineDir = "/Library/Application Support/WG-Kuma/engine"
    public static let persistStateDir = "/Library/Application Support/WG-Kuma/state"
    public static let stateRoot = "/var/run/wg-kuma"
    public static let sudoersPath = "/etc/sudoers.d/wg-kuma"
    public static let pfAnchor = "com.apple/wg-kuma"
    public static let dnsAlias = "127.0.0.53"
    public static let groupPrefix = "wgk_"
    public static let groupNameLength = 16
    public static let gidRange: Range<Int> = 7900..<8700
    public static let engineBinaryName = "wgkuma-engine"

    /// Strictly scoped runtime subcommands permitted in `/etc/sudoers.d/wg-kuma`.
    /// `install`, `uninstall`, and internal `_watchdog` MUST NEVER be listed here.
    public static let allowedSudoSubcommands: [String] = [
        "up",
        "down",
        "update-endpoint",
        "set-mode",
        "route",
        "group",
        "run",
        "status",
        "sleep-policy"
    ]

    public static var installedEngineBinary: String {
        "\(installedEngineDir)/bin/\(engineBinaryName)"
    }
}
