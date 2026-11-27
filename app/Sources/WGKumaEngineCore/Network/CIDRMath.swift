import Foundation
import WGKumaCore

public enum CIDRMath {
    public static func ipv4ToUInt32(_ ip: String) -> UInt32? {
        let parts = ip.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var result: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.allSatisfy(\.isNumber), let n = UInt32(part), n <= 255 else {
                return nil
            }
            result = (result << 8) | n
        }
        return result
    }

    public static func uint32ToIPv4(_ value: UInt32) -> String {
        "\((value >> 24) & 255).\((value >> 16) & 255).\((value >> 8) & 255).\(value & 255)"
    }

    public static func maskForPrefix(_ prefix: Int) -> UInt32 {
        guard prefix > 0 else { return 0 }
        guard prefix < 32 else { return 0xFFFF_FFFF }
        return 0xFFFF_FFFF << UInt32(32 - prefix)
    }

    /// Normalizes a valid IPv4 CIDR (prefix 1...32) to its canonical network address, e.g. `10.0.0.5/24 -> 10.0.0.0/24`.
    public static func normalizeCIDR(_ cidr: String) -> String? {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let ip = ipv4ToUInt32(String(parts[0])),
              let prefix = Int(parts[1]),
              (1...32).contains(prefix) else {
            return nil
        }
        let mask = maskForPrefix(prefix)
        return "\(uint32ToIPv4(ip & mask))/\(prefix)"
    }

    /// Parses a BSD `ifconfig` hex netmask (`0xffffff00`) into a contiguous prefix length, returning nil if non-contiguous.
    public static func prefixFromHexNetmask(_ hexMask: String) -> Int? {
        guard hexMask.count == 10, hexMask.hasPrefix("0x") else { return nil }
        guard let mask = UInt32(hexMask.dropFirst(2), radix: 16) else { return nil }
        var prefix = 0
        while prefix < 32 && ((mask >> UInt32(31 - prefix)) & 1) == 1 {
            prefix += 1
        }
        guard mask == maskForPrefix(prefix) else { return nil }
        return prefix
    }

    /// Returns true if the IPv4 address lies inside RFC 1918 private space (`10/8`, `172.16/12`, `192.168/16`).
    public static func isRFC1918(_ ip: UInt32) -> Bool {
        let n1 = (ip >> 24) & 255
        let n2 = (ip >> 16) & 255
        if n1 == 10 { return true }
        if n1 == 172 && (16...31).contains(n2) { return true }
        if n1 == 192 && n2 == 168 { return true }
        return false
    }

    public static func isInSubnet(ip: String, network: UInt32, mask: UInt32) -> Bool {
        guard let val = ipv4ToUInt32(ip) else { return false }
        return (val & mask) == network
    }

    /// Single source of truth for merging per-app tunnel subnets:
    /// user-configured subnets + interface CIDR (when prefix < 32) + non-default AllowedIPs CIDRs.
    public static func mergeTunnelSubnets(
        extraSubnets: [String],
        clientCIDR: String,
        allowedIPs: [String]
    ) -> [String] {
        var rawList = extraSubnets
        if !clientCIDR.isEmpty, !clientCIDR.hasSuffix("/32") {
            rawList.append(clientCIDR)
        }
        for cidr in allowedIPs where cidr != "0.0.0.0/0" {
            rawList.append(cidr)
        }
        var seen = Set<String>()
        var result: [String] = []
        for item in rawList {
            let trimmed = item.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, trimmed != "0.0.0.0/0",
                  let normalized = normalizeCIDR(trimmed),
                  !seen.contains(normalized) else {
                continue
            }
            seen.insert(normalized)
            result.append(normalized)
        }
        return result
    }
}
