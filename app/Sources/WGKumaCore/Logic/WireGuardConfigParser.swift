import Foundation

public enum WireGuardConfigError: Error, LocalizedError, Equatable, Sendable {
    case missingPrivateKey
    case invalidPrivateKey
    case missingAddress
    case missingIPv4Address
    case missingPublicKey
    case invalidPublicKey
    case invalidPresharedKey
    case missingEndpoint
    case invalidEndpoint
    case invalidMTU
    case invalidKeepalive
    case invalidAllowedIPs

    public var errorDescription: String? {
        switch self {
        case .missingPrivateKey: return "Missing [Interface] PrivateKey"
        case .invalidPrivateKey: return "Invalid base64 32-byte PrivateKey"
        case .missingAddress: return "Missing [Interface] Address"
        case .missingIPv4Address: return "No IPv4 Address found (IPv6-only tunnels are not supported yet)"
        case .missingPublicKey: return "Missing [Peer] PublicKey"
        case .invalidPublicKey: return "Invalid base64 32-byte PublicKey"
        case .invalidPresharedKey: return "Invalid base64 32-byte PresharedKey"
        case .missingEndpoint: return "Missing [Peer] Endpoint"
        case .invalidEndpoint: return "Invalid Endpoint (expected host:port)"
        case .invalidMTU: return "MTU must be between 576 and 65535"
        case .invalidKeepalive: return "PersistentKeepalive must be between 0 and 65535"
        case .invalidAllowedIPs: return "AllowedIPs contains no valid IPv4 CIDRs"
        }
    }
}

/// Pure Foundation WireGuard `.conf` parser and `wg setconf` renderer (zero OS/Darwin imports),
/// shared at compile time between `WGKumaAppCore` and `wgkuma-engine`.
public enum WireGuardConfigParser {
    public static func isValidIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy {
            guard !$0.isEmpty, $0.allSatisfy(\.isNumber), let n = Int($0) else { return false }
            return (0...255).contains(n)
        }
    }

    /// Pure-Swift RFC 4291 IPv6 literal validator supporting `::` compression and IPv4-mapped tails.
    public static func isValidIPv6(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 45, !value.contains("%"), !value.contains(":::") else {
            return false
        }
        if !value.hasPrefix("::") && value.hasPrefix(":") { return false }
        if !value.hasSuffix("::") && value.hasSuffix(":") { return false }

        let halves = value.components(separatedBy: "::")
        guard halves.count <= 2 else { return false }

        var left = halves[0].isEmpty ? [] : halves[0].split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        var right = (halves.count == 2 && !halves[1].isEmpty)
            ? halves[1].split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            : []

        var ipv4TailGroups = 0
        if halves.count == 2 {
            if let last = right.last, last.contains(".") {
                guard isValidIPv4(last) else { return false }
                right.removeLast()
                ipv4TailGroups = 2
            }
        } else if let last = left.last, last.contains(".") {
            guard isValidIPv4(last) else { return false }
            left.removeLast()
            ipv4TailGroups = 2
        }

        func isValidHexGroup(_ token: String) -> Bool {
            guard (1...4).contains(token.count) else { return false }
            return token.utf8.allSatisfy {
                ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102)
            }
        }

        guard left.allSatisfy(isValidHexGroup), right.allSatisfy(isValidHexGroup) else {
            return false
        }
        let totalGroups = left.count + right.count + ipv4TailGroups
        return halves.count == 2 ? (totalGroups < 8) : (totalGroups == 8)
    }

    public static func isValidBase64Key(_ value: String) -> Bool {
        guard value.count == 44, let data = Data(base64Encoded: value) else { return false }
        return data.count == 32
    }

    public static func isValidHostname(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 253, !value.hasPrefix("."), !value.hasSuffix(".") else {
            return false
        }
        return value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.count <= 63 &&
            label.first != "-" && label.last != "-" &&
            label.utf8.allSatisfy {
                ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
                ($0 >= 97 && $0 <= 122) || $0 == 45
            }
        }
    }

    public static func isValidIPv4CIDR(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, isValidIPv4(String(parts[0])),
              let prefix = Int(parts[1]), (0...32).contains(prefix) else {
            return false
        }
        return true
    }

    public static func splitEndpoint(_ value: String) -> (host: String, port: Int)? {
        if value.hasPrefix("[") {
            guard let close = value.lastIndex(of: "]"),
                  value.index(after: close) < value.endIndex,
                  value[value.index(after: close)] == ":" else {
                return nil
            }
            let host = String(value[value.index(after: value.startIndex)..<close])
            let portStr = String(value[value.index(close, offsetBy: 2)...])
            guard isValidIPv6(host), let port = Int(portStr), (1...65535).contains(port) else {
                return nil
            }
            return (host, port)
        }
        guard let colon = value.lastIndex(of: ":"), !value[..<colon].contains(":") else {
            return nil
        }
        let host = String(value[..<colon])
        let portStr = String(value[value.index(after: colon)...])
        guard (isValidHostname(host) || isValidIPv4(host)),
              let port = Int(portStr), (1...65535).contains(port) else {
            return nil
        }
        return (host, port)
    }

    public static func parse(_ raw: String) throws -> ParsedWireGuardConfig {
        var text = raw
        if text.hasPrefix("\u{feff}") { text.removeFirst() }

        var section: String?
        var iface: [String: String] = [:]
        var peer: [String: String] = [:]

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";") else { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                let name = line.dropFirst().dropLast().trimmingCharacters(in: .whitespaces).lowercased()
                section = (name == "interface" || name == "peer") ? name : nil
                continue
            }
            guard let section, let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            var val = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if ["privatekey", "publickey", "presharedkey", "address", "dns", "allowedips", "mtu", "persistentkeepalive", "endpoint"].contains(key),
               let hash = val.firstIndex(of: "#") {
                val = val[..<hash].trimmingCharacters(in: .whitespaces)
            }
            if section == "interface" {
                if iface[key] == nil { iface[key] = val }
            } else if peer[key] == nil {
                peer[key] = val
            }
        }

        guard let privKey = iface["privatekey"], !privKey.isEmpty else {
            throw WireGuardConfigError.missingPrivateKey
        }
        guard isValidBase64Key(privKey) else {
            throw WireGuardConfigError.invalidPrivateKey
        }

        guard let rawAddr = iface["address"], !rawAddr.isEmpty else {
            throw WireGuardConfigError.missingAddress
        }
        let addresses = rawAddr.replacingOccurrences(of: ";", with: ",")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard let ipv4Entry = addresses.first(where: { item in
            let ipPart = item.split(separator: "/", omittingEmptySubsequences: false).first.map(String.init) ?? ""
            return isValidIPv4(ipPart)
        }) else {
            throw WireGuardConfigError.missingIPv4Address
        }
        let ipv4 = ipv4Entry.split(separator: "/").first.map(String.init) ?? ipv4Entry
        let clientCIDR: String
        if ipv4Entry.contains("/") {
            clientCIDR = isValidIPv4CIDR(ipv4Entry) ? ipv4Entry : "\(ipv4)/32"
        } else {
            clientCIDR = "\(ipv4)/32"
        }

        guard let pubKey = peer["publickey"], !pubKey.isEmpty else {
            throw WireGuardConfigError.missingPublicKey
        }
        guard isValidBase64Key(pubKey) else {
            throw WireGuardConfigError.invalidPublicKey
        }

        var psk: String?
        if let rawPsk = peer["presharedkey"], !rawPsk.isEmpty {
            guard isValidBase64Key(rawPsk) else {
                throw WireGuardConfigError.invalidPresharedKey
            }
            psk = rawPsk
        }

        guard let rawEndpoint = peer["endpoint"], !rawEndpoint.isEmpty else {
            throw WireGuardConfigError.missingEndpoint
        }
        guard let ep = splitEndpoint(rawEndpoint) else {
            throw WireGuardConfigError.invalidEndpoint
        }

        var mtu = 1420
        if let rawMTU = iface["mtu"], !rawMTU.isEmpty {
            guard let m = Int(rawMTU), (576...65535).contains(m) else {
                throw WireGuardConfigError.invalidMTU
            }
            mtu = m
        }

        var keepalive = 25
        if let rawKA = peer["persistentkeepalive"], !rawKA.isEmpty {
            guard let k = Int(rawKA), (0...65535).contains(k) else {
                throw WireGuardConfigError.invalidKeepalive
            }
            keepalive = k > 0 ? k : 25
        }

        var dnsServers: [String] = []
        var searchDomains: [String] = []
        if let rawDNS = iface["dns"] {
            for item in rawDNS.replacingOccurrences(of: ";", with: ",").split(separator: ",") {
                let t = item.trimmingCharacters(in: .whitespaces)
                if isValidIPv4(t) {
                    if !dnsServers.contains(t) { dnsServers.append(t) }
                } else if isValidHostname(t) {
                    let lower = t.lowercased()
                    if !searchDomains.contains(lower) { searchDomains.append(lower) }
                }
            }
        }

        let allowedIPs: [String]
        if let rawAllowed = peer["allowedips"], !rawAllowed.isEmpty {
            let v4s = rawAllowed.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.contains(":") && !$0.isEmpty }
            guard !v4s.isEmpty, v4s.allSatisfy(isValidIPv4CIDR) else {
                throw WireGuardConfigError.invalidAllowedIPs
            }
            allowedIPs = v4s
        } else {
            allowedIPs = ["0.0.0.0/0"]
        }

        return ParsedWireGuardConfig(
            privateKey: privKey,
            clientIPv4: ipv4,
            clientCIDR: clientCIDR,
            addresses: addresses,
            dnsServers: dnsServers,
            searchDomains: searchDomains,
            mtu: mtu,
            publicKey: pubKey,
            presharedKey: psk,
            endpointHost: ep.host,
            endpointPort: ep.port,
            allowedIPs: allowedIPs,
            persistentKeepalive: keepalive
        )
    }

    /// Renders a clean `wg setconf` file (stripping wg-quick keys like Address/DNS/MTU),
    /// optionally substituting a pre-resolved IP:port endpoint so `wg` never queries mDNSResponder.
    public static func renderSetConf(
        _ config: ParsedWireGuardConfig,
        resolvedEndpoint: String? = nil
    ) throws -> String {
        let effectiveEndpoint: String
        if let resolved = resolvedEndpoint, !resolved.isEmpty {
            guard splitEndpoint(resolved) != nil else {
                throw WireGuardConfigError.invalidEndpoint
            }
            effectiveEndpoint = resolved
        } else {
            effectiveEndpoint = config.endpointDisplay
        }

        var lines: [String] = [
            "[Interface]",
            "PrivateKey = \(config.privateKey)",
            "",
            "[Peer]",
            "PublicKey = \(config.publicKey)"
        ]
        if let psk = config.presharedKey, !psk.isEmpty {
            lines.append("PresharedKey = \(psk)")
        }
        lines.append("Endpoint = \(effectiveEndpoint)")
        lines.append("AllowedIPs = \(config.allowedIPs.joined(separator: ","))")
        lines.append("PersistentKeepalive = \(config.persistentKeepalive)")
        lines.append("")
        return lines.joined(separator: "\n")
    }

    public static func sanitizeProfileId(_ input: String) -> String {
        let base = input
            .replacingOccurrences(of: ".conf", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
        let cleaned = String(base.unicodeScalars.map { allowed.contains($0) ? Character($0) : "-" })
            .trimmingCharacters(in: CharacterSet(charactersIn: ".-"))
        if cleaned.isEmpty {
            return "profile-\(Int(Date().timeIntervalSince1970))"
        }
        return String(cleaned.prefix(48))
    }
}
