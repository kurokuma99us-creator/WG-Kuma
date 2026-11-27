import Foundation
import Darwin

// Native WireGuard .conf parser for the WG-Kuma privileged engine.
// Derived from VPNonly's vpnparse.swift (MIT License, Copyright (c) 2026 Kanishk Razdan)
// and extended to extract full DNS IPs, search domains, MTU, Keepalive, and Endpoint parts.

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

private func validIPv4(_ value: String) -> Bool {
    let parts = value.split(separator: ".", omittingEmptySubsequences: false)
    return parts.count == 4 && parts.allSatisfy {
        guard !$0.isEmpty, $0.allSatisfy(\.isNumber), let n = Int($0) else { return false }
        return n >= 0 && n <= 255
    }
}

private func validBase64Key(_ value: String) -> Bool {
    guard value.count == 44, let data = Data(base64Encoded: value) else { return false }
    return data.count == 32
}

private func validHostname(_ value: String) -> Bool {
    guard !value.isEmpty, value.count <= 253, !value.hasPrefix("."), !value.hasSuffix(".") else { return false }
    return value.split(separator: ".").allSatisfy { label in
        !label.isEmpty && label.count <= 63 &&
        label.first != "-" && label.last != "-" &&
        label.utf8.allSatisfy {
            ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) ||
            ($0 >= 97 && $0 <= 122) || $0 == 45
        }
    }
}

private func validIPv6(_ value: String) -> Bool {
    var address = in6_addr()
    return value.withCString { inet_pton(AF_INET6, $0, &address) == 1 }
}

private func validIPv4CIDR(_ value: String) -> Bool {
    let parts = value.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2, validIPv4(String(parts[0])),
          let prefix = Int(parts[1]), (0...32).contains(prefix) else { return false }
    return true
}

private func splitEndpoint(_ value: String) -> (host: String, port: String)? {
    if value.hasPrefix("[") {
        guard let close = value.lastIndex(of: "]"),
              value.index(after: close) < value.endIndex,
              value[value.index(after: close)] == ":" else { return nil }
        let host = String(value[value.index(after: value.startIndex)..<close])
        let port = String(value[value.index(close, offsetBy: 2)...])
        guard validIPv6(host), let p = Int(port), (1...65535).contains(p) else { return nil }
        return (host, port)
    }
    guard let colon = value.lastIndex(of: ":"), !value[..<colon].contains(":") else { return nil }
    let host = String(value[..<colon])
    let port = String(value[value.index(after: colon)...])
    guard (validHostname(host) || validIPv4(host)),
          let p = Int(port), (1...65535).contains(p) else { return nil }
    return (host, port)
}

private func writePrivateFile(_ text: String, to path: String) {
    let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, S_IRUSR | S_IWUSR)
    guard fd >= 0 else { fail("cannot write parsed config") }
    defer { close(fd) }
    _ = fchmod(fd, S_IRUSR | S_IWUSR)
    let bytes = Array(text.utf8)
    var written = 0
    while written < bytes.count {
        let n = bytes.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.write(fd, base.advanced(by: written), bytes.count - written)
        }
        guard n > 0 else { fail("cannot write parsed config") }
        written += n
    }
}

private func parseWG(input: String, output: String, resolvedEndpoint: String?) {
    guard let data = FileManager.default.contents(atPath: input),
          var text = String(data: data, encoding: .utf8) else {
        fail("cannot read config")
    }
    if text.hasPrefix("\u{feff}") { text.removeFirst() }

    var section: String?
    var interface: [String: String] = [:]
    var peer: [String: String] = [:]

    for raw in text.components(separatedBy: .newlines) {
        let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";") else { continue }
        if line.hasPrefix("[") && line.hasSuffix("]") {
            let name = line.dropFirst().dropLast().trimmingCharacters(in: .whitespaces).lowercased()
            section = (name == "interface" || name == "peer") ? name : nil
            continue
        }
        guard let section, let equals = line.firstIndex(of: "=") else { continue }
        let key = line[..<equals].trimmingCharacters(in: .whitespaces).lowercased()
        var value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces)
        if ["privatekey", "publickey", "presharedkey", "address", "dns", "allowedips", "mtu", "persistentkeepalive", "endpoint"].contains(key),
           let hash = value.firstIndex(of: "#") {
            value = value[..<hash].trimmingCharacters(in: .whitespaces)
        }
        if section == "interface" {
            if interface[key] == nil { interface[key] = value }
        } else if peer[key] == nil {
            peer[key] = value
        }
    }

    guard let privateKey = interface["privatekey"], validBase64Key(privateKey) else {
        fail("config is missing a valid PrivateKey")
    }
    guard let address = interface["address"] else {
        fail("config is missing Address")
    }
    guard let publicKey = peer["publickey"], validBase64Key(publicKey) else {
        fail("config is missing a valid PublicKey")
    }
    guard let endpoint = peer["endpoint"], let epParts = splitEndpoint(endpoint) else {
        fail("config has an invalid Endpoint")
    }
    if let psk = peer["presharedkey"], !validBase64Key(psk) {
        fail("config has an invalid PresharedKey")
    }

    let ipv4Entry = address.replacingOccurrences(of: ";", with: ",")
        .split(separator: ",")
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .first { item in
            let ipPart = item.split(separator: "/").first.map(String.init) ?? ""
            return validIPv4(ipPart)
        }
    guard let ipv4Entry else {
        fail("config has no IPv4 Address — IPv6-only tunnels are not supported yet")
    }
    let ipv4 = ipv4Entry.split(separator: "/").first.map(String.init) ?? ""
    let clientCIDR = ipv4Entry.contains("/") ? ipv4Entry : "\(ipv4)/32"

    var mtu = 1420
    if let rawMTU = interface["mtu"], !rawMTU.isEmpty {
        guard let parsed = Int(rawMTU), (576...65535).contains(parsed) else {
            fail("config has an invalid MTU")
        }
        mtu = parsed
    }

    var keepalive = 25
    if let rawKA = peer["persistentkeepalive"], !rawKA.isEmpty {
        guard let parsed = Int(rawKA), (0...65535).contains(parsed) else {
            fail("config has an invalid PersistentKeepalive")
        }
        keepalive = parsed > 0 ? parsed : 25
    }

    var dnsIPs: [String] = []
    var searchDomains: [String] = []
    if let rawDNS = interface["dns"] {
        for item in rawDNS.replacingOccurrences(of: ";", with: ",").split(separator: ",") {
            let trimmed = item.trimmingCharacters(in: .whitespaces)
            if validIPv4(trimmed) {
                if !dnsIPs.contains(trimmed) { dnsIPs.append(trimmed) }
            } else if validHostname(trimmed) {
                let lower = trimmed.lowercased()
                if !searchDomains.contains(lower) { searchDomains.append(lower) }
            }
        }
    }

    let allowed4: String
    if let rawAllowed = peer["allowedips"] {
        let allowed = rawAllowed.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.contains(":") }
        guard !allowed.isEmpty, allowed.allSatisfy(validIPv4CIDR) else {
            fail("config has no valid IPv4 AllowedIPs")
        }
        allowed4 = allowed.joined(separator: ",")
    } else {
        allowed4 = "0.0.0.0/0"
    }

    let effectiveEndpoint: String
    if let resolved = resolvedEndpoint, !resolved.isEmpty {
        guard splitEndpoint(resolved) != nil else {
            fail("invalid --resolved-endpoint value")
        }
        effectiveEndpoint = resolved
    } else {
        effectiveEndpoint = endpoint
    }

    var lines = ["[Interface]", "PrivateKey = \(privateKey)", "", "[Peer]", "PublicKey = \(publicKey)"]
    if let psk = peer["presharedkey"] { lines.append("PresharedKey = \(psk)") }
    lines += [
        "Endpoint = \(effectiveEndpoint)",
        "AllowedIPs = \(allowed4)",
        "PersistentKeepalive = \(keepalive)",
        ""
    ]
    writePrivateFile(lines.joined(separator: "\n"), to: output)

    print("CLIENT_IP=\(ipv4)")
    print("CLIENT_CIDR=\(clientCIDR)")
    print("ENDPOINT_HOST=\(epParts.host)")
    print("ENDPOINT_PORT=\(epParts.port)")
    print("ENDPOINT_RAW=\(endpoint)")
    print("PEER_PUBKEY=\(publicKey)")
    print("MTU=\(mtu)")
    print("KEEPALIVE=\(keepalive)")
    print("DNS_IPS=\(dnsIPs.joined(separator: ","))")
    print("SEARCH_DOMAINS=\(searchDomains.joined(separator: ","))")
    print("ALLOWED_IPS=\(allowed4)")
}

let args = CommandLine.arguments
guard args.count >= 4, args[1] == "wg-config" else {
    fail("usage: wgkparse wg-config <input> <output> [--resolved-endpoint <ip:port>]")
}
var resolved: String? = nil
if args.count == 6 && args[4] == "--resolved-endpoint" {
    resolved = args[5]
} else if args.count != 4 {
    fail("usage: wgkparse wg-config <input> <output> [--resolved-endpoint <ip:port>]")
}
parseWG(input: args[2], output: args[3], resolvedEndpoint: resolved)
