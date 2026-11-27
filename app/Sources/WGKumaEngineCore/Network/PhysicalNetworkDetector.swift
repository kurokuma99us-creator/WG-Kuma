import Foundation
import WGKumaCore

public struct PhysicalNetworkInfo: Equatable, Sendable {
    public var interfaceName: String
    public var gateway: String
    public var serviceUUID: String
    public var dnsServers: [String]

    public init(
        interfaceName: String = "",
        gateway: String = "",
        serviceUUID: String = "",
        dnsServers: [String] = []
    ) {
        self.interfaceName = interfaceName
        self.gateway = gateway
        self.serviceUUID = serviceUUID
        self.dnsServers = dnsServers
    }
}

/// Introspects macOS physical interface, gateway, PrimaryService UUID, and DHCP/system DNS servers
/// (never returning `127.0.0.53` or `127.0.0.1`).
public enum PhysicalNetworkDetector {
    public static func detect(runner: CommandRunning) -> PhysicalNetworkInfo {
        var physIf = ""
        var physGW = ""
        var physService = ""

        let globalOut = runner.run("/usr/sbin/scutil", arguments: [], stdin: "show State:/Network/Global/IPv4\n")
        if globalOut.exitCode == 0 {
            for line in globalOut.stdout.components(separatedBy: .newlines) {
                if let val = extractScutilField(line, named: "PrimaryInterface"), physIf.isEmpty {
                    physIf = val
                } else if let val = extractScutilField(line, named: "Router"), physGW.isEmpty {
                    physGW = val
                } else if let val = extractScutilField(line, named: "PrimaryService"), physService.isEmpty {
                    physService = val
                }
            }
        }

        // If Global/IPv4 points to a utun (e.g. during global mode), scan physical en*/bridge* interfaces.
        if !EngineValidators.isValidPhysicalInterface(physIf) {
            physIf = ""
            physGW = ""
            let ifListOut = runner.run("/sbin/ifconfig", arguments: ["-l"])
            if ifListOut.exitCode == 0 {
                for cand in ifListOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init) {
                    guard EngineValidators.isValidPhysicalInterface(cand) else { continue }
                    let routeOut = runner.run("/sbin/route", arguments: ["-n", "get", "-ifscope", cand, "default"])
                    if let gw = extractRouteField(routeOut.stdout, named: "gateway:"),
                       WireGuardConfigParser.isValidIPv4(gw) {
                        physIf = cand
                        physGW = gw
                        break
                    }
                }
            }
        }

        var dnsServers: [String] = []
        func appendDNS(_ ip: String) {
            guard WireGuardConfigParser.isValidIPv4(ip),
                  ip != EngineConstants.dnsAlias,
                  ip != "127.0.0.1",
                  !dnsServers.contains(ip) else { return }
            dnsServers.append(ip)
        }

        if !physIf.isEmpty {
            let dhcpOut = runner.run("/usr/sbin/ipconfig", arguments: ["getoption", physIf, "domain_name_server"])
            if dhcpOut.exitCode == 0 {
                for tok in dhcpOut.stdout.split(whereSeparator: \.isWhitespace).map(String.init) {
                    appendDNS(tok)
                }
            }
        }

        if dnsServers.isEmpty && !physService.isEmpty {
            let svcOut = runner.run("/usr/sbin/scutil", arguments: [], stdin: "show State:/Network/Service/\(physService)/DNS\n")
            if svcOut.exitCode == 0 {
                for ip in parseScutilServerAddresses(svcOut.stdout) {
                    appendDNS(ip)
                }
            }
        }

        if dnsServers.isEmpty {
            let allOut = runner.run("/usr/sbin/scutil", arguments: ["--dns"])
            if allOut.exitCode == 0 {
                for line in allOut.stdout.components(separatedBy: .newlines) {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    if trimmed.hasPrefix("nameserver["), let colon = trimmed.firstIndex(of: ":") {
                        let val = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        appendDNS(val)
                    }
                }
            }
        }

        return PhysicalNetworkInfo(
            interfaceName: physIf,
            gateway: physGW,
            serviceUUID: physService,
            dnsServers: dnsServers
        )
    }

    public static func parseScutilServerAddresses(_ text: String) -> [String] {
        var ips: [String] = []
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard let colon = trimmed.firstIndex(of: ":") else { continue }
            let lhs = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
            let rhs = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if !lhs.isEmpty, lhs.allSatisfy(\.isNumber), WireGuardConfigParser.isValidIPv4(rhs) {
                ips.append(rhs)
            }
        }
        return ips
    }

    public static func extractRouteField(_ output: String, named key: String) -> String? {
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix(key) {
                let val = trimmed.dropFirst(key.count).trimmingCharacters(in: .whitespaces)
                if !val.isEmpty { return val }
            }
        }
        return nil
    }

    private static func extractScutilField(_ line: String, named key: String) -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix(key), let colon = trimmed.firstIndex(of: ":") else { return nil }
        let lhs = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
        guard lhs == key else { return nil }
        let val = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        return val.isEmpty ? nil : val
    }
}
