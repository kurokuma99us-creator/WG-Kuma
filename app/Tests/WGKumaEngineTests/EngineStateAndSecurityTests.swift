import Foundation
import Testing
@testable import WGKumaCore
@testable import WGKumaEngineCore

@Suite("EngineStateAndSecurity")
struct EngineStateAndSecurityTests {
    @Test("CIDRMath normalizes host CIDRs, validates hex masks, and merges tunnel subnets")
    func cidrMathAndSubnetMerge() {
        #expect(CIDRMath.normalizeCIDR("192.168.50.17/24") == "192.168.50.0/24")
        #expect(CIDRMath.normalizeCIDR("10.6.0.2/32") == "10.6.0.2/32")
        #expect(CIDRMath.normalizeCIDR("10.6.0.0/0") == nil)
        #expect(CIDRMath.prefixFromHexNetmask("0xffffff00") == 24)
        #expect(CIDRMath.prefixFromHexNetmask("0xffff0000") == 16)
        #expect(CIDRMath.prefixFromHexNetmask("0xff00ff00") == nil)

        let merged = CIDRMath.mergeTunnelSubnets(
            extraSubnets: ["192.168.50.9/24", "0.0.0.0/0"],
            clientCIDR: "10.6.0.2/24",
            allowedIPs: ["10.6.0.0/24", "172.16.10.5/24"]
        )
        #expect(merged == ["192.168.50.0/24", "10.6.0.0/24", "172.16.10.0/24"])
    }

    @Test("Sudoers template strictly whitelists 9 runtime subcommands and NEVER allows install/uninstall/_watchdog")
    func sudoersLeastPrivilege() {
        let content = InstallCommands.renderSudoers(forUser: "alice")
        #expect(content.contains("alice ALL=(root) NOPASSWD: WGKUMACMD"))
        #expect(content.contains(#"/Library/Application\ Support/WG-Kuma/engine/bin/wgkuma-engine up *"#))
        #expect(content.contains(#"/Library/Application\ Support/WG-Kuma/engine/bin/wgkuma-engine sleep-policy *"#))
        #expect(!content.contains(" install"))
        #expect(!content.contains("uninstall"))
        #expect(!content.contains("_watchdog"))
    }

    @Test("EngineStateStore atomically writes, reads, and clears JSON runtime state")
    func stateStoreAtomicRoundTrip() throws {
        let tmpRoot = NSTemporaryDirectory() + "wgkuma-test-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: tmpRoot) }

        let paths = EnginePaths(
            engineDir: "\(tmpRoot)/engine",
            stateRoot: "\(tmpRoot)/run",
            persistStateDir: "\(tmpRoot)/persist",
            installRoot: tmpRoot,
            sudoersPath: "\(tmpRoot)/sudoers"
        )
        let fs = RootFileSystem(requireRootOwnership: false)
        let store = EngineStateStore(paths: paths, fs: fs)

        let state = TunnelRuntimeState(
            interfaceName: "utun9",
            pid: 4321,
            clientIP: "10.6.0.2",
            clientCIDR: "10.6.0.2/24",
            profileId: "home",
            mode: .perApp,
            dnsMode: .strict,
            endpointHost: "vpn.example.com",
            endpointPort: 51820,
            endpointIP: "203.0.113.10",
            peerPublicKey: "cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=",
            mtu: 1420,
            keepalive: 25,
            dnsIPs: ["10.6.0.1"],
            allowedIPs: ["0.0.0.0/0"],
            extraTunnelSubnets: ["192.168.50.0/24"],
            splitDomains: ["home.arpa"],
            bypassDomains: ["vpn.example.com"],
            physInterface: "en0",
            physGateway: "192.168.1.1",
            physService: "SVC-1",
            physDNS: ["192.168.1.1"],
            appliedDNSRoutes: ["10.6.0.1"],
            appliedSubnetRoutes: ["192.168.50.0/24"],
            globalRoutesApplied: false,
            dnsAliasSet: true
        )

        try store.saveTunnelState(state, for: "alice")
        let loaded = store.loadTunnelState(for: "alice")
        #expect(loaded == state)

        let dnsdPath = try store.writeDNSDConfig(
            DNSDProxyConfig(
                tunnelInterface: "utun9",
                tunnelIP: "10.6.0.2",
                tunnelDNS: ["10.6.0.1"],
                physInterface: "en0",
                physDNS: ["192.168.1.1"],
                bypassDomains: ["vpn.example.com"]
            ),
            for: "alice"
        )
        let dnsdData = try Data(contentsOf: URL(fileURLWithPath: dnsdPath))
        let decodedDNSD = try JSONDecoder().decode(DNSDProxyConfig.self, from: dnsdData)
        #expect(decodedDNSD.listenAddr == "127.0.0.53:53")
        #expect(decodedDNSD.bypassDomains == ["vpn.example.com"])

        store.clearTunnelStateDir(for: "alice")
        #expect(store.loadTunnelState(for: "alice") == nil)
    }

    @Test("EngineProtocol v7 Request, Response, and Error JSON DTOs round-trip cleanly")
    func protocolJSONRoundTrip() throws {
        let upReq = EngineUpRequest(
            profileId: "office",
            mode: .perApp,
            dnsMode: .strict,
            extraSplitDomains: ["corp.internal"],
            extraBypassDomains: ["vpn.example.com"],
            extraTunnelSubnets: ["10.10.0.0/16"]
        )
        let upLine = try EngineJSONCodec.encodeLine(upReq)
        #expect(!upLine.contains("\n"))
        #expect(try EngineJSONCodec.decode(EngineUpRequest.self, from: upLine) == upReq)

        let errPayload = EngineErrorPayload(code: 11, tag: .conflictVPN, message: "outer utun active")
        let errLine = try EngineJSONCodec.encodeLine(errPayload)
        #expect(try EngineJSONCodec.decode(EngineErrorPayload.self, from: errLine) == errPayload)

        let status = EngineStatusResponse(
            tunnelUp: true,
            interfaceName: "utun4",
            profileId: "office",
            routingMode: .perApp,
            dnsMode: .split,
            endpointHost: "vpn.example.com",
            endpointIP: "198.51.100.7",
            latestHandshakeEpoch: 1_760_000_000,
            rxBytes: 12345,
            txBytes: 67890,
            pfEnabled: true,
            anchorGroups: ["7900", "7901"]
        )
        let line = try EngineJSONCodec.encodeLine(status)
        let decoded = try EngineJSONCodec.decode(EngineStatusResponse.self, from: line)
        #expect(decoded == status)
        let metrics = decoded.toLiveTunnelMetrics()
        #expect(metrics.tunnelUp && metrics.interfaceName == "utun4" && metrics.anchorGroups == ["7900", "7901"])
    }
}
