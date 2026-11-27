import Testing
@testable import WGKumaCore

@Suite("WireGuardConfigParser")
struct WireGuardConfigParserTests {
    private let sampleValid = """
    # Self-hosted WireGuard config
    [Interface]
    PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=
    Address = 10.66.66.2/32, fd42:42:42::2/128
    DNS = 10.66.66.1, home.arpa, corp.lan
    MTU = 1380

    [Peer]
    PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
    PresharedKey = cHJlc2hhcmVka2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=
    Endpoint = vpn.myhome.ddns.net:51820
    AllowedIPs = 0.0.0.0/0, ::/0
    PersistentKeepalive = 20
    """

    @Test("Parses full standard WireGuard config including DNS search domains")
    func parsesFullStandardConfig() throws {
        let parsed = try WireGuardConfigParser.parse(sampleValid)
        #expect(parsed.clientIPv4 == "10.66.66.2")
        #expect(parsed.dnsServers == ["10.66.66.1"])
        #expect(parsed.searchDomains == ["home.arpa", "corp.lan"])
        #expect(parsed.mtu == 1380)
        #expect(parsed.endpointHost == "vpn.myhome.ddns.net")
        #expect(parsed.endpointPort == 51820)
        #expect(parsed.isDomainEndpoint)
        #expect(parsed.allowedIPs == ["0.0.0.0/0"])
        #expect(parsed.persistentKeepalive == 20)
        #expect(parsed.presharedKey != nil)
    }

    @Test("Validates pure-Swift RFC 4291 IPv6 literals and bracketed endpoints")
    func pureSwiftIPv6Validation() {
        #expect(WireGuardConfigParser.isValidIPv6("::"))
        #expect(WireGuardConfigParser.isValidIPv6("::1"))
        #expect(WireGuardConfigParser.isValidIPv6("fd42:42:42::2"))
        #expect(WireGuardConfigParser.isValidIPv6("fe80::"))
        #expect(WireGuardConfigParser.isValidIPv6("2001:0db8:85a3:0000:0000:8a2e:0370:7334"))
        #expect(WireGuardConfigParser.isValidIPv6("::ffff:192.0.2.128"))

        #expect(!WireGuardConfigParser.isValidIPv6(""))
        #expect(!WireGuardConfigParser.isValidIPv6("2001:db8::1::2"))
        #expect(!WireGuardConfigParser.isValidIPv6(":1:2:3:4:5:6:7"))
        #expect(!WireGuardConfigParser.isValidIPv6("1:2:3:4:5:6:7:"))
        #expect(!WireGuardConfigParser.isValidIPv6("1:2:3:4:5:6:7:8::"))
        #expect(!WireGuardConfigParser.isValidIPv6("fe80::1%en0"))
        #expect(!WireGuardConfigParser.isValidIPv6("2001:db8::gggg"))

        let ep = WireGuardConfigParser.splitEndpoint("[2001:db8::42]:51820")
        #expect(ep?.host == "2001:db8::42")
        #expect(ep?.port == 51820)
    }

    @Test("Rejects missing PrivateKey")
    func rejectsMissingPrivateKey() {
        let bad = """
        [Interface]
        Address = 10.0.0.2/32
        [Peer]
        PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
        Endpoint = 1.2.3.4:51820
        """
        #expect(throws: WireGuardConfigError.missingPrivateKey) {
            _ = try WireGuardConfigParser.parse(bad)
        }
    }

    @Test("Rejects invalid Endpoint")
    func rejectsInvalidEndpoint() {
        let bad = """
        [Interface]
        PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=
        Address = 10.0.0.2/32
        [Peer]
        PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
        Endpoint = not-valid-no-port
        """
        #expect(throws: WireGuardConfigError.invalidEndpoint) {
            _ = try WireGuardConfigParser.parse(bad)
        }
    }

    @Test("Sanitizes profile identifiers safely")
    func sanitizeProfileId() {
        #expect(WireGuardConfigParser.sanitizeProfileId("My Home VPN.conf") == "My-Home-VPN")
        #expect(WireGuardConfigParser.sanitizeProfileId("office_wg01.CONF") == "office_wg01")
    }
}
