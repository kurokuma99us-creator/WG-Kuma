import Foundation
import Testing
@testable import WGKumaCore
@testable import WGKumaEngineCore

@Suite("UnifiedWireGuardParser")
struct WireGuardParserUnifiedTests {
    @Test("Handles blank PresharedKey and blank AllowedIPs consistently without drift")
    func blankOptionalFieldsHandledConsistently() throws {
        let conf = """
        [Interface]
        PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=
        Address = 10.66.66.2/24

        [Peer]
        PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
        PresharedKey =
        Endpoint = vpn.example.com:51820
        AllowedIPs =
        """
        let parsed = try WireGuardConfigParser.parse(conf)
        #expect(parsed.presharedKey == nil)
        #expect(parsed.allowedIPs == ["0.0.0.0/0"])
        #expect(parsed.clientIPv4 == "10.66.66.2")
        #expect(parsed.clientCIDR == "10.66.66.2/24")
    }

    @Test("Validates bracketed IPv6 endpoints strictly using inet_pton")
    func validatesBracketedIPv6Endpoints() {
        #expect(WireGuardConfigParser.splitEndpoint("[2001:db8::1]:51820")?.host == "2001:db8::1")
        #expect(WireGuardConfigParser.splitEndpoint("[not-an-ipv6]:51820") == nil)
        #expect(WireGuardConfigParser.splitEndpoint("[::1]:0") == nil)
    }

    @Test("Renders wg setconf preserving Base64 trailing '=' padding and resolved endpoint")
    func rendersSetConfWithResolvedEndpoint() throws {
        let conf = """
        [Interface]
        PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ=
        Address = 10.77.0.2
        DNS = 10.77.0.1

        [Peer]
        PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM=
        PresharedKey = cHJlc2hhcmVka2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=
        Endpoint = ddns.example.com:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        PersistentKeepalive = 25
        """
        let parsed = try WireGuardConfigParser.parse(conf)
        #expect(parsed.clientCIDR == "10.77.0.2/32")

        let setConf = try WireGuardConfigParser.renderSetConf(parsed, resolvedEndpoint: "203.0.113.9:51820")
        #expect(setConf.contains("PrivateKey = cGFzc3dvcmQxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ="))
        #expect(setConf.contains("PublicKey = cHVibGlja2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM="))
        #expect(setConf.contains("PresharedKey = cHJlc2hhcmVka2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="))
        #expect(setConf.contains("Endpoint = 203.0.113.9:51820"))
        #expect(!setConf.contains("Address ="))
        #expect(!setConf.contains("DNS ="))
    }
}
