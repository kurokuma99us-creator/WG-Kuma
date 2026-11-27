import Foundation
import Testing
@testable import WGKumaCore
@testable import WGKumaEngineCore

@Suite("PFPolicyBuilder")
struct PFPolicyBuilderTests {
    @Test("Inbound tunnel reply rule strictly uses 'no state' so TCP SYN-ACK replies match")
    func inboundRuleUsesNoState() {
        let rules = PFPolicyBuilder.buildRules(
            groups: [],
            routeThrough: false,
            tunnelInterface: "utun7",
            clientIP: "10.6.0.2",
            inboundActive: true,
            localNetwork: false,
            lan: LocalLANContext()
        )
        #expect(rules == ["pass out quick on ! lo0 route-to (utun7 10.6.0.2) inet from 10.6.0.2 to any no state"])
        #expect(!rules[0].contains("keep state"))
    }

    @Test("Per-app local network mode allows LAN, locks down router ports, blocks UPnP/NAT-PMP, and routes internet via utun")
    func localNetworkAndRouteThroughRules() {
        let lan = LocalLANContext(
            pairs: [.init(address: "192.168.1.20", cidr: "192.168.1.0/24")],
            subnets: ["192.168.1.0/24"],
            routers: [.init(address: "192.168.1.20", gateway: "192.168.1.1")],
            gateways: ["192.168.1.1"]
        )
        let rules = PFPolicyBuilder.buildRules(
            groups: ["wgk_0123456789ab"],
            routeThrough: true,
            tunnelInterface: "utun5",
            clientIP: "10.8.0.2",
            inboundActive: true,
            localNetwork: true,
            lan: lan
        )

        #expect(rules.contains("pass out quick on ! lo0 inet proto { tcp udp } from 192.168.1.20 to 192.168.1.1 port { 53 80 443 } group wgk_0123456789ab keep state"))
        #expect(rules.contains("block return out quick on ! lo0 inet from any to 192.168.1.1 group wgk_0123456789ab"))
        #expect(rules.contains("block return out quick on ! lo0 inet proto { tcp udp } from any to 192.168.1.0/24 port { 1900 5351 } group wgk_0123456789ab"))
        #expect(rules.contains("pass out quick on ! lo0 route-to (utun5 10.8.0.2) inet proto { tcp udp } from any to any group wgk_0123456789ab keep state"))
        #expect(rules.last == "block return out quick on ! lo0 from any to any group wgk_0123456789ab")
    }

    @Test("Blocks-only Kill Switch mode emits only block rules and no route-to")
    func blocksOnlyKillSwitch() {
        let rules = PFPolicyBuilder.buildRules(
            groups: ["wgk_aabbccddeeff"],
            routeThrough: false,
            tunnelInterface: "utun5",
            clientIP: "10.8.0.2",
            inboundActive: false,
            localNetwork: false,
            lan: LocalLANContext()
        )
        #expect(rules == ["block return out quick on ! lo0 from any to any group wgk_aabbccddeeff"])
    }

    @Test("Detects active system proxy from scutil --proxy output")
    func systemProxyDetection() {
        let clean = """
        <dictionary> {
          HTTPEnable : 0
          HTTPSEnable : 0
          SOCKSEnable : 0
        }
        """
        let proxied = """
        <dictionary> {
          HTTPEnable : 0
          SOCKSEnable : 1
        }
        """
        #expect(!PFPolicyBuilder.isSystemProxyActive(scutilProxyOutput: clean))
        #expect(PFPolicyBuilder.isSystemProxyActive(scutilProxyOutput: proxied))
        #expect(PFPolicyBuilder.isSystemProxyActive(scutilProxyOutput: ""))
    }
}
