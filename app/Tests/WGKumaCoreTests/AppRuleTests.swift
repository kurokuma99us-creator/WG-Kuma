import Testing
@testable import WGKumaCore

@Suite("AppRule")
struct AppRuleTests {
    @Test("Group name format is deterministic and matches wgk_<12hex>")
    func groupNameFormatIsDeterministicAndValid() {
        let g1 = AppRule.makeGroupName(for: "com.google.chrome")
        let g2 = AppRule.makeGroupName(for: "com.google.chrome")
        let g3 = AppRule.makeGroupName(for: "org.mozilla.firefox")

        #expect(g1 == g2)
        #expect(g1 != g3)
        #expect(AppRule.isValidGroupName(g1))
        #expect(g1.hasPrefix("wgk_"))
        #expect(g1.count == 16)
    }

    @Test("Detects unsupported WebKit apps")
    func unsupportedWebKitDetection() {
        #expect(AppRule.isUnsupportedWebKitApp(bundleIdentifier: "com.apple.Safari"))
        #expect(!AppRule.isUnsupportedWebKitApp(bundleIdentifier: "com.google.Chrome"))
    }
}
