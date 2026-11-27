import Foundation

public struct L10n: Sendable {
    public let isChinese: Bool

    public init(language: AppLanguage) {
        switch language {
        case .zhHant:
            self.isChinese = true
        case .en:
            self.isChinese = false
        case .system:
            let preferred = Locale.preferredLanguages.first?.lowercased() ?? "en"
            self.isChinese = preferred.hasPrefix("zh")
        }
    }

    public func t(_ zh: String, _ en: String) -> String {
        isChinese ? zh : en
    }
}
