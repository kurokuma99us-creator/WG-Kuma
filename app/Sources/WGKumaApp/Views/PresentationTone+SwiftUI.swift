import SwiftUI
import WGKumaCore

extension PresentationTone {
    var swiftUIColor: Color {
        switch self {
        case .green: return .green
        case .orange: return .orange
        case .blue: return .blue
        case .red: return .red
        case .gray: return .gray
        case .secondary: return .secondary
        }
    }
}
