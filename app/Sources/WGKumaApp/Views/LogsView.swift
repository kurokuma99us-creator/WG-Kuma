import SwiftUI
import AppKit
import WGKumaCore
import WGKumaAppCore

private final class LogsUIState: ObservableObject {
    @Published var selectedCategory: LogCategory? = nil
    @Published var searchText: String = ""
}

struct LogsView: View {
    @EnvironmentObject private var controller: TunnelController
    @StateObject private var ui = LogsUIState()

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    private var filteredLogs: [LogEntry] {
        let q = ui.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return controller.logs.reversed().filter { entry in
            if let cat = ui.selectedCategory, entry.category != cat { return false }
            if q.isEmpty { return true }
            return entry.message.lowercased().contains(q)
        }
    }

    var body: some View {
        let t = controller.l10n.t
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField(t("篩選日誌...", "Filter logs..."), text: $ui.searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 240)

                Picker("", selection: $ui.selectedCategory) {
                    Text(t("全部", "All")).tag(LogCategory?.none)
                    ForEach(LogCategory.allCases, id: \.self) { cat in
                        Text(cat.rawValue).tag(LogCategory?.some(cat))
                    }
                }
                .labelsHidden()
                .frame(maxWidth: 130)

                Spacer()

                Button(t("複製全部", "Copy All")) {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(controller.exportLogsText(), forType: .string)
                }

                Button(t("清空", "Clear")) {
                    controller.clearLogs()
                }
            }
            .padding(12)
            .background(.quaternary.opacity(0.25))

            Divider()

            List(filteredLogs) { entry in
                HStack(alignment: .top, spacing: 8) {
                    Text(Self.timeFormatter.string(from: entry.timestamp))
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .frame(width: 68, alignment: .leading)

                    Text(entry.category.rawValue)
                        .font(.caption2.monospaced().bold())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(levelColor(entry.level).opacity(0.16), in: RoundedRectangle(cornerRadius: 4))
                        .foregroundStyle(levelColor(entry.level))
                        .frame(width: 56)

                    Text(entry.message)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.vertical, 1)
            }
        }
    }

    private func levelColor(_ level: LogLevel) -> Color {
        switch level {
        case .info: return .blue
        case .warning: return .orange
        case .error: return .red
        }
    }
}
