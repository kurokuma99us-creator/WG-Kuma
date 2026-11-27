import Foundation
import WGKumaCore

/// Bounded 500-entry ring buffer and ISO8601 formatter for diagnostic UI logs.
@MainActor
public final class LogStore {
    private static let isoFormatter = ISO8601DateFormatter()
    public let maxEntries: Int
    public private(set) var entries: [LogEntry] = []

    public init(maxEntries: Int = 500) {
        self.maxEntries = max(10, maxEntries)
    }

    public func append(category: LogCategory, level: LogLevel = .info, message: String) {
        entries.append(LogEntry(category: category, level: level, message: message))
        if entries.count > maxEntries {
            entries.removeFirst(entries.count - maxEntries)
        }
    }

    public func clear() {
        entries.removeAll()
    }

    public func exportText() -> String {
        entries
            .map { "[\(Self.isoFormatter.string(from: $0.timestamp))] [\($0.category.rawValue)] [\($0.level.rawValue)] \($0.message)" }
            .joined(separator: "\n")
    }
}
