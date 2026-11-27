import Foundation

public enum GlobMatcher {
    /// Matches `text` against a glob pattern supporting `*` (0+ chars) and `?` (1 char).
    public static func matches(_ text: String, pattern: String, caseInsensitive: Bool = true) -> Bool {
        let s = Array(caseInsensitive ? text.lowercased() : text)
        let p = Array(caseInsensitive ? pattern.trimmingCharacters(in: .whitespaces).lowercased() : pattern.trimmingCharacters(in: .whitespaces))
        guard !p.isEmpty else { return false }

        var si = 0
        var pi = 0
        var starIdx = -1
        var matchIdx = 0

        while si < s.count {
            if pi < p.count && (p[pi] == "?" || p[pi] == s[si]) {
                si += 1
                pi += 1
            } else if pi < p.count && p[pi] == "*" {
                starIdx = pi
                matchIdx = si
                pi += 1
            } else if starIdx != -1 {
                pi = starIdx + 1
                matchIdx += 1
                si = matchIdx
            } else {
                return false
            }
        }
        while pi < p.count && p[pi] == "*" {
            pi += 1
        }
        return pi == p.count
    }

    public static func matchesAny(_ text: String, patterns: [String], caseInsensitive: Bool = true) -> Bool {
        patterns.contains { matches(text, pattern: $0, caseInsensitive: caseInsensitive) }
    }
}
