import Foundation

public enum WireDate {
    /// Activity timestamps are RFC 3339; inventory timestamps can be PostgreSQL
    /// strings with a space separator, microseconds and a short UTC offset.
    /// 活动时间使用 RFC 3339；资产时间也可能是带空格、微秒和简写时区的 PostgreSQL 格式。
    public static func parse(_ text: String) -> Date? {
        var value = text
        if value.count > 10 {
            let separator = value.index(value.startIndex, offsetBy: 10)
            if value[separator] == " " { value.replaceSubrange(separator...separator, with: "T") }
        }
        if value.range(of: #"[+-]\d{2}$"#, options: .regularExpression) != nil { value += ":00" }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.date(from: value) ?? ISO8601DateFormatter().date(from: value)
    }
}
