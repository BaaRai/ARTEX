import Foundation

public enum InterceptMetrics {
    public static func rate(_ raw: JSONValue) -> Double? {
        let value: Double
        switch raw { case .integer(let n): value = Double(n); case .number(let n): value = n; default: return nil }
        return value.isFinite && (0...1).contains(value) ? value : nil
    }
    public static func percent(_ raw: JSONValue) -> String { rate(raw).map { String(format: "%.1f%%", $0 * 100) } ?? "—" }
    public static func source(_ value: String) -> String { ["rule": AppLocalization.text("规则", "Rule"), "model": AppLocalization.text("模型", "Model"), "scope": AppLocalization.text("范围检查", "Scope check"), "unknown": AppLocalization.text("来源未知", "Unknown source")][value] ?? AppLocalization.text("来源未知", "Unknown source") }
    public static func outcome(_ value: String) -> String { ["deny": AppLocalization.text("已拦截", "Blocked"), "allow": AppLocalization.text("已放行", "Allowed"), "pending": AppLocalization.text("待审批", "Pending approval"), "unknown": AppLocalization.text("结果未知", "Result unknown")][value] ?? AppLocalization.text("结果未知", "Result unknown") }
}
public struct InterceptRecord: Identifiable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws { guard raw["id"].int > 0 else { throw APIError.invalidResponse }; self.raw = raw }
    public var id: String { raw["id"].string }
    public var taskID: String { raw["task_id"].string }
    public var taskName: String { taskID.isEmpty ? AppLocalization.text("独立会话", "Independent session") : raw["task_name"].string.isEmpty ? "Task #\(taskID)" : raw["task_name"].string }
    public var label: String { (raw["status"].string == "timeout" ? AppLocalization.text("超时 · ", "Timeout · ") : "") + InterceptMetrics.outcome(raw["outcome"].string) }
    public var canOpenTask: Bool { raw["task_exists"].bool && !taskID.isEmpty && taskID.utf8.allSatisfy { $0 >= 48 && $0 <= 57 } }
}
public struct InterceptTask: Identifiable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws { guard raw["task_id"].int > 0 else { throw APIError.invalidResponse }; self.raw = raw }
    public var id: String { raw["task_id"].string }
    public var name: String { raw["task_name"].string.isEmpty ? "Task #\(id)" : raw["task_name"].string }
}
