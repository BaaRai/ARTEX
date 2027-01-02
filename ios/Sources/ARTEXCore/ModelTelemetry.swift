import Foundation

public enum ModelTiming {
    public static func milliseconds(_ raw: JSONValue) -> Double? {
        let value: Double
        switch raw { case .integer(let n): value = Double(n); case .number(let n): value = n; default: return nil }
        return value.isFinite && value >= 0 ? value : nil
    }
    public static func label(_ raw: JSONValue) -> String {
        guard let value = milliseconds(raw) else { return "—" }
        return value < 1000 ? String(format: "%.0f ms", value) : String(format: "%.2f s", value / 1000)
    }
}
public struct ModelCallRecord: Identifiable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws { guard raw["id"].int > 0 else { throw APIError.invalidResponse }; self.raw = raw }
    public var id: String { raw["id"].string }
    public var model: String { raw["model"].string }
    public var ttft: Double? { ModelTiming.milliseconds(raw["ttft_ms"]) }
    public var ttftLabel: String {
        ttft == nil ? AppLocalization.text("未采集", "Not collected") : ModelTiming.label(raw["ttft_ms"])
    }
    public var timestamp: Date? { WireDate.parse(raw["ts"].string) }
}

enum ModelTelemetry {
    static func validTask(_ task: String) -> Bool {
        guard let id = Int64(task) else { return false }
        return id > 0 && String(id) == task
    }
    static func query(hours: String, taskID: String?) throws -> [String: String] {
        guard ["1", "6", "24"].contains(hours) else { throw APIError.invalidResponse }
        var query = ["hours": hours]
        if let taskID {
            guard validTask(taskID) else { throw APIError.invalidResponse }
            query["task_id"] = taskID
        }
        return query
    }
}
