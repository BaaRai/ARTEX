import Foundation

public enum JSONValue: Codable, Hashable, Sendable {
    case object([String: JSONValue]), array([JSONValue]), string(String), integer(Int64), number(Double), bool(Bool), null
    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Int64.self) { self = .integer(v) }
        else if let v = try? c.decode(Double.self) { self = .number(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .object(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .integer(let v): try c.encode(v)
        case .number(let v): try c.encode(v)
        case .bool(let v): try c.encode(v)
        case .null: try c.encodeNil()
        }
    }
    public subscript(_ key: String) -> JSONValue { if case .object(let v) = self { return v[key] ?? .null }; return .null }
    public var string: String { switch self { case .string(let v): return v; case .integer(let v): return String(v); default: return "" } }
    public var int: Int { switch self { case .integer(let v): return Int(v); case .number(let v): return Int(exactly: v.rounded(.towardZero)) ?? 0; case .string(let v): return Int(v) ?? 0; default: return 0 } }
    public var bool: Bool { if case .bool(let v) = self { return v }; return false }
    public var array: [JSONValue] { if case .array(let v) = self { return v }; return [] }
    public static func parse(_ text: String) -> JSONValue { (try? JSONDecoder().decode(Self.self, from: Data(text.utf8))) ?? .null }
    public var pretty: String { let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]; return (try? String(decoding: e.encode(self), as: UTF8.self)) ?? string }
}

public struct RemoteSource: Identifiable, Codable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var address: String
    public var note: String
    public var version: String?
    public var verifiedAt: Date?
    // A view captures its namespace by value. Never restore it from source settings.
    private enum CodingKeys: String, CodingKey { case id, name, address, note, version, verifiedAt }
    var cacheID = UUID()
    var cachePrefix: String { id.uuidString + ":" + cacheID.uuidString }
    func taskDraftKey(copying taskID: String?) -> String {
        cachePrefix + (taskID.map { ":copy-draft:" + $0 } ?? ":create-draft")
    }
    public init(id: UUID = UUID(), name: String, address: String, note: String = "") { self.id = id; self.name = name; self.address = address; self.note = note }
}

public struct TaskRecord: Identifiable, Codable, Hashable, Sendable {
    static func list(from response: JSONValue) throws -> [TaskRecord] {
        guard case .object(let envelope) = response, let tasks = envelope["tasks"] else {
            throw APIError.invalidResponse
        }
        if tasks == .null { return [] } // Legacy empty list.
        guard case .array(let rows) = tasks else { throw APIError.invalidResponse }
        return try rows.map(TaskRecord.init)
    }

    public let raw: JSONValue
    public init(_ raw: JSONValue) throws { guard !raw["id"].string.isEmpty else { throw APIError.invalidResponse }; self.raw = raw }
    public var id: String { raw["id"].string }
    public var name: String { raw["name"].string.isEmpty ? (raw["description"].string.isEmpty ? "Task #\(id)" : raw["description"].string) : raw["name"].string }
    public var description: String { raw["description"].string }
    public var goal: String { raw["goal"].string }
    public var status: String { raw["status"].string }
    public var pinned: Bool { raw["pinned"].bool }
    public var terminal: Bool { ["done", "failed", "timeout"].contains(status) }
    public var canPause: Bool { ["created", "queued", "running"].contains(status) }
    public var canResume: Bool { status == "paused" }
    public var archiveBlockReason: String? {
        if raw["queued"].bool || status == "queued" { return AppLocalization.text("请先暂停排队中的任务，再归档。", "Please pause the queued task first, then archive.") }
        if !canResume && !terminal { return AppLocalization.text("请先暂停任务，再归档。", "Please pause the task first, then archive.") }
        if !raw["archive_blocked_by_task_id"].string.isEmpty { return AppLocalization.text("Task #\(raw["archive_blocked_by_task_id"].string) 正在继承此任务，请先处理关联任务。", "Task #\(raw["archive_blocked_by_task_id"].string) is inheriting this task, please first handle the associated task.") }
        return nil
    }
    public var canArchive: Bool { archiveBlockReason == nil }
    public var lastActivityDate: Date? {
        if raw["last_activity_unix"].int > 0 { return Date(timeIntervalSince1970: TimeInterval(raw["last_activity_unix"].int)) }
        return WireDate.parse(raw["last_activity"].string)
    }
    public var updated: String { lastActivityDate?.ISO8601Format() ?? raw["created_at"].string }
    public var critical: Int { raw["findings"]["critical"].int }
    public var high: Int { raw["findings"]["high"].int }
    public var findingsTotal: Int { ["critical", "high", "medium", "low"].reduce(0) { $0 + raw["findings"][$1].int } }
}

public struct ArchiveRecord: Identifiable, Codable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws {
        guard raw["id"].int > 0, raw["task_id"].int > 0 else { throw APIError.invalidResponse }
        self.raw = raw
    }
    public var id: String { raw["id"].string }
    public var taskID: String { raw["task_id"].string }
    public var name: String { raw["task_name"].string.isEmpty ? "Task #\(taskID)" : raw["task_name"].string }
    public var state: String { raw["state"].string }
    public var progress: Int { min(100, max(0, raw["progress"].int)) }
    public var busy: Bool { ["archive_queued", "archiving", "restore_queued", "restoring", "delete_queued", "deleting"].contains(state) }
    public var canRestore: Bool { ["ready", "restore_failed"].contains(state) }
    public var canRetryArchive: Bool { state == "archive_failed" }
    public var timestamp: String { raw["archived_at"].string.isEmpty ? raw["requested_at"].string : raw["archived_at"].string }
    public var stateLabel: String { ["archive_queued":AppLocalization.text("等待归档", "Waiting to be archived"), "archiving":AppLocalization.text("归档中", "Archiving"), "archive_failed":AppLocalization.text("归档失败", "Archiving failed"), "ready":AppLocalization.text("已归档", "Archived"), "restore_queued":AppLocalization.text("等待恢复", "Waiting to recover"), "restoring":AppLocalization.text("恢复中", "Restoring"), "restore_failed":AppLocalization.text("恢复失败", "Restoration failed"), "delete_queued":AppLocalization.text("等待删除", "Waiting to delete"), "deleting":AppLocalization.text("删除中", "Deleting"), "delete_failed":AppLocalization.text("删除失败", "Deletion failed")][state] ?? state }
    public var phaseLabel: String { ["queued":AppLocalization.text("排队中", "Queued"), "starting":AppLocalization.text("准备中", "Preparing"), "stage_files":AppLocalization.text("整理文件", "Organizing files"), "snapshot_database":AppLocalization.text("整理任务记录", "Organizing task records"), "snapshot_traffic":AppLocalization.text("整理流量", "Organizing traffic"), "compress":AppLocalization.text("压缩归档", "Compressing and archiving"), "compact_traffic":AppLocalization.text("整理流量存储", "Organizing traffic storage"), "compact_database":AppLocalization.text("完成数据归档", "Data archiving completed"), "verify_package":AppLocalization.text("校验归档", "Verify archive"), "restore_traffic":AppLocalization.text("恢复流量", "Restore traffic"), "restore_files":AppLocalization.text("恢复文件", "Restore files"), "restore_database":AppLocalization.text("恢复任务记录", "Restore task logs"), "consume_package":AppLocalization.text("完成恢复", "Restore complete"), "failed":AppLocalization.text("处理失败", "Processing failed"), "done":AppLocalization.text("处理完成", "Processing complete")][raw["phase"].string] ?? raw["phase"].string }
}

public struct FindingRecord: Identifiable, Codable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws { guard !raw["id"].string.isEmpty else { throw APIError.invalidResponse }; self.raw = raw }
    // Task responses use node IDs. Only a standalone finding ID can load detail.
    var contextTaskID: String?
    var detailID: String? {
        if !raw["finding_id"].string.isEmpty { return raw["finding_id"].string }
        return contextTaskID == nil ? raw["id"].string : nil
    }
    public var id: String { detailID ?? "node:" + raw["id"].string }

    static func taskRows(_ response: JSONValue, task: String, query: String = "",
                         severity: String = "", status: String = "", sort: String = "time") throws -> [Self] {
        guard case .array(let rows) = response else { throw APIError.invalidResponse }
        let order = ["critical", "high", "medium", "low"]
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let dates = Date.ISO8601FormatStyle()
        let matches = try rows.compactMap { raw -> (Self, Int, Date)? in
            var row = try Self(raw)
            guard row.taskID == task || (raw["inherited"].bool && !row.taskID.isEmpty && raw["source_task_id"].string == row.taskID),
                  severity.isEmpty || severity == row.severity, status.isEmpty || status == row.status,
                  term.isEmpty || [row.name, row.assetText, raw["summary"].string, raw["vulnclass"].string,
                                   raw["evidence"].string].contains(where: { $0.localizedCaseInsensitiveContains(term) }) else { return nil }
            row.contextTaskID = task
            let rank = sort == "severity" ? order.firstIndex(of: row.severity) ?? order.count : 0
            return (row, rank, (try? dates.parse(raw["ts"].string)) ?? .distantPast)
        }
        return matches.sorted { a, b in a.1 != b.1 ? a.1 < b.1 : a.2 > b.2 }.map(\.0)
    }
    public var name: String { raw["name"].string.isEmpty ? raw["vulnclass"].string : raw["name"].string }
    public var severity: String { raw["severity"].string }
    public var status: String { raw["status"].string }
    public var taskID: String { raw["task_id"].string }
    public var assetText: String { raw["assets"].array.map { $0["label"].string }.joined(separator: " · ") }
}

public struct SessionDescriptor: Identifiable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let role: String
    public let status: String
    public let timestamp: String
    public let inherited: Bool
    public var segment: Int? { id.hasPrefix("main:") ? Int(id.dropFirst(5)) : nil }
    public var writable: Bool { segment != nil && !inherited }
    public init(id: String, title: String, role: String, status: String = "", timestamp: String = "", inherited: Bool = false) { self.id = id; self.title = title; self.role = role; self.status = status; self.timestamp = timestamp; self.inherited = inherited }
    public static func main(_ segment: Int) -> Self { .init(id: "main:\(segment)", title: AppLocalization.text("主对话 #\(segment)", "Main conversation #\(segment)"), role: "Main Agent") }
    public static func worker(_ raw: JSONValue) -> Self {
        let payload = JSONValue.parse(raw["payload"].string)
        let label = payload["summary"].string
        return .init(id: "intent:\(raw["id"].string)", title: label.isEmpty ? "Worker #\(raw["id"].string)" : label, role: "Worker #\(raw["id"].string)", status: raw["state"].string, timestamp: raw["ts"].string, inherited: raw["inherited"].bool)
    }
}

public struct ActivityRecord: Identifiable, Codable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws { guard raw["seq"].int > 0 || (raw["transient"].bool && !raw["live_id"].string.isEmpty) else { throw APIError.invalidResponse }; self.raw = raw }
    public var id: String { transient ? "live:" + liveID : "\(raw["source_task_id"].string):\(seq)" }
    public var liveID: String { raw["live_id"].string }
    public var transient: Bool { raw["transient"].bool }
    public var seq: Int { raw["seq"].int }
    public var kind: String { raw["kind"].string }
    public var summary: String { raw["summary"].string }
    public var detail: String { raw["detail"].string }
    public var sessionKey: String {
        let worker = raw["worker"].string
        if worker == "mainagent" { return "main:\(raw["main_seg"].int)" }
        if worker == "planner" { return "plan" }
        if !raw["intent_id"].string.isEmpty { return "intent:\(raw["intent_id"].string)" }
        return "unknown"
    }
    public static func merge(_ old: [Self], _ new: [Self]) -> [Self] {
        var map = Dictionary(old.map { ($0.id, $0) }, uniquingKeysWith: { _, b in b })
        for record in new { map[record.id] = record }
        return map.values.sorted { $0.seq < $1.seq }
    }
}

public struct TaskDraft: Codable, Equatable, Sendable {
    public var name = ""
    public var description = ""
    public var goal = ""
    public var timeoutMinutes = ""
    // Local only. Drafts saved by older clients have no pending marker.
    var pendingCreation: Bool?
    public init() {}
    public var valid: Bool { !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && name.count <= 200 && !goal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && (timeoutMinutes.isEmpty || (Int(timeoutMinutes).map { $0 > 0 && $0 <= 525600 } ?? false)) }
    public var payload: JSONValue { .object(["name": .string(name.trimmingCharacters(in: .whitespacesAndNewlines)), "description": .string(description.isEmpty ? name : description), "goal": .string(goal), "timeout_seconds": .integer(Int64((Int(timeoutMinutes) ?? 0) * 60)), "coverage_enabled": .bool(true)]) }
}

public enum StatusLabel {
    public static func text(_ value: String) -> String { ["created":AppLocalization.text("已创建", "Created"), "queued":AppLocalization.text("排队中", "Queued"), "running":AppLocalization.text("运行中", "Running"), "paused":AppLocalization.text("已暂停", "Paused"), "done":AppLocalization.text("已完成", "Completed"), "failed":AppLocalization.text("失败", "Failed"), "timeout":AppLocalization.text("超时", "Timeout"), "pending":AppLocalization.text("待处理", "Pending"), "in_progress":AppLocalization.text("处理中", "Processing"), "confirmed":AppLocalization.text("已确认", "Confirmed"), "resolved":AppLocalization.text("已解决", "Resolved"), "fixed":AppLocalization.text("已修复", "Fixed"), "false_positive":AppLocalization.text("误报", "False positive"), "ignored":AppLocalization.text("已忽略", "Ignored"), "duplicate":AppLocalization.text("重复", "Duplicate"), "risk_accepted":AppLocalization.text("已接受风险", "Risk accepted"), "ready":AppLocalization.text("就绪", "Ready"), "claimed":AppLocalization.text("执行中", "Running"), "completed":AppLocalization.text("已完成", "Completed"), "stopped":AppLocalization.text("已停止", "Stopped"), "deleted":AppLocalization.text("已删除", "Deleted")][value] ?? value }
}
