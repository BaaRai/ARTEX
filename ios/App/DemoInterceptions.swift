import Foundation
#if SWIFT_PACKAGE
@testable import ARTEXCore
#endif

extension DemoServer {
    func interceptFixture(_ path: String, query: [String: String]) -> JSONValue {
        let hours = max(1, Int(query["hours"] ?? "24") ?? 24)
        let asOf = query["as_of"].flatMap(WireDate.parse) ?? interceptEpoch
        let from = asOf.addingTimeInterval(-Double(hours) * 3600)
        let bucketWidth = Double(hours) * 3600 / 24
        let stamp = ISO8601DateFormatter()
        // Keep the one-hour demo as the empty dashboard scenario.
        var buckets = Array(repeating: [JSONValue](), count: 24)
        let selected: [JSONValue] = hours == 1 ? [] : (1...104).reversed().compactMap { n in
            let created = interceptEpoch.addingTimeInterval(-Double(105 - n) * 120)
            guard created >= from, created <= asOf else { return nil }
            let task = n % 3 == 0 ? "49" : "52"
            if let filter = query["task_id"], !filter.isEmpty, filter != task { return nil }
            let outcome = n <= 36 ? "deny" : n <= 100 ? "allow" : n <= 103 ? "pending" : "unknown"
            let record = JSONValue.object([
                "id": .integer(Int64(1000 + n)), "task_id": .string(task), "task_name": .string(task == "52" ? AppLocalization.text("商城 API 安全评估", "E-commerce API Security Assessment") : AppLocalization.text("管理后台权限复核", "Backend Permissions Review")), "task_exists": .bool(true),
                "source": .string(n % 2 == 0 ? "model" : "rule"), "outcome": .string(outcome), "status": .string(["deny":"denied", "allow":"allowed", "pending":"pending", "unknown":"timeout"][outcome]!),
                "agent_name": .string("worker-\(n)"), "tool_name": .string(n % 2 == 0 ? "terminal" : "http_request"),
                "reason": .string(outcome == "deny" ? AppLocalization.text("当前调用会修改评估范围外的资源，审批已阻止执行。请缩小操作范围后重新提交。", "Current call would modify resources outside the assessment scope. Approval has blocked execution. Please narrow the operation scope and resubmit.") : AppLocalization.text("操作限于授权范围内的只读检查。", "Operations are limited to read-only checks within authorized scope.")),
                "created_at": .string(stamp.string(from: created)), "rule_name": .string(n % 2 == 0 ? "" : AppLocalization.text("保护范围外资源", "Resources outside protection scope")),
                "input_preview": .string("{\n  \"command\": \"fixture command\",\n  \"scope\": \"demo-only\"\n}"), "execution_status": .string(outcome == "deny" ? "not_executed" : "unknown")
            ])
            if path.hasSuffix("dashboard") {
                let bucket = min(23, Int(created.timeIntervalSince(from) / bucketWidth))
                buckets[bucket].append(record)
            }
            return record
        }
        func stats(_ items: [JSONValue]) -> JSONValue {
            let denied = items.filter { $0["outcome"].string == "deny" }.count
            let allowed = items.filter { $0["outcome"].string == "allow" }.count
            let legacy = ProcessInfo.processInfo.arguments.contains("--demo-intercept-legacy")
            return .object(["rate_denied": .integer(Int64(legacy ? 0 : denied)), "rate_allowed": .integer(Int64(legacy ? 0 : allowed)), "unmeasured": .integer(Int64(legacy ? denied + allowed : 0)), "total": .integer(Int64(items.count)), "denied": .integer(Int64(denied)), "allowed": .integer(Int64(allowed)), "pending": .integer(Int64(items.filter { $0["outcome"].string == "pending" }.count)), "unknown": .integer(Int64(items.filter { $0["outcome"].string == "unknown" }.count)), "affected_tasks": .integer(Int64(Set(items.filter { $0["outcome"].string == "deny" }.map { $0["task_id"].string }).count)), "rate": legacy || denied + allowed == 0 ? .null : .number(Double(denied) / Double(denied + allowed))])
        }
        func merged(_ value: JSONValue, _ fields: [String: JSONValue]) -> JSONValue { guard case .object(var obj) = value else { return value }; obj.merge(fields) { _, new in new }; return .object(obj) }
        if path.hasSuffix("dashboard") {
            let groups = ["rule", "model"].map { source in merged(stats(selected.filter { $0["source"].string == source }), ["source": .string(source)]) }
            let trend = buckets.enumerated().map { n, rows in merged(stats(rows), ["bucket": .integer(Int64(n))]) }
            return .object(["summary": stats(selected), "sources": .array(hours == 1 ? [] : groups), "trend": .array(trend), "as_of": .string(stamp.string(from: asOf)), "from": .string(stamp.string(from: from)), "hours": .integer(Int64(hours))])
        }
        if path.hasSuffix("tasks") {
            let grouped = ["52", "49"].compactMap { id -> JSONValue? in
                let items = selected.filter { $0["task_id"].string == id }
                guard let first = items.first(where: { $0["outcome"].string == "deny" }) else { return nil }
                return merged(stats(items), ["task_id": .string(id), "task_name": first["task_name"], "task_exists": .bool(true), "task_status": .string(id == "52" ? "running" : "paused"), "last_denied": first["created_at"]])
            }
            return .object(["items": .array(grouped), "total": .integer(Int64(grouped.count))])
        }
        if path.hasSuffix("records") {
            let filtered = selected.filter { ((query["outcome"] ?? "").isEmpty || $0["outcome"].string == query["outcome"]) && ((query["source"] ?? "").isEmpty || $0["source"].string == query["source"]) }
            let cursor = Int(query["before_id"] ?? "") ?? Int.max
            return .object(["items": .array(Array(filtered.filter { $0["id"].int < cursor }.prefix(30))), "total": .integer(Int64(filtered.count)), "as_of": .string(stamp.string(from: asOf))])
        }
        return selected.first { $0["id"].string == path.split(separator: "/").last.map(String.init) } ?? .null
    }
}
