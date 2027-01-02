import Foundation
#if SWIFT_PACKAGE
@testable import ARTEXCore
#endif

@MainActor final class DemoServer {
    var features: Set<ServerFeature> {
        let arguments = ProcessInfo.processInfo.arguments
        if arguments.contains("--demo-no-features") { return [] }
        var enabled: Set<ServerFeature> = [.modelTelemetry]
        if arguments.contains("--demo-intercepts") { enabled.insert(.intercepts) }
        if arguments.contains("--demo-push-task") || arguments.contains("--demo-push-finding") { enabled.insert(.push) }
        return enabled
    }
    var tasks: [JSONValue] = [
        .parse(##"{"id":"52","name":"商城 API 安全评估","description":"shop.example.test · API 与访问控制","goal":"检查测试商城的授权边界，整理已有证据并避免重复验证。","status":"running","pinned":true,"created_at":"2026-11-11T01:12:00Z","last_activity":"2026-11-11T02:40:00Z","in_flight":2,"goals_met":3,"goals_total":8,"findings":{"critical":1,"high":2},"tokens":{"input_tokens":128400,"output_tokens":42800}}"##),
        .parse(##"{"id":"51","name":"登录与会话安全检查","description":"auth.example.test · 登录与会话","goal":"验证会话管理。","status":"queued","created_at":"2026-11-11T01:09:00Z","findings":{}}"##),
        .parse(##"{"id":"49","name":"管理后台权限复核","description":"admin.example.test · 角色权限","goal":"复核角色权限边界。","status":"paused","created_at":"2026-11-10T03:00:00Z","findings":{"high":1}}"##),
        .parse(##"{"id":"47","name":"文件服务安全基线","description":"files.example.test · 存储与下载","goal":"检查文件服务基线。","status":"done","created_at":"2026-11-10T01:00:00Z","findings":{}}"##)
    ]
    var findings: [JSONValue] = [
        .parse(##"{"id":"108","finding_id":"108","task_id":"52","name":"订单接口缺少对象级访问校验","severity":"high","status":"confirmed","vulnclass":"访问控制","summary":"测试环境的订单接口未验证资源与当前用户的归属关系。","evidence":"已保存两组测试身份的响应对照。","report":"# 订单对象级访问控制\n\n## 影响\n测试身份可读取权限范围外的订单。\n\n## 修复建议\n在服务端统一验证资源归属，并加入回归检查。","assets":[{"id":"7","label":"shop.example.test","type":"domain"}],"ts":"2026-11-11T02:30:00Z","traffic_count":2}"##),
        .parse(##"{"id":"107","task_id":"52","name":"内部配置文件可被公开读取","severity":"critical","status":"confirmed","vulnclass":"信息暴露","summary":"内部配置不应向外公开。","evidence":"隔离环境验证。","ts":"2026-11-11T02:25:00Z"}"##)
    ]
    private var messages: [String: [JSONValue]] = ["52:main:2": [
        .parse(##"{"seq":101,"worker":"mainagent","main_seg":2,"kind":"user","summary":"优先关注订单接口的权限边界，已有发现不要重复验证。","ts":"2026-11-11T02:28:00Z"}"##),
        .parse(##"{"seq":102,"worker":"mainagent","main_seg":2,"kind":"text","summary":"收到。我会将这个方向补充到任务提示中，并结合当前执行结果安排后续检查。","ts":"2026-11-11T02:28:10Z"}"##),
        .parse(##"{"seq":103,"worker":"mainagent","main_seg":2,"kind":"tool_result","tool":"add_hint","summary":"策略提示已记录","detail":"演示模式：此操作不会发送到服务器。","ts":"2026-11-11T02:28:11Z"}"##)
    ]]
    var archives: [JSONValue] = [
        .parse(#"{"id":12,"task_id":31,"task_name":"历史登录检查","task_description":"auth.example.test","task_goal":"复核已完成的测试记录。","original_status":"done","state":"ready","phase":"done","progress":100,"original_size":25165824,"compressed_size":6291456,"archived_at":"2026-11-09T02:00:00Z","requested_at":"2026-11-09T01:58:00Z","data_counts":{"activity":1200,"findings":3},"warnings":[]}"#)
    ]
    var archivedTasks: [String: JSONValue] = [:]
    var archivePolls: [String: Int] = [:]
    private var lastTaskID = 0

    let interceptEpoch: Date

    init(interceptEpoch: Date = Date().addingTimeInterval(-2)) {
        self.interceptEpoch = Date(timeIntervalSince1970: floor(interceptEpoch.timeIntervalSince1970))
        lastTaskID = max(tasks.map { $0["id"].int }.max() ?? 0, archives.map { $0["task_id"].int }.max() ?? 0)
    }

    func call(_ path: String, method: String, query: [String: String], body: JSONValue?) throws -> JSONValue {
        if path.hasPrefix("mobile/intercepts/") { return interceptFixture(path, query: query) }
        if path == "llm/telemetry" {
            let now = Date()
            let formatter = ISO8601DateFormatter()
            let hasRows = query["task_id"] == nil || query["task_id"] == "52"
            var rows: [JSONValue] = []
            for n in 1...3 where hasRows {
                let ttft: JSONValue = n == 3 ? .null : .integer(n == 1 ? 600 : 1000)
                let row: [String: JSONValue] = [
                    "id": .integer(Int64(9000 + n)), "model": .string(n == 3 ? "example-b" : "example-a"),
                    "task_id": .string("52"), "status": .string(n == 3 ? "error" : "ok"),
                    "ts": .string(formatter.string(from: now.addingTimeInterval(Double(-n * 40)))),
                    "ttft_ms": ttft,
                    "latency_ms": .integer(1800), "input_tokens": .integer(1200), "output_tokens": .integer(300)
                ]
                rows.append(.object(row))
            }
            let summary = JSONValue.parse(hasRows
                ? #"{"calls":3,"ttft_samples":2,"errors":1,"p50_ms":800,"p95_ms":980,"average_ms":800}"#
                : #"{"calls":0,"ttft_samples":0,"errors":0,"p50_ms":null,"p95_ms":null,"average_ms":null}"#)
            let groups: [JSONValue] = hasRows ? [
                .parse(#"{"model":"example-a","calls":2,"ttft_samples":2,"errors":0,"p50_ms":800,"p95_ms":980,"average_ms":800}"#),
                .parse(#"{"model":"example-b","calls":1,"ttft_samples":0,"errors":1,"p50_ms":null,"p95_ms":null,"average_ms":null}"#)
            ] : []
            return .object(["items": .array(rows), "summary": summary, "providers": .array(groups),
                            "sample_limit": .integer(200), "hours": .integer(Int64(query["hours"] ?? "") ?? 1),
                            "sampled_at": .string(formatter.string(from: now)),
                            "ttft_definition": .string("Milliseconds until first non-empty streamed output")])
        }
        if path == "assets/counts" { return .object(Dictionary(uniqueKeysWithValues: AssetKind.allCases.map { ($0.rawValue, .integer($0 == .rootDomain ? 62 : 1)) })) }
        if path == "assets" {
            let type = query["type"] ?? "root_domain"
            let all: [JSONValue] = (1...(type == "root_domain" ? 62 : 1)).map { n in .object(["id": .integer(Int64(n)), "type": .string(type), "domain": .string(n == 1 ? "shop.example.test" : "asset-\(n).example.test"), "ip": .string("203.0.113.10"), "url": .string("https://shop.example.test/api/orders"), "app_name": .string(AppLocalization.text("测试商城", "Test Mall")), "bundle_id": .string("test.example.shop"), "page_title": .string(AppLocalization.text("测试商城 · 订单服务", "Test Mall · Order Service")), "status_code": .integer(200), "port": .integer(443), "technologies": .array([.string("Nginx"), .string("React")]), "task_ids": .array([.integer(52)]), "last_seen": .string("2026-11-12T02:00:00Z")]) }
            let filtered = all.filter { query["dsl", default: ""].isEmpty || $0.pretty.localizedCaseInsensitiveContains(query["dsl"]!) }
            return .object(["total": .integer(Int64(filtered.count)), "assets": .array(Array(filtered.dropFirst(Int(query["offset"] ?? "0") ?? 0).prefix(50)))])
        }
        if path == "health" { return .parse(##"{"ok":true,"service":"artex","version":"demo"}"##) }
        if path == "task-archives" {
            let filtered = archives.filter { row in
                (query["state", default: ""].isEmpty || row["state"].string == query["state"]) &&
                (query["q", default: ""].isEmpty || (row["task_name"].string + row["task_id"].string).localizedCaseInsensitiveContains(query["q"]!))
            }
            let start = max(0, ((Int(query["page"] ?? "1") ?? 1) - 1) * 30)
            return .object(["items": .array(Array(filtered.dropFirst(start).prefix(30))), "total": .integer(Int64(filtered.count))])
        }
        if path.hasPrefix("task-archives/") {
            let id = String(path.split(separator: "/")[1])
            guard let index = archives.firstIndex(where: { $0["id"].string == id }), case .object(var row) = archives[index] else { throw APIError.http(404, AppLocalization.text("归档不存在", "Archive does not exist")) }
            if path.hasSuffix("/restore") && method == "POST" {
                guard ["ready", "restore_failed"].contains(row["state"]?.string ?? "") else { throw APIError.http(409, AppLocalization.text("归档尚未就绪", "Archive is not ready yet")) }
                row["state"] = .string("restore_queued"); row["phase"] = .string("queued"); row["progress"] = .integer(0); archivePolls[id] = 0
            } else if method == "GET" && ["archive_queued", "archiving", "restore_queued", "restoring"].contains(row["state"]?.string ?? "") {
                archivePolls[id, default: 0] += 1
                let restoring = row["state"]!.string.hasPrefix("restor")
                if archivePolls[id, default: 0] >= 3 {
                    if restoring {
                        let taskID = row["task_id"]!.string
                        let original = archivedTasks[taskID] ?? .object(["id": .string(taskID), "name": row["task_name"]!, "status": row["original_status"] ?? .string("paused"), "goal": row["task_goal"] ?? .string("")])
                        tasks.removeAll { $0["id"].string == taskID }; tasks.append(original); archives.remove(at: index)
                        throw APIError.http(404, AppLocalization.text("恢复后归档记录已移除", "Archive record has been removed after recovery"))
                    }
                    tasks.removeAll { $0["id"].string == row["task_id"]!.string }
                    row["state"] = .string("ready"); row["phase"] = .string("done"); row["progress"] = .integer(100); row["archived_at"] = .string(ISO8601DateFormatter().string(from: Date()))
                } else { row["state"] = .string(restoring ? "restoring" : "archiving"); row["phase"] = .string(restoring ? "restore_files" : "compress"); row["progress"] = .integer(Int64(archivePolls[id]! * 30)) }
            }
            archives[index] = .object(row); return archives[index]
        }
        if path == "tasks" {
            if method == "POST", case .object(var fields) = body {
                lastTaskID += 1
                fields["id"] = .string(String(lastTaskID))
                fields["status"] = .string("queued")
                fields["created_at"] = .string(ISO8601DateFormatter().string(from: Date()))
                let result = JSONValue.object(fields)
                tasks.insert(result, at: 0)
                return result
            }
            return .object(["tasks": .array(tasks)])
        }
        if path.hasPrefix("tasks/") {
            let id = String(path.split(separator: "/")[1])
            if path.hasSuffix("chat/status") { return .object(["running": .bool(false)]) }
            if path.hasSuffix("chat/stop") { return .object(["status": .string("idle")]) }
            guard let i = tasks.firstIndex(where: { $0["id"].string == id }) else { throw APIError.http(404, AppLocalization.text("Task 已不存在", "Task no longer exists")) }
            if path.hasSuffix("/archive") && method == "POST" {
                let task = try TaskRecord(tasks[i]); guard task.canArchive else { throw APIError.http(409, AppLocalization.text("请先暂停任务", "Please pause the task first")) }
                archivedTasks[id] = tasks[i]
                let job = JSONValue.object(["id": .integer(Int64((archives.map { $0["id"].int }.max() ?? 12) + 1)), "task_id": .string(id), "task_name": .string(task.name), "task_goal": .string(task.goal), "original_status": .string(task.status), "state": .string("archive_queued"), "phase": .string("queued"), "progress": .integer(0), "original_size": .integer(8388608), "compressed_size": .integer(2097152), "requested_at": .string(ISO8601DateFormatter().string(from: Date()))])
                archives.insert(job, at: 0); archivePolls[job["id"].string] = 0; return job
            }
            if method == "DELETE" { tasks.remove(at: i); return .object(["deleted": .string(id)]) }
            if case .object(var fields) = tasks[i] {
                if path.hasSuffix("control") { fields["status"] = .string(body?["action"].string == "pause" ? "paused" : "running") }
                if method == "PATCH", case .object(let patch) = body { patch.forEach { fields[$0.key] = $0.value } }
                tasks[i] = .object(fields)
            }
            return tasks[i]
        }
        if path == "exploration/findings" {
            if let task = query["task"] {
                return .array(findings.filter { $0["task_id"].string == task }.map { row in
                    guard case .object(var fields) = row else { return row }
                    fields["finding_id"] = row["id"]
                    return .object(fields)
                })
            }
            let filtered = findings.filter { f in (query["task_id", default: ""].isEmpty || f["task_id"].string == query["task_id"]) && (query["severity", default: ""].isEmpty || f["severity"].string == query["severity"]) && (query["status", default: ""].isEmpty || f["status"].string == query["status"]) && (query["q", default: ""].isEmpty || f.pretty.localizedCaseInsensitiveContains(query["q"]!)) }
            return .object(["items": .array(filtered), "total": .integer(Int64(filtered.count))])
        }
        if path.hasPrefix("exploration/findings/") { return findings.first { $0["id"].string == path.split(separator: "/").last.map(String.init) } ?? .null }
        if path == "exploration/main-sessions" { return .parse(##"{"sessions":[{"seq":2},{"seq":1},{"seq":0}],"current":2}"##) }
        if path == "exploration/intents" {
            let before = Int(query["before"] ?? "0") ?? 0
            let paged = query["page"] != nil || query["before"] != nil
            let limit = paged ? 20 : (Int(query["limit"] ?? "") ?? 20)
            let ids = (1...38).reversed().filter { before == 0 || $0 < before }.prefix(limit)
            let items = ids.map { n in
                let summary = n > 35 ? AppLocalization.text("订单访问控制检查", "Order access control check") : AppLocalization.text("接口响应检查", "API response check")
                return JSONValue.object(["id": .string(String(n)), "payload": .string("{\"summary\":\"\(summary) #\(n)\"}"), "state": .string(n > 35 ? "claimed" : "done"), "ts": .string("2026-11-11T02:28:00Z")])
            }
            if !paged { return .array(items) }
            return .object(["items": .array(items), "has_more": .bool((ids.last ?? 1) > 1)])
        }
        if path == "exploration/activity/history" {
            let key = query["session"] ?? "main:2"
            let items: [JSONValue]
            if key.hasPrefix("main:") {
                items = messages["\(query["task"] ?? "52"):\(key)"] ?? []
            } else {
                items = [.object(["seq": .integer(88), "worker": .string(key == "plan" ? "planner" : "work#1"), "intent_id": .string(String(key.split(separator: ":").last ?? "1")), "kind": .string("tool_result"), "summary": .string(AppLocalization.text("执行记录已保存，可展开查看输出。", "Execution record saved, can expand to view output.")), "tool": .string("inspect"), "detail": .string(AppLocalization.text("演示内容：已检查接口响应及权限约束。", "Demo content: Checked interface responses and permission constraints.")), "ts": .string("2026-11-11T02:28:00Z")])]
            }
            return .object(["items": .array(items), "snapshot_cursor": items.last?["seq"] ?? .integer(0),
                            "earliest_cursor": items.first?["seq"] ?? .integer(0), "has_more": .bool(false)])
        }
        if path.hasPrefix("exploration/activity/") { return .object(["detail": .string(AppLocalization.text("演示输出：记录已保存，无真实服务器操作。", "Demo output: Record saved, no real server operations."))]) }
        if path == "chat" {
            let segment = body?["seg"] ?? .integer(2)
            let key = "\(query["task"] ?? "52"):main:\(segment.int)"
            let seq = (messages[key]?.last?["seq"].int ?? 103) + 1
            for (offset, kind, text) in [(0, "user", body?["message"].string ?? ""), (1, "text", AppLocalization.text("已收到这条演示消息。真实连接时，此处显示主 Agent 的回复。", "Received this demo message. During real connection, this shows the main Agent's reply.")) ] {
                messages[key, default: []].append(.object(["seq": .integer(Int64(seq + offset)), "worker": .string("mainagent"), "main_seg": segment, "kind": .string(kind), "summary": .string(text), "ts": .string(ISO8601DateFormatter().string(from: Date()))]))
            }
            return .object(["mode": .string("rule"), "reply": .string(AppLocalization.text("演示回复已生成", "Demo reply generated"))])
        }
        throw APIError.http(404, AppLocalization.text("演示模式未提供此接口", "Demo mode does not provide this interface"))
    }
}
