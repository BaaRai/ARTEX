import XCTest
@testable import ARTEXCore

final class ARTEXCoreTests: XCTestCase {
    func testClientLanguageSelectionPreservesDynamicValues() {
        XCTAssertEqual(AppLocalization.text("任务概览", "Task overview", language: "zh-Hans"), "任务概览")
        XCTAssertEqual(AppLocalization.text("任务概览", "Task overview", language: "en-US"), "Task overview")
        XCTAssertEqual(AppLocalization.text("Task #42 · 已完成", "Task #42 · Done", language: "en"), "Task #42 · Done")
    }
    func testInterceptMetricsAndUnknownResults() throws {
        XCTAssertEqual(InterceptMetrics.percent(.number(0.36)), "36.0%")
        XCTAssertEqual(InterceptMetrics.percent(.number(0)), "0.0%")
        XCTAssertEqual(InterceptMetrics.percent(.null), "—")
        XCTAssertNil(InterceptMetrics.rate(.number(1.1)))
        XCTAssertNil(InterceptMetrics.rate(.number(-0.1)))
        let timeout = try InterceptRecord(.parse(#"{"id":3,"task_id":"52","task_exists":true,"status":"timeout","outcome":"deny"}"#))
        XCTAssertEqual(timeout.label, AppLocalization.text("超时 · 已拦截", "Timeout · Blocked")); XCTAssertTrue(timeout.canOpenTask)
        let missing = try InterceptRecord(.parse(#"{"id":4,"task_id":"","status":"timeout","outcome":"unknown"}"#))
        XCTAssertEqual(missing.taskName, AppLocalization.text("独立会话", "Independent session")); XCTAssertFalse(missing.canOpenTask)
        XCTAssertThrowsError(try InterceptRecord(.null))
    }
    func testPushRoutesOnlyAcceptKnownKindsAndLocalIdentifiers() throws {
        let source = "00000000-0000-4000-8000-000000000001"
        func payload(_ kind: String, task: String = "52", finding: String = "") -> JSONValue {
            .object(["source_id": .string(source), "event_id": .string("event-1"), "kind": .string(kind), "task_id": .string(task), "finding_id": .string(finding)])
        }
        XCTAssertEqual(PushRoute(payload("task.idle"))?.taskID, "52")
        XCTAssertNotNil(PushRoute(payload("task.done")))
        XCTAssertEqual(PushRoute(payload("finding.critical", finding: "3"))?.findingID, "3")
        XCTAssertNotNil(PushRoute(payload("test", task: "")))
        XCTAssertNil(PushRoute(payload("finding.medium", finding: "3")))
        XCTAssertNil(PushRoute(payload("task.done", task: "../../auth")))
        XCTAssertNil(PushRoute(payload("task.done", task: "https://other.example")))
        XCTAssertNil(PushRoute(payload("task.idle", task: "0")))
        XCTAssertNil(PushRoute(payload("task.done", finding: "3")))
        XCTAssertNil(PushRoute(payload("finding.high", finding: "")))
        XCTAssertNil(PushRoute(.object(["source_id": .string("https://evil.example"), "event_id": .string("1"), "kind": .string("test")])))
    }

    func testModelTelemetryUsesModelAndDistinguishesMissingSamples() throws {
        let response = JSONValue.parse(#"{"items":[{"id":8,"ts":"2026-11-12T01:58:34Z","task_id":"52","model":"example-a","status":"ok","latency_ms":25,"ttft_ms":0,"input_tokens":4,"output_tokens":1},{"id":7,"model":"example-a","status":"error","ttft_ms":null}],"summary":{"calls":2,"ttft_samples":1,"errors":1,"p50_ms":0,"p95_ms":0,"average_ms":0},"providers":[{"model":"example-a","calls":2,"ttft_samples":1,"errors":1,"p50_ms":0,"p95_ms":0,"average_ms":0}],"hours":1,"sample_limit":200}"#)
        let calls = try response["items"].array.map(ModelCallRecord.init)
        XCTAssertEqual(calls.map(\.model), ["example-a", "example-a"])
        XCTAssertEqual(calls[0].ttftLabel, "0 ms")
        XCTAssertNotNil(calls[0].timestamp)
        XCTAssertNil(calls[1].ttft)
        XCTAssertEqual(calls[1].ttftLabel, AppLocalization.text("未采集", "Not collected"))
        XCTAssertNil(ModelTiming.milliseconds(.integer(-1)))
        XCTAssertEqual(ModelTiming.label(.integer(1250)), "1.25 s")
    }

    func testInventoryTimestampFormats() throws {
        let expected = try XCTUnwrap(WireDate.parse("2026-11-12T01:58:34.226726Z"))
        XCTAssertEqual(try XCTUnwrap(WireDate.parse("2026-11-12 01:58:34.226726+00")), expected)
        XCTAssertEqual(try XCTUnwrap(WireDate.parse("2026-11-12 09:58:34.226726+08")), expected)
        XCTAssertNotNil(WireDate.parse("2026-11-12T01:58:34Z"))
        XCTAssertNil(WireDate.parse("unknown"))
    }

    func testLiveTextRevealsOnlyReceivedGraphemesAndSupportsCorrections() throws {
        var reveal = LiveText(); reveal.update("你好👨‍👩‍👧‍👦")
        XCTAssertEqual(reveal.text, ""); reveal.advance(); XCTAssertEqual(reveal.text, "你")
        reveal.update("你好👨‍👩‍👧‍👦一起检查"); XCTAssertEqual(reveal.text, "你")
        for _ in 0..<20 { reveal.advance() }
        XCTAssertEqual(reveal.text, "你好👨‍👩‍👧‍👦一起检查"); XCTAssertTrue(reveal.complete)
        reveal.update("已修订"); XCTAssertEqual(reveal.text, "")
        reveal.update("完整内容", immediate: true); XCTAssertEqual(reveal.text, "完整内容")
        let record = try ActivityRecord(.parse(#"{"seq":0,"live_id":"x","transient":true,"worker":"mainagent","main_seg":2,"kind":"text","detail":"你好"}"#))
        XCTAssertEqual(record.sessionKey, "main:2"); XCTAssertEqual(record.id, "live:x")
        XCTAssertThrowsError(try ActivityRecord(.parse(#"{"seq":0,"live_id":"x"}"#)))
    }
    func testAssetTypesAndCredentialsAreExcluded() throws {
        let asset = try AssetRecord(.parse(#"{"id":123,"type":"endpoint","url":"https://example.test/api","task_ids":[52,"53"],"auth":[{"password":"fixture-secret"}]}"#))
        XCTAssertEqual(asset.title, "https://example.test/api"); XCTAssertEqual(asset.taskIDs, ["52", "53"])
        XCTAssertEqual(asset.kind, .endpoint); XCTAssertEqual(asset.raw["auth"], .null)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(asset), as: UTF8.self).contains("fixture-secret"))
        XCTAssertThrowsError(try AssetRecord(.parse(#"{"type":"ip"}"#)))
    }

    func testEndpointDoesNotLeakCredentialsAndPreservesBasePath() throws {
        for bad in ["http://example.com", "https://user:pass@example.com", "https://example.com/?token=secret", "https://example.com/#fragment", "file:///tmp/a"] { XCTAssertThrowsError(try ServerEndpoint(bad), bad) }
        let endpoint = try ServerEndpoint("https://host.example/artex/")
        let url = endpoint.url("exploration/findings", query: ["task_id":"52", "q":"a&b 中文"])
        XCTAssertEqual(url.path, "/artex/api/exploration/findings")
        XCTAssertEqual(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "q" }?.value, "a&b 中文")
        let req = try APIClient(endpoint: endpoint, token: "secret").request("tasks")
        XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer secret")
        XCTAssertFalse(req.url!.absoluteString.contains("secret"))
    }
    func testNullArraysAndUnknownTaskStatus() throws {
        let result = JSONValue.parse(#"{"tasks":null}"#)
        XCTAssertTrue(result["tasks"].array.isEmpty)
        let task = try TaskRecord(.parse(#"{"id":52,"status":"new-server-state","description":"标题"}"#))
        XCTAssertEqual(task.id, "52"); XCTAssertEqual(task.name, "标题")
        XCTAssertFalse(task.canPause); XCTAssertFalse(task.canResume)
        XCTAssertThrowsError(try TaskRecord(.parse(#"{"status":"running"}"#)))
    }
    func testMainSegmentRoutingAndInheritedIdentity() throws {
        let main = try ActivityRecord(.parse(#"{"seq":4,"worker":"mainagent","main_seg":2,"kind":"text","summary":"hello"}"#))
        let other = try ActivityRecord(.parse(#"{"seq":4,"worker":"work#1","intent_id":"17","source_task_id":"99","kind":"text"}"#))
        XCTAssertEqual(main.sessionKey, "main:2"); XCTAssertEqual(other.sessionKey, "intent:17")
        XCTAssertEqual(ActivityRecord.merge([main], [main, other]).count, 2)
        let system = try ActivityRecord(.parse(#"{"seq":5,"worker":"mainagent","kind":"llm_switch"}"#))
        XCTAssertEqual(system.sessionKey, "main:0")
        XCTAssertEqual(SessionDescriptor.main(0).segment, 0)
    }
    func testSSEMultilineHeartbeatsAndDedup() throws {
        var parser = SSEParser()
        XCTAssertNil(parser.feed(": heartbeat")); XCTAssertNil(parser.feed(""))
        XCTAssertNil(parser.feed("id: 8")); XCTAssertNil(parser.feed("data: {\"seq\":8,")); XCTAssertNil(parser.feed("data: \"worker\":\"planner\"}"))
        let event = try ActivityRecord(.parse(try XCTUnwrap(parser.feed(""))))
        XCTAssertEqual(event.seq, 8); XCTAssertEqual(event.sessionKey, "plan")
        XCTAssertNil(parser.feed(""))
    }
    func testSSEBytesPreserveBoundariesAndUnicodeAcrossChunks() throws {
        for newline in ["\n", "\r\n", "\r"] {
            var parser = SSEParser()
            let lines = [": ping", "", "id: 9", "data: {\"seq\":9,", "data: \"worker\":\"planner\",\"summary\":\"执行记录🧪\"}", "", "id: 10", "data: {\"seq\":10,\"worker\":\"planner\"}", "", ""]
            let bytes = Array(lines.joined(separator: newline).utf8)
            var records: [ActivityRecord] = []
            for byte in bytes { if let payload = parser.feed(byte: byte) { records.append(try ActivityRecord(.parse(payload))) } }
            XCTAssertEqual(records.map(\.seq), [9, 10])
            XCTAssertEqual(records.first?.summary, "执行记录🧪")
        }
    }
    func testCreateValidationAndTaskScope() throws {
        var draft = TaskDraft(); XCTAssertFalse(draft.valid)
        draft.name = "检查"; draft.goal = "明确范围"; draft.timeoutMinutes = "-5"; XCTAssertFalse(draft.valid)
        draft.timeoutMinutes = "10"; XCTAssertTrue(draft.valid)
        XCTAssertEqual(draft.payload["timeout_seconds"].int, 600)
        XCTAssertEqual(draft.payload["description"].string, "检查")
        let client = APIClient(endpoint: try ServerEndpoint("https://host.example"))
        let request = try client.request("chat", method: "POST", query: ["task":"52"], body: .object(["message":.string("hint"),"seg":.integer(2)]))
        XCTAssertEqual(URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems?.first?.value, "52")
        XCTAssertEqual(JSONValue.parse(String(decoding: request.httpBody!, as: UTF8.self))["seg"].int, 2)
    }
    func testHTTPConflictAndUncertainWriteAreNotRetried() async throws {
        let configuration = URLSessionConfiguration.ephemeral; configuration.protocolClasses = [FixtureProtocol.self]
        let client = APIClient(endpoint: try ServerEndpoint("https://fixture.example"), token: "private", session: URLSession(configuration: configuration))
        FixtureProtocol.reset(mode: .conflict)
        do { _ = try await client.send(task: "52", segment: 2, message: "hint"); XCTFail("expected conflict") } catch let error as APIError { XCTAssertEqual(error, .http(409, "busy")) }
        XCTAssertEqual(FixtureProtocol.count, 1)
        FixtureProtocol.reset(mode: .timeout)
        do { _ = try await client.send(task: "52", segment: 2, message: "hint"); XCTFail("expected uncertain result") } catch let error as APIError { XCTAssertEqual(error, .uncertain) }
        XCTAssertEqual(FixtureProtocol.count, 1)
        FixtureProtocol.reset(mode: .accepted)
        let accepted = try await client.send(task: "52", segment: 2, message: "hint")
        XCTAssertEqual(accepted["status"].string, "accepted")
    }
    func testArchiveEligibilityAndAsyncStates() throws {
        for status in ["running", "queued", "created", "future"] { XCTAssertFalse(try TaskRecord(.parse("{\"id\":1,\"status\":\"\(status)\"}")).canArchive) }
        for status in ["paused", "done", "failed", "timeout"] { XCTAssertTrue(try TaskRecord(.parse("{\"id\":1,\"status\":\"\(status)\"}")).canArchive) }
        XCTAssertFalse(try TaskRecord(.parse(#"{"id":1,"status":"done","archive_blocked_by_task_id":"9"}"#)).canArchive)
        let queued = try ArchiveRecord(.parse(#"{"id":3,"task_id":52,"state":"archive_queued","progress":-1}"#))
        XCTAssertTrue(queued.busy); XCTAssertFalse(queued.canRestore); XCTAssertEqual(queued.progress, 0)
        let ready = try ArchiveRecord(.parse(#"{"id":"3","task_id":"52","state":"ready","progress":100}"#))
        XCTAssertTrue(ready.canRestore); XCTAssertFalse(ready.busy)
        let unknown = try ArchiveRecord(.parse(#"{"id":3,"task_id":52,"state":"future"}"#))
        XCTAssertFalse(unknown.canRestore); XCTAssertFalse(unknown.canRetryArchive)
        XCTAssertThrowsError(try ArchiveRecord(.parse(#"{"id":3}"#)))
    }
    func testArchiveSubmissionTimeoutDoesNotRetry() async throws {
        let configuration = URLSessionConfiguration.ephemeral; configuration.protocolClasses = [FixtureProtocol.self]
        let client = APIClient(endpoint: try ServerEndpoint("https://fixture.example"), session: URLSession(configuration: configuration))
        FixtureProtocol.reset(mode: .timeout)
        do { _ = try await client.call("tasks/52/archive", method: "POST", body: .object([:])); XCTFail("expected uncertain result") } catch let error as APIError { XCTAssertEqual(error, .uncertain) }
        XCTAssertEqual(FixtureProtocol.count, 1)
        let request = try client.request("task-archives/17/restore", method: "POST")
        XCTAssertEqual(request.url?.path, "/api/task-archives/17/restore")
    }
}

final class FixtureProtocol: URLProtocol, @unchecked Sendable {
    enum Mode { case conflict, timeout, accepted }
    private static let lock = NSLock()
    private static var mode = Mode.accepted
    private static var calls = 0
    static var count: Int { lock.lock(); defer { lock.unlock() }; return calls }
    static func reset(mode: Mode) { lock.lock(); defer { lock.unlock() }; self.mode = mode; calls = 0 }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.lock.lock(); Self.calls += 1; let mode = Self.mode; Self.lock.unlock()
        if mode == .timeout { client?.urlProtocol(self, didFailWithError: URLError(.timedOut)); return }
        let status = mode == .conflict ? 409 : 202
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type":"application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((mode == .conflict ? #"{"error":"busy"}"# : #"{"status":"accepted","mode":"llm"}"#).utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
