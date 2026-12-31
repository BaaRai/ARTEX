import XCTest
@testable import ARTEXCore

final class RequestPerformanceTests: XCTestCase {
    override func setUp() { GateProtocol.reset() }
    private func client(_ host: String = "fixture.example", token: String = "fixture") throws -> APIClient {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [GateProtocol.self]
        return APIClient(endpoint: try ServerEndpoint("https://\(host)"), token: token, session: URLSession(configuration: config))
    }
    private func waitFor(_ condition: () async -> Bool) async throws {
        for _ in 0..<200 { if await condition() { return }; try await Task.sleep(for: .milliseconds(10)) }
        XCTFail("Transport did not reach the expected state")
    }
    private func cancelled(_ task: Task<JSONValue, Error>) async {
        do { _ = try await task.value; XCTFail("Expected cancellation") }
        catch is CancellationError {} catch { XCTFail("Unexpected error: \(error)") }
    }

    func testIdenticalReadsShareTransportWithQueryAndCredentialIsolation() async throws {
        let first = try client(), other = try client(token: "other-fixture")
        let a = Task { try await first.call("tasks", query: ["q": "one", "page": "1"]) }
        let b = Task { try await first.call("tasks", query: ["page": "1", "q": "one"]) }
        let c = Task { try await first.call("tasks", query: ["q": "two"]) }
        let d = Task { try await other.call("tasks", query: ["q": "one", "page": "1"]) }
        try await waitFor { GateProtocol.count == 3 }
        try await waitFor { await first.activeReaders == 3 }
        XCTAssertEqual(GateProtocol.count, 3)
        GateProtocol.finishAll()
        let results = try await [a.value, b.value, c.value, d.value]
        XCTAssertEqual(results[0], results[1])
        XCTAssertNotEqual(results[0], results[2])
        XCTAssertNotEqual(results[0], results[3])
    }

    func testCancellationKeepsOtherReaderAndStopsLastReader() async throws {
        let client = try client()
        let a = Task { try await client.call("tasks") }
        let b = Task { try await client.call("tasks") }
        try await waitFor { GateProtocol.count == 1 }
        try await waitFor { await client.activeReaders == 2 }
        a.cancel(); await cancelled(a)
        XCTAssertEqual(GateProtocol.stopped, 0)
        b.cancel(); await cancelled(b)
        try await waitFor { GateProtocol.stopped == 1 }
        let retry = Task { try await client.call("tasks") }
        try await waitFor { GateProtocol.count == 2 }
        GateProtocol.finishAll()
        let value = try await retry.value
        XCTAssertEqual(value["request"].int, 2)
    }

    func testFailureIsNotCachedAndHealthHasBoundedCache() async throws {
        let client = try client()
        let first = Task { try await client.call("health") }
        try await waitFor { GateProtocol.count == 1 }; GateProtocol.finishAll(status: 503)
        do { _ = try await first.value; XCTFail("Expected error") } catch let error as APIError { XCTAssertEqual(error, .http(503, "fixture")) }
        let retry = Task { try await client.call("health") }
        try await waitFor { GateProtocol.count == 2 }; GateProtocol.finishAll()
        let response = try await retry.value
        let cached = try await client.call("health")
        XCTAssertEqual(response, cached); XCTAssertEqual(GateProtocol.count, 2)
        let reads = SharedReads(), counter = Counter()
        let one = try await reads.value(key: "health", maxAge: 0.03) { await counter.next() }
        try await Task.sleep(for: .milliseconds(50))
        let two = try await reads.value(key: "health", maxAge: 0.03) { await counter.next() }
        XCTAssertNotEqual(one, two)
    }

    func testPostWriteRefreshNeverJoinsPreWriteRead() async throws {
        let client = try client()
        let before = Task { try await client.call("tasks/52") }
        try await waitFor { GateProtocol.count == 1 }
        let write = Task { try await client.call("tasks/52/control", method: "POST", body: .object(["action": .string("pause")])) }
        try await waitFor { GateProtocol.count == 2 }; GateProtocol.finishAll(pathSuffix: "/control")
        _ = try await write.value
        let after = Task { try await client.call("tasks/52") }
        try await waitFor { GateProtocol.count == 3 }; GateProtocol.finishAll()
        let old = try await before.value, fresh = try await after.value
        XCTAssertEqual(old["request"].int, 1); XCTAssertEqual(fresh["request"].int, 3)
    }

    func testWritesRemainIndependentAndInvalidateCapabilities() async throws {
        let client = try client()
        let health = Task { try await client.call("health") }
        try await waitFor { GateProtocol.count == 1 }; GateProtocol.finishAll(); _ = try await health.value
        let a = Task { try await client.call("chat", method: "POST", body: .object([:])) }
        let b = Task { try await client.call("chat", method: "POST", body: .object([:])) }
        try await waitFor { GateProtocol.count == 3 }; GateProtocol.finishAll(); _ = try await [a.value, b.value]
        let fresh = Task { try await client.call("health") }
        try await waitFor { GateProtocol.count == 4 }; GateProtocol.finishAll(); _ = try await fresh.value
        XCTAssertEqual(GateProtocol.count, 4)
    }

    func testWorkerStreamUsesServerSideScopeAndPreservesReplayCursor() throws {
        let client = try client()
        for session in ["intent:38", "main:2", "plan", "intent:bad"] {
            let request = try client.streamRequest(task: "52", since: 990, sessionID: session)
            let query = Dictionary(uniqueKeysWithValues: URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!.queryItems!.map { ($0.name, $0.value!) })
            XCTAssertEqual(query["intent"], session == "intent:38" ? "38" : nil)
            XCTAssertEqual(query["since"], "990"); XCTAssertEqual(query["task"], "52"); XCTAssertEqual(query["live"], "1")
        }
    }
}

private actor Counter {
    var count = 0
    func next() -> JSONValue { count += 1; return .integer(Int64(count)) }
}

final class GateProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var requests: [GateProtocol] = []
    private static var sequence = 0
    private static var stops = 0
    private var number = 0
    static var count: Int { lock.withLock { sequence } }
    static var pendingPaths: [String] { lock.withLock { requests.compactMap { $0.request.url?.path }.sorted() } }
    static var stopped: Int { lock.withLock { stops } }
    static func reset() { lock.withLock { requests = []; sequence = 0; stops = 0 } }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { Self.lock.withLock { Self.sequence += 1; number = Self.sequence; Self.requests.append(self) } }
    override func stopLoading() { Self.lock.withLock { Self.stops += 1; Self.requests.removeAll { $0 === self } } }
    static func finishAll(status: Int = 200, pathSuffix: String = "", body: String? = nil) {
        let batch = lock.withLock {
            let batch = requests.filter { $0.request.url!.path.hasSuffix(pathSuffix) }
            requests.removeAll { item in batch.contains { $0 === item } }
            return batch
        }
        for item in batch {
            let data = Data((body ?? #"{"request":\#(item.number),"error":"fixture"}"#).utf8)
            item.client?.urlProtocol(item, didReceive: HTTPURLResponse(url: item.request.url!, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!, cacheStoragePolicy: .notAllowed)
            item.client?.urlProtocol(item, didLoad: data)
            item.client?.urlProtocolDidFinishLoading(item)
        }
    }
}
