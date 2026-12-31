import Foundation

public enum APIError: Error, LocalizedError, Equatable, Sendable {
    case invalidAddress, invalidResponse, unauthenticated, http(Int, String), uncertain, network(String)
    public var errorDescription: String? {
        switch self {
        case .invalidAddress: return AppLocalization.text("请输入有效的 HTTPS 地址，不包含账号、密码、查询参数或片段。", "Please enter a valid HTTPS URL without account, password, query parameters, or fragments.")
        case .invalidResponse: return AppLocalization.text("服务器响应不是预期的 ARTEX 数据，请检查地址或访问网关。", "Server response is not the expected ARTEX data. Please check the URL or access gateway.")
        case .unauthenticated: return AppLocalization.text("此远程源需要登录，其他源不受影响。", "This remote source requires login; other sources are unaffected.")
        case .http(let code, let reason): return reason.isEmpty ? AppLocalization.text("服务器返回 HTTP \(code)", "Server returns HTTP \(code)") : reason
        case .uncertain: return AppLocalization.text("提交结果待确认。请先刷新并核对服务器记录，不要重复提交。", "Submission result pending confirmation. Please refresh and verify server records before submitting again.")
        case .network(let text): return text
        }
    }
}

public struct ServerEndpoint: Hashable, Sendable {
    public let baseURL: URL
    public init(_ input: String, allowLoopback: Bool = false) throws {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let c = URLComponents(string: text), let host = c.host, !host.isEmpty,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.scheme == "https" || (allowLoopback && c.scheme == "http" && ["127.0.0.1", "localhost", "::1"].contains(host)),
              let url = c.url else { throw APIError.invalidAddress }
        baseURL = url
    }
    public func url(_ path: String, query: [String: String] = [:]) -> URL {
        let url = path.split(separator: "/").reduce(baseURL.appendingPathComponent("api")) { $0.appendingPathComponent(String($1)) }
        var parts = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        if !query.isEmpty {
            parts.queryItems = query.sorted { $0.key < $1.key }.map { URLQueryItem(name: $0.key, value: $0.value) }
            // Go decodes a literal plus in a query as a space.
            parts.percentEncodedQuery = parts.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        }
        return parts.url!
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

// One transport per identical read, with independent cancellation for each caller.
// The final departing reader cancels the actual URLSession work as well.
// 相同的读取共用传输；最后一个读取者退出时取消底层请求。
actor SharedReads {
    private struct Pending {
        let id: UUID
        let task: Task<Void, Never>
        var readers: [UUID: CheckedContinuation<JSONValue, Error>]
    }
    private struct Cached { let value: JSONValue; let expires: ContinuousClock.Instant }
    private var pending: [String: Pending] = [:]
    private var cached: [String: Cached] = [:]
    private var generation = 0
    var readerCount: Int { pending.values.reduce(0) { $0 + $1.readers.count } }

    func value(key: String, maxAge: TimeInterval = 0, operation: @escaping @Sendable () async throws -> JSONValue) async throws -> JSONValue {
        try Task.checkCancellation()
        let key = "\(generation):" + key
        if maxAge > 0, let hit = cached[key], hit.expires > .now { return hit.value }
        cached[key] = nil
        let reader = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if Task.isCancelled { continuation.resume(throwing: CancellationError()); return }
                if pending[key] != nil { pending[key]!.readers[reader] = continuation; return }
                let id = UUID()
                let task = Task {
                    let result: Result<JSONValue, Error>
                    do { result = .success(try await operation()) } catch { result = .failure(error) }
                    finish(key: key, id: id, maxAge: maxAge, result: result)
                }
                pending[key] = Pending(id: id, task: task, readers: [reader: continuation])
            }
        } onCancel: { Task { await self.cancel(key: key, reader: reader) } }
    }
    private func finish(key: String, id: UUID, maxAge: TimeInterval, result: Result<JSONValue, Error>) {
        guard let request = pending[key], request.id == id else { return }
        pending[key] = nil
        if maxAge > 0, key.hasPrefix("\(generation):"), case .success(let value) = result {
            cached[key] = Cached(value: value, expires: .now.advanced(by: .seconds(maxAge)))
        }
        for reader in request.readers.values { reader.resume(with: result) }
    }
    private func cancel(key: String, reader: UUID) {
        guard let continuation = pending[key]?.readers.removeValue(forKey: reader) else { return }
        continuation.resume(throwing: CancellationError())
        if pending[key]?.readers.isEmpty == true { pending.removeValue(forKey: key)?.task.cancel() }
    }
    func invalidate(cancelPending: Bool = true) {
        generation += 1
        cached.removeAll()
        guard cancelPending else { return }
        let old = pending; pending.removeAll()
        for request in old.values {
            request.task.cancel()
            for reader in request.readers.values { reader.resume(throwing: CancellationError()) }
        }
    }
}

public final class APIClient: @unchecked Sendable {
    public let endpoint: ServerEndpoint
    private let token: String?
    private let session: URLSession
    private let streamSession: URLSession
    private let ownsSessions: Bool
    private let reads = SharedReads()
    var activeReaders: Int { get async { await reads.readerCount } }
    public init(endpoint: ServerEndpoint, token: String? = nil, session: URLSession? = nil) {
        self.endpoint = endpoint; self.token = token
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 30
        config.httpCookieStorage = nil; config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = session ?? URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        config.timeoutIntervalForResource = 3600
        self.streamSession = session ?? URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        ownsSessions = session == nil
    }
    deinit { if ownsSessions { session.invalidateAndCancel(); streamSession.invalidateAndCancel() } }
    public func invalidate() {
        if ownsSessions { session.invalidateAndCancel(); streamSession.invalidateAndCancel() }
        Task { await reads.invalidate() }
    }
    public func request(_ path: String, method: String = "GET", query: [String: String] = [:], body: JSONValue? = nil) throws -> URLRequest {
        var r = URLRequest(url: endpoint.url(path, query: query))
        r.timeoutInterval = 20
        r.httpMethod = method; r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body { r.httpBody = try JSONEncoder().encode(body); r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        return r
    }
    public func call(_ path: String, method: String = "GET", query: [String: String] = [:], body: JSONValue? = nil) async throws -> JSONValue {
        let r = try request(path, method: method, query: query, body: body)
        if method == "GET", body == nil {
            // Only stable server capabilities are cached. Tasks, status, findings
            // and transcripts always read the network; no stale control preflight.
            // 仅缓存稳定的服务端能力；任务、状态、发现和会话始终从网络读取。
            let result = try await reads.value(key: r.url!.absoluteString, maxAge: path == "health" ? 60 : 0) { [self] in try await perform(r) }
            try Task.checkCancellation()
            return result
        }
        // A read started before a write must never satisfy its follow-up refresh.
        // 写入前发起的读取不能满足写入后的刷新请求。
        await reads.invalidate(cancelPending: false)
        do { let result = try await perform(r); await reads.invalidate(cancelPending: false); return result }
        catch { await reads.invalidate(cancelPending: false); throw error }
    }
    private func perform(_ r: URLRequest, logout: Bool = false) async throws -> JSONValue {
        let method = r.httpMethod ?? "GET"
        let data: Data; let response: URLResponse
        do { (data, response) = try await session.data(for: r) }
        catch {
            if Task.isCancelled { throw CancellationError() }
            if method != "GET" { throw APIError.uncertain }
            throw APIError.network(Self.networkMessage(error))
        }
        guard let http = response as? HTTPURLResponse else { throw APIError.invalidResponse }
        if http.statusCode == 401 { throw APIError.unauthenticated }
        // A proxy can fail after the server has already committed a write.
        if method != "GET", http.statusCode == 502 || http.statusCode == 504 { throw APIError.uncertain }
        let json = (try? JSONDecoder().decode(JSONValue.self, from: data)) ?? .null
        guard (200..<300).contains(http.statusCode) else { throw APIError.http(http.statusCode, json["error"].string) }
        if logout && http.statusCode != 204 {
            guard method == "DELETE", http.statusCode == 200,
                  json["revoked"].bool || (json["ok"].bool && json["revoked"] == .null) else {
                throw APIError.invalidResponse
            }
        }
        if http.statusCode == 204 { return .object([:]) }
        guard json != .null else { if method != "GET" { throw APIError.uncertain }; throw APIError.invalidResponse }
        return json
    }
    func postLogout() async throws {
        _ = try await perform(request("auth/logout", method: "POST"), logout: true)
    }
    func revokeAppToken() async throws {
        _ = try await perform(request("mobile-tokens/self", method: "DELETE"), logout: true)
    }
    public func health(fresh: Bool = false) async throws -> JSONValue {
        let r = fresh ? try await perform(request("health")) : try await call("health")
        if token != nil, r["ok"].bool, r["service"] == .null { throw APIError.unauthenticated }
        guard r["ok"].bool, r["service"].string == "artex" else { throw APIError.invalidResponse }
        return r
    }
    public func tasks() async throws -> [TaskRecord] { try TaskRecord.list(from: await call("tasks")) }
    public func task(_ id: String) async throws -> TaskRecord { try TaskRecord(await call("tasks/\(id)")) }
    public func createTask(_ draft: TaskDraft) async throws -> TaskRecord { try TaskRecord(await call("tasks", method: "POST", body: draft.payload)) }
    public func patchTask(_ id: String, fields: [String: JSONValue]) async throws -> TaskRecord { try TaskRecord(await call("tasks/\(id)", method: "PATCH", body: .object(fields))) }
    public func controlTask(_ id: String, action: String) async throws { _ = try await call("tasks/\(id)/control", method: "POST", body: .object(["action": .string(action)])) }
    public func findings(page: Int, query: String = "", severity: String = "", status: String = "", task: String = "", sort: String = "time") async throws -> JSONValue {
        try await call("exploration/findings", query: ["page": String(page), "limit": "40", "q": query, "severity": severity, "status": status, "task_id": task, "sort": sort])
    }
    public func history(task: String, session: String, before: Int = 0) async throws -> JSONValue { try await call("exploration/activity/history", query: ["task": task, "session": session, "before": String(before), "limit": "60"]) }
    public func activityDetail(task: String, seq: Int) async throws -> String { try await call("exploration/activity/\(seq)", query: ["task": task])["detail"].string }
    public func chatStatus(task: String) async throws -> Bool { try await call("tasks/\(task)/chat/status")["running"].bool }
    public func send(task: String, segment: Int, message: String) async throws -> JSONValue { try await call("chat", method: "POST", query: ["task": task], body: .object(["message": .string(message), "seg": .integer(Int64(segment))])) }

    public func streamRequest(task: String, since: Int, sessionID: String = "") throws -> URLRequest {
        var query = ["task": task, "since": String(since), "live": "1"]
        if sessionID.hasPrefix("intent:"), let id = Int64(sessionID.dropFirst(7)), id > 0 { query["intent"] = String(id) }
        var req = try request("exploration/activity/stream", query: query)
        req.timeoutInterval = 60
        req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
        return req
    }
    public func stream(task: String, since: Int, sessionID: String = "", connected: @escaping @Sendable () async -> Void = {}, receive: @escaping @Sendable (ActivityRecord) async -> Void) async throws {
        let req = try streamRequest(task: task, since: since, sessionID: sessionID)
        let (bytes, response) = try await streamSession.bytes(for: req)
        guard let response = response as? HTTPURLResponse else { throw APIError.invalidResponse }
        if response.statusCode == 401 { throw APIError.unauthenticated }
        guard response.statusCode == 200, response.value(forHTTPHeaderField: "Content-Type")?.contains("text/event-stream") == true else { throw APIError.http(response.statusCode, AppLocalization.text("实时活动连接不可用", "Real-time activity connection unavailable")) }
        await connected()
        var parser = SSEParser()
        // AsyncBytes.lines omits empty lines, including SSE event boundaries.
        // AsyncBytes.lines 会跳过空行，SSE 的事件边界也会丢失。
        for try await byte in bytes {
            try Task.checkCancellation()
            if let payload = parser.feed(byte: byte), let record = try? ActivityRecord(JSONValue.parse(payload)) { await receive(record) }
        }
    }
    private static func networkMessage(_ error: Error) -> String {
        switch (error as? URLError)?.code {
        case .cannotFindHost, .dnsLookupFailed: return AppLocalization.text("无法解析服务器地址，请检查网络连接和域名。", "Cannot resolve server address, check the network connection and domain name.")
        case .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot, .secureConnectionFailed: return AppLocalization.text("HTTPS 证书验证失败，未向无效连接发送凭据。", "HTTPS certificate verification failed, no credentials sent to invalid connection.")
        case .timedOut: return AppLocalization.text("连接超时，请检查网络、服务地址和访问策略。", "Connection timed out. Check the network, server address, and access rules.")
        case .notConnectedToInternet, .cannotConnectToHost, .networkConnectionLost: return AppLocalization.text("服务器暂时不可达，请检查网络连接。", "Server temporarily unreachable, check the network connection.")
        default: return error.localizedDescription
        }
    }
}

public struct SSEParser: Sendable {
    private var data: [String] = []
    private var lineBytes: [UInt8] = []
    private var skipLF = false
    public init() {}
    public mutating func feed(byte: UInt8) -> String? {
        if skipLF { skipLF = false; if byte == 10 { return nil } }
        if byte == 10 || byte == 13 {
            let line = String(decoding: lineBytes, as: UTF8.self)
            lineBytes.removeAll(keepingCapacity: true)
            skipLF = byte == 13
            return feed(line)
        }
        lineBytes.append(byte)
        return nil
    }
    public mutating func feed(_ line: String) -> String? {
        if line.isEmpty { defer { data.removeAll(keepingCapacity: true) }; return data.isEmpty ? nil : data.joined(separator: "\n") }
        if line.hasPrefix("data:") { var payload = String(line.dropFirst(5)); if payload.first == " " { payload.removeFirst() }; data.append(payload) }
        return nil
    }
}
