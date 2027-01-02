import XCTest
@testable import ARTEXCore

final class AuthenticationTests: XCTestCase {
    private let endpoint = try! ServerEndpoint("https://fixture.example")
    private let anonymous = #"{"ok":true}"#
    private let authenticated = #"{"ok":true,"service":"artex","version":"test","capabilities":{"model_telemetry_v1":true}}"#
    private let optional = #"{"ok":true,"service":"artex","capabilities":{"mobile_tokens_v1":true,"mobile_push_v1":true}}"#
    private let legacy = #"{"ok":true,"service":"artex"}"#

    private func session(_ steps: [Step]) -> URLSession {
        ScriptedProtocol.install(steps)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ScriptedProtocol.self]
        return URLSession(configuration: config)
    }

    override func tearDown() { XCTAssertTrue(ScriptedProtocol.finished) }

    func testPasswordUsesAnonymousLivenessThenAuthenticatedHealth() async throws {
        let http = session([
            Step("GET /api/health", nil, anonymous),
            Step("POST /api/auth/login", nil, #"{"token":"login"}"#),
            Step("GET /api/health", "Bearer login", authenticated),
            Step("GET /api/tasks", "Bearer login", #"{"tasks":[]}"#),
            Step("GET /api/me", "Bearer login", #"{"id":41,"username":"sample"}"#)
        ])
        let (credential, health) = try await APIClient.signIn(endpoint: endpoint, username: "sample", password: "fixture", session: http)
        XCTAssertEqual(credential.accountID, 41)
        XCTAssertEqual(credential.username, "sample")
        XCTAssertEqual(credential.address, "https://fixture.example")
        XCTAssertEqual(credential.kind, "jwt")
        XCTAssertEqual(credential.token, "login")
        XCTAssertEqual(ServerFeature.advertised(by: health), [.modelTelemetry])
    }

    private func passwordLogin(_ username: String, profile: String, status: Int = 200) async throws -> Credential {
        let http = session([
            Step("GET /api/health", nil, anonymous),
            Step("POST /api/auth/login", nil, #"{"token":"login"}"#),
            Step("GET /api/health", "Bearer login", authenticated),
            Step("GET /api/tasks", "Bearer login", #"{"tasks":[]}"#),
            Step("GET /api/me", "Bearer login", profile, status)
        ])
        let (credential, _) = try await APIClient.signIn(endpoint: endpoint, username: username, password: "fixture", session: http)
        XCTAssertTrue(ScriptedProtocol.finished)
        return credential
    }

    func testPasswordScopeFollowsServerNameAcrossLoginSpellings() async throws {
        var previous: Credential?
        for entered in ["Sample", "sample", " Sample "] {
            let login = try await passwordLogin(entered, profile: #"{"id":41,"username":"Sample"}"#)
            XCTAssertEqual(login.username, "Sample")
            XCTAssertEqual(login.accountID, 41)
            let scoped = login.scoped(replacing: previous)
            if let previous { XCTAssertEqual(scoped.cacheID, previous.cacheID) }
            previous = scoped
        }
    }

    func testIncompleteProfileNeverReusesPasswordScopeEvenForRepeatedToken() async throws {
        for (body, status) in [
            ("{}", 404), (#"{"id":41}"#, 200), (#"{"username":"Sample"}"#, 200),
            (#"{"id":0,"username":"Sample"}"#, 200), (#"{"id":"41","username":"Sample"}"#, 200),
            (#"{"id":41,"username":"  "}"#, 200), (#"{"id":41,"username":17}"#, 200)
        ] {
            let login = try await passwordLogin("Sample", profile: body, status: status)
            XCTAssertNil(login.username)
            XCTAssertNil(login.accountID)
            let first = login.scoped(replacing: nil)
            XCTAssertNotEqual(login.scoped(replacing: first).cacheID, first.cacheID)
        }
    }

    func testBothMethodsWorkWithoutCapabilities() async throws {
        for supplied in ["", "  login\n"] {
            var steps = [Step("GET /api/health", nil, anonymous)]
            if supplied.isEmpty { steps.append(Step("POST /api/auth/login", nil, #"{"token":"login"}"#)) }
            steps += [Step("GET /api/health", "Bearer login", legacy),
                      Step("GET /api/tasks", "Bearer login", #"{"tasks":null}"#)]
            if supplied.isEmpty { steps.append(Step("GET /api/me", "Bearer login", "{}", 404)) }
            let (credential, health) = try await APIClient.signIn(endpoint: endpoint, username: "sample", password: "fixture", suppliedToken: supplied, session: session(steps))
            XCTAssertEqual(credential.token, "login")
            XCTAssertNil(credential.accountID)
            XCTAssertTrue(ServerFeature.advertised(by: health).isEmpty)
            XCTAssertTrue(ScriptedProtocol.finished)
        }
    }

    func testSuppliedAppTokenIsVerifiedWithoutIssuance() async throws {
        let http = session([
            Step("GET /api/health", nil, anonymous),
            Step("GET /api/health", "Bearer artex_app_example", optional),
            Step("GET /api/tasks", "Bearer artex_app_example", #"{"tasks":[]}"#)
        ])
        let (credential, health) = try await APIClient.signIn(endpoint: endpoint, username: "", password: "", suppliedToken: " artex_app_example ", session: http)
        XCTAssertEqual(credential.kind, "app")
        XCTAssertEqual(credential.address, "https://fixture.example")
        let scoped = credential.scoped(replacing: nil)
        XCTAssertEqual(credential.scoped(replacing: scoped).cacheID, scoped.cacheID)
        XCTAssertEqual(ServerFeature.advertised(by: health), [.mobileTokens, .push])
    }

    func testPasswordExchangeVerifiesFinalTokenAndItsCapabilities() async throws {
        let http = session([
            Step("GET /api/health", nil, anonymous),
            Step("POST /api/auth/login", nil, #"{"token":"login"}"#),
            Step("GET /api/health", "Bearer login", optional),
            Step("POST /api/mobile-tokens", "Bearer login", #"{"token":"artex_app_example","id":8}"#),
            Step("GET /api/health", "Bearer artex_app_example", authenticated),
            Step("GET /api/tasks", "Bearer artex_app_example", #"{"tasks":[]}"#),
            Step("GET /api/me", "Bearer artex_app_example", #"{"id":42,"username":"sample"}"#)
        ])
        let (credential, health) = try await APIClient.signIn(endpoint: endpoint, username: "sample", password: "fixture", session: http)
        XCTAssertEqual(credential.kind, "app")
        XCTAssertEqual(credential.tokenID, "8")
        XCTAssertEqual(credential.accountID, 42)
        XCTAssertEqual(credential.username, "sample")
        XCTAssertEqual(credential.address, "https://fixture.example")
        XCTAssertEqual(ServerFeature.advertised(by: health), [.modelTelemetry])
    }

    func testFailedAuthenticationAndWrongServiceNeverReturnCredentials() async throws {
        let cases: [(String, [Step], APIError)] = [
            ("", [Step("GET /api/health", nil, anonymous), Step("POST /api/auth/login", nil, #"{"token":"login"}"#),
                  Step("GET /api/health", "Bearer login", authenticated), Step("GET /api/tasks", "Bearer login", #"{"tasks":[]}"#),
                  Step("GET /api/me", "Bearer login", "{}", 401)], .unauthenticated),
            ("", [Step("GET /api/health", nil, #"{"ok":false}"#)], .invalidResponse),
            ("", [Step("GET /api/health", nil, anonymous), Step("POST /api/auth/login", nil, "{}", 401)], .unauthenticated),
            ("bad", [Step("GET /api/health", nil, anonymous), Step("GET /api/health", "Bearer bad", anonymous)], .unauthenticated),
            ("bad", [Step("GET /api/health", nil, anonymous), Step("GET /api/health", "Bearer bad", #"{"ok":true,"service":"other"}"#)], .invalidResponse),
            ("bad", [Step("GET /api/health", nil, anonymous), Step("GET /api/health", "Bearer bad", authenticated), Step("GET /api/tasks", "Bearer bad", "{}", 401)], .unauthenticated)
        ]
        for (token, steps, expected) in cases {
            do {
                _ = try await APIClient.signIn(endpoint: endpoint, username: "sample", password: "fixture", suppliedToken: token, session: session(steps))
                XCTFail("Expected sign-in failure")
            } catch let error as APIError { XCTAssertEqual(error, expected) }
            XCTAssertTrue(ScriptedProtocol.finished)
        }
    }

    func testLogoutConfirmsOnlyAcknowledgedRequests() async {
        let cases: [(String, [Step], LogoutResult)] = [
            ("jwt", [Step("POST /api/auth/logout", "Bearer sample", "", 204)], .sessionAccepted),
            ("jwt", [Step("POST /api/auth/logout", "Bearer sample", "{}", 503)], .localOnly),
            ("jwt", [Step("POST /api/auth/logout", "Bearer sample", "{}", 401)], .localOnly),
            ("jwt", [Step("POST /api/auth/logout", "Bearer sample", "{}", 200)], .localOnly),
            ("jwt", [Step("POST /api/auth/logout", "Bearer sample", "", 0)], .localOnly),
            ("app", [Step("GET /api/health", "Bearer sample", legacy)], .localOnly),
            ("app", [Step("GET /api/health", "Bearer sample", optional), Step("DELETE /api/mobile-tokens/self", "Bearer sample", "", 204)], .appTokenRevoked),
            ("app", [Step("GET /api/health", "Bearer sample", optional), Step("DELETE /api/mobile-tokens/self", "Bearer sample", #"{"revoked":false}"#)], .localOnly),
            ("app", [Step("GET /api/health", "Bearer sample", optional), Step("DELETE /api/mobile-tokens/self", "Bearer sample", "", 0)], .localOnly)
        ]
        for (kind, steps, expected) in cases {
            let client = APIClient(endpoint: endpoint, token: "sample", session: session(steps))
            let result = await client.requestLogout(kind: kind)
            XCTAssertEqual(result, expected)
            XCTAssertTrue(ScriptedProtocol.finished)
        }
    }

    func testCapabilitiesRequireAuthenticatedIdentityAndTrueBooleans() {
        XCTAssertTrue(ServerFeature.advertised(by: .parse(#"{"ok":true,"capabilities":{"mobile_push_v1":true}}"#)).isEmpty)
        XCTAssertTrue(ServerFeature.advertised(by: .parse(#"{"ok":true,"service":"artex","capabilities":{"mobile_push_v1":1,"model_telemetry_v1":false,"mobile_intercepts_v1":"true"}}"#)).isEmpty)
        XCTAssertEqual(ServerFeature.advertised(by: .parse(#"{"ok":true,"service":"artex","capabilities":{"mobile_intercepts_v1":true}}"#)), [.intercepts])
    }

    func testOptionalRouteRequirementsLeaveUpstreamReadsAndArchivesAvailable() {
        XCTAssertEqual(ServerFeature.required(for: "mobile-push/device", method: "DELETE"), .push)
        XCTAssertEqual(ServerFeature.required(for: "mobile-push/test", method: "POST"), .push)
        XCTAssertEqual(ServerFeature.required(for: "mobile/intercepts/dashboard", method: "GET"), .intercepts)
        XCTAssertEqual(ServerFeature.required(for: "mobile/intercepts/records/1", method: "GET"), .intercepts)
        XCTAssertEqual(ServerFeature.required(for: "llm/telemetry", method: "GET"), .modelTelemetry)
        XCTAssertEqual(ServerFeature.required(for: "tasks/52", method: "DELETE"), .preserveDelete)
        XCTAssertNil(ServerFeature.required(for: "tasks/52/archive", method: "POST"))
        for path in ["exploration/findings", "exploration/activity/history", "tasks/52", "task-archives"] {
            XCTAssertNil(ServerFeature.required(for: path, method: "GET"))
        }
    }

    func testModelTelemetryUsesCanonicalScope() throws {
        let client = APIClient(endpoint: endpoint)
        let global = try client.request("llm/telemetry", query: ModelTelemetry.query(hours: "1", taskID: nil))
        XCTAssertEqual(global.url?.absoluteString, "https://fixture.example/api/llm/telemetry?hours=1")
        let scoped = try client.request("llm/telemetry", query: ModelTelemetry.query(hours: "24", taskID: "52"))
        XCTAssertEqual(scoped.url?.absoluteString, "https://fixture.example/api/llm/telemetry?hours=24&task_id=52")
        for bad in ["", "0", "01", "-1", "1 ", "+1", "9223372036854775808"] {
            XCTAssertThrowsError(try ModelTelemetry.query(hours: "6", taskID: bad))
        }
        XCTAssertThrowsError(try ModelTelemetry.query(hours: "2", taskID: nil))
    }

    func testArchiveReturnsQueuedRecordDirectly() async throws {
        let http = session([Step("POST /api/tasks/52/archive", "Bearer sample", #"{"id":17,"task_id":52,"state":"archive_queued","phase":"queued","progress":0}"#, 202)])
        let client = APIClient(endpoint: endpoint, token: "sample", session: http)
        let record = try ArchiveRecord(await client.call("tasks/52/archive", method: "POST", body: .object([:])))
        XCTAssertEqual(record.id, "17")
        XCTAssertEqual(record.taskID, "52")
        XCTAssertTrue(record.busy)
    }
}

struct Step {
    let route: String
    let authorization: String?
    let body: String
    let status: Int
    init(_ route: String, _ authorization: String?, _ body: String, _ status: Int = 200) {
        self.route = route
        self.authorization = authorization
        self.body = body
        self.status = status
    }
}

final class ScriptedProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private static var steps: [Step] = []
    private static var expectedHost = "fixture.example"
    static func install(_ script: [Step], host: String = "fixture.example") {
        lock.withLock { steps = script; expectedHost = host }
    }
    static var finished: Bool { lock.withLock { steps.isEmpty } }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let step = Self.lock.withLock({ Self.steps.isEmpty ? nil : Self.steps.removeFirst() }) else {
            XCTFail("Unexpected extra request")
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        XCTAssertEqual(request.url?.host, Self.lock.withLock { Self.expectedHost })
        let query = step.route.contains("?") ? "?" + (request.url?.query ?? "") : ""
        XCTAssertEqual((request.httpMethod ?? "") + " " + request.url!.path + query, step.route)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), step.authorization)
        guard step.status != 0 else {
            client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: step.status, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(step.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
