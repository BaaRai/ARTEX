import XCTest
@testable import ARTEXCore

@MainActor final class ClientModelTests: XCTestCase {
    private let local = TestStore()
    private let vault = TestVault()
    private let first = RemoteSource(name: "Example", address: "https://one.example/base")

    private func makeApp(loggedIn: Bool = true, protocolClass: URLProtocol.Type = ScriptedProtocol.self) throws -> AppStore {
        try local.save([first], key: "sources")
        if loggedIn {
            try vault.save(Credential(token: "fixture", kind: "jwt", cacheID: first.cacheID, address: first.address), id: first.id)
        }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [protocolClass]
        return AppStore(demoMode: false, local: local, vault: vault, session: URLSession(configuration: config))
    }

    func testMalformedTaskListCannotVerifyOrReplaceSnapshot() async throws {
        let app = try makeApp(loggedIn: false)
        for body in [#"{"error":"temporarily unavailable"}"#, #"{"tasks":"loading"}"#, "[]"] {
            ScriptedProtocol.install([
                Step("GET /base/api/health", nil, #"{"ok":true}"#),
                Step("GET /base/api/health", "Bearer fixture", #"{"ok":true,"service":"artex"}"#),
                Step("GET /base/api/tasks", "Bearer fixture", body)
            ], host: "one.example")
            do {
                try await app.connect(XCTUnwrap(app.selected), username: "", password: "", suppliedToken: "fixture")
                XCTFail("Unexpected task list accepted")
            } catch APIError.invalidResponse {}
            XCTAssertTrue(ScriptedProtocol.finished)
            XCTAssertNil(vault.entries[first.id]?.kind)
        }

        let active = try makeApp(), model = TaskListModel()
        let key = first.cachePrefix + ":tasks"
        ScriptedProtocol.install([
            Step("GET /base/api/tasks", "Bearer fixture", #"{"tasks":[{"id":42}]}"#),
            Step("GET /base/api/tasks", "Bearer fixture", #"{"tasks":false}"#),
            Step("GET /base/api/tasks", "Bearer fixture", #"{"tasks":[]}"#)
        ], host: "one.example")
        await model.load(active, first)
        await model.load(active, first)
        XCTAssertEqual(model.items.map(\.id), ["42"])
        XCTAssertFalse(model.error.isEmpty)
        XCTAssertEqual(local.load(Snapshot<[TaskRecord]>.self, key: key)?.value.map(\.id), ["42"])
        await model.load(active, first)
        XCTAssertTrue(model.error.isEmpty)
        XCTAssertTrue(model.items.isEmpty)
    }

    private func waitForRequests(_ n: Int) async throws {
        for _ in 0..<200 {
            if GateProtocol.count >= n { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw URLError(.timedOut)
    }

    private func relogin(_ app: AppStore, account: Int = 41) async throws {
        var next = GateProtocol.count
        let login = Task { try await app.connect(first, username: "Sample", password: "fixture") }
        defer { login.cancel() }
        for (path, body) in [
            ("/health", #"{"ok":true}"#),
            ("/auth/login", #"{"token":"replacement"}"#),
            ("/health", #"{"ok":true,"service":"artex"}"#),
            ("/tasks", #"{"tasks":[]}"#),
            ("/me", #"{"id":\#(account),"username":"Sample"}"#)
        ] {
            next += 1
            try await waitForRequests(next)
            XCTAssertTrue(GateProtocol.pendingPaths.contains("/base/api" + path))
            GateProtocol.finishAll(pathSuffix: path, body: body)
        }
        try await login.value
    }

    func testFailedReloginDoesNotCancelLogoutCleanup() async throws {
        for logoutFirst in [false, true] {
            GateProtocol.reset()
            defer { GateProtocol.finishAll() }
            let app = try makeApp(protocolClass: GateProtocol.self)
            let key = first.taskDraftKey(copying: nil)
            try local.save("draft", key: key)
            let logout = Task { try await app.logout(first) }
            try await waitForRequests(1)
            XCTAssertEqual(GateProtocol.pendingPaths, ["/base/api/auth/logout"])
            let login = Task { try await app.connect(first, username: "Sample", password: "fixture") }
            try await waitForRequests(2)
            if logoutFirst {
                GateProtocol.finishAll(status: 204, pathSuffix: "/logout")
                _ = await logout.result
            }
            GateProtocol.finishAll(status: 503, pathSuffix: "/health")
            do { try await login.value; XCTFail("Expected sign-in failure") } catch APIError.http(503, _) {}
            if !logoutFirst { GateProtocol.finishAll(status: 204, pathSuffix: "/logout") }
            let result = try await logout.value
            XCTAssertEqual(result, .sessionAccepted)
            XCTAssertNil(vault.entries[first.id])
            XCTAssertFalse(app.hasCredential(try XCTUnwrap(app.selected)))
            XCTAssertNil(local.load(String.self, key: key))
        }
    }

    func testLateLogoutPreservesCommittedRelogin() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self)
        vault.entries[first.id]?.accountID = 41
        vault.entries[first.id]?.username = "Sample"
        let key = first.taskDraftKey(copying: nil)
        try local.save("draft", key: key)
        let logout = Task { try await app.logout(first) }
        try await waitForRequests(1)
        try await relogin(app)
        GateProtocol.finishAll(status: 204, pathSuffix: "/logout")
        do { _ = try await logout.value; XCTFail("Older logout took effect") } catch is CancellationError {}
        XCTAssertEqual(vault.entries[first.id]?.token, "replacement")
        XCTAssertTrue(app.hasCredential(first))
        XCTAssertEqual(local.load(String.self, key: key), "draft")
    }

    func testReloginKeepsInterruptedChatUncertainAfterRestart() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self)
        vault.entries[first.id]?.accountID = 41
        vault.entries[first.id]?.username = "Sample"
        let model = TranscriptModel(), session = SessionDescriptor.main(0)
        let load = Task { await model.load(app, source: first, task: "42", session: session) }
        try await waitForRequests(1)
        GateProtocol.finishAll(body: #"{"items":[]}"#)
        _ = await load.value
        model.statusKnown = true
        model.draft = "Check the status"
        let send = Task { await model.send(app, source: first, task: "42", session: session) }
        try await waitForRequests(2)
        model.saveDraft(app, first, "42", session)
        try await relogin(app)
        XCTAssertEqual(app.selected?.cacheID, first.cacheID)
        XCTAssertEqual(GateProtocol.pendingPaths, ["/base/api/chat"])
        let verifiedState = app.sourceStates[first.id]
        let count = GateProtocol.count
        GateProtocol.finishAll(pathSuffix: "/chat", body: #"{"status":"accepted"}"#)
        try await waitForRequests(count + 1)
        GateProtocol.finishAll(pathSuffix: "/status", body: #"{"running":false}"#)
        try await waitForRequests(count + 2)
        GateProtocol.finishAll(pathSuffix: "/history", body: #"{"items":[]}"#)
        await send.value
        XCTAssertTrue(model.uncertain)
        XCTAssertEqual(app.sourceStates[first.id], verifiedState)
        XCTAssertFalse(model.busy)

        let restarted = try makeApp(loggedIn: false), reopened = TranscriptModel()
        ScriptedProtocol.install([
            Step("GET /base/api/exploration/activity/history", "Bearer replacement", #"{"items":[]}"#)
        ], host: "one.example")
        _ = await reopened.load(restarted, source: first, task: "42", session: session)
        XCTAssertTrue(reopened.uncertain)
        XCTAssertEqual(reopened.draft, "Check the status")
        reopened.statusKnown = true
        await reopened.send(restarted, source: first, task: "42", session: session)
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testReloginDiscardsReadsAndOnlyKeepsSameAccountWritePending() async throws {
        for account in [41, 42] {
            // Each case starts with a fresh archive, without the prior case's pending restore.
            try local.clear(source: first.id)
            GateProtocol.reset()
            defer { GateProtocol.finishAll() }
            let app = try makeApp(protocolClass: GateProtocol.self)
            vault.entries[first.id]?.accountID = 41
            vault.entries[first.id]?.username = "Sample"
            let archive = ArchiveDetailModel(try ArchiveRecord(.parse(#"{"id":11,"task_id":42,"state":"ready"}"#)))
            let write = Task { await archive.submit(app, source: first, restore: true) }
            try await waitForRequests(1)
            let read = Task { try await app.fetch(first, "tasks/42") }
            try await waitForRequests(2)
            try await relogin(app, account: account)
            do { _ = try await read.value; XCTFail("Read from the old client returned") } catch is CancellationError {}
            GateProtocol.finishAll(status: 401, pathSuffix: "/restore")
            await write.value
            let current = try XCTUnwrap(app.selected)
            XCTAssertTrue(app.hasCredential(current))
            let key = first.cachePrefix + ":archive-pending:11"
            if account == 41 {
                XCTAssertEqual(archive.uncertainAction, "restore")
                XCTAssertEqual(local.load(String.self, key: key), "restore")
            } else {
                XCTAssertNotEqual(current.cacheID, first.cacheID)
                XCTAssertEqual(archive.uncertainAction, "")
                XCTAssertNil(local.load(String.self, key: key))
                XCTAssertNil(local.load(String.self, key: current.cachePrefix + ":archive-pending:11"))
            }
        }
    }

    func testClearDropsRetainedChatDraftAndMarkerOnlyForThatSource() async throws {
        let app = try makeApp(), old = TranscriptModel(), session = SessionDescriptor.main(0)
        let history = Step("GET /base/api/exploration/activity/history", "Bearer fixture", #"{"items":[]}"#)
        ScriptedProtocol.install([history, history], host: "one.example")
        _ = await old.load(app, source: first, task: "42", session: session)
        old.draft = "old draft"
        old.uncertain = true
        old.saveDraft(app, first, "42", session)
        let other = RemoteSource(name: "Other", address: "https://two.example")
        let otherChat = ChatComposer()
        otherChat.text = "other draft"
        let otherKey = (other.cachePrefix + ":chat:42:main:0") as NSString
        app.chatComposers.setObject(otherChat, forKey: otherKey)

        local.failClear = true
        XCTAssertThrowsError(try app.clearLocalData(first))
        XCTAssertEqual(old.draft, "old draft")
        XCTAssertTrue(old.uncertain)
        local.failClear = false
        try app.clearLocalData(first)
        XCTAssertTrue(old.draft.isEmpty)
        XCTAssertFalse(old.uncertain)
        old.saveDraft(app, first, "42", session)
        XCTAssertNil(local.load(ChatDraft.self, key: first.cachePrefix + ":chat:42:main:0:draft"))
        let reopened = TranscriptModel()
        _ = await reopened.load(app, source: first, task: "42", session: session)
        XCTAssertEqual(reopened.draft, "")
        XCTAssertFalse(reopened.uncertain)
        XCTAssertEqual(app.chatComposers.object(forKey: otherKey)?.text, "other draft")
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    private func openChat(_ app: AppStore) async throws -> TranscriptModel {
        let model = TranscriptModel(), expected = GateProtocol.count + 1
        let load = Task { await model.load(app, source: first, task: "42", session: .main(0)) }
        try await waitForRequests(expected)
        GateProtocol.finishAll(pathSuffix: "/history", body: #"{"items":[]}"#)
        let ready = await load.value
        XCTAssertTrue(ready)
        return model
    }

    func testClearDuringChatSendDiscardsLateResults() async throws {
        for status in [504, 200] {
            GateProtocol.reset()
            defer { GateProtocol.finishAll() }
            let app = try makeApp(protocolClass: GateProtocol.self)
            let session = SessionDescriptor.main(0)
            let key = first.cachePrefix + ":chat:42:main:0:draft"
            let old = try await openChat(app)
            old.statusKnown = true
            old.draft = "old draft"
            let done = expectation(description: "send finished")
            let send = Task {
                await old.send(app, source: first, task: "42", session: session)
                done.fulfill()
            }
            defer { send.cancel() }
            try await waitForRequests(2)
            old.saveDraft(app, first, "42", session)
            XCTAssertEqual(local.load(ChatDraft.self, key: key)?.text, "old draft")
            try app.clearLocalData(first)
            let current = try await openChat(app)
            XCTAssertEqual(current.draft, "")
            XCTAssertFalse(current.uncertain)
            XCTAssertNil(local.load(ChatDraft.self, key: key))
            if status == 200 {
                current.draft = "new draft"
                current.saveDraft(app, first, "42", session)
            }
            GateProtocol.finishAll(status: status, pathSuffix: "/chat", body: #"{"status":"accepted"}"#)
            await fulfillment(of: [done], timeout: 2)
            XCTAssertFalse(current.uncertain)
            XCTAssertFalse(current.sending)
            if status == 200 {
                XCTAssertEqual(current.draft, "new draft")
                XCTAssertEqual(local.load(ChatDraft.self, key: key)?.text, "new draft")
            } else {
                XCTAssertEqual(current.draft, "")
                XCTAssertNil(local.load(ChatDraft.self, key: key))
            }
        }
    }

    func testReopenedChatKeepsNewDraftAfterLateSend() async throws {
        let app = try makeApp(protocolClass: GateProtocol.self)
        let session = SessionDescriptor.main(0)
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let old = try await openChat(app)
        old.statusKnown = true
        old.draft = "first"
        let send = Task { await old.send(app, source: first, task: "42", session: session) }
        try await waitForRequests(2)
        old.saveDraft(app, first, "42", session)
        let current = try await openChat(app)
        XCTAssertEqual(current.draft, "first")
        XCTAssertTrue(current.sending)
        current.draft = "new text"
        current.saveDraft(app, first, "42", session)
        GateProtocol.finishAll(pathSuffix: "/chat", body: #"{"status":"accepted"}"#)
        try await waitForRequests(4)
        GateProtocol.finishAll(pathSuffix: "/history", body: #"{"items":[]}"#)
        await send.value
        let restored = try await openChat(app)
        XCTAssertEqual(restored.draft, "new text")
        XCTAssertFalse(restored.sending)
        let restarted = try makeApp()
        ScriptedProtocol.install([Step("GET /base/api/exploration/activity/history", "Bearer fixture", #"{"items":[]}"#)], host: "one.example")
        let persisted = TranscriptModel()
        _ = await persisted.load(restarted, source: first, task: "42", session: session)
        XCTAssertEqual(persisted.draft, "new text")
    }

    func testCompletedRestoreDoesNotBlockLaterArchives() async throws {
        let app = try makeApp(), model = ArchiveListModel()
        model.page = 2
        model.total = 2
        model.items = [
            try ArchiveRecord(.parse(#"{"id":11,"task_id":41,"state":"restoring"}"#)),
            try ArchiveRecord(.parse(#"{"id":12,"task_id":42,"state":"archiving"}"#))
        ]
        ScriptedProtocol.install([
            Step("GET /base/api/task-archives/11", "Bearer fixture", "{}", 404),
            Step("GET /base/api/task-archives/12", "Bearer fixture", #"{"id":12,"task_id":42,"state":"ready"}"#),
            Step("GET /base/api/task-archives", "Bearer fixture", #"{"items":[{"id":12,"task_id":42,"state":"ready"}],"total":1}"#)
        ], host: "one.example")
        await model.refreshProgress(app, source: first)
        XCTAssertTrue(ScriptedProtocol.finished)
        XCTAssertEqual(model.items.map(\.id), ["12"])
        XCTAssertEqual(model.items.first?.state, "ready")
        XCTAssertEqual(model.total, 1)
        XCTAssertTrue(model.error.isEmpty)
    }

    func testQueryUsesLiteralPlusAndEscapesOnlyOnce() throws {
        let endpoint = try ServerEndpoint(first.address)
        let url = endpoint.url("task-archives", query: ["q": "A+B %2B", "page": "1"])
        XCTAssertEqual(url.absoluteString, "https://one.example/base/api/task-archives?page=1&q=A%2BB%20%252B")
    }

    func testDemoArchiveDoesNotReuseTaskID() throws {
        let demo = DemoServer()
        func request(_ path: String, _ method: String = "GET", _ body: JSONValue? = nil) throws -> JSONValue {
            try demo.call(path, method: method, query: [:], body: body)
        }
        _ = try request("tasks/52/control", "POST", .parse(#"{"action":"pause"}"#))
        let archive = try request("tasks/52/archive", "POST")
        let path = "task-archives/" + archive["id"].string
        for _ in 0..<3 { _ = try request(path) }
        let created = try request("tasks", "POST", .parse(#"{"name":"New task"}"#))
        XCTAssertEqual(created["id"].string, "53")
        _ = try request(path + "/restore", "POST")
        for _ in 0..<2 { _ = try request(path) }
        XCTAssertThrowsError(try request(path)) { guard case APIError.http(404, _) = $0 else { return XCTFail("Expected consumed archive") } }
        XCTAssertEqual(try request("tasks/53")["name"].string, "New task")
        XCTAssertEqual(try request("tasks/52")["status"].string, "paused")
    }
    func testFailedDraftSaveRetainsEditsAndCompletedCreation() async throws {
        let app = try makeApp(), key = first.taskDraftKey(copying: nil)
        let form = CreateTaskModel()
        form.draft.name = "Original"
        form.draft.goal = "Review"
        local.fail = true
        XCTAssertNil(form.begin(in: app, source: first, key: key))
        XCTAssertFalse(form.busy)
        XCTAssertTrue(form.canSubmit)
        local.fail = false
        let submitted = try XCTUnwrap(form.begin(in: app, source: first, key: key))
        form.draft.name = "New edits"
        local.fail = true
        XCTAssertFalse(form.save(in: app, source: first, key: key))
        XCTAssertFalse(form.error.isEmpty)
        ScriptedProtocol.install([Step("POST /base/api/tasks", "Bearer fixture", #"{"id":42}"#, 201)], host: "one.example")
        let close = await form.create(submitted, in: app, source: first, key: key)
        XCTAssertFalse(close)
        XCTAssertEqual(form.created?.id, "42")
        XCTAssertNil(form.draft.pendingCreation)
        XCTAssertNil(form.begin(in: app, source: first, key: key))
        XCTAssertEqual(local.load(TaskDraft.self, key: key)?.name, "Original")
        local.fail = false
        XCTAssertTrue(form.save(in: app, source: first, key: key))
        XCTAssertTrue(form.error.isEmpty)
        XCTAssertEqual(local.load(TaskDraft.self, key: key)?.name, "New edits")
        XCTAssertNil(local.load(TaskDraft.self, key: key)?.pendingCreation)
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testUncertainSendSurvivesReopeningAndBlocksDuplicate() async throws {
        let app = try makeApp(), model = TranscriptModel(), session = SessionDescriptor.main(0)
        let history = Step("GET /base/api/exploration/activity/history", "Bearer fixture", #"{"items":[]}"#)
        ScriptedProtocol.install([
            history, Step("POST /base/api/chat?task=42", "Bearer fixture", "", 0),
            Step("GET /base/api/tasks/42/chat/status", "Bearer fixture", #"{"running":false}"#),
            history, history
        ], host: "one.example")
        _ = await model.load(app, source: first, task: "42", session: session)
        model.statusKnown = true
        model.draft = "Keep this text"
        await model.send(app, source: first, task: "42", session: session)
        let reopened = TranscriptModel()
        _ = await reopened.load(try makeApp(), source: first, task: "42", session: session)
        XCTAssertTrue(reopened.uncertain)
        XCTAssertEqual(reopened.draft, "Keep this text")
        reopened.statusKnown = true
        await reopened.send(app, source: first, task: "42", session: session)
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testRetryMessageDetailClearsError() async throws {
        let app = try makeApp(), model = TranscriptModel()
        let row = try ActivityRecord(.parse(#"{"seq":4,"kind":"text","summary":"Short"}"#))
        let route = "GET /base/api/exploration/activity/4?task=42"
        ScriptedProtocol.install([
            Step(route, "Bearer fixture", "{}", 503),
            Step(route, "Bearer fixture", #"{"detail":"Full text"}"#)
        ], host: "one.example")
        await model.detail(row, app: app, source: first, task: "42")
        XCTAssertNotNil(model.detailErrors[row.id])
        await model.detail(row, app: app, source: first, task: "42")
        XCTAssertNil(model.detailErrors[row.id])
        XCTAssertEqual(model.details[row.id], "Full text")
    }

    func testArchivePollDoesNotCancelAppend() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self), model = ArchiveListModel()
        let initial = Task { await model.load(app, source: first, reset: true) }
        try await waitForRequests(1)
        GateProtocol.finishAll(body: #"{"items":[{"id":11,"task_id":41}],"total":31}"#)
        await initial.value
        let append = Task { await model.load(app, source: first, reset: false) }
        try await waitForRequests(2)
        await model.poll(app, source: first)
        XCTAssertEqual(GateProtocol.count, 2)
        GateProtocol.finishAll(body: #"{"items":[{"id":12,"task_id":42}],"total":31}"#)
        await append.value
        XCTAssertEqual(model.items.map(\.id), ["11", "12"])
        XCTAssertEqual(model.page, 2)
    }

    func testInterruptedFirstSessionLoadHasReplacement() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self), model = SessionsModel()
        let client = try app.client(first)
        let old = Task { await model.load(app, source: first, task: "42") }
        try await waitForRequests(2)
        let replacement = Task { await model.load(app, source: first, task: "42") }
        for _ in 0..<200 {
            if await client.activeReaders == 4 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        let readers = await client.activeReaders
        XCTAssertEqual(readers, 4)
        old.cancel()
        await old.value
        XCTAssertTrue(model.loading)
        GateProtocol.finishAll(pathSuffix: "/main-sessions", body: #"{"current":3,"sessions":[{"seq":3}]}"#)
        GateProtocol.finishAll(pathSuffix: "/intents", body: #"{"items":[],"has_more":false}"#)
        await replacement.value
        XCTAssertTrue(model.initialized)
        XCTAssertFalse(model.loading)
        XCTAssertEqual(model.current, 3)
    }

    func testNotificationWaitsOnlyForUnknownCapability() async throws {
        let app = try makeApp()
        let route = try XCTUnwrap(PushRoute(.parse(#"{"source_id":"\#(first.id)","event_id":"abc","kind":"task.done","task_id":"42"}"#)))
        var choices = PushSubscriptions()
        choices.setEnabled(true, for: first)
        ScriptedProtocol.install([
            Step("GET /base/api/health", "Bearer fixture", "{}", 503),
            Step("GET /base/api/health", "Bearer fixture", #"{"ok":true,"service":"artex","capabilities":{"mobile_push_v1":true}}"#),
            Step("GET /base/api/health", "Bearer fixture", #"{"ok":true,"service":"artex"}"#)
        ], host: "one.example")
        await app.refreshCapabilities()
        XCTAssertEqual(app.disposition(for: route, subscriptions: choices), .waitForCheck)
        await app.refreshCapabilities()
        XCTAssertEqual(app.disposition(for: route, subscriptions: choices), .open)
        choices.setEnabled(false, for: first)
        XCTAssertEqual(app.disposition(for: route, subscriptions: choices), .discard)
        choices.setEnabled(true, for: first)
        await app.refreshCapabilities()
        XCTAssertEqual(app.disposition(for: route, subscriptions: choices), .discard)
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testPauseRetryRequiresCleanupConflict() throws {
        var action = TaskActionFeedback()
        let paused = try TaskRecord(.parse(#"{"id":42,"status":"paused"}"#))
        action.failed(APIError.http(409, "task is already paused"), message: "already paused")
        XCTAssertFalse(action.canPause(paused))
        action.failed(APIError.http(409, "task paused; retry pause to finish process cleanup: busy"), message: "incomplete")
        XCTAssertTrue(action.canPause(paused))
        XCTAssertEqual(action.message, "incomplete")
        action.failed(APIError.http(409, "task is already paused"), message: "already paused")
        XCTAssertFalse(action.canPause(paused))
    }

    func testNumericConversionBounds() {
        XCTAssertEqual(JSONValue.number(2.8).int, 2)
        XCTAssertEqual(JSONValue.number(-2.8).int, -2)
        XCTAssertEqual(JSONValue.number(-1e30).int, 0)
        XCTAssertThrowsError(try AssetRecord(.parse(#"{"id":1e30}"#)))
    }
    func testTaskListAndDetailKeepSourceAndStandaloneID() async throws {
        let app = try makeApp(), model = FindingsModel()
        let records = #"""
        [
          {"id":12,"finding_id":99,"task_id":"42","severity":"high","ts":"2026-01-02T00:00:00Z"},
          {"id":99,"finding_id":34,"task_id":"41","source_task_id":"41","inherited":true,"severity":"low","name":"Sample","ts":"2026-01-03T00:00:00Z"},
          {"id":34,"task_id":"42","severity":"low","ts":"2026-01-01T00:00:00Z"},
          {"id":17,"task_id":"43"}
        ]
        """#
        ScriptedProtocol.install([
            Step("GET /base/api/exploration/findings?task=42", "Bearer fixture", records),
            Step("GET /base/api/exploration/findings/34?context_task=42", "Bearer fixture",
                 #"{"id":"34","task_id":"41","source_task_id":"41","inherited":true}"#)
        ], host: "one.example")
        await model.load(app, source: first, taskID: "42", reset: true)
        XCTAssertEqual(model.items.map(\.id), ["34", "99", "node:34"])
        let inherited = try XCTUnwrap(model.items.first)
        let detail = try await inherited.refreshed(in: app, source: first)
        XCTAssertTrue(detail.raw["inherited"].bool)
        XCTAssertEqual(detail.contextTaskID, "42")
        XCTAssertNil(model.items.last?.detailID)
        XCTAssertEqual(try FindingRecord.taskRows(.parse(records), task: "42", query: "sample").map(\.id), ["34"])
        XCTAssertEqual(try FindingRecord.taskRows(.parse(records), task: "42", sort: "severity").first?.id, "99")
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testRetryRepeatsFailedPage() async throws {
        let app = try makeApp(), model = FindingsModel()
        let firstPage = "GET /base/api/exploration/findings?limit=40&page=1&q=&severity=&sort=time&status=&task_id="
        let secondPage = "GET /base/api/exploration/findings?limit=40&page=2&q=&severity=&sort=time&status=&task_id="
        ScriptedProtocol.install([
            Step(firstPage, "Bearer fixture", #"{"items":[{"id":1}],"total":41}"#),
            Step(firstPage, "Bearer fixture", "{}", 503),
            Step(firstPage, "Bearer fixture", #"{"items":[{"id":2}],"total":41}"#),
            Step(secondPage, "Bearer fixture", "{}", 503),
            Step(secondPage, "Bearer fixture", #"{"items":[{"id":3}],"total":41}"#)
        ], host: "one.example")
        await model.load(app, source: first, taskID: nil, reset: true)
        await model.load(app, source: first, taskID: nil, reset: true)
        XCTAssertFalse(model.error.isEmpty)
        await model.load(app, source: first, taskID: nil, reset: model.retryReset)
        XCTAssertEqual(model.items.map(\.id), ["2"])
        await model.load(app, source: first, taskID: nil, reset: false)
        XCTAssertFalse(model.error.isEmpty)
        await model.load(app, source: first, taskID: nil, reset: model.retryReset)
        XCTAssertEqual(model.items.map(\.id), ["2", "3"])
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testDemoDenialTimestampIgnoresMoreRecentOtherOutcomes() {
        let demo = DemoServer(interceptEpoch: Date(timeIntervalSince1970: 86400))
        let response = demo.interceptFixture("mobile/intercepts/tasks", query: ["task_id":"52"])
        XCTAssertEqual(response["items"].array.first?["last_denied"].string, "1970-01-01T21:40:00Z")
    }

    func testGatewayErrorsOnlyMakeWritesUncertain() async throws {
        let app = try makeApp()
        let cases: [(String, Int, APIError)] = [
            ("POST", 502, .uncertain), ("POST", 504, .uncertain),
            ("PATCH", 502, .uncertain), ("DELETE", 504, .uncertain),
            ("GET", 502, .http(502, "gateway")), ("GET", 504, .http(504, "gateway")),
            ("POST", 409, .http(409, "gateway")), ("POST", 503, .http(503, "gateway"))
        ]
        for (method, status, expected) in cases {
            ScriptedProtocol.install([Step(method + " /base/api/tasks", "Bearer fixture", #"{"error":"gateway"}"#, status)], host: "one.example")
            do {
                _ = try await app.fetch(first, "tasks", method: method)
                XCTFail("Unexpected success")
            } catch let error as APIError { XCTAssertEqual(error, expected) }
            XCTAssertTrue(ScriptedProtocol.finished)
        }
    }

    func testPendingCreationSurvivesDraftRoundTrip() async throws {
        let app = try makeApp(), key = first.taskDraftKey(copying: nil)
        let form = CreateTaskModel()
        let legacy = Data(#"{"name":"Example","description":"","goal":"Review","timeoutMinutes":""}"#.utf8)
        form.draft = try JSONDecoder().decode(TaskDraft.self, from: legacy)
        let submitted = try XCTUnwrap(form.begin(in: app, source: first, key: key))
        XCTAssertEqual(local.load(JSONValue.self, key: key)?["pendingCreation"], .bool(true))
        XCTAssertEqual(form.draft.payload["pendingCreation"], .null)
        ScriptedProtocol.install([
            Step("POST /base/api/tasks", "Bearer fixture", "", 504),
            Step("POST /base/api/tasks", "Bearer fixture", "{}", 409),
            Step("POST /base/api/tasks", "Bearer fixture", #"{"id":43}"#, 201)
        ], host: "one.example")
        let close = await form.create(submitted, in: app, source: first, key: key)
        XCTAssertFalse(close)
        form.draft.goal = "Edited"
        XCTAssertTrue(form.save(in: app, source: first, key: key))
        let reopened = CreateTaskModel()
        reopened.draft = try XCTUnwrap(local.load(TaskDraft.self, key: key))
        XCTAssertEqual(reopened.draft.goal, "Edited")
        XCTAssertFalse(reopened.canSubmit)
        XCTAssertNil(reopened.begin(in: app, source: first, key: key))
        local.fail = true
        reopened.allowRetry(in: app, source: first, key: key)
        XCTAssertFalse(reopened.canSubmit)
        local.fail = false
        reopened.allowRetry(in: app, source: first, key: key)
        XCTAssertNil(local.load(TaskDraft.self, key: key)?.pendingCreation)
        let retry = try XCTUnwrap(reopened.begin(in: app, source: first, key: key))
        let rejected = await reopened.create(retry, in: app, source: first, key: key)
        XCTAssertFalse(rejected)
        XCTAssertTrue(reopened.canSubmit)
        XCTAssertNil(local.load(TaskDraft.self, key: key)?.pendingCreation)
        let last = try XCTUnwrap(reopened.begin(in: app, source: first, key: key))
        let success = await reopened.create(last, in: app, source: first, key: key)
        XCTAssertTrue(success)
        XCTAssertNil(local.load(TaskDraft.self, key: key))
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testReopenedArchiveSeesLateRestoreTimeout() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self)
        let ready = #"{"id":11,"task_id":42,"state":"ready"}"#
        let record = try ArchiveRecord(.parse(ready))
        let original = ArchiveDetailModel(record)
        let write = Task { await original.submit(app, source: first, restore: true) }
        try await waitForRequests(1)
        XCTAssertEqual(GateProtocol.pendingPaths, ["/base/api/task-archives/11/restore"])

        let reopened = ArchiveDetailModel(record)
        let refresh = Task { await reopened.refresh(app, source: first) }
        try await waitForRequests(2)
        GateProtocol.finishAll(pathSuffix: "/11", body: ready)
        await refresh.value
        GateProtocol.finishAll(status: 504, pathSuffix: "/restore")
        await write.value
        XCTAssertEqual(reopened.uncertainAction, "restore")
        XCTAssertEqual(local.load(String.self, key: first.cachePrefix + ":archive-pending:11"), "restore")

        let poll = Task { await reopened.refresh(app, source: first) }
        try await waitForRequests(3)
        GateProtocol.finishAll(pathSuffix: "/11", body: #"{"id":11,"task_id":42,"state":"restoring"}"#)
        await poll.value
        XCTAssertEqual(reopened.uncertainAction, "")
        XCTAssertEqual(original.uncertainAction, "")
        XCTAssertEqual(original.record.state, "restoring")
    }

    func testLateArchiveRefreshCannotUndoAcceptedRestore() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self)
        let ready = #"{"id":11,"task_id":42,"state":"ready"}"#
        let record = try ArchiveRecord(.parse(ready))
        let firstView = ArchiveDetailModel(record), otherView = ArchiveDetailModel(record)
        let read = Task { await firstView.refresh(app, source: first) }
        try await waitForRequests(1)
        let write = Task { await otherView.submit(app, source: first, restore: true) }
        try await waitForRequests(2)
        GateProtocol.finishAll(status: 202, pathSuffix: "/restore", body: #"{"id":11,"task_id":42,"state":"restore_queued"}"#)
        await write.value
        GateProtocol.finishAll(pathSuffix: "/11", body: ready)
        await read.value
        XCTAssertEqual(firstView.record.state, "restore_queued")
        XCTAssertFalse(firstView.record.canRestore)
        XCTAssertNil(local.load(String.self, key: first.cachePrefix + ":archive-pending:11"))
    }

    func testArchiveRejectsUnconfirmedResubmissionBeforeRefresh() async throws {
        let app = try makeApp()
        let record = try ArchiveRecord(.parse(#"{"id":11,"task_id":42,"state":"ready"}"#))
        let key = first.cachePrefix + ":archive-pending:11"
        try local.save("restore", key: key)
        ScriptedProtocol.install([], host: "one.example")
        let reopened = ArchiveDetailModel(record)
        await reopened.submit(app, source: first, restore: true)
        XCTAssertEqual(reopened.uncertainAction, "restore")
        XCTAssertEqual(local.load(String.self, key: key), "restore")
    }

    func testArchiveUnusableSuccessRemainsPending() async throws {
        for restore in [true, false] {
            try local.clear(source: first.id)
            let app = try makeApp()
            let record = try ArchiveRecord(.parse(restore
                ? #"{"id":11,"task_id":42,"state":"ready"}"#
                : #"{"id":11,"task_id":42,"state":"archive_failed"}"#))
            let path = restore ? "POST /base/api/task-archives/11/restore" : "POST /base/api/tasks/42/archive"
            ScriptedProtocol.install([Step(path, "Bearer fixture", "{}")], host: "one.example")
            let model = ArchiveDetailModel(record)
            await model.submit(app, source: first, restore: restore)
            XCTAssertEqual(model.record, record)
            XCTAssertEqual(model.uncertainAction, restore ? "restore" : "archive")
            if restore {
                XCTAssertEqual(local.load(String.self, key: first.cachePrefix + ":archive-pending:11"), "restore")
            } else {
                XCTAssertEqual(local.load(Bool.self, key: first.cachePrefix + ":archive-submit:42"), true)
            }
            await model.submit(app, source: first, restore: restore)
            XCTAssertTrue(ScriptedProtocol.finished)
        }
    }

    func testArchiveSubmissionRequiresMatchingAcknowledgement() async throws {
        let app = try makeApp()
        let key = first.cachePrefix + ":archive-submit:42"
        let path = "POST /base/api/tasks/42/archive"
        let submission = app.archiveSubmission(first, task: "42")
        ScriptedProtocol.install([
            Step(path, "Bearer fixture", #"{"id":11,"task_id":43,"state":"archive_queued"}"#, 202),
            Step(path, "Bearer fixture", "{}", 409),
            Step(path, "Bearer fixture", #"{"id":11,"task_id":42,"state":"archive_queued"}"#, 202)
        ], host: "one.example")
        local.fail = true
        do { _ = try await submission.submit(app, source: first, task: "42"); XCTFail("Sent without saving") }
        catch { XCTAssertFalse(app.writeBusy(source: first, task: "42")) }
        local.fail = false
        do { _ = try await submission.submit(app, source: first, task: "42"); XCTFail("Wrong task accepted") }
        catch APIError.uncertain {}
        let restarted = try makeApp(loggedIn: false)
        let reopened = restarted.archiveSubmission(first, task: "42")
        XCTAssertEqual(reopened.uncertainAction, "archive")
        reopened.allowRetry()
        do { _ = try await reopened.submit(restarted, source: first, task: "42"); XCTFail("Conflict accepted") }
        catch APIError.http(409, _) {}
        XCTAssertNil(local.load(Bool.self, key: key))
        let job = try await reopened.submit(restarted, source: first, task: "42")
        XCTAssertEqual(job.id, "11")
        XCTAssertNil(local.load(Bool.self, key: key))
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testClearDuringRestoreDiscardsLateTimeout() async throws {
        GateProtocol.reset()
        defer { GateProtocol.finishAll() }
        let app = try makeApp(protocolClass: GateProtocol.self)
        let model = ArchiveDetailModel(try ArchiveRecord(.parse(#"{"id":11,"task_id":42,"state":"ready"}"#)))
        let write = Task { await model.submit(app, source: first, restore: true) }
        try await waitForRequests(1)
        let key = first.cachePrefix + ":archive-pending:11"
        XCTAssertEqual(local.load(String.self, key: key), "restore")
        try app.clearLocalData(first)
        GateProtocol.finishAll(status: 504)
        await write.value
        XCTAssertEqual(model.uncertainAction, "")
        XCTAssertNil(local.load(String.self, key: key))
        XCTAssertFalse(app.writeBusy(source: first, task: "42"))
    }

    func testArchiveDetailRecoversAfterBothRecordsTemporarilyDisappear() async throws {
        let app = try makeApp()
        let model = ArchiveDetailModel(try ArchiveRecord(.parse(#"{"id":11,"task_id":41,"state":"restoring"}"#)))
        let archiveMissing = Step("GET /base/api/task-archives/11", "Bearer fixture", "{}", 404)
        let taskMissing = Step("GET /base/api/tasks/41", "Bearer fixture", "{}", 404)
        ScriptedProtocol.install([
            archiveMissing, taskMissing,
            Step("GET /base/api/task-archives/11", "Bearer fixture", #"{"id":11,"task_id":41,"state":"restoring","progress":92}"#),
            archiveMissing, taskMissing,
            archiveMissing, Step("GET /base/api/tasks/41", "Bearer fixture", #"{"id":41,"status":"paused"}"#)
        ], host: "one.example")
        await model.refresh(app, source: first)
        XCTAssertTrue(model.missing)
        XCTAssertFalse(model.error.isEmpty)
        await model.refresh(app, source: first)
        XCTAssertFalse(model.missing)
        XCTAssertEqual(model.record.progress, 92)
        await model.refresh(app, source: first)
        XCTAssertTrue(model.missing)
        await model.refresh(app, source: first)
        XCTAssertFalse(model.missing)
        XCTAssertEqual(model.restoredTask?.id, "41")
        XCTAssertTrue(model.error.isEmpty)
        XCTAssertTrue(ScriptedProtocol.finished)
    }

    func testDemoHistoryStaysInItsTaskAndSegment() throws {
        let demo = DemoServer()
        func history(_ task: String, _ session: String) throws -> [JSONValue] {
            try demo.call("exploration/activity/history", method: "GET", query: ["task": task, "session": session], body: nil)["items"].array
        }
        _ = try demo.call("chat", method: "POST", query: ["task": "52"], body: .parse(#"{"message":"First","seg":1}"#))
        _ = try demo.call("chat", method: "POST", query: ["task": "49"], body: .parse(#"{"message":"Second","seg":1}"#))
        XCTAssertEqual(try history("52", "main:1").first?["summary"].string, "First")
        XCTAssertEqual(try history("52", "main:1").map { $0["kind"].string }, ["user", "text"])
        XCTAssertEqual(try history("49", "main:1").first?["summary"].string, "Second")
        XCTAssertEqual(try history("52", "main:2").map { $0["seq"].int }, [101, 102, 103])
        XCTAssertTrue(try history("49", "main:2").isEmpty)
        XCTAssertTrue(try history("52", "main:0").isEmpty)
        XCTAssertEqual(try history("52", "plan").first?["worker"].string, "planner")
        XCTAssertEqual(try history("52", "intent:38").first?["intent_id"].string, "38")
    }

    func testDemoInterceptSnapshotsAndTrendUseRecordTimes() throws {
        let demo = DemoServer(interceptEpoch: Date(timeIntervalSince1970: 86400))
        func fixture(_ path: String, _ query: [String: String] = [:]) -> JSONValue {
            demo.interceptFixture("mobile/intercepts/" + path, query: query)
        }
        let page = fixture("records", ["as_of":"1970-01-01T23:40:00Z"])
        XCTAssertEqual(page["as_of"].string, "1970-01-01T23:40:00Z")
        XCTAssertEqual(page["items"].array.first?["id"].int, 1095)
        XCTAssertEqual(page["items"].array.first?["created_at"].string, "1970-01-01T23:40:00Z")
        let next = fixture("records", ["as_of":"1970-01-01T23:40:00Z", "before_id":"1066"])
        XCTAssertEqual(next["items"].array.first?["created_at"].string, "1970-01-01T22:40:00Z")
        XCTAssertEqual(fixture("records/1065")["created_at"].string, "1970-01-01T22:40:00Z")
        let trend = fixture("dashboard")["trend"].array.filter { $0["rate"] != .null }
        XCTAssertEqual(trend.map { $0["bucket"].int }, [20, 21, 22, 23])
        XCTAssertEqual(trend.map { $0["denied"].int }, [14, 22, 0, 0])
        XCTAssertEqual(trend.map { $0["allowed"].int }, [0, 8, 30, 26])
        let week = fixture("dashboard", ["hours":"168"])["trend"].array
        XCTAssertEqual(week.filter { $0["rate"] != .null }.map { $0["bucket"].int }, [23])
    }

    func testSendDuringForegroundRecoveryStillStartsStreamAndStatus() async throws {
        GateProtocol.reset()
        let app = try makeApp(protocolClass: GateProtocol.self)
        let model = TranscriptModel(), session = SessionDescriptor.main(1)
        let initial = Task { await model.load(app, source: first, task: "42", session: session) }
        try await waitForRequests(1)
        GateProtocol.finishAll(body: #"{"items":[],"snapshot_cursor":9}"#)
        _ = await initial.value
        model.statusKnown = true
        model.draft = "Example"
        let send = Task { await model.send(app, source: first, task: "42", session: session) }
        try await waitForRequests(2)
        let foreground = Task { await model.run(app, source: first, task: "42", session: session) }
        defer { foreground.cancel(); send.cancel(); GateProtocol.finishAll() }
        try await waitForRequests(3)
        GateProtocol.finishAll(pathSuffix: "/chat", body: #"{"status":"accepted"}"#)
        try await waitForRequests(4)
        GateProtocol.finishAll(pathSuffix: "/history", body: #"{"items":[],"snapshot_cursor":10}"#)
        await send.value
        try await waitForRequests(6)
        XCTAssertEqual(GateProtocol.pendingPaths, ["/base/api/exploration/activity/stream", "/base/api/tasks/42/chat/status"])
        GateProtocol.finishAll(pathSuffix: "/status", body: #"{"running":false}"#)
        for _ in 0..<200 where model.busy { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(model.busy)
        foreground.cancel()
        await foreground.value
    }
}
