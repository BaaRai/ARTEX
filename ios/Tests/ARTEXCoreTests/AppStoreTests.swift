import XCTest
@testable import ARTEXCore

struct PushCenter {
    static let shared = PushCenter()
    func forget(_ source: RemoteSource) {}
    func cleanupClient(for source: RemoteSource, app: AppStore) -> APIClient? { nil }
}

private enum StorageError: Error { case failed }

@MainActor final class TestStore: LocalStore {
    var fail = false
    var failClear = false
    init() { super.init(demo: true) }
    override func clear(source: UUID, keeping scope: UUID? = nil) throws {
        if failClear { throw StorageError.failed }
        try super.clear(source: source, keeping: scope)
    }
    override func save<T: Codable>(_ value: T, key: String) throws {
        if fail { throw StorageError.failed }
        try super.save(value, key: key)
    }
}

final class TestVault: CredentialStorage {
    var fail = false
    var entries = [UUID: Credential]()
    var failNextRead = false
    func read(_ id: UUID) throws -> Credential? {
        if failNextRead {
            failNextRead = false
            throw StorageError.failed
        }
        return entries[id]
    }
    func save(_ value: Credential, id: UUID) throws {
        if fail { throw StorageError.failed }
        entries[id] = value
    }
    func delete(_ id: UUID) throws {
        if fail { throw StorageError.failed }
        entries[id] = nil
    }
}

@MainActor final class AppStoreTests: XCTestCase {
    private let local = TestStore()
    private let vault = TestVault()
    private let first = RemoteSource(name: "Source", address: "https://one.example/base")
    private func restart() -> AppStore {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ScriptedProtocol.self]
        return AppStore(demoMode: false, local: local, vault: vault, session: URLSession(configuration: config))
    }
    private func login(_ app: AppStore, token: String, host: String = "one.example", username: String = "sample") async throws {
        ScriptedProtocol.install([
            Step("GET /base/api/health", nil, #"{"ok":true}"#),
            Step("POST /base/api/auth/login", nil, #"{"token":"\#(token)"}"#),
            Step("GET /base/api/health", "Bearer " + token, #"{"ok":true,"service":"artex","version":"1"}"#),
            Step("GET /base/api/tasks", "Bearer " + token, #"{"tasks":[]}"#),
            Step("GET /base/api/me", "Bearer " + token, #"{"id":41,"username":"Sample"}"#)
        ], host: host)
        defer { XCTAssertTrue(ScriptedProtocol.finished) }
        try await app.connect(XCTUnwrap(app.selected), username: username, password: "fixture")
    }

    func testAutomaticSelectionSurvivesReorderingAndRestart() throws {
        try local.save([RemoteSource](), key: "sources")
        let app = restart()
        let second = RemoteSource(name: "Second", address: "https://two.example")
        let third = RemoteSource(name: "Third", address: "https://three.example")
        try app.save(first)
        try app.save(second)
        try app.save(third)
        app.move(from: IndexSet(integer: 1), to: 0)
        XCTAssertEqual(restart().selectedID, first.id)

        app.select(first.id)
        vault.fail = true
        XCTAssertThrowsError(try app.remove(first))
        XCTAssertEqual(restart().sources.map(\.id), [second.id, first.id, third.id])
        XCTAssertEqual(restart().selectedID, first.id)
        vault.fail = false
        try app.remove(first)
        XCTAssertEqual(app.selectedID, second.id)
        app.move(from: IndexSet(integer: 1), to: 0)
        XCTAssertEqual(restart().selectedID, second.id)
    }

    func testStartupRepairsMissingOrStaleSelectedSource() throws {
        let second = RemoteSource(name: "Second", address: "https://two.example")
        for savedID in [nil, UUID()] {
            try local.save([first, second], key: "sources")
            if let savedID { try local.save(savedID, key: "selected-source") }
            let app = restart()
            XCTAssertEqual(app.selectedID, first.id)
            app.move(from: IndexSet(integer: 1), to: 0)
            XCTAssertEqual(restart().selectedID, first.id)
        }
    }

    func testClearLocalDataRequiresCurrentSourceAndLeavesOtherSourcesAlone() throws {
        let second = RemoteSource(name: "Second", address: "https://two.example")
        try local.save([first, second], key: "sources")
        let app = restart()
        let old = try XCTUnwrap(app.selected)
        var edit = old
        edit.address = "https://new.example"
        try app.save(edit)
        let current = try XCTUnwrap(app.selected)
        let draftKey = current.cachePrefix + ":create-draft"
        let chatKey = current.cachePrefix + ":chat:42:main:0:draft"
        let archiveKey = current.cachePrefix + ":archive-pending:11"
        let otherKey = try XCTUnwrap(app.sources.last).cachePrefix + ":create-draft"
        var draft = TaskDraft()
        draft.name = "Example"
        draft.pendingCreation = true
        try local.save(draft, key: draftKey)
        try local.save(ChatDraft(text: "message", uncertain: true), key: chatKey)
        try local.save("restore", key: archiveKey)
        try local.save("other draft", key: otherKey)

        XCTAssertThrowsError(try app.clearLocalData(old))
        XCTAssertEqual(local.load(TaskDraft.self, key: draftKey)?.pendingCreation, true)
        XCTAssertEqual(local.load(ChatDraft.self, key: chatKey)?.uncertain, true)
        XCTAssertEqual(local.load(String.self, key: archiveKey), "restore")
        try app.clearLocalData(current)
        XCTAssertNil(local.load(TaskDraft.self, key: draftKey))
        XCTAssertNil(local.load(ChatDraft.self, key: chatKey))
        XCTAssertNil(local.load(String.self, key: archiveKey))
        XCTAssertEqual(local.load(String.self, key: otherKey), "other draft")
        XCTAssertEqual(restart().selected?.address, "https://new.example")
    }

    func testLogoutReportsFailedCleanupWithoutRestoringCredentials() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        try await login(app, token: "original")
        let source = try XCTUnwrap(app.selected)
        let key = source.taskDraftKey(copying: nil)
        try local.save("old draft", key: key)
        local.failClear = true
        ScriptedProtocol.install([Step("POST /base/api/auth/logout", "Bearer original", "", 204)], host: "one.example")
        let result = try await app.logout(source)
        XCTAssertEqual(result, .sessionAccepted)
        XCTAssertTrue(ScriptedProtocol.finished)
        XCTAssertFalse(app.hasCredential(try XCTUnwrap(app.selected)))
        XCTAssertNil(vault.entries[source.id])
        XCTAssertEqual(local.load(String.self, key: key), "old draft")
        XCTAssertNotNil(app.error)
        XCTAssertEqual(app.pendingCleanups, [source.id])

        // Sign in again before the filesystem recovers, then restart.
        try await login(app, token: "replacement")
        let next = try XCTUnwrap(app.selected)
        XCTAssertNotEqual(next.cacheID, source.cacheID)
        let newKey = next.taskDraftKey(copying: nil)
        try local.save("new draft", key: newKey)
        let restored = restart()
        XCTAssertEqual(restored.pendingCleanups, [source.id])
        local.failClear = false
        vault.failNextRead = true
        restored.retryLocalCleanup()
        XCTAssertEqual(restored.pendingCleanups, [source.id])
        XCTAssertEqual(local.load(String.self, key: newKey), "new draft")
        restored.retryLocalCleanup()
        XCTAssertTrue(restart().pendingCleanups.isEmpty)
        XCTAssertNil(local.load(String.self, key: key))
        XCTAssertEqual(local.load(String.self, key: newKey), "new draft")
        XCTAssertEqual(vault.entries[source.id]?.token, "replacement")
        XCTAssertTrue(restored.hasCredential(next))
    }

    func testCleanupRetryAfterExpiryProtectsTheLastVerifiedDraft() throws {
        try local.save([first], key: "sources")
        try local.save(Set([first.id]), key: "pending-cleanups")
        let owner = Credential(token: "sample", kind: "jwt", cacheID: first.cacheID, address: first.address)
        vault.entries[first.id] = owner
        let app = restart()
        XCTAssertTrue(app.hasCredential(first))
        let key = first.cachePrefix + ":create-draft"
        let oldKey = first.id.uuidString + ":" + UUID().uuidString + ":create-draft"
        try local.save("current draft", key: key)
        try local.save("old draft", key: oldKey)
        _ = app.report(APIError.unauthenticated, source: first)
        XCTAssertFalse(app.hasCredential(first))

        var other = owner
        other.cacheID = UUID()
        var moved = owner
        moved.address = "https://other.example/base"
        for entry in [nil, other, moved] {
            vault.entries[first.id] = entry
            app.retryLocalCleanup()
            XCTAssertEqual(app.pendingCleanups, [first.id])
            XCTAssertEqual(local.load(String.self, key: key), "current draft")
            XCTAssertEqual(local.load(String.self, key: oldKey), "old draft")
        }
        vault.entries[first.id] = owner
        app.retryLocalCleanup()
        XCTAssertTrue(app.pendingCleanups.isEmpty)
        XCTAssertNil(local.load(String.self, key: oldKey))
        XCTAssertEqual(local.load(String.self, key: key), "current draft")
        XCTAssertFalse(app.hasCredential(first))
    }

    func testRetryPersistsOutstandingCleanupWhenOnlyMetadataWritesRecover() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        let source = try XCTUnwrap(app.selected)
        let key = source.cachePrefix + ":create-draft"
        try local.save("old draft", key: key)
        local.fail = true
        local.failClear = true
        _ = try await app.logout(source)
        XCTAssertEqual(app.pendingCleanups, [first.id])
        XCTAssertNotNil(app.error)

        local.fail = false
        app.retryLocalCleanup()
        XCTAssertNil(app.error)
        let restored = restart()
        XCTAssertEqual(restored.pendingCleanups, [first.id])
        XCTAssertEqual(local.load(String.self, key: key), "old draft")
        local.failClear = false
        local.fail = true
        restored.retryLocalCleanup()
        XCTAssertNil(local.load(String.self, key: key))
        XCTAssertEqual(restored.pendingCleanups, [first.id])
        XCTAssertNotNil(restored.error)
        local.fail = false
        restored.retryLocalCleanup()
        XCTAssertNil(restored.error)
        XCTAssertTrue(restart().pendingCleanups.isEmpty)
    }

    func testCleanupRetryAfterSourceRemoval() throws {
        try local.save([first], key: "sources")
        let app = restart()
        let source = try XCTUnwrap(app.selected)
        let key = source.taskDraftKey(copying: nil)
        try local.save("old draft", key: key)
        local.failClear = true
        try app.remove(source)
        let restored = restart()
        XCTAssertTrue(restored.sources.isEmpty)
        restored.retryLocalCleanup()
        XCTAssertEqual(restored.pendingCleanups, [first.id])
        local.failClear = false
        restored.retryLocalCleanup()
        XCTAssertTrue(restored.pendingCleanups.isEmpty)
        XCTAssertNil(local.load(String.self, key: key))
    }

    func testDiskCleanupPreservesCurrentScopeAndReadsLegacyFiles() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let disk = LocalStore(demo: false, directory: root)
        let source = try XCTUnwrap(UUID(uuidString: "11111111-1111-4111-8111-111111111111"))
        let folder = root.appendingPathComponent(source.uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let legacy = folder.appendingPathComponent("1b0006a25635eb0fa6e5f46ea8dc5b528540974d321e441dde57abad9f9db713.json")
        try Data(#""legacy draft""#.utf8).write(to: legacy)
        let legacyKey = source.uuidString + ":22222222-2222-4222-8222-222222222222:create-draft"
        XCTAssertEqual(disk.load(String.self, key: legacyKey), "legacy draft")
        let active = UUID()
        let obsolete = source.uuidString + ":22222222-2222-4222-8222-222222222222:tasks"
        let current = source.uuidString + ":" + active.uuidString + ":create-draft"
        try disk.save("old cache", key: obsolete)
        try disk.save("current draft", key: current)
        try disk.clear(source: source, keeping: active)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.path))
        XCTAssertNil(disk.load(String.self, key: obsolete))
        XCTAssertEqual(disk.load(String.self, key: current), "current draft")
        try disk.clear(source: source)
        XCTAssertFalse(FileManager.default.fileExists(atPath: folder.path))
        try disk.clear(source: source, keeping: active)
        try disk.clear(source: source)
    }

    func testFailedEditAndReloginPreserveOriginalSessionOnRestart() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        try await login(app, token: "original")
        let original = try XCTUnwrap(app.selected)
        try local.save("draft", key: original.taskDraftKey(copying: nil))
        var edit = original
        edit.address = "https://two.example/base"
        local.fail = true
        XCTAssertThrowsError(try app.save(edit))
        XCTAssertEqual(app.selected, original)
        XCTAssertTrue(app.hasCredential(original))
        do {
            try await app.connect(edit, username: "sample", password: "fixture")
            XCTFail("An unsaved address must be rejected before sign-in")
        } catch is CancellationError {}
        do { try await login(app, token: "replacement"); XCTFail("Expected persistence failure") }
        catch StorageError.failed {}
        XCTAssertEqual(vault.entries[first.id]?.token, "original")
        XCTAssertEqual(vault.entries[first.id]?.cacheID, original.cacheID)
        let restored = restart()
        XCTAssertEqual(restored.selected, original)
        XCTAssertTrue(restored.hasCredential(original))
        XCTAssertEqual(local.load(String.self, key: original.taskDraftKey(copying: nil)), "draft")
        local.fail = false
        try await login(restored, token: "retry")
        XCTAssertEqual(vault.entries[first.id]?.token, "retry")
        XCTAssertEqual(vault.entries[first.id]?.address, "https://one.example/base")
        XCTAssertEqual(restart().selected?.cacheID, original.cacheID)
        XCTAssertEqual(local.load(String.self, key: original.taskDraftKey(copying: nil)), "draft")
    }

    func testVaultFailureRollsBackAddressAndRelogin() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        try await login(app, token: "original")
        let original = try XCTUnwrap(app.selected)
        let client = try app.client(original)
        try local.save("draft", key: original.taskDraftKey(copying: nil))
        vault.fail = true
        var edit = original
        edit.address = "https://two.example/base"
        XCTAssertThrowsError(try app.save(edit))
        XCTAssertEqual(restart().selected, original)
        do { try await login(app, token: "replacement"); XCTFail("Expected Keychain failure") }
        catch StorageError.failed {}
        XCTAssertEqual(app.selected, original)
        XCTAssertTrue(try app.client(original) === client)
        XCTAssertEqual(vault.entries[first.id]?.token, "original")
        XCTAssertEqual(restart().selected, original)
        XCTAssertEqual(local.load(String.self, key: original.taskDraftKey(copying: nil)), "draft")
    }

    func testSuccessfulReloginKeepsDraftOnlyAtVerifiedAddress() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        try await login(app, token: "original", username: "Sample")
        let original = try XCTUnwrap(app.selected)
        try local.save("draft", key: original.taskDraftKey(copying: nil))
        try await login(app, token: "relogin", username: " Sample ")
        XCTAssertEqual(app.selected?.cacheID, original.cacheID)
        XCTAssertEqual(local.load(String.self, key: original.taskDraftKey(copying: nil)), "draft")
        var edit = try XCTUnwrap(app.selected)
        edit.address = "https://two.example/base"
        try app.save(edit)
        XCTAssertNil(vault.entries[first.id])
        XCTAssertFalse(app.hasCredential(try XCTUnwrap(app.selected)))
        XCTAssertThrowsError(try app.client(original))
        XCTAssertNil(local.load(String.self, key: original.taskDraftKey(copying: nil)))
        try await login(app, token: "replacement", host: "two.example")
        XCTAssertEqual(vault.entries[first.id]?.address, "https://two.example/base")
        let restored = restart()
        let current = try XCTUnwrap(restored.selected)
        XCTAssertNotEqual(current.cacheID, original.cacheID)
        XCTAssertEqual(current.cacheID, app.selected?.cacheID)
        let request = try restored.client(current).request("tasks")
        XCTAssertEqual(request.url?.absoluteString, "https://two.example/base/api/tasks")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer replacement")
    }

    func testFirstVaultReadFailurePreservesVerifiedScopeOnRelogin() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        try await login(app, token: "original")
        let original = try XCTUnwrap(app.selected)
        let draftKey = original.cachePrefix + ":create-draft"
        try local.save("draft", key: draftKey)

        vault.failNextRead = true
        let restored = restart()
        let pending = try XCTUnwrap(restored.selected)
        XCTAssertFalse(restored.hasCredential(pending))
        XCTAssertThrowsError(try restored.client(pending))
        XCTAssertNotEqual(pending.cacheID, original.cacheID)

        try await login(restored, token: "replacement", username: " sample ")
        let recovered = try XCTUnwrap(restored.selected)
        XCTAssertTrue(restored.hasCredential(recovered))
        XCTAssertFalse(restored.hasCredential(pending))
        XCTAssertEqual(recovered.cacheID, original.cacheID)
        XCTAssertEqual(vault.entries[first.id]?.token, "replacement")
        XCTAssertEqual(vault.entries[first.id]?.cacheID, original.cacheID)
        XCTAssertEqual(local.load(String.self, key: recovered.taskDraftKey(copying: nil)), "draft")
        XCTAssertEqual(restart().selected?.cacheID, original.cacheID)
    }

    func testFailedVaultRecoveryKeepsDraftUntilRetrySucceeds() async throws {
        try local.save([first], key: "sources")
        vault.entries[first.id] = Credential(token: "original", kind: "jwt", cacheID: first.cacheID,
                                             accountID: 41, username: "Sample", address: first.address)
        let draftKey = first.cachePrefix + ":create-draft"
        try local.save("draft", key: draftKey)
        vault.failNextRead = true
        let app = restart()
        let pending = try XCTUnwrap(app.selected)
        for failRead in [true, false] {
            vault.failNextRead = failRead
            vault.fail = !failRead
            do { try await login(app, token: "replacement"); XCTFail("Expected Keychain failure") }
            catch StorageError.failed {}
            XCTAssertEqual(app.selected, pending)
            XCTAssertFalse(app.hasCredential(pending))
            XCTAssertEqual(vault.entries[first.id]?.token, "original")
            XCTAssertEqual(local.load(String.self, key: draftKey), "draft")
        }
        vault.fail = false
        try await login(app, token: "retry")
        XCTAssertEqual(app.selected?.cacheID, first.cacheID)
        XCTAssertEqual(local.load(String.self, key: draftKey), "draft")
    }

    func testMissingCredentialAtStartupDoesNotAllowLateScopeAdoption() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        let draftKey = first.cachePrefix + ":create-draft"
        try local.save("draft", key: draftKey)
        vault.entries[first.id] = Credential(token: "late", kind: "jwt", cacheID: first.cacheID,
                                             accountID: 41, username: "Sample", address: first.address)
        try await login(app, token: "new")
        XCTAssertNotEqual(app.selected?.cacheID, first.cacheID)
        XCTAssertNil(local.load(String.self, key: draftKey))
    }

    func testVaultRecoveryRequiresMatchingAddressAndAccount() async throws {
        try local.save([first], key: "sources")
        let old = Credential(token: "original", kind: "jwt", cacheID: first.cacheID,
                             accountID: 41, username: "Sample", address: first.address)
        var wrongAddress = old, wrongID = old, wrongName = old, missingScope = old
        wrongAddress.address = "https://two.example/base"
        wrongID.accountID = 42
        wrongName.username = "Other"
        missingScope.cacheID = nil
        let draftKey = first.cachePrefix + ":create-draft"
        for previous in [nil, wrongAddress, wrongID, wrongName, missingScope] {
            try local.save("draft", key: draftKey)
            vault.entries[first.id] = previous
            vault.failNextRead = true
            let app = restart()
            try await login(app, token: "replacement")
            XCTAssertNotEqual(app.selected?.cacheID, first.cacheID)
            XCTAssertNil(local.load(String.self, key: draftKey))
            XCTAssertEqual(restart().selected?.cacheID, app.selected?.cacheID)
        }
    }

    func testRestartRejectsLegacyOrMismatchedAddressEvenWithSameAccount() async throws {
        try local.save([first], key: "sources")
        for address in [nil, "https://two.example/base", "https://one.example/other"] {
            let oldScope = UUID()
            vault.entries[first.id] = Credential(token: "old", kind: "jwt", cacheID: oldScope,
                                                 accountID: 41, username: "Sample", address: address)
            let app = restart()
            let unverified = try XCTUnwrap(app.selected)
            XCTAssertNotEqual(unverified.cacheID, oldScope)
            XCTAssertFalse(app.hasCredential(unverified))
            XCTAssertThrowsError(try app.client(unverified))
            try await login(app, token: "new")
            XCTAssertNotEqual(app.selected?.cacheID, oldScope)
            XCTAssertEqual(vault.entries[first.id]?.address, "https://one.example/base")
            XCTAssertEqual(restart().selected?.cacheID, app.selected?.cacheID)
        }
    }

    func testWrongAddressAtUseCannotAuthorizeClientOrRemoteLogout() async throws {
        try local.save([first], key: "sources")
        let app = restart()
        try await login(app, token: "original")
        let source = try XCTUnwrap(app.selected)
        vault.entries[first.id]?.address = "https://two.example/base"
        XCTAssertNil(try app.boundCredential(for: source))
        XCTAssertThrowsError(try app.client(source))
        // An empty URLProtocol script fails the test if a logout request is sent.
        let result = try await app.logout(source)
        XCTAssertEqual(result, .localOnly)
        XCTAssertNil(vault.entries[first.id])
    }

    func testFailedAddDoesNotSelectAnUnsavedSource() async throws {
        try local.save([RemoteSource](), key: "sources")
        let app = restart()
        local.fail = true
        XCTAssertThrowsError(try app.save(first))
        XCTAssertTrue(app.sources.isEmpty)
        XCTAssertNil(app.selectedID)
        XCTAssertNil(app.sourceStates[first.id])
    }
}
