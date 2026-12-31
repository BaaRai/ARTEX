import XCTest
@testable import ARTEXCore

final class LocalStateTests: XCTestCase {
    private let sourceID = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
    private let cacheID = UUID(uuidString: "22222222-2222-4222-8222-222222222222")!

    private func source() -> RemoteSource {
        var source = RemoteSource(id: sourceID, name: "Example", address: "https://fixture.example")
        source.cacheID = cacheID
        return source
    }

    func testLogoutAndDirectAccountSwitchIsolateDraftsAndLateWrites() throws {
        let first = Credential(token: "first", kind: "jwt", cacheID: cacheID, accountID: 41, username: "one", address: source().address)
        let second = Credential(token: "second", kind: "jwt", accountID: 42, username: "two", address: source().address)
        let old = source()
        // A logout deletes the Keychain entry. A direct switch still sees it.
        for previous: Credential? in [nil, first] {
            var current = old
            current.cacheID = try XCTUnwrap(second.scoped(replacing: previous).cacheID)
            XCTAssertNotEqual(current.cacheID, cacheID)
            let saved = [
                old.taskDraftKey(copying: nil): "unsubmitted",
                old.cachePrefix + ":chat:52:main:0:draft": "late save on disappear",
                old.cachePrefix + ":tasks": "private list"
            ]
            XCTAssertNil(saved[current.taskDraftKey(copying: nil)])
            XCTAssertNil(saved[current.cachePrefix + ":chat:52:main:0:draft"])
            XCTAssertNil(saved[current.cachePrefix + ":tasks"])
        }
        XCTAssertNotEqual(first.scoped(replacing: nil).cacheID, cacheID)
        let settings = try JSONEncoder().encode(old)
        XCTAssertFalse(String(decoding: settings, as: UTF8.self).contains(cacheID.uuidString))
    }

    func testOnlyVerifiedSameAccountOrIdenticalSuppliedTokenCanReuseDrafts() throws {
        let old = Credential(token: "one", kind: "jwt", cacheID: cacheID, accountID: 41, username: "sample", address: source().address)
        var login = Credential(token: "two", kind: "app", accountID: 41, username: "sample", address: source().address)
        XCTAssertEqual(login.scoped(replacing: old).cacheID, cacheID)
        login.username = "other"
        XCTAssertNotEqual(login.scoped(replacing: old).cacheID, cacheID)
        login.username = "sample"
        login.accountID = 42
        XCTAssertNotEqual(login.scoped(replacing: old).cacheID, cacheID)
        login.accountID = nil
        XCTAssertNotEqual(login.scoped(replacing: old).cacheID, cacheID)
        let token = Credential(token: "one", kind: "jwt", cacheID: cacheID, address: source().address, isSuppliedToken: true)
        XCTAssertEqual(token.scoped(replacing: token).cacheID, cacheID)
        XCTAssertNotEqual(token.scoped(replacing: old).cacheID, cacheID)
        XCTAssertNotEqual(Credential(token: "two", kind: "jwt", address: source().address, isSuppliedToken: true).scoped(replacing: token).cacheID, cacheID)
        for bound in [old, token] {
            for address in [nil, "https://other.example", "https://fixture.example/other"] {
                var previous = bound
                previous.address = address
                XCTAssertNotEqual(bound.scoped(replacing: previous).cacheID, cacheID)
            }
        }
        let legacy = try JSONDecoder().decode(Credential.self, from: Data(#"{"token":"one","kind":"jwt"}"#.utf8))
        XCTAssertNil(legacy.cacheID)
        XCTAssertNotNil(token.scoped(replacing: legacy).cacheID)
    }

    func testCopyAutosaveAndSubmitLeaveNewTaskAndOtherCopyDraftsAlone() {
        let source = source()
        let newKey = source.taskDraftKey(copying: nil)
        let copyKey = source.taskDraftKey(copying: "52")
        let otherKey = source.taskDraftKey(copying: "47")
        XCTAssertEqual(newKey, "11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222:create-draft")
        XCTAssertEqual(copyKey, "11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222:copy-draft:52")
        var drafts = [newKey: "unsubmitted"]
        drafts[otherKey] = "another copy"
        drafts[copyKey] = "edited copy"
        XCTAssertEqual(drafts[newKey], "unsubmitted")
        drafts[copyKey] = nil
        XCTAssertEqual(drafts[newKey], "unsubmitted")
        XCTAssertEqual(drafts[otherKey], "another copy")
    }

    func testOnlyExplicitPushSourcesRegisterAndLastDisableRetriesUntilAcknowledged() throws {
        var choices = PushSubscriptions()
        let first = source()
        let second = RemoteSource(name: "Two", address: "https://two.example")
        XCTAssertEqual(choices.action(for: first, allowed: true), .none)
        choices.setEnabled(true, for: second)
        XCTAssertEqual(choices.action(for: first, allowed: true), .none)
        XCTAssertEqual(choices.action(for: second, allowed: true), .register)
        let added = RemoteSource(name: "Three", address: "https://three.example")
        XCTAssertEqual(choices.action(for: added, allowed: true), .none)
        XCTAssertEqual(choices.action(for: second, allowed: false), .unregister)
        choices.didUnregister(second)
        XCTAssertTrue(choices.enabled(second))
        choices.setEnabled(false, for: second)
        let data = try JSONEncoder().encode(choices)
        choices = try JSONDecoder().decode(PushSubscriptions.self, from: data)
        XCTAssertFalse(choices.enabled(second))
        XCTAssertEqual(choices.action(for: second, allowed: true), .unregister)
        choices.didUnregister(second)
        XCTAssertEqual(choices.action(for: second, allowed: true), .none)
    }

    func testPushConsentCannotCrossAccountOrBeRemovedByLateResponse() {
        var choices = PushSubscriptions()
        let first = source()
        choices.setEnabled(true, for: first)
        var next = first
        next.cacheID = UUID()
        XCTAssertEqual(choices.action(for: next, allowed: true), .none)
        choices.setEnabled(true, for: next)
        choices.didUnregister(first)
        XCTAssertEqual(choices.action(for: next, allowed: true), .register)
        choices.setEnabled(false, for: next)
        choices.setEnabled(true, for: next)
        choices.didUnregister(next)
        XCTAssertTrue(choices.enabled(next))
        choices.forget(next)
        XCTAssertEqual(choices.action(for: next, allowed: true), .none)
    }
}
