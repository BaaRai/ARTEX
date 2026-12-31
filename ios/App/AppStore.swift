import Foundation
#if SWIFT_PACKAGE
@testable import ARTEXCore
#endif
import Observation
import SwiftUI

@MainActor @Observable final class AppStore {
    private(set) var sources: [RemoteSource]
    private(set) var selectedID: UUID?
    var sourceStates: [UUID: String] = [:]
    var error: String?
    var authRevision = 0
    var managingSources = false
    let demoMode: Bool
    let local: LocalStore
    private let vault: any CredentialStorage
    private let session: URLSession?
    private var capabilities: [UUID: Set<ServerFeature>] = [:]
    private var healthChecks: [UUID: UUID] = [:]
    private var loginOperations: [UUID: UUID] = [:]
    private var logoutOperations: [UUID: UUID] = [:]
    let demo = DemoServer()
    // Expiry disables requests but keeps the last verified cache scope until sign-out.
    private enum CredentialState { case unreadable, active, expired }
    private var credentialStates: [UUID: CredentialState] = [:]
    private(set) var pendingCleanups = Set<UUID>()
    private var writes = Set<String>()
    let chatComposers = NSMapTable<NSString, ChatComposer>.strongToWeakObjects()
    private let archiveSubmissions = NSMapTable<NSString, ArchiveSubmission>.strongToWeakObjects()

    func archiveSubmission(_ source: RemoteSource, task: String) -> ArchiveSubmission {
        let key = (source.cachePrefix + ":archive-submit:" + task) as NSString
        if let existing = archiveSubmissions.object(forKey: key) { return existing }
        let submission = ArchiveSubmission(local: local, taskKey: key as String)
        archiveSubmissions.setObject(submission, forKey: key)
        return submission
    }

    private var enrollmentChecked = false
    @ObservationIgnored private var clients: [UUID: APIClient] = [:]
    private func discardClient(_ id: UUID) {
        clients.removeValue(forKey: id)?.invalidate()
        capabilities[id] = nil
        healthChecks[id] = nil
    }
    private func current(_ source: RemoteSource) -> Bool {
        sources.contains {
            $0.id == source.id && $0.cacheID == source.cacheID && $0.address.utf8.elementsEqual(source.address.utf8)
        }
    }
    func supports(_ feature: ServerFeature, _ source: RemoteSource?) -> Bool {
        guard let source, hasCredential(source) else { return false }
        return capabilities[source.id]?.contains(feature) == true
    }
    enum PushDisposition { case open, waitForCheck, discard }

    func disposition(for route: PushRoute, subscriptions: PushSubscriptions) -> PushDisposition {
        guard let source = sources.first(where: { $0.id == route.sourceID }),
              hasCredential(source), demoMode || subscriptions.enabled(source) else { return .discard }
        guard let verified = capabilities[source.id] else { return .waitForCheck }
        return verified.contains(.push) ? .open : .discard
    }

    var pushSources: [RemoteSource] { sources.filter { supports(.push, $0) } }

    var selected: RemoteSource? { sources.first { $0.id == selectedID } }
    convenience init() {
        let demo = ProcessInfo.processInfo.arguments.contains("--demo")
        self.init(demoMode: demo, local: LocalStore(demo: demo), vault: CredentialVault())
    }
    init(demoMode: Bool, local: LocalStore, vault: any CredentialStorage, session: URLSession? = nil) {
        self.demoMode = demoMode
        self.local = local
        self.vault = vault
        self.session = session
        if demoMode {
            let example = RemoteSource(name: "ARTEX Demo", address: "https://demo.example.invalid")
            sources = [example]
            selectedID = example.id
            capabilities[example.id] = demo.features
            sourceStates[example.id] = AppLocalization.text("演示数据", "Demo data")
            return
        }
        pendingCleanups = local.load(Set<UUID>.self, key: "pending-cleanups") ?? []
        let us = RemoteSource(id: UUID(uuidString: "00000000-0000-4000-8000-000000000001")!, name: AppLocalization.text("美国 ARTEX", "ARTEX US"), address: "https://us.example.invalid")
        let cn = RemoteSource(id: UUID(uuidString: "00000000-0000-4000-8000-000000000002")!, name: AppLocalization.text("国内 ARTEX", "ARTEX CN"), address: "https://cn.example.invalid")
        sources = local.load([RemoteSource].self, key: "sources") ?? [us, cn]
        let savedID = local.load(UUID.self, key: "selected-source")
        selectedID = sources.first { $0.id == savedID }?.id ?? sources.first?.id
        if savedID != selectedID {
            do { try local.save(selectedID, key: "selected-source") }
            catch { self.error = error.localizedDescription }
        }
        for index in sources.indices {
            let id = sources[index].id
            // Never infer the owner of a legacy credential or namespace from a source UUID.
            do {
                guard let cacheID = try storedCredential(for: sources[index])?.cacheID else {
                    sourceStates[id] = AppLocalization.text("需要登录", "Login required")
                    continue
                }
                sources[index].cacheID = cacheID
                credentialStates[id] = .active
                sourceStates[id] = AppLocalization.text("待验证", "Pending verification")
            } catch {
                credentialStates[id] = .unreadable
                sourceStates[id] = AppLocalization.text("钥匙串不可用", "Keychain unavailable")
            }
        }
    }
    func hasCredential(_ source: RemoteSource) -> Bool {
        current(source) && (demoMode || credentialStates[source.id] == .active)
    }
    var navigationID: String? {
        selected.map { hasCredential($0) ? $0.cachePrefix : $0.id.uuidString }
    }
    func verifyArchiveAccessIfRequested() async {
        #if DEBUG
        guard !demoMode, ProcessInfo.processInfo.arguments.contains("--verify-archives") else { return }
        struct Result: Encodable { let sourceID: UUID; let connected: Bool; let total: Int; let message: String }
        var results: [Result] = []
        for source in sources {
            do {
                let response = try await fetch(source, "task-archives", query: ["page": "1", "size": "1"])
                if let first = response["items"].array.first { _ = try ArchiveRecord(await fetch(source, "task-archives/\(first["id"].string)")) }
                results.append(Result(sourceID: source.id, connected: true, total: response["total"].int, message: "verified"))
            } catch { results.append(Result(sourceID: source.id, connected: false, total: 0, message: error.localizedDescription)) }
        }
        let file = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("ARTEXArchiveAccessReceipt.json")
        if let data = try? JSONEncoder().encode(results) { try? data.write(to: file, options: [.atomic, .completeFileProtection]) }
        #endif
    }
    // Debug deployment only: the paired Mac transfers a one-use file into this
    // app's private, non-backed-up Caches directory. It is removed before network
    // verification and only verified credentials are saved in Keychain. No URL scheme or clipboard import.
    // 仅用于调试部署：已配对 Mac 将一次性文件写入 App 私有缓存；联网验证前删除，验证通过后保存凭据。
    func consumeDeviceEnrollment() async {
        #if DEBUG
        guard !demoMode, ProcessInfo.processInfo.arguments.contains("--enroll-device"), !enrollmentChecked else { return }
        enrollmentChecked = true
        let cache = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let file = cache.appendingPathComponent("ARTEXDeviceEnrollment.json")
        guard FileManager.default.fileExists(atPath: file.path) else { return }
        struct Entry: Decodable { var sourceID: UUID; var address: String; var credential: Credential }
        struct Receipt: Encodable { var sourceID: UUID; var stored: Bool; var connected: Bool; var message: String }
        var receipts: [Receipt] = []
        var imported: [(RemoteSource, Credential)] = []
        do {
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: file.path)
            let data = try Data(contentsOf: file)
            guard data.count <= 32768 else { throw APIError.invalidResponse }
            let entries = try JSONDecoder().decode([Entry].self, from: data)
            guard entries.count <= sources.count else { throw APIError.invalidResponse }
            for entry in entries {
                guard let source = sources.first(where: { $0.id == entry.sourceID && $0.address.utf8.elementsEqual(entry.address.utf8) }),
                      entry.credential.kind == "app", entry.credential.token.hasPrefix("artex_app_"),
                      entry.credential.token.count == 53 else { throw APIError.invalidResponse }
                imported.append((source, entry.credential))
            }
        } catch { imported.removeAll(); self.error = AppLocalization.text("设备凭据导入失败，请重新登录。", "Failed to import device credentials. Please log in again.") }
        do { try FileManager.default.removeItem(at: file) } catch { self.error = AppLocalization.text("设备凭据临时文件清理失败。", "Failed to clean up temporary device credential file."); return }
        for (source, credential) in imported {
            do {
                try await connect(source, username: "", password: "", suppliedToken: credential.token)
                receipts.append(Receipt(sourceID: source.id, stored: true, connected: true, message: "verified"))
            } catch {
                receipts.append(Receipt(sourceID: source.id, stored: false, connected: false, message: "verification failed"))
            }
        }
        if let data = try? JSONEncoder().encode(receipts) { try? data.write(to: cache.appendingPathComponent("ARTEXEnrollmentReceipt.json"), options: [.atomic, .completeFileProtection]) }
        #endif
    }
    func fetch(_ source: RemoteSource, _ path: String, method: String = "GET", query: [String: String] = [:], body: JSONValue? = nil) async throws -> JSONValue {
        guard current(source) else { throw CancellationError() }
        let required = ServerFeature.required(for: path, method: method)
        if let required, !supports(required, source) { throw CancellationError() }
        if demoMode {
            #if DEBUG
            if path == "exploration/activity/history", ProcessInfo.processInfo.arguments.contains("--slow-session") { try await Task.sleep(for: .seconds(2)) }
            #endif
            return try demo.call(path, method: method, query: query, body: body)
        }
        let connection = try client(source)
        let result: Result<JSONValue, Error>
        do { result = .success(try await connection.call(path, method: method, query: query, body: body)) }
        catch { result = .failure(error) }

        guard clients[source.id] === connection else {
            // Re-login can replace the client after the server accepted a write.
            // Only the original account and endpoint may retain a pending marker.
            if method != "GET", current(source) { throw APIError.uncertain }
            throw CancellationError()
        }
        let value = try result.get()
        if let required, !supports(required, source) { throw CancellationError() }
        return value
    }
    private func storedCredential(for source: RemoteSource) throws -> Credential? {
        guard let credential = try vault.read(source.id), credential.matches(source) else { return nil }
        return credential
    }
    func boundCredential(for source: RemoteSource) throws -> Credential? {
        guard !demoMode, current(source), let credential = try storedCredential(for: source),
              credential.cacheID == source.cacheID else { return nil }
        return credential
    }
    func client(_ source: RemoteSource) throws -> APIClient {
        guard !demoMode, current(source) else { throw CancellationError() }
        guard credentialStates[source.id] == .active else { throw APIError.unauthenticated }
        if let existing = clients[source.id] { return existing }
        guard let credential = try boundCredential(for: source) else { throw APIError.unauthenticated }
        let connection = APIClient(endpoint: try ServerEndpoint(source.address), token: credential.token, session: session)
        clients[source.id] = connection
        return connection
    }

    var cleanupWarning: String {
        AppLocalization.text("部分旧草稿或缓存未能删除。请解锁设备，在“远程源”中重试清理。", "Some old drafts or cache files could not be deleted. Unlock your device and retry cleanup in Remote sources.")
    }
    private var cleanupSaveWarning: String {
        AppLocalization.text("无法保存清理进度，请在关闭应用前重试清理。", "Could not save cleanup progress. Retry cleanup before closing the app.")
    }
    private func saveCleanups(_ next: Set<UUID>) {
        do {
            try local.save(next, key: "pending-cleanups")
            pendingCleanups = next
            if error == cleanupSaveWarning || (next.isEmpty && error == cleanupWarning) { error = nil }
        } catch {
            // Keep both new failures and uncommitted removals retryable.
            pendingCleanups.formUnion(next)
            self.error = cleanupSaveWarning
        }
    }
    private func markCleanup(_ id: UUID, pending: Bool) {
        guard pending || pendingCleanups.contains(id) else { return }
        saveCleanups(pending ? pendingCleanups.union([id]) : pendingCleanups.subtracting([id]))
    }
    func retryLocalCleanup() {
        guard !pendingCleanups.isEmpty else { return }
        var remaining = pendingCleanups
        for id in pendingCleanups {
            do {
                // Recheck Keychain even for removed sources and failed startup reads.
                let active = try vault.read(id)
                guard active == nil || active?.cacheID != nil else { continue }
                if credentialStates[id] == .active || credentialStates[id] == .expired {
                    guard let source = sources.first(where: { $0.id == id }),
                          active?.cacheID == source.cacheID, active?.matches(source) == true else { continue }
                }
                try local.clear(source: id, keeping: active?.cacheID)
                remaining.remove(id)
            } catch { continue }
        }
        // The previous save may have failed even when no files could be removed.
        saveCleanups(remaining)
    }
    private func clearDraftsAndSubmissions(_ id: UUID) {
        for case let key as NSString in chatComposers.keyEnumerator().allObjects where key.hasPrefix(id.uuidString + ":") {
            chatComposers.object(forKey: key)?.clear()
        }
        for case let key as NSString in archiveSubmissions.keyEnumerator().allObjects where key.hasPrefix(id.uuidString + ":") {
            archiveSubmissions.object(forKey: key)?.reset()
        }
    }
    private func setCacheScope(_ source: RemoteSource, cacheID: UUID, clearLocalData: Bool) {
        guard let index = sources.firstIndex(where: { $0.id == source.id }) else { return }
        sources[index].cacheID = cacheID
        if clearLocalData {
            clearDraftsAndSubmissions(source.id)
            do {
                try local.clear(source: source.id)
                markCleanup(source.id, pending: false)
            } catch {
                if !managingSources { self.error = cleanupWarning }
                markCleanup(source.id, pending: true)
            }
            PushCenter.shared.forget(source)
        }
    }
    func clearLocalData(_ source: RemoteSource) throws {
        guard current(source) else { throw CancellationError() }
        try local.clear(source: source.id)
        clearDraftsAndSubmissions(source.id)
        markCleanup(source.id, pending: false)
    }
    // A cleanup request owns only the old endpoint and credential. Local edits never await it.
    private func forget(_ source: RemoteSource, cacheID: UUID = UUID(), cleanupPush: Bool = true) throws {
        let cleanup = cleanupPush ? PushCenter.shared.cleanupClient(for: source, app: self) : nil
        try vault.delete(source.id)
        loginOperations[source.id] = nil
        logoutOperations[source.id] = nil
        discardClient(source.id)
        credentialStates[source.id] = nil
        setCacheScope(source, cacheID: cacheID, clearLocalData: true)
        sourceStates[source.id] = AppLocalization.text("需要登录", "Login required")
        authRevision += 1
        if let cleanup { Task { _ = try? await cleanup.call("mobile-push/device", method: "DELETE") } }
    }
    // Persist the address before changing Keychain. If interrupted between stores,
    // the address check on restore prevents adoption of a different server's token.
    private func commitSources(_ next: [RemoteSource], updateVault: () throws -> Void = {}) throws {
        let nextID = next.first { $0.id == selectedID }?.id ?? next.first?.id
        try local.save(next, key: "sources")
        do {
            if nextID != selectedID { try local.save(nextID, key: "selected-source") }
            try updateVault()
        } catch {
            try local.save(sources, key: "sources")
            if nextID != selectedID { try local.save(selectedID, key: "selected-source") }
            throw error
        }
        sources = next
        selectedID = nextID
    }
    func select(_ id: UUID) {
        do { try local.save(id, key: "selected-source"); selectedID = id }
        catch { self.error = error.localizedDescription }
    }
    func save(_ source: RemoteSource) throws {
        guard !demoMode else { throw CancellationError() }
        _ = try ServerEndpoint(source.address)
        var next = sources
        var source = source
        if let index = sources.firstIndex(where: { $0.id == source.id }) {
            let old = sources[index]
            guard old.cacheID == source.cacheID else { throw CancellationError() }
            // Canonically equivalent Unicode paths can have different URL bytes.
            let changed = !old.address.utf8.elementsEqual(source.address.utf8)
            if changed {
                source.cacheID = UUID()
                source.version = nil
                source.verifiedAt = nil
            }
            next[index] = source
            try commitSources(next) {
                if changed { try forget(old, cacheID: source.cacheID) }
            }
        } else {
            next.append(source)
            try commitSources(next)
            sourceStates[source.id] = AppLocalization.text("需要登录", "Login required")
        }
    }
    func move(from: IndexSet, to: Int) {
        var next = sources
        next.move(fromOffsets: from, toOffset: to)
        do { try commitSources(next) } catch { self.error = error.localizedDescription }
    }
    func remove(_ source: RemoteSource) throws {
        guard !demoMode, current(source) else { throw CancellationError() }
        try commitSources(sources.filter { $0.id != source.id }) { try forget(source) }
        sourceStates[source.id] = nil
    }
    func logout(_ source: RemoteSource) async throws -> LogoutResult {
        guard !demoMode, current(source) else { throw CancellationError() }
        let operation = UUID()
        loginOperations[source.id] = nil
        logoutOperations[source.id] = operation
        defer { if logoutOperations[source.id] == operation { logoutOperations[source.id] = nil } }
        var result = LogoutResult.localOnly
        if let credential = try boundCredential(for: source) {
            let remote = APIClient(endpoint: try ServerEndpoint(source.address), token: credential.token, session: session)
            result = await remote.requestLogout(kind: credential.kind)
        }
        guard logoutOperations[source.id] == operation, current(source) else { throw CancellationError() }
        try forget(source, cleanupPush: false)
        return result
    }
    func connect(_ source: RemoteSource, username: String, password: String, suppliedToken: String = "") async throws {
        guard !demoMode, current(source) else { throw CancellationError() }
        let operation = UUID()
        loginOperations[source.id] = operation
        defer { if loginOperations[source.id] == operation { loginOperations[source.id] = nil } }
        let (verified, health) = try await APIClient.signIn(endpoint: ServerEndpoint(source.address),
            username: username, password: password, suppliedToken: suppliedToken, session: session)
        guard loginOperations[source.id] == operation, current(source) else { throw CancellationError() }
        try Task.checkCancellation()
        guard verified.matches(source) else { throw APIError.invalidResponse }
        // A failed startup read leaves a placeholder cache ID. Only a verified
        // sign-in can reclaim the stored scope after checking its owner.
        let previous = try credentialStates[source.id] == .unreadable
            ? storedCredential(for: source) : boundCredential(for: source)
        let credential = verified.scoped(replacing: previous)
        guard let cacheID = credential.cacheID else { throw APIError.invalidResponse }
        let changed = cacheID != previous?.cacheID
        let cleanup = changed ? PushCenter.shared.cleanupClient(for: source, app: self) : nil
        try recordVerification(source, health) { try vault.save(credential, id: source.id) }
        setCacheScope(source, cacheID: cacheID, clearLocalData: changed)
        if let cleanup { Task { _ = try? await cleanup.call("mobile-push/device", method: "DELETE") } }
        // Only a committed sign-in supersedes an in-flight sign-out.
        logoutOperations[source.id] = nil
        discardClient(source.id)
        credentialStates[source.id] = .active
        capabilities[source.id] = ServerFeature.advertised(by: health)
        authRevision += 1
    }

    private func recordVerification(_ source: RemoteSource, _ health: JSONValue, updateVault: () throws -> Void = {}) throws {
        guard let index = sources.firstIndex(where: { $0.id == source.id }) else { throw CancellationError() }
        var next = sources
        next[index].version = health["version"].string
        next[index].verifiedAt = Date()
        try commitSources(next, updateVault: updateVault)
        sourceStates[source.id] = AppLocalization.text("可连接", "Connected")
    }

    func check(_ source: RemoteSource, verifyTasks: Bool = true) async throws {
        guard !demoMode else { return }
        let connection = try client(source)
        let checkID = UUID()
        healthChecks[source.id] = checkID
        defer { if healthChecks[source.id] == checkID { healthChecks[source.id] = nil } }
        do {
            let health = try await connection.health(fresh: true)
            if verifyTasks { _ = try await connection.tasks() }
            try Task.checkCancellation()
            guard healthChecks[source.id] == checkID else { throw CancellationError() }
            capabilities[source.id] = ServerFeature.advertised(by: health)
            do { try recordVerification(source, health) } catch { self.error = error.localizedDescription }
        } catch {
            guard healthChecks[source.id] == checkID, !Task.isCancelled else { throw CancellationError() }
            capabilities[source.id] = nil
            throw error
        }
    }
    private func refreshCapabilities(for source: RemoteSource) async {
        do { try await check(source, verifyTasks: false) }
        catch { _ = report(error, source: source) }
    }
    func refreshCapabilities() async {
        guard !demoMode else { return }
        await withTaskGroup(of: Void.self) { group in
            for source in sources where hasCredential(source) {
                group.addTask { [weak self] in await self?.refreshCapabilities(for: source) }
            }
        }
    }
    func report(_ error: Error, source: RemoteSource) -> String {
        if error is CancellationError || !current(source) { return "" }
        // An unknown write outcome says nothing about the current connection.
        if (error as? APIError) == .uncertain { return error.localizedDescription }
        if (error as? APIError) == .unauthenticated {
            discardClient(source.id)
            if credentialStates[source.id] == .active {
                credentialStates[source.id] = .expired
                authRevision += 1
            }
            sourceStates[source.id] = AppLocalization.text("需要登录", "Login required")
        }
        else { sourceStates[source.id] = AppLocalization.text("连接异常", "Connection error") }
        return error.localizedDescription
    }
    func beginWrite(source: RemoteSource, task: String) -> Bool { writes.insert("\(source.cachePrefix):\(task)").inserted }
    func endWrite(source: RemoteSource, task: String) { writes.remove("\(source.cachePrefix):\(task)") }
    func writeBusy(source: RemoteSource, task: String) -> Bool { writes.contains("\(source.cachePrefix):\(task)") }
}
