import Foundation
import Observation
#if SWIFT_PACKAGE
@testable import ARTEXCore
#endif

struct TaskActionFeedback {
    var message = ""
    var cleanupPending = false

    mutating func failed(_ error: Error, message: String) {
        self.message = message
        // The control endpoint currently reports incomplete cleanup in its 409 text.
        guard case APIError.http(409, let reason) = error else { return }
        if reason.contains("retry pause to finish process cleanup") || reason.contains("retry pause before resuming") {
            cleanupPending = true
        } else if reason == "task is already paused" {
            cleanupPending = false
        }
    }

    func canPause(_ task: TaskRecord) -> Bool {
        task.canPause || (cleanupPending && (task.status == "paused" || task.terminal))
    }
}

@MainActor @Observable final class CreateTaskModel {
    var draft = TaskDraft()
    private(set) var busy = false
    private(set) var submissionError = ""
    var canSubmit: Bool { draft.valid && !busy && draft.pendingCreation != true && created == nil }
    private(set) var error = ""
    private(set) var created: TaskRecord?

    func save(in app: AppStore, source: RemoteSource, key: String) -> Bool {
        do {
            guard app.hasCredential(source) else { throw APIError.unauthenticated }
            try app.local.save(draft, key: key)
            error = ""
            return true
        } catch {
            self.error = AppLocalization.text("草稿未能保存：\(error.localizedDescription)", "Could not save draft: \(error.localizedDescription)")
            return false
        }
    }

    func begin(in app: AppStore, source: RemoteSource, key: String) -> TaskDraft? {
        guard canSubmit else { return nil }
        let submitted = draft
        // Persist before sending so an interrupted app cannot silently resubmit.
        draft.pendingCreation = true
        guard save(in: app, source: source, key: key) else {
            draft.pendingCreation = nil
            return nil
        }
        busy = true
        submissionError = ""
        return submitted
    }

    func allowRetry(in app: AppStore, source: RemoteSource, key: String) {
        guard !busy, draft.pendingCreation == true else { return }
        draft.pendingCreation = nil
        if save(in: app, source: source, key: key) { submissionError = "" }
        else { draft.pendingCreation = true }
    }

    func create(_ submitted: TaskDraft, in app: AppStore, source: RemoteSource, key: String) async -> Bool {
        defer { busy = false }
        do {
            let response = try await app.fetch(source, "tasks", method: "POST", body: submitted.payload)
            guard let task = try? TaskRecord(response) else { throw APIError.uncertain }
            created = task
            draft.pendingCreation = nil
            if draft != submitted { return save(in: app, source: source, key: key) }
            app.local.remove(key)
            return true
        } catch is CancellationError {
            return false
        } catch {
            if (error as? APIError) != .uncertain {
                draft.pendingCreation = nil
                _ = save(in: app, source: source, key: key)
                submissionError = app.report(error, source: source)
            }
            return false
        }
    }
}

@MainActor @Observable final class TaskListModel {
    var items: [TaskRecord] = []
    var query = ""
    var status = ""
    var loading = false
    var error = ""
    var cachedAt: Date?
    var loaded = false
    var filtered: [TaskRecord] { items.filter { (status.isEmpty || $0.status == status) && (query.isEmpty || "\($0.id) \($0.name) \($0.description)".localizedCaseInsensitiveContains(query)) }.sorted { a, b in if a.pinned != b.pinned { return a.pinned }; return a.updated > b.updated } }
    func load(_ app: AppStore, _ source: RemoteSource) async {
        guard !loading else { return }; loading = true; defer { loading = false }
        let key = source.cachePrefix + ":tasks"
        if !loaded, let cache = app.local.load(Snapshot<[TaskRecord]>.self, key: key) { items = cache.value; cachedAt = cache.savedAt }
        do {
            let response = try await app.fetch(source, "tasks")
            try Task.checkCancellation()
            items = try TaskRecord.list(from: response)
            loaded = true
            error = ""
            cachedAt = nil
            if !app.demoMode { try app.local.save(Snapshot(value: items, savedAt: Date()), key: key) }
        } catch is CancellationError {} catch { self.error = app.report(error, source: source) }
    }
}

@MainActor @Observable final class ArchiveListModel {
    var items: [ArchiveRecord] = []
    var query = ""
    var state = ""
    var page = 0
    var total = 0
    var loading = false
    var error = ""
    var cachedAt: Date?
    private var generation = 0
    private var loadedIdentity = ""
    var identity: String { query + "|" + state }

    func poll(_ app: AppStore, source: RemoteSource) async {
        guard !loading, !Task.isCancelled else { return }
        if page <= 1 { await load(app, source: source, reset: true) }
        else { await refreshProgress(app, source: source) }
    }

    func refreshProgress(_ app: AppStore, source: RemoteSource) async {
        guard !loading, !Task.isCancelled, items.contains(where: \.busy) else { return }
        loading = true
        let revision = generation, filter = identity
        defer { if revision == generation { loading = false } }
        var reload = false
        var failure = ""
        for record in items where record.busy {
            do {
                let latest = try ArchiveRecord(await app.fetch(source, "task-archives/\(record.id)"))
                guard !Task.isCancelled, revision == generation, filter == identity else { return }
                if let index = items.firstIndex(where: { $0.id == latest.id }) { items[index] = latest }
                if !state.isEmpty && latest.state != state { reload = true }
            } catch {
                guard !Task.isCancelled, revision == generation, filter == identity, !(error is CancellationError) else { return }
                if case APIError.http(404, _) = error {
                    // A completed restore consumes the archive and shifts page boundaries.
                    reload = true
                } else {
                    failure = app.report(error, source: source)
                    if !app.hasCredential(source) { break }
                }
            }
        }
        if reload && app.hasCredential(source) {
            await load(app, source: source, reset: true, preservePages: true)
        } else {
            error = failure
        }
    }

    func load(_ app: AppStore, source: RemoteSource, reset: Bool, preservePages: Bool = false) async {
        guard !Task.isCancelled, reset || !loading else { return }
        let reset = reset || loadedIdentity != identity
        if reset { generation += 1 }
        let revision = generation
        let identity = self.identity
        let key = source.cachePrefix + ":archives:" + identity
        let lastPage = reset ? (preservePages && loadedIdentity == identity ? max(page, 1) : 1) : page + 1
        loading = true
        defer { if generation == revision { loading = false } }
        if loadedIdentity != identity || page == 0 {
            items = []; page = 0; total = 0; cachedAt = nil; loadedIdentity = identity
            if let cache = app.local.load(Snapshot<[ArchiveRecord]>.self, key: key) { items = cache.value; cachedAt = cache.savedAt }
        }
        do {
            var incoming: [ArchiveRecord] = []
            var count = 0
            var fetchedPage = 1
            for index in (reset ? 1 : lastPage)...lastPage {
                let result = try await app.fetch(source, "task-archives", query: ["page": String(index), "size": "30", "q": query, "state": state])
                try Task.checkCancellation()
                guard generation == revision, self.identity == identity else { return }
                guard case .object(let envelope) = result, let rows = envelope["items"],
                      case .integer(let total) = result["total"], total >= 0 else { throw APIError.invalidResponse }
                if rows != .null {
                    guard case .array(let entries) = rows else { throw APIError.invalidResponse }
                    incoming += try entries.map(ArchiveRecord.init)
                }
                count = Int(total); fetchedPage = index
                if index * 30 >= count { break }
            }
            if reset { items = incoming } else { let ids = Set(items.map(\.id)); items += incoming.filter { !ids.contains($0.id) } }
            total = count; page = fetchedPage; cachedAt = nil; error = ""
            if !app.demoMode { try app.local.save(Snapshot(value: items, savedAt: Date()), key: key) }
        } catch is CancellationError {} catch { if generation == revision, self.identity == identity { self.error = app.report(error, source: source) } }
    }
}

// A POST can outlive its view. All views of the same task must see its
// outcome, including a detail page opened before the response arrives.
@MainActor @Observable final class ArchiveSubmission {
    private let local: LocalStore
    private let taskKey: String
    private var archiveKey: String?
    var latest: ArchiveRecord?
    private(set) var uncertainAction = ""
    private(set) var sending = false
    private(set) var revision = 0
    var refreshRevision = 0

    init(local: LocalStore, taskKey: String) {
        self.local = local
        self.taskKey = taskKey
        if local.load(Bool.self, key: taskKey) == true { uncertainAction = "archive" }
    }

    func attach(_ source: RemoteSource, archive: String) {
        let key = source.cachePrefix + ":archive-pending:" + archive
        guard key != archiveKey, !sending, uncertainAction.isEmpty else { return }
        archiveKey = key
        uncertainAction = local.load(String.self, key: key) ?? ""
    }

    func reset() {
        revision += 1
        archiveKey = nil
        uncertainAction = ""
    }

    func allowRetry() {
        guard !sending, !uncertainAction.isEmpty else { return }
        local.remove(taskKey)
        if let archiveKey { local.remove(archiveKey) }
        reset()
    }

    func submit(_ app: AppStore, source: RemoteSource, task: String,
                archive: String? = nil, restore: Bool = false) async throws -> ArchiveRecord {
        guard !sending, uncertainAction.isEmpty, app.hasCredential(source),
              app.beginWrite(source: source, task: task) else { throw CancellationError() }
        defer { app.endWrite(source: source, task: task) }
        let path: String
        let marker: String
        // Save before the POST. An interrupted app must also require confirmation.
        if restore {
            guard let archive, let archiveKey else { throw CancellationError() }
            path = "task-archives/\(archive)/restore"
            marker = archiveKey
            try local.save("restore", key: marker)
        } else {
            // The task page and archive retry button submit the same operation.
            path = "tasks/\(task)/archive"
            marker = taskKey
            try local.save(true, key: marker)
        }
        sending = true
        revision += 1
        let started = revision
        defer { sending = false; revision += 1 }
        do {
            let result = try await app.fetch(source, path, method: "POST", body: .object([:]))
            guard revision == started else { throw CancellationError() }
            guard let job = try? ArchiveRecord(result), job.taskID == task,
                  archive == nil || job.id == archive,
                  job.state == (restore ? "restore_queued" : "archive_queued") else {
                throw APIError.uncertain
            }
            local.remove(marker)
            latest = job
            return job
        } catch {
            guard revision == started else { throw CancellationError() }
            if (error as? APIError) == .uncertain || error is CancellationError {
                uncertainAction = restore ? "restore" : "archive"
                throw APIError.uncertain
            }
            local.remove(marker)
            throw error
        }
    }
}

@MainActor @Observable final class ArchiveDetailModel {
    private let initial: ArchiveRecord
    var record: ArchiveRecord {
        guard let latest = submission?.latest, latest.id == initial.id else { return initial }
        return latest
    }
    var restoredTask: TaskRecord?
    var missing = false
    var error = ""
    private var submission: ArchiveSubmission?
    var uncertainAction: String { submission?.uncertainAction ?? "" }
    var sending: Bool { submission?.sending == true }
    init(_ archive: ArchiveRecord) { initial = archive }

    private func bind(_ app: AppStore, _ source: RemoteSource) -> ArchiveSubmission {
        let shared = app.archiveSubmission(source, task: record.taskID)
        shared.attach(source, archive: record.id)
        submission = shared
        return shared
    }

    func allowRetry() { submission?.allowRetry() }

    func refresh(_ app: AppStore, source: RemoteSource) async {
        guard restoredTask == nil, !Task.isCancelled else { return }
        let shared = bind(app, source)
        let writeRevision = shared.revision
        shared.refreshRevision += 1
        let revision = shared.refreshRevision
        func current() -> Bool {
            submission === shared && revision == shared.refreshRevision &&
                shared.revision == writeRevision && !shared.sending && !Task.isCancelled
        }
        do {
            let latest = try ArchiveRecord(await app.fetch(source, "task-archives/\(record.id)")); try Task.checkCancellation()
            guard current() else { return }
            guard latest.id == record.id, latest.taskID == record.taskID else { throw APIError.invalidResponse }
            shared.latest = latest
            missing = false
            error = ""
            if (uncertainAction == "restore" && ["restore_queued", "restoring"].contains(record.state)) ||
                (uncertainAction == "archive" && ["archive_queued", "archiving", "ready"].contains(record.state)) {
                allowRetry()
            }
        } catch {
            guard current(), !(error is CancellationError) else { return }
            guard case APIError.http(404, _) = error else {
                self.error = app.report(error, source: source)
                return
            }
            do {
                let task = try TaskRecord(await app.fetch(source, "tasks/\(record.taskID)"))
                guard current() else { return }
                guard task.id == record.taskID else { throw APIError.invalidResponse }
                restoredTask = task
                missing = false
                self.error = ""
                allowRetry()
            } catch {
                guard current(), !(error is CancellationError) else { return }
                if case APIError.http(404, _) = error {
                    missing = true
                    self.error = AppLocalization.text("暂时找不到归档或任务，请稍后重试。", "Archive and task unavailable. Try again shortly.")
                } else {
                    self.error = app.report(error, source: source)
                }
            }
        }
    }
    func submit(_ app: AppStore, source: RemoteSource, restore: Bool) async {
        let shared = bind(app, source)
        guard !sending, uncertainAction.isEmpty, !record.busy, !missing, restoredTask == nil,
              restore ? record.canRestore : record.canRetryArchive else { return }
        error = ""
        do {
            _ = try await shared.submit(app, source: source, task: record.taskID, archive: record.id, restore: restore)
        } catch is CancellationError {
        } catch let failure as APIError {
            error = app.report(failure, source: source)
        } catch { self.error = error.localizedDescription }
    }
}

extension FindingRecord {
    @MainActor func refreshed(in app: AppStore, source: RemoteSource) async throws -> FindingRecord {
        guard let id = detailID else { return self }
        let params = contextTaskID.map { ["context_task": $0] } ?? [:]
        let raw = try await app.fetch(source, "exploration/findings/\(id)", query: params)
        try Task.checkCancellation()
        var detail = try FindingRecord(raw)
        guard detail.id == id else { throw APIError.invalidResponse }
        detail.contextTaskID = contextTaskID
        return detail
    }
}

@MainActor @Observable final class FindingsModel {
    var items: [FindingRecord] = []
    var query = ""
    var severity = ""
    var status = ""
    var taskFilter = ""
    var sort = "time"
    var page = 0
    var total = 0
    var loading = false
    var error = ""
    var generation = 0
    var cachedAt: Date?
    private var loadedKey = ""
    private var updated: Date?
    private var taskRows: [FindingRecord] = []
    private(set) var retryReset = true
    var identity: String { [query, severity, status, taskFilter, sort].joined(separator: "|") }
    func load(_ app: AppStore, source: RemoteSource, taskID: String?, reset: Bool, force: Bool = true) async {
        guard !Task.isCancelled else { return }
        let filter = identity
        let key = source.cachePrefix + ":findings:" + (taskID ?? "") + ":" + filter
        let loadKey = key + ":\(app.authRevision)"
        if reset, !force, loadedKey == loadKey, error.isEmpty, page > 0,
           page > 1 || (updated.map { Date().timeIntervalSince($0) < 15 } ?? false) { return }
        if !reset && loading { return }
        let reset = reset || loadedKey != loadKey
        if reset { generation += 1 }
        if loadedKey != loadKey {
            loadedKey = loadKey
            page = 0; items = []; taskRows = []; total = 0; cachedAt = nil; updated = nil
        }
        let revision = generation
        loading = true
        defer { if revision == generation { loading = false } }
        let next = reset ? 1 : page + 1
        do {
            if let taskID {
                // The task endpoint returns one array including read-only inherited rows.
                if reset {
                    let response = try await app.fetch(source, "exploration/findings", query: ["task": taskID])
                    try Task.checkCancellation()
                    guard revision == generation, identity == filter else { return }
                    taskRows = try FindingRecord.taskRows(response, task: taskID, query: query, severity: severity, status: status, sort: sort)
                }
                items = Array(taskRows.prefix(next * 40))
                total = taskRows.count
            } else {
                if reset, items.isEmpty, let cached = app.local.load(Snapshot<[FindingRecord]>.self, key: key) {
                    items = cached.value; cachedAt = cached.savedAt
                }
                let params = ["page": String(next), "limit": "40", "q": query, "severity": severity,
                              "status": status, "task_id": taskFilter, "sort": sort]
                let response = try await app.fetch(source, "exploration/findings", query: params)
                try Task.checkCancellation()
                guard revision == generation, identity == filter else { return }
                guard case .array(let rows) = response["items"] else { throw APIError.invalidResponse }
                let incoming = try rows.map(FindingRecord.init)
                if reset { items = incoming }
                else { let existing = Set(items.map(\.id)); items += incoming.filter { !existing.contains($0.id) } }
                total = response["total"].int
                if reset && !app.demoMode { try app.local.save(Snapshot(value: items, savedAt: Date()), key: key) }
            }
            page = next; error = ""; cachedAt = nil; updated = Date()
        } catch is CancellationError {} catch {
            guard revision == generation, identity == filter else { return }
            retryReset = reset
            self.error = app.report(error, source: source)
        }
    }
}

@MainActor @Observable final class InterceptDashboardModel {
    var hours = "24"
    var response: JSONValue = .null
    var tasks: [InterceptTask] = []
    var totalTasks = 0
    var page = 0
    var loading = false
    var error = ""
    private var revision = 0
    func load(_ app: AppStore, source: RemoteSource, taskID: String?, more: Bool = false) async {
        guard app.supports(.intercepts, source), !Task.isCancelled, !more || !loading else { return }
        revision += 1; let request = revision; loading = true
        defer { if revision == request { loading = false } }
        do {
            var snapshot = response
            if !more { snapshot = try await app.fetch(source, "mobile/intercepts/dashboard", query: ["hours": hours, "task_id": taskID ?? ""]) }
            let next = more ? page + 1 : 1
            var result: JSONValue = .null
            if taskID == nil { result = try await app.fetch(source, "mobile/intercepts/tasks", query: ["hours": hours, "as_of": snapshot["as_of"].string, "page": String(next)]) }
            try Task.checkCancellation(); guard request == revision else { return }
            let incoming = try result["items"].array.map(InterceptTask.init)
            let existing = Set(tasks.map(\.id)); tasks = more ? tasks + incoming.filter { !existing.contains($0.id) } : incoming
            response = snapshot; totalTasks = result["total"].int; page = next; error = ""
        } catch is CancellationError {} catch { if request == revision { if case .http(404, _) = error as? APIError { self.error = AppLocalization.text("此远程源尚未支持拦截看板，请先更新服务器。", "This remote source does not yet support the interception dashboard. Please update the server first.") } else { self.error = app.report(error, source: source) } } }
    }
    func clear() { revision += 1; response = .null; tasks = []; totalTasks = 0; page = 0; loading = false; error = "" }
}
