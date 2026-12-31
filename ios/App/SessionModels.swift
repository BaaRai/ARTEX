import Foundation
import Observation
#if SWIFT_PACKAGE
@testable import ARTEXCore
#endif

@MainActor @Observable final class SessionsModel {
    var sessions: [SessionDescriptor] = []
    var current = 0
    var query = ""
    var filter = ""
    var loading = false
    var initialized = false
    var hasMore = true
    var cursor = 0
    var error = ""
    var searchingAll = false
    private var revision = 0
    var filtered: [SessionDescriptor] { sessions.filter { $0.id != "main:\(current)" && (query.isEmpty || "\($0.id) \($0.title) \($0.role)".localizedCaseInsensitiveContains(query)) && (filter.isEmpty || (filter == "main" && $0.segment != nil) || (filter == "worker" && $0.id.hasPrefix("intent:")) || (filter == "running" && ["running", "claimed"].contains($0.status))) } }
    func load(_ app: AppStore, source: RemoteSource, task: String, reset: Bool = false) async {
        let first = !initialized || reset
        guard !Task.isCancelled, first || (!loading && hasMore) else { return }
        revision += 1
        let request = revision
        loading = true
        defer { if request == revision { loading = false } }
        do {
            let before = first ? 0 : cursor
            async let mainResponse: JSONValue? = first ? app.fetch(source, "exploration/main-sessions", query: ["task": task]) : nil
            let page = try await app.fetch(source, "exploration/intents", query: ["task": task, "page": "1", "before": String(before), "limit": "60"])
            let main = try await mainResponse
            try Task.checkCancellation()
            guard request == revision else { return }
            let nodes = page["items"].array
            let next = nodes.map { $0["id"].int }.filter { $0 > 0 }.min() ?? 0
            if page["has_more"].bool && (next == 0 || (before != 0 && next >= before)) { throw APIError.http(500, AppLocalization.text("会话分页游标未前进，请重试或更新服务器。", "Session pagination cursor hasn't advanced. Please retry or update the server.")) }
            if let main {
                current = main["current"].int
                sessions = main["sessions"].array.map { .main($0["seq"].int) }
                if !sessions.contains(where: { $0.id == "main:\(current)" }) { sessions.insert(.main(current), at: 0) }
                sessions.append(.init(id: "plan", title: "Planner", role: "Planner"))
            }
            let known = Set(sessions.map(\.id)); sessions += nodes.map(SessionDescriptor.worker).filter { !known.contains($0.id) }
            cursor = next; hasMore = page["has_more"].bool; error = ""; initialized = true
        } catch is CancellationError {} catch {
            if request == revision && !Task.isCancelled { self.error = app.report(error, source: source) }
        }
    }
    func searchAll(_ app: AppStore, source: RemoteSource, task: String) async {
        guard !query.isEmpty || !filter.isEmpty else { return }
        searchingAll = true; defer { searchingAll = false }
        while hasMore && !Task.isCancelled {
            if loading { do { try await Task.sleep(for: .milliseconds(100)) } catch { return }; continue }
            await load(app, source: source, task: task)
            if !error.isEmpty { break }
        }
    }
}

struct ChatDraft: Codable { var text: String; var uncertain: Bool }

// A sending view can outlive its navigation entry. Reopened views share edits
// and delivery state until the last view and in-flight send release this draft.
@MainActor @Observable final class ChatComposer {
    var text = "" { didSet { if text != oldValue { revision += 1 } } }
    var revision = 0
    var sending = false
    var uncertain = false
    private(set) var clearRevision = 0

    // Reset every view sharing this composer, keeping the send lock until the
    // request finishes. A late response no longer owns the draft.
    func clear() {
        clearRevision += 1
        text = ""
        uncertain = false
    }
}

@MainActor @Observable final class TranscriptModel {
    var items: [ActivityRecord] = []
    var details: [String: String] = [:]
    var loading = false
    var olderLoading = false
    var hasMore = false
    var earliest = 0
    var cursor = 0
    var busy = false
    var statusKnown = false
    private var composer = ChatComposer()
    var sending: Bool { composer.sending }
    var stopping = false
    var uncertain: Bool {
        get { composer.uncertain }
        set { composer.uncertain = newValue }
    }
    var draft: String {
        get { composer.text }
        set { composer.text = newValue }
    }
    var error = ""
    var connection = AppLocalization.text("正在连接", "Connecting")
    var delivery = ""
    var newMessages = 0
    var initialized = false
    var reduceMotion = false
    var liveText: [String: LiveText] = [:]
    var liveItems: [ActivityRecord] = []
    var displayItems: [ActivityRecord] { items.filter { $0.kind != "usage" } + liveItems }
    var detailErrors: [String: String] = [:]
    private var restoredDraft = false
    private var loadRevision = 0
    private func key(_ source: RemoteSource, _ task: String, _ session: SessionDescriptor) -> String { source.cachePrefix + ":chat:" + task + ":" + session.id }
    func saveDraft(_ app: AppStore, _ source: RemoteSource, _ task: String, _ session: SessionDescriptor) {
        guard restoredDraft, app.hasCredential(source) else { return }
        let storage = key(source, task, session) + ":draft"
        if draft.isEmpty && !uncertain { app.local.remove(storage); return }
        do { try app.local.save(ChatDraft(text: draft, uncertain: uncertain), key: storage) } catch { self.error = AppLocalization.text("草稿未能保存：\(error.localizedDescription)", "Draft failed to save: \(error.localizedDescription)") }
    }
    func load(_ app: AppStore, source: RemoteSource, task: String, session: SessionDescriptor, older: Bool = false) async -> Bool {
        SessionDiagnostics.record("load enter older=\(older) loading=\(loading) cancelled=\(Task.isCancelled)")
        guard !Task.isCancelled else { return false }
        if older { guard !olderLoading, !loading, hasMore else { return false }; olderLoading = true }
        else { loadRevision += 1; loading = true; olderLoading = false }
        let revision = loadRevision
        defer {
            if revision == loadRevision { if older { olderLoading = false } else { loading = false } }
            SessionDiagnostics.record("load leave initialized=\(initialized) cancelled=\(Task.isCancelled)")
        }
        let storage = key(source, task, session)
        if !restoredDraft {
            if let shared = app.chatComposers.object(forKey: storage as NSString) {
                composer = shared
            } else {
                if let saved = app.local.load(ChatDraft.self, key: storage + ":draft") {
                    draft = saved.text
                    uncertain = saved.uncertain
                }
                app.chatComposers.setObject(composer, forKey: storage as NSString)
            }
            restoredDraft = true
        }
        if !initialized, let cached = app.local.load(Snapshot<[ActivityRecord]>.self, key: storage) { items = cached.value; connection = AppLocalization.text("本机缓存 · \(cached.savedAt.formatted(date: .abbreviated, time: .shortened))", "Local cache · \(cached.savedAt.formatted(date: .abbreviated, time: .shortened))") }
        if items.isEmpty { connection = AppLocalization.text("正在加载历史", "Loading history") }
        do {
            let result = try await app.fetch(source, "exploration/activity/history", query: ["task": task, "session": session.id, "before": String(older ? earliest : 0), "limit": "60"])
            SessionDiagnostics.record("history returned count=\(result["items"].array.count) cancelled=\(Task.isCancelled)")
            try Task.checkCancellation()
            guard revision == loadRevision else { return false }
            let incoming = try result["items"].array.map(ActivityRecord.init)
            items = initialized ? ActivityRecord.merge(items, incoming) : incoming
            if older || !initialized { earliest = result["earliest_cursor"].int; hasMore = result["has_more"].bool }
            if !initialized { cursor = result["snapshot_cursor"].int }
            initialized = true; error = ""
            connection = session.inherited ? AppLocalization.text("历史记录 · 继承只读", "History record · Inherits read-only") : AppLocalization.text("历史记录已加载", "History record loaded")
            if !app.demoMode { try? app.local.save(Snapshot(value: Array(items.suffix(200)), savedAt: Date()), key: storage) }
            return true
        } catch is CancellationError { SessionDiagnostics.record("history cancelled") } catch {
            guard revision == loadRevision else { return false }
            SessionDiagnostics.record("history failed"); connection = AppLocalization.text("加载失败，可重试", "Load failed, retry"); self.error = app.report(error, source: source)
        }
        return false
    }
    func run(_ app: AppStore, source: RemoteSource, task: String, session: SessionDescriptor) async {
        SessionDiagnostics.record("run enter")
        let revision = loadRevision + 1
        let loaded = await load(app, source: source, task: task, session: session)
        // A send may replace the refresh, but the foreground task still owns
        // live updates. Replay from the established cursor in that case.
        guard !Task.isCancelled, app.hasCredential(source),
              loaded || (initialized && revision != loadRevision) else { return }
        if app.demoMode {
            busy = false; statusKnown = true; connection = AppLocalization.text("演示模式", "Demo mode")
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--demo-stream") {
                await withTaskGroup(of: Void.self) { group in
                    group.addTask { await self.animateText() }
                    await demoStream(session: session)
                    try? await Task.sleep(for: .seconds(2)); group.cancelAll()
                }
            }
            #endif
            return
        }
        if session.inherited { return }
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await self.animateText() }
            if !session.inherited { group.addTask { await self.stream(app, source: source, task: task, session: session) } }
            if session.writable { group.addTask { await self.pollStatus(app, source: source, task: task) } }
            await group.waitForAll()
        }
    }
    private func stream(_ app: AppStore, source: RemoteSource, task: String, session: SessionDescriptor) async {
        var delay: Double = 2
        while !Task.isCancelled {
            let before = receivedFrames
            do {
                liveItems = []; liveText = [:]
                connection = AppLocalization.text("实时连接中", "Real-time connection in progress")
                try await app.client(source).stream(task: task, since: cursor, sessionID: session.id, connected: { [weak self] in await self?.markConnected() }) { [weak self] record in await self?.receive(record, session: session) }
                if !Task.isCancelled { connection = AppLocalization.text("连接断开，正在补齐记录", "Connection lost, restoring records") }
            } catch is CancellationError { break } catch {
                if Task.isCancelled { break }
                connection = AppLocalization.text("连接中断，正在重连", "Connection interrupted, reconnecting")
                if (error as? APIError) == .unauthenticated { self.error = app.report(error, source: source); return }
            }
            if receivedFrames != before { delay = 2 }
            do { try await Task.sleep(for: .seconds(delay)) } catch { break }
            delay = min(delay * 2, 30)
        }
    }
    @ObservationIgnored private var receivedFrames = 0
    private func receive(_ record: ActivityRecord, session: SessionDescriptor) {
        receivedFrames += 1
        cursor = max(cursor, record.seq)
        connection = AppLocalization.text("实时已连接", "Real-time connected")
        guard record.sessionKey == session.id, !record.raw["inherited"].bool else { return }
        let existingLive = liveItems.contains { $0.liveID == record.liveID }
        if record.kind == "live_end" { liveItems.removeAll { $0.liveID == record.liveID }; liveText[record.liveID] = nil; return }
        if record.transient || (!record.liveID.isEmpty && liveText[record.liveID] != nil) {
            var reveal = liveText[record.liveID] ?? LiveText()
            reveal.update(record.detail.isEmpty ? record.summary : record.detail, immediate: reduceMotion)
            liveText[record.liveID] = reveal
        }
        if record.transient {
            if let i = liveItems.firstIndex(where: { $0.liveID == record.liveID }) { liveItems[i] = record }
            else { liveItems.append(record); newMessages += 1 }
        } else {
            liveItems.removeAll { $0.liveID == record.liveID }
            let exists = items.contains { $0.id == record.id }
            items = ActivityRecord.merge(items, [record])
            if !exists && !existingLive && record.kind != "usage" { newMessages += 1 }
        }
    }
    private func animateText() async {
        while !Task.isCancelled {
            for key in Array(liveText.keys) {
                if liveText[key]?.complete == false { liveText[key]?.advance() }
                if liveText[key]?.complete == true && !liveItems.contains(where: { $0.liveID == key }) { liveText[key] = nil }
            }
            do { try await Task.sleep(for: .milliseconds(30)) } catch { return }
        }
    }
    #if DEBUG
    private func demoStream(session: SessionDescriptor) async {
        let text = AppLocalization.text("正在逐步检查订单接口的权限边界。这里的文字随着服务器返回的片段连续显示，停在最新位置时会自动跟随；向上查看历史时不会打断阅读。\n\n接下来会整理已有证据，并把新的线索补充到当前任务。", "Progressively verifying the permission boundaries of the order interface. The text displays sequentially as server fragments arrive, automatically following the latest position; reading history upward does not interrupt the flow.\n\nNext, existing evidence will be consolidated and new clues will be added to the current task.")
        try? await Task.sleep(for: .seconds(2))
        for n in stride(from: 4, through: text.count + 3, by: 4) {
            if Task.isCancelled { return }
            let raw: JSONValue = .object(["seq": .integer(0), "live_id": .string("demo-live"), "transient": .bool(true), "kind": .string("text"), "worker": .string(session.segment == nil ? "work#1" : "mainagent"), "main_seg": .integer(Int64(session.segment ?? 0)), "intent_id": .string(String(session.id.split(separator: ":").last ?? "")), "detail": .string(String(text.prefix(n)))])
            if let record = try? ActivityRecord(raw) { receive(record, session: session) }
            try? await Task.sleep(for: .milliseconds(170))
        }
        let final: JSONValue = .object(["seq": .integer(104), "live_id": .string("demo-live"), "kind": .string("result"), "worker": .string(session.segment == nil ? "work#1" : "mainagent"), "main_seg": .integer(Int64(session.segment ?? 0)), "intent_id": .string(String(session.id.split(separator: ":").last ?? "")), "detail": .string(text)])
        if let record = try? ActivityRecord(final) { receive(record, session: session) }
    }
    #endif
    private func markConnected() { connection = AppLocalization.text("实时已连接", "Real-time connected") }
    func pollStatus(_ app: AppStore, source: RemoteSource, task: String) async {
        while !Task.isCancelled {
            do { let result = try await app.fetch(source, "tasks/\(task)/chat/status"); try Task.checkCancellation(); busy = result["running"].bool; statusKnown = true; if !busy { stopping = false } }
            catch is CancellationError { break } catch { statusKnown = false; self.error = app.report(error, source: source); if (error as? APIError) == .unauthenticated { return } }
            do { try await Task.sleep(for: .seconds(busy ? 3 : 10)) } catch { break }
        }
    }
    func send(_ app: AppStore, source: RemoteSource, task: String, session: SessionDescriptor) async {
        guard let segment = session.segment, session.writable, !sending, !busy, statusKnown, !uncertain, !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        let text = draft, revision = composer.revision, clearRevision = composer.clearRevision
        composer.sending = true
        delivery = AppLocalization.text("发送中", "Sending")
        error = ""
        defer {
            composer.sending = false
            if composer.clearRevision != clearRevision { delivery = "" }
        }
        do {
            let result = try await app.fetch(source, "chat", method: "POST", query: ["task": task], body: .object(["message": .string(text), "seg": .integer(Int64(segment))]))
            guard composer.clearRevision == clearRevision else { return }
            if composer.revision == revision { draft = "" }
            saveDraft(app, source, task, session)
            delivery = result["status"].string == "accepted" ? AppLocalization.text("已接收，主 Agent 处理中", "Received, main Agent processing") : AppLocalization.text("已收到服务器回复", "Server response received")
            busy = result["status"].string == "accepted"
            _ = await load(app, source: source, task: task, session: session)
        } catch {
            guard composer.clearRevision == clearRevision else { return }
            self.error = app.report(error, source: source)
            uncertain = (error as? APIError) == .uncertain
            saveDraft(app, source, task, session)
            delivery = uncertain ? AppLocalization.text("结果待确认，草稿已保留", "Result pending confirmation, draft preserved") : AppLocalization.text("未发送，草稿已保留", "Not sent, draft preserved")
            if let status = try? await app.fetch(source, "tasks/\(task)/chat/status") { busy = status["running"].bool; statusKnown = true }
            _ = await load(app, source: source, task: task, session: session)
            self.error = error.localizedDescription
        }
    }
    func stop(_ app: AppStore, source: RemoteSource, task: String) async {
        guard !stopping else { return }; stopping = true
        do { let response = try await app.fetch(source, "tasks/\(task)/chat/stop", method: "POST", body: .object([:])); delivery = response["status"].string == "idle" ? AppLocalization.text("当前没有正在生成的回复", "No response is currently being generated") : AppLocalization.text("正在停止当前回复，Task 状态不变", "Stopping current response, Task status remains unchanged"); if response["status"].string == "idle" { busy = false; stopping = false } }
        catch { stopping = false; self.error = app.report(error, source: source) }
    }
    func detail(_ record: ActivityRecord, app: AppStore, source: RemoteSource, task: String) async {
        guard details[record.id] == nil else { return }
        detailErrors[record.id] = nil
        if !record.detail.isEmpty { details[record.id] = record.detail; return }
        do { let taskID = record.raw["source_task_id"].string.isEmpty ? task : record.raw["source_task_id"].string; let r = try await app.fetch(source, "exploration/activity/\(record.seq)", query: ["task": taskID]); details[record.id] = r["detail"].string.isEmpty ? record.summary : r["detail"].string; detailErrors[record.id] = nil }
        catch { detailErrors[record.id] = app.report(error, source: source) }
    }
}
