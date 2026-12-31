import SwiftUI

struct SessionDetailView: View {
    let source: RemoteSource
    let taskID: String
    let taskName: String
    let session: SessionDescriptor
    let currentMain: Int?
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = TranscriptModel()
    @State private var firstScroll = true
    @State private var followLatest = true
    @State private var nearBottom = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var openingHint = false
    @State private var retry = 0
    @State private var visible = false
    @State private var mainSession: SessionDescriptor?
    @FocusState private var composerFocused: Bool
    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(alignment: .top) { Text(session.title).compact(19, weight: .semibold).lineLimit(3); Spacer(); Text(session.writable ? AppLocalization.text("可对话", "Chat enabled") : AppLocalization.text("只读", "Read-only")).compact(11).foregroundStyle(session.writable ? .green : .secondary).fixedSize() }
                        if session.title.count > 70 { DisclosureGroup(AppLocalization.text("完整会话目标", "Full session goal")) { Text(session.title).compact(13).textSelection(.enabled) }.compact(11) }
                        Text("\(source.name) · #\(taskID) · \(taskName)").compact(11).foregroundStyle(.secondary).lineLimit(2)
                        HStack(spacing: 5) { Circle().fill(model.initialized ? Color.green : Color.secondary).frame(width: 4, height: 4); Text(model.connection) }.compact(11).foregroundStyle(.tertiary)
                    }.padding(.bottom, 3)
                    if !model.error.isEmpty { InlineError(message: model.error) { retry += 1 } }
                    if model.hasMore { Button { followLatest = false; let anchor = model.items.first?.id; Task { _ = await model.load(app, source: source, task: taskID, session: session, older: true); if let anchor { proxy.scrollTo(anchor, anchor: .top) } } } label: { HStack { Spacer(); if model.olderLoading { ProgressView() } else { Text(AppLocalization.text("加载更早记录", "Load earlier records")) }; Spacer() }.frame(minHeight: 44) }.disabled(model.olderLoading) }
                    if model.loading && model.items.isEmpty { ProgressView(AppLocalization.text("加载会话…", "Loading session…")).frame(maxWidth: .infinity).accessibilityIdentifier("session-loading") }
                    ForEach(model.displayItems) { record in ActivityView(record: record, model: model, source: source, taskID: taskID).id(record.id).accessibilityElement(children: .contain).accessibilityIdentifier("activity-record-\(record.seq)") }
                    if model.items.isEmpty && model.initialized { ContentUnavailableView(AppLocalization.text("暂无会话记录", "No session records available"), systemImage: "bubble.left") }
                    Color.clear.frame(height: 1).id("latest")
                }.padding(16)
            }
            .scrollDismissesKeyboard(.interactively)
            .onScrollGeometryChange(for: Bool.self) { g in g.contentSize.height - g.visibleRect.maxY < 90 } action: { _, value in nearBottom = value }
            .onScrollPhaseChange { old, new in
                if new == .interacting { followLatest = false }
                if new == .idle && (old == .interacting || old == .decelerating) { followLatest = nearBottom; if nearBottom { model.newMessages = 0 } }
            }
            .onScrollGeometryChange(for: CGFloat.self) { $0.contentSize.height } action: { _, _ in
                if followLatest && model.initialized { proxy.scrollTo("latest", anchor: .bottom); model.newMessages = 0 }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 7) {
                    if !followLatest && model.newMessages > 0 { Button(AppLocalization.text("\(model.newMessages) 条新活动 · 回到最新", "\(model.newMessages) new activities · Return to latest")) { followLatest = true; proxy.scrollTo("latest", anchor: .bottom); model.newMessages = 0 }.compact(12).frame(minHeight: 44).buttonStyle(.glass) }
                    if session.writable { composer }
                    else {
                        Button(AppLocalization.text("给主对话发 Hint", "Send Hint to main conversation"), systemImage: "bubble.left.and.text.bubble.right") { Task { await openHint() } }
                            .buttonStyle(.glass).disabled(openingHint).frame(minHeight: 44).padding(.bottom, 8)
                    }
                }.padding(.horizontal, 12).padding(.bottom, 6)
            }
            .onChange(of: model.initialized) { _, ready in if ready && firstScroll { firstScroll = false; proxy.scrollTo("latest", anchor: .bottom) } }
            .onChange(of: model.sending) { old, sending in if old && !sending && model.draft.isEmpty { followLatest = true; proxy.scrollTo("latest", anchor: .bottom); model.newMessages = 0 } }
        }
        .background(Color(.systemGroupedBackground)).navigationTitle("Session").navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
        .navigationDestination(item: $mainSession) { SessionDetailView(source: source, taskID: taskID, taskName: taskName, session: $0, currentMain: currentMain) }
        .onAppear { visible = true; model.reduceMotion = reduceMotion; SessionDiagnostics.record("view appear") }
        .onChange(of: reduceMotion) { _, value in model.reduceMotion = value }.onDisappear { visible = false; SessionDiagnostics.record("view disappear"); model.saveDraft(app, source, taskID, session) }
        .onChange(of: model.draft) { _, _ in model.saveDraft(app, source, taskID, session) }
        .task(id: "\(visible)-\(scene)-\(retry)-\(app.authRevision)") { SessionDiagnostics.record("view task scene=\(scene) cancelled=\(Task.isCancelled)"); guard visible, scene == .active, app.hasCredential(source) else { return }; await model.run(app, source: source, task: taskID, session: session) }
    }
    private func openHint() async {
        guard !openingHint else { return }
        openingHint = true
        defer { openingHint = false }
        do {
            let segment: Int
            if let currentMain { segment = currentMain }
            else {
                let response = try await app.fetch(source, "exploration/main-sessions", query: ["task": taskID])
                guard let current = Int(response["current"].string), current >= 0 else { throw APIError.invalidResponse }
                segment = current
            }
            guard visible, app.hasCredential(source) else { return }
            let target = SessionDescriptor.main(segment)
            let storage = source.cachePrefix + ":chat:" + taskID + ":" + target.id
            let key = storage + ":draft"
            let saved = app.local.load(ChatDraft.self, key: key)
            if app.chatComposers.object(forKey: storage as NSString) == nil,
               saved?.uncertain != true, saved?.text.isEmpty != false {
                try app.local.save(ChatDraft(text: AppLocalization.text("关于 \(session.title)：", "About \(session.title):"), uncertain: false), key: key)
            }
            mainSession = target
        } catch { model.error = app.report(error, source: source) }
    }
    var composer: some View {
        VStack(alignment: .leading, spacing: 5) {
            if model.uncertain { Text(AppLocalization.text("结果待确认：先核对历史与当前状态。", "Result pending confirmation: verify history and current status first.")).compact(11).foregroundStyle(.orange); Button(AppLocalization.text("已核对，允许再次发送", "Verified, allow resend")) { model.uncertain = false; model.saveDraft(app, source, taskID, session) }.compact(12).frame(minHeight: 44) }
            HStack(alignment: .bottom, spacing: 3) {
                Menu { ForEach([AppLocalization.text("补充线索", "Add clues"), AppLocalization.text("调整重点", "Adjust focus"), AppLocalization.text("询问进展", "Ask for progress")], id: \.self) { text in Button(text) { if model.draft.isEmpty { model.draft = text == AppLocalization.text("询问进展", "Ask for progress") ? AppLocalization.text("请总结当前进展、已有发现和下一步计划。", "Please summarize current progress, findings, and next steps.") : "\(text)：" } }.disabled(!model.draft.isEmpty) } } label: { Image(systemName: "plus").font(.system(size: 17, weight: .regular)).foregroundStyle(.secondary).frame(width: 38, height: 44) }.accessibilityLabel(AppLocalization.text("Hint 快捷提示", "Hint quick tip"))
                TextField(AppLocalization.text("发消息或 Hint…", "Send message or Hint…"), text: $model.draft, axis: .vertical)
                    .lineLimit(1...5).compact(14).focused($composerFocused)
                    .padding(.vertical, 12).frame(minHeight: 44).contentShape(Rectangle())
                    .onTapGesture { composerFocused = true }
                    .accessibilityIdentifier("chat-input")
                if model.busy { Button { Task { await model.stop(app, source: source, task: taskID) } } label: { Image(systemName: model.stopping ? "hourglass" : "stop.fill").frame(width: 44, height: 44) }.disabled(model.stopping).accessibilityLabel(AppLocalization.text("停止当前回复", "Stop current reply")).accessibilityIdentifier("stop-chat") }
                else { Button { Task { await model.send(app, source: source, task: taskID, session: session) } } label: { Group { if model.sending { ProgressView() } else { Image(systemName: "arrow.up").font(.system(size: 16, weight: .semibold)) } }.foregroundStyle(.white).frame(width: 34, height: 34).background(model.draft.isEmpty ? Color.gray.opacity(0.35) : Color.blue, in: Circle()).frame(width: 44, height: 44) }.buttonStyle(.plain).disabled(model.sending || !model.statusKnown || model.uncertain || model.draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty).accessibilityLabel(AppLocalization.text("发送 Hint", "Send Hint")).accessibilityIdentifier("send-hint") }
            }.padding(.horizontal, 5).padding(.vertical, 4)
                .background { RoundedRectangle(cornerRadius: 27).fill(.clear).glassEffect(.regular, in: RoundedRectangle(cornerRadius: 27)).allowsHitTesting(false) }
            Text(model.delivery.isEmpty ? AppLocalization.text("发送至 \(session.title)", "Send to \(session.title)") : model.delivery).compact(11).foregroundStyle(.secondary).lineLimit(2).padding(.horizontal, 12)
        }
    }
}

struct ActivityView: View {
    let record: ActivityRecord
    @Bindable var model: TranscriptModel
    let source: RemoteSource
    let taskID: String
    @Environment(AppStore.self) private var app
    @State private var expanded = false
    var tool: Bool { !record.transient && ["tool_use", "tool_result", "thinking", "round"].contains(record.kind) }
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack { Text(record.kind == "user" ? AppLocalization.text("你", "You") : record.raw["worker"].string == "mainagent" ? "Main Agent" : record.raw["worker"].string); Spacer(); Text(displayTime(record.raw["ts"].string)); if !tool && record.detail.isEmpty { Menu { Button(AppLocalization.text("加载完整内容", "Loading full content")) { Task { await model.detail(record, app: app, source: source, task: taskID) } } } label: { Image(systemName: "ellipsis").font(.system(size: 13)).frame(width: 28, height: 24) }.accessibilityLabel(AppLocalization.text("消息操作", "Message action")) } }.compact(11).foregroundStyle(.secondary)
            if tool {
                DisclosureGroup(isExpanded: $expanded) {
                    if let text = model.details[record.id] { MarkdownContent(text: text) }
                    else if let error = model.detailErrors[record.id] { InlineError(message: error) { Task { await model.detail(record, app: app, source: source, task: taskID) } } }
                    else { ProgressView(AppLocalization.text("加载完整输出…", "Loading full output...")) }
                } label: { VStack(alignment: .leading, spacing: 3) { if !record.raw["tool"].string.isEmpty { Text(record.raw["tool"].string).compact(11, weight: .semibold) }; Text(record.summary.isEmpty ? record.kind : record.summary).compact(12).lineLimit(2) }.frame(minHeight: 44) }
                .onChange(of: expanded) { _, value in if value { Task { await model.detail(record, app: app, source: source, task: taskID) } } }
            } else {
                if let reveal = model.liveText[record.liveID], !reveal.complete || record.transient {
                    Text(reveal.text.isEmpty ? " " : reveal.text).compact(13).textSelection(.enabled).accessibilityIdentifier("live-output")
                } else { MarkdownContent(text: model.details[record.id] ?? (record.detail.isEmpty ? record.summary : record.detail)) }
                if let error = model.detailErrors[record.id] {
                    InlineError(message: error) { Task { await model.detail(record, app: app, source: source, task: taskID) } }
                }
                if record.transient { Label(record.kind == "thinking" ? AppLocalization.text("正在思考", "Thinking...") : AppLocalization.text("正在输出", "Generating..."), systemImage: "waveform").compact(10).foregroundStyle(.secondary) }
            }
            if record.raw["is_error"].bool { Label(AppLocalization.text("执行异常", "Execution error"), systemImage: "exclamationmark.circle").compact(11).foregroundStyle(.red) }
        }
        .padding(11).background(record.kind == "user" ? Color.blue.opacity(0.08) : Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
        .padding(record.kind == "user" ? .leading : .trailing, 16)
    }
}
