import SwiftUI

struct SessionsView: View {
    let source: RemoteSource
    let taskID: String
    let taskName: String
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = SessionsModel()
    @State private var visible = false
    @State private var searchRequested = ""
    private var searchIdentity: String { model.query + "|" + model.filter }
    @FocusState private var searchFocused: Bool
    var body: some View {
        let matches = model.filtered
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                VStack(spacing: 5) {
                SearchInput(placeholder: AppLocalization.text("搜索会话标题或 Worker ID", "Search session title or Worker ID"), text: $model.query, focused: $searchFocused).accessibilityIdentifier("session-search")
                FilterStrip(value: $model.filter, options: [("", AppLocalization.text("全部", "All")), ("running", AppLocalization.text("执行中", "Running")), ("worker", "Worker"), ("main", AppLocalization.text("主对话", "Main conversation"))])
                HStack { Text(model.hasMore ? AppLocalization.text("已加载 \(model.sessions.count) 个会话", "Loaded \(model.sessions.count) sessions") : AppLocalization.text("共 \(model.sessions.count) 个会话", "Total \(model.sessions.count) sessions")); Spacer(); if model.searchingAll { ProgressView(); Text(AppLocalization.text("搜索全部会话…", "Search all sessions…")) } }.compact(11).foregroundStyle(.secondary)
                }
            if !model.error.isEmpty { InlineError(message: model.error) { Task { await model.load(app, source: source, task: taskID) } } }
            if model.initialized {
                Text(AppLocalization.text("主对话", "Main conversation")).compact(11, weight: .medium).foregroundStyle(.secondary).padding(.top, 3)
                NavigationLink(value: SessionDescriptor.main(model.current)) { SessionRow(session: .main(model.current), main: true).padding(.horizontal, 13).padding(.vertical, 12).contentShape(Rectangle()) }.buttonStyle(.plain).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18)).accessibilityIdentifier("main-chat")
                Text(model.query.isEmpty && model.filter.isEmpty ? AppLocalization.text("执行会话与历史", "Execution sessions and history") : (model.hasMore ? AppLocalization.text("已加载会话中的匹配", "Matches found in loaded sessions") : AppLocalization.text("全部匹配会话", "All matching sessions"))).compact(11, weight: .medium).foregroundStyle(.secondary).padding(.top, 5)
                LazyVStack(spacing: 0) {
                    ForEach(matches) { session in
                        NavigationLink(value: session) { SessionRow(session: session).padding(.horizontal, 13).padding(.vertical, 11).contentShape(Rectangle()) }
                            .buttonStyle(.plain).accessibilityIdentifier(session.id)
                            .overlay(alignment: .bottom) { if session.id != matches.last?.id { Divider().padding(.leading, 52) } }
                    }
                    if matches.isEmpty && !model.loading { Text(model.hasMore ? AppLocalization.text("当前已加载的会话中没有匹配项", "No matches found in currently loaded sessions") : AppLocalization.text("没有匹配的会话", "No matching sessions")).compact(12).foregroundStyle(.secondary) }
                }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
            }
            if model.loading { ProgressView(AppLocalization.text("加载会话…", "Loading session…")) }
            if model.hasMore && (!model.query.isEmpty || !model.filter.isEmpty) && model.filter != "main" {
                Button(model.searchingAll ? AppLocalization.text("停止搜索全部会话", "Stop searching all sessions") : AppLocalization.text("搜索全部会话", "Search all sessions")) { searchFocused = false; searchRequested = model.searchingAll ? "" : searchIdentity }
                    .compact(12).frame(maxWidth: .infinity, minHeight: 44).accessibilityIdentifier("search-all-sessions")
            }
            if model.hasMore && !model.loading { Button(AppLocalization.text("加载更多会话", "Load more sessions")) { Task { await model.load(app, source: source, task: taskID) } }.compact(12).frame(maxWidth: .infinity, minHeight: 44).buttonStyle(.glass) }
            }.padding(.horizontal, 16).padding(.top, 4).padding(.bottom, 18)
        }.background(Color(.systemGroupedBackground))
        .modifier(SearchListKeyboardBehavior(focused: $searchFocused))
        .refreshable { await model.load(app, source: source, task: taskID, reset: true) }
        .onAppear { visible = true }.onDisappear { visible = false; searchRequested = "" }
        .onChange(of: searchIdentity) { _, _ in searchRequested = "" }
        .task(id: "\(visible)-\(scene)-\(app.authRevision)") {
            guard visible, scene == .active, app.hasCredential(source), !model.initialized else { return }
            await model.load(app, source: source, task: taskID)
        }
        .task(id: "\(visible)-\(scene)-\(searchRequested)-\(app.authRevision)") {
            guard visible, scene == .active, app.hasCredential(source), !searchRequested.isEmpty, searchRequested == searchIdentity else { return }
            await model.searchAll(app, source: source, task: taskID)
            if !Task.isCancelled { searchRequested = "" }
        }
        .navigationDestination(for: SessionDescriptor.self) { session in SessionDetailView(source: source, taskID: taskID, taskName: taskName, session: session, currentMain: model.current) }
    }
}

struct SessionRow: View {
    let session: SessionDescriptor
    var main = false
    var icon: String { session.segment != nil ? "bubble.left.and.bubble.right" : session.id == "plan" ? "point.3.connected.trianglepath.dotted" : "terminal" }
    var body: some View { HStack(spacing: 9) {
        Image(systemName: icon).font(.system(size: 15)).foregroundStyle(session.segment != nil ? .blue : .green).frame(width: 30, height: 30).background(Color.blue.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
        VStack(alignment: .leading, spacing: 3) { Text(main ? AppLocalization.text("主对话", "Main conversation") : session.title).compact(13, weight: .semibold).lineLimit(2); Text(main ? AppLocalization.text("给 Task 发消息或 Hint", "Send a message or hint to Task") : "\(session.role)\(session.status.isEmpty ? "" : " · " + StatusLabel.text(session.status))\(session.inherited ? " · " + AppLocalization.text("继承只读", "Inherited · read only") : "")").compact(11).foregroundStyle(.secondary) }
        Spacer(minLength: 2)
        if main { Text(AppLocalization.text("可对话", "Chat enabled")).compact(11).foregroundStyle(.green) }
        Image(systemName: "chevron.right").font(.system(size: 10, weight: .medium)).foregroundStyle(.tertiary)
    }.padding(.vertical, 1) }
}
