import SwiftUI
import Observation

struct ArchiveListView: View {
    let source: RemoteSource
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = ArchiveListModel()
    @State private var visible = false
    @FocusState private var searchFocused: Bool
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack { Text(source.name); Spacer(); Text(AppLocalization.text("\(model.total) 项归档", "Archive item \(model.total)")) }.compact(11).foregroundStyle(.secondary)
                SearchInput(placeholder: AppLocalization.text("搜索归档名称或 Task ID", "Search archive name or Task ID"), text: $model.query, focused: $searchFocused).accessibilityIdentifier("archive-search")
                FilterStrip(value: $model.state, options: [("", AppLocalization.text("全部", "All")), ("ready", AppLocalization.text("已归档", "Archived")), ("archive_queued", AppLocalization.text("等待归档", "Waiting to be archived")), ("archiving", AppLocalization.text("归档中", "Archiving")), ("restoring", AppLocalization.text("恢复中", "Restoring")), ("archive_failed", AppLocalization.text("归档失败", "Archiving failed")), ("restore_failed", AppLocalization.text("恢复失败", "Restoration failed"))])
                if let date = model.cachedAt { Text(AppLocalization.text("本机缓存 · \(date.formatted(date: .abbreviated, time: .shortened))", "Local cache · \(date.formatted(date: .abbreviated, time: .shortened))")).compact(11).foregroundStyle(.secondary) }
                if !model.error.isEmpty { InlineError(message: model.error) { Task { await model.load(app, source: source, reset: true, preservePages: true) } } }
                LazyVStack(spacing: 0) {
                    ForEach(model.items) { archive in
                        NavigationLink { ArchiveDetailView(source: source, archive: archive) } label: { ArchiveRow(archive: archive).padding(14).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityIdentifier("archive-\(archive.taskID)")
                        if archive.id != model.items.last?.id { Divider().padding(.leading, 14) }
                    }
                }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                if model.loading && model.items.isEmpty { ProgressView(AppLocalization.text("加载归档…", "Loading archive...")).frame(maxWidth: .infinity) }
                if model.items.isEmpty && !model.loading && model.error.isEmpty { ContentUnavailableView(AppLocalization.text("暂无匹配的归档", "No matching archives found"), systemImage: "archivebox", description: Text(AppLocalization.text("在已暂停或已结束任务的菜单中选择“归档任务”。", "Select 'Archive Task' from the menu of paused or completed tasks."))) }
                if model.items.count < model.total { Button(AppLocalization.text("加载更多 · \(model.items.count) / \(model.total)", "Load more · \(model.items.count) / \(model.total)")) { Task { await model.load(app, source: source, reset: false) } }.compact(12).frame(maxWidth: .infinity, minHeight: 44).disabled(model.loading) }
            }.padding(16)
        }.background(Color(.systemGroupedBackground))
        .modifier(SearchListKeyboardBehavior(focused: $searchFocused))
        .navigationTitle(AppLocalization.text("归档列表", "Archives")).navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
        .refreshable { await model.load(app, source: source, reset: true, preservePages: true) }
        .onAppear { visible = true }.onDisappear { visible = false }
        .task(id: "\(visible)-\(scene)-\(model.identity)-\(app.authRevision)") {
            guard visible, scene == .active, app.hasCredential(source) else { return }
            do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
            await model.load(app, source: source, reset: true, preservePages: true)
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(model.items.contains(where: \.busy) ? 10 : 30)) } catch { return }
                await model.poll(app, source: source)
            }
        }
    }
}

struct ArchiveRow: View {
    let archive: ArchiveRecord
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) { Text(archive.name).compact(13, weight: .semibold).lineLimit(2); Spacer(); ArchiveBadge(archive: archive) }
            Text("Task #\(archive.taskID) · \(StatusLabel.text(archive.raw["original_status"].string))").compact(11).foregroundStyle(.secondary)
            if archive.busy { ProgressView(value: Double(archive.progress), total: 100); Text("\(archive.phaseLabel) · \(archive.progress)%").compact(11).foregroundStyle(.secondary) }
            else { HStack { Text(archiveSize(archive.raw["compressed_size"].int)); Spacer(); Text(displayTime(archive.timestamp)); Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)) }.compact(11).foregroundStyle(.secondary) }
            if !archive.raw["error"].string.isEmpty { Text(archive.raw["error"].string).compact(11).foregroundStyle(.orange).lineLimit(2) }
        }
    }
}

struct ArchiveBadge: View {
    let archive: ArchiveRecord
    var color: Color { archive.state.hasSuffix("failed") ? .orange : archive.state == "ready" ? .secondary : .blue }
    var body: some View { Text(archive.stateLabel).compact(11, weight: .medium).foregroundStyle(color).padding(.horizontal, 6).padding(.vertical, 3).background(color.opacity(0.1), in: RoundedRectangle(cornerRadius: 5)) }
}

struct ArchiveDetailView: View {
    let source: RemoteSource
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model: ArchiveDetailModel
    @State private var visible = false
    @State private var restoring = false
    @State private var retrying = false
    init(source: RemoteSource, archive: ArchiveRecord) { self.source = source; _model = State(initialValue: ArchiveDetailModel(archive)) }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 7) {
                    Text(model.record.name).compact(19, weight: .semibold)
                    Text("\(source.name) · Task #\(model.record.taskID)").compact(11).foregroundStyle(.secondary)
                    if model.restoredTask != nil { Label(AppLocalization.text("已恢复", "Recovered"), systemImage: "checkmark.circle").compact(11, weight: .medium).foregroundStyle(.green) }
                    else { ArchiveBadge(archive: model.record) }
                }
                if let task = model.restoredTask {
                    VStack(alignment: .leading, spacing: 12) { Label(AppLocalization.text("任务已回到任务列表", "Task has returned to the task list"), systemImage: "checkmark.circle.fill").compact(14, weight: .medium).foregroundStyle(.green).accessibilityIdentifier("archive-restored"); NavigationLink { TaskDetailView(source: source, task: task) } label: { Label(AppLocalization.text("查看任务", "View Task"), systemImage: "checklist").frame(minHeight: 44) }.accessibilityIdentifier("open-restored-task") }.frame(maxWidth: .infinity, alignment: .leading).padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                } else { actionCard }
                if !model.error.isEmpty { InlineError(message: model.error) { Task { await model.refresh(app, source: source) } } }
                if !model.record.raw["error"].string.isEmpty { InlineError(message: model.record.raw["error"].string) }
                if !model.uncertainAction.isEmpty {
                    Text(AppLocalization.text("提交结果待确认。请刷新核对状态，不要重复提交。", "Submission result pending confirmation. Please refresh to verify status and do not resubmit.")).compact(12).foregroundStyle(.orange)
                    Button(AppLocalization.text("已核对，允许再次提交", "Confirmed, allow resubmission")) { model.allowRetry() }.compact(12).frame(minHeight: 44)
                }
                metadata
                if !model.record.raw["task_goal"].string.isEmpty { VStack(alignment: .leading, spacing: 8) { Text(AppLocalization.text("任务目标", "Task Objective")).compact(11).foregroundStyle(.secondary); Text(model.record.raw["task_goal"].string).compact(13).lineSpacing(3).textSelection(.enabled) }.frame(maxWidth: .infinity, alignment: .leading).padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18)) }
                ForEach(Array(model.record.raw["warnings"].array.enumerated()), id: \.offset) { _, warning in Label(warning.string, systemImage: "exclamationmark.triangle").compact(12).foregroundStyle(.orange) }
            }.padding(16)
        }.background(Color(.systemGroupedBackground)).navigationTitle(AppLocalization.text("归档详情", "Archive Details")).navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
        .refreshable { await model.refresh(app, source: source) }
        .confirmationDialog(AppLocalization.text("恢复 \(model.record.name)？", "Restore \(model.record.name)?"), isPresented: $restoring, titleVisibility: .visible) { Button(AppLocalization.text("恢复到任务列表", "Restore to Task List")) { Task { await model.submit(app, source: source, restore: true) } }.accessibilityIdentifier("confirm-restore") } message: { Text(AppLocalization.text("恢复到 \(source.name)，沿用归档前的暂停或结束状态。恢复完成后可查看完整会话和 Findings。", "Restore to \(source.name), retaining the paused or ended state prior to archiving. After restoration, you can view the full session and Findings.")) }
        .confirmationDialog(AppLocalization.text("重新提交归档？", "Resubmit Archive?"), isPresented: $retrying, titleVisibility: .visible) { Button(AppLocalization.text("重试归档", "Retry Archive")) { Task { await model.submit(app, source: source, restore: false) } } }
        .onAppear { visible = true }.onDisappear { visible = false }
        .task(id: "\(visible)-\(scene)-\(model.missing)") {
            guard visible, scene == .active else { return }
            while !Task.isCancelled && model.restoredTask == nil && !model.missing { await model.refresh(app, source: source); do { try await Task.sleep(for: .seconds(app.demoMode ? 1 : 5)) } catch { return } }
        }
    }
    private var actionCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.record.busy { ProgressView(value: Double(model.record.progress), total: 100); Text("\(model.record.phaseLabel) · \(model.record.progress)%").compact(12); Text(AppLocalization.text("由服务器继续处理，关闭页面不影响进度。", "Processed by server; closing the page will not affect progress.")).compact(11).foregroundStyle(.secondary) }
            else if !model.missing {
                if model.record.canRestore { Button { restoring = true } label: { Label(model.record.state == "restore_failed" ? AppLocalization.text("重试恢复", "Retry Recovery") : AppLocalization.text("恢复任务", "Recover Task"), systemImage: "arrow.uturn.backward").frame(maxWidth: .infinity, minHeight: 44) }.buttonStyle(.glass).disabled(model.sending || !model.uncertainAction.isEmpty).accessibilityIdentifier("restore-archive") }
                if model.record.canRetryArchive { Button(AppLocalization.text("重试归档", "Retry Archive"), systemImage: "arrow.clockwise") { retrying = true }.frame(minHeight: 44).disabled(model.sending || !model.uncertainAction.isEmpty) }
                Text(AppLocalization.text("归档保存在当前服务器。恢复后可查看完整会话与 Findings。", "Archive saved on current server. After recovery, you can view the full session and Findings.")).compact(11).foregroundStyle(.secondary)
            }
            if model.sending { ProgressView(AppLocalization.text("提交中…", "Submitting...")).compact(12) }
        }.frame(maxWidth: .infinity, alignment: .leading).padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }
    private var metadata: some View {
        VStack(spacing: 12) {
            LabeledContent(AppLocalization.text("归档前状态", "State before archiving"), value: StatusLabel.text(model.record.raw["original_status"].string))
            LabeledContent(AppLocalization.text("归档时间", "Archive Time"), value: displayTime(model.record.timestamp))
            Divider()
            LabeledContent(AppLocalization.text("原始大小", "Original Size"), value: archiveSize(model.record.raw["original_size"].int))
            LabeledContent(AppLocalization.text("归档大小", "Archive Size"), value: archiveSize(model.record.raw["compressed_size"].int))
            if case .object(let counts) = model.record.raw["data_counts"], !counts.isEmpty {
                Divider()
                ForEach([("activity", AppLocalization.text("活动记录", "Activity Log")), ("findings", "Findings"), ("llm_records", AppLocalization.text("LLM 记录", "LLM Log"))], id: \.0) { key, title in if counts[key] != nil { LabeledContent(title, value: counts[key]!.int.formatted()) } }
            }
        }.compact(12).padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }
}

func archiveSize(_ value: Int) -> String { value > 0 ? ByteCountFormatter.string(fromByteCount: Int64(value), countStyle: .file) : "—" }
