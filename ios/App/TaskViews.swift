import SwiftUI

struct TasksView: View {
    @Environment(AppStore.self) private var app
    var body: some View {
        Group { if let source = app.selected { TaskListView(source: source) } else { ContentUnavailableView(AppLocalization.text("添加远程源", "Add Remote Source"), systemImage: "server.rack", description: Text(AppLocalization.text("从左上角添加 ARTEX 服务器。", "Add ARTEX server from the top-left."))) } }
        .toolbar { ToolbarItem(placement: .topBarLeading) { SourceMenu() } }
    }
}

struct TaskListView: View {
    let source: RemoteSource
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = TaskListModel()
    @State private var creating = false
    @State private var created: TaskRecord?
    @State private var visible = false
    @FocusState private var searchFocused: Bool
    var body: some View {
        Group {
            if !app.hasCredential(source) { SignInPrompt(source: source) }
            else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        VStack(alignment: .leading, spacing: 7) {
                            HStack(alignment: .firstTextBaseline) { Text("Tasks").compact(25, weight: .bold); Spacer(); Text(app.demoMode ? "DEMO" : AppLocalization.text("\(model.items.count) 个任务", "\(model.items.count) tasks")).compact(11, weight: .medium).foregroundStyle(.secondary).tracking(1) }
                            HStack(spacing: 5) { Circle().fill(.green).frame(width: 5, height: 5); Text(AppLocalization.text("\(model.items.filter { $0.status == "running" }.count) 个运行中", "\(model.items.filter { $0.status == "running" }.count) running")); Text("·"); Text("\(source.name)") }.compact(11).foregroundStyle(.secondary)
                        }.padding(.top, 8)
                        VStack(spacing: 5) {
                            SearchInput(placeholder: AppLocalization.text("搜索任务名称或 ID", "Search task name or ID"), text: $model.query, focused: $searchFocused)
                            FilterStrip(value: $model.status, options: [("", AppLocalization.text("全部", "All")), ("running", AppLocalization.text("运行中", "Running")), ("queued", AppLocalization.text("排队中", "Queued")), ("paused", AppLocalization.text("已暂停", "Paused")), ("done", AppLocalization.text("已完成", "Completed")), ("failed", AppLocalization.text("失败", "Failed")), ("timeout", AppLocalization.text("超时", "Timeout"))])
                        }
                        HStack { Text(AppLocalization.text("最近任务", "Recent Task")); Spacer(); Text(model.cachedAt == nil ? (model.loading ? AppLocalization.text("更新中", "Updating") : AppLocalization.text("已同步", "Synchronized")) : AppLocalization.text("本机缓存", "Local Cache")) }.compact(11).foregroundStyle(.secondary)
                        if let date = model.cachedAt { Text(AppLocalization.text("缓存于 \(date.formatted(date: .abbreviated, time: .shortened))", "Cached at \(date.formatted(date: .abbreviated, time: .shortened))")).compact(11).foregroundStyle(.secondary) }
                        if !model.error.isEmpty { InlineError(message: model.error) { Task { await model.load(app, source) } } }
                        let matches = model.filtered
                        LazyVStack(spacing: 0) {
                            ForEach(matches) { task in
                                NavigationLink(value: task) { TaskRow(task: task).padding(.horizontal, 14).padding(.vertical, 11).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityIdentifier("task-\(task.id)")
                                if task.id != matches.last?.id { Divider().padding(.leading, 14) }
                            }
                        }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                        if model.loading && model.items.isEmpty { ProgressView(AppLocalization.text("加载 Tasks…", "Loading Tasks…")) }
                        else if matches.isEmpty && model.error.isEmpty { ContentUnavailableView(AppLocalization.text("没有匹配的任务", "No matching tasks"), systemImage: "checklist", description: Text(AppLocalization.text("更换筛选条件，或创建一个 Task。", "Change filters, or create a Task."))) }
                    }.padding(.horizontal, 18).padding(.bottom, 20)
                }.background(Color(.systemGroupedBackground))
                    .modifier(SearchListKeyboardBehavior(focused: $searchFocused))
                    .refreshable { await model.load(app, source) }
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItemGroup(placement: .topBarTrailing) {
            if app.supports(.modelTelemetry, source) {
                NavigationLink { ModelStatusView(source: source, taskID: nil) } label: { Label(AppLocalization.text("模型状态", "Model status"), systemImage: "waveform.path.ecg") }.disabled(!app.hasCredential(source)).accessibilityIdentifier("model-status")
            }
            NavigationLink { ArchiveListView(source: source) } label: { Label(AppLocalization.text("归档列表", "Archives"), systemImage: "archivebox") }.disabled(!app.hasCredential(source)).accessibilityIdentifier("archive-list")
            Button(AppLocalization.text("创建任务", "Create Task"), systemImage: "plus") { creating = true }.disabled(!app.hasCredential(source)).accessibilityIdentifier("create-task")
        } }
        .navigationDestination(for: TaskRecord.self) { TaskDetailView(source: source, task: $0) }
        .navigationDestination(item: $created) { TaskDetailView(source: source, task: $0) }
        .sheet(isPresented: $creating) { NavigationStack { CreateTaskView(source: source) { task in created = task; Task { await model.load(app, source) } } } }
        .onAppear { visible = true }.onDisappear { visible = false }
        .task(id: "\(visible)-\(scene)-\(app.authRevision)-\(app.demoMode)") {
            guard visible, scene == .active, app.hasCredential(source) else { return }
            while !Task.isCancelled { await model.load(app, source); do { try await Task.sleep(for: .seconds(15)) } catch { break } }
        }
    }
}

struct TaskRow: View {
    let task: TaskRecord
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 7) { Text(task.name).compact(13, weight: .semibold).lineLimit(2); Spacer(minLength: 3); StatusBadge(value: task.status) }
            HStack(spacing: 5) { if task.pinned { Image(systemName: "pin.fill").font(.system(size: 9)) }; Text("#\(task.id)").monospacedDigit(); Text("·"); Text(task.description).lineLimit(1) }.compact(11).foregroundStyle(.secondary)
            HStack(spacing: 9) { if task.critical > 0 { FindingCount(label: "Critical", count: task.critical, color: .red) }; if task.high > 0 { FindingCount(label: "High", count: task.high, color: .orange) }; if task.findingsTotal == 0 { Text(AppLocalization.text("暂无发现", "No findings detected")) }; Spacer(); Text(displayTime(task.updated)).lineLimit(1); Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary) }.compact(11).foregroundStyle(.secondary)
        }
    }
}

struct FindingCount: View {
    let label: String; let count: Int; let color: Color
    var body: some View { HStack(spacing: 4) { Circle().fill(color).frame(width: 4, height: 4); Text("\(label) \(count)").monospacedDigit() } }
}

struct SearchInput: View {
    let placeholder: String
    @Binding var text: String
    var focused: FocusState<Bool>.Binding
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").font(.system(size: 14)).foregroundStyle(.secondary)
            TextField(placeholder, text: $text)
                .focused(focused).submitLabel(.search)
                .onSubmit { focused.wrappedValue = false }
                .textInputAutocapitalization(.never).autocorrectionDisabled().compact(13)
            if !text.isEmpty {
                Button(AppLocalization.text("清除", "Clear"), systemImage: "xmark.circle.fill") { text = ""; focused.wrappedValue = true }
                    .labelStyle(.iconOnly).foregroundStyle(.secondary).frame(minWidth: 44, minHeight: 44)
            }
        }.padding(.horizontal, 13).frame(minHeight: 44)
            .background(Color(.tertiarySystemFill).opacity(0.7), in: RoundedRectangle(cornerRadius: 15))
    }
}

struct SearchListKeyboardBehavior: ViewModifier {
    var focused: FocusState<Bool>.Binding
    func body(content: Content) -> some View {
        content
            .scrollDismissesKeyboard(.immediately)
            .scrollBounceBehavior(.always, axes: .vertical)
            .contentShape(Rectangle())
            .onTapGesture { focused.wrappedValue = false }
            .onDisappear { focused.wrappedValue = false }
    }
}
struct FilterStrip: View {
    @Binding var value: String
    let options: [(String, String)]
    var body: some View { ScrollView(.horizontal) { HStack(spacing: 6) { ForEach(options, id: \.0) { key, label in Button { value = key } label: { Text(label).compact(11, weight: .medium).padding(.horizontal, 12).padding(.vertical, 8).background(value == key ? Color.primary : Color(.tertiarySystemFill).opacity(0.65), in: Capsule()).foregroundStyle(value == key ? Color(.systemBackground) : .secondary).frame(minHeight: 44).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityAddTraits(value == key ? .isSelected : []) } } }.scrollIndicators(.hidden) }
}

struct CreateTaskView: View {
    let source: RemoteSource
    var copying: TaskRecord? = nil
    var onCreated: (TaskRecord) -> Void
    @Environment(AppStore.self) private var app
    @Environment(\.dismiss) private var dismiss
    @State private var loadedDraft = false
    @State private var form = CreateTaskModel()
    #if DEBUG
    @State private var heldCreation: TaskDraft?
    #endif
    var key: String { source.taskDraftKey(copying: copying?.id) }
    var body: some View {
        Form {
            Section { Text(source.name).compact(13, weight: .semibold); Text(source.address).compact(11).foregroundStyle(.secondary) }
            Section(AppLocalization.text("任务", "Task")) {
                TextField(AppLocalization.text("任务名称", "Task Name"), text: $form.draft.name).accessibilityIdentifier("task-name")
                TextField(AppLocalization.text("描述（可选）", "Description (optional)"), text: $form.draft.description, axis: .vertical).lineLimit(2...4)
                TextField(AppLocalization.text("任务目标与约束", "Task Goals and Constraints"), text: $form.draft.goal, axis: .vertical).lineLimit(4...10).accessibilityIdentifier("task-goal")
            }
            Section { DisclosureGroup(AppLocalization.text("高级选项", "Advanced Options")) { TextField(AppLocalization.text("超时分钟数（留空表示无限制）", "Timeout minutes (leave blank for no limit)"), text: $form.draft.timeoutMinutes).keyboardType(.numberPad) } } footer: { Text(AppLocalization.text("沿用服务器的模型与执行配置。创建后会立即执行或进入队列。", "Use server's model and execution configuration. Will execute immediately or enter queue after creation.")) }
            InlineError(message: form.submissionError)
            InlineError(message: form.error)
            if let created = form.created {
                Text(AppLocalization.text("任务 #\(created.id) 已创建。请保存后续编辑。", "Task #\(created.id) was created. Save your subsequent edits."))
            }
            if form.draft.pendingCreation == true && !form.busy {
                Text(APIError.uncertain.localizedDescription).foregroundStyle(.orange)
                Button(AppLocalization.text("已核对任务列表，允许重新提交", "I checked the task list. Allow resubmission")) {
                    form.allowRetry(in: app, source: source, key: key)
                }.accessibilityIdentifier("allow-create-retry")
                Button(AppLocalization.text("返回列表核对", "Return to list to verify")) { saveAndClose() }
            }
            if !form.error.isEmpty && !form.busy {
                Button(AppLocalization.text("放弃未保存的更改", "Discard unsaved changes"), role: .destructive) { close() }
            }
        }
        .navigationTitle(AppLocalization.text("创建 Task", "Create Task")).navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(AppLocalization.text("保存草稿", "Save Draft")) { saveAndClose() }
                    .disabled(form.busy).accessibilityIdentifier("save-draft")
            }
            ToolbarItem(placement: .confirmationAction) {
                #if DEBUG
                if let heldCreation {
                    Button("Release") { self.heldCreation = nil; create(heldCreation) }.accessibilityIdentifier("release-create")
                } else { submitButton }
                #else
                submitButton
                #endif
            }
        }.interactiveDismissDisabled(form.busy || !form.error.isEmpty || form.created != nil)
        .onAppear {
            guard !loadedDraft else { return }
            loadedDraft = true
            if let saved = app.local.load(TaskDraft.self, key: key) {
                form.draft = saved
            } else if let copying {
                form.draft.name = String((copying.name + AppLocalization.text(" 副本", " Copy")).prefix(200))
                form.draft.description = copying.description
                form.draft.goal = copying.goal
            }
        }
        .onChange(of: form.draft) { _, _ in
            if form.created == nil { _ = form.save(in: app, source: source, key: key) }
        }
    }
    private var submitButton: some View {
        Button { submit() } label: {
            if form.busy { ProgressView() } else { Text(AppLocalization.text("创建并执行", "Create and Execute")) }
        }.disabled(!form.canSubmit).accessibilityIdentifier("submit-task")
    }
    private func saveAndClose() {
        if form.save(in: app, source: source, key: key) { close() }
    }
    private func close() {
        dismiss()
        if let created = form.created { onCreated(created) }
    }
    private func submit() {
        guard let submitted = form.begin(in: app, source: source, key: key) else { return }
        #if DEBUG
        if app.demoMode, ProcessInfo.processInfo.arguments.contains("--hold-create") {
            heldCreation = submitted
            return
        }
        #endif
        create(submitted)
    }
    private func create(_ submitted: TaskDraft) {
        Task {
            if await form.create(submitted, in: app, source: source, key: key) { close() }
        }
    }
}

struct TaskDetailView: View {
    let source: RemoteSource
    @State var task: TaskRecord
    @Environment(AppStore.self) private var app
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scene
    @State private var section = "overview"
    @State private var error = ""
    @State private var action = TaskActionFeedback()
    @State private var refreshRevision = 0
    @State private var rename = false
    @State private var newName = ""
    @State private var deleting = false
    @State private var pausing = false
    @State private var duplicate = false
    @State private var created: TaskRecord?
    @State private var visible = false
    private var safeDelete: Bool { app.supports(.preserveDelete, source) }
    @State private var deleted = false
    @State private var warning = ""
    @State private var archiving = false
    @State private var archiveJob: ArchiveRecord?
    @State private var archiveSubmission: ArchiveSubmission?
    var archiveUncertain: Bool { archiveSubmission?.uncertainAction.isEmpty == false }
    var busy: Bool { app.writeBusy(source: source, task: task.id) }
    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 7) {
                HStack { Text(task.name).compact(19, weight: .semibold); Spacer(); StatusBadge(value: task.status) }
                Text("\(source.name) · Task #\(task.id)").compact(11).foregroundStyle(.secondary)
                Picker(AppLocalization.text("内容", "Content"), selection: $section) { Text(AppLocalization.text("概览", "Overview")).tag("overview"); Text("Sessions").tag("sessions"); Text("Findings").tag("findings") }.pickerStyle(.segmented).accessibilityIdentifier("task-sections")
            }.padding(.horizontal, 16).padding(.vertical, 8)
            if !action.message.isEmpty {
                HStack {
                    InlineError(message: action.message)
                    Button(AppLocalization.text("关闭", "Dismiss")) { action.message = "" }
                }.padding(.horizontal, 16)
            }
            if !error.isEmpty { InlineError(message: error) { Task { await refresh() } }.padding(.horizontal, 16) }
            if section == "sessions" { SessionsView(source: source, taskID: task.id, taskName: task.name) }
            else if section == "findings" { FindingsView(source: source, taskID: task.id) }
            else { overview }
        }
        .background(Color(.systemGroupedBackground)).navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
        .toolbar { ToolbarItem(placement: .topBarTrailing) { Menu {
            Button(task.pinned ? AppLocalization.text("取消置顶", "Unpin") : AppLocalization.text("置顶", "Pin"), systemImage: "pin") { mutate { _ = try await app.fetch(source, "tasks/\(task.id)", method: "PATCH", body: .object(["pinned": .bool(!task.pinned)])) } }
            Button(AppLocalization.text("重命名", "Rename"), systemImage: "pencil") { newName = task.name; rename = true }
            Button(AppLocalization.text("复制基本配置新建", "Copy Basic Configuration to Create New"), systemImage: "plus.square.on.square") { duplicate = true }.accessibilityIdentifier("copy-task")
            Divider()
            if action.canPause(task) {
                Button(task.canPause ? AppLocalization.text("暂停任务…", "Pause Task…") : AppLocalization.text("重试暂停清理…", "Retry Pause Cleanup…"), systemImage: "pause") { pausing = true }.accessibilityIdentifier("pause-task")
            }
            Button(AppLocalization.text("归档任务", "Archive Task"), systemImage: "archivebox") { archiving = true }.disabled(!task.canArchive || archiveUncertain).accessibilityIdentifier("archive-task")
            Button(AppLocalization.text("删除任务并保留证据", "Delete Task and Preserve Evidence"), systemImage: "trash", role: .destructive) { deleting = true }.disabled(!safeDelete || !(task.canResume || task.terminal))
        } label: { Image(systemName: "ellipsis") }.disabled(busy || deleted).accessibilityLabel(AppLocalization.text("任务操作", "Task Actions")).accessibilityIdentifier("task-actions") } }
        .alert(AppLocalization.text("暂停「\(task.name)」？", "Pause «\(task.name)»?"), isPresented: $pausing) {
            Button(AppLocalization.text("确认暂停", "Confirm Pause")) { pauseTask() }.disabled(busy || !action.canPause(task)).accessibilityIdentifier("confirm-pause")
            Button(AppLocalization.text("取消", "Cancel"), role: .cancel) {}.accessibilityIdentifier("cancel-pause")
        } message: { Text(AppLocalization.text("\(source.name) · Task #\(task.id)\n暂停正在执行或排队的工作，保留当前进度。之后可继续任务。", "\(source.name) · Task #\(task.id)\nPause currently running or queued work, preserve current progress. Can resume the task later.")) }
        .confirmationDialog(AppLocalization.text("归档 \(task.name)？", "Archive \(task.name)?"), isPresented: $archiving, titleVisibility: .visible) { Button(AppLocalization.text("确认归档", "Confirm Archive")) { archiveTask() }.accessibilityIdentifier("confirm-archive") } message: { Text(AppLocalization.text("任务和相关记录将压缩保存在 \(source.name)，完成后移入归档列表。恢复后可查看完整会话和 Findings。", "The Task and related records will be compressed and saved to \(source.name), then moved to the archive list upon completion. Full sessions and Findings can be viewed after restoration.")) }
        .alert(AppLocalization.text("重命名 Task", "Rename Task"), isPresented: $rename) { TextField(AppLocalization.text("名称", "Name"), text: $newName); Button(AppLocalization.text("保存", "Save")) { mutate { _ = try await app.fetch(source, "tasks/\(task.id)", method: "PATCH", body: .object(["name": .string(newName)])) } }.disabled(newName.trimmingCharacters(in: .whitespaces).isEmpty || newName.count > 200); Button(AppLocalization.text("取消", "Cancel"), role: .cancel) {} }
        .confirmationDialog(AppLocalization.text("删除 \(source.name) 的 \(task.name)？", "Delete \(source.name)'s \(task.name)?"), isPresented: $deleting, titleVisibility: .visible) { Button(AppLocalization.text("删除任务，保留 Findings 和证据", "Delete Task, retain Findings and evidence"), role: .destructive) { deleteTask() } } message: { Text(AppLocalization.text("任务与执行上下文将被删除；独立 Findings、资产、流量、文件和 LLM 记录保留。", "The Task and execution context will be deleted; independent Findings, Assets, traffic, files, and LLM records will be retained.")) }
        .alert(AppLocalization.text("任务已删除", "Task deleted"), isPresented: $deleted) { Button(AppLocalization.text("返回 Tasks", "Return to Tasks")) { dismiss() } } message: { Text(warning.isEmpty ? AppLocalization.text("独立 Findings 和证据已保留。", "Independent Findings and evidence have been retained.") : warning) }
        .sheet(isPresented: $duplicate) { NavigationStack { CreateTaskView(source: source, copying: task) { created = $0 } } }
        .sheet(item: $archiveJob, onDismiss: { dismiss() }) { archive in NavigationStack { ArchiveDetailView(source: source, archive: archive).toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("完成", "Done")) { archiveJob = nil } } } } }
        .navigationDestination(item: $created) { TaskDetailView(source: source, task: $0) }
        .onAppear { visible = true; archiveSubmission = app.archiveSubmission(source, task: task.id) }.onDisappear { visible = false }
        .task(id: "\(visible)-\(scene)-\(app.authRevision)-\(archiveJob?.id ?? "")") {
            guard visible, scene == .active, archiveJob == nil, app.hasCredential(source) else { return }
            while !Task.isCancelled { await refresh(); do { try await Task.sleep(for: .seconds(task.canPause ? 5 : 15)) } catch { break } }
        }
    }
    var overview: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if archiveUncertain {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(AppLocalization.text("归档提交结果待确认，请先核对归档列表。", "Archive submission result pending confirmation. Please verify the archive list first.")).compact(12).foregroundStyle(.orange)
                        NavigationLink(AppLocalization.text("查看归档列表", "View Archive List")) { ArchiveListView(source: source) }.frame(minHeight: 44)
                        Button(AppLocalization.text("已核对，允许再次提交", "Confirmed, allow resubmission")) { archiveSubmission?.allowRetry() }.compact(12).frame(minHeight: 44)
                    }
                }
                if task.canResume {
                    Button { mutate { _ = try await app.fetch(source, "tasks/\(task.id)/control", method: "POST", body: .object(["action": .string("resume")])) } } label: {
                        HStack(spacing: 8) { Image(systemName: "play.fill"); Text(AppLocalization.text("继续任务", "Continue Task")); Spacer(); Text(AppLocalization.text("恢复执行", "Resume Execution")).foregroundStyle(.secondary) }.compact(12, weight: .medium).padding(.horizontal, 14).frame(minHeight: 48).contentShape(Rectangle())
                    }.buttonStyle(.plain).disabled(busy).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16)).accessibilityIdentifier("resume-task")
                }
                NavigationLink {
                    TaskOverviewView(source: source, task: task)
                } label: {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            Label(AppLocalization.text("任务概览", "Task overview"), systemImage: "chart.bar.xaxis").compact(14, weight: .semibold)
                            Spacer()
                            Text(AppLocalization.text("查看详情", "View Details")).compact(11)
                            Image(systemName: "chevron.right").font(.caption2)
                        }.foregroundStyle(.tint)
                        HStack(spacing: 0) {
                            metric(AppLocalization.text("已达成目标", "Goal achieved"), value: task.raw["goals_met"].string.nonemptyMetric, suffix: "/ " + task.raw["goals_total"].string.nonemptyMetric)
                            Divider().frame(height: 30)
                            metric(AppLocalization.text("运行中 Worker", "Running Worker"), value: task.raw["in_flight"].string.nonemptyMetric)
                            Divider().frame(height: 30)
                            metric("Findings", value: task.raw["findings"] == .null ? "—" : String(task.findingsTotal))
                        }
                    }.padding(14).frame(maxWidth: .infinity).contentShape(Rectangle())
                }.buttonStyle(.plain)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                    .accessibilityIdentifier("open-task-overview")
                VStack(alignment: .leading, spacing: 10) {
                    Text(AppLocalization.text("任务目标", "Task Objective")).compact(11, weight: .medium).foregroundStyle(.secondary)
                    Text(task.goal.isEmpty ? AppLocalization.text("暂无目标", "No targets") : task.goal).compact(13).lineSpacing(4).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                }
                VStack(spacing: 12) {
                    if app.supports(.intercepts, source) {
                        NavigationLink { InterceptDashboardView(source: source, taskID: task.id) } label: { Label(AppLocalization.text("审批拦截看板", "Approval Blockboard"), systemImage: "hand.raised"); Spacer(); Image(systemName: "chevron.right").font(.system(size: 10)) }.accessibilityIdentifier("task-intercept-dashboard")
                        Divider()
                    }
                    if app.supports(.modelTelemetry, source), ModelTelemetry.validTask(task.id) {
                        NavigationLink { ModelStatusView(source: source, taskID: task.id) } label: { Label(AppLocalization.text("模型状态", "Model status"), systemImage: "waveform.path.ecg"); Spacer(); Image(systemName: "chevron.right").font(.system(size: 10)) }.accessibilityIdentifier("task-model-status")
                        Divider()
                    }
                    LabeledContent(AppLocalization.text("输入 / 输出 Token", "Input / Output Tokens"), value: "\(task.raw["tokens"]["input_tokens"].int.formatted()) / \(task.raw["tokens"]["output_tokens"].int.formatted())")
                    Divider()
                    LabeledContent(AppLocalization.text("创建时间", "Creation Time"), value: displayTime(task.raw["created_at"].string))
                    LabeledContent(AppLocalization.text("最近活动", "Recent activity"), value: task.lastActivityDate?.formatted(.relative(presentation: .named)) ?? AppLocalization.text("暂无记录", "No records"))
                }.compact(12).padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                if !task.raw["llm_failover_reason"].string.isEmpty { InlineError(message: task.raw["llm_failover_reason"].string) }
                if !safeDelete { Text(AppLocalization.text("此服务器暂不支持保留证据的删除操作。", "This server does not advertise evidence-preserving deletion.")).compact(11).foregroundStyle(.secondary).padding(.horizontal, 2) }
                if let reason = task.archiveBlockReason { Text(reason).compact(11).foregroundStyle(.secondary).padding(.horizontal, 2) }
            }.padding(16)
        }.refreshable { await refresh() }
    }
    private func metric(_ title: String, value: String, suffix: String = "") -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 4) { Text(value).compact(23, weight: .semibold).monospacedDigit(); if !suffix.isEmpty { Text(suffix).compact(11).foregroundStyle(.secondary) } }
            Text(title).compact(10).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 4)
    }
    func refresh(afterWrite: Bool = false) async {
        guard !deleted, afterWrite || !busy else { return }
        refreshRevision += 1
        let revision = refreshRevision
        do {
            let raw = try await app.fetch(source, "tasks/\(task.id)")
            try Task.checkCancellation()
            guard revision == refreshRevision else { return }
            task = try TaskRecord(raw)
            error = ""
        } catch is CancellationError {} catch {
            if revision == refreshRevision { self.error = app.report(error, source: source) }
        }
    }
    func mutate(_ operation: @escaping @MainActor () async throws -> Void) {
        guard app.beginWrite(source: source, task: task.id) else { return }
        refreshRevision += 1
        Task {
            defer { app.endWrite(source: source, task: task.id) }
            do {
                try await operation()
                action.message = ""
            } catch {
                action.failed(error, message: app.report(error, source: source))
            }
            await refresh(afterWrite: true)
        }
    }
    func pauseTask() {
        guard action.canPause(task), !busy else { return }
        let cleanupOnly = !task.canPause
        mutate {
            // Recheck after confirmation: the task may have finished or been
            // paused elsewhere while the confirmation dialog was open.
            // 确认框打开期间，任务可能已在别处完成或暂停，因此需重新检查。
            let current = try TaskRecord(await app.fetch(source, "tasks/\(task.id)"))
            task = current
            guard action.canPause(current), cleanupOnly == !current.canPause else { return }
            _ = try await app.fetch(source, "tasks/\(current.id)/control", method: "POST", body: .object(["action": .string("pause")]))
            action.cleanupPending = false
        }
    }
    func deleteTask() { guard safeDelete else { return }; mutate { let result = try await app.fetch(source, "tasks/\(task.id)", method: "DELETE", body: .object(["delete_assets": .bool(false), "delete_traffic": .bool(false), "delete_files": .bool(false), "delete_findings": .bool(false), "delete_llm_records": .bool(false)])); warning = result["cleanup_warning"].string; deleted = true } }
    func archiveTask() {
        guard task.canArchive, !archiveUncertain, let archiveSubmission else { return }
        Task {
            do { archiveJob = try await archiveSubmission.submit(app, source: source, task: task.id) }
            catch is CancellationError {}
            catch let failure as APIError { action.message = app.report(failure, source: source) }
            catch { action.message = error.localizedDescription }
        }
    }
}
