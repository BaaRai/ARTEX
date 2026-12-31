import SwiftUI
import Charts
import Observation

struct InterceptsRootView: View {
    @Environment(AppStore.self) private var app
    var body: some View {
        Group {
            if let source = app.selected { if app.supports(.intercepts, source) { InterceptDashboardView(source: source, taskID: nil) } else { SignInPrompt(source: source) } }
            else { ContentUnavailableView(AppLocalization.text("添加远程源", "Add Remote Source"), systemImage: "server.rack") }
        }.toolbar { ToolbarItem(placement: .topBarLeading) { SourceMenu() } }
    }
}

struct InterceptDashboardView: View {
    let source: RemoteSource
    let taskID: String?
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = InterceptDashboardModel()
    @State private var visible = false
    @State private var explanation = false
    @Environment(\.dismiss) private var dismiss
    private var summary: JSONValue { model.response["summary"] }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .firstTextBaseline) {
                    Text(taskID.map { AppLocalization.text("Task #\($0) · 拦截", "Task #\($0) · Intercept") } ?? AppLocalization.text("拦截看板", "Interception Dashboard")).compact(23, weight: .bold)
                    Spacer(); if model.loading { ProgressView().controlSize(.small) }
                }.padding(.top, 6)
                Text(AppLocalization.text("\(source.name) · 范围、规则与模型审批", "\(source.name) · Scope, Rules, and Model Approval")).compact(11).foregroundStyle(.secondary)
                Picker(AppLocalization.text("时间范围", "Time Range"), selection: $model.hours) { Text(AppLocalization.text("1 小时", "1 hour")).tag("1"); Text(AppLocalization.text("24 小时", "24 hours")).tag("24"); Text(AppLocalization.text("7 天", "7 days")).tag("168") }.pickerStyle(.segmented).accessibilityIdentifier("intercept-window")
                InlineError(message: model.error) { Task { await model.load(app, source: source, taskID: taskID) } }
                if app.supports(.intercepts, source), model.response != .null {
                    overview
                    if summary["total"].int > 0 { trend; breakdown }
                    NavigationLink { InterceptRecordsView(source: source, taskID: taskID, hours: model.hours) } label: {
                        HStack { Label(AppLocalization.text("审批记录", "Approval Records"), systemImage: "list.bullet.rectangle"); Spacer(); Text(AppLocalization.text("\(summary["total"].int.formatted()) 条", "\(summary["total"].int.formatted()) items")).foregroundStyle(.secondary); Image(systemName: "chevron.right").font(.system(size: 10)) }.compact(12, weight: .medium).padding(14).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
                    }.buttonStyle(.plain).accessibilityIdentifier("intercept-records")
                    if taskID == nil { affectedTasks }
                    if summary["total"].int == 0 { ContentUnavailableView(AppLocalization.text("暂无审批记录", "No approval records available"), systemImage: "checkmark.shield", description: Text(AppLocalization.text("换个时间范围查看；没有明确结果时，拦截率显示为 —。", "Change the time range to view; when no clear result is available, the block rate displays as —."))) }
                    Text(AppLocalization.text("统计至 \(WireDate.parse(model.response["as_of"].string)?.formatted(date: .omitted, time: .standard) ?? "—") · \(model.page > 1 ? "下拉更新" : "每 15 秒更新")", "As of \(WireDate.parse(model.response["as_of"].string)?.formatted(date: .omitted, time: .standard) ?? "—") · \(model.page > 1 ? "Pull to refresh" : "Updates every 15 seconds")")).compact(10).foregroundStyle(.tertiary)
                } else if model.loading { ProgressView(AppLocalization.text("加载拦截看板…", "Loading block dashboard...")).frame(maxWidth: .infinity).padding(30) }
            }.padding(.horizontal, 18).padding(.bottom, 22)
        }.background(Color(.systemGroupedBackground)).navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button(AppLocalization.text("统计说明", "About the metrics"), systemImage: "info.circle") { explanation = true }.accessibilityIdentifier("intercept-explanation") } }
            .refreshable { await model.load(app, source: source, taskID: taskID) }
            .onAppear { visible = true }.onDisappear { visible = false }
            .onChange(of: model.hours) { _, _ in model.clear() }
            .onChange(of: app.supports(.intercepts, source)) { _, enabled in if !enabled { model.clear(); dismiss() } }
            .task(id: "\(app.supports(.intercepts, source))-\(model.hours)-\(visible)-\(scene)-\(app.authRevision)") {
                guard visible, scene == .active else { return }
                while app.supports(.intercepts, source), !Task.isCancelled {
                    if !model.loading && model.page <= 1 { await model.load(app, source: source, taskID: taskID) }
                    do { try await Task.sleep(for: .seconds(15)) } catch { return }
                }
            }
            .sheet(isPresented: $explanation) { NavigationStack { List {
                Section(AppLocalization.text("拦截率", "Block Rate")) { Text(AppLocalization.text("完整采集的拒绝次数 ÷（完整采集的拒绝次数 + 放行次数）。同一调用经过范围、规则和模型检查，只记录一个最终结果。按审批发生时间统计，不使用当前分页估算。", "Block count fully collected ÷ (fully collected block count + allow count). A single final result is recorded for each call after range, rule, and model checks. Statistic is based on approval occurrence time, not current pagination estimation.")) }
                Section(AppLocalization.text("超时与待审批", "Timeout and Pending Approval")) { Text(AppLocalization.text("超时记录若保存了明确的最终放行/拒绝结果，按实际结果计入；其余未知结果和待审批记录不计入分母。执行失败不视为审批拦截。", "If timeout records contain a clear final allow/block result, the result is counted in the denominator; otherwise, unknown results and pending approvals are not included. Execution failures are not considered approval blocks.")) }
                Section(AppLocalization.text("范围", "Scope")) { Text(AppLocalization.text("旧版范围检查只记录拒绝，历史分母无法还原，因此旧记录保留次数和详情，但不计入比例。新采样记录范围检查通过及最终放行。受影响任务按 Task ID 去重；独立会话不计入 Task 数。归档移出的记录不在此范围。", "Old scope checks only recorded blocks; historical denominators cannot be reconstructed, so old records retain counts and details but are not included in ratios. New samples record scope passes and final allows. Affected tasks are deduplicated by Task ID; standalone sessions are not counted in Task numbers. Archived records are outside this scope.")) }
            }.font(.system(size: 13)).navigationTitle(AppLocalization.text("统计说明", "About the metrics")).navigationBarTitleDisplayMode(.inline).toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("完成", "Done")) { explanation = false } } } }.presentationDetents([.medium, .large]) }
    }
    private var overview: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 5) { Text(AppLocalization.text("审批拦截率", "Approval block rate")).compact(11).foregroundStyle(.secondary); Text(InterceptMetrics.percent(summary["rate"])).compact(30, weight: .semibold).monospacedDigit().accessibilityIdentifier("intercept-rate") }
                Spacer()
                VStack(alignment: .trailing, spacing: 5) { Text("\(summary["rate_denied"].int.formatted()) / \((summary["rate_denied"].int + summary["rate_allowed"].int).formatted())").compact(15, weight: .medium).monospacedDigit(); Text(AppLocalization.text("拦截 / 完整采样", "Intercept / Full sampling")).compact(10).foregroundStyle(.secondary) }
            }
            if summary["unmeasured"].int > 0 {
                Text(AppLocalization.text("历史 \(summary["unmeasured"].int.formatted()) 次记录缺少完整分母，仅展示次数，不计入拦截率。", "Historical \(summary["unmeasured"].int.formatted()) records lack a complete denominator; only count is shown and not included in interception rate.")).compact(11).foregroundStyle(.secondary).accessibilityIdentifier("intercept-incomplete-history")
            }
            if let measured = WireDate.parse(summary["measured_since"].string) {
                Text(AppLocalization.text("完整采样起于 \(measured.formatted(date: .abbreviated, time: .shortened))", "Full sampling begins at \(measured.formatted(date: .abbreviated, time: .shortened))")).compact(10).foregroundStyle(.secondary)
            } else if summary["rate"] == .null { Text(AppLocalization.text("等待完整审批采样", "Waiting for full approval sampling")).compact(11).foregroundStyle(.secondary) }
            GeometryReader { g in ZStack(alignment: .leading) { Capsule().fill(Color.blue.opacity(0.10)); Capsule().fill(Color.orange).frame(width: g.size.width * (InterceptMetrics.rate(summary["rate"]) ?? 0)) } }.frame(height: 5)
            HStack(spacing: 0) {
                metric(AppLocalization.text("受影响 Task", "Affected Task"), summary["affected_tasks"].int)
                Divider().frame(height: 27)
                metric(AppLocalization.text("待审批", "Pending approval"), summary["pending"].int)
                Divider().frame(height: 27)
                metric(AppLocalization.text("结果未知", "Result unknown"), summary["unknown"].int)
            }
        }.padding(16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
    }
    private func metric(_ label: String, _ value: Int) -> some View { VStack(alignment: .leading, spacing: 5) { Text(label).compact(10).foregroundStyle(.secondary); Text(value.formatted()).compact(16, weight: .semibold).monospacedDigit() }.frame(maxWidth: .infinity, alignment: .center) }
    private var trend: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(AppLocalization.text("拦截率趋势", "Interception rate trend")).compact(12, weight: .semibold)
            if model.response["trend"].array.contains(where: { InterceptMetrics.rate($0["rate"]) != nil }) {
                Chart {
                    ForEach(model.response["trend"].array, id: \.self) { point in
                        if let value = InterceptMetrics.rate(point["rate"]), let from = WireDate.parse(model.response["from"].string) {
                            let date = from.addingTimeInterval(Double(point["bucket"].int) * (Double(model.hours) ?? 24) * 3600 / 24)
                            PointMark(x: .value(AppLocalization.text("时间", "Time"), date), y: .value(AppLocalization.text("拦截率", "Block Rate"), value)).foregroundStyle(.orange).symbolSize(22)
                            // Buckets without resolved decisions remain gaps rather than zeroes.
                            // 没有明确审批结果的时间段保持空白，不视为零。
                            BarMark(x: .value(AppLocalization.text("时间", "Time"), date), y: .value(AppLocalization.text("拦截率", "Block Rate"), value), width: .fixed(4)).foregroundStyle(.orange.opacity(0.35))
                        }
                    }
                }.chartXScale(domain: (WireDate.parse(model.response["from"].string) ?? Date().addingTimeInterval(-86400))...(WireDate.parse(model.response["as_of"].string) ?? Date()))
                    .chartXAxis { AxisMarks(values: .automatic(desiredCount: 3)) { value in AxisGridLine(); AxisValueLabel { if let date = value.as(Date.self) { if model.hours == "168" { Text(date, format: .dateTime.month(.twoDigits).day(.twoDigits)) } else { Text(date, format: .dateTime.hour().minute()) } } } } }
                    .chartYScale(domain: 0...1).chartYAxis { AxisMarks(position: .leading, values: [0.0, 0.5, 1.0]) { value in AxisGridLine(); AxisValueLabel { if let n = value.as(Double.self) { Text("\(Int(n * 100))%") } } } }.frame(height: 105).accessibilityLabel(AppLocalization.text("所选范围内的审批拦截率趋势", "Approval interception rate trend within selected range"))
            } else { Text(AppLocalization.text("暂无明确审批结果", "No clear approval result yet")).compact(12).foregroundStyle(.secondary).frame(height: 60) }
        }.padding(14).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }
    private var breakdown: some View {
        VStack(spacing: 10) {
            ForEach(model.response["sources"].array, id: \.self) { item in HStack { Text(InterceptMetrics.source(item["source"].string)).compact(12, weight: .medium); Spacer(); Text(AppLocalization.text("\(item["rate_denied"].int) / \(item["rate_denied"].int + item["rate_allowed"].int) 完整采样", "\(item["rate_denied"].int) / \(item["rate_denied"].int + item["rate_allowed"].int) Full Sampling")).compact(11).foregroundStyle(.secondary); Text(InterceptMetrics.percent(item["rate"])).compact(12, weight: .semibold).monospacedDigit().frame(width: 57, alignment: .trailing) } }
        }.padding(14).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }
    private var affectedTasks: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack { Text(AppLocalization.text("受影响任务", "Affected Task")).compact(13, weight: .semibold); Spacer(); Text(AppLocalization.text("\(model.totalTasks) 个", "\(model.totalTasks) items")).compact(11).foregroundStyle(.secondary) }
            LazyVStack(spacing: 0) {
                ForEach(model.tasks) { task in
                    NavigationLink { InterceptRecordsView(source: source, taskID: task.id, hours: model.hours) } label: {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack { Text(task.name).compact(13, weight: .medium).lineLimit(2); Spacer(); Text(InterceptMetrics.percent(task.raw["rate"])).compact(13, weight: .semibold).foregroundStyle(.orange).monospacedDigit() }
                            HStack { Text(AppLocalization.text("#\(task.id) · 拦截 \(task.raw["denied"].int) 次", "#\(task.id) · Intercepted \(task.raw["denied"].int) times")); Spacer(); Text(displayTime(task.raw["last_denied"].string)); Image(systemName: "chevron.right").font(.system(size: 9)) }.compact(10).foregroundStyle(.secondary)
                        }.padding(14).contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityIdentifier("intercept-task-\(task.id)")
                    if task.id != model.tasks.last?.id { Divider().padding(.leading, 14) }
                }
            }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
            if model.tasks.count < model.totalTasks { Button(AppLocalization.text("加载更多任务 · \(model.tasks.count) / \(model.totalTasks)", "Load more tasks · \(model.tasks.count) / \(model.totalTasks)")) { Task { await model.load(app, source: source, taskID: taskID, more: true) } }.compact(12).frame(maxWidth: .infinity, minHeight: 44).disabled(model.loading) }
            if model.tasks.isEmpty && !model.loading { Text(AppLocalization.text("此范围没有被审批拦截的 Task。", "No Task was intercepted within this range.")).compact(12).foregroundStyle(.secondary).padding(.vertical, 8) }
            if summary["unassigned_denied"].int > 0 { Text(AppLocalization.text("另有 \(summary["unassigned_denied"].int) 次独立会话拦截，可在审批记录查看。", "Additionally, \(summary["unassigned_denied"].int) independent session intercepts are available in the approval records.")).compact(11).foregroundStyle(.secondary) }
        }
    }
}

@MainActor @Observable final class InterceptRecordsModel {
    var items: [InterceptRecord] = []
    var outcome = "deny"
    var decisionSource = ""
    var total = 0
    var loading = false
    var error = ""
    private var asOf = ""
    private var before = ""
    private var revision = 0
    var exhausted = false
    var identity: String { outcome + ":" + decisionSource }
    func load(_ app: AppStore, source: RemoteSource, taskID: String?, hours: String, reset: Bool) async {
        guard app.supports(.intercepts, source), !Task.isCancelled, reset || !loading else { return }
        revision += 1; let request = revision
        if reset { items = []; total = 0; asOf = ""; before = ""; exhausted = false }
        loading = true; defer { if request == revision { loading = false } }
        do {
            let response = try await app.fetch(source, "mobile/intercepts/records", query: ["hours": hours, "task_id": taskID ?? "", "outcome": outcome, "source": decisionSource, "as_of": asOf, "before_id": before])
            try Task.checkCancellation(); guard request == revision else { return }
            let incoming = try response["items"].array.map(InterceptRecord.init); let existing = Set(items.map(\.id))
            items += incoming.filter { !existing.contains($0.id) }; total = response["total"].int; asOf = response["as_of"].string; before = incoming.last?.id ?? before; exhausted = incoming.count < 30; error = ""
        } catch is CancellationError {} catch { if request == revision { self.error = app.report(error, source: source) } }
    }
}
struct InterceptRecordsView: View {
    let source: RemoteSource
    let taskID: String?
    let hours: String
    @Environment(AppStore.self) private var app
    @State private var model = InterceptRecordsModel()
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text(taskID.map { AppLocalization.text("Task #\($0) · 审批记录", "Task #\($0) · Approval Record") } ?? AppLocalization.text("审批记录", "Approval Records")).compact(21, weight: .bold).padding(.top, 6)
                HStack { Text(AppLocalization.text("\(source.name) · \(hours == "168" ? "7 天" : hours + " 小时")", "\(source.name) · \(hours == "168" ? "7 days" : hours + " hours")")); Spacer(); Text(AppLocalization.text("\(model.total.formatted()) 条", "\(model.total.formatted()) items")) }.compact(11).foregroundStyle(.secondary)
                FilterStrip(value: $model.outcome, options: [("deny", AppLocalization.text("已拦截", "Blocked")), ("allow", AppLocalization.text("已放行", "Allowed")), ("pending", AppLocalization.text("待审批", "Pending approval")), ("unknown", AppLocalization.text("未知", "Unknown")), ("", AppLocalization.text("全部", "All"))])
                Picker(AppLocalization.text("审批来源", "Approval Source"), selection: $model.decisionSource) { Text(AppLocalization.text("全部", "All")).tag(""); Text(AppLocalization.text("范围", "Scope")).tag("scope"); Text(AppLocalization.text("规则", "Rule")).tag("rule"); Text(AppLocalization.text("模型", "Model")).tag("model"); Text(AppLocalization.text("未知", "Unknown")).tag("unknown") }.pickerStyle(.segmented)
                InlineError(message: model.error) { Task { await load(reset: model.items.isEmpty) } }
                LazyVStack(spacing: 0) {
                    ForEach(model.items) { record in
                        NavigationLink { InterceptDetailView(source: source, recordID: record.id) } label: { InterceptRow(record: record).padding(14).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityIdentifier("intercept-record-\(record.id)")
                        if record.id != model.items.last?.id { Divider().padding(.leading, 14) }
                    }
                }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                if model.loading { ProgressView().frame(maxWidth: .infinity).padding() }
                else if model.items.isEmpty && model.error.isEmpty { ContentUnavailableView(AppLocalization.text("没有匹配的审批记录", "No matching approval record"), systemImage: "checkmark.shield", description: Text(AppLocalization.text("可切换审批结果或来源。", "Switch approval result or source."))) }
                if !model.exhausted && !model.items.isEmpty { Button(AppLocalization.text("加载更多 · \(model.items.count) / \(model.total)", "Load more · \(model.items.count) / \(model.total)")) { Task { await load(reset: false) } }.compact(12).frame(maxWidth: .infinity, minHeight: 44).disabled(model.loading).accessibilityIdentifier("intercept-load-more") }
            }.padding(.horizontal, 18).padding(.bottom, 20)
        }.background(Color(.systemGroupedBackground)).navigationBarTitleDisplayMode(.inline)
            .task(id: model.identity) { await load(reset: true) }.refreshable { await load(reset: true) }
    }
    private func load(reset: Bool) async { await model.load(app, source: source, taskID: taskID, hours: hours, reset: reset) }
}
struct InterceptRow: View {
    let record: InterceptRecord
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack { Text(record.raw["tool_name"].string).compact(13, weight: .semibold).lineLimit(1); Spacer(); Text(record.label).compact(10, weight: .medium).foregroundStyle(record.raw["outcome"].string == "deny" ? Color.orange : Color.secondary) }
            Text(record.raw["reason"].string.isEmpty ? AppLocalization.text("未记录原因", "No recorded reason") : record.raw["reason"].string).compact(12).lineLimit(3).foregroundStyle(.secondary)
            HStack { Text(record.taskID.isEmpty ? record.taskName : "#\(record.taskID) · \(record.taskName)").lineLimit(1); Spacer(); Text(InterceptMetrics.source(record.raw["source"].string)); Image(systemName: "chevron.right").font(.system(size: 9)) }.compact(10).foregroundStyle(.tertiary)
            Text(displayTime(record.raw["created_at"].string)).compact(10).foregroundStyle(.tertiary)
        }
    }
}
struct InterceptDetailView: View {
    let source: RemoteSource
    let recordID: String
    @Environment(AppStore.self) private var app
    @State private var record: InterceptRecord?
    @State private var error = ""
    var body: some View {
        List {
            if let record {
                Section {
                    HStack { Text(record.raw["tool_name"].string).compact(19, weight: .semibold); Spacer(); Text(record.label).compact(11).foregroundStyle(.orange) }
                    Text(AppLocalization.text("\(source.name) · 审批 #\(recordID)", "\(source.name) · Approval #\(recordID)")).compact(11).foregroundStyle(.secondary)
                }
                Section(AppLocalization.text("拦截与审批原因", "Block and approval reason")) { Text(record.raw["reason"].string.isEmpty ? AppLocalization.text("未记录原因", "No recorded reason") : record.raw["reason"].string).compact(13).textSelection(.enabled) }
                Section(AppLocalization.text("关联信息", "Related information")) {
                    LabeledContent(AppLocalization.text("审批来源", "Approval Source"), value: InterceptMetrics.source(record.raw["source"].string))
                    if !record.raw["rule_name"].string.isEmpty { LabeledContent(AppLocalization.text("命中规则", "Rule matched"), value: record.raw["rule_name"].string) }
                    LabeledContent("Agent", value: record.raw["agent_name"].string)
                    LabeledContent(AppLocalization.text("审批发生", "Approval occurred"), value: WireDate.parse(record.raw["created_at"].string)?.formatted(date: .abbreviated, time: .standard) ?? AppLocalization.text("未知", "Unknown"))
                    if record.canOpenTask { NavigationLink { InterceptTaskDestination(source: source, taskID: record.taskID) } label: { Label(AppLocalization.text("查看 Task #\(record.taskID)", "View Task #\(record.taskID)"), systemImage: "checklist") }.accessibilityIdentifier("intercept-open-task") }
                    else { LabeledContent("Task", value: record.taskID.isEmpty ? AppLocalization.text("独立会话", "Independent session") : AppLocalization.text("#\(record.taskID) · 已归档或不可用", "#\(record.taskID) · Archived or unavailable")) }
                }.compact(12)
                Section(AppLocalization.text("调用参数", "Call parameters")) { Text(record.raw["input_preview"].string).font(.system(size: 11, design: .monospaced)).textSelection(.enabled); if record.raw["input_truncated"].bool { Text(AppLocalization.text("参数较长，仅展示前 16,000 字符。", "Parameter is long; only showing first 16,000 characters.")).compact(10).foregroundStyle(.secondary) } }
                Section(AppLocalization.text("执行结果", "Execution result")) {
                    Text(record.raw["outcome"].string == "deny" ? AppLocalization.text("已阻止执行", "Execution blocked") : ["not_executed":AppLocalization.text("未执行", "Not executed"), "awaiting_result":AppLocalization.text("等待执行结果", "Waiting for execution result"), "succeeded":AppLocalization.text("执行成功", "Execution succeeded"), "failed":AppLocalization.text("执行失败", "Execution failed"), "unknown":AppLocalization.text("未记录执行结果", "Execution result not recorded")][record.raw["execution_status"].string] ?? record.raw["execution_status"].string).compact(12)
                    if !record.raw["output_preview"].string.isEmpty { DisclosureGroup(AppLocalization.text("查看已记录的输出", "View recorded output")) { Text(record.raw["output_preview"].string).font(.system(size: 11, design: .monospaced)).textSelection(.enabled); if record.raw["output_truncated"].bool { Text(AppLocalization.text("输出已截断", "Output truncated")).compact(10).foregroundStyle(.secondary) } }.compact(12) }
                }
            } else if error.isEmpty { ProgressView(AppLocalization.text("读取审批记录…", "Loading approval records…")) }
            InlineError(message: error) { Task { await load() } }
        }.navigationTitle(AppLocalization.text("审批详情", "Approval details")).navigationBarTitleDisplayMode(.inline).task { await load() }
    }
    private func load() async { do { record = try InterceptRecord(await app.fetch(source, "mobile/intercepts/records/\(recordID)")); error = "" } catch is CancellationError {} catch { self.error = app.report(error, source: source) } }
}
struct InterceptTaskDestination: View {
    let source: RemoteSource
    let taskID: String
    @Environment(AppStore.self) private var app
    @State private var task: TaskRecord?
    @State private var error = ""
    var body: some View { Group { if let task { TaskDetailView(source: source, task: task) } else if error.isEmpty { ProgressView(AppLocalization.text("读取 Task…", "Loading Task…")) } else { InlineError(message: error) { Task { await load() } }.padding() } }.task { await load() } }
    private func load() async { do { task = try TaskRecord(await app.fetch(source, "tasks/\(taskID)")); error = "" } catch is CancellationError {} catch { self.error = app.report(error, source: source) } }
}
