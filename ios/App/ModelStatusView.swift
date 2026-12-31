import SwiftUI
import Charts
import Observation

@MainActor @Observable final class ModelStatusModel {
    var response: JSONValue = .null
    var items: [ModelCallRecord] = []
    var hours = "1"
    var loading = false
    var error = ""
    var updated: Date?
    private var revision = 0
    func load(_ app: AppStore, source: RemoteSource, taskID: String?) async {
        guard app.supports(.modelTelemetry, source), !Task.isCancelled else { return }; revision += 1; let request = revision; loading = true
        defer { if request == revision { loading = false } }
        do {
            let result = try await app.fetch(source, "llm/telemetry", query: ModelTelemetry.query(hours: hours, taskID: taskID))
            try Task.checkCancellation(); guard revision == request else { return }
            items = try result["items"].array.map(ModelCallRecord.init); response = result; error = ""; updated = Date()
        } catch is CancellationError {} catch { if request == revision { self.error = app.report(error, source: source) } }
    }
}

struct ModelStatusView: View {
    let source: RemoteSource
    let taskID: String?
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = ModelStatusModel()
    @State private var explanation = false
    @State private var visible = false
    @Environment(\.dismiss) private var dismiss
    private var summary: JSONValue { model.response["summary"] }
    private var modelGroups: [JSONValue] { model.response["providers"].array }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 15) {
                HStack {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(taskID.map { AppLocalization.text("Task #\($0) · 模型状态", "Task #\($0) · Model status") } ?? AppLocalization.text("模型状态", "Model status")).compact(23, weight: .bold)
                        Text(app.demoMode ? AppLocalization.text("演示模式 · 最近已结束的调用", "Demo mode · Most recent completed call") : AppLocalization.text("\(source.name) · 最近已结束的调用", "\(source.name) · Most recent completed call")).compact(11).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.loading { ProgressView().controlSize(.small) }
                }.padding(.top, 6)
                Picker(AppLocalization.text("时间范围", "Time Range"), selection: $model.hours) { Text(AppLocalization.text("1 小时", "1 hour")).tag("1"); Text(AppLocalization.text("6 小时", "6 hours")).tag("6"); Text(AppLocalization.text("24 小时", "24 hours")).tag("24") }.pickerStyle(.segmented).accessibilityIdentifier("model-time-window")
                InlineError(message: model.error) { Task { await model.load(app, source: source, taskID: taskID) } }
                HStack(spacing: 0) {
                    metric(AppLocalization.text("TTFT 中位数", "TTFT median"), value: ModelTiming.label(summary["p50_ms"]))
                    Divider().frame(height: 32)
                    metric("TTFT P95", value: ModelTiming.label(summary["p95_ms"]))
                    Divider().frame(height: 32)
                    metric(AppLocalization.text("有效采样", "Valid samples"), value: "\(summary["ttft_samples"].int)", suffix: "/ \(summary["calls"].int)")
                }.padding(.vertical, 16).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                if model.items.contains(where: { $0.ttft != nil }) { trend }
                HStack {
                    Text(AppLocalization.text("最近最多 200 次 · \(summary["errors"].int) 次失败", "Most recent up to 200 times · \(summary["errors"].int) failures")).compact(11).foregroundStyle(.secondary)
                    Spacer()
                    Button(AppLocalization.text("指标说明", "Metric explanation"), systemImage: "info.circle") { explanation = true }.compact(11).frame(minHeight: 35)
                }
                if !modelGroups.isEmpty { groupsByModel }
                HStack { Text(AppLocalization.text("调用明细", "Call Details")).compact(13, weight: .semibold); Spacer(); Text(model.updated == nil ? AppLocalization.text("等待同步", "Waiting for sync") : AppLocalization.text("每 10 秒更新", "Updates every 10 seconds")).compact(10).foregroundStyle(.secondary) }
                LazyVStack(spacing: 0) {
                    ForEach(model.items) { call in
                        NavigationLink { ModelCallDetailView(source: source, call: call) } label: { callRow(call).padding(13).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityIdentifier("model-call-\(call.id)")
                        if call.id != model.items.last?.id { Divider().padding(.leading, 13) }
                    }
                }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
                if model.items.isEmpty && !model.loading && model.error.isEmpty { ContentUnavailableView(AppLocalization.text("此时间范围暂无模型调用", "No model calls in this time range"), systemImage: "waveform.path.ecg", description: Text(AppLocalization.text("新调用结束后会自动显示；可切换到更长的时间范围。", "Will automatically display after new call ends; switch to a longer time range to view."))) }
            }.padding(16)
        }.background(Color(.systemGroupedBackground))
            .navigationTitle(AppLocalization.text("模型状态", "Model status")).navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
            .refreshable { await model.load(app, source: source, taskID: taskID) }
            .onAppear { visible = true }.onDisappear { visible = false }
            .onChange(of: model.hours) { _, _ in model.items = []; model.response = .null; model.updated = nil }
            .onChange(of: app.supports(.modelTelemetry, source)) { _, enabled in if !enabled { dismiss() } }
            .task(id: "\(app.supports(.modelTelemetry, source))-\(model.hours)-\(visible)-\(scene)-\(app.authRevision)") {
                guard visible, scene == .active, app.supports(.modelTelemetry, source) else { return }
                while app.supports(.modelTelemetry, source), !Task.isCancelled { await model.load(app, source: source, taskID: taskID); do { try await Task.sleep(for: .seconds(10)) } catch { return } }
            }
            .sheet(isPresented: $explanation) { NavigationStack { List {
                Section(AppLocalization.text("TTFT · 首 Token 时间", "TTFT · First Token Time")) { Text(AppLocalization.text("从 ARTEX 开始调用模型，到收到第一段正文、思考或工具调用输出。包含连接、排队与重试等待，不包含手机网络或逐字动画。", "From ARTEX initiating model call to receiving the first output of content, thinking, or tool call. Includes connection, queuing, and retry waits. Does not include mobile network latency or character-by-character animation.")).compact(13) }
                Section(AppLocalization.text("统计范围", "Statistical Range")) { Text(AppLocalization.text("所选时间内最近最多 200 次已结束调用。P50 为中位数，P95 为第 95 百分位。缺少 TTFT 的调用不参与耗时统计。", "Up to the latest 200 completed calls in the selected period. P50 is the median and P95 is the 95th percentile. Calls with missing TTFT are excluded from timing statistics.")).compact(13) }
            }.navigationTitle(AppLocalization.text("指标说明", "Metric explanation")).navigationBarTitleDisplayMode(.inline).toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("完成", "Done")) { explanation = false } } } }.presentationDetents([.medium, .large]) }
    }
    private func metric(_ label: String, value: String, suffix: String = "") -> some View {
        VStack(alignment: .leading, spacing: 7) { Text(label).compact(10).foregroundStyle(.secondary); HStack(alignment: .firstTextBaseline, spacing: 3) { Text(value).compact(19, weight: .semibold).monospacedDigit(); if !suffix.isEmpty { Text(suffix).compact(10).foregroundStyle(.tertiary) } } }.frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 12)
    }
    private var trend: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack { Text(AppLocalization.text("首 Token 延迟", "First Token Latency")).compact(12, weight: .semibold); Spacer(); Text(AppLocalization.text("秒", "seconds")).compact(10).foregroundStyle(.secondary) }
            Chart {
                ForEach(model.items.reversed()) { call in
                    if let value = call.ttft, let date = call.timestamp {
                        LineMark(x: .value(AppLocalization.text("时间", "Time"), date), y: .value("TTFT", value / 1000)).foregroundStyle(Color.blue.opacity(0.45)).lineStyle(StrokeStyle(lineWidth: 1))
                        PointMark(x: .value(AppLocalization.text("时间", "Time"), date), y: .value("TTFT", value / 1000)).foregroundStyle(call.raw["status"].string == "error" ? Color.orange : Color.blue).symbolSize(13)
                    }
                }
            }.frame(height: 125).chartYAxis { AxisMarks(position: .leading) }.accessibilityLabel(AppLocalization.text("最近模型调用的 TTFT 趋势", "TTFT trend of recent model calls"))
        }.padding(14).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }
    private var groupsByModel: some View {
        VStack(alignment: .leading, spacing: 11) {
            Text(AppLocalization.text("按模型统计", "By model")).compact(13, weight: .semibold)
            VStack(spacing: 0) {
                ForEach(Array(modelGroups.enumerated()), id: \.offset) { index, item in
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item["model"].string).compact(13, weight: .semibold).lineLimit(2)
                            Text(AppLocalization.text("有效采样 \(item["ttft_samples"].int)", "Samples \(item["ttft_samples"].int)")).compact(10).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        VStack(alignment: .trailing, spacing: 5) { Text(ModelTiming.label(item["p50_ms"])).compact(14, weight: .semibold).monospacedDigit(); Text(AppLocalization.text("P50 · \(item["calls"].int) 次", "P50 · \(item["calls"].int) times")).compact(10).foregroundStyle(.secondary) }
                    }.padding(13)
                    if index < modelGroups.count - 1 { Divider().padding(.leading, 13) }
                }
            }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
        }
    }
    private func callRow(_ call: ModelCallRecord) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack { Text(call.model).compact(12, weight: .semibold).lineLimit(1).truncationMode(.middle); Spacer(minLength: 8); Text(call.ttftLabel).compact(12, weight: .semibold).foregroundStyle(call.ttft == nil ? Color.secondary : Color.blue).monospacedDigit() }
            HStack { Text(call.raw["status"].string); Spacer(); Text(AppLocalization.text("总耗时 \(ModelTiming.label(call.raw["latency_ms"]))", "Total duration \(ModelTiming.label(call.raw["latency_ms"]))")) }.compact(11).foregroundStyle(.secondary)
            HStack(spacing: 5) { Circle().fill(call.raw["status"].string == "error" ? Color.orange : Color.green).frame(width: 4, height: 4); if !call.raw["task_id"].string.isEmpty { Text("#\(call.raw["task_id"].string)") }; Spacer(); Text(displayTime(call.raw["ts"].string)); Image(systemName: "chevron.right").font(.system(size: 9)) }.compact(10).foregroundStyle(.tertiary)
        }
    }
}

struct ModelCallDetailView: View {
    let source: RemoteSource
    let call: ModelCallRecord
    var body: some View {
        List {
            Section {
                Text(call.model).compact(18, weight: .semibold).textSelection(.enabled)
                Text(AppLocalization.text("\(source.name) · 调用 #\(call.id)", "\(source.name) · call #\(call.id)")).compact(11).foregroundStyle(.secondary)
            }
            Section(AppLocalization.text("耗时", "Duration")) {
                LabeledContent("TTFT", value: call.ttftLabel)
                LabeledContent(AppLocalization.text("总耗时", "Total duration"), value: ModelTiming.label(call.raw["latency_ms"]))
                LabeledContent(AppLocalization.text("结果", "result"), value: call.raw["status"].string)
            }.compact(13)
            Section(AppLocalization.text("调用信息", "Call Info")) { field("Task", call.raw["task_id"].string); field(AppLocalization.text("结束时间", "End Time"), call.timestamp?.formatted(date: .abbreviated, time: .standard) ?? call.raw["ts"].string); LabeledContent(AppLocalization.text("输入 / 输出 Token", "Input / Output Tokens"), value: "\(call.raw["input_tokens"].int.formatted()) / \(call.raw["output_tokens"].int.formatted())").compact(12) }
        }.navigationTitle(AppLocalization.text("模型调用", "Model Call")).navigationBarTitleDisplayMode(.inline)
    }
    private func field(_ title: String, _ value: String) -> some View { VStack(alignment: .leading, spacing: 5) { Text(title).compact(11).foregroundStyle(.secondary); Text(value.isEmpty ? AppLocalization.text("未返回", "Not Returned") : value).compact(13).textSelection(.enabled) } }
}
