import SwiftUI

extension String {
    var nonemptyMetric: String { isEmpty ? "—" : self }
}

private enum OverviewFeed: CaseIterable {
    case task, workers, findings, assets

    func request(for id: String) -> (String, [String: String]) {
        switch self {
        case .task: ("tasks/\(id)", [:])
        case .workers: ("exploration/intents", ["task": id, "limit": "4"])
        case .findings: ("exploration/findings", ["task": id])
        case .assets: ("assets/counts", ["task_id": id])
        }
    }
}

struct TaskOverviewView: View {
    let source: RemoteSource
    @State var task: TaskRecord
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var visible = false
    @State private var revision = 0
    @State private var errors: [OverviewFeed: String] = [:]
    @State private var workers: [SessionDescriptor]?
    @State private var findings: [FindingRecord]?
    @State private var assetCounts: JSONValue?
    @ScaledMetric(relativeTo: .caption) private var numberSize = 19
    private let levels = ["critical", "high", "medium", "low"]
    private let levelNames = [AppLocalization.text("严重", "Critical"), AppLocalization.text("高危", "High"), AppLocalization.text("中危", "Medium"), AppLocalization.text("低危", "Low")]
    private let colors: [Color] = [.red, .orange, .yellow, .blue]

    var body: some View {
        Group {
            if app.hasCredential(source) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        header
                        riskCard
                        workerCard
                        assetCard
                        taskContext
                    }.padding(.horizontal, 16).padding(.bottom, 22)
                }.refreshable { await refresh() }
            } else { SignInPrompt(source: source) }
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle(AppLocalization.text("任务概览", "Task overview")).navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .onAppear { visible = true }.onDisappear { visible = false }
        .task(id: "\(visible)-\(scene)-\(app.authRevision)") {
            guard visible, scene == .active, app.hasCredential(source) else { return }
            while !Task.isCancelled {
                await refresh()
                do { try await Task.sleep(for: .seconds(task.canPause ? 30 : 60)) } catch { return }
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .firstTextBaseline) {
                Text(task.name).compact(18, weight: .semibold)
                Spacer()
                StatusBadge(value: task.status)
            }
            Text("\(source.name) · Task #\(task.id)").compact(11).foregroundStyle(.secondary)
            HStack(spacing: 18) {
                summaryMetric(AppLocalization.text("已达成目标", "Goal achieved"), task.raw["goals_met"].string.nonemptyMetric + " / " + task.raw["goals_total"].string.nonemptyMetric)
                summaryMetric(AppLocalization.text("运行中 Worker", "Running Worker"), task.raw["in_flight"].string.nonemptyMetric)
                summaryMetric("Findings", task.raw["findings"] == .null ? "—" : task.findingsTotal.formatted())
            }.padding(.top, 3)
            if task.raw["goals_total"].int > 0, task.raw["goals_met"] != .null {
                ProgressView(value: Double(min(max(task.raw["goals_met"].int, 0), task.raw["goals_total"].int)), total: Double(task.raw["goals_total"].int))
                    .accessibilityLabel(AppLocalization.text("目标完成进度", "Goal progress"))
            }
            LabeledContent(AppLocalization.text("最近活动", "Recent activity"), value: task.lastActivityDate?.formatted(date: .abbreviated, time: .shortened) ?? AppLocalization.text("暂无记录", "No records"))
                .compact(11).foregroundStyle(.secondary)
            if !task.raw["llm_failover_reason"].string.isEmpty {
                InlineError(message: task.raw["llm_failover_reason"].string)
            }
            errorMessage(.task)
        }.padding(.vertical, 6)
    }

    private func summaryMetric(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.system(size: numberSize, weight: .semibold)).monospacedDigit()
            Text(label).compact(10).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private var riskCard: some View {
        card(AppLocalization.text("漏洞分布", "Vulnerability Distribution"), icon: "checkmark.shield") {
            HStack(spacing: 4) {
                ForEach(levels.indices, id: \.self) { i in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 4) {
                            Circle().fill(colors[i]).frame(width: 5, height: 5)
                            Text(levelNames[i]).foregroundStyle(.secondary)
                        }.compact(11)
                        Text(task.raw["findings"][levels[i]].string.nonemptyMetric)
                            .compact(17, weight: .semibold).monospacedDigit()
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            Divider()
            HStack {
                Text(AppLocalization.text("最新发现", "Latest findings")).compact(11).foregroundStyle(.secondary)
                Spacer()
                NavigationLink { FindingsView(source: source, taskID: task.id).navigationTitle(AppLocalization.text("任务 Findings", "Task Findings")) } label: {
                    Text(AppLocalization.text("全部 Findings", "All Findings")).compact(11)
                }.accessibilityIdentifier("overview-all-findings")
            }
            if let findings {
                if findings.isEmpty { quiet(AppLocalization.text("暂无发现", "No findings detected")) }
                ForEach(findings) { finding in
                    NavigationLink { FindingDetailView(source: source, finding: finding) } label: {
                        HStack {
                            StatusBadge(value: finding.severity)
                            Text(finding.name).compact(12, weight: .medium).lineLimit(2)
                            if finding.raw["inherited"].bool {
                                Text(AppLocalization.text("继承自 #", "From #") + finding.taskID).compact(11).foregroundStyle(.secondary)
                            }
                            Spacer()
                            chevron
                        }.frame(minHeight: 38).contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityIdentifier("overview-finding-\(finding.id)")
                }
            } else if errors[.findings] == nil { ProgressView().controlSize(.small) }
            errorMessage(.findings)
        }
    }

    private var workerCard: some View {
        card(AppLocalization.text("最近 Worker", "Latest Worker"), icon: "terminal") {
            if let workers {
                if workers.isEmpty { quiet(AppLocalization.text("暂无 Worker 会话", "No Worker sessions")) }
                ForEach(workers) { worker in
                    NavigationLink {
                        SessionDetailView(source: source, taskID: task.id, taskName: task.name, session: worker, currentMain: nil)
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(worker.role).compact(11).foregroundStyle(.secondary)
                                Spacer()
                                StatusBadge(value: worker.status)
                                chevron
                            }
                            Text(worker.title).compact(12, weight: .medium).lineLimit(2)
                        }.frame(minHeight: 44).contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityIdentifier("overview-\(worker.id)")
                }
            } else if errors[.workers] == nil { ProgressView().controlSize(.small) }
            errorMessage(.workers)
        }
    }

    private var assetCard: some View {
        card(AppLocalization.text("关联资产", "Associated Assets"), icon: "shippingbox") {
            if let assetCounts {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), alignment: .leading), count: 3), alignment: .leading, spacing: 12) {
                    ForEach(AssetKind.allCases, id: \.rawValue) { kind in
                        VStack(alignment: .leading, spacing: 3) {
                            Label(kind.title, systemImage: kind.symbol).compact(11).foregroundStyle(.secondary)
                            Text(assetCounts[kind.rawValue].int.formatted()).compact(15, weight: .semibold).monospacedDigit()
                        }
                    }
                }
            } else if errors[.assets] == nil { ProgressView().controlSize(.small) }
            errorMessage(.assets)
        }
    }

    private var taskContext: some View {
        VStack(spacing: 12) {
            card(AppLocalization.text("任务目标", "Task Objective"), icon: "scope") {
                if !task.description.isEmpty, task.description != task.name, task.description != task.goal {
                    Text(task.description).compact(12).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Text(task.goal.isEmpty ? AppLocalization.text("暂无目标", "No targets") : task.goal).compact(13).textSelection(.enabled)
                if !task.raw["source_task_ids"].array.isEmpty {
                    quiet(AppLocalization.text("继承自 ", "Inherited from ") + task.raw["source_task_ids"].array.map { "#" + $0.string }.joined(separator: AppLocalization.text("、", ", ")))
                }
            }
            card(AppLocalization.text("模型用量", "Model Usage"), icon: "waveform.path.ecg") {
                ForEach([("input_tokens", AppLocalization.text("输入 Token", "Input Tokens")), ("output_tokens", AppLocalization.text("输出 Token", "Output Tokens")), ("cache_read_tokens", AppLocalization.text("缓存读取", "Cache Read")), ("cache_write_tokens", AppLocalization.text("缓存写入", "Cache write"))], id: \.0) { key, label in
                    let amount = task.raw["tokens"][key]
                    LabeledContent(label, value: amount == .null ? "—" : amount.int.formatted()).compact(12).monospacedDigit()
                }
                if app.supports(.modelTelemetry, source), ModelTelemetry.validTask(task.id) {
                    Divider()
                    NavigationLink(AppLocalization.text("模型状态", "Model status")) { ModelStatusView(source: source, taskID: task.id) }.compact(12)
                }
            }
        }
    }

    private var chevron: some View { Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary) }
    private func quiet(_ label: String) -> some View { Text(label).compact(12).foregroundStyle(.secondary) }
    @ViewBuilder private func errorMessage(_ feed: OverviewFeed) -> some View {
        if let error = errors[feed] { Text(error).compact(11).foregroundStyle(.orange) }
    }
    private func card<Content: View>(_ title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            Label(title, systemImage: icon).compact(13, weight: .semibold)
            content()
        }.padding(13).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    @MainActor private func refresh() async {
        guard visible, scene == .active, app.hasCredential(source), !Task.isCancelled else { return }
        revision += 1
        let version = revision
        await withTaskGroup(of: Void.self) { group in
            for feed in OverviewFeed.allCases {
                group.addTask { await update(feed, version: version) }
            }
        }
    }

    @MainActor private func update(_ feed: OverviewFeed, version: Int) async {
        let (path, query) = feed.request(for: task.id)
        do {
            let result = try await app.fetch(source, path, query: query)
            try Task.checkCancellation()
            guard visible, scene == .active, revision == version else { return }
            switch feed {
            case .task: task = try TaskRecord(result)
            case .workers:
                guard case let .array(items) = result else { throw APIError.invalidResponse }
                workers = items.prefix(4).map(SessionDescriptor.worker)
            case .findings:
                findings = Array(try FindingRecord.taskRows(result, task: task.id).prefix(3))
            case .assets:
                guard case .object = result else { throw APIError.invalidResponse }
                assetCounts = result
            }
            errors[feed] = nil
        } catch is CancellationError {} catch {
            guard !Task.isCancelled, visible, revision == version else { return }
            errors[feed] = AppLocalization.text("更新失败 · ", "Update failed · ") + app.report(error, source: source)
        }
    }
}
