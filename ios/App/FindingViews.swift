import SwiftUI
import UIKit

struct FindingsView: View {
    let source: RemoteSource?
    let taskID: String?
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = FindingsModel()
    @State private var visible = false
    @State private var filters = false
    @FocusState private var searchFocused: Bool
    var body: some View {
        Group {
            if let source {
                if !app.hasCredential(source) { SignInPrompt(source: source) }
                else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 13) {
                            VStack(alignment: .leading, spacing: 7) {
                                if taskID == nil { HStack(alignment: .firstTextBaseline) { Text("Findings").compact(25, weight: .bold); Spacer(); Text(app.demoMode ? "DEMO" : AppLocalization.text("\(model.total) 项发现", "Discovery for item \(model.total)")).compact(11, weight: .medium).foregroundStyle(.secondary).tracking(1) }.padding(.top, 8); Text(AppLocalization.text("已发现的问题与证据", "Detected issues and evidence")).compact(11).foregroundStyle(.secondary).padding(.bottom, 7) }
                                SearchInput(placeholder: AppLocalization.text("搜索发现、资产或关键词", "Search results: discoveries, assets, or keywords"), text: $model.query, focused: $searchFocused)
                                FilterStrip(value: $model.severity, options: [("", AppLocalization.text("全部", "All")), ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")])
                                HStack {
                                    Button { filters = true } label: { Label(model.status.isEmpty && model.taskFilter.isEmpty ? AppLocalization.text("筛选", "Filter") : AppLocalization.text("已筛选", "Filtered"), systemImage: "line.3.horizontal.decrease") }.frame(minHeight: 44)
                                    Spacer()
                                    Menu { Picker(AppLocalization.text("排序", "Sort"), selection: $model.sort) { Text(AppLocalization.text("最新发现优先", "Newest findings first")).tag("time"); Text(AppLocalization.text("严重程度优先", "Severity priority")).tag("severity") } } label: { Label(model.sort == "severity" ? AppLocalization.text("严重程度", "Severity") : AppLocalization.text("最新发现", "Latest findings"), systemImage: "arrow.up.arrow.down") }.frame(minHeight: 44)
                                }.compact(11)
                            }
                        if let date = model.cachedAt { Text(AppLocalization.text("本机缓存 · \(date.formatted(date: .abbreviated, time: .shortened))", "Local cache · \(date.formatted(date: .abbreviated, time: .shortened))")).compact(11).foregroundStyle(.secondary) }
                        if !model.error.isEmpty { InlineError(message: model.error) { Task { await model.load(app, source: source, taskID: taskID, reset: model.retryReset) } } }
                        LazyVStack(spacing: 0) {
                            ForEach(model.items) { item in NavigationLink(value: item) { FindingRow(item: item).padding(.horizontal, 14).padding(.vertical, 12).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityIdentifier("finding-\(item.id)"); if item.id != model.items.last?.id { Divider().padding(.leading, 14) } }
                        }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                            if model.loading { ProgressView(AppLocalization.text("加载 Findings…", "Loading Findings…")) }
                            if model.items.count < model.total && !model.loading { Button(AppLocalization.text("加载更多 · \(model.items.count) / \(model.total)", "Load more · \(model.items.count) / \(model.total)")) { Task { await model.load(app, source: source, taskID: taskID, reset: false) } }.frame(minHeight: 44) }
                            if model.items.isEmpty && !model.loading && model.error.isEmpty { ContentUnavailableView(AppLocalization.text("暂无匹配的 Findings", "No matching Findings"), systemImage: "checkmark.shield") }
                        }.padding(.horizontal, 18).padding(.bottom, 18)
                    }.background(Color(.systemGroupedBackground))
                        .modifier(SearchListKeyboardBehavior(focused: $searchFocused))
                        .refreshable { await model.load(app, source: source, taskID: taskID, reset: true) }
                }
            } else { ContentUnavailableView(AppLocalization.text("添加远程源", "Add Remote Source"), systemImage: "server.rack") }
        }
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $filters) { NavigationStack { Form { Picker(AppLocalization.text("处理状态", "Processing status"), selection: $model.status) { Text(AppLocalization.text("全部状态", "All statuses")).tag(""); ForEach(["pending", "in_progress", "confirmed", "resolved", "fixed", "false_positive", "ignored", "duplicate", "risk_accepted"], id: \.self) { Text(StatusLabel.text($0)).tag($0) } }; if taskID == nil { TextField(AppLocalization.text("按 Task ID 筛选", "Filter by Task ID"), text: $model.taskFilter).keyboardType(.numberPad) }; Button(AppLocalization.text("清除筛选", "Clear Filter")) { model.status = ""; model.taskFilter = "" } }.navigationTitle(AppLocalization.text("筛选 Findings", "Filter Findings")).navigationBarTitleDisplayMode(.inline).toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("完成", "Done")) { filters = false } } } }.presentationDetents([.medium, .large]) }
        .toolbar { if taskID == nil { ToolbarItem(placement: .topBarLeading) { SourceMenu() } } }
        .navigationDestination(for: FindingRecord.self) { finding in if let source { FindingDetailView(source: source, finding: finding) } }
        .onAppear { visible = true }.onDisappear { visible = false }
        .task(id: "\(model.identity)-\(visible)-\(scene)-\(app.authRevision)") {
            guard visible, scene == .active, let source, app.hasCredential(source) else { return }
            do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
            await model.load(app, source: source, taskID: taskID, reset: true, force: false)
        }
    }
}

struct FindingRow: View {
    let item: FindingRecord
    var body: some View { VStack(alignment: .leading, spacing: 4) {
        HStack { StatusBadge(value: item.severity); Spacer(); Text(StatusLabel.text(item.status)).compact(11).foregroundStyle(.secondary) }
        Text(item.name).compact(13, weight: .semibold).lineLimit(2)
        if !item.assetText.isEmpty { Text(item.assetText).compact(11).foregroundStyle(.secondary).lineLimit(1) }
        HStack {
            if item.raw["inherited"].bool { Text(AppLocalization.text("继承自", "Inherited from")) }
            Text(item.taskID.isEmpty ? AppLocalization.text("原任务不可用", "Original task unavailable") : "Task #\(item.taskID)"); Spacer(); Text(displayTime(item.raw["ts"].string)); Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary) }.compact(11).foregroundStyle(.secondary)
    }.padding(.vertical, 3) }
}

struct FindingDetailView: View {
    let source: RemoteSource
    @State var finding: FindingRecord
    @Environment(AppStore.self) private var app
    @State private var error = ""
    @State private var task: TaskRecord?
    @State private var copied = ""
    var body: some View {
        List {
            Section {
                FindingSelectableText(text: finding.name, size: 19, weight: .semibold, markdown: false)
                HStack { StatusBadge(value: finding.severity); StatusBadge(value: finding.status) }
                Text("\(source.name) · Finding #\(finding.id)").compact(11).foregroundStyle(.secondary)
            }
            InlineError(message: error) { Task { await load() } }
            Section { FindingSelectableText(text: finding.raw["summary"].string) } header: { copyHeader(AppLocalization.text("摘要", "Summary"), key: "summary", text: finding.raw["summary"].string) }
            if !finding.assetText.isEmpty { Section { FindingSelectableText(text: finding.assetText, size: 12, markdown: false) } header: { copyHeader(AppLocalization.text("受影响资产", "Affected assets"), key: "assets", text: finding.assetText) } }
            Section {
                FindingSelectableText(text: finding.raw["evidence"].string.isEmpty ? AppLocalization.text("暂无文本证据", "No textual evidence available") : finding.raw["evidence"].string)
                LabeledContent(AppLocalization.text("关联流量", "Related traffic"), value: AppLocalization.text("\(finding.raw["traffic_count"].int) 条", "\(finding.raw["traffic_count"].int) items")).compact(12)
            } header: { copyHeader(AppLocalization.text("证据", "Evidence"), key: "evidence", text: finding.raw["evidence"].string) }
            Section {
                if finding.raw["report_stale"].bool { Label(AppLocalization.text("报告尚未包含最新证据", "Report does not yet include the latest evidence"), systemImage: "exclamationmark.clock").compact(12).foregroundStyle(.orange) }
                FindingSelectableText(text: finding.raw["report"].string.isEmpty ? AppLocalization.text("暂无报告", "No report available") : finding.raw["report"].string)
            } header: { copyHeader(AppLocalization.text("报告", "Report"), key: "report", text: finding.raw["report"].string) }
            Section(AppLocalization.text("来源", "Source")) {
                if finding.raw["inherited"].bool { Text(AppLocalization.text("继承发现 · 原始 Task #\(finding.raw["source_task_id"].string)", "Inherited finding · Original Task #\(finding.raw["source_task_id"].string)")).compact(12) }
                if finding.taskID.isEmpty { Text(AppLocalization.text("原任务已删除或不可用，Finding 仍可阅读。", "Original task has been deleted or is unavailable, finding remains readable.")).compact(12).foregroundStyle(.secondary) }
                else { Button(AppLocalization.text("查看 Task #\(finding.taskID)", "View Task #\(finding.taskID)"), systemImage: "checklist") { Task { do { task = try TaskRecord(await app.fetch(source, "tasks/\(finding.taskID)")) } catch { self.error = app.report(error, source: source) } } }.frame(minHeight: 44) }
            }
        }.listStyle(.insetGrouped).navigationTitle("Finding").navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { copy(allText, key: "all") } label: { Label(copied == "all" ? AppLocalization.text("已复制", "Copied") : AppLocalization.text("复制全部", "Copy all"), systemImage: copied == "all" ? "checkmark" : "doc.on.doc") }
                    .accessibilityIdentifier("finding-copy-all")
            }
        }
        .task(id: copied) { guard !copied.isEmpty else { return }; do { try await Task.sleep(for: .seconds(2)); copied = "" } catch {} }
        .refreshable { await load() }.task { await load() }
        .navigationDestination(item: $task) { TaskDetailView(source: source, task: $0) }
    }
    private var allText: String {
        var sections = ["# \(finding.name)", AppLocalization.text("\(source.name) · Finding #\(finding.id)\n严重程度：\(StatusLabel.text(finding.severity))\n状态：\(StatusLabel.text(finding.status))", "\(source.name) · Finding #\(finding.id)\nSeverity: \(StatusLabel.text(finding.severity))\nStatus: \(StatusLabel.text(finding.status))")]
        if !finding.taskID.isEmpty { sections.append("Task #\(finding.taskID)") }
        for (title, text) in [(AppLocalization.text("摘要", "Summary"), finding.raw["summary"].string), (AppLocalization.text("受影响资产", "Affected assets"), finding.assetText), (AppLocalization.text("证据", "Evidence"), finding.raw["evidence"].string), (AppLocalization.text("报告", "Report"), finding.raw["report"].string)] where !text.isEmpty {
            sections.append("## \(title)\n\n\(text)")
        }
        sections.append(AppLocalization.text("关联流量：\(finding.raw["traffic_count"].int) 条", "Associated traffic: \(finding.raw["traffic_count"].int) items"))
        if finding.raw["report_stale"].bool { sections.append(AppLocalization.text("报告尚未包含最新证据", "Report does not yet include the latest evidence")) }
        if finding.raw["inherited"].bool { sections.append(AppLocalization.text("继承发现 · 原始 Task #\(finding.raw["source_task_id"].string)", "Inherited finding · Original Task #\(finding.raw["source_task_id"].string)")) }
        return sections.joined(separator: "\n\n")
    }
    private func copyHeader(_ title: String, key: String, text: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            if !text.isEmpty {
                Button { copy(text, key: key) } label: { Label(copied == key ? AppLocalization.text("已复制", "Copied") : AppLocalization.text("复制", "Copy"), systemImage: copied == key ? "checkmark" : "doc.on.doc") }
                    .buttonStyle(.borderless).compact(11).frame(minHeight: 32)
                    .accessibilityLabel(copied == key ? AppLocalization.text("已复制\(title)", "Copied \(title)") : AppLocalization.text("复制\(title)", "Copy \(title)"))
                    .accessibilityIdentifier("finding-copy-\(key)")
            }
        }.textCase(nil)
    }
    private func copy(_ text: String, key: String) {
        UIPasteboard.general.string = text
        copied = key
        UIAccessibility.post(notification: .announcement, argument: AppLocalization.text("已复制", "Copied"))
    }
    func load() async {
        guard let id = finding.detailID else { return }
        let context = finding.contextTaskID
        let key = source.cachePrefix + ":finding:" + id
        if context == nil, let cached = app.local.load(FindingRecord.self, key: key) { finding = cached }
        do {
            finding = try await finding.refreshed(in: app, source: source)
            error = ""
            if context == nil && !app.demoMode { try app.local.save(finding, key: key) }
        } catch is CancellationError {} catch { self.error = app.report(error, source: source) }
    }
}

// SwiftUI Text selection inside a List does not reliably expose iOS selection handles.
// A read-only UITextView provides native selection and Copy without opening a keyboard.
// 只读 UITextView 可以原生选择和复制，不会弹出键盘。
private struct FindingSelectableText: UIViewRepresentable {
    let text: String
    var size: CGFloat = 13
    var weight: UIFont.Weight = .regular
    var markdown = true
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = false
        view.backgroundColor = .clear
        view.textContainerInset = .zero
        view.textContainer.lineFragmentPadding = 0
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return view
    }
    func updateUIView(_ view: UITextView, context: Context) {
        let content = attributedText
        // Preserve selection when the surrounding view updates its copy feedback.
        // 周围视图更新复制反馈时保留当前选区。
        if !view.attributedText.isEqual(to: content) { view.attributedText = content }
    }
    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UITextView, context: Context) -> CGSize? {
        guard let width = proposal.width, width > 0 else { return nil }
        return CGSize(width: width, height: ceil(uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude)).height))
    }
    private var attributedText: NSAttributedString {
        let result = NSMutableAttributedString()
        let scale = UIFontMetrics(forTextStyle: .body)
        // Read the environment so a Dynamic Type change rebuilds these font attributes.
        // 读取环境值，使动态字体变化时重建字体属性。
        _ = dynamicTypeSize
        if !markdown {
            return NSAttributedString(string: text, attributes: [.font: scale.scaledFont(for: .systemFont(ofSize: size, weight: weight)), .foregroundColor: UIColor.label])
        }
        let parts = text.components(separatedBy: "```")
        for (index, part) in parts.enumerated() {
            if index % 2 == 1 {
                let code = part.firstIndex(of: "\n").map { String(part[part.index(after: $0)...]) } ?? part
                result.append(NSAttributedString(string: code, attributes: [.font: scale.scaledFont(for: .monospacedSystemFont(ofSize: 12, weight: .regular)), .foregroundColor: UIColor.label, .backgroundColor: UIColor.tertiarySystemFill]))
                continue
            }
            let lines = part.components(separatedBy: "\n")
            for (lineIndex, line) in lines.enumerated() {
                let hashes = line.prefix(while: { $0 == "#" }).count
                let heading = (1...6).contains(hashes) && line.dropFirst(hashes).hasPrefix(" ")
                let value = heading ? String(line.dropFirst(hashes + 1)) : line
                var attributed = (try? AttributedString(markdown: value, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace))) ?? AttributedString(value)
                for run in attributed.runs {
                    let intent = run.inlinePresentationIntent ?? []
                    var font = intent.contains(.code) ? UIFont.monospacedSystemFont(ofSize: 12, weight: .regular) : UIFont.systemFont(ofSize: heading ? 14 : size, weight: heading || intent.contains(.stronglyEmphasized) ? .semibold : weight)
                    if intent.contains(.emphasized), let descriptor = font.fontDescriptor.withSymbolicTraits(font.fontDescriptor.symbolicTraits.union(.traitItalic)) { font = UIFont(descriptor: descriptor, size: font.pointSize) }
                    attributed[run.range].uiKit.font = scale.scaledFont(for: font)
                    attributed[run.range].uiKit.foregroundColor = .label
                    if let url = run.link, !["http", "https"].contains(url.scheme?.lowercased() ?? "") { attributed[run.range].link = nil }
                }
                result.append(NSAttributedString(attributed))
                if lineIndex < lines.count - 1 { result.append(NSAttributedString(string: "\n", attributes: [.font: scale.scaledFont(for: .systemFont(ofSize: size)), .foregroundColor: UIColor.label])) }
            }
        }
        return result
    }
}

struct MarkdownContent: View {
    let text: String
    private var blocks: [(code: Bool, text: String)] {
        let parts = text.components(separatedBy: "```")
        return parts.enumerated().flatMap { index, value -> [(Bool, String)] in
            if index % 2 == 1 { let code = value.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).dropFirst().joined(separator: "\n"); return [(true, code)] }
            return value.components(separatedBy: "\n\n").filter { !$0.isEmpty }.map { (false, $0) }
        }
    }
    var body: some View { VStack(alignment: .leading, spacing: 10) { ForEach(Array(blocks.enumerated()), id: \.offset) { _, block in
        if block.code { ScrollView(.horizontal) { Text(block.text).font(.system(.caption, design: .monospaced)).padding(10).textSelection(.enabled) }.background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10)) }
        else if block.text.hasPrefix("#") { Text(block.text.trimmingCharacters(in: CharacterSet(charactersIn: "# "))).compact(14, weight: .semibold).textSelection(.enabled) }
        else { Text((try? AttributedString(markdown: block.text, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace))) ?? AttributedString(block.text)).compact(13).textSelection(.enabled) }
    } }.frame(maxWidth: .infinity, alignment: .leading).environment(\.openURL, OpenURLAction { url in guard ["https", "http"].contains(url.scheme?.lowercased() ?? "") else { return .discarded }; return .systemAction }) }
}
