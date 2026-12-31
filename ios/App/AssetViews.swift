import SwiftUI
import Observation

@MainActor @Observable final class AssetsModel {
    var items: [AssetRecord] = []
    var kind = AssetKind.rootDomain.rawValue
    var query = ""
    var taskID = ""
    var counts: JSONValue = .null
    var total = 0
    var offset = 0
    var loading = false
    var error = ""
    private var generation = 0
    private var loadedIdentity = ""
    private var updated: Date?
    private var countsScope = ""
    private var countsUpdated: Date?
    var identity: String { [kind, query, taskID].joined(separator: "|") }
    func load(_ app: AppStore, source: RemoteSource, reset: Bool, force: Bool = true) async {
        guard !Task.isCancelled, reset || !loading else { return }
        let identity = "\(source.id):\(app.authRevision):" + self.identity
        if reset, !force, loadedIdentity == identity, error.isEmpty, offset > 0,
           offset > 50 || (updated.map { Date().timeIntervalSince($0) < 15 } ?? false) { return }
        if reset { generation += 1 }
        if loadedIdentity != identity { loadedIdentity = identity; offset = 0; total = 0; items = []; updated = nil }
        let scope = "\(source.id):\(app.authRevision):" + taskID
        if countsScope != scope { countsScope = scope; counts = .null; countsUpdated = nil }
        let loadCounts = reset && (force || countsUpdated.map { Date().timeIntervalSince($0) >= 30 } ?? true)
        let revision = generation; let next = reset ? 0 : offset
        loading = true
        defer { if revision == generation { loading = false } }
        do {
            async let countResponse: JSONValue? = loadCounts ? app.fetch(source, "assets/counts", query: ["task_id": taskID]) : nil
            let response = try await app.fetch(source, "assets", query: ["type": kind, "dsl": query.trimmingCharacters(in: .whitespacesAndNewlines), "task_id": taskID, "limit": "50", "offset": String(next)])
            try Task.checkCancellation(); guard revision == generation else { return }
            let incoming = try response["assets"].array.map(AssetRecord.init)
            let existing = Set(items.map(\.id)); items = reset ? incoming : items + incoming.filter { !existing.contains($0.id) }
            total = response["total"].int; offset = next + incoming.count; error = ""; updated = Date()
            if let values = try await countResponse {
                try Task.checkCancellation(); if revision == generation { counts = values; countsUpdated = Date() }
            }
        } catch is CancellationError {} catch { if revision == generation { self.error = app.report(error, source: source) } }
    }
}

struct AssetsView: View {
    let source: RemoteSource?
    @Environment(AppStore.self) private var app
    @Environment(\.scenePhase) private var scene
    @State private var model = AssetsModel()
    @State private var filters = false
    @State private var visible = false
    @FocusState private var searchFocused: Bool
    var body: some View {
        Group {
            if let source {
                if !app.hasCredential(source) { SignInPrompt(source: source) }
                else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 13) {
                            HStack(alignment: .firstTextBaseline) {
                                Text("Assets").compact(25, weight: .bold)
                                Spacer()
                                Text(AppLocalization.text("\(model.total) 项资产", "\(model.total) assets")).compact(11, weight: .medium).foregroundStyle(.secondary)
                            }.padding(.top, 8)
                            Text(AppLocalization.text("发现的域名、服务与接口", "Discovered domains, services, and interfaces")).compact(11).foregroundStyle(.secondary)
                            SearchInput(placeholder: AppLocalization.text("搜索资产或输入 DSL", "Search assets or enter DSL"), text: $model.query, focused: $searchFocused)
                            ScrollView(.horizontal) {
                                HStack(spacing: 6) {
                                    ForEach(AssetKind.allCases, id: \.rawValue) { kind in
                                        Button { model.kind = kind.rawValue } label: {
                                            VStack(alignment: .leading, spacing: 5) {
                                                HStack(spacing: 5) { Image(systemName: kind.symbol); Text(kind.title) }.compact(11, weight: .medium)
                                                Text(model.counts[kind.rawValue] == .null ? "—" : String(model.counts[kind.rawValue].int)).compact(17, weight: .semibold).monospacedDigit()
                                            }.frame(minWidth: 64, alignment: .leading).padding(11)
                                                .foregroundStyle(model.kind == kind.rawValue ? Color.blue : Color.primary)
                                                .background(model.kind == kind.rawValue ? Color.blue.opacity(0.10) : Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 15))
                                        }.buttonStyle(.plain).accessibilityIdentifier("asset-kind-\(kind.rawValue)").accessibilityAddTraits(model.kind == kind.rawValue ? .isSelected : [])
                                    }
                                }
                            }.scrollIndicators(.hidden)
                            HStack {
                                Text(AssetKind(rawValue: model.kind)?.title ?? AppLocalization.text("资产", "Assets")).compact(13, weight: .semibold)
                                Spacer()
                                Button { searchFocused = false; filters = true } label: { Label(model.taskID.isEmpty ? AppLocalization.text("筛选", "Filter") : "Task #\(model.taskID)", systemImage: "line.3.horizontal.decrease") }.compact(11).frame(minHeight: 44)
                            }
                            InlineError(message: model.error) { Task { await model.load(app, source: source, reset: true) } }
                            LazyVStack(spacing: 0) {
                                ForEach(model.items) { asset in
                                    NavigationLink(value: asset) { AssetRow(asset: asset).padding(13).contentShape(Rectangle()) }.buttonStyle(.plain).accessibilityIdentifier("asset-\(asset.id)")
                                    if asset.id != model.items.last?.id { Divider().padding(.leading, 13) }
                                }
                            }.background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 19))
                            if model.loading { ProgressView(AppLocalization.text("加载 Assets…", "Loading Assets…")).frame(maxWidth: .infinity) }
                            if !model.loading && model.offset < model.total {
                                Button(AppLocalization.text("加载更多 · \(model.items.count) / \(model.total)", "Load more · \(model.items.count) / \(model.total)")) { Task { await model.load(app, source: source, reset: false) } }.frame(maxWidth: .infinity, minHeight: 44).accessibilityIdentifier("assets-more")
                            }
                            if model.items.isEmpty && !model.loading && model.error.isEmpty { ContentUnavailableView(AppLocalization.text("暂无匹配的资产", "No matching assets found"), systemImage: "shippingbox") }
                        }.padding(.horizontal, 18).padding(.bottom, 18)
                    }.background(Color(.systemGroupedBackground))
                        .modifier(SearchListKeyboardBehavior(focused: $searchFocused))
                        .refreshable { await model.load(app, source: source, reset: true) }
                }
            } else { ContentUnavailableView(AppLocalization.text("添加远程源", "Add Remote Source"), systemImage: "server.rack") }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .topBarLeading) { SourceMenu() } }
        .navigationDestination(for: AssetRecord.self) { asset in if let source { AssetDetailView(source: source, asset: asset) } }
        .sheet(isPresented: $filters) {
            NavigationStack { Form {
                Section(AppLocalization.text("关联任务", "Related Task")) { TextField(AppLocalization.text("按 Task ID 筛选", "Filter by Task ID"), text: $model.taskID).keyboardType(.numberPad); Button(AppLocalization.text("清除筛选", "Clear Filter")) { model.taskID = "" } }
                Section(AppLocalization.text("搜索语法", "Search Syntax")) { Text(AppLocalization.text("可搜索域名、IP 或关键词，也支持 port=443、status_code=200 等 DSL 条件。", "Search domains, IPs, or keywords. DSL filters such as port=443 and status_code=200 are also supported.")).compact(12) }
            }.navigationTitle(AppLocalization.text("筛选 Assets", "Filter Assets")).navigationBarTitleDisplayMode(.inline).toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("完成", "Done")) { filters = false } } } }.presentationDetents([.medium])
        }
        .onAppear { visible = true }.onDisappear { visible = false }
        .task(id: "\(model.identity)-\(visible)-\(scene)-\(app.authRevision)") {
            guard visible, scene == .active, let source, app.hasCredential(source) else { return }
            do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
            await model.load(app, source: source, reset: true, force: false)
        }
    }
}

private struct AssetRow: View {
    let asset: AssetRecord
    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            Image(systemName: asset.kind?.symbol ?? "shippingbox").font(.system(size: 15)).foregroundStyle(.blue).frame(width: 30, height: 32).background(Color.blue.opacity(0.07), in: RoundedRectangle(cornerRadius: 9))
            VStack(alignment: .leading, spacing: 4) {
                Text(asset.title).compact(13, weight: .semibold).lineLimit(2).truncationMode(.middle)
                Text(asset.subtitle).compact(11).foregroundStyle(.secondary).lineLimit(1)
                HStack(spacing: 7) {
                    if !asset.raw["method"].string.isEmpty { Text(asset.raw["method"].string).foregroundStyle(.blue) }
                    if asset.raw["status_code"].int > 0 { Text("HTTP \(asset.raw["status_code"].int)") }
                    if asset.raw["port"].int > 0 { Text(":\(asset.raw["port"].int)") }
                    Spacer()
                    Text(asset.raw["last_seen"].string.isEmpty ? "#\(asset.id)" : displayTime(asset.raw["last_seen"].string))
                }.compact(10).foregroundStyle(.tertiary)
            }
            Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold)).foregroundStyle(.tertiary).padding(.top, 8)
        }
    }
}

struct AssetDetailView: View {
    let source: RemoteSource
    let asset: AssetRecord
    @Environment(AppStore.self) private var app
    @State private var task: TaskRecord?
    @State private var error = ""
    private let fields: [(String, String)] = [("domain",AppLocalization.text("域名", "Domain")),("root_domain",AppLocalization.text("根域名", "Root Domain")),("ip","IP"),("c_segment",AppLocalization.text("网段", "Network Segment")),("port",AppLocalization.text("端口", "Port")),("icp",AppLocalization.text("备案", "Registration")),("record_type",AppLocalization.text("DNS 类型", "DNS Type")),("bundle_id","Bundle ID"),("app_name",AppLocalization.text("应用名称", "App Name")),("category",AppLocalization.text("应用分类", "App Category")),("app_icp",AppLocalization.text("应用备案", "App Registration")),("url","URL"),("service_type",AppLocalization.text("服务类型", "Service Type")),("service_name",AppLocalization.text("服务名称", "Service Name")),("method",AppLocalization.text("请求方法", "Request Method")),("status_code",AppLocalization.text("HTTP 状态", "HTTP Status")),("content_length",AppLocalization.text("响应长度", "Response Length")),("page_title",AppLocalization.text("页面标题", "Page Title")),("favicon_mmh3",AppLocalization.text("Favicon 指纹", "Favicon Fingerprint"))]
    var body: some View {
        List {
            Section {
                Label(asset.kind?.title ?? AppLocalization.text("资产", "Assets"), systemImage: asset.kind?.symbol ?? "shippingbox").compact(11).foregroundStyle(.blue)
                Text(asset.title).compact(19, weight: .semibold).textSelection(.enabled)
                Text("\(source.name) · Asset #\(asset.id)").compact(11).foregroundStyle(.secondary)
            }
            Section(AppLocalization.text("资产信息", "Asset Info")) {
                ForEach(fields, id: \.0) { key, title in
                    if !asset.raw[key].string.isEmpty { VStack(alignment: .leading, spacing: 5) { Text(title).compact(11).foregroundStyle(.secondary); Text(asset.raw[key].string).compact(13).textSelection(.enabled) } }
                }
            }
            ForEach([("technologies",AppLocalization.text("技术栈", "Tech Stack")),("bound_domains",AppLocalization.text("绑定域名", "Bound Domain")),("record_value",AppLocalization.text("DNS 记录", "DNS Records")),("open_ports",AppLocalization.text("开放端口", "Open Ports")),("params",AppLocalization.text("接口参数", "API Parameters"))], id: \.0) { key, title in
                if !asset.raw[key].array.isEmpty { Section(title) { ForEach(Array(asset.raw[key].array.enumerated()), id: \.offset) { _, item in Text(item.string.isEmpty ? item.pretty : item.string).compact(12).textSelection(.enabled) } } }
            }
            if !asset.raw["app_description"].string.isEmpty { Section(AppLocalization.text("应用描述", "App Description")) { MarkdownContent(text: asset.raw["app_description"].string) } }
            Section(AppLocalization.text("来源", "Source")) {
                if !asset.raw["last_seen"].string.isEmpty { LabeledContent(AppLocalization.text("最后发现", "Last Discovered"), value: displayTime(asset.raw["last_seen"].string)).compact(12) }
                if !asset.raw["task_source_summary"].string.isEmpty { Text(asset.raw["task_source_summary"].string).compact(12).textSelection(.enabled) }
                ForEach(asset.taskIDs, id: \.self) { id in Button(AppLocalization.text("查看 Task #\(id)", "View Task #\(id)"), systemImage: "checklist") { Task { do { task = try TaskRecord(await app.fetch(source, "tasks/\(id)")) } catch { self.error = app.report(error, source: source) } } } }
                if asset.taskIDs.isEmpty { Text(AppLocalization.text("暂无关联任务", "No Associated Tasks")).compact(12).foregroundStyle(.secondary) }
                InlineError(message: error)
            }
        }.listStyle(.insetGrouped).navigationTitle("Asset").navigationBarTitleDisplayMode(.inline).toolbar(.hidden, for: .tabBar)
            .navigationDestination(item: $task) { TaskDetailView(source: source, task: $0) }
    }
}
