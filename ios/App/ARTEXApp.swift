import SwiftUI

@main struct ARTEXApp: App {
    @UIApplicationDelegateAdaptor(PushAppDelegate.self) private var pushDelegate
    @State private var store = AppStore()
    var body: some Scene { WindowGroup { RootView().environment(store).tint(.blue) } }
}

struct RootView: View {
    @Environment(AppStore.self) private var store
    @State private var tab = 0
    @State private var push = PushCenter.shared
    @Environment(\.scenePhase) private var scene
    var body: some View {
        @Bindable var store = store
        TabView(selection: $tab) {
            Tab("Tasks", systemImage: "checklist", value: 0) { NavigationStack { TasksView() }.id(store.navigationID) }
            Tab("Findings", systemImage: "checkmark.shield", value: 1) { NavigationStack { FindingsView(source: store.selected, taskID: nil) }.id(store.navigationID) }
            Tab("Assets", systemImage: "shippingbox", value: 2) { NavigationStack { AssetsView(source: store.selected) }.id(store.navigationID) }
            if store.supports(.intercepts, store.selected) {
                Tab(AppLocalization.text("拦截", "Interceptions"), systemImage: "hand.raised", value: 3) { NavigationStack { InterceptsRootView() }.id(store.navigationID) }
            }
        }
        .onChange(of: store.supports(.intercepts, store.selected)) { _, supported in
            if tab == 3 && !supported { tab = 0 }
        }
        .alert(AppLocalization.text("提示", "Hint"), isPresented: Binding(get: { store.error != nil }, set: { if !$0 { store.error = nil } })) { Button(AppLocalization.text("好", "OK")) { store.error = nil } } message: { Text(store.error ?? "") }
        .task {
            push.store = store
            await store.consumeDeviceEnrollment(); await store.verifyArchiveAccessIfRequested()
            #if DEBUG
            if store.demoMode, let source = store.selected, ProcessInfo.processInfo.arguments.contains("--demo-push-task") || ProcessInfo.processInfo.arguments.contains("--demo-push-finding") {
                let finding = ProcessInfo.processInfo.arguments.contains("--demo-push-finding")
                push.receive(.object(["source_id": .string(source.id.uuidString), "event_id": .string("demo-push"), "kind": .string(finding ? "finding.high" : "task.done"), "task_id": .string("52"), "finding_id": .string(finding ? "108" : "")]), open: true)
            }
            #endif
        }
        .task(id: "\(scene)-\(store.authRevision)") { if scene == .active {
            await store.refreshCapabilities()
            guard !Task.isCancelled else { return }
            push.openPending()
            await push.refresh(store)
        } }
        .onChange(of: push.deviceToken) { _, _ in Task { await push.sync(store) } }
        .sheet(isPresented: $store.managingSources) { NavigationStack { SourcesView() } }
        .sheet(item: $push.route) { route in PushDestinationView(route: route) }
    }
}

struct CompactText: ViewModifier {
    @ScaledMetric(relativeTo: .body) var size: CGFloat = 13
    var weight: Font.Weight = .regular
    func body(content: Content) -> some View { content.font(.system(size: size, weight: weight)) }
}
extension View { func compact(_ size: CGFloat = 13, weight: Font.Weight = .regular) -> some View { modifier(CompactText(size: size, weight: weight)) } }

struct StatusBadge: View {
    let value: String
    var color: Color { switch value { case "critical", "high", "failed": .red; case "running", "claimed", "confirmed", "done", "completed": .green; case "queued", "timeout", "medium": .orange; case "paused": .blue; default: .secondary } }
    var body: some View { Text(StatusLabel.text(value)).compact(11, weight: .medium).foregroundStyle(color).padding(.horizontal, 6).padding(.vertical, 3).background(color.opacity(0.10), in: RoundedRectangle(cornerRadius: 5)) }
}

struct InlineError: View {
    let message: String
    var retry: (() -> Void)? = nil
    var body: some View { if !message.isEmpty { VStack(alignment: .leading, spacing: 8) { Label(message, systemImage: "exclamationmark.circle").compact(12).foregroundStyle(.orange); if let retry { Button(AppLocalization.text("重试", "Retry"), action: retry).frame(minHeight: 44) } }.padding(.vertical, 6).textSelection(.enabled) } }
}

func displayTime(_ text: String) -> String {
    let date = WireDate.parse(text)
    guard let date else { return text.isEmpty ? AppLocalization.text("暂无时间", "No time available") : text }
    return date.formatted(.relative(presentation: .named))
}
