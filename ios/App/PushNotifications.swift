import SwiftUI
import UserNotifications
import Observation

@MainActor @Observable final class PushCenter {
    static let shared = PushCenter()
    var authorization: UNAuthorizationStatus = .notDetermined
    var deviceToken = ""
    var registrationError = ""
    var states: [UUID: String] = [:]
    @ObservationIgnored weak var store: AppStore?
    private var pending: PushRoute?
    var route: PushRoute?
    var openingNotification = 0
    var lastReceived = ""
    var busy = false
    private static var disabled: Bool {
        ProcessInfo.processInfo.arguments.contains("--demo") || ProcessInfo.processInfo.arguments.contains("--no-push")
    }
    // The old global opt-in gives no evidence of consent for any particular source.
    private static let preferenceKey = "push-subscriptions"
    private var subscriptions: PushSubscriptions = {
        guard !PushCenter.disabled, let data = UserDefaults.standard.data(forKey: PushCenter.preferenceKey),
              let saved = try? JSONDecoder().decode(PushSubscriptions.self, from: data) else { return PushSubscriptions() }
        return saved
    }() {
        didSet {
            if !Self.disabled, let data = try? JSONEncoder().encode(subscriptions) {
                UserDefaults.standard.set(data, forKey: Self.preferenceKey)
            }
        }
    }
    private var permissionRequests: [UUID: UUID] = [:]
    private var syncRequested = false
    private var receivedCounts: [UUID: Int] = [:]
    var allowed: Bool { authorization == .authorized || authorization == .provisional || authorization == .ephemeral }
    var authorizationLabel: String { switch authorization { case .authorized, .ephemeral: AppLocalization.text("已允许", "Granted"); case .provisional: AppLocalization.text("静默通知", "Silent notification"); case .denied: AppLocalization.text("系统通知已关闭", "System notifications are disabled"); default: AppLocalization.text("尚未开启", "Not enabled yet") } }
    var environment: String? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: "ARTEXAPNSEnvironment") as? String,
              ["sandbox", "production"].contains(value) else { return nil }
        return value
    }
    func enabled(_ source: RemoteSource) -> Bool { subscriptions.enabled(source) }
    func forget(_ source: RemoteSource) {
        subscriptions.forget(source)
        permissionRequests[source.id] = nil
        states[source.id] = nil
        receivedCounts[source.id] = nil
        if route?.sourceID == source.id { route = nil }
        if pending?.sourceID == source.id { pending = nil }
    }
    func refresh(_ app: AppStore) async {
        guard !Self.disabled, !app.demoMode, !app.pushSources.isEmpty else { return }
        let status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
        guard !Task.isCancelled, !app.pushSources.isEmpty else { return }
        authorization = status
        if allowed, app.pushSources.contains(where: enabled) { UIApplication.shared.registerForRemoteNotifications() }
        await sync(app)
    }
    func setEnabled(_ value: Bool, source: RemoteSource, app: AppStore) async {
        guard !Self.disabled, !app.demoMode, app.supports(.push, source) else { return }
        let request = UUID()
        permissionRequests[source.id] = request
        defer { if permissionRequests[source.id] == request { permissionRequests[source.id] = nil } }
        if value && !allowed {
            do {
                let center = UNUserNotificationCenter.current()
                _ = try await center.requestAuthorization(options: [.alert, .sound, .badge])
                let status = await center.notificationSettings().authorizationStatus
                guard !Task.isCancelled, permissionRequests[source.id] == request, app.supports(.push, source) else { return }
                authorization = status
                guard allowed else { registrationError = AppLocalization.text("请在系统设置中允许 ARTEX 通知。", "Please allow ARTEX notifications in system settings."); return }
            } catch {
                if permissionRequests[source.id] == request {
                    registrationError = AppLocalization.text("无法申请通知权限，请稍后重试。", "Unable to request notification permission, please try again later.")
                }
                return
            }
        }
        subscriptions.setEnabled(value, for: source)
        if !value {
            if pending?.sourceID == source.id { pending = nil }
            if route?.sourceID == source.id { route = nil }
        } else {
            registrationError = ""
            UIApplication.shared.registerForRemoteNotifications()
        }
        await sync(app)
    }
    func sync(_ app: AppStore) async {
        guard !Self.disabled, !app.demoMode, !app.pushSources.isEmpty else { return }
        syncRequested = true
        guard !busy else { return }
        busy = true
        // A settings view disappearing must not cancel a queued unsubscribe.
        await Task { await synchronize(app) }.value
    }
    private func synchronize(_ app: AppStore) async {
        defer { busy = false }
        repeat {
            syncRequested = false
            for source in app.pushSources {
                guard app.supports(.push, source) else { continue }
                let action = subscriptions.action(for: source, allowed: allowed)
                do {
                    switch action {
                    case .none: continue
                    case .unregister:
                        _ = try await app.fetch(source, "mobile-push/device", method: "DELETE")
                        guard app.supports(.push, source), subscriptions.action(for: source, allowed: allowed) == action else { continue }
                        subscriptions.didUnregister(source)
                        states[source.id] = AppLocalization.text("已关闭", "Disabled")
                    case .register:
                        guard !deviceToken.isEmpty, let environment else {
                            states[source.id] = AppLocalization.text("等待系统注册", "Waiting for system registration")
                            continue
                        }
                        _ = try await app.fetch(source, "mobile-push/device", method: "POST", body: .object(["device_token": .string(deviceToken), "environment": .string(environment), "source_id": .string(source.id.uuidString)]))
                        guard app.supports(.push, source), subscriptions.action(for: source, allowed: allowed) == action else { continue }
                        states[source.id] = AppLocalization.text("已订阅", "Subscribed")
                    }
                } catch is CancellationError { continue } catch {
                    if app.supports(.push, source), subscriptions.action(for: source, allowed: allowed) == action {
                        states[source.id] = error.localizedDescription
                    }
                }
            }
        } while syncRequested
    }
    func cleanupClient(for source: RemoteSource, app: AppStore) -> APIClient? {
        guard !Self.disabled, !app.demoMode, app.supports(.push, source),
              subscriptions.action(for: source, allowed: allowed) != .none,
              let credential = try? app.boundCredential(for: source),
              let endpoint = try? ServerEndpoint(source.address) else { return nil }
        return APIClient(endpoint: endpoint, token: credential.token)
    }
    func test(source: RemoteSource, app: AppStore) async {
        guard !Self.disabled, !app.demoMode, app.supports(.push, source),
              enabled(source), allowed, !deviceToken.isEmpty else { return }
        lastReceived = ""
        do {
            _ = try await app.fetch(source, "mobile-push/test", method: "POST", body: .object([:]))
            guard app.supports(.push, source), enabled(source) else { return }
            states[source.id] = AppLocalization.text("测试通知已排队", "Test notification queued")
        } catch is CancellationError {} catch {
            if app.supports(.push, source), enabled(source) { states[source.id] = error.localizedDescription }
        }
    }
    func canOpen(_ route: PushRoute) -> Bool {
        guard let store, store.demoMode || !Self.disabled else { return false }
        return store.disposition(for: route, subscriptions: subscriptions) == .open
    }
    func openPending() {
        guard let pending, let store else { return }
        switch store.disposition(for: pending, subscriptions: subscriptions) {
        case .waitForCheck: return
        case .open: if canOpen(pending) { route = pending }
        case .discard: break
        }
        self.pending = nil
    }
    func receive(_ raw: JSONValue, open: Bool) {
        guard let parsed = PushRoute(raw) else { return }
        if open {
            openingNotification += 1
            pending = nil
        }
        guard canOpen(parsed) else {
            if open, !Self.disabled, store?.disposition(for: parsed, subscriptions: subscriptions) != .discard {
                pending = parsed
            }
            return
        }
        receivedCounts[parsed.sourceID, default: 0] += 1
        lastReceived = parsed.kind == "test" ? AppLocalization.text("已收到测试通知", "Received test notification") : AppLocalization.text("已收到新通知", "Received new notification")
        states[parsed.sourceID] = AppLocalization.text("已收到通知 · \(receivedCounts[parsed.sourceID, default: 0])", "Received notification · \(receivedCounts[parsed.sourceID, default: 0])")
        if open {
            pending = parsed
            let request = openingNotification
            Task {
                try? await Task.sleep(for: .milliseconds(500))
                if request == openingNotification { openPending() }
            }
        }
    }
}

final class PushAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool { UNUserNotificationCenter.current().delegate = self; return true }
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) { let token = deviceToken.map { String(format: "%02x", $0) }.joined(); Task { @MainActor in PushCenter.shared.deviceToken = token; PushCenter.shared.registrationError = "" } }
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) { Task { @MainActor in PushCenter.shared.registrationError = AppLocalization.text("系统推送注册失败，请检查网络后重试。", "System push registration failed. Please check your network connection and retry.") } }
    private func payload(_ info: [AnyHashable: Any]) -> JSONValue {
        guard let raw = info["artex"] as? [String: String] else { return .null }
        return .object(raw.mapValues(JSONValue.string))
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        let raw = payload(notification.request.content.userInfo)
        Task { @MainActor in
            guard let route = PushRoute(raw), PushCenter.shared.canOpen(route) else { completionHandler([]); return }
            PushCenter.shared.receive(raw, open: false)
            completionHandler([.banner, .list, .sound])
        }
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler completionHandler: @escaping () -> Void) {
        let raw = payload(response.notification.request.content.userInfo); Task { @MainActor in PushCenter.shared.receive(raw, open: true) }; completionHandler()
    }
}

struct PushSettingsView: View {
    @Environment(AppStore.self) private var app
    @Environment(\.dismiss) private var dismiss
    @State private var push = PushCenter.shared
    var body: some View {
        List {
            Section {
                Label(AppLocalization.text("推送通知", "Push Notifications"), systemImage: "bell.badge").compact(20, weight: .semibold)
                LabeledContent(AppLocalization.text("系统权限", "System Permissions"), value: push.authorizationLabel).compact(12)
                if let source = app.selected, app.supports(.push, source), !push.allowed || !push.enabled(source) {
                    Button(AppLocalization.text("为 \(source.name) 开启通知", "Enable notifications for \(source.name)")) {
                        Task { await push.setEnabled(true, source: source, app: app) }
                    }.accessibilityIdentifier("enable-push")
                }
                if push.authorization == .denied { Button(AppLocalization.text("前往系统设置", "Go to System Settings")) { if let url = URL(string: UIApplication.openNotificationSettingsURLString) { UIApplication.shared.open(url) } } }
                InlineError(message: push.registrationError) { Task { await push.refresh(app) } }
                if !push.lastReceived.isEmpty { Text(push.lastReceived).compact(12).foregroundStyle(.green).accessibilityIdentifier("push-received") }
            }
            Section(AppLocalization.text("远程源", "Remote sources")) {
                ForEach(app.pushSources) { source in
                    VStack(alignment: .leading, spacing: 7) {
                        Toggle(source.name, isOn: Binding(get: { push.enabled(source) }, set: { value in Task { await push.setEnabled(value, source: source, app: app) } })).compact(13)
                        Text(push.states[source.id] ?? AppLocalization.text("尚未同步", "Not yet synchronized")).compact(11).foregroundStyle(.secondary).accessibilityIdentifier("push-status-\(source.id)")
                        if push.enabled(source) && push.allowed && !push.deviceToken.isEmpty {
                            Button(AppLocalization.text("发送测试通知", "Send Test Notification")) { Task { await push.test(source: source, app: app) } }.compact(12).accessibilityIdentifier("test-push-\(source.id)")
                        }
                    }.padding(.vertical, 4)
                }
            }
            Section(AppLocalization.text("通知条件", "Notification Conditions")) {
                Label(AppLocalization.text("新发现高危或严重漏洞", "New high-risk or severe vulnerabilities discovered"), systemImage: "exclamationmark.shield")
                Label(AppLocalization.text("任务持续 idle 60 秒", "Task remains idle for 60 seconds"), systemImage: "pause.circle")
                Label(AppLocalization.text("任务进入 done", "Task enters done"), systemImage: "checkmark.circle")
            }.compact(12)
            Section { Text(AppLocalization.text("同一事件去重，服务重启不会补发历史已完成任务。通知不包含漏洞证据；点按后连接对应服务器查看详情。", "Duplicate event suppression: completed tasks history won't be resent after service restart. Notifications do not include vulnerability evidence; tap to view details on the corresponding server.")).compact(11).foregroundStyle(.secondary) }
        }.navigationTitle(AppLocalization.text("通知", "Notification")).navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("完成", "Done")) { dismiss() } }; ToolbarItem(placement: .topBarLeading) { if push.busy { ProgressView() } } }
            .task { await push.refresh(app) }
    }
}

struct PushDestinationView: View {
    let route: PushRoute
    @Environment(AppStore.self) private var app
    @Environment(\.dismiss) private var dismiss
    @State private var task: TaskRecord?
    @State private var finding: FindingRecord?
    @State private var error = ""
    var body: some View {
        NavigationStack {
            Group {
                if let source = app.pushSources.first(where: { $0.id == route.sourceID }) {
                    if let finding { FindingDetailView(source: source, finding: finding) }
                    else if let task { TaskDetailView(source: source, task: task) }
                    else if route.kind == "test" { ContentUnavailableView(AppLocalization.text("推送连接成功", "Push connection successful"), systemImage: "bell.badge", description: Text(source.name)) }
                    else if !error.isEmpty { InlineError(message: error) { Task { await load(source) } }.padding() }
                    else { ProgressView(AppLocalization.text("读取通知详情…", "Reading notification details…")).task { await load(source) } }
                } else { ContentUnavailableView(AppLocalization.text("远程源已移除", "Remote source has been removed"), systemImage: "server.rack", description: Text(AppLocalization.text("请重新添加对应远程源后查看。", "Please re-add the corresponding remote source to view."))) }
            }.toolbar { ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("关闭", "Close")) { dismiss() } } }
        }
    }
    private func load(_ source: RemoteSource) async {
        guard app.supports(.push, source) else { return }
        do {
            if route.kind.hasPrefix("finding.") { finding = try FindingRecord(await app.fetch(source, "exploration/findings/\(route.findingID)")) }
            else { task = try TaskRecord(await app.fetch(source, "tasks/\(route.taskID)")) }
            error = ""
        } catch is CancellationError {} catch { self.error = app.report(error, source: source) }
    }
}
