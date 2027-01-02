import SwiftUI

struct SourceMenu: View {
    @Environment(AppStore.self) private var store
    @State private var notifications = false
    var body: some View {
        Menu {
            ForEach(store.sources) { source in Button { store.select(source.id) } label: { Label("\(source.name) · \(store.sourceStates[source.id] ?? AppLocalization.text("未检查", "Not checked"))", systemImage: store.selectedID == source.id ? "checkmark" : "server.rack") } }
            Divider()
            if !store.demoMode { Button(AppLocalization.text("管理远程源", "Manage remote sources"), systemImage: "slider.horizontal.3") { store.managingSources = true } }
            if store.supports(.push, store.selected), !store.demoMode { Button(AppLocalization.text("推送通知", "Push Notifications"), systemImage: "bell.badge") { notifications = true }.accessibilityIdentifier("push-settings") }
        } label: { HStack(spacing: 7) { Circle().fill(store.selected.flatMap { store.sourceStates[$0.id] } == AppLocalization.text("可连接", "Connected") ? Color.green : Color.secondary).frame(width: 6, height: 6); Text(store.selected?.name ?? AppLocalization.text("添加远程源", "Add Remote Source")).lineLimit(1); Image(systemName: "chevron.down").font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary) }.compact(12, weight: .medium).foregroundStyle(.primary) }
        .accessibilityIdentifier("source-menu")
        .tint(.primary)
        .onChange(of: PushCenter.shared.openingNotification) { _, _ in store.managingSources = false; notifications = false }
        .onChange(of: store.supports(.push, store.selected)) { _, enabled in if !enabled { notifications = false } }
        .sheet(isPresented: $notifications) { NavigationStack { PushSettingsView() } }
    }
}

struct SourcesView: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var editing: RemoteSource?
    @State private var login: RemoteSource?
    @State private var removing: RemoteSource?
    @State private var clearing: RemoteSource?
    @State private var checking: UUID?
    @State private var message = ""
    var body: some View {
        List {
            if !store.pendingCleanups.isEmpty {
                InlineError(message: store.cleanupWarning, retry: store.retryLocalCleanup)
            }
            if !message.isEmpty { InlineError(message: message) }
            Section {
                ForEach(store.sources) { source in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack { Text(source.name).compact(14, weight: .semibold); Spacer(); Text(store.sourceStates[source.id] ?? AppLocalization.text("未检查", "Not checked")).compact(11).foregroundStyle(.secondary) }
                        Text(source.address).compact(11).foregroundStyle(.secondary).textSelection(.enabled)
                        if let version = source.version { Text(AppLocalization.text("服务器 \(version)", "Server \(version)")).compact(11).foregroundStyle(.secondary) }
                        HStack {
                            Button(AppLocalization.text("编辑", "Edit")) { editing = source }
                            Button(store.hasCredential(source) ? AppLocalization.text("重新登录", "Re-login") : AppLocalization.text("登录", "Login")) { login = source }
                            Button { Task { checking = source.id; defer { checking = nil }; do { try await store.check(source); message = AppLocalization.text("连接成功", "Connection successful") } catch { message = store.report(error, source: source) } } } label: { if checking == source.id { ProgressView() } else { Text(AppLocalization.text("测试连接", "Test connection")) } }.disabled(checking != nil)
                            Spacer()
                            Menu {
                                Button(AppLocalization.text("清除本机缓存…", "Clear local cache…"), role: .destructive) { clearing = source }
                                Button(AppLocalization.text("退出登录", "Sign out"), role: .destructive) {
                                    Task {
                                        do {
                                            switch try await store.logout(source) {
                                            case .sessionAccepted:
                                                message = AppLocalization.text("服务器已确认退出，本机凭据已清除。旧版无会话令牌可能仍有效。", "Server accepted sign-out. Local credentials cleared. Legacy tokens without a session may remain valid.")
                                            case .appTokenRevoked:
                                                message = AppLocalization.text("服务器已撤销 App Token，本机凭据已清除。", "Server revoked the app token. Local credentials cleared.")
                                            case .localOnly:
                                                message = AppLocalization.text("仅清除了本机凭据，未确认服务端撤销。请在服务器上检查登录会话。", "Local credentials cleared. Remote revocation unconfirmed. Check your sessions on the server.")
                                            }
                                        } catch is CancellationError {} catch { message = error.localizedDescription }
                                    }
                                }
                                Button(AppLocalization.text("移除远程源", "Remove remote source"), role: .destructive) { removing = source }
                            } label: { Image(systemName: "ellipsis").frame(width: 44, height: 44) }
                        }.compact(12).buttonStyle(.borderless).frame(minHeight: 44)
                    }.padding(.vertical, 3)
                }.onMove { store.move(from: $0, to: $1) }
            } footer: { Text(AppLocalization.text("通过 HTTPS 连接服务器。凭据仅保存在本机 Keychain，不保存密码。退出登录或切换账号会清除该源的草稿和缓存。", "Connections use HTTPS. Credentials stay in this device’s Keychain. Passwords are never saved. Signing out or switching accounts clears drafts and cache for that source.")) }
            Button(AppLocalization.text("添加远程源", "Add Remote Source"), systemImage: "plus") { editing = RemoteSource(name: "", address: "https://") }
        }
        .navigationTitle(AppLocalization.text("远程源", "Remote sources")).navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .topBarLeading) { Button(AppLocalization.text("完成", "Done")) { dismiss() } }; ToolbarItem(placement: .topBarTrailing) { EditButton() } }
        .sheet(item: $editing) { source in NavigationStack { SourceEditor(source: source) } }
        .sheet(item: $login) { source in NavigationStack { LoginView(source: source) } }
        .confirmationDialog(AppLocalization.text("清除 \(clearing?.name ?? "") 的本机缓存？", "Clear local cache for \(clearing?.name ?? "")?"),
                            isPresented: Binding(get: { clearing != nil }, set: { if !$0 { clearing = nil } }),
                            titleVisibility: .visible, presenting: clearing) { source in
            Button(AppLocalization.text("清除缓存、草稿和待确认标记", "Clear cache, drafts and pending markers"), role: .destructive) {
                do {
                    try store.clearLocalData(source)
                    message = AppLocalization.text("已清除 \(source.name) 的本机缓存", "Local cache cleared for \(source.name)")
                } catch is CancellationError {} catch { message = error.localizedDescription }
            }
            Button(AppLocalization.text("取消", "Cancel"), role: .cancel) {}
        } message: { _ in
            Text(AppLocalization.text("这会删除未发送的任务和聊天草稿，以及任务创建、聊天和归档操作的待确认标记。请先核对服务器记录，以免重复提交。",
                                      "This deletes unsent task and chat drafts and pending submission markers for tasks, chats and archives. Check server records before retrying to avoid duplicates."))
        }
        .confirmationDialog(AppLocalization.text("移除 \(removing?.name ?? "远程源")？", "Remove \(removing?.name ?? "remote source")?"), isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible) {
            Button(AppLocalization.text("移除本机配置", "Remove local configuration"), role: .destructive) { if let source = removing { do { try store.remove(source) } catch { message = error.localizedDescription } }; removing = nil }
        } message: { Text(AppLocalization.text("清除该源的本机凭据、草稿和缓存。不会删除服务器数据。如需撤销凭据，请先选择“退出登录”。", "Clear local credentials, drafts, and cache for this source. Server data will not be deleted. To request remote revocation, sign out first.")) }
    }
}

struct SourceEditor: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State var source: RemoteSource
    @State private var error = ""
    var body: some View {
        Form {
            Section(AppLocalization.text("远程源", "Remote sources")) {
                TextField(AppLocalization.text("名称", "Name"), text: $source.name)
                TextField(AppLocalization.text("HTTPS 地址", "HTTPS Address"), text: $source.address).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                TextField(AppLocalization.text("连接说明", "Connection Instructions"), text: $source.note)
            }
            Text(AppLocalization.text("修改地址会清除本机凭据与缓存，并要求重新登录。", "Changing the address will clear local credentials and cache, and require re-login.")).compact(12).foregroundStyle(.secondary)
            InlineError(message: error)
        }.navigationTitle(AppLocalization.text("源配置", "Source Configuration")).navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button(AppLocalization.text("取消", "Cancel")) { dismiss() } }; ToolbarItem(placement: .confirmationAction) { Button(AppLocalization.text("保存", "Save")) { do { try store.save(source); dismiss() } catch { self.error = error.localizedDescription } }.disabled(source.name.trimmingCharacters(in: .whitespaces).isEmpty) } }
    }
}

struct LoginView: View {
    let source: RemoteSource
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var username = "ARTEX"
    @State private var password = ""
    @State private var token = ""
    @State private var tokenMode = false
    @State private var busy = false
    @State private var error = ""
    var body: some View {
        Form {
            Section { Text(source.name).font(.headline); Text(source.address).compact(12).foregroundStyle(.secondary) }
            Picker(AppLocalization.text("登录方式", "Login Method"), selection: $tokenMode) { Text(AppLocalization.text("账号登录", "Account Login")).tag(false); Text(AppLocalization.text("已有 Token", "Token Already Exists")).tag(true) }.pickerStyle(.segmented)
            if tokenMode { SecureField("Token", text: $token).textInputAutocapitalization(.never).autocorrectionDisabled() }
            else { TextField(AppLocalization.text("账号", "Account"), text: $username).textInputAutocapitalization(.never).autocorrectionDisabled().textContentType(.username); SecureField(AppLocalization.text("密码", "Password"), text: $password).textContentType(.password) }
            Section {
                Button { Task { busy = true; error = ""; defer { busy = false }; do { try await store.connect(source, username: username, password: password, suppliedToken: tokenMode ? token : ""); password = ""; token = ""; dismiss() } catch { self.error = error.localizedDescription } } } label: { HStack { if busy { ProgressView() }; Text(busy ? AppLocalization.text("正在连接…", "Connecting...") : AppLocalization.text("登录并验证", "Login and Verify")) }.frame(maxWidth: .infinity, minHeight: 44) }.disabled(busy || (tokenMode ? token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty : password.isEmpty))
            } footer: { Text(AppLocalization.text("支持专用 Token 的服务器会为此设备签发 90 天凭据，可随时撤销；旧版本暂时使用服务器的登录有效期。", "Servers supporting dedicated tokens issue 90-day credentials for this device, revocable at any time; older versions temporarily use the server's login validity period.")) }
            InlineError(message: error)
        }.navigationTitle(AppLocalization.text("登录 \(source.name)", "Login \(source.name)")).navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button(AppLocalization.text("关闭", "Close")) { dismiss() }.disabled(busy) } }.interactiveDismissDisabled(busy)
    }
}

struct SignInPrompt: View {
    let source: RemoteSource
    @State private var login = false
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                VStack(alignment: .leading, spacing: 7) { Text("ARTEX").compact(25, weight: .bold).tracking(-0.5); Text(AppLocalization.text("任务、会话与 Findings，随时掌握。", "Track Tasks, Sessions, and Findings at all times.")).compact(12).foregroundStyle(.secondary) }.padding(.top, 12)
                VStack(alignment: .leading, spacing: 20) {
                    HStack(spacing: 12) {
                        Image(systemName: "server.rack").font(.system(size: 22, weight: .light)).foregroundStyle(.blue).frame(width: 48, height: 48).background(.blue.opacity(0.07), in: RoundedRectangle(cornerRadius: 15))
                        VStack(alignment: .leading, spacing: 4) { Text(source.name).compact(16, weight: .semibold); Text(AppLocalization.text("HTTPS 连接", "HTTPS connection")).compact(11).foregroundStyle(.secondary) }
                    }
                    Text(source.address).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                    Divider()
                    VStack(alignment: .leading, spacing: 9) { Text(AppLocalization.text("登录后开始", "Start after login")).compact(14, weight: .semibold); Text(AppLocalization.text("请核对服务器地址后登录。每个远程源的会话和凭据独立保存。", "Check the server address before signing in. Sessions and credentials are stored separately for each source.")).compact(12).foregroundStyle(.secondary).lineSpacing(3) }
                    Button { login = true } label: { HStack { Text(AppLocalization.text("连接服务器", "Connect to server")); Spacer(); Image(systemName: "arrow.right") }.compact(13, weight: .semibold).padding(.horizontal, 16).frame(height: 46) }.buttonStyle(.plain).foregroundStyle(.white).background(.blue, in: Capsule())
                }.padding(20).background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 24))
                HStack(alignment: .top, spacing: 7) { Image(systemName: "key.horizontal"); Text(AppLocalization.text("登录凭据仅保存在这台 iPhone 的 Keychain。", "Login credentials are stored only in this iPhone's Keychain.")) }.compact(11).foregroundStyle(.secondary).padding(.horizontal, 4)
            }.padding(.horizontal, 20).padding(.bottom, 24)
        }.background(Color(.systemGroupedBackground)).sheet(isPresented: $login) { NavigationStack { LoginView(source: source) } }
    }
}
