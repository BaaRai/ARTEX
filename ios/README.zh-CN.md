# ARTEX iOS

[English](README.md) · 简体中文

这是 ARTEX 主仓库中的 SwiftUI 客户端，支持通过 HTTPS 访问多个远程源，查看任务、任务会话、发现、资产和归档。界面跟随设备语言显示英文或简体中文，服务器内容与 API 标识保留原文。

## 服务端兼容性

- 客户端先通过 `GET /api/health` 确认服务返回 `{"ok":true}`，再调用 `POST /api/auth/login` 或使用已有令牌登录。认证后须确认服务名为 `artex`，且可访问 `GET /api/tasks`，才将凭据保存到本机 Keychain。客户端不保存密码。
- **本机数据**按远程源、已验证的服务器地址和登录身份隔离。凭据缺少地址或缓存标识，或地址与当前源不一致时，需要重新登录。退出登录会移除本机凭据，并尝试删除该源的草稿和缓存。如果删除失败，请解锁设备，在「远程源」中点「重试」。重试会保留之后登录的账号数据。使用相同的已有令牌重连时保留数据。密码登录时，只有 `GET /api/me` 返回的用户名和正整数账号 ID 均与上次一致，才保留数据。输入用户名时的大小写和首尾空格不影响判断。更换已有令牌或账号信息不完整时，将使用空缓存。推送需按源和登录身份单独开启，旧版全局开关不会自动启用任何源。
- **Sessions** 通过 `/api/exploration/activity/history` 展示主对话分段、规划器和执行器会话。设备登录由另一组接口 `/api/me/sessions` 管理。退出当前 JWT 登录时，客户端调用 `POST /api/auth/logout`。旧版无会话令牌即使退出成功也可能在到期前继续有效。请求失败时，客户端清除本机凭据并提示服务端撤销尚未确认。
- **任务内的 Findings** 包含继承记录，在本地筛选和分页。服务端对当前任务和每个直接来源任务分别最多返回 200 条记录。全局 Findings 页使用服务端分页。
- **模型状态**仅在认证后的健康检查声明 `model_telemetry_v1` 时显示。`GET /api/llm/telemetry` 支持查询最近 1、6 或 24 小时，仅在任务视图传入正整数 `task_id`。响应中的 `providers` 按模型分组，缺失的 TTFT 样本不参与耗时统计。
- **归档**通过 `POST /api/tasks/{id}/archive` 创建，通过 `POST /api/task-archives/{id}/restore` 恢复。客户端通过 `/api/task-archives/{id}` 跟踪排队进度。未声明 `preserve_delete_v1` 时，保留证据的删除操作保持禁用。
- **可选扩展**仅在当前源认证后明确声明对应能力时启用。上游暂未提供移动端专用令牌（`mobile_tokens_v1`）、推送注册（`mobile_push_v1`）和拦截统计看板（`mobile_intercepts_v1`）。兼容的扩展可在密码登录后签发专用令牌，退出时通过 `DELETE /api/mobile-tokens/self` 撤销。移除远程源或修改地址会清除本机凭据和草稿，推送清理失败不影响本机操作。如需请求服务端撤销，请先退出登录。

## 构建与测试

使用 Xcode 26.3 或更新版本打开 `ios/ARTEX.xcodeproj`，最低支持 iOS 26。安装 iOS 平台和模拟器运行时后，从仓库根目录执行以下命令。

```sh
cd ios
swift test
python3 scripts/generate_project.py
xcodebuild -project ARTEX.xcodeproj -scheme ARTEX -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

内置地址仅为无效示例，请通过远程源菜单添加可信的 HTTPS 服务器。真机安装需替换占位 Bundle ID `com.example.artex`，并配置签名团队与描述文件。沿用已有凭据需要原 App 身份和 Keychain service。如需 APNs，请为 App ID 启用推送能力并配置匹配的描述文件。Debug 使用开发权限和沙盒服务器，Release 使用生产权限和生产服务器。

以 `--demo` 启动 Debug 构建即可使用隔离的示例数据。演示草稿与缓存仅存于本次运行的内存中，跳过 Keychain、凭据导入和 APNs。非演示模式下，调试版文件导入需显式传入 `--enroll-device`。项目不包含凭据、设备回执、截图和部署脚本。

联网 UI 测试仅在测试运行器设置 `ARTEX_RUN_LIVE_TESTS=1` 后启用，需要已配置并登录测试服务器的测试设备。请准备至少一条虚构的根域名资产记录和一个测试任务。任务列表的首项需要有标识以 `intent:` 开头的 Worker 会话，且该会话至少包含一条活动记录。测试禁用推送同步，不附加截图，不申请通知权限或发送测试通知。Xcode 仍可能在测试结果中记录诊断信息，请使用虚构数据。

## 许可证

ARTEX iOS 是 ARTEX 的一部分，采用 GNU Affero General Public License v3.0 许可证。完整许可证文本见仓库根目录 [`LICENSE`](../LICENSE)。
