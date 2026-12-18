# claude-oauth：实现笔记与状态

基于 upstream ARTEX，截至 2026-12-06。

设计在 `docs/claude-oauth-design.zh.md`（下文叫"设计文档"）。这里放的是会随进度变的东西：改了哪些文件、测了什么、和同类实现逐条对照的过程、还没做的。

## 1. 接入 ARTEX 的改动

新增格式常量 `FormatClaudeOAuth`，其余都是让现有逻辑接受"没有 key、没有 base URL"的 profile：

| 位置 | 改动 |
|---|---|
| `agent/provider.go` | 格式常量；`NeedsAPIKey()` 对它返回 false；`FromEnv` / `ConfigFrom` 支持 `claude-oauth`（清空 base URL，key 是 profile 的 setup-token，默认模型 `opus`）；`NewProvider` 分流到 bridge |
| `db/schema.sql`、`db/migrations_fork/0001_…sql` | `llm_profiles.format` 的 CHECK 约束加上新值 |
| `db/config.go` | `PoolProfiles` 不因为没 key 把它排除（没 token 的调用自己报 401）；`SaveProfile` 把 setup-token 当 key 加密保存（留空保留原值），清掉 base URL，从别的格式改过来时清掉遗留的 key |
| `server/server_mgmt.go` | 保存 profile 时校验并清字段；切到该格式不再要求重新输入 key；模型列表接口用 token 走 profile 代理请求 Anthropic Models API（`GET /v1/models`），失败或为空时退回 sidecar 的 `models` 命令（Claude Code 的 /model 列表）；没 token 或 401 时报 `no usable Claude token (401): …` |
| `server/task_llm.go`、`engine.go`、`task_llm_wait.go`、`llmpool.go`、`goals.go`、`server.go`、`scheduler.go`、`engine_timeout.go`；`llmpool/`；`agent/planner_progress.go`；`db/task_llm_wait.go`、`schema.sql`、`migrations_fork/0002_…sql` | 订阅额度挂起与断点等待（设计文档第 8 节） |
| `server/task_resolution.go` | 任务解析 profile 时不因为没 key 判它不可用 |
| `agent/claude_bridge_refusal.go`（新）、`claude_bridge.go`、`claude_bridge_process.go`；sidecar `src/session.ts`、`errors.ts`、`env.ts`、`protocol.ts`、`PROTOCOL.md` | safeguard 拦截后换到 refusal fallback 模型（设计文档第 7.1 节），协议升到 v3。server 侧没改代码：任务路由和 worker 的 model_error 重跑本来就会重试这种错误，只加了一个测试（`server/task_llm_wait_test.go`） |
| `web/…/system/llm/page.tsx` 等 | LLM Profiles 页新增"Claude OAuth"格式（含只写的 CLAUDE_CODE_OAUTH_TOKEN 字段和 Models API 模型列表），隐藏不适用的字段；类型定义同步 |
| `Dockerfile` | 新增 `claude-bridge` 构建阶段编译 TS；运行阶段装生产依赖和对应平台的 Claude Code 二进制，删掉 musl 版，并在构建时跑一次 `--version` 确认能用 |
| `docker-compose*.yml`、`.env.example` | 不传 `CLAUDE_CODE_OAUTH_TOKEN`：token 只存在 profile 里 |
| `README.md`、`docs/claude-oauth.md` | 使用说明 |

profile 字段的映射：Thinking *Enabled* → adaptive + summarized，*Disabled* → 关；reasoning effort → SDK effort（`low`/`medium`/`high`/`xhigh`/`max`，留空默认 `high`）；模型留空默认 `opus`（CLI 的别名，指最新的 Opus），所有角色都一样，profile 里显式填的值优先；max tokens → `CLAUDE_CODE_MAX_OUTPUT_TOKENS`（开会话时生效）；代理只接受 `http://` / `https://`。

### 1.1 界面

任务详情页的 LLM 按钮在等待时显示 "Subscription limit · resumes <时间>"，弹出框里有说明和原因；任务 DTO 多了 `llm_wait_until`（RFC3339）和 `llm_wait_reason`。活动流里有开始等待和恢复两条记录，会弹出提示。新加的界面文字没有走 i18n（和这个分支其它 claude-oauth 界面文字一样）。

## 2. 代码规模与测试

| 部分                | 文件                                                                                                                                                                                                                   | 行数                  |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- |
| Go provider       | `agent/claude_bridge.go`、`_history.go`、`_process.go`、`_quota.go`、`_refusal.go`、`_usage.go`                                                                                                                          | 约 2340              |
| 订阅等待（server / db） | `server/task_llm_wait.go`、`db/task_llm_wait.go`                                                                                                                                                                      | 约 300               |
| Go 测试             | `agent/claude_bridge_test.go`（18 个）、`_quota_test.go`（8 个）、`_failover_test.go`（3 个）、`_refusal_test.go`（9 个）、`_live_test.go`；`llmpool/pinned_test.go`；`server/task_llm_wait_test.go`（7 个）；planner 1 个；`db/` 和 `server/` 的 claude-oauth 测试各 1 个 | 约 2500              |
| sidecar 源码        | `sidecar/claude-bridge/src/*.ts`（8 个文件，`session.ts` 占一半）                                                                                                                                                             | 约 1340              |
| sidecar 测试        | `test/fake.ts`、`test/session.test.ts`（35 个）                                                                                                                                                                          | 约 820               |
| 现有文件改动            | 在现有文件里接上 provider、额度等待、用量面板和界面                                                                                                                                                                  | 见 `git diff --stat upstream/main` |

Go 单测用假 sidecar 覆盖：纯文本轮、工具轮加续接、多工具轮、历史不匹配重建、工具集变化重建、一次性调用、context 取消、sidecar 崩溃恢复、配额耗尽映射、过期会话透明重建、忙会话并发调用、空闲回收、原始请求记录、历史摘要、重放提示、配置解析；本轮加了订阅挂起、本地故障不切换并就地重试、默认模型、重建与关会话日志（2.1）；之后又加了 refusal fallback（2.2）。

2026-12-06 第二轮的验证结果（Windows 主机，临时 Postgres 16 容器）：

- `go build ./...`、`go vet ./agent ./db ./server ./llmpool`：通过
- `go test ./llmpool`、`./db`（接 Postgres）：全过
- `go test ./agent`（接 Postgres）：本轮新增和 bridge 相关的全过；4 个失败（符号链接权限、目录 sync 被拒），在不含本分支改动的干净 `HEAD` 导出上同样失败，是这台 Windows 机器的环境问题
- `go test ./server`（接 Postgres）：本轮新增和 claude-oauth 相关的全过；21 个失败（符号链接权限、目录 sync 被拒、PowerShell 不认 `&&`、路径分隔符），在干净 `HEAD` 上同样失败
- sidecar `npm test`：30 个全过；`npm run build` 已重新生成 `dist/`
- `web` 下 `tsc --noEmit`：无错误；`npm run test:i18n`：11 个全过

前期 spike 用 6 组探测脚本（脚本和样本都不在仓库里），探的是：登录方式与 API key 的优先级、容器里无登录 / 假 token 的表现、handler 长时间挂起（最长 12 分钟）、并行与串行工具调用、原始 JSON Schema 下发、连接器、中断、请求体抓取、流事件（含 summarized thinking）、各种超时。

### 2.1 订阅额度部分的测试

- agent：挂起规则（各种事件组合、只延长不缩短、到期、手动解除、阈值环境变量）；真实 provider 加假 sidecar 的端到端：硬拒绝后其它会话和一次性调用不碰 sidecar 就失败；越过阈值或走额外用量时本轮跑完、下一轮被拒；默认模型和 effort；重建与关会话日志；本地故障不切换、就地重试一次。
- llmpool：带标记的错误不切换、不动熔断器（流式和非流式）。
- server：任务路由遇到挂起时调用 `wait`、不推进链、不升级、不重试；带标记的其它错误不升级；接 Postgres 的端到端：记录等待、只通告一次、resolver 停、DTO 字段、重启读回、未到期不恢复、到期恢复并重开 intent、截止时间加回、手动保存提前恢复；目标分解被拒时任务不失败、等待结束重跑分解；订阅 profile 在全局池里是链尾、做头时不建池。
- planner：被拒的一轮不记为规划失败。
- 用量面板：agent 按登录和窗口保留最新读数（新读数覆盖旧的、过了重置时间报为已重置、按登录分组、输出里没有 token），假 sidecar 的 `rate_limit` 事件记到发出它的会话的登录上；server 接口按 profile 保存的 token 分组、带挂起状态；也测空状态和读 profile 出错。
- 只靠推理、没有测试覆盖的：引擎 `runIntent` 终态路由那一行（`isTaskLLMQuotaBlocked`）本身没有端到端测试，依据是路由函数的单测和链耗尽时同一条分支的既有测试；主 agent 和 chat 的行为是读代码得出的。

### 2.2 refusal fallback 的测试

- sidecar（`session.test.ts` 新增 5 个）：`message_delta` 带 `stop_reason: "refusal"` 时发且只发一次 `turn_error` `refusal`，带类别、无状态码，refusal 的 `message_delta` 和 `message_stop` 不转发，说明文字只进日志且擦过；后面跟着的 `model_refusal_no_fallback`、错误帧、result 不重复上报；只有 `model_refusal_no_fallback` 或只有错误帧时也能识别，畸形类别丢掉；`model_refusal_fallback` 在回合中和空闲时都判失步；会话选项里带两个关闭开关和 `switchModelsOnFlag: false`，继承来的 `CLAUDE_CODE_REFUSAL_FALLBACK_CATCH_ALL` 被去掉。
- agent（`claude_bridge_refusal_test.go`，真实 provider 加假 sidecar，假 sidecar 新增 `refuse*` 几个指令，只在指定模型上拒）：模型比较；还没有内容时就地换（拒在任何事件之前、拒在 `message_start` 之后两种），只有模型变、历史原样重放、切换和重建日志、被拒会话的关闭日志；有内容之后拒：错误带标记、文字和 server 测试用的完全一致、无状态码、不像配额，重发落在 `claude-opus-5`，之后续接和因工具集变化的重建都留在 `claude-opus-5`，关闭日志 `demoted=true`，同一 provider 的其它 key 不受影响；已经在 fallback 模型上（profile 就是它，或刚换过去又被拒）不再换、不循环；没有 session id 的调用只在当次就地换；本地故障重试和换模型两种预算互不占用（两种先后顺序都测）；空闲回收后回到 profile 的模型；放进挂着付费成员的 `llmpool.Pool`（就地换成功、有内容后上抛、换过去又被拒）都不切到付费成员、熔断器不动。
- server（`task_llm_wait_test.go` 新增 1 个）：同样文字的带标记错误，任务路由在只吐过 `message_start` 时做同 provider 重试并拿到回答，已提交输出时原样上抛，且 `retryableWorkerModelError` 为真（worker 会重跑）；链不推进。

这一轮的验证结果（Windows 主机，没有 Postgres）：

- `go build ./...`、`go vet ./agent ./llmpool ./server`：通过
- `go test ./agent -run 'ClaudeBridge|ClaudeOAuth|ClaudeQuota|ClaudeSubscription|ClaudeRefusal'`：38 个全过（`-count=3` 也稳定）；`go test ./llmpool`：通过；`go test ./server -run 'TaskLLM|ClaudeOAuth|ClaudeSubscription|IsQuotaExhausted|IsRetryable'`：通过（需要 Postgres 的跳过）
- 不带 `-run` 的 `go test ./agent`（没有 Postgres，数据库测试跳过）：只有 `TestOpenScanOutputConfinement` 失败，原因是 `os.Symlink` 报权限不足，即这台机器上已知的符号链接权限问题，和本改动无关
- sidecar `npm test`：35 个全过；`npm run build` 已重新生成 `dist/`

CLI 自带的 refusal 处理怎么关，是读 SDK 0.3.337 的 `sdk.d.ts`（`SDKModelRefusalFallbackMessage`、`SDKModelRefusalNoFallbackMessage`、`Settings.switchModelsOnFlag`）和打包的 CLI 二进制（`@anthropic-ai/claude-agent-sdk-win32-x64/claude.exe`，CLI 2.1.337）里的 JS 得出的：refusal fallback 的总开关读 `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK`（布尔环境变量，`CLAUDE_CODE_NO_MODEL_FALLBACK` 也会关它），每个请求能不能 arm 还看 `switchModelsOnFlag`（默认开）；`CLAUDE_CODE_REFUSAL_FALLBACK_CATCH_ALL` 只在已经 arm 时决定没有类别映射的 refusal 走不走；主线程另有一个同模型的 refusal retry，读 `CLAUDE_CODE_DISABLE_REFUSAL_RETRY`。SDK 的 `fallbackModel` 选项是给过载和不可用用的，sidecar 不设。

## 3. 同类实现的对照：Claude Code ↔ ARTEX "code mode" 桥

来源：Mohamed Thoufeeq，《"AI Won't Help You Hack." I Plugged Claude Code Into an Autonomous Pentest Platform…》（Medium，2026-11-25）。对方的桥代码没有公开，下面只依据文章正文。

两种做法的差别表和不采纳的结论在设计文档第 11 节，这里是逐条对照的过程。

### 3.1 五个坑，逐条对照

**坑 1：agent 自己的 shell 不是你的沙箱。** 对方的 Claude Code 等不到结果时直接在工作站上跑了 `nslookup` 和证书透明度查询，绕过了 scope gate、审批、噪声控制和证据采集，平台完全看不见。这是全文最重要的一条。

我们的现状：`tools: []` 关掉了全部内置工具，`allowedTools` 只列 `mcp__artex__*`，`settingSources: []`，`strictMcpConfig: true`，账号连接器也挡掉了。spike 里抓过实际发给 API 的请求（hardened 请求抓取），工具列表里只有 `mcp__artex__noop`，模型手里确实没有 shell。

原来缺第二道保险和回归检查，全靠 `tools: []` 一个开关。现在已补上：

- 显式的 `disallowedTools`：SDK 0.3.337 的 `BUILTIN_TOOL_NAMES`（54 个）加 `LEGACY_TOOL_NAME_ALIASES` 的旧名（`Task`、`KillShell` 等），和 `tools: []` 互为备份。sidecar 有个单测：SDK 导出的名字只要有一个不在我们的列表里就失败，升级 SDK 时必须回头看。
- `session.ts` 处理 `content_block_start` 时，`tool_use` 的名字必须正好是本会话注册过的 `mcp__artex__*` 名字，否则立即判失步、关会话，这个块不转发给宿主（以前会去掉前缀原名转发）。`server_tool_use`、`mcp_tool_use` 等任何其它工具块同样处理。
- live 测试加了断言：sidecar 把 CLI 的 `system/init`（会话实际拿到的工具列表和模型）作为 `session_init` 事件转给宿主，宿主记在会话上，测试检查列表里只有 `mcp__artex__*`。这是从宿主侧能看到的最接近"发给 API 的工具列表"的东西：init 列表是 CLI 会话拥有的工具，工具搜索关掉后它就是请求里的工具，spike 的抓包也是这个结果。要看真正的请求体，只能像 spike 那样在 CLI 和 API 之间抓包，宿主侧看不到。宿主收到带非宿主工具的 init 时打一条 warn 日志，但不判失败（没法实跑验证会不会有关不掉的工具，判失败可能让整个格式不可用）。

**坑 2：模型猜工具参数。** 对方没把 schema 给模型，模型猜错字段名，被 ARTEX 以"不在范围内"拒掉，模型随后编了一个听起来合理但错误的结论。我们的 schema 是原样下发的，不存在这个问题，不需要改。

**坑 3：看不到结果就开始总结。** 对方因为调用是事后执行的，模型拿到占位符后直接写了"什么都没做"的事实。一次运行 244 条真实命令，另一次是 0。我们的 handler 挂起到真实结果返回，模型的时间观和编排器一致。相关的风险点是工具跑得久时 CLI 自己超时往下走——spike 的超时脚本验证过 5 秒超时会导致这种情况，所以 server 超时设成了 Node 定时器的最大值，并且有失步检测兜底。不需要改。

**坑 4：原生 API 白送的那些管道。** 调用 ID 唯一、结果和调用对应、去重，我们都由原生 tool use 保证。对方还踩到 70 KB 的 planner 提示词超出 Windows 约 32K 的命令行长度限制。我查了 SDK 0.3.337 的打包代码，里面没有 `--system-prompt` 参数，`systemPrompt` 是放在初始化控制消息里走 stdin 的，所以这条不影响我们。live 测试已加一条约 120 KB system prompt 的用例（口令放在最末尾，模型答对才算收到全部内容），还没在 Windows 上实跑。

**坑 5：模型选错。** 对方默认用最小最快的模型，规划很浅、结论下得太早，后来改成最强模型加高 effort。我们原来的默认是 `sonnet`，现在按所有者的决定改成：

- 默认模型 Opus 5.5（`claude-opus-5-5`；现在是别名 `opus`），默认 effort `high`，所有角色（planner、worker、主 agent、chat、各种 helper）一样，profile 里没填才用默认，填了以填的为准。`ConfigFrom`、`FromEnv`、provider 本身、Web 新建 profile 的预填值和模型列表都改了。
- 代价是额度用得快：订阅是所有角色共享的。`docs/claude-oauth.md` 里写了省额度的办法：worker 角色（或任务链）绑到第二个用 `sonnet` 的 claude-oauth profile，planner 和主 agent 留在 Opus。额度见底时不会切到 API key，而是等（设计文档第 8 节）。

### 3.2 文章之外，对照时查出来的问题

**本地故障会触发 failover。** `llmpool/pool.go` 的 `shouldFailover` 把没有 HTTP 状态的错误一律当成传输层故障并切换 profile。我们有一批错误不带状态：sidecar 崩溃（`errBridgeExited`）、`desync`、`stream_restarted`、`unstreamed`、`session_ended`、`unknown`。

已用测试复现（`agent/claude_bridge_failover_test.go`，真实 provider 加假 sidecar，放进一个后面挂着"付费成员"的 `llmpool.Pool`）：改之前，新会话第一轮遇到这五种错误，请求全部被切到付费成员上并由它作答；sidecar 在吐出 `message_start` 之后才崩溃的情况没有切换（池的"已吐出事件"窗口挡住了）。

现在的做法：

- provider 内部就地重建重试一次，条件和"过期会话透明重建"一样：尚未向上游吐过事件、本次调用第一次失败。open 和 continue 都适用。
- 重试仍失败时，错误带 `PinnedToProfile` 标记上抛：全局池不切换、熔断器不记，任务链不推进也不进连续失败升级。上层照常做有界的重试：任务路由的同 provider 重试（默认 2 次，有退避），worker 的 model_error 重跑（默认 2 次，3 秒退避），之后 intent 记为 blocked。没有紧循环。

**可观测性。** 已加：

- 每次重建在 info 级别打一条 `[claude-bridge] rebuilding session`，带 key、新会话 id、原因、这是该 key 的第几次重建、历史条数。原因细到：历史分叉（压缩、恢复、改过的记录）、新消息接不上、system prompt / 工具集 / 模型等哪一项变了、会话已关闭、sidecar 重启、上一次尝试失败（带失败种类）、空闲回收或会话上限之后的回来。
- 每个会话关闭时打一条 `[claude-bridge] session closed`：轮数、工具调用数、重建次数、打开原因、输入 / 输出 / cache 读 / cache 写 token。持久会话用 info，一次性会话（摘要、旁路提问）用 debug。

## 4. 还没做的

验证类：

- 真实订阅上的 live 测试（`ARTEX_CLAUDE_BRIDGE_LIVE=1 go test ./agent -run TestClaudeBridgeLive`）还没跑过，包括新加的"只提供 `mcp__artex__*` 工具"断言和 120 KB system prompt 用例。
- 真实订阅在接近上限、用完、走额外用量时 CLI 实际发出的 `rate_limit_event` 没有抓过样本；设计文档第 8 节的判断依据是 SDK 0.3.337 的类型定义和打包代码，测试用的是按类型构造的事件。
- `disallowedTools` 在真实 CLI 上的效果（会不会因为某个名字导致会话起不来）没有实跑验证。
- Docker 镜像没有实际构建过，Dockerfile 新增的两段未验证。
- 没有在 Web 界面里建 profile 跑过完整任务，也没有在界面上看过等待状态。
- refusal fallback（设计文档第 7.1 节）没有在真实订阅上见过一次 refusal：`stop_details` 在 `message_delta.delta` 里、refusal 之前总有 `message_start`、类别的取值，都是按 CLI 打包代码和 SDK 类型推的，假 sidecar 按这个构造。关掉 CLI 自带处理的两个环境变量和 `switchModelsOnFlag` 设置也只读了代码，没有实跑确认 CLI 真的不再自己换模型或重试（真跑了也只会表现为失步，不会悄悄换模型）。CLI 升级时要重看这几个名字。
- `claude-opus-5` 在订阅登录上能不能用、换过去后 Opus 5 的周窗口怎么计，没有实跑。live 测试里没有 refusal 用例（没法稳定触发）。
- 被拒之后 worker 经 model_error 重跑落到 fallback 模型，这条端到端路径没有测试；依据是任务路由和 `retryableWorkerModelError` 的单测、norma 在流出错时不记录这一轮（`harness/query.go` 的 `ReasonModelError` 分支），以及 worker 重跑时会话 id 不变。planner、主 agent、chat 是读代码得出的：下一次调用用同一个 session id，就落在 fallback 模型上。
- `CHANGELOG.md` 没加条目。

来自第 3 节的改动，状态：

1. 非宿主工具调用立即判失步 + 显式 `disallowedTools`（3.1 坑 1）：已做，有单测。
2. 本地故障就地重试一次，不直接 failover（3.2）：已先用测试复现，再修，有单测。
3. 会话级计数和重建原因日志（3.2）：已做，有单测。
4. live 测试加两条断言：工具列表只有 `mcp__artex__*`（用 `session_init` 实现，见 3.1）；100 KB 以上 system prompt：已写，未运行。
5. `docs/claude-oauth.md` 的模型搭配（3.1 坑 5）：默认改成 Opus 5.5 + high，文档写了省额度的搭配。

设计上的遗留（额度信息是被动的、等待按任务停、手动恢复的范围）写在设计文档第 12 节。还有一条界面上的：LLM 页面"轮询顺序"那条显示仍是全部 profile，没有标出订阅 profile 之后的成员已经不会被用到。
