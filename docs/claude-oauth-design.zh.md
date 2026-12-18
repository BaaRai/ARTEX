# claude-oauth：架构设计

`claude-oauth` 这个 LLM 格式的设计：为什么是这个结构、每一块落在哪、哪些是有意的取舍。只写设计，不记进度。

相关文档：

- 使用说明：`docs/claude-oauth.md`
- Go 与 sidecar 之间的协议全文：`sidecar/claude-bridge/PROTOCOL.md`
- 改动清单、测试与验证结果、和同类实现的逐条对照、待办：`docs/claude-oauth-impl-notes.zh.md`

UML 图在 `docs/diagrams/`，由 `gen_bridge_diagrams.py` 生成；要改图就改脚本再跑一次，脚本会检查框重叠和文字溢出。图故意只画主干，细节都在正文里：

| 图 | 内容 | 嵌在 |
|---|---|---|
| `bridge-deployment.svg` | 哪些在宿主机、哪些在 Docker：`artex` 容器里有面板、sidecar 和 CLI；runner、每个任务的 worker 和出口代理、postgres 也在 Docker 里；宿主机上只有 `claude setup-token` 拿到的 Claude 令牌（粘贴进 profile），上面是 Anthropic API 和测试目标 | 第 2 节 |
| `claude-bridge-classes.svg` | 主要的类：Go 侧 provider / session / host / quota，Node 侧 Bridge / Session | 第 2 节 |
| `claude-bridge-sequence.svg` | 一次工具调用：第一次调用，然后续接 | 第 4 节 |
| `claude-bridge-states.svg` | 订阅挂起和任务等待 | 第 8 节 |

## 1. 要解决的问题

ARTEX 的所有模型调用都走 API key。目标是加一种 LLM 格式 `claude-oauth`，让 planner、worker、主 agent、chat 全部跑在操作者自己的 Claude 订阅登录上，上层的工具、沙箱、审批、目标、预算、压缩一律不动。

订阅登录只能通过 Claude Code 二进制使用，能从程序里驱动它的是 Claude Agent SDK（TypeScript），而 ARTEX 是 Go。Go 侧一个新的 provider，通过 stdio 驱动一个 Node sidecar，sidecar 里跑 Agent SDK，SDK 再拉起 Claude Code CLI 进程。

## 2. 总体结构

![部署视图](diagrams/bridge-deployment.svg)

![类图](diagrams/claude-bridge-classes.svg)

图里省掉的几个类：`bridgeHost` 还持有 `bridgeProc`（sidecar 进程，最多一个，挂了下次调用再拉起）和每个会话一个 `bridgeSub` 事件队列，并且引用 provider 的 `bridgeSession`（`track`，用于 LRU 上限和空闲回收）。`bridgeQuotas` 按登录（token 的 credential key）各持有一个 `bridgeQuota`，所以挂起是同一个 token 的所有会话共享的。`ClaudeQuotaError` 和 `bridgeCallError` 都实现 `PinnedToProfile()`；`llmpool.Pinned` 只看这个方法，不看具体类型。

三层各管一件事：

| 层                      | 负责                                       | 不负责           |
| ---------------------- | ---------------------------------------- | ------------- |
| `claudeBridgeProvider` | 决定这次调用是续上已有会话还是重建；把事件翻译成 norma 的流事件；错误映射 | 进程生命周期        |
| `bridgeHost`           | sidecar 的启动、重启、空闲回收；事件按会话分发；会话数上限        | 会话内容          |
| sidecar `Session`      | 驱动 SDK、把工具调用挂起等宿主回结果、发现失步就关会话            | 任何历史判断（宿主说了算） |

## 3. 核心设计：无状态调用对上有状态会话

这是整个设计里最关键的矛盾。norma 的 `Provider` 是无状态的，每次调用都把完整对话重发一遍；SDK 会话是有状态的，自己记着历史。

做法是每个 norma session id 对应一个 SDK 会话，并记下它已经消费过的历史的逐条摘要（digest）。每次调用按下面的规则分流（`plan()`）：

- **续接**：这次的历史 = 已记录的历史 + 一条新的 user 消息（上一轮工具调用的结果，或一段新文本）。只把这一条消息转发过去，会话的 prompt cache 继续有效。
- **重建**：其它任何情况——压缩过、任务恢复、工具集变了（比如延迟加载的工具被解锁）、system prompt 变了、模型或思考模式变了、会话死了或失步了。开一个新会话，第一条消息把整段历史当成文字记录（transcript）重放。
- **一次性**：没有 session id 或没有工具的调用（压缩摘要、旁路提问、各种 helper），开一个用完即关的会话。

几个支撑细节：

- **历史归一化**（`normalizeBridgeHistory`）：丢掉 thinking 和 boundary 块、空文本、空消息，合并相邻同角色消息。带签名的 thinking 块带不进新会话，所以比对和重放都不看它。
- **消息摘要**（`bridgeMessageDigest`）：相邻文本块先拼接，工具入参按规范化 JSON（键排序、去空白、数字保留原字面）比较。这样 bridge 流出去的回复和 norma 从这些事件里记下来的那份，摘要是一致的。
- **会话选项摘要**（`bridgeOptionsDigest`）：system、工具集、模型、思考模式任何一项变了都判定为需要新会话。
- **重放提示**（`bridgeSeedPrompt`）：每条记录用一个每次随机生成的标记行分隔，工具输出里就算模仿这个格式也伪造不出一轮对话。
- **过期会话透明重建**：续接时如果 sidecar 说会话已经没了（`session_ended`），且还没向上游吐过任何事件，就地重建重试，调用方无感。同样的条件现在也覆盖其它本地故障（sidecar 退出、`desync`、`stream_restarted`、`unstreamed`、`unknown`），开新会话时也适用，每次调用最多一次（第 7 节）。refusal 换模型另有自己的一次就地重试（第 7.1 节）。

## 4. 工具调用：挂起再回填

ARTEX 的工具必须由 ARTEX 自己执行（要过沙箱和审批），不能让 CLI 执行。实现方式：

1. sidecar 把宿主工具注册到一个进程内 MCP server 上。模型看到的名字是 `mcp__artex__<name>`，schema 原样（逐字节）下发。CLI 自带的工具全部关掉（`tools: []`），另外再用 `disallowedTools` 按名字禁一遍（SDK 的 `BUILTIN_TOOL_NAMES` 加旧别名，两道互为备份），只允许这个 server 的工具。
2. 模型调用工具时，CLI 调用 sidecar 的 handler，handler 挂起不返回。
3. sidecar 在这一轮的 `message_stop` 之后发 `turn_done`，带上这一轮所有的 `tool_use_ids`。注意是按 `message_stop` 报，不是按 handler 被调用报——CLI 是逐个调用 handler 的，宿主可能先答了还没轮到的那个，这种结果先存着，handler 一触发立刻返回。
4. ARTEX 照常执行工具，下一次调用带着结果进来，provider 发 `continue`，sidecar 把结果交还给挂起的 handler，模型继续。
5. 结果消息里如果还夹着别的 user 内容（todo 提醒、任务通知、技能文本），拼到最后一个工具结果后面，因为 CLI 在工具回合里没有别的位置放。

handler 靠 `_meta["claudecode/toolUseId"]` 找到对应的调用；没有的话按（工具名，规范化入参）去匹配已经流出的块。

![一次工具调用回合与续接](diagrams/claude-bridge-sequence.svg)

图上半部分是第一次调用（新会话，历史以文字记录重放），下半部分是续接（只发工具结果，prompt cache 命中）。没画进去的分支：历史接不上时重建会话（第 3 节），失步时关会话并就地重试一次（第 5 节），额度挂起（第 8 节）。

## 5. 失步检测

宿主只在历史对得上时才复用会话，所以 sidecar 要保证：活着的会话里绝不出现宿主没要求的回合。出现下面任何一种就关掉会话，让宿主下次从自己的历史重建：

- 没有打开的宿主回合时收到了 `message_start`（例如 CLI 等 handler 超时后自己往下跑了）
- CLI 报了一个宿主没给过的 `tool_result`
- CLI 中止了一个挂起的 handler，而宿主并没有 interrupt
- 来了一个不属于已上报 assistant 消息的工具调用，或者对不上号
- 回复在 `message_stop` 前重启了（`stream_restarted`），或者没有流事件直接到达（`unstreamed`）
- 模型开了一个 `tool_use` 块，名字不是本会话自己的 `mcp__artex__*` 工具；或者任何别的工具块（`server_tool_use`、`mcp_tool_use` 等）。在 `content_block_start` 就判，CLI 还来不及执行，这个块也不转发给宿主
- CLI 报了 `model_refusal_fallback`：它自己换了模型重试被拒的回复，并换掉了会话模型（这套机制已经关掉，第 7.1 节）

CLI 自己的自动压缩（`DISABLE_AUTO_COMPACT=1`）和工具搜索（`ENABLE_TOOL_SEARCH=false`）也都关掉，原因相同：历史归宿主管。

## 6. 协议（v3）

换行分隔的 JSON。sidecar 启动时先发一行 `ready`（带协议版本和 SDK 版本），版本不对宿主拒绝启动；stdin 一关就关掉所有会话并退出，宿主死了不会留下 CLI 进程。v2 比 v1 多了 `rate_limit`、`session_init` 两个事件和"非宿主工具即失步"的规则。v3 加了错误种类 `refusal`（带 `category`）：被拒的回复不再以 `turn_done` 结束，v2 的 sidecar 会把它当成正常回复交给新宿主，所以必须升版本（第 7.1 节）。

| 方向 | 消息 | 作用 |
|---|---|---|
| 命令 | `open` | 开会话并跑第一轮（模型、system、工具、thinking、effort、输出上限、代理） |
| 命令 | `continue` | 空闲会话的下一轮：工具结果，或一条新 user 消息 |
| 命令 | `interrupt` | 停掉当前轮并关会话（被中断的会话不再复用） |
| 命令 | `close` / `shutdown` | 关一个 / 关全部并退出 |
| 事件 | `stream` | 原样转发 Messages API 的流事件，只把工具名还原成宿主的名字 |
| 事件 | `turn_done` | 一轮结束，带 stop reason 和待回填的 `tool_use_ids` |
| 事件 | `turn_error` | 一轮失败，带错误种类和宿主应当上报的 HTTP 状态 |
| 事件 | `session_closed` / `error` | 会话没了 / 命令解析失败 |
| 事件 | `rate_limit` | SDK 每次 `rate_limit_event` 原样转一份（只挑 `SDKRateLimitInfo` 里声明过的字段，改成下划线命名），由宿主决定是否挂起订阅 |
| 事件 | `session_init` | CLI 的 `system/init`：这个会话实际拿到的工具列表和模型 |

每个事件都带会话 id 和回合 id，过期事件可以识别出来。

## 7. 错误映射与 failover

sidecar 把 CLI 的各种失败归成十几种 `kind`，Go 侧再翻成 ARTEX 其它部分已经认识的形状（`bridgeError.err()`）：

- 订阅窗口用完 → `quota_exhausted` / 402。Go 侧不再只是返回一个错误，而是把整个订阅"挂起"到窗口重置，返回 `*agent.ClaudeQuotaError`（第 8 节）。
- 普通限流 → `rate_limited` / 429，按瞬时错误重试，不切 profile，也不挂起。
- 其余：`overloaded` 529、`server` 500、`auth` 401、`prompt_too_long` 413、`model_not_found` 404 等。
- 本地故障（sidecar 退出、`desync`、`stream_restarted`、`unstreamed`、`session_ended`、`unknown`）没有 HTTP 状态：还没向上游吐过事件时就地重建重试一次（open 和 continue 都适用，每次调用最多一次），仍失败再上抛。`llmpool` 的 `shouldFailover` 把没有状态的错误一律当传输层故障并切走，所以这类错误必须带下面的标记。上抛之后上层照常做有界重试（任务路由的同 provider 重试、worker 的 model_error 重跑，都有退避），之后 intent 记为 blocked，没有紧循环。

**claude-oauth 不做任何 failover。** 这个 provider 返回的每个错误都带 `PinnedToProfile()` 标记（`llmpool.Pinned`）：

- 全局池（`llmpool.Pool`）遇到带标记的错误不切下一个成员，熔断器也不记（`RecordCall` 对它是中性的，否则熔断打开后池会跳过它，等于换个方式切走）。
- 池的构建（`server/llmpool.go` 的 `poolChain`）：订阅 profile 做头时根本不建池；订阅 profile 出现在链中间时，它后面的成员全部去掉。从付费头切到订阅可以，从订阅切出去不行。
- 任务的 profile 链（`server/task_llm.go`）：配额错误不调用 `MarkTaskLLMProfileQuotaExhausted`、不推进游标；其它带标记的错误也不进"连续失败 3 次升级"那条路。

所以以前推荐的"订阅优先、后面挂一个 API key profile 兜底"作废：所有者不希望在订阅用完时花 API 的钱，额度用完就等。

### 7.1 safeguard 拦截：换到 Opus 5 继续

模型的回复以 `stop_reason: "refusal"` 结束（safeguard 拦了这一轮）时，不把它当成模型的答复交给上层，而是在同一个 profile、同一个订阅登录里换一个模型接着干。这不是 failover：不换 profile、不碰全局池和任务链，只是这个会话的模型变了。

- **谁来换。** 宿主换，不让 CLI 换。SDK 0.3.337 打包的 CLI 对 refusal 有两种自己的反应，都会在宿主没要求的情况下多跑一轮，和第 5 节"活着的会话里不出现宿主没要求的回合"冲突：一是 refusal fallback（换个模型重试一次并把会话模型换掉，发 `model_refusal_fallback`），默认开着；二是主线程上用同一个模型带一句提示再试一次（refusal retry）。sidecar 给 CLI 设 `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`（fallback 的总开关）和 `CLAUDE_CODE_DISABLE_REFUSAL_RETRY=1`，再通过 SDK 的 `settings` 选项把 `switchModelsOnFlag` 设成 false 作为第二道；万一还是收到 `model_refusal_fallback`，按失步处理。宿主看到 refusal 后自己重建会话。
- **怎么识别。** 通常是 sidecar 在 `message_delta` 里看到 `stop_reason: "refusal"`：这条 `message_delta` 和随后的 `message_stop` 都不转发，这一轮不发 `turn_done`，改发 `turn_error`，`kind` 为 `refusal`，没有 HTTP 状态，带上 `stop_details` 里的类别（`cyber` 等，有就带；`explanation` 是不稳定的说明文字，只进日志），然后关会话。CLI 的 `model_refusal_no_fallback` 通知和带 refusal 的错误帧说的是同一件事，只在 `message_delta` 缺席时才用得上：谁先到算谁，第一个就关了会话，后面的读不到，不会重复上报；没有打开的宿主回合时收到的按失步处理。被拒的回复不再以 `turn_done` 结束，协议因此升到 v3（第 6 节）。Go 侧得到的错误和其它错误一样带 `PinnedToProfile()`。
- **换成什么。** 固定换成 `claude-opus-5`（Opus 5，不是 profile 默认的 `opus`，即最新的 Opus），没有开关。effort、thinking、工具集、system prompt 都照 profile 原样。会话当前的模型已经是这个目标时不换，refusal 照旧作为错误上抛，不循环。
- **接着干的方式。** 就是第 3 节的重建：模型变了，开新会话，把宿主手里的历史当文字记录重放，被拒的那一轮不在历史里（norma 在流出错时不记录这一轮）。还没有内容到达调用方时就地重建重试，调用方无感。这里不把这条回复的 `message_start` 算作内容：refusal 要到 `message_delta` 才知道，那时 `message_start` 总是已经吐出去了；它只带用量，同一次调用里多一个 `message_start` 只是多加一份用量（任务路由对缓存住的 `message_start` 也是这么看的）。如果按"任何事件"算，就地重试实际上永远用不上。本地故障的就地重试仍按"任何事件"算。两种就地重试各有一次预算，互不占用：换模型不该用掉 fallback 模型上 sidecar 出问题时的那次重试，之前的本地重试也不该挡住换模型；第二次 refusal 时已经在 fallback 模型上，直接上抛，所以一次调用最多尝试三次。已经有内容到达调用方（refusal 常常出现在流的中途）就把错误上抛。错误文字不带 HTTP 状态，上层按瞬时故障处理：任务路由在还没提交输出时做同 provider 重试，已提交时原样上抛，再由 worker 的 model_error 重跑重发。两者都有界，重发时已经落在新模型上。
- **粘性。** 换过之后，这个 norma session id 记住"已降到 fallback"，同一个 key 的后续调用（没有工具的也一样）一直用 fallback 模型，直到这个 key 的会话被空闲回收；被会话上限挤掉不算，key 回来时仍用 fallback 模型。否则下一次调用按 profile 的模型算选项摘要，又会重建回原模型再撞一次。没有 session id 的调用只在本次调用里就地换，没法就地重试时就不换。粘性只在内存里，进程重启后从 profile 的模型重新开始。
- **额度。** fallback 模型用的是同一个订阅，Opus 有自己的周窗口（`seven_day_opus`）；它用完时照第 8 节挂起，不会再往别处切。
- **可观测性。** 每次切换打一条 info 级的 `[claude-bridge] refusal fallback`（key、原模型、目标模型、类别），随后那次重建的原因写明是 refusal fallback；会话关闭日志带上这个会话的模型和是否降过级（`demoted`）。上抛的错误文字也写明处理结果：对话已换到哪个模型、已经在 fallback 模型上，或者功能关了。

## 8. 订阅额度：不切换、断点等待

![状态机：订阅挂起、sidecar 会话、任务等待](diagrams/claude-bridge-states.svg)

两个状态机的粒度不同：订阅挂起按登录（token）算，用同一个 token 的所有 claude-oauth profile 共用；任务等待按任务存进数据库，带着它等的是哪个登录（`credential`，只存 token 的 SHA-256 前缀）。重启时先读回各任务的等待，再把每个登录的挂起设成它那些等待里最晚的时间，两边就对上了。

所有者的要求：claude-oauth 的订阅额度用完或快用完时，ARTEX 不能把活交给任何别的 profile（全局池、任务链、熔断器都不行），也不能用订阅的付费"额外用量"继续跑；任务要在干净的位置停下、保存进度、等窗口重置后自己恢复，也能手动提前恢复。普通的瞬时 429 保持原来的重试行为。

### 8.1 SDK 实际给了什么

依据 SDK 0.3.337 的 `sdk.d.ts` 和打包的 CLI 代码。`rate_limit_event` 在额度状态变化时发（不是每个请求），`rate_limit_info`（`SDKRateLimitInfo`）里声明的字段有：

- `status`：`allowed` / `allowed_warning` / `rejected`，说的是"当前起限制作用的窗口"。
- `resetsAt`：重置时间，unix 秒。
- `rateLimitType`：`five_hour`、`seven_day`、`seven_day_opus`、`seven_day_sonnet`、`seven_day_overage_included`、`overage`。
- `utilization`：已用比例（0..1，CLI 显示时乘 100），服务器给了才有。
- `surpassedThreshold`：越过的最高警告阈值（比例，拒绝时为 1）。
- `isUsingOverage`、`overageInUse`、`overageStatus`、`overageResetsAt` 等额外用量字段。CLI 代码里 `isUsingOverage` 的含义是"窗口已拒绝但额外用量允许"，也就是这个请求在花额外用量，此时 `status` 是 `rejected`、请求照常成功、`resetsAt` 是主窗口的重置时间。

sidecar 只挑这些声明过的字段，检查类型，改成下划线命名，作为 `rate_limit` 事件转给宿主；不做任何决定。

### 8.2 挂起（agent 侧，`agent/claude_bridge_quota.go`）

挂起属于一个登录：用同一个 token 的 claude-oauth profile 共用一份，别的 token 不受影响。满足下面任一条就挂起到 `resetsAt + 1 分钟`（不知道重置时间就挂 30 分钟，之后的第一次调用就是探测，被拒的调用不花钱）：

- `status` 为 `rejected`（用完）；
- 在花额外用量：`isUsingOverage`、`overageInUse`，或限制窗口就是 `overage`；
- 状态为 `allowed_warning` 或 `allowed`，且带的用量数字（`utilization` 与 `surpassedThreshold` 取大）达到停止阈值（CLI 是从各窗口读数推出 `allowed_warning` 的，高用量也可能出现在 `allowed` 上，所以看数字不看状态）。阈值固定为 0.9。没有数字的警告不处理：服务器的警告阈值没有文档，把它当成"快用完"可能在只用了一半的周窗口上停好几天。
- 另外，turn 以 `quota_exhausted` 失败时，用错误里的 `resets_at` 挂起。

挂起只会延长不会缩短（周窗口的挂起不会被五小时窗口的重置时间覆盖），"看起来正常"的事件也不会解除它；只有到时或者操作者手动恢复才解除。

挂起期间，每次调用（`run()` 一开始，包括一次性调用）立即返回 `*ClaudeQuotaError`，不碰 sidecar。已经在跑的 turn 不打断，跑完为止，所以停下的位置总是两次模型调用之间：上一轮的工具结果已经在记录里，下一轮还没开始。额外用量的情况下，触发挂起的那一轮已经在花额外用量，这一轮跑完，之后不再开新的；SDK 没有"不许用额外用量"的选项。

`ClaudeQuotaError` 的文字带 `status 402`，所以只看文字的代码（`IsQuotaExhaustedMessage`、同 provider 重试过滤）把它当成额度问题而不是瞬时故障，不会紧循环重试；它同时带 `PinnedToProfile()`，不会被切走（第 7 节）。

### 8.3 断点等待（server 侧，`server/task_llm_wait.go`）

没有另起一套检查点机制，用的是 profile 链耗尽时已有的那套：

- **记录等待。** 任务路由（`streamTaskLLM` / `completeTaskLLM`）看到 `ClaudeQuotaError`，不推进链、不升级，而是调用 `recordTaskLLMWait`：写 `task_llm_waits`（任务 id、到期时间、原因；fork 迁移 0002），内存里的 `Task` 也记上，第一次时发一条 `llm_failover` 活动（`llm_transition.mode = "waiting"`，带重置时间），然后返回一个 `quotaWait` 的 `taskLLMError`。全局、绑定、任务链三条路径都一样。
- **任务停下。** 引擎的 resolver 在任务等待期间返回空的 planner/worker，所以 planner 不开新一轮、worker 不领新 intent；`ReadyFor` 为假，开了并发上限时任务会照原有逻辑进入等待队列。任务状态显示仍是 running（和链耗尽一样）。
- **worker。** 正在跑的 worker 下一次模型调用被拒，`isTaskLLMRuntimeError` 为真所以不做 model_error 重跑，终态路由把 intent 记为 blocked、原因 `llm_quota_exhausted`（和链耗尽同一个原因）。它的记录停在最后一个完整的 turn 和工具结果上；重开后 worker 从记录续跑（"Continue."）。
- **planner。** 一轮里被拒，`Plan` 直接返回，不记 `RecordPlanningRetry`（否则反复被拒会把规划状态推到 needs_attention）。等待期间 resolver 不给 planner，不会开新一轮。
- **目标分解。** 新任务的目标分解被拒时不把任务标成 failed，只记一条"推迟"活动；等待结束时任务还没启动，就走 `admitTask` 重新跑分解。重启时这种任务不启动循环（否则 planner 的"无目标"分支会把它当成已完成），等等待结束再启动。
- **主 agent 和 chat。** 不拦，调用直接失败，错误里写明重置时间。用户消息已经先记进了会话记录，下一条消息时会一起被看到，不丢。主 agent 的失败同样会记录任务等待。
- **超时。** 等待期间任务的超时预算不走（截止协程把等待当成暂停），等待结束时把等待的时长加回 `deadline_at`，和暂停的做法一样。

### 8.4 恢复

- **自动。** 调度器每 5 秒一次的 tick 里先调 `resumeDueLLMWaits`：到期的任务删掉等待记录（顺带把等待时长加回截止时间），用 `ReopenIntentsByBlockedReason(llm_quota_exhausted)` 重开 intent，发一条 `llm_switch` 活动（`mode = "resumed"`），叫醒任务；没启动过的任务重新走准入。provider 的挂起到同一时间自己解除。窗口如果其实还没恢复，第一次调用被拒，任务重新进入等待。
- **重启。** 启动时在任何任务循环开始之前读回 `task_llm_waits`，恢复每个任务的等待，并把进程的挂起设到其中最晚的时间，避免重启后第一次调用去撞一个已知用完的窗口。
- **手动。** 在任务的 LLM 设置里保存（界面上按钮变成 "Save and resume now"），和重置耗尽的链是同一个动作：先结束等待并解除整个进程的挂起，再走原有的 `ReplaceTaskLLMProfiles`（它本来就会重开 `llm_quota_exhausted` 的 intent）。

## 9. 进程与资源管理

- sidecar 是懒启动的。构造 provider 不启动任何东西，校验 profile 很便宜；第一次调用才拉起。
- sidecar 挂了：所有在途调用收到 `errBridgeExited`，下一次调用重新拉起。
- 空闲回收（`reap`）：会话空闲超过 30 分钟就关；sidecar 这么久没有会话也没有调用就停掉。
- 会话上限 16，超出时关最久没用的空闲会话。
- 每个会话的事件走独立队列，读取协程不会被某个慢消费者卡住。
- 同一个会话上并发来了第二个调用：不排队，另开一次性会话处理。
- 每个会话有自己的临时工作目录，关会话时删除。
- sidecar 位置：在二进制旁边或工作目录下找 `claude-bridge/` 或 `sidecar/claude-bridge/`；Node 用 `PATH` 里的 `node`。
- 可观测性：每次重建在 info 级别打一条 `[claude-bridge] rebuilding session`，带 key、新会话 id、原因（历史分叉、新消息接不上、system prompt / 工具集 / 模型哪一项变了、会话已关闭、sidecar 重启、上一次尝试失败及其种类、refusal fallback、空闲回收或会话上限之后回来）、该 key 的第几次重建、历史条数。每个会话关闭时打一条 `[claude-bridge] session closed`：轮数、工具调用数、重建次数、打开原因、模型、是否降到了 refusal fallback、输入 / 输出 / cache 读 / cache 写 token；持久会话用 info，一次性会话用 debug。

## 10. 凭据与工具隔离

两道过滤，方向相反：

- **Go → sidecar**（`bridgeChildEnv`）：名字里带 `API_KEY`、`SECRET`、`TOKEN`、`PASSWORD`、`_DSN`、`DATABASE_URL` 之类的环境变量一律不传，`CLAUDE_CODE_OAUTH_TOKEN` 也不传。ARTEX 的数据库、签名、runner、其它 provider 的密钥进不了 sidecar；会话要用的 token 放在 `open` / `models` 命令里（`oauth_token`）。
- **sidecar → CLI**（`sdkEnv`）：去掉会盖过订阅登录的变量（`ANTHROPIC_API_KEY`、`ANTHROPIC_AUTH_TOKEN`、`ANTHROPIC_BASE_URL`、Bedrock/Vertex/Foundry 开关等）——CLI 取凭据时环境变量优先于机器登录，留着的话 API key 会赢，base URL 则会把订阅 token 发到别的主机。同时去掉继承来的 `CLAUDE_CODE_OAUTH_TOKEN`、`CLAUDE_CONFIG_DIR`、`CLAUDE_SECURESTORAGE_CONFIG_DIR`，父 Claude Code 会话导出的标记变量（否则子进程以为自己是嵌套的）、所有 `ARTEX_*`、以及继承来的代理变量（只用 profile 里配的代理）。然后只放进命令里的 token，并把两个配置目录指向 sidecar 启动时建的私有空目录（0700，退出时删除），所以 CLI 看不到本机的 `claude` 登录。没有 token 的 `open` / `models` 直接拒绝，不起 CLI。
- 账号的 claude.ai 连接器（Gmail、Drive 等）用 `ENABLE_CLAUDEAI_MCP_SERVERS=false` 挡在会话外面。
- CLI 不读任何本机设置（`settingSources: []`）。
- 错误文本和 stderr 日志两边各擦一遍凭据形状的内容（sidecar 的 `scrub`，Go 的 `scrubBridgeText`），sidecar 出 bug 也漏不到日志里。
- **token 只在 profile 里**：只能在界面上存进 profile（和 API key 一样加密）。没有服务器级 token，也不能只靠环境变量配置；profile 没 token 就在拉起 sidecar 之前返回 401（`no usable Claude token (401)`），不退回本机 `claude` 登录。服务器环境里要是有 `CLAUDE_CODE_OAUTH_TOKEN`，也不用，和其它启动密钥一样在 `secretEnv` 里被删掉（Linux 上重新 exec 时从 `/proc/<pid>/environ` 封掉），所以关了隔离（不降权，或非 Unix）时 agent 的 shell 也继承不到它，sidecar 的环境里也没有它。剩下的口子：CLI 进程自己的环境里有它那个会话的 token（CLI 只从环境读），关了隔离时，和服务器同一个用户的进程仍能从它的 `/proc/<pid>/environ` 读到。
- **模型手里只有宿主工具**：`tools: []`、`allowedTools` 只列 `mcp__artex__*`、显式 `disallowedTools`（第 4 节）、`strictMcpConfig: true`，再加"非宿主工具块即失步"（第 5 节）。sidecar 把 CLI 的 `system/init` 作为 `session_init` 转给宿主，里面出现非宿主工具时宿主打 warn，不判失败（判失败可能因为某个关不掉的工具让整个格式不可用）。agent 自己的 shell 不是沙箱，所以干脆不给。

## 11. 取舍：原生 tool use，不用 "code mode"

另一种接法是把 Claude Code 包成一个 OpenAI 兼容端点，让模型写脚本批量产生工具调用（Mohamed Thoufeeq 的桥，Medium 2026-11-25；逐条对照见实现笔记第 3 节）。两种做法的差别：

| | 对方 | 我们 |
|---|---|---|
| 接入点 | 宿主机上一个 Go 服务，伪装成 OpenAI 兼容端点，ARTEX 里配成 `openai` 格式的 profile | ARTEX 内部新增一个 LLM 格式，provider 直接实现 `llm.Provider` |
| 模型侧 | 每个请求拉起一次 Claude Code CLI | 每个 ARTEX 会话一个长驻 SDK 会话，逐轮续接 |
| 工具调用 | "code mode"：把工具生成成 Python 桩，模型写脚本调用，桩只把调用记到文件里，桥再转成 `tool_calls` | 原生 tool use：工具挂在进程内 MCP server 上，handler 挂起等真实结果 |
| 模型看到结果的时机 | 下一轮（本轮只拿到占位符） | 同一轮（handler 返回的就是真实结果） |
| CLI 自带工具 | 保留 shell（写脚本要用），靠提示词加 `--disallowedTools` 拦网络命令 | 全部关掉，模型只有 `mcp__artex__*` |
| 工具 schema | 桥自己重新实现校验 | 原样下发，由 API 和 ARTEX 校验 |
| 调用 ID | 桥自己编号 | API 的 `toolu_…` |

对方选 code mode 是因为每次往返都要付 CLI 的启动开销，所以想一轮里塞进尽量多的调用。我们的会话是长驻的，没有这笔开销，所以不需要这层间接。

所以不采纳 code mode：它要省的启动开销我们没有，而它带来的三个问题（模型拿着 shell 绕过沙箱和审批、不给 schema 时猜参数、拿到占位符就开始总结）正好是这个设计要避开的。靠提示词约束"shell 只用来写脚本"也不采纳，直接不给 shell。

## 12. 已知限制

- **每次重建都丢 prompt cache。** 重建是把整段历史作为一条新消息发过去，全量 cache write。压缩、工具集变化、重启各触发一次；稳定的工具循环不会。
- **早先的 thinking 不重放。** 重建后的会话只能通过可见文本和工具调用看到之前的推理。
- **重建后的历史是文字记录，不是原生回合。**
- **CLI 会加自己的 system 文本**：计费头、一行 Agent SDK 身份、环境说明（空的临时目录、OS、日期）、一条带账号邮箱的提醒。SDK 关不掉。
- **订阅额度是共享的**：planner、所有 worker、主 agent、chat、旁路提问，加上你自己平时用 Claude，都算在同一个账号上。挂起也是整个订阅一起挂（第 8 节）。
- **不生效的 profile 设置**：速率限制、自定义 session header、自定义 User-Agent、temperature、stop sequences、连接重试（CLI 自己重试）。
- **录制**：开了 LLM 录制时，记下的是发给 sidecar 的协议命令和 sidecar 的事件行，不是和 API 之间的 HTTP 往来；CLI 实际的请求体、状态码、内部重试对 ARTEX 不可见。
- **资源**：每个活会话是一个 Claude Code CLI 进程，并行 worker 就是并行的 CLI 进程。
- **额度信息是被动的**：只在 CLI 发 `rate_limit_event` 时才有（状态变化时才发，不是每个请求），没有数字的警告不处理。仪表盘的用量面板也只用这些事件，所以读数可能晚几分钟，服务启动后第一次调用 Claude 之前是空的。SDK 有个实验性的 `usage_EXPERIMENTAL_MAY_CHANGE_DO_NOT_RELY_ON_THIS_API_YET()` 能不花请求读到各窗口用量和重置时间，类型里明说不要依赖，所以没用；它稳定后可以在恢复前先查一次窗口，而不是靠一次被拒的调用去探。
- **订阅等待按任务停**：一个任务里只要有一个角色碰到订阅上限，整个任务的 planner 和 worker 都停，哪怕某个角色绑的是 API key profile。
- **手动恢复解除的是整个进程的挂起**；挂起原因是额外用量时，手动恢复后的调用会花额外用量。
