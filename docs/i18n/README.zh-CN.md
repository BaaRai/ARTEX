<div align="center">

<img src="../../web/public/logo.svg" width="84" alt="ARTEX 标志" />

# ARTEX

[English](../../README.md) · [Bahasa Indonesia](README.id.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md)

**自主渗透测试，每项发现都有据可查。**

ARTEX 是一个可自行部署的多智能体安全测试平台。规划器决定探索方向，执行器调用实际工具，
每项发现都能追溯到相关资产和作为证据的 HTTP 流量。

[![最新版本](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![下载量](https://img.shields.io/github/downloads/BaaRai/ARTEX/total?color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![许可证](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](../../LICENSE)
[![X](../../web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](../../go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[快速开始](#快速开始) · [安装指南](INSTALL.zh-CN.md) · [界面截图](#界面截图) · [工作原理](#工作原理) · [安装](#安装) · [配置](#配置) · [安全策略](SECURITY.zh-CN.md) · [iOS 客户端](../../ios/README.zh-CN.md)

[![加入 Discord 社区](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![在 X 上关注我](../../web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

ARTEX 由大语言模型（LLM）驱动。规划器把测试目标拆分为多个意图，执行器调用工具完成各项意图，再将结果写回**两张相互关联的图谱**。一张记录已知的目标信息，另一张记录测试进度。每项发现都可以附上捕获的请求和响应作为证据。每次自主操作都受范围规则、审批机制和预算约束。

- **持续探索**。从拆解目标、分派意图到执行和回写，系统会反复推进这一过程，直至有证据证明目标达成。
- **双图谱与统一审计记录**。共享资产图谱记录有哪些资产。每个任务的探索图谱记录尝试过什么、结果如何以及为何这样做。锚点将两张图谱关联起来。
- **证据可追溯**。中间人（MITM）录制代理和浏览器扩展捕获实际流量。发现、证据引文和复测结果都关联到具体的请求与响应。
- **自主操作可控**。支持人工审批、命令参数前缀规则、范围检查和拒绝规则、Token 与轮次预算、目标请求限流，以及防止提示注入的工具输出标记。
- **自行部署，灵活选择模型**。单个 Go 可执行文件内嵌 Next.js 界面，使用 PostgreSQL 存储数据。可接入自己的 Anthropic 或 OpenAI 兼容端点，也可使用本地 Ollama。

---

> **第一次安装 ARTEX？** [安装指南](INSTALL.zh-CN.md)介绍了如何用三条命令完成 Docker 安装、使用初始化令牌首次登录，以及如何排查常见安装错误。

## 快速开始

复制 `.env.example` 后，先在 `.env` 中设置 `POSTGRES_PASSWORD` 和 `ARTEX_RUNNER_TOKEN`，再执行构建命令。也可以同时配置 LLM 密钥。

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # 设置 POSTGRES_PASSWORD 和 ARTEX_RUNNER_TOKEN，也可在此设置 LLM 密钥
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # 启动 PostgreSQL、面板和运行器
```

`artex-worker` 和 `artex-egress-proxy` 是仅用于构建镜像的服务，运行器会通过 Docker 套接字为每个任务创建相应的容器。
单独运行 `docker compose up -d --build` 不会构建这两个镜像，新部署的首个任务会报错 `No such image: artex-egress-proxy:local`（#900）。

打开 <http://localhost:8787>。首次访问时，`/setup` 会要求输入启动时生成的一次性初始化令牌。用以下命令查看令牌。

```bash
docker compose logs artex | grep "Setup token"
```

> **在 Windows 或 macOS 上使用 Docker Desktop 时**，请叠加 Desktop 配置以确保智能体隔离生效。执行上面的两条构建命令后，使用
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d` 启动。缺少此配置时，`artex` 容器会因隔离自检失败而反复重启。详见[在 Windows 和 macOS 上使用 Docker Desktop](#在-windows-和-macos-上使用-docker-desktop)。

> 多架构镜像（`linux/amd64`、`linux/arm64`）发布在 GitHub Container Registry 的 `ghcr.io/baarai/artex`，从 `0.7.1` 起可匿名拉取。预构建镜像、安装脚本、二进制程序、源码和发布压缩包的用法详见[安装](#安装)。

---

## 执行器的多模型轮换

在**系统 → 大语言模型**中添加要使用的模型配置。启动任务前，在**系统 → 设置**中将并发执行器数量设为至少 **2**，该设置对之后启动的任务生效。在**系统 → 智能体 → 执行器**中，让模型跟随任务设置。如果为执行器指定了固定模型，该设置会优先于轮换。

创建任务时，在 **LLM 配置链**中选中两份配置、排好顺序，并打开**启用执行器多模型轮换**。已有任务可在任务的 LLM 配置中修改开关或配置顺序并保存。

轮换按意图的分派顺序依次使用 A、B、A、B，与完成顺序无关。不同意图可以并发使用不同服务商。除非发生故障转移，每个意图会一直使用分配给它的服务商。规划器及其他未绑定模型的角色继续使用任务当前的配置。关闭轮换后，任务恢复按配置顺序进行故障转移。

轮换会跳过被排除的服务商，新意图在其余服务商之间平均分配。如果某个服务商被排除时已有意图分配给它，该意图会回退到任务当前的配置，不会重试该服务商。保存配置链会重置失败状态，所有服务商重新参与轮换，且不会中断正在进行的调用。重启服务器会重置轮换位置，保存配置链则不会。配置顺序和开关状态会持久保存。

创建任务的 API 和 `PUT /api/tasks/{id}/llm` 都支持在有序的 `llm_profile_ids` 之外传入 `llm_rotate: true`。更新时省略 `llm_rotate` 会保留原值。

## 界面截图

| 任务 | 发现 |
| :---: | :---: |
| ![任务列表](../../screenshots/tasks.png) | ![发现列表](../../screenshots/findings.png) |

| 任务执行过程中的会话和工具调用 | 探索图谱 |
| :---: | :---: |
| ![任务执行](../../screenshots/sessions.png) | ![探索图谱](../../screenshots/graph.png) |

| 资产覆盖图 | 流量录制 |
| :---: | :---: |
| ![资产覆盖图](../../screenshots/assets_test.png) | ![流量](../../screenshots/traffic.png) |

| 人工参与的对话 | 拦截审批 |
| :---: | :---: |
| ![对话](../../screenshots/chat.png) | ![拦截审批](../../screenshots/intercept.png) |

<details>
<summary>更多截图（资产、智能体、大语言模型和日志）</summary>

| 资产 | 智能体管理 |
| :---: | :---: |
| ![资产](../../screenshots/assets.png) | ![智能体](../../screenshots/agents.png) |

| 大语言模型配置 | 后端日志 |
| :---: | :---: |
| ![大语言模型配置](../../screenshots/llm.png) | ![日志](../../screenshots/logs.png) |

</details>

---

## 工作原理

### 双图谱架构：探索图谱与资产图谱

ARTEX 将测试对象和测试进度分别记录在两张独立的图谱中，并通过锚点将二者关联起来。

- **资产图谱（跨任务共享）**。按公司统一管理 `root_domain / subdomain / ip / service / app / endpoint`。智能体只需提交原始观察结果，程序负责计算父子关系和去重键。
- **探索图谱（每个任务独立）**。记录任务的推理过程和进度。`goal / intent / fact / finding / hint` 节点通过 `spawns / derived_from / yields / proves` 等关系相连，可以沿图谱追溯结果的来源。
- **锚点**。`exploration_anchors(node_id, asset_id)` 将意图、事实和发现关联到具体资产。既能查出某个探索方向涉及哪些资产，也能反查某项资产接受过哪些意图的测试。**资产测试覆盖率**和覆盖图都基于这些关联。

```mermaid
flowchart LR
  subgraph EG["探索图谱（按任务记录进展）"]
    direction TB
    G["目标"]
    I1["意图 A"]
    F1["事实"]
    I2["意图 B"]
    FD["发现（漏洞）"]
    G -->|派生| I1
    I1 -->|产生| F1
    F1 -->|据此生成| I2
    I2 -->|证明| FD
  end
  subgraph AG["资产图谱（全局共享的资产信息）"]
    direction TB
    RD["根域名"]
    SD["子域名"]
    SV["服务"]
    EP["端点"]
    RD --> SD --> SV --> EP
  end
  I1 -. 锚点 .-> SD
  F1 -. 锚点 .-> SV
  I2 -. 锚点 .-> EP
  FD -. 锚点 .-> EP
```

**规划器**读取探索图谱并评估目标，只有在发现尚未覆盖的方向时才会分派意图。**执行器**领取并执行一个意图，将资产、事实和发现写回对应图谱，随后结束本次运行。

### 引擎的运行循环

引擎由事件驱动。图谱发生变化时会唤醒规划器。执行器领取并执行意图，回写结果后触发下一轮，直到 `prove_goal` 结束任务。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图谱变更防抖
  participant P as 规划器
  participant FR as 待执行意图队列
  participant W as 执行器
  participant PX as 录制代理
  participant DB as 双图谱与活动记录

  EV-->>P: 唤醒
  P->>DB: 读取现状（预取 graph_overview、覆盖率和范围）
  P->>FR: 分派 0 至 N 个意图（含 asset_ids）
  Note over P,FR: 多数情况下不分派新意图（没有新方向即结束）
  W->>FR: 通过 claimNext 领取一个意图
  W->>DB: 按意图的 asset_ids 读取原始资产
  W->>PX: 调用实际工具（Kali / Bash / HTTP）
  PX-->>W: 返回响应（完整追踪并校验 CA）
  W->>DB: 回写事实、资产、发现和每一步活动
  DB-->>EV: 图谱变更
  EV-->>P: 再次唤醒，进入下一轮
```

### 跨轮次保留攻击链与共享执行记录

实际的攻击链通常由多个相互依赖、顺序明确的步骤组成。规划器为每个任务维护一份**在多次唤醒之间保留的待办清单**，只需记录一次所有步骤。只有当已知事实满足前置条件时，规划器才会分派下一步。

执行器还可以**检索彼此的执行记录**（`search_all_worker_traces`、`list_worker_traces`、`get_worker_trace`）。即使某些观察结果没有登记为正式事实，例如错误消息、响应片段或隐藏参数，后续执行器也能复用这些信息。每个执行器仍只负责自己领取的意图。

---

## 功能

### 可核查的证据

- **MITM 录制代理**（`:8788`）。代理使用自动生成的 CA，记录每次 Bash/HTTP 工具调用，并可将请求与响应作为证据关联到发现。沙箱模式下，执行器经过代理的 HTTP(S) 流量也会被录制。任务的出站代理先逐个核对请求是否符合任务范围，再转发给录制代理，详见[沙箱中的流量捕获](../SANDBOX.md#traffic-capture-of-worker-commands)。
- **浏览器扩展**（`extension/`）。针对需要身份验证的目标，用户可自行完成登录（包括验证码、邮件一次性密码和双因素认证），捕获该会话的请求和响应。这些记录会存入同一流量库。

  <details>
  <summary>使用流量捕获扩展</summary>

  - 在 Chrome 或 Edge 中打开开发者模式，选择“加载已解压的扩展程序”，加载 `extension/` 目录。
  - 在弹窗中设置 ARTEX 地址和令牌，在当前浏览的标签页上点击 **Start capture**。
  - 正常使用网站。扩展会将文本请求和响应分批发送至已配置的 ARTEX 服务器上需要认证的 `POST /api/traffic/ingest`。图片、字体等二进制内容会被跳过，正文在 256 KiB 处截断，每批最多 50 条记录。
  - 捕获的请求可能包含会话数据。请只捕获预定的标签页，完成后点击 **Stop**，即使系统设置中已关闭流量捕获也要停止扩展。
  - 关于使用 `AuthMatrix` 同时管理两个账号的普通和无痕浏览器会话，请参阅 [`docs/browser-sessions.md`](../browser-sessions.md)。

  </details>
- **可实时查看和接管的共享浏览器**（功能 → 浏览器）。默认关闭，每次智能体运行都会启动自己的无头浏览器。通过 `-shared-browser` 或 `ARTEX_SHARED_BROWSER=true` 启用后，操作员可以实时查看浏览器，并在登录、验证码、邮件或短信验证、双因素认证等环节介入。

  ARTEX 不使用 `AutomationControlled` 标志或改写 `HeadlessChrome` 用户代理等隐藏自动化行为的手段。出现人机验证时，系统会拒绝操作类工具调用，智能体通过 `ask_operator` 请求人工处理。点击**接管**，在实时视图中完成验证后点击**交还**，智能体即可在原标签页继续。空闲的接管锁或 `ask_operator` 暂停会在 `-shared-browser-lock-timeout` 或 `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT` 规定的时间后自动解除，默认 `15m`。

  共享浏览器默认以无头模式运行。有些交互式登录需要真实窗口（如 MFA、SSO、WebAuthn 或反自动化组件）。这时可在启动 ARTEX 时指定 `-shared-browser-headed` 或 `ARTEX_BROWSER_HEADED=true`，并在服务器上提供 `DISPLAY`，例如挂载 X 套接字，或使用 Xvfb 配合 VNC/noVNC 辅助容器。如果 `DISPLAY` 为空，有界面模式会启动失败。原生窗口独立于 ARTEX 的接管锁，在窗口内操作不会延长锁定时间，交还控制权也不会关闭窗口。如果需要在原生窗口操作期间暂停智能体，请使用网页上的“接管”按钮。

  浏览器配置按任务或聊天会话隔离，保存在 `<data>/browser-profiles/<scope>`。在 Unix 上，CDP 使用 `--remote-debugging-pipe`，由服务端代理通过每次运行独立的令牌进行认证，阻止智能体的 `Bash` 直接控制 Chromium。流量捕获仅信任固定的 ARTEX 录制 CA 公钥信息（SPKI），同时保持证书校验。

  **剩余风险**。Playwright MCP 和智能体的 `Bash` 使用相同的执行用户 UID。运行期间，同 UID 的智能体进程能够读取 Playwright MCP 的 `--cdp-endpoint` 参数中的临时令牌。运行结束时令牌立即撤销。Unix 上的 Chromium 不监听 TCP 端口，服务端 CDP 代理会为每个 HTTP 请求和 WebSocket 消息检查操作员接管状态及有效租约，确保接管期间智能体无法继续操作。

  **已知限制**。在 Linux 上，共享浏览器与 Playwright MCP、`playwright-cli` 一样，使用 `--no-sandbox` 运行 Chromium。镜像移除了 setuid 位，面板启用了 `no-new-privileges`，因此没有 setuid 沙箱辅助程序。Docker 的默认 seccomp 配置也不允许执行用户使用用户命名空间。如果渲染进程遭到攻击，隔离只依靠容器和执行用户的权限。该用户可以读取所有任务的会话记录和工作区。请评估风险后再打开页面，并及时更新含有 Chromium 安全修复的镜像。

  任务智能体操作共享浏览器时，ARTEX 还会记录页面在获批主机上请求的 XHR、fetch、GraphQL、事件流和 WebSocket 路由。对于没有录制到请求和响应的路由（如浏览器拦截的请求），`traffic_surface` 会标记为 `browser_only`。系统只在内存中保存路由模板和名称，可通过 `ARTEX_CDP_HARVEST=off` 关闭。

- **发现验证**。每项发现都有证据等级（POE）、验证状态和备注。只有绑定的证明材料或响应与逐字引用的证据相符，才会标记为 `verified`。核对引文之前会先解压 gzip/deflate 正文。发现列表支持批量更新状态，报告和导出文件会在状态旁显示证据强度。
- **流量回放**。从流量详情打开已捕获的交互，可以按记录的方法、URL、请求头和正文重新发送请求。如果只加载了正文预览，回放按钮会保持禁用。
- **漏洞复测**。专用的 `retester` 智能体会重新验证发现，可指定修复版本或复测条件。系统记录“仍可复现 / 已修复 / 无法确认”（`Still reproducible / Fixed / Cannot confirm`），并可自动将发现更新为 `Fixed`。原始证据和报告都会保留。
- **报告与导出**。支持导出发现、证据及任务归档，流量快照以加密形式存储。

### 执行控制与审批

- **拦截审批**。每次工具调用都可以要求人工批准，规则支持字符串（`string`）、正则表达式（`regex`）和 **argv 前缀**。argv 规则仅适用于 Bash，格式是含 1 到 8 个元素的 JSON 数组，如 `["git","push"]`。只有单条简单命令解析后的前缀完全匹配时，规则才会生效。管道、命令列表、重定向、前置赋值、子 shell、后台作业、包装程序及命令或参数替换均不匹配。前缀后的参数不参与比较，例如 `["git","push"]` 包括 `git push --force`，却不匹配 `git -C /repo push`。每次审批都会记录决策来源，即 `human`、`rule`、`model`、`system` 或 `turbo`。
- **范围和目标检查**。范围条目决定覆盖率的分母，系统不会探索声明范围之外的资产。有关联公司或资产规则的任务默认启用目标检查，其他任务默认关闭。创建任务时或在任务概览中可以更改此设置。目标检查可以拒绝未经批准的声明目标，作用于工具调用声明的目标。沙箱执行器能建立哪些网络连接另由沙箱出站列表决定。每次切换都会在任务活动历史中记录操作员、客户端地址和变更前后的设置。
- **Turbo 模式**。每个任务有独立开关，可在创建任务时或任务概览中设置。通过网页或 `POST /api/tasks` 创建的任务默认开启。若希望逐项人工审批，请在表单中关闭，或传入 `"turbo": false`。内置 MCP 服务器的 `artex_create_task` 默认关闭，只有调用时传入 `turbo: true` 才会开启。

  开启后，任务的目标审批和拦截审批会自动按人工点击时的流程处理，并记录 `decided_by: turbo`。目标审批会为任务固定地址，不会创建规则或豁免。目标检查仍然生效，阻止或拒绝规则命中的目标和调用仍会被拒绝。沙箱出站限制、平台豁免和其他网络控制均不变。

  Turbo 只能批准操作员已授权范围内的任务范围条目，包括已批准域名的子域、获批网段内的地址或子网，以及操作员已授权的公司。其他范围请求必须等待人工审批。智能体会读取由目标控制的内容，因此不能自行扩大测试范围。

  另外两类请求也必须等待操作员决定。一类是命中或可能命中拒绝规则的命令（审批请求代表该拒绝规则，或优先级高于它），另一类是自定义工具、MCP 服务器、技能等持久化更改的内置审批。关闭 Turbo 会停止后续自动审批，已有的决定及固定地址会保留至撤销。切换记录与目标检查一样保存在任务活动历史中。

- **预算**。`ARTEX_TASK_BUDGET_TOKENS` 和 `ARTEX_TASK_BUDGET_TURNS` 限制整个任务（含规划器和执行器），`ARTEX_INTENT_BUDGET_TOKENS` 和 `ARTEX_INTENT_BUDGET_TURNS` 限制执行器的单次运行。接近上限时系统会强制收尾。预算不足以支撑执行器时不会启动它。只有剩余预算能覆盖规划器预计用量和下一次执行时，才会开始正常规划。超出任务预算与预留额度之和后会跳过最后的目标判定，避免继续消耗。

  重启后，系统从 `llm_usage` 恢复已用额度。如果任务已经进入收尾阶段，恢复后只能使用剩余的收尾预留额度，不会再启动执行器。在当前进程中首次有执行器完成任务前，每次运行的用量估算会回到默认的 50,000 个 Token 和 10 轮。

- **请求频率控制**。`ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` 控制发往目标的请求节奏，包括每台主机的速率、突发量、并发上限、随机延迟、收到 429/503 时的退避和短时 GET 缓存。设置后，智能体也会收到已安装扫描器的低速运行参数。
- **不可信输出边界（默认开启）**。工具结果包裹在带有一次性随机标识的标记之间，帮助模型区分数据与指令，降低提示注入风险。`ARTEX_UNTRUSTED_BOUNDARY=0` 可关闭此功能。

### 资产与覆盖率

- **覆盖台账与力导向覆盖图**。区分范围内已测和未测的资产，每个节点都关联相应的意图、事实和发现。
- **按公司管理的资产图谱**。跨任务共享，程序自动去重，记录域名 → 子域名 → 服务 → 端点的包含关系。
- **ScopeSentry 同步**。可按项目或任务从 [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) 实例拉取资产数据，并按公司归属合并到资产图谱中，供智能体使用。

  <details>
  <summary>从 ScopeSentry 同步</summary>

  - 在**资产同步**页面输入 ScopeSentry 地址和 API 密钥。
  - 按**项目**或**任务**选择目标和资产类型（域名、子域名、IP、端口、站点、端点等）。
  - 确认导入，系统会按公司的资产范围合并数据，写入资产图谱。

  </details>
- **任务分类、模板、关联和归档**，便于重复开展同类测试。

### 平台能力

- **LLM 配置和故障转移**。支持 Anthropic、OpenAI、OpenAI 兼容中转服务和无须密钥的 Ollama。每个任务可以使用多份配置，并在发生故障时自动切换。
- **Token 用量统计**。按任务和会话统计用量及缓存读写，每次 LLM 调用都有记录可查。
- **MCP 服务器、技能、记忆与工作区**。可以通过远程工具和可复用的提示词、操作手册扩展智能体的能力。
- **可选的 Ghidra 静态分析**。自行部署的辅助容器提供 `ghidra_*` 工具，用于反编译本机二进制程序中的函数、提取字符串和评估攻击面，详见 [`docs/ghidra.md`](../ghidra.md)。
- **编译产物元数据**。`ingest_binary_surface` 可以读取 ELF、PE 和 Mach-O 文件的架构、加固措施、导入项及内嵌地址，无须辅助容器，也不会运行文件。详见 [`docs/binary-surface.md`](../binary-surface.md)。
- **网页搜索**。智能体可以使用 Brave、Tavily 或需主动启用的 Keenable 后端。在**系统 → 设置**中配置，密钥加密存储。搜索请求可以使用独立的出站代理。
- **单个可执行文件**。通过 `go:embed` 内嵌 Next.js 界面，唯一的外部依赖是 PostgreSQL。

---

## 安装

> 需要 **PostgreSQL**。运行探索任务还需要 **LLM**，可设置 `ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在界面中配置。

### 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

脚本会检测或安装 Docker，然后提供两种选择。

- **① all-Docker**。写入 `.env`，构建面板、运行器和沙箱镜像，启动各项服务。
- **② local build and run**。生成 `config.json`，构建内嵌前端的可执行文件并启动。

打开 <http://localhost:8787>。`/setup` 会要求输入启动时输出的一次性初始化令牌，可用 `docker compose logs artex | grep "Setup token"` 查看。

界面默认监听 `127.0.0.1`。要从另一台机器访问，或从 Windows 访问 WSL 中的 ARTEX，可在 `.env` 中设置 `ARTEX_BIND_ADDR=0.0.0.0`（首次设置仍受初始化令牌保护），也可以保留回环地址绑定并使用反向代理或 SSH 隧道。

### 方式二：Docker（从仓库构建或使用 GHCR 预构建镜像）

使用 Docker Compose 从仓库构建时，执行以下命令。

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # 设置 POSTGRES_PASSWORD、ARTEX_RUNNER_TOKEN（用 openssl rand -hex 32 生成）及可选的 LLM 密钥
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:8787
```

两条构建命令缺一不可。`artex-worker` 和 `artex-egress-proxy` 是仅用于构建镜像的服务，运行器会按任务创建相应容器。只运行 `docker compose up -d --build` 会跳过它们，导致首个任务报错 `No such image: artex-egress-proxy:local`（#900）。

从仓库构建需要 Docker 的 **buildx** 插件（BuildKit）。Docker Desktop 和 get.docker.com 的安装包已包含它，发行版软件包和 Homebrew 的 Docker CLI（Colima）可能没有。如果 `docker buildx version` 失败，请安装 `docker-buildx-plugin` 或 `docker-buildx`，macOS 上可运行 `brew install docker-buildx`。缺少该插件时，构建会在第一阶段报错 `failed to parse platform`。

每当创建 `v*` 标签时，发布工作流都会将多架构镜像（`linux/amd64`、`linux/arm64`）发布到 GitHub Container Registry，并打上 `:latest`、`:v<version>` 和 `:<version>` 标签。`0.7.1` 已发布，下面的 `docker pull` 命令无需 GHCR 凭据。发布工作流会逐一验证镜像能否匿名拉取，无法拉取时作业会失败。

单独启动容器需要一个容器可以访问的 PostgreSQL 数据库。请设置下面的 `ARTEX_PG_*` 变量。示例通过 Docker Desktop 的 `host.docker.internal` 访问宿主机上的 PostgreSQL。如果在原生 Linux Docker Engine 上访问宿主机数据库，请给 `docker run` 添加 `--add-host=host.docker.internal:host-gateway`，或使用容器能访问的数据库服务器主机名。

```bash
docker pull ghcr.io/baarai/artex:latest

mkdir -p data keys
docker run -d --name artex \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -e ARTEX_PG_HOST=host.docker.internal \
  -e ARTEX_PG_PORT=5432 \
  -e ARTEX_PG_USER=artex \
  -e ARTEX_PG_PASSWORD='yourpass' \
  -e ARTEX_PG_DBNAME=artex \
  -e ARTEX_PG_SSLMODE=disable \
  -e ARTEX_JWT_KEY_DIR=/app/keys \
  -v "$PWD/data:/app/data" \
  -v "$PWD/keys:/app/keys" \
  ghcr.io/baarai/artex:latest
# → http://localhost:8787  (docker logs artex | grep "Setup token")
```

在 `docker-compose.yml` 和 `docker-compose.ghcr.yml` 中，`POSTGRES_PASSWORD` 作为独立变量传给 ARTEX。服务器会对密码进行百分号编码后再写入连接 URL，因此密码可以包含 `/`、`?`、`%`、`@`、`:` 或空格。在 `.env` 中，含 `#` 的值应加引号，字面字符 `$` 应写成 `$$`。`ARTEX_PG_*` 变量接收原始密码，在 shell 中请用引号括起来。

镜像包含扫描工具链（`nmap`、`nuclei`、`httpx`、`katana`、`ffuf`、`dalfox`、`sqlmap`、`ripgrep`、`curl`、`npm` 等）、内置 nuclei 模板（`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`）、ffuf 字典（`$WORDLISTS_DIR=/opt/wordlists` 下的 `common.txt`、`api.txt`、`subdomains.txt` 和 `params.txt`，说明见 `wordlists/README.md`，更大的上游字典集见 `wordlists/fetch-seclists.sh`），以及 `/app/skills` 中的内置技能。下面的 GHCR Compose 文件会持久化 `./keys` 和 `./data`，不挂载宿主机上的 `skills/` 目录，默认使用镜像自带的技能。

#### 使用预构建镜像部署 Compose 服务

`docker-compose.ghcr.yml` 使用已发布的镜像运行同一套 ARTEX 和 PostgreSQL 服务，无须在本地构建。未通过 `ARTEX_IMAGE_TAG` 覆盖时，版本固定为 `0.7.3`。首次安装请下载该文件和 `.env.example`。

```bash
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/.env.example
cp .env.example .env            # 设置 POSTGRES_PASSWORD 和 ARTEX_RUNNER_TOKEN（用 openssl rand -hex 32 生成）
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only 还会拉取 artex-worker 和 artex-egress-proxy。
# 运行器按任务启动这两个容器。缺少镜像时服务看似正常，但首个任务会失败。
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:8787  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

升级镜像前，请将目标版本的 `docker-compose.ghcr.yml` 变更合入本地副本，保留自己的 `.env` 和本地覆盖配置。要使用 Landlock，`artex-runner` 的环境配置中需要包含 `ARTEX_LANDLOCK: ${ARTEX_LANDLOCK:-enforce}`。仅拉取镜像不会更新旧 Compose 文件。运行器的启动日志会显示配置的模式。如果执行器报告限制已降级，[交互式会话结果](../LANDLOCK.md#interactive-sessions)中会包含 `landlock_warning`。若要求在没有 Landlock 时拒绝执行，请设置 `ARTEX_LANDLOCK=required`。

更改模式后，每个任务的执行器会在下次执行命令时被替换。如果要立即生效，请在升级期间停止并移除受影响的执行器，否则其后台进程和交互式会话会继续沿用旧策略。详见 [Landlock 升级步骤](../LANDLOCK.md#upgrading)。

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only 会一并更新按任务启动的 artex-worker 和 artex-egress-proxy。
# 普通的 pull 命令会保留旧的沙箱镜像。
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.ghcr.yml` 中的 `ARTEX_IMAGE_TAG` 默认为 `0.7.3`。可显式指定已发布的标签（例如 `ARTEX_IMAGE_TAG=0.7.3`）固定版本，或设为 `latest` 跟随最新版本。如果需要自定义技能，请将其复制到宿主机目录，在 `artex` 的卷配置中添加 `- ./skills:/app/skills` 覆盖内置的 `/app/skills`，并在 `artex-runner` 的卷配置中添加 `- ./skills:/app/skills:ro`，以便沙箱命令读取相同的技能。

#### 在 Windows 和 macOS 上使用 Docker Desktop

Docker Desktop 在 Linux 虚拟机中运行容器，通过绑定挂载将宿主机上的 `./data`、`./keys`、`./skills` 提供给容器。服务器无法对这些挂载实施必要的权限限制，导致智能体隔离自检失败并拒绝启动。此时 `artex` 容器会反复重启，日志中出现 `self-test failed ... Bash can create files in /app/data`。

正常启动时，服务器以 root 身份运行，通过 `chown` 和 `chmod` 限制目录权限，防止 UID 为 10001 的智能体进程写入。Windows/WSL 会强制将绑定挂载设为所有人可写（`0777`），忽略 `chown` 和 `chmod`。macOS 则使用 `fakeowner` 文件系统，容器内虽然显示 `root:root 0755`，实际并不执行这些权限限制，UID 10001 仍能创建文件。这也是 `chmod -R go-w` 有时在 WSL 上有效、在 Mac 上却无效的原因。

在基础配置上叠加 `docker-compose.desktop.yml`，即可用 Docker 管理的命名卷替换这三个绑定挂载。命名卷位于虚拟机自己的文件系统中，服务器的权限加固可以正常生效，因此能**保持隔离开启**，无需使用 `-dev-insecure-no-isolation`。

如果要迁移**已有的绑定挂载部署**，且 PostgreSQL 中已有加密数据，请务必在**首次执行 `up` 之前**将原有内容复制到 `keys` 和 `data` 命名卷，或设置 `ARTEX_SECRET_KEY`。如果数据库中已有加密数据而 `keys` 卷为空，ARTEX 会拒绝启动。

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

然后启动各项服务。

```bash
# 从当前仓库构建时，需显式构建仅用于沙箱的镜像（#900）
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# 或使用预构建镜像（上面的迁移命令也要改用 -f docker-compose.ghcr.yml）
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

后续每条 `docker compose` 命令（`logs`、`up -d artex`、`down`、`cp`）都应使用相同的两个 `-f` 参数。本地构建使用 `-f docker-compose.yml -f docker-compose.desktop.yml`，GHCR 预构建镜像使用 `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml`。

重建容器后命名卷仍会保留，但不能直接从项目目录浏览 `data` 和 `keys`。可通过 `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` 复制出来查看或备份。`/app/keys` 同理，使用 GHCR 时请将第一个参数改为 `-f docker-compose.ghcr.yml`。

首次创建卷时，会用镜像的内置技能初始化 `/app/skills`。本地有仓库副本时，可以运行 `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills` 更新。仅使用 GHCR 镜像时，可以停止服务（`down`）并移除 `skills` 卷，下次启动时会从新镜像重新载入内置技能。也可绑定挂载宿主机上的自定义技能目录。

**在原生 Linux 文件系统上安装时无须叠加此配置**。宿主机绑定挂载能执行 POSIX 所有权和权限限制，默认的 `docker-compose.yml` 即可通过自检，同时在宿主机保留 `./data`、`./keys` 和 `./skills`。如果在 WSL2 中使用 Docker Engine 且仓库在 `/mnt/c` 下，仍会遇到与 Docker Desktop 相同的 `0777` 权限问题。请叠加上述配置，或将仓库移动到 WSL2 原生 Linux ext4 文件系统。

远程 MCP 可在系统设置中选择 `http`（Streamable HTTP）或 `sse`（旧版 SSE）。旧版 SSE 服务器通常通过 `GET /sse` 建立事件流，在 `/message?sessionId=...` 接收 JSON-RPC 消息。请将 URL 配置为 `/sse`，并发送 `Authorization: Bearer <token>`。

### 可选功能：使用 Ghidra 静态分析二进制文件

可选的辅助容器为内置的 `ghidra_*` 工具和 `ghidra` 技能提供 Ghidra 的 `analyzeHeadless` 功能。它支持接收运行目录中的二进制文件、查询分析进度、反编译函数、列出字符串和评估攻击面。整个分析过程不会执行待分析的程序。

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

叠加配置会在隔离的 `internal: true` Compose 网络中启动按摘要固定版本的 `ghidra-headless-rest` 镜像。该网络不开放宿主机端口，也不允许出站访问。容器设置了 `read_only`、`cap_drop: ALL`、`no-new-privileges` 和 `pids_limit`、`mem_limit`、`cpus` 等资源限制。`artex` 会同时接入 `default` 和 `ghidra-internal`（`ARTEX_GHIDRA_URL=http://ghidra:9090`）。不使用该配置时，原有行为不变，智能体也不会获得这些工具。信任边界、工具列表、资源使用和故障排查详见 [`docs/ghidra.md`](../ghidra.md)。

### 方式三：使用 Releases 中的预编译程序

从 [Releases](https://github.com/BaaRai/ARTEX/releases) 下载与你的平台匹配的 ZIP 压缩包。包内包含 `artex`、`start.sh`（Windows 上为 `start.bat`）、`skills/` 和 `config.example.json`。

```bash
cp config.example.json config.json   # 填写数据库连接信息
./start.sh                           # → http://localhost:8787
```

请用 `start.sh` 或 `start.bat` 启动，避免直接运行 `./artex`。启动脚本会在进程退出后等待一段时间再重启。要在后台运行，可使用 `nohup ./start.sh >artex.log 2>&1 &`。

#### 验证发布包

每个版本都会随 ZIP 包提供 `SHA256SUMS` 和 CycloneDX 格式的软件物料清单（SBOM）`artex-<tag>.cdx.json`。清单涵盖 linux/amd64 二进制程序中的 Go 模块、前端 `package-lock.json`、`go.mod` 和 `go.sum`。ZIP 包另有 GitHub 构建来源证明。引入这些机制之前发布的版本没有相应材料。

```bash
sha256sum -c SHA256SUMS                           # 只下载了部分 ZIP 文件时加上 --ignore-missing
gh attestation verify <zip> --repo BaaRai/ARTEX   # 确认由本仓库的发布工作流构建
```

在 Windows 上，如果 ZIP 文件仍可供检查，请在存放 ZIP 和 `SHA256SUMS` 的目录中打开 PowerShell。

```powershell
$zip = 'artex-<version>-windows-amd64.zip' # 替换为实际下载的文件名
Get-FileHash -LiteralPath $zip -Algorithm SHA256
Get-Content -LiteralPath 'SHA256SUMS'
```

将 `Hash` 的值与 `SHA256SUMS` 中完全相同文件名旁的校验和比较，十六进制字母不区分大小写。如果找不到对应条目、哈希不同或来源证明验证失败，请在查明原因之前将该压缩包视为未经验证。

[发布工作流](../../.github/workflows/release.yml)提供的校验和与来源证明只覆盖该工作流构建的 ZIP 文件。`ARTEX-main.zip` 以及发布页上的 “Source code (zip)” 和 “Source code (tar.gz)” 由 GitHub 单独生成。分支快照会随分支更新，即使是同一提交的归档，其压缩后的字节也可能随时间变化。详见 [GitHub 源码归档说明](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)。

**如果杀毒软件对下载文件发出警报**，请立即停止使用该文件。已隔离或删除的文件请保持原状，不要关闭防护。校验和只能核对压缩包与发布清单是否一致，构建来源证明只能确认构建来源。安全警报仍需单独评估。

Windows 用户可在[保护历史记录](https://support.microsoft.com/en-us/windows/security/windows-security/protection-history-in-the-windows-security-app)中查看警报详情。怀疑文件遭到篡改时，请按[安全策略](SECURITY.zh-CN.md#报告漏洞)私下报告。请提供准确的下载 URL、已知的发布标签或提交、检测名称、时间、安全软件及病毒库版本。如果无须恢复文件就能取得 SHA-256，也请附上。提交前请移除敏感信息。

### 方式四：从源码构建单个可执行文件

需要 Node.js 20.9 或更高版本（推荐 Node 22 LTS，前端使用 Next.js 16）和 Go。`./build.sh` 会先检查 Node 版本。

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

只有指定 `-tags embedui` 才会将前端嵌入可执行文件。

### 方式五：构建跨平台发布包

`build.sh` 会构建并嵌入前端，去除调试信息，默认生成适用于 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64 的 ZIP 包。

```bash
./build.sh --release
# 输出到 dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX 默认关闭。自解压程序可能与部分内核、虚拟化环境或安全策略不兼容。请确认目标运行环境支持后再使用 `--upx`。

---

## 配置

**数据库**。使用 `config.json`、`ARTEX_PG_DSN` 或 `ARTEX_PG_*` 环境变量配置，详见[外部 PostgreSQL](#外部-postgresql)。

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**大语言模型**。可以运行 `export ANTHROPIC_API_KEY=sk-...`（或设置 `OPENAI_API_KEY`），也可以在界面的“大语言模型配置”页设置。该页面还支持添加无须密钥的本地 Ollama 服务，格式选“Ollama”，默认基础 URL 为 `http://127.0.0.1:11434/v1`。

可选变量包括 `ARTEX_LLM_PROVIDER`（`anthropic | openai | openai-responses | ollama | bedrock-gateway`）、`ARTEX_LLM_MODEL`、`ARTEX_LLM_BASE_URL` 和 `ARTEX_LLM_PROXY`。获取模型列表和测试连接默认只能访问公网地址。要测试本地服务，请将精确的 `host:port` 加入 `ARTEX_LLM_PRIVATE_ENDPOINTS`，多个条目以逗号分隔，例如 `host.docker.internal:11434`。使用自托管模型时，能否基于证据完成任务取决于四项设置，详见 [`docs/local-models.md`](../local-models.md)。

有关 ARTEX 保存哪些数据以及如何删除这些数据，请参阅 [LLM 数据保留说明](../llm-data-retention.md)。

**基础 URL 的填写方式**。使用 Anthropic 格式时，主机地址末尾**不要加** `/v1`（例如 `https://api.anthropic.com`），ARTEX 会自动追加 `/v1/messages`。使用 OpenAI 格式时，ARTEX 会追加 `/chat/completions`（`openai-responses` 则追加 `/responses`），所以基础 URL **应以** `/v1` 结尾，例如 `https://api.openai.com/v1`。

**Responses 附加参数**。使用 **OpenAI (Responses API)** 配置时，可在 **Extra arguments (JSON)** 中填写 JSON 对象，为每次请求添加顶层字段。ARTEX 会拒绝已由系统管理的字段，包括 `store` 和 `prompt_cache_key`。例如，获准加入 [Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak) 的项目在使用 `gpt-5.6-sol` 时可以填写 `{"access_programs":{"cyber":"daybreak_blue"}}`。请按所链接的指南选择模型和访问计划值。界面不会根据模型名称推断计划。使用此配置前请测试连接。

**兼容 OpenAI 的网关**。任何提供 OpenAI 风格 `/v1/chat/completions` 端点的服务商都可以使用 **OpenAI** 格式。创建配置，格式选择 **OpenAI**，将 **Base URL** 设为网关的 `/v1` 根地址，粘贴密钥，然后点击“模型”旁的 **↻** 按钮加载模型列表（`GET /v1/models`）并选择模型。服务商后续新增的模型会在下次刷新时显示。例如，`https://api.example.com/v1` 网关使用其控制台提供的 API 密钥。

以下示例假设网关 `https://api.provider.example/v1` 使用标准 Bearer 认证。在**系统 → 大语言模型**中创建 **OpenAI** 格式的配置，填写基础 URL `https://api.provider.example/v1` 和 API 密钥，刷新列表后选择该网关提供的模型。也可以使用环境变量配置。

```bash
export ARTEX_LLM_PROVIDER=openai
export ARTEX_LLM_BASE_URL=https://api.provider.example/v1
export ARTEX_LLM_MODEL="<model-id-from-the-catalog>"
export OPENAI_API_KEY="<your-api-key>"
```

`.example` 是保留的占位域名，请将示例中的 `/v1` 基础 URL、密钥和模型 ID 替换为实际值。网关有自己的数据保留政策，请在发送任务数据前查阅。ARTEX 的本地存储行为见 [LLM 数据保留说明](../llm-data-retention.md)。

**Bedrock 网关**。如果网关提供 Bedrock 的 `InvokeModel` 和 `InvokeModelWithResponseStream` 路径，并支持 Bearer 令牌认证，请在“系统 → 大语言模型”中选择 **Bedrock gateway**。填写网关基础 URL（如 `https://gateway.example.com/bedrock`）、完整的 Bedrock 模型 ID，并在 **Bearer token** 中填写令牌。如果需要静态请求头，请在 **Custom gateway headers** 中按 `Name: Value` 格式逐行填写。

ARTEX 会追加 `/model/{model}/invoke`（流式请求使用 `/invoke-with-response-stream`），发送 `anthropic_version: bedrock-2023-05-31`，并解码 Bedrock 二进制事件流。InvokeModel 可以返回 Anthropic 消息或 OpenAI 聊天补全结果（正文位于 `choices[].message.content`，推理内容位于 `message.reasoning`）。即使以 `chat.completion.chunk` 分块返回，ARTEX 也会将聊天补全结果转换为相同的消息结构。如果网关以 HTTP 400 拒绝 Anthropic 请求体，ARTEX 会用 OpenAI 聊天补全格式重试一次，后续请求沿用该格式。

这种网关不支持获取模型列表，模型 ID 需手动填写。令牌和自定义请求头的值在数据库中加密保存，界面上只能写入。修改网关 URL 后必须重新输入令牌，避免已保存的凭据被发送到其他主机。此格式适用于 Bearer 认证网关，不支持用 SigV4 凭据直连 AWS Bedrock。

通过环境变量配置时，请设置 `ARTEX_LLM_PROVIDER=bedrock-gateway`、`ARTEX_LLM_BASE_URL`、`ARTEX_LLM_MODEL` 和 `ARTEX_LLM_API_KEY`。可选的 `ARTEX_LLM_CUSTOM_HEADERS` 使用相同的 `Name: Value` 格式，每行一项。

**任务归档存储**。默认使用本地磁盘。设置 `ARTEX_ARCHIVE_STORAGE=s3` 后，可将不常访问的任务归档包存入兼容 S3 的存储桶，验证成功后释放归档包占用的本地空间。已有的本地归档仍可使用。配置、权限、完整性检查、临时磁盘空间需求和恢复方法详见[任务归档存储](../task-archive-storage.md)。

**并发数**。在“系统设置”中指定每个任务的并发执行器数量，默认为 3。

**不可信输出边界（默认开启）**。执行器、规划器、聊天智能体和主智能体收到的工具结果都带有一次性随机标记，帮助模型识别哪些内容是数据，避免将其当成指令。变量未设置或为空时默认开启。设为 `ARTEX_UNTRUSTED_BOUNDARY=0`（或 `false`、`off`、`no`）可关闭。开销约为每条工具结果 154 字节，另加一条系统说明。

**重复轮询与失败循环**。如果执行器反复发起相同的只读 Bash 或 WebFetch 调用，调用之间有等待且每次响应相同，系统会暂停执行器，等待操作员输入。同一机制也适用于 `ExecuteExtraTool`（包括所有延迟加载的自定义工具和 MCP 工具）以及直接的 `mcp__…` 调用。调用签名由工具名和参数经规范化后的 JSON 指纹组成，键序和空白差异不影响判断。封装后的 Bash 或 WebFetch 调用沿用原工具的规则。

默认情况下，响应变化会重新计数，浏览器读取也一样。自动分类只使用 `mcp__<server>__<tool>` 中的工具名部分识别等待和写操作。额外的 `__` 会导致边界不明确，从而重置计数。写操作（例如 `click`、`type`、`fill`、`submit`，或 HTTP `POST`、`PUT`、`PATCH`、`DELETE`）会中断连续计数。`SearchExtraTools`、`ask_operator`、`record_fact` 等平台工具也会重置计数。默认连续重复 3 次就会触发，`ARTEX_ANTIPOLL_REPEAT` 接受 2 至 100 的整数，未设置或无效时使用 3。

设置 `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH=0`（或 `false`、`off`、`no`）后，额外工具的读取操作只按调用签名计数，否则响应也必须相同。对于在 `ExecuteExtraTool` 和 `mcp__…` 之外运行的工具，可用 `ARTEX_ANTIPOLL_EXTRA_TOOLS` 指定额外的完整工具名，或以 `*` 结尾的前缀（如 `browser_*`），多个值用逗号分隔。

要覆盖自动分类，请在下面的列表中填写完整工具名，用逗号分隔。列表默认为空，不区分大小写，不支持通配符。直接调用和通过 `ExecuteExtraTool` 调用时使用相同的名称，无须另加 `ARTEX_ANTIPOLL_EXTRA_TOOLS` 条目。

```dotenv
ARTEX_ANTIPOLL_READ_TOOLS=mcp__foo__get_status
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__foo__wait
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__foo__custom_action
```

读取操作正常检查响应。等待操作与 `Sleep` 一样，即使结果为 `OK` 或空字符串也不会替换上一次的读取结果。写操作会重置计数。同名工具出现在多个列表时，优先级依次为写入、等待、读取。`Bash`、`WebFetch`、`Sleep` 以及 `record_fact`、`knowledge_lookup` 等保留名称的固定规则仍然生效。

另有独立的失败循环检测。相同的调用连续 3 次返回相同错误时，执行器会暂停。`ARTEX_FAILLOOP_REPEAT` 的默认值和范围与前述重复次数相同。`ExecuteExtraTool` 或 MCP 的失败按内部工具名计数。这些设置不会改变 Bash 或 WebFetch 的匹配方式。

**请求频率配置（默认关闭）**。`ARTEX_NOISE_PROFILE` 调节 ARTEX 发往目标的请求频率，包括 WebFetch、HTTP 自定义工具和信息补充探测。未设置或设为 `off` 时，不限速也不缓存。各档的限制按主机计算。

| 配置 | 每秒请求数 | 突发上限 | 最大并发请求数 | GET 缓存时间 |
| --- | ---: | ---: | ---: | ---: |
| `quiet` | 2 | 4 | 1 | 60 秒 |
| `balanced` | 5 | 10 | 2 | 30 秒 |
| `aggressive` | 20 | 40 | 4 | 10 秒 |

启用后会加入随机延迟，遇到 429/503 时退避（遵循 `Retry-After`，仅对 GET、HEAD 和 OPTIONS 进行有限次数的重试），合并正在进行的相同 GET 请求并短暂缓存结果。POST、PUT、PATCH 和 DELETE 不会被缓存。每分钟为每台主机记录一条统计日志。`ARTEX_TARGET_USER_AGENT` 用于给未指定 User-Agent 的目标请求补充该请求头。

开启流量捕获时，Bash 中经代理发出的请求（例如 curl、wget、python-requests）也会应用相同的主机速率和随机延迟，并计入相同的统计日志。并发上限、重试和缓存只适用于 ARTEX 自身的请求。这种限速只能尽力执行，无法作为安全边界。它不覆盖 nmap 等直接发包的扫描器，也不覆盖未经过代理的命令（例如使用了 `--noproxy` 或移除了代理环境变量的命令）。关闭流量捕获后，从 Bash 启动的命令均不受此限速机制约束。低速运行提示仍会提供对应的速率参数。

系统设置中的 **Target noise** 卡片可以实时切换配置并查看每台主机的计数，无须重启。保存后，界面设置优先于 `ARTEX_NOISE_PROFILE`。

**目标退避与无结果检测（流量捕获开启时默认启用）**。无论选择何种频率配置，如果主机对代理请求返回限流信号（429、带 `Retry-After` 的 503 或人机验证），系统会先暂停（遵循 `Retry-After`，最长 30 秒），再一次发送一个请求，响应恢复正常后才恢复原速。`ARTEX_TARGET_BACKOFF=off` 可关闭该功能。

如果执行器在同一主机的不同路径上连续获得 400 次“未找到”响应，且未发现新路由，Bash 结果会显示提示。达到 1600 次时命令会停止。发现新路由后重新计数。如果主机对所有未知路径均返回相同页面，也会计作“未找到”。`ARTEX_NOT_FOUND_STORM` 可调整默认的 400 次阈值，设为 `off` 可关闭检测。

**CTF / 实验室模式（按任务启用）**。仅适用于你拥有的隔离测试目标。任务表单中的 **CTF / lab**（`"task_mode": "ctf"`）会对当前任务停用面向生产目标的请求节奏限制。范围、网络策略、凭据处理和沙箱仍然生效。详见 [`docs/ctf-mode.md`](../ctf-mode.md)。

**工具提示（流量捕获开启时默认启用）**。如果执行器在 Bash 中手动执行的操作与内置工具的功能完全一致，命令结果会显示相应工具的名称。提示会区分三种情况。

- 同一端点有三个不同请求遭 WAF 拒绝（403/406）时，提示中会显示 RawHTTP 的 `waf_differential`。
- 并发重复的状态变更请求，或对 `/redeem`、`/transfer` 等路由的三次状态变更请求，对应 RaceHTTP 提示。
- 手动构造的请求中存在消息边界冲突（`Transfer-Encoding` 与 `Content-Length` 同时出现，或同一字段重复出现）时，提示中会显示 RawHTTP 的 `desync_probe`。

每类提示在每个意图中只出现一次（WAF 相关提示按端点计算），不会中断命令。`ARTEX_BASH_PREEMPT_REPEAT=off` 会一并关闭提示和循环检测。

**DNS 信息补充的出站策略**。异步信息补充引擎直接查询 DNS，不使用录制代理。配置的 HTTP 代理不会转发或隐藏这些查询。`ARTEX_DNS_RESOLVERS` 用于选择解析器。未设置时使用部署环境的 `/etc/resolv.conf`，设为 `off` 可关闭 DNS 信息补充。也可以指定用逗号分隔的 `IP`、`IP:port` 或 `host:port` 列表，将查询限制在这些解析器上。没有可用解析器时，此功能会保持关闭，不会回退到公共解析器。

**扫描器 User-Agent（按任务启用）**。为受支持的目标请求添加固定的 ARTEX User-Agent，方便防守方将流量与已授权的评估关联起来。详见[配置与 WAF 排查指南](../scanner-user-agent.md)。

**智能体低速运行指引（默认关闭）**。设置请求频率配置后，规划器、执行器、主智能体和聊天智能体会收到程序内置的提示，列出每台主机的限制及已安装扫描器对应的速率和延迟参数。提示要求一次只测试一台主机，遇到 429/503 时退避，不得为赶进度提高请求速率。

**运行预算（默认关闭）**。`ARTEX_TASK_BUDGET_TOKENS` 和 `ARTEX_TASK_BUDGET_TURNS` 限制整个任务的总用量，包含规划轮次和执行器。`ARTEX_INTENT_BUDGET_TOKENS` 和 `ARTEX_INTENT_BUDGET_TURNS` 限制单个执行器的一次运行。未设置或设为 `0` 时不限制。

- 如果任务剩余预算不足以覆盖执行器预计用量，系统不会启动执行器。预计用量取已完成运行的平均值，暂无数据时按 50,000 个 Token 和 10 轮计算。
- 接近收尾预留额度时，系统会强制收尾。Token 预留额度取总预算的 5% 和 20,000 中的较大值，另预留 2 轮。规划器写入摘要并最终评估目标，执行器只可回写。目标达成时任务以 `done` 结束，否则为 `timeout`。
- 只有剩余预算能覆盖规划器预计用量和下一次执行时，系统才会启动正常的规划轮次。一旦消耗超过任务预算与预留额度之和，系统就会跳过最后一轮规划，不再判定目标，任务以 `timeout` 结束。
- 按默认估算，预算低于 50,000 个 Token 时不会启动执行器。50,000 至 70,000 个 Token 通常只够执行一次再收尾。要进行完整探索，预算应明显高于 70,000 个 Token。

系统创建用量台账时会计入 `llm_usage` 中规划器、执行器、判定器和上下文压缩器的记录，包括重启后以及恢复运行的任务丢弃原台账后重新建账的情况。如果恢复的任务已进入收尾预留额度，系统只会用剩余额度完成收尾，不会再启动执行器。

智能体工具（`set_goals`、`add_intent`）无法自动恢复已超时、正在结算或预算耗尽的任务。只要运行预算尚未耗尽，操作员仍可从控制台或聊天中手动恢复。聊天、目标拆解和附带问题的用量会保存在同一任务下，但不计入上限。用量记录没有标注每次运行的边界，因此无法恢复执行器的平均用量。当前进程中有执行器完成之前，系统使用默认估算值。

**世界模型辅助容器（默认关闭）**。通过 `ARTEX_JEPA_MODE`（`off | shadow | active`），面板可以让可选的 `artex-jepa` 辅助容器根据不含敏感信息的结构描述，为任务录制代理捕获的流量评分。该模型不会扩大范围或阻止请求，辅助容器响应缓慢或不可用也不会阻塞任务。初始模型未经训练。可以先设置 `ARTEX_JEPA_RECORD=true` 记录状态转换并训练模型，或下载已发布的检查点。使用 `docker-compose.jepa.yml` 叠加配置启动，也可在 Helm 中设置 `jepa.enabled`。详见 [`docs/jepa.md`](../jepa.md)。

**常用参数**。`./start.sh -addr :8787 -proxy :8788` 中的 `-addr` 指定前端和 API 的监听地址，`-proxy` 指定流量录制代理的监听地址。

### 外部 PostgreSQL

ARTEX 支持外部 PostgreSQL 16 及以上版本。`docker-compose.yml` 中的 `postgres` 服务是随附的默认选项。数据库在启动时配置，是系统的唯一权威数据源，因此界面不提供运行时切换数据库的功能。要切换实例，请修改环境变量并重启服务器。

可以使用完整连接字符串，也可以分别配置各个连接参数。

- **`ARTEX_PG_DSN`**。填写完整的 PostgreSQL 连接 URL，例如 `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`。设置后优先于 `ARTEX_PG_*` 变量。用户名或密码中的 URL 特殊字符需自行进行百分号编码。
- **`ARTEX_PG_*` 分项配置**。当密码含有 `/`、`?`、`%`、`@`、`:` 或空格时，建议采用此方式。ARTEX 会对用户名和密码进行百分号编码，并在启动时从环境中移除 `ARTEX_PG_PASSWORD`。
  - `ARTEX_PG_HOST` 为 PostgreSQL 主机地址。
  - `ARTEX_PG_PORT` 为 PostgreSQL 端口，默认 `5432`。
  - `ARTEX_PG_USER` 为数据库用户名。
  - `ARTEX_PG_PASSWORD` 为数据库原始密码，无须 URL 编码。
  - `ARTEX_PG_DBNAME` 为数据库名称。
  - `ARTEX_PG_SSLMODE` 为 TLS 模式，可选 `disable`、`require`、`verify-ca` 或 `verify-full`。

#### 在 Compose 中移除内置的 `postgres` 服务

要通过 Docker Compose 让 ARTEX 连接外部 PostgreSQL 服务器，请从 `docker-compose.yml` 中移除 `postgres` 服务、`depends_on` 配置块和 `pgdata` 卷，并将 `artex` 指向自己的数据库。

```yaml
services:
  artex:
    image: ghcr.io/baarai/artex:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # 方式 A（推荐）分项设置，自动对特殊字符进行百分号编码
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # 方式 B 使用完整的 DSN，设置后覆盖 ARTEX_PG_*
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### 本地磁盘占用（`data/`）

将 PostgreSQL 迁到外部主机后，运行时的 `data/` 目录**仍在本地磁盘上**。`data/` 仍保存转存到磁盘的 HTTP/TCP 流量数据（`data/traffic/_blobs`）、LLM 会话记录、任务工作文件和本地任务归档。如果卷容量较小，高负载下仍可能耗尽宿主机磁盘空间。请为 `data/` 挂载容量合适的卷，也可考虑设置 `ARTEX_ARCHIVE_STORAGE=s3`，将不常使用的归档转移到对象存储，详见[任务归档存储](../task-archive-storage.md)。

### 反向代理部署（HTTPS，仅对外开放 443 端口）

前端、API 和 SSE 事件流共用 8787 端口。二进制程序默认监听 `127.0.0.1:8787`，Docker 容器将端口发布到 `127.0.0.1`。活动事件流默认与页面同源，**无须设置 `NEXT_PUBLIC_SSE_BASE`**。只对外开放 443 端口，8787 留作内部使用。

SSE 通过长连接持续推送事件，反向代理**必须关闭缓冲**，否则浏览器虽然连接成功，却收不到事件。

先配置明文 HTTP 重定向，确保通过 `http://` 书签访问时，请求不会以明文到达应用。

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

再配置 TLS 服务器。

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        # 文件总大小上限为 512 MiB，另留 1 MiB 给 multipart 元数据。
        client_max_body_size 513m;
        proxy_request_buffering off;

        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE 要求关闭缓冲、延长超时时间并使用 HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**反向代理后的登录限速**。每个客户端 IP 每分钟最多尝试登录 10 次。使用反向代理时，ARTEX 看到的连接都来自代理地址。如果不做额外配置，所有用户将共用同一限额，攻击者连续登录失败 10 次就可能使包括管理员在内的所有用户最多 15 分钟无法登录。请保留 `X-Forwarded-For` 配置行，并将 `ARTEX_TRUSTED_PROXIES` 设为 ARTEX 实际看到的代理来源地址。该变量接受逗号分隔的 CIDR 列表，默认为空。

- **nginx 与 ARTEX 都运行在宿主机上**（二进制程序或 `./start.sh`）。对端地址是 `127.0.0.1`，启动时设置 `ARTEX_TRUSTED_PROXIES=127.0.0.1/32`。
- **nginx 在宿主机上，ARTEX 在 Docker 中**（`docker-compose.yml`）。容器看到的来源是 Docker 网桥网关（`172.x` 地址），与 `127.0.0.1` 不同。运行 `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` 查询网关地址（网络名为 `<project directory>_default`）。在 `.env` 中设置 `ARTEX_TRUSTED_PROXIES=<gateway>/32`，然后运行 `docker compose up -d`。

只有对端位于可信列表中时，ARTEX 才会从右向左读取 `X-Forwarded-For`，取第一个不属于可信代理的地址。来自其他对端的该请求头会被忽略。可信代理可以声明任意客户端地址，请只信任自己管理的代理。

**安全响应头**。所有响应都包含 `X-Content-Type-Options: nosniff`、同源来源网址策略和含 `frame-ancestors 'self'` 的内容安全策略（CSP）。控制台页面还会收到 `Permissions-Policy` 和 COOP/CORP。只有确认请求使用 HTTPS 时，ARTEX 才会发送 `Strict-Transport-Security`。这包括直接使用 TLS，或可信代理发送 `X-Forwarded-Proto: https` 的情况。在前置 nginx 时，设置上述 `ARTEX_TRUSTED_PROXIES` 后，443 端口的响应就会带上 HSTS。

**嵌入控制台**。若要在管理平台的 iframe 中显示控制台，请将 `ARTEX_FRAME_ANCESTORS` 设为逗号分隔的 HTTPS 父页面源列表，例如 `https://console.example.com`。列表非空时，CSP 的 `frame-ancestors` 会包含这些源，响应中不再发送 `X-Frame-Options`。默认列表为空，保留 `frame-ancestors 'self'` 和 `X-Frame-Options: SAMEORIGIN`。只应列出自己控制的源，因为这些源下的页面可以利用操作员已登录的会话嵌入控制台。此处不接受明文 HTTP 地址，CSP 还会匹配其升级后的 HTTPS 地址。

> 只有 SSE 必须与页面使用不同的源（例如专用子域名）时，才需要在**构建时**设置 `NEXT_PUBLIC_SSE_BASE`。`next build` 会将其写入静态资源包，在容器运行时设置无效。

---

## 运维

### 排查工具调用内容为空的问题

在任务的会话记录中展开相关工具调用，对照查看**命令（Command）**和**输出（Output）**。`UNTRUSTED_OUTPUT` 标记界定了工具输出的边界，属于正常现象，排查时也应保持启用。

- **命令显示 `{}`**。记录的输入是空 JSON 对象。对于需要命令的工具，这说明调用缺失命令参数。请检查发起调用的模型及其版本。
- **命令显示 `(empty)` 或 `(failed to load)`**。会话记录中没有可供显示的输入详情，或无法加载详情。如果会话记录中实际包含命令，请在报告中说明这一差异。
- **输出显示 `[]`**。这是记录下来的结果正文。请分别核对该行的成功或失败标记及其输入，再判断实际执行了什么。

如果问题反复发生，请提供 ARTEX 的版本或提交、模型及其版本，以及脱敏后的相关输入和结果片段。分享前请移除凭据、目标数据和其他敏感内容。

### 审阅已发布的漏洞公告

CVE 和 GHSA 的审阅流程见[审阅已发布的漏洞公告](../operator-advisory-review.md)。

### 备份

`scripts/backup.sh` 会转储 PostgreSQL 数据库，也可以一并备份数据目录。备份文件带有时间戳，脚本会按保留数量轮换旧备份。

```bash
scripts/backup.sh --with-data          # 备份数据库和宿主机上的 data/ 目录，保留 14 份
scripts/backup.sh --keep 7             # 只备份数据库，保留 7 份
```

> **使用 `docker-compose.desktop.yml` 命名卷时**，`--with-data` 只归档宿主机上的 `./data` 目录，不包括由 Docker 管理的 `data` 卷。
> 可运行 `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` 直接备份命名卷（使用 GHCR 时改用 `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml`），
> 或用 `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .` 将其打包。
> `<project>_data` 是 Compose 项目的 `data` 卷。通过 `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` 和 `docker volume ls` 查看卷名。也请用同样的方法备份项目的 `keys` 卷。

确认 `postgres` 服务正在运行、目标数据库为空后，使用以下命令还原转储。

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

数据库里的敏感信息使用 `keys/secret.key` 加密。该文件首次启动时生成，权限为 0600，与 `jwt.key` 位于同一目录。受保护的数据包括 LLM API 密钥、代理和网关自定义请求头、MCP 环境变量、任务凭据、通知渠道配置、聊天机器人令牌、Brave/Tavily 搜索密钥、网页搜索和全局代理、自定义工具执行配置、流量捕获代理的重写规则。

**缺少该密钥时，无法从数据库备份中恢复这些敏感信息**。备份数据库的同时，请另行备份 `keys/` 并分开保存。没有持久化磁盘的部署应设置 `ARTEX_SECRET_KEY`，值为 32 字节、采用 Base64 或十六进制编码的密钥，例如可用 `openssl rand -base64 32` 生成。如果数据库中存在加密数据却没有可用密钥，ARTEX 会拒绝启动。

以下示例添加到运维人员的 crontab 后，每天 03:20 执行备份。

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### 更新与升级

> 升级会替换程序，保留 PostgreSQL 卷 `pgdata`、`./data`（流量索引、任务文件、会话记录）、`./keys`（`jwt.key`、`secret.key`）和 `./skills`。**无须手动操作数据库**。每次启动时，ARTEX 会先应用内嵌的 `schema.sql` 基线，再按依赖顺序执行[待处理的迁移](../ARCHITECTURE.md#database-migrations)，每次迁移使用独立的事务。启动新版本的程序即可完成升级。升级前请备份 `./data`、`keys/` 和数据库。

> **在 Windows/macOS 上使用 [Docker Desktop 叠加配置](#在-windows-和-macos-上使用-docker-desktop)时**，`data`、`keys`、`skills` 都是命名卷。`data` 和 `keys` 会在升级时保留。`skills` 卷只在首次创建时从镜像初始化，已有卷不会自动获得新镜像中更新的内置技能。
>
> 升级后，如果本地有仓库副本，可用 `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills` 更新技能。如果仅使用 GHCR 镜像，请先执行 `docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml down` 停止服务（本地构建改用 `-f docker-compose.yml`）。通过 `docker compose ... config --volumes` 和 `docker volume ls` 确认项目的卷名后，执行 `docker volume rm <project>_skills` 移除该卷。下次启动时会从新镜像重新载入内置技能。也可以绑定挂载宿主机上的自定义技能目录。

**更新提示（默认关闭）**。启动 ARTEX 时设置 `ARTEX_UPDATE_CHECK=1`，系统就会通过 GitHub 公开的 Releases API 查询最新标签。每 24 小时最多查询一次，结果缓存在内存中。检查失败时，在此期间不会重试。发现新版本后，网页会显示一条可关闭的提示，附有 Releases 链接。请求仅发送 `User-Agent: artex-update-check`。未设置此变量时，ARTEX 不会请求更新信息，也不会显示提示。

#### 升级 2026-10-23 之前克隆的仓库

项目在这一天重写了仓库历史，以便从提交元数据中移除个人电子邮箱地址。在此之前克隆的仓库无法快进更新，`./update.sh` 遇到这种情况会停止，以免在没有提示的情况下重新构建旧代码。请先妥善保存本地改动，完成以下一次性恢复后即可正常升级。

```bash
git stash                 # 仅在本地有未提交的改动时执行
git fetch origin
git reset --hard origin/main
git stash pop             # 仅在上面执行了 git stash 时执行
```

`./data`、`pgdata` 卷和 `./skills` 不属于 Git 历史记录，恢复操作不会影响其中的数据。

#### 方式一：一键更新脚本

```bash
cd ARTEX
./update.sh
```

脚本可按需执行 `git pull`，然后提供两种更新方式。

- **① Docker update**。重新构建面板、运行器和沙箱镜像，再重新创建 `artex` 和 `artex-runner`。
- **② local build update**。重新构建前端静态资源，再重新编译 `./artex`。重启进程后生效。

#### 方式二：Docker（Compose 或 GHCR 镜像）

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # 可选
```

带 `--profile build-only` 的构建命令会像 `./update.sh` 一样，将每个任务使用的沙箱镜像更新到与仓库一致的版本。如果拉取的改动涉及 `Dockerfile.worker` 或 `Dockerfile.egress-proxy`，缺少这一步就会继续使用旧镜像（#900）。

如果直接运行预构建的 `ghcr.io/baarai/artex` 容器，请拉取新标签（`docker pull ghcr.io/baarai/artex:latest` 或指定版本的 `:v<version>`），然后使用相同的 `/app/data` 和 `/app/keys` 挂载重新创建容器。使用预构建镜像的 Compose 部署可执行以下更新命令。

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### 方式三：预编译程序

下载新的 ZIP 包并解压，停止旧进程，覆盖 `artex` 和 `skills/`，保留 `config.json` 和 `data/`，然后重新启动。

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/artex ./
./start.sh
```

#### 方式四：从源码构建

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# 用 ./start.sh 重启
```

---

## 开发

```bash
./dev.sh    # 后端（:8787）+ 流量代理（:8788）+ 前端 next dev（:5173）→ http://localhost:5173
```

- 后端使用 `go run ./cmd/artex` 启动。不加 `-tags embedui` 时不会嵌入前端。
- 前端使用 `cd web && npm run dev` 启动，支持热重载，`/api` 请求通过反向代理转发到后端。
- 运行测试使用 `go test ./...`。
- 在本地复现 CI 快速检查可运行 `./scripts/verify.sh`。加上 `--full` 可运行 `-race` 和前端静态构建，加上 `--security` 可运行 `govulncheck`。
- 安全扫描需先安装 `govulncheck`，再运行 `./scripts/verify.sh --security`。CI 在每次推送和拉取请求时都会运行此检查。
- 要在没有后端的情况下使用模拟数据预览，请运行 `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`。

---

## 系统架构

ARTEX 是**由大语言模型驱动的多智能体自主渗透测试系统**，由内嵌 Next.js 界面的 Go 单体后端和 PostgreSQL 组成。智能体能力来自 [`norma`](https://github.com/Autumn-27/norma) SDK（`agentcore`、`tool`、`permission`、`harness`、`memory`、`transcript`）。系统以**双图谱架构**为核心，通过**执行器之间的进程级信息交换**和**规划器跨轮次共享的待办清单**自主推进任务。

```mermaid
flowchart TB
  subgraph FE["Next.js 前端（通过 go:embed 嵌入可执行文件）"]
    UI["仪表盘 · 任务 · 资产 · 覆盖图 · 流量 · 工作区 · 系统设置"]
  end
  subgraph SRV["服务端（Go net/http）"]
    API["REST /api/* · JWT 认证 · SSE"]
    ENG["引擎调度循环"]
    MGR["Manager  管理任务、引擎和存储的生命周期"]
  end
  subgraph AG["智能体（norma SDK）"]
    GO["goals  目标拆解与范围提取"]
    PL["planner  规划器（唯一的意图生成者）"]
    WK["worker  执行器 ×N"]
    MA["mainagent  人工参与"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图谱  assets / companies / task_scope"]
    EGRAPH["探索图谱  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["辅助子系统"]
    PROXY["流量录制代理  MITM 与 CA 追踪"]
    GUARD["guard / intercept  工具审批"]
    ENR["enrich  异步补充 DNS 和 HTTP 信息"]
    EXT["MCP · 技能 · 记忆 · 报告"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"完整记录 Bash 和 HTTP 调用"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层次 | 职责 |
| --- | --- |
| **前端** | 通过 `go:embed` 嵌入 Next.js 静态导出内容，提供任务、资产、探索图谱、覆盖图、流量和人工参与的对话界面 |
| **server** | 处理 `net/http` 路由、JWT 认证和 SSE，由 `Manager` 管理任务、引擎和数据库存储实例 |
| **engine** | 每个任务运行一个 `plannerLoop` 和 N 个执行器 goroutine，负责意图领取、超时、暂停和等待执行结束 |
| **agent** | 包括 goals、planner、worker 和 mainagent，通过 `ToolSet` 将双图谱操作提供给 LLM 作为工具 |
| **db** | 通过 pgx 将数据持久化到 PostgreSQL，启动时应用内嵌的数据库结构和迁移 |
| **辅助子系统** | MITM 录制代理、审批机制、异步信息补充、MCP、技能、记忆和报告 |

代码层面的执行流程、信任边界和设计决策见 [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md)。启动流程、配置优先级、备份和密钥轮换见 [`docs/OPS.md`](../OPS.md)。

---

## 安全

请通过 GitHub Security Advisories 私下报告漏洞，详见[安全策略](SECURITY.zh-CN.md)。

部署和运行时的主要安全措施如下。

- **敏感数据加密存储**。LLM 密钥、代理和网关请求头、MCP 环境变量、任务凭据、通知配置、聊天机器人令牌、搜索密钥、各类代理、自定义工具执行配置、捕获代理重写规则以及流量证据快照，均使用 `keys/secret.key`（或 `ARTEX_SECRET_KEY`）通过 AES-256-GCM 加密。存在加密数据却没有可用密钥时，ARTEX 会拒绝启动。
- **首次设置**。`/setup` 要求输入启动时输出的一次性令牌。界面默认绑定 `127.0.0.1`。
- **登录保护**。每个客户端 IP 每分钟最多尝试 10 次。使用反向代理时，可通过 `ARTEX_TRUSTED_PROXIES` 正确识别客户端地址。
- **不可信工具输出**。默认对所有智能体的工具输出加上数据边界标记，降低提示注入风险。
- **发布包完整性**。为发布归档提供 SHA-256 校验和、CycloneDX 软件物料清单和 GitHub 构建来源证明。

---

## 关于本项目

本仓库由社区持续维护，延续了 [Autumn-27](https://github.com/Autumn-27) 最初开发的 ARTEX。社区版在原版基础上独立开发功能并修复问题，变更记录见 [`CHANGELOG.md`](../../CHANGELOG.md)。项目沿用 AGPL-3.0 许可证。由于原仓库已不再公开，上面的链接指向原作者的个人主页。

---

## 参考项目与致谢

- [Cairn](https://github.com/oritera/Cairn)
- 审批详情界面的设计灵感来自 [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## 许可证与免责声明

### 开源许可证

本项目采用 **GNU Affero 通用公共许可证第 3 版（AGPL-3.0）**，完整条款见 [LICENSE](../../LICENSE)。

任何人均可使用、修改和分发本项目，但**衍生作品也必须以 AGPL-3.0 许可证开源**。尤其是，**如果你修改了本项目并通过网络向用户提供服务（例如在线服务），就必须向这些用户提供相应的完整源代码**。

> **重要提示**。开源许可证本身不限制软件的使用方式。以下使用限制和免责声明是维护者提出的附加条款。

**ARTEX 是一款进攻性安全工具。仅限用于你拥有或已获明确授权测试的系统，包括自己的实验室、经授权的组织资产，或漏洞赏金计划及漏洞披露计划在其公布的范围和测试规则内允许测试的目标。任何未经授权的使用都违反这些条款。**

### 允许的用途

- 阅读、学习和研究项目源代码。
- 在自己拥有的系统或隔离的实验环境中运行。
- 在漏洞赏金计划或漏洞披露计划公布的范围和测试规则内，对已获授权的目标开展测试。
- 开展学术研究和代码审查。

### 禁止的行为

- 未经所有者明确授权，扫描、探测、攻击任何网站、在线服务或联网系统，或利用其中的漏洞。
- 超出计划公布的范围开展测试，或违反其测试规则。
- 从事非法入侵、数据窃取、勒索、拒绝服务以及其他破坏性或犯罪活动。
- 以任何违反所在国家或地区法律法规的方式使用本项目。

### 合规责任

用户必须遵守所在国家或地区有关网络安全、数据保护和计算机犯罪的所有法律法规。**使用本工具产生的一切法律责任及后果均由用户自行承担。**

### 免责声明

本项目按“现状”提供，不作任何明示或暗示的保证。无论使用方式是否得当，作者和贡献者均不对使用本工具造成的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**

## 容器沙箱（默认 `ARTEX_SANDBOX=required`）

> **不兼容变更**。`ARTEX_SANDBOX` 现在默认为 `required`。智能体命令（`Bash`、shell、自定义命令或脚本工具）通过 `artex-runner` 在每个任务独立的一次性 `artex-worker` 容器中执行，不再在面板容器中执行。
> 如果 `artex-runner` 不可用，ARTEX 会拒绝启动新任务，并暂停运行中的任务，不会回退到本地执行。
> 本地开发时如需显式关闭沙箱，可设置 `ARTEX_SANDBOX=off`。启动日志会显示醒目警告，每个任务的事件日志中也会写入 `sandbox=off`。

`docker-compose.yml` 和 GHCR 的 Compose 文件都包含运行器、执行器和代理服务。`install.sh` 和 `update.sh` 会生成 `ARTEX_RUNNER_TOKEN` 并构建这三个镜像。

```bash
./install.sh          # 首次安装
./update.sh           # 更新已有的本地仓库
```

在本地仓库中手动操作时，先将第一条命令的输出粘贴到 `.env` 的 `ARTEX_RUNNER_TOKEN=` 后，再执行后续命令。

```bash
# 在 .env 中设置一次 ARTEX_RUNNER_TOKEN，将下一条命令的输出
# 粘贴到 ARTEX_RUNNER_TOKEN= 后面。Compose 不会执行 .env 中的命令。
openssl rand -hex 32
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

如果在 `.env` 中写入 `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)`，Compose 会将这些字符原样用作令牌，导致所有安装实例使用同一个值。令牌中含有 `$(` 或 `${` 时，面板和 `artex-runner` 都会拒绝启动。

使用已发布的镜像时，请先在 `.env` 中设置令牌，然后运行以下命令。

```bash
# 必须先在 .env 中设置 ARTEX_RUNNER_TOKEN。
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` 仅为兼容已有命令而保留，现在无须再叠加使用。

有关运行器 API、每个任务的内部网络、基于允许列表的 HTTP/SOCKS5 出站代理和安全边界，请参阅 [`docs/SANDBOX.md`](../SANDBOX.md)。
