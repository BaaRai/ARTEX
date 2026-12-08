<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX · Claude 订阅桥接层

**通过 Claude Agent SDK 让 [ARTEX](https://github.com/BaaRai/ARTEX) 运行在你的 Claude 订阅额度上，无需按 Token 计费的 API Key。**

[English](README.md) · [桥接指南](docs/claude-oauth.md) · [Sidecar 协议](sidecar/claude-bridge/PROTOCOL.md) · [安装指南](INSTALL.md) · [上游 ARTEX](https://github.com/BaaRai/ARTEX)

</div>

---

## 项目简介

[ARTEX](https://github.com/BaaRai/ARTEX) 是一个自托管的多智能体安全测试平台：Planner 负责把测试目标拆解为具体子任务，沙箱容器中的 Worker 调用工具执行验证，所有发现都与实际抓取的网络流量证据绑定。上游默认通过 Anthropic / OpenAI 兼容接口（或本地 Ollama）调用模型，长时间自动化运行会消耗大量按 Token 计费的 API 额度。

本分支为 ARTEX 增加了一个 `claude-oauth` 模型接入层，让 Planner、Worker、主 Agent 和聊天会话可以直接使用个人 Claude 订阅运行。每个角色在 [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) 中维护独立会话，底层通过 `claude setup-token` 生成的凭据驱动原版 Claude Code CLI，推理消耗计入订阅计划的 5 小时与每周额度窗口，不产生额外的 API 账单。

除这一层桥接外，其余部分均保持上游 ARTEX 原貌：工具调用、容器沙箱、范围约束、人工审批、预算控制、上下文压缩与证据链完全一致。代码改动尽量收敛以便随时合并上游更新，上游文档（[架构](docs/ARCHITECTURE.md)、[沙箱](docs/SANDBOX.md)、[运维](docs/OPS.md)）同样直接适用。

![桥接层部署视图](docs/diagrams/bridge-deployment.svg)

## 工作机制

- **Go Provider + Node.js Sidecar**：`agent/claude_bridge*.go` 拉起 `sidecar/claude-bridge`，通过 stdio JSON Lines 通信（[协议 v4](sidecar/claude-bridge/PROTOCOL.md)）。单个 Sidecar 进程管理全部会话，每个活跃会话对应一个 Claude Code CLI 进程。
- **会话复用与缓存保持**：ARTEX 每次调用都会重发完整对话历史，而 SDK 会话是有状态的。Provider 会记录每个会话已消费的消息摘要，常规轮次只增量转发新增的用户消息或工具结果，从而保住 Prompt Cache。当发生上下文压缩、工具集变更、任务恢复或会话失步时，自动新建会话并将历史以转录文本形式重放。
- **仅暴露 ARTEX 工具**：宿主工具通过进程内 MCP Server（`mcp__artex__<name>`）注册给 CLI，CLI 自带的内置工具会被清空并按名称拉黑。模型发起工具调用后请求保持挂起，交由 ARTEX 按原有沙箱和审批流程执行完毕后再回填结果。
- **额度挂起与自动续跑**：CLI 上报的限流事件会在任一限制窗口（五小时、每周或单模型）达到 90%、额度耗尽或开始计入付费额外用量时挂起该订阅凭据。正在进行的轮次跑完后，Worker 在干净的轮次边界暂停，Planner 与任务超时计时同步冻结；待窗口重置后任务自动恢复，不会切到按量计费的 API 配置。
- **拒答回退**：当某一轮输出因模型安全限制以 `refusal` 结束时，该对话会在同一订阅下切换至 `claude-opus-5`，基于 ARTEX 保存的干净历史（不含被拒回复）重建会话继续执行。
- **订阅用量面板**：控制台仪表盘直接利用每次 Claude 响应附带的限流报告，展示各订阅凭据的 5 小时、每周及分模型窗口使用率与重置时间，不额外发请求消耗额度。

![单轮工具调用与续接流程](docs/diagrams/claude-bridge-sequence.svg)

> 使用订阅凭据运行前，请先阅读 Anthropic 的[法律与合规页面](https://code.claude.com/docs/en/legal-and-compliance)以及你所属订阅计划的服务条款。如有顾虑，可改用常规 API Key 配置，ARTEX 其余功能在任意 Provider 下行为一致。

## 快速开始（Docker）

需要安装 Docker（含 Compose v2 与 Buildx）以及用于获取令牌的 Claude Code CLI。

```bash
git clone https://github.com/cos7/ARTEX-claude-bughunter.git
cd ARTEX-claude-bughunter
cp .env.example .env
# 编辑 .env：填写 POSTGRES_PASSWORD=<密码> 与 ARTEX_RUNNER_TOKEN=<openssl rand -hex 32 的输出>

docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep -i "setup token"
```

在 **Docker Desktop（Windows 或 macOS）** 上运行时，启动及后续执行 `docker compose` 命令需叠加 `docker-compose.desktop.yml`：

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

注：`docker-compose.ghcr.yml` 拉取的是不含桥接层的上游预构建镜像，请按上述命令在本地构建。

1. 打开 `http://localhost:8787`，输入日志中的 Setup Token 并设置控制台密码。
2. 在有浏览器的机器上运行 `claude setup-token`，复制输出的令牌。
3. 在侧栏打开 **LLM**，进入 **Model profiles → Create**，格式选择 **Claude OAuth**，将令牌粘贴至 `CLAUDE_CODE_OAUTH_TOKEN`。
4. 点击 **Test connection** 测试连通性，将配置激活或绑定到对应角色后即可开始任务。

若从源码直接运行，需先编译一次 Sidecar（`cd sidecar/claude-bridge && npm ci && npm run build`，需 Node.js 22+），其余步骤见 [INSTALL.md](INSTALL.md)。桥接层详细说明见 [docs/claude-oauth.md](docs/claude-oauth.md)。

## 分支改动范围

```text
sidecar/claude-bridge/       驱动 Claude Agent SDK 的 Node.js Sidecar
agent/claude_bridge*.go      claude-oauth Provider：会话管理、历史差分、额度挂起、拒答回退
server/task_llm_wait.go      订阅挂起时的任务断点等待与重置后自动恢复
server/claude_usage.go       仪表盘订阅用量面板后端接口
db/migrations_fork/          独立于上游的分支数据库迁移脚本
docs/claude-oauth*.md        桥接层使用指南及中文架构设计、实现笔记
docs/diagrams/               架构图与状态机图（由 gen_bridge_diagrams.py 生成）
```

分支专属的数据库结构变更存放在 `db/migrations_fork/` 下，使用独立的编号和记录表（`fork_schema_migrations`），在上游迁移完成后执行，不会与上游迁移冲突。

## 同步上游更新

```bash
git remote add upstream https://github.com/BaaRai/ARTEX.git
git fetch upstream
git merge upstream/main
```

## 许可证

遵循与上游一致的 AGPL-3.0 协议，详见 [LICENSE](LICENSE)。
