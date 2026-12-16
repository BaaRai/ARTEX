<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX (claude-oauth fork)

让 [ARTEX](https://github.com/BaaRai/ARTEX) 直接跑在 Claude 个人订阅上，替代按量计费的 API Key。

[English](README.md) · [详细说明](docs/claude-oauth.md) · [架构设计](docs/claude-oauth-design.zh.md) · [安装指南](INSTALL.md) · [上游仓库](https://github.com/BaaRai/ARTEX)

</div>

---

上游 [ARTEX](https://github.com/BaaRai/ARTEX) 是自托管的多 Agent 渗透测试平台，所有模型调用默认走 API Key。本分支加了一种 `claude-oauth` 模型格式，让 planner、worker、主 agent 和 chat 都能用 `claude setup-token` 拿到的订阅凭据运行，推理消耗算进订阅自带的 5 小时和每周额度窗口。模型层之上的工具、容器沙箱、审批和流量取证保持上游原样。

因为订阅令牌只能通过原版 Claude Code 二进制使用，而 ARTEX 是 Go 写的，这里挂了一个 Node.js sidecar 去跑 [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) 和 CLI：

![部署视图](docs/diagrams/bridge-deployment.svg)

Claude Code 自带的内置工具被全部禁用，只通过进程内 MCP 暴露 ARTEX 的工具，命令照旧在 ARTEX 沙箱里跑。Go 侧按消息哈希做增量续接来保留 Prompt Cache；任一额度窗口用到 90%、耗尽或触发付费超额时，任务在当前轮次结束后自动挂起并冻结超时计时，等窗口重置后自行恢复，不会切到其它付费 API 配置。仪表盘可查看各窗口余量。

完整机制与边界条件（拒答回退、会话重建、凭据隔离等）见 [docs/claude-oauth.md](docs/claude-oauth.md) 和 [docs/claude-oauth-design.zh.md](docs/claude-oauth-design.zh.md)。

> 使用前请自行阅读 Anthropic [法律与合规条款](https://code.claude.com/docs/en/legal-and-compliance)及所属订阅协议；有顾虑可在面板中改配常规 API Key。

## 快速开始

需要 Docker（含 Compose v2、Buildx），并在任意有浏览器的机器上装好 Claude Code CLI 用于生成令牌。

```bash
git clone https://github.com/cos7/ARTEX-claude-bughunter.git
cd ARTEX-claude-bughunter
cp .env.example .env
# 编辑 .env，填入 POSTGRES_PASSWORD 和 ARTEX_RUNNER_TOKEN（可用 openssl rand -hex 32 生成）

docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

如果在 Windows 或 macOS 的 Docker Desktop 上跑，启动和后续 compose 命令需要叠加 `docker-compose.desktop.yml`（否则数据目录权限通不过启动自检）：

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```


启动后：

1. `docker compose logs artex | grep -i "setup token"` 查看初始化口令，打开 `http://localhost:8787` 设好密码。
2. 在有浏览器的机器上运行 `claude setup-token`，复制 `sk-ant-oat01-...` 令牌。
3. 进入 **LLM → Model profiles → Create**，Format 选 **Claude OAuth**，填入令牌，点 **Test connection** 测试后在卡片上点 **Set as active**。

默认模型是 `opus`（`high` effort），多 worker 并发时额度掉得快，可以用同一令牌再建一个 `sonnet` 配置绑给 worker。源码编译运行需先在 `sidecar/claude-bridge` 下执行 `npm ci && npm run build`（Node 22+），其余见 [INSTALL.md](INSTALL.md)。

## 代码位置

桥接相关代码集中在 `agent/claude_bridge*.go`、`sidecar/claude-bridge/`（协议见 [PROTOCOL.md](sidecar/claude-bridge/PROTOCOL.md)）、`server/task_llm_wait.go`、`server/claude_usage.go`，分支专属迁移放在独立的 `db/migrations_fork/` 下以避免合并上游时撞号。ARTEX 本身的用法见上游文档（[架构](docs/ARCHITECTURE.md)、[沙箱](docs/SANDBOX.md)、[运维](docs/OPS.md)）。

## 许可证

AGPL-3.0（[LICENSE](LICENSE)）。仅限对自有或已获明确授权的目标做测试。
