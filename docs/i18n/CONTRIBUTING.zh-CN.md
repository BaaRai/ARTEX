# 贡献指南

[English](../../CONTRIBUTING.md) · [Deutsch](CONTRIBUTING.de.md) · [日本語](CONTRIBUTING.ja.md) · [Русский](CONTRIBUTING.ru.md) · [简体中文](CONTRIBUTING.zh-CN.md)

## 第一次参与贡献

- **分享反馈**。先在[尚未关闭的 Issue](https://github.com/BaaRai/ARTEX/issues) 中搜索类似的问题或建议。如有相关讨论，请在那里补充新信息。如果是新想法，请说明你想完成什么，以及怎样改进能让这个过程更轻松。
- **报告问题**。简要说明复现步骤和运行环境。如果是界面问题，可以附上脱敏后的截图和浏览器版本。发布前请移除凭据、私有网址和敏感任务数据。
- **报告安全漏洞**。请勿公开提交 Issue。请按[安全策略](SECURITY.zh-CN.md)中的说明私下报告。
- **提交小改动**。可以从修正文档或改进一处界面入手。先看看[现有的拉取请求](https://github.com/BaaRai/ARTEX/pulls)是否已有类似改动。在拉取请求（PR）中引用相关 Issue，方便读者查阅讨论。

## 拉取请求

- **每位贡献者最多同时保留 7 个未关闭的 PR**。仓库通过 GitHub 的 PR 创建限制执行这条规则，草稿也计入上限。达到上限后，需先关闭或合并一个 PR，才能新建。维护者逐个手动审查改动，一次提交太多会延长所有人的等待时间。如果还有其他改动，请先在一个 Issue 中列出，等当前的 PR 审查完毕后再提交。
- **每个 PR 只处理一项改动**。如果改动包含相互独立的部分，请拆成几个 PR，并在各自的说明中写清依赖关系。
- **让审查者能看清改动**。以改动是否完整、连贯来划分 PR，无须追求固定的行数。本地化文件、文档、生成的代码或测试样例等批量改动可以放在一个 PR 中，请通过键名一致性检查、结构校验或测试来验证，并说明验证方法。如果 PR 太大，难以可靠地审查或审计，维护者会加上 `feature` 标签，暂缓处理，并请你按子系统拆分。一个功能可以分成多个 PR 逐一审查。
- **涉及安全、并发或数据库的改动要小**。维护者会逐行审查，合并前还会执行自动审计。请尽早拆分，单独提交风险较高的部分。
- **每个 PR 都会获得初次回复**。暂缓处理的 PR 会保持开启。请按要求拆分后再次请求审查。关闭重复或已被取代的 PR 时，维护者会说明原因，并给出替代它的 PR 编号。
- **改动重叠时，先提交者优先**。多个 PR 处理同一个问题或修复时，优先审查最早提交的 PR。请在该 PR 下给出审查意见，留时间让作者修改。只有在原 PR 已被放弃或无法修复时，才合并后续的重复 PR，或由维护者另开 PR 替代。关闭原 PR 时请说明替代关系，并注明原作者的贡献。
- **写清改动内容**。说明要解决的问题、行为变化和测试情况。没有描述的 PR 会被要求补充说明。
- **保持勾选“Allow edits by maintainers”**。从个人 fork 提交 PR 时，请允许维护者直接在你的分支上处理小冲突或做细微调整，减少来回沟通。
- **请勿修改 `CHANGELOG.md`**。维护者会在发布时更新变更日志。由于 `main` 分支更新频繁，这样可以避免不必要的合并冲突。
- **保持模型服务商支持的通用性**。所有兼容 OpenAI 或 Anthropic 的端点都可通过模型配置接入。为方便用户，可以添加中立的预设（名称和基础 URL）或文档示例。请勿添加厂商标志、推广码、硬编码的厂商端点或厂商专用环境变量。引入新的通信格式时，需要提交数据库结构迁移、模型配置保存和加载测试，并实际测试连接。

## 检查 Web 应用

使用 Node 22，在仓库根目录运行 `bash scripts/verify.sh --web-only --keep-going`。脚本会检查 TypeScript 类型并运行 Web 测试。失败摘要会列出重新执行各个失败步骤的命令。去掉 `--keep-going` 后，任一步骤或测试前的校验失败时，脚本就会停止。

CI 和 `scripts/verify.sh` 都使用 `web/scripts/run-tests.mjs`，它会自动识别 `web/package.json` 中所有 `test:*` 脚本。若只想并行运行 Web 测试，请在 `web/` 下运行 `node scripts/run-tests.mjs`。要单独重跑某个测试套件，可在同一目录下运行对应的命令，例如 `npm run test:i18n`。

加上 `--full` 可同时运行 Biome 和静态构建。Biome 需要工作区文件使用 LF 换行符，静态构建需要 POSIX shell。要复现 CI 的全新安装环境，先运行 `(cd web && npm ci)`。除非锁文件更新，否则检查脚本会复用已有的 `web/node_modules`。

如果主机内存不足 4 GiB，请在 `web/` 下运行 `NEXT_BUILD_CPUS=1 npm run build:static`，限制并行构建进程数。

在仓库根目录运行 `bash scripts/test-verify.sh` 即可检查本地验证脚本与 CI 使用的命令是否一致。该命令不会安装依赖，也不会运行 Web 测试。

## 检查 Go 依赖

主 CI 作业和发布构建使用 `go.mod` 中指定的 Go 版本。构建前，CI 和 `scripts/verify.sh --go-only` 会运行 `go mod tidy -diff` 检查模块文件是否需要更新，再运行 `go mod verify` 检查已下载的模块缓存是否被修改。如果第一项检查显示差异，请使用项目指定的 Go 版本运行 `go mod tidy`，同时审查 `go.mod` 和 `go.sum` 的变更。如果在已有的 Windows 工作区中看到 `go.sum` 每一行都发生了变化，请改用 LF 换行符保存后重新检查。

在 Git Bash 或 WSL 中，如果 `PATH` 中找不到 `go`，`scripts/verify.sh` 会尝试使用 `go.exe`。找不到 `gofmt` 时会尝试使用 `gofmt.exe`。要手动指定工具，请将 `GO_CMD` 或 `GOFMT_CMD` 设为不带参数的可执行文件名或路径。以下命令显式使用 Windows 工具。

```bash
GO_CMD=go.exe GOFMT_CMD=gofmt.exe bash scripts/verify.sh --go-only
```

## 更新 Docker 镜像摘要

Dockerfile 和 `docker-compose.yml` 中的 PostgreSQL 服务都使用可读标签加摘要来固定镜像版本。请定期检查上游的安全更新。更新时，运行 `docker buildx imagetools inspect <image>:<tag>`，取最顶层的索引摘要。提交前确认索引同时包含 `linux/amd64` 和 `linux/arm64`，并在 PR 中记录新旧摘要，方便审查者核对。

## Issue

- 每个 Issue 只报告一个问题。请列出版本或提交、执行过的操作以及预期结果。

## 安全

- 如果发现 ARTEX 自身存在安全漏洞，请勿公开提交 Issue。请按[私下报告漏洞的流程](SECURITY.zh-CN.md#报告漏洞)处理。
