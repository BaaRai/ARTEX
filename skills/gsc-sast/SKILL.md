---
name: gsc-sast
description: 在目标暴露源代码、Git 仓库、依赖清单或编译产物时，调用 GSC MCP 做 SAST/SCA/密钥扫描，产出可验证的代码级发现（含 PoC 复核）。
---

# GSC SAST（代码静态扫描）

面向**已部署 GSC 实例**的用户。通过 MCP 连接 [GSC（Git Security Checker）](https://github.com/poliakarmai/gsc)，让 ARTEX 代理在渗透过程中对发现的**代码资产**做静态安全扫描，弥补 ARTEX 只看外部面（recon / DAST）而看不到代码内部的问题。

`GSC_ALLOWED_ROOTS` 限定可扫描的路径，`scan_repo` 只接受其下目录；未设置时按 GSC 默认策略处理，生产环境应显式配置。

## 0. 依赖与前置条件

GSC 以公开 Docker 镜像发布（引擎 + MCP 服务 + PoC 沙箱一体），推荐用镜像部署，不依赖源码或额外沙箱镜像：

- **镜像**：`ghcr.io/poliakarmai/gsc-scanner`，**按 digest 固定版本**（不要用可变标签 `:latest`/`:v1`）：
  ```bash
  IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
  docker pull "$IMAGE"
  ```
- **状态卷**：`scan_repo` 把发现持久化到 SQLite（`/app/.hermes/state`），挂一个可写卷 `-v gsc-state:/app/.hermes/state`。
- **沙箱（bwrap）**：`verify_finding` 在镜像内的 bubblewrap 沙箱执行 PoC（mount/pid/net/user 命名空间、空环境、只读系统树）。这需要两个容器旗标：
  ```bash
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined
  ```
  缺了它们内核拒绝 user namespace，`verify_finding` 返回 `status: "unavailable"`——意思是「PoC 没有执行」，不能读成「没有漏洞」。

`unavailable` 表示 PoC **没有执行**，只有 `verified` / `not_reproducible` 才是对代码的判断。不要用 `GSC_ALLOW_HOST_POC=1` 绕过——那是在宿主机上无隔离执行 PoC。不要挂载 `docker.sock`：等于把宿主 daemon（root 等价）交给 PoC，不是隔离。

## 1. 准备工作

### 1.1 部署 GSC MCP

GSC 的 MCP 服务为 Streamable HTTP（SSE 应答），默认端点 `/mcp`。本机（ARTEX 与 GSC 同机）启动，**只绑回环地址**，令牌走明文 HTTP 时绝不能暴露到网络：

```bash
IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
docker run --rm \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  -p 127.0.0.1:8001:8001 \
  -v /data/targets:/data:ro \
  -v gsc-state:/app/.hermes/state \
  -e GSC_MCP_TOKEN=<随机令牌> \
  -e GSC_ALLOWED_ROOTS=/data \
  "$IMAGE" mcp --transport http --host 127.0.0.1 --port 8001
```

GSC 与 ARTEX 不在同一台机器时，不要直接 `--host 0.0.0.0` 明文暴露带 token 的 HTTP——改用 TLS 终结或反代（如 nginx/caddy 做 HTTPS 反代后再绑回环），或走 SSH 隧道把远端端口引到本机回环。

### 1.2 配置 ARTEX MCP

ARTEX → 系统设置 → MCP → 添加服务器：

```json
{
  "url": "http://127.0.0.1:8001/mcp",
  "headers": {
    "Authorization": "Bearer <GSC_MCP_TOKEN>"
  }
}
```

配置后重载，确认工具列表出现 `scan_repo`、`verify_finding` 等。

---

## 2. 工具一览

| 工具 | 用途 |
| --- | --- |
| `scan_repo` | 对本地仓库路径做 GSC 扫描，返回按严重度汇总 + top 发现 |
| `scan_diff` | 只扫相对 git base 变更的文件（PR review 场景） |
| `list_findings` | 从 GSC 数据库快读最近发现（不重新扫描） |
| `verify_finding` | 在沙箱重跑某发现的 PoC，报告是否仍可利用 |
| `get_finding` | 取单条发现的完整详情（规则、位置、修复建议、置信度） |
| `list_detectors` | 列出扫描引擎可用的检测器（规则 ID + 语言） |

所有工具都不修改目标代码，也不自动修复或提 PR：发现仅供人工确认。`verify_fix` 只重扫并写证据，`get_poc` 只读取已生成的 PoC。此外还提供 `verify_findings`（批量复核）、`verify_fix`、`get_poc`、`doctor`（自检：沙箱、卷、roots 为何降级）。

---

## 3. 常用工作流

### 3.1 发现源码 / 仓库 → 静态扫描

当 recon 阶段发现目标暴露的源码（`.git` 泄露、公开 Git 仓库、源码压缩包、前端 bundle 内的 `.map`、依赖清单 `package.json`/`requirements.txt` 等）：

1. 将源码落到本地目录（须在 `GSC_ALLOWED_ROOTS` 允许的路径内）
2. `scan_repo(repo_path=<路径>)` 扫描
3. 读 `top` 里 CRITICAL/HIGH 的 `rule_id` / `file` / `line`

### 3.2 用发现的密钥 / 凭据做下一步

GSC 发现硬编码密钥、数据库连接串、JWT、云厂商 key、内部地址等时，把它们当作**后续攻击面线索**（认证绕过、越权、SSRF 打内网），而不是直接判定为漏洞——先 `verify_finding` 复核。

### 3.3 复核发现是否可利用

`verify_finding(repo_path=<路径>, finding_key=<key>)` 在沙箱执行 PoC，返回 `verified` / `not_reproducible`。只有 `verified` 的发现才进入报告，避免把静态规则命中当作已验证漏洞。

---

## 4. 边界与注意

- **只读**：GSC MCP 不写目标、不自动修复，发现只供人工确认。
- **授权**：仅对已授权目标使用，遵守项目 scope 与 rate limit。
- **路径**：`scan_repo` 只接受 `GSC_ALLOWED_ROOTS` 内的路径，否则拒绝。
- **语义**：GSC 是**静态**扫描（源码级），与 ARTEX 的动态面（recon/DAST/流量）互补——发现用于交叉验证，不替代动态确认。
