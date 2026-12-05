---
name: gsc-sast
description: 在目标暴露源代码、Git 仓库、依赖清单或编译产物时，调用 GSC MCP 做 SAST/SCA/密钥扫描，产出可验证的代码级发现（含 PoC 复核）。
---

# GSC SAST（代码静态扫描）

面向**已部署 GSC 实例**的用户。通过 MCP 连接 [GSC（Git Security Checker）](https://github.com/poliakarmai/gsc-core)，让 ARTEX 代理在渗透过程中对发现的**代码资产**做静态安全扫描，弥补 ARTEX 只看外部面（recon / DAST）而看不到代码内部的问题。

`GSC_ALLOWED_ROOTS` 限定可扫描的路径，`scan_repo` 只接受其下目录；未设置时按 GSC 默认策略处理，生产环境应显式配置。

## 0. 依赖与前置条件

两个环境依赖缺失时，工具"能返回结果但结论不可信"：

- **fastmcp**：MCP 服务是 FastMCP 应用，需要装有 `fastmcp>=3.4.7` 的解释器。缺包时进程静默退出，客户端只看到 `server closed the pipe`，没有任何错误原因。确认：
  ```bash
  python3 -c 'import fastmcp; print(fastmcp.__version__)'
  ```
- **沙箱镜像**：`verify_finding` 在容器里执行 PoC，默认镜像 `gsc-sandbox:latest`（可用 `GSC_SANDBOX_IMAGE` 覆盖）。只用 docker/podman/bwrap 不够——缺镜像时 docker run 失败，代码降级到宿主机执行并被 fail-closed 拒绝，返回 `verify_status: "unavailable"`、`isolation: "refused"`：
  ```bash
  docker image inspect gsc-sandbox:latest >/dev/null 2>&1 || {
    docker pull ghcr.io/poliakarmai/gsc-sandbox:latest
    docker tag ghcr.io/poliakarmai/gsc-sandbox:latest gsc-sandbox:latest
  }
  ```

`unavailable` 表示 PoC **没有执行**，不能读成"没有漏洞"；只有 `verified` / `not_reproducible` 才是对代码的判断。不要用 `GSC_ALLOW_HOST_POC=1` 绕过——那是在宿主机上无隔离执行 PoC。

## 1. 准备工作

### 1.1 部署 GSC MCP

GSC 的 MCP 服务为 Streamable HTTP（SSE 应答），默认端点 `/mcp`，例如 `http://<gsc-host>:8002/mcp`。启动方式：

```bash
# 在 GSC 仓库根目录执行
GSC_MCP_TOKEN=<随机令牌> GSC_ALLOWED_ROOTS=/data python3 gsc_cloud/gsc_mcp_server.py \
  --transport http --host 0.0.0.0 --port 8002
```

### 1.2 配置 ARTEX MCP

ARTEX → 系统设置 → MCP → 添加服务器：

```json
{
  "url": "http://<gsc-host>:8002/mcp",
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
