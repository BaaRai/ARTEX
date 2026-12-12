---
name: clue-pipeline
description: 把任意漏洞线索(CVE 编号/产品名/推文文本/泄露描述)推成自动化安全评估任务的流水线——intel(:4000 qwen4-sec 归一化情报) → fingerprint(FOFA 查询 fq lint + 双 nuclei 模板: 宽指纹 + 版本区间 DSL) → census(frs export 采集) → verify(nuclei 无害验证) → campaign(ARTEX 任务清单/`--fire` 真实下发) → collect-credentials(凭据离线归类) / lateral-movement(只读 banner grab 侦察计划)，纯 python3 标准库、只读探测、不投递利用载荷。**自动触发：用户提到「线索转任务」「clue to campaign」「情报→测绘→验证→ARTEX」「流水线跑一下 CVE」或直接给出 CVE/产品线索并要求批量测绘验证时加载本 skill。**
---

# SKILL: clue-pipeline — 任意线索 → 自动化评估流水线

供 AI Agent 调用。单文件 CLI：`tools/clue-pipeline/pipeline.py`（python3 stdlib-only）。
定位是**只读评估编排器**：把情报归一化、资产测绘、无害验证、任务下发、凭据归类与横向侦察计划串起来，
但绝不发送利用载荷：`verify` 只发只读 GET；`campaign` 默认只出清单（`--fire` 才下发）；
`collect-credentials` 只做离线归类（默认脱敏）；`lateral-movement --fire` 只做被动 banner grab
（不发送任何字节、不认证）。

---

## 触发语

| 用户说 | AI 动作 |
| --- | --- |
| 「这条线索能做什么」/ 给一段推文或泄露描述 | `pipeline.py intel "<线索>"` → 读 `out/intel/intel.json` |
| 「这个洞影响哪些资产」 | `intel` → `fingerprint` → `census --size N` |
| 「出 FOFA 语句 / 出 nuclei 模板」 | `pipeline.py fingerprint`（`fq lint` + `nuclei -validate` 双校验） |
| 「先别真跑，看看命令」 | 任意段加 `--dry-run` |
| 「跑起来验证一下」 | `pipeline.py verify --limit N`（只跑 info/low 无害模板） |
| 「交给 ARTEX」 | `pipeline.py campaign --limit N`（默认只出清单）；确认授权后 `campaign --limit N --fire` |
| 「凭据收集」 | `collect-credentials --findings <json> --evidence-dir <dir>`（默认脱敏；`--include-plaintext` 才写明文 0600） |
| 「横向移动」 | `lateral-movement --targets <file>` 出计划；授权后 `lateral-movement --fire --allow <范围>` |

---

## 一屏速查

```bash
cd /Users/will/Workspaces/artex          # ARTEX 仓库根（worktree 亦可）

python3 tools/clue-pipeline/pipeline.py --help

# 五段 + 后渗透规划
python3 tools/clue-pipeline/pipeline.py intel "CVE-2026-97229 GitLab Onigmo RCE"
python3 tools/clue-pipeline/pipeline.py fingerprint [--affected "3.5.0-3.5.11"]
python3 tools/clue-pipeline/pipeline.py census --size 10 [--dry-run]
python3 tools/clue-pipeline/pipeline.py verify --limit 10 [--dry-run]
python3 tools/clue-pipeline/pipeline.py campaign --limit 5            # 默认 dry-run
python3 tools/clue-pipeline/pipeline.py campaign --limit 5 --fire     # 真实下发
python3 tools/clue-pipeline/pipeline.py collect-credentials --evidence-dir ./evidence
python3 tools/clue-pipeline/pipeline.py lateral-movement --targets out/census/targets.json
python3 tools/clue-pipeline/pipeline.py lateral-movement --targets <f> --fire --allow <范围>
```

产物：`tools/clue-pipeline/out/{intel,fingerprint,census,verify,campaign,nuclei}/`
详细参数与数据结构见同目录 `README.md`。

---

## 机制

```
clue
 └─ intel        : POST :4000/v1/chat/completions (model=qwen4-sec)
                   → JSON only prompt + 一次自动修复重试
                   → intel.json {product, affected_versions, fingerprint_hints,
                                 exploit_prereq, references}
 └─ fingerprint  : 确定性查询构造(app/title/body/组合 + 指纹线索抽词)
                   → 逐条 subprocess `fq lint '<q>'`（rc + ✗ 判失败）
                   → 双模板(只读 GET / severity info / internal 版本提取器):
                       -fingerprint=宽指纹(无 DSL, 无版本号也命中)
                       -affected   =窄版本(指纹 + compare_versions DSL)
                   → 区间: "3.5.0-3.5.11" / ">=3.4,<3.4.14" / "=3.4.14" / "3.4.x"
                     → compare_versions(version, '>= 3.5.0', '<= 3.5.11')（解析失败 fail-closed 只生成宽指纹）
                   → clue 强制单行(one_line)，防多行注入/非法 YAML
                   → `nuclei -t <file> -validate` 语法校验
 └─ census       : subprocess `frs export --query '<q>' --size N --format json --raw`
                   → cwd=out/census/work（frs 的 runs/ 不污染仓库）
                   → 按 signature 去重 → targets.json
 └─ verify       : 结构化白名单审计(严格 YAML 子集解析：block/flow 展开、引号键规范化、
                   双引号 \uXXXX/\xXX 等转义完整解码、多文档/anchor/重复键/未知转义 fail-closed)
                   → 逐请求要求显式 GET + info/low + 安全 matcher；headers 走正向白名单
                   (仅 User-Agent/Accept/Content-Type 等无害头)
                   → headless/network/file/flow/workflow/raw/body/payloads 一律跳过
                   → 目录 rglob 递归 + 单文件同口径
                   → 通过者复制到 out/verify/approved-templates（staging 物理隔离）
                   → `nuclei -l targets.txt -t approved-templates ... -ni -etags dos,fuzz,...`
                   → 汇总 affected.json（host + matches + extracted 版本 + audit.blocked）
 └─ campaign     : affected.json → ARTEX 任务清单(artex_tasks.json)；默认 dry-run
                   → --fire 真实下发：artex.env 凭据 → POST /api/auth/login → GET /api/health
                                      → POST /api/tasks → POST /api/tasks/{id}/scope
                                        （逐条 {kind,value,reason}，每条校验返回码；失败 rc=1）
 └─ collect-credentials : findings/本地证据 → 按类型归类(ssh_private_key/password/jwt/api_key/db_url)
                   → 只存 masked + sha256 + context（context 只取同一行并结构化再脱敏；
                     db_url 遮 userinfo + 查询串整体折叠；明文仅 --include-plaintext 且创建即 0600）
 └─ lateral-movement : 凭据 × 目标 → 计划(端口探测 + banner grab 清单 + 审批红线)
                   → --fire：仅 --allow 命中主机；先解析域名，解析到保留/链路本地段也拒绝；
                     按解析出的 IP 被动 banner grab（不发送字节/不认证）
```

---

## 红线（必须遵守）

1. `verify` 走结构化白名单且无绕过开关：严格 YAML 子集解析后，只有**每个请求都显式 GET**、
   `info|low`、安全 matcher、headers 仅使用正向白名单、且不含 raw/body/payloads/attack/
   headless/network/file/flow/workflow 等键的模板会复制到 `out/verify/approved-templates/`
   并交给 nuclei；其余跳过并记录在
   `affected.json.template_audit.blocked`，nuclei 永远不会加载它们。没有任何模板通过时直接 rc=1。
   解析不了的写法（多文档/anchor/alias/merge/tag/重复键/未加引号的模板表达式）一律 fail-closed。
2. 不向第三方投递任何利用载荷；本流水线只发只读 `GET`（模板审计强制 method: GET）。
3. 不在代码/文档里写密钥；只读 `~/.config/credentials/`（`artex.env`、`fofa_token`）。
4. `census` 的 `--size` 是 FOFA 额度闸门，批量任务先用 `--dry-run` 估命令与目标量。
5. 不改仓库既有文件（`server/`、`agent/`、`web/` 等）；只动 `tools/clue-pipeline/`。
6. `/Users/will/sec-lab` 只读；只通过 `fq`/`frs`/`:4000` 网关使用其能力。
7. 坏输入/全量失败必须非零退出：`census` 全失败、`verify` 无白名单模板或 nuclei 非 0、
   `campaign --fire` health 非 2xx 或任务下发失败、`collect-credentials` 无输入或 ARTEX 拉取失败、
   `lateral-movement --fire` 无 `--allow` 或目标全未授权，都返回 1，并写 `ok:false`。
8. `campaign` 默认 dry-run，真实下发必须显式 `--fire`；`lateral-movement` 同理，
   且 `--fire` 必须带 `--allow`（精确 host / `*.domain` / CIDR）。

---

## 典型问答

**Q: 给我一条 CVE，怎么最快拿到可评估目标？**
`intel "<CVE> <产品> <一句话>"` → `fingerprint` → `census --size 20 --dry-run` 确认查询 →
`census --size 20` → `verify --limit 20` → `campaign --dry-run`。

**Q: intel 输出字段缺了怎么办？**
`intel.json._meta.missing_fields` 会列出空字段；换更具体的线索描述重跑，或 `--offline` 复用后手工补 `out/intel/intel.json`。

**Q: FOFA 查询想自己写？**
`census --query '(app="GitLab" || title="GitLab")' --size 10`；也可先 `fq lint '<q>'` 自查。

**Q: 复核/回归怎么跑？**
`python3 -m unittest discover -s tools/clue-pipeline/tests -v`（106 个 stdlib unittest，覆盖原始三类绕过、flow/引号键/YAML 转义头/headless/network/file/多文档/锚点、多行 YAML、坏输入、退出码、真实 nuclei 的“staging 只发 GET”集成测试，以及 mock ARTEX 登录+下发序列与 scope 真实契约（{kind,value,reason}+400→rc=1）、findings `task=`/裸数组/items/0 条告警、db_url 打码三种边界、双模板“有指纹无版本号”回归、横向 DNS 保留地址拦截与只读 banner grab、明文创建即 0600、终审 S-B1/S-B2 脱敏复测（相邻长 URL context、同行双 URL、多行 PEM、userinfo+?password= 并存、jdbc ?user=/password=）。

**Q: nuclei 模板想加固？**
`affected_versions` 里的区间自动编译进 `-affected` 窄版本模板（`compare_versions(version, …)`），
宽 `-fingerprint` 模板保持无 DSL，所以"有指纹无版本号"的目标仍然命中；
解析不了的写法 fail-closed 只生成宽指纹模板，并在 `fingerprint.json.nuclei.version_dsl.rejected_specs` 记录。
`verify` 里 `-affected` 命中才标记 `version_checked: true`。

版本提取器只认 `x.y.z`：`Cacti 1.2` 这类两段式版本号提取不到，此时宽指纹模板照常命中、
`-affected` 不命中、`version_checked=false`（即"不做版本确认"，不会误判为已确认受影响）。
需要更宽规则时改模板 `extractors.regex` 并重新验证。

**Q: 想真正下发 ARTEX 任务？**
确认授权后，配好 `~/.config/credentials/artex.env`（或 `ARTEX_CREDENTIALS_FILE`），跑
`campaign --limit N --fire`，结果在 `out/campaign/submitted.json`（任务 ID、逐条 scope 的
`{kind,value,reason}` 与返回码、`scope_failed`）。缺凭据 / 登录失败 / 任一 scope 非 2xx
都只输出单行错误并 rc=1，不会 traceback，也不会打印凭据值。
