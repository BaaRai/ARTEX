# clue-pipeline — 任意线索 → 自动化安全评估流水线

一个 `python3` **标准库单文件** CLI，把「一句话线索」推成「可执行的安全评估任务」：

```
any clue ──► intel ──► fingerprint ──► census ──► verify ──► campaign
             (LLM)      (FOFA + nuclei)  (FOFA 采集) (无害验证)  (ARTEX 任务)
```

- 线索可以是 CVE 编号、产品名、推文文本、泄露描述，任何形态都行。
- `intel` 真实调用本地 sec-lab 网关 `http://127.0.0.1:4000/v1/chat/completions`（`model=qwen4-sec`，OpenAI 兼容）。
- 指纹/采集/验证全部走**本机既有工具**：`fq lint`、`frs export`、`nuclei`。
- 所有产物落 `tools/clue-pipeline/out/`，每段可单独重跑。

> 安全定位：这是**只读评估流水线**，不是武器化投递器。
> `verify` 只跑 `info`/`low` 且无 `dos`/`fuzz`/`brute-force` 标签的模板；
> `campaign` 默认只生成清单，`--fire` 才真实下发；
> `collect-credentials` 只做离线归类（默认脱敏落盘）；
> `lateral-movement` 默认只产计划，`--fire` 也只在 `--allow` 显式授权的目标上做
> **被动 banner grab**（不发送任何字节、不认证、不投递载荷）；任何写操作/凭据测试都要人工审批。

---

## 1. 快速开始

```bash
cd /Users/will/Workspaces/artex          # 或任意 ARTEX worktree
python3 tools/clue-pipeline/pipeline.py --help

# ① 情报：真实调用 :4000 网关
python3 tools/clue-pipeline/pipeline.py intel "CVE-2026-97229 GitLab Onigmo RCE"

# ② 指纹：生成 FOFA 查询（fq lint 校验）+ nuclei 模板骨架（nuclei -validate 校验）
python3 tools/clue-pipeline/pipeline.py fingerprint

# ③ 普查：frs export 调 FOFA（--size 限量；--dry-run 只打印命令）
python3 tools/clue-pipeline/pipeline.py census --size 10            # 真实采集
python3 tools/clue-pipeline/pipeline.py census --size 10 --dry-run  # 只看命令

# ④ 验证：nuclei 无害模板扫描（--dry-run 只规划）
python3 tools/clue-pipeline/pipeline.py verify --limit 10
python3 tools/clue-pipeline/pipeline.py verify --limit 10 --dry-run

# ⑤ 出击：默认只生成 ARTEX 任务清单（不碰 API）
python3 tools/clue-pipeline/pipeline.py campaign --limit 3
# 真实下发（需要 ~/.config/credentials/artex.env 或 ARTEX_CREDENTIALS_FILE）
python3 tools/clue-pipeline/pipeline.py campaign --limit 3 --fire

# ⑥ 凭据收割：ARTEX findings / 本地证据 → 结构化（脱敏）凭据清单
python3 tools/clue-pipeline/pipeline.py collect-credentials \
  --findings out/artex_findings.json --evidence-dir ./evidence
python3 tools/clue-pipeline/pipeline.py collect-credentials --task-id <id>          # 从 ARTEX 拉 findings

# ⑦ 横向侦察计划（默认 dry-run）；--fire 必须显式 --allow 授权目标
python3 tools/clue-pipeline/pipeline.py lateral-movement --targets out/census/targets.json
python3 tools/clue-pipeline/pipeline.py lateral-movement \
  --targets out/census/targets.json --fire --allow '203.0.113.0/24' --allow '*.example.com'

# 回归测试（stdlib unittest，覆盖模板白名单变体/YAML/坏输入/退出码/GET-only 集成/mock ARTEX 下发/凭据收割/横向计划/版本 DSL）
python3 -m unittest discover -s tools/clue-pipeline/tests -v   # 106 项
```

`out/` 内容默认不进 git（见 `tools/clue-pipeline/.gitignore`），避免把第三方资产清单/扫描证据提交进仓库。

---

## 2. 目录与产物

```
tools/clue-pipeline/
├── pipeline.py                     # 唯一 CLI（python3 stdlib-only）
├── README.md
├── SKILL.md                        # agent 可加载的技能说明
├── .gitignore                      # 忽略 out/ 与 __pycache__
├── tests/test_pipeline.py          # stdlib unittest 回归（白名单变体/YAML/坏输入/退出码/GET-only 集成）
└── out/
    ├── intel/
    │   ├── prompt.txt              # 实际发送的 prompt（可复现）
    │   ├── response.json           # 网关原始输出摘要（content/reasoning/usage）
    │   └── intel.json              # 结构化情报（下游唯一输入）
    ├── fingerprint/
    │   └── fingerprint.json        # FOFA 候选/选中查询 + fq lint 结果 + 模板信息
    ├── nuclei/
    │   ├── clue-<product>-<cve>-fingerprint.yaml   # 宽指纹（无 DSL）
    │   └── clue-<product>-<cve>-affected.yaml      # 窄版本（compare_versions DSL）
    ├── census/
    │   ├── targets.json            # 去重目标清单（含 query_records 溯源）
    │   └── work/fofa-*.json        # frs export 原始产物 + frs 自己的 runs/ 审计
    ├── verify/
    │   ├── targets.txt             # 实际投喂 nuclei 的目标
    │   ├── approved-templates/     # 白名单审计通过后复制的模板（nuclei 只读这里）
    │   ├── results.jsonl           # nuclei 原始 JSONL
    │   └── affected.json           # 汇总命中（host + matches + 版本提取 + 审计结果）
    └── campaign/
        ├── artex_tasks.json        # 可直接喂 ARTEX 的任务清单
        ├── submitted.json          # --fire 真实下发结果（任务 ID / HTTP 状态）
        ├── creds/
        │   ├── credentials.json    # 脱敏凭据清单（masked + sha256 指纹）
        │   └── credentials.plaintext.json  # 仅 --include-plaintext，chmod 600
        └── lateral/
            └── lateral_plan.json   # 侦察计划 + --fire 的 banner grab 结果
```

### 数据结构

`intel.json`

```json
{
  "clue": "CVE-2026-97229 GitLab Onigmo RCE",
  "product": "GitLab Community Edition / Enterprise Edition (GitLab B.V.)",
  "affected_versions": [">=19.2.0, <19.2.8", ">=19.3.0, <19.3.5", ">=19.4.0, <19.4.2"],
  "fingerprint_hints": ["HTTP 响应头 Server: gitlab ...", "登录页 /users/sign_in 标题含 \"GitLab\""],
  "exploit_prereq": ["目标网络可达 GitLab Web/API 端口(80/443)", "..."],
  "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-97229"],
  "_meta": {"missing_fields": [], "schema_version": 1},
  "gateway": "http://127.0.0.1:4000", "model_requested": "qwen4-sec",
  "model_reported": "sergiogmn/Qwen4-35B-A3B-Cyber-GGUF", "usage": {"...": "..."}
}
```

`fingerprint.json` 关键字段

```json
{
  "fofa": {
    "query_tool": "fq", "lint_performed": true,
    "candidates": [{"kind": "app", "query": "app=\"GitLab\"", "lint": {"ok": true, "rc": 0}}],
    "selected": ["app=\"GitLab\"", "(app=\"GitLab\" || title=\"GitLab\")"]
  },
  "nuclei": {
    "template_id": "clue-gitlab-cve-2026-97229-fingerprint",
    "template_path": ".../out/nuclei/clue-gitlab-cve-2026-97229-fingerprint.yaml",
    "severity": "info", "safe_get_only": true,
    "validation": {"validated": true, "rc": 0}
  }
}
```

`census/targets.json`

```json
{
  "clue": "CVE-2026-97229 GitLab Onigmo RCE",
  "product": "GitLab CE/EE ...",
  "size_limit_per_query": 10,
  "query_records": [{"query": "app=\"GitLab\"", "rc": 0, "count": 3}],
  "total": 3,
  "targets": [
    {"url": "https://157.180.21.163", "host": "157.180.21.163:443", "ip": "157.180.21.163",
     "port": "443", "protocol": "https", "title": "登录 · GitLab", "country": "芬兰",
     "server": "nginx", "signature": "157.180.21.163:443:157.180.21.163",
     "source_query": "app=\"GitLab\""}
  ]
}
```

`verify/affected.json`

```json
{
  "template_dir": ".../out/nuclei", "command": "nuclei -l ... -t ... -j -o ...",
  "scanned": 3, "matched": 1,
  "verdict_note": "宽指纹模板('-fingerprint')命中只说明产品指纹吻合;窄版本模板('-affected')带 compare_versions DSL,它的命中和 version_checked=true 才代表版本落在受影响区间。本段从不发送利用载荷。",
  "targets": [{"host": "1.2.3.4", "url": "https://1.2.3.4",
               "matches": [{"template_id": "clue-gitlab-cve-2026-97229-fingerprint",
                            "severity": "info", "matched_at": "https://1.2.3.4/",
                            "extracted": ["19.3.4"]}]}]
}
```

`campaign/artex_tasks.json`

```json
{
  "dry_run": true, "target_count": 3, "task_count": 3,
  "tasks": [{
    "name": "clue-pipeline: 8.140.203.118:8090",
    "description": "clue-pipeline 自动生成 · clue=CVE-2026-97229 GitLab Onigmo RCE · product=GitLab CE/EE",
    "goal": "对 8.140.203.118:8090 做只读安全评估: 确认产品指纹与版本,... 不要发送利用载荷。",
    "scope": ["8.140.203.118:8090"],
    "constraints": ["只读侦察与验证,禁止投递利用载荷(dos/fuzz/brute-force 均禁用)", "..."],
    "payload": {"source": "tools/clue-pipeline", "stage": "campaign", "targets": ["http://8.140.203.118:8090"]}
  }],
  "next_stages": [
    {"name": "collect_credentials", "status": "implemented", "interface": "collect_credentials_stage", "cli": "collect-credentials"},
    {"name": "lateral_movement", "status": "implemented", "interface": "lateral_movement_stage", "cli": "lateral-movement"}
  ]
}
```

---

## 3. 五段用法与参数

### ① `intel` — 线索 → 结构化情报

```bash
python3 tools/clue-pipeline/pipeline.py intel "CVE-2026-97229 GitLab Onigmo RCE"
python3 tools/clue-pipeline/pipeline.py intel "某厂商 VPN 网关疑似泄露 8 万账号" --model qwen4-sec
python3 tools/clue-pipeline/pipeline.py intel "CVE-2026-97229 ..." --dry-run     # 只生成 prompt
python3 tools/clue-pipeline/pipeline.py intel --offline                          # 复用已有 intel.json
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `clue`（位置参数，可多词） | 必填（`--offline` 时可省略） | CVE 编号/产品名/推文文本/泄露描述 |
| `--gateway` | `$SEC_LAB_GATEWAY` 或 `http://127.0.0.1:4000` | 网关地址 |
| `--model` | `$CLUE_PIPELINE_MODEL` 或 `qwen4-sec` | 模型档位（`qwen4-sec` / `qwen4-auto` / `qwen4-fast` …） |
| `--timeout` | `300` | 单次请求超时秒 |
| `--max-tokens` | `2000` | 生成上限（太小会截断 JSON） |
| `--offline` | off | 不联网，复用 `out/intel/intel.json` |
| `--dry-run` / `--json` / `--out-dir` | — | 只落 prompt / 打印 JSON 摘要 / 改输出根目录 |

行为要点：

- 强制 `JSON only` prompt；解析失败会**自动发起一次修复请求**，仍失败则把原始响应存 `out/intel/response.json` 并报错。
- 输入 JSON 顶层必须是对象：`--offline` 读到 list/标量会干净报错（rc=1），不抛 traceback。
- 归一化五个字段：`product`、`affected_versions`、`fingerprint_hints`、`exploit_prereq`、`references`（字符串/数组/对象混输都能收敛为字符串数组）。
- `references` 不保证真实存在：模型不确定时会返回空数组，prompt 明确禁止编造 URL。

### ② `fingerprint` — intel → FOFA 查询 + nuclei 模板骨架

```bash
python3 tools/clue-pipeline/pipeline.py fingerprint
python3 tools/clue-pipeline/pipeline.py fingerprint --max-queries 3 --product "GitLab"
python3 tools/clue-pipeline/pipeline.py fingerprint --llm-queries    # 额外让网关推荐查询
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--intel` | `out/intel/intel.json` | 情报输入 |
| `--product` | 取 intel.product | 覆盖 FOFA 关键词来源 |
| `--fq` | `fq` | `fq lint` 可执行文件 |
| `--nuclei` | `nuclei` | 用于 `-validate` |
| `--max-queries` | `2` | 最终选中条数（按优先级：`app` > 组合 > `title` > `body` > 指纹线索） |
| `--templates-dir` | `out/nuclei` | 模板输出目录 |
| `--skip-lint` / `--skip-template-validate` | off | 跳过校验（不推荐） |
| `--llm-queries` | off | 追加一次网关调用推荐 FOFA 查询 |

模板里的 clue/product/hints/references 全部经 `one_line()` **强制单行**（折叠 `\n`/`\r`/制表符），
多行线索不会写出非法 YAML、也不会把 `id:`/`http:` 之类注入到模板顶层；生成后仍跑 `nuclei -validate` 兜底。

确定性查询构造（不依赖 LLM，可复现）：

1. `app="<product>"`、`(app="<product>" || title="<product>")`、`title=…`、`body=…`
2. 从 `fingerprint_hints` 抽引号字面量、URL 路径（`/users/sign_in`）、ASCII 关键词 → `body="…"`
3. 每条候选人肉 `subprocess` 跑 `fq lint`，`rc != 0` 或输出含 `✗` 判为不合法（警告保留在 `lint.warnings`）

模板骨架：只读 `GET`、`severity: info`、`metadata.verified: false`，带内部版本提取器
（`name: version` + `internal: true`）。**每份 intel 生成两个模板**（双模板方案，避免版本 DSL 把指纹命中拖成 0 命中）：

| 模板 | 文件 | 条件 | 语义 |
| --- | --- | --- | --- |
| 宽指纹 | `clue-<product>[-<cve>]-fingerprint.yaml` | `status 200` + 产品关键词（**无 DSL**） | 目标只暴露产品名、不暴露版本号时**照样命中** |
| 窄版本 | `clue-<product>[-<cve>]-affected.yaml` | 上面两条 + `compare_versions` DSL | 命中 = 指纹吻合**且**版本在受影响区间内 |

`affected_versions` 里的区间（`3.5.0-3.5.11`、`>=3.4.0,<3.4.14`、`=3.4.14`、`>=4.0`、`3.4.x`、
多段 `>=3.0,<3.2;>=3.4,<3.4.14`、`Spring Boot 3.5.0-3.5.11` 这类带产品名前缀）编译成：

```yaml
    matchers:
      - type: dsl
        dsl:
          - "compare_versions(version, '>= 3.5.0', '<= 3.5.11')"
```

- 同一区间内多个比较器 = AND（一次 `compare_versions` 调用）；`;` / `||` 分段 = OR（多条 dsl）。
- 解析不了（`^`/`~>`、反向区间、非版本文本）→ **fail-closed 不生成 affected 模板**，原因写进
  `fingerprint.json.nuclei.version_dsl.rejected_specs`；宽指纹模板仍然生成。
- 也可用 `--affected ">=3.4.0,<3.4.14"`（可重复）覆盖 intel 里的区间。
- 生成后逐个跑 `nuclei -t <file> -validate`；`fingerprint.json.nuclei.templates[]` 记录每份模板的
  `role` / `id` / `path` / `version_dsl` / `validation`，`nuclei.validation.validated` 是两者的聚合。
  回归用例 `TestDualTemplateRegression` 用本地 mock 断言：无版本号目标只有宽指纹模板命中，
  区间内版本两个都命中，区间外只命中宽指纹。
- **版本提取器的已知边界**：两个模板共用的提取器正则只匹配 `x.y.z`（每段 1–3 位，可选 `-ee`/`-ce` 后缀）。
  `Cacti 1.2` 这类**两段式版本号**、`v1.2`、日期式或只在非点分字段出现的版本**提取不到**，因此：
  宽指纹模板（`-fingerprint`）照常命中，窄版本模板（`-affected`）**不命中**，`verify` 的
  `version_checked` 保持 `false` —— 行为是"不做版本确认"，不会误判为"已确认受影响"。
  需要更宽的提取规则时改模板里的 `extractors.regex` 并在授权范围内重新验证，不要直接信宽指纹命中。

### ③ `census` — FOFA 采集（frs export）

```bash
python3 tools/clue-pipeline/pipeline.py census --size 10
python3 tools/clue-pipeline/pipeline.py census --size 10 --dry-run
python3 tools/clue-pipeline/pipeline.py census --query 'app="GitLab"' --size 5
python3 tools/clue-pipeline/pipeline.py census --from-file assets.txt        # 离线：URL/host 列表或 frs JSON
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--fingerprint` | `out/fingerprint/fingerprint.json` | 查询来源 |
| `--query`（可重复） | — | 覆盖 fingerprint 中的 FOFA 查询 |
| `--size` | `10` | 每条查询采集上限（1–100） |
| `--frs` | `frs` | `frs` 可执行文件 |
| `--max-queries` | `2` | 实际执行的查询条数（省额度） |
| `--from-file` | — | 不联网，从文件构建清单 |
| `--timeout` | `300` | 单条采集超时秒 |

实现细节：

- 实际执行 `frs export --query '<q>' --size N --format json --raw --to out/census/work/fofa-*.json`，
  **cwd 固定在 `out/census/work/`**，因此 frs 自己的 `runs/` 审计与缓存不会写进仓库其他目录。
- 归一化为 `{url, host, ip, port, protocol, title, country, server, signature}`，按 `signature` 去重。
- 单条查询失败只记录 `error` 并继续下一条，不会中断整段。
- `--size` 是**每个查询**的上限，控制 FOFA 额度消耗。

### ④ `verify` — nuclei 无害验证

```bash
python3 tools/clue-pipeline/pipeline.py verify --limit 10
python3 tools/clue-pipeline/pipeline.py verify --dry-run
python3 tools/clue-pipeline/pipeline.py verify --targets hosts.txt --templates out/nuclei
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--census` | `out/census/targets.json` | 目标清单 |
| `--targets` | — | 直接指定 URL 列表/frs JSON（跳过 census） |
| `--templates` | `out/nuclei` | 模板目录 |
| `--nuclei` | `nuclei` | nuclei 可执行文件 |
| `--limit` | `10` | 最多扫描目标数 |
| `--rate-limit` | `20` | 每秒请求数 |
| `--http-timeout` | `10` | 单请求超时秒 |
| `--timeout` | `600` | nuclei 整体超时秒 |

安全闸门（结构化白名单，无绕过开关）：

- **结构化解析，不是文本扫描**：审计用内置的严格 YAML 子集解析器（纯 stdlib）把模板解析成树后再判定；
  支持 block mapping/sequence、flow `{}`/`[]`（递归展开）、引号键（键名统一小写规范化）、`|`/`>` 块标量（内容丢弃）。
- **YAML 转义完整解码**：双引号键/值按 YAML 规范解码 `\"`/`\\`/`\n`/`\xXX`/`\uXXXX`/`\UXXXXXXXX` 等全部标准转义后再比较；
  未知或不完整转义直接 `yaml-parse` 失败（fail-closed），因此 `"X-HTTP-Method-\u004fverride"` 这类写法与字面量同样被拦截。
- **逐请求校验**：`http` 必须是列表，**每一项**都要显式 `method: GET`（缺省 `method` 直接拒绝），
  且该项的键只能来自固定白名单（`method`/`path`/`matchers`/`extractors`/`headers`/…）；
  `raw`/`body`/`payloads`/`attack`/`fuzzing`/`race`/`unsafe` 等任何可发包键一律拒绝。
- **headers 采用正向白名单**：只允许 `User-Agent`/`Accept`/`Accept-*`/`Content-Type`/`Cache-Control`/`Pragma`/`Referer`/`Origin`/
  `Cookie`/`Authorization`/`X-Requested-With` 等无害请求头（名称在 YAML 转义解码后比较）；其余头（含
  `X-HTTP-Method-Override`/`Content-Length`/`Transfer-Encoding` 等改写语义的头）一律拒绝。
- **模板类型只允许 HTTP**：顶层只允许 `id`/`info`/`http`/`variables`；
  `headless`/`network`/`file`/`workflows`/`flow`/`tcp`/`udp`/`dns`/`ssl`/`code`/`javascript` 等一律因“未知顶层键”被拒绝。
- **fail-closed**：多文档、anchor/alias/merge（`&`/`*`/`<<`）、tag、tab 缩进、重复键、
  未加引号的 `{{BaseURL}}`/flow 字符等无法安全判定的写法，直接跳过并记录 `yaml-parse: …`。
- `info.severity` 必须是 `info`/`low`；tags 不得含 `dos`/`fuzz`/`fuzzing`/`intrusive`/`brute-force`/`bruteforce`/`dast`；
  matcher 类型只能是 `status`/`word`/`regex`/`size`/`binary`/`dsl`/`xpath`/`jarm`，extractor 类型同样白名单。
- **输入规范化**：`--templates` 可以是目录或单个 `.yaml` 文件；目录用 `rglob` **递归**遍历（`nuclei -t <dir>` 会递归，审计同口径）。
- **物理隔离**：通过审计的模板复制到 `out/verify/approved-templates/`，`nuclei` 的 `-t` 只指向该 staging；
  被跳过的模板不会进入 staging，因此不会被加载。审计明细（`parser`/`allowed`/`blocked`/`counts`/`skipped`/`has_allowed`）
  记录在 `affected.json.template_audit`。
- `verify` **先审计模板、后读目标**；没有任何模板通过白名单时直接 rc=1（即使 dry-run）。
- nuclei 命令固定带 `-ni`（禁用 interactsh/OAST）、`-etags dos,fuzz,fuzzing,intrusive,brute-force`、`-rate-limit` 限速。
- 命中分两层：宽指纹模板（`-fingerprint`）命中只代表**产品指纹吻合**；窄版本模板（`-affected`）命中
  才代表**版本落在受影响区间**。`affected.json` 的每条 match 带 `version_checked`（仅 `-affected` 为 true），
  目标级也有 `version_checked` 汇总；`verdict_note` 同步写了这套语义。

> 边界：白名单是“结构化 + fail-closed”的保守策略，不是通用 YAML 执行器等价物。
> 第三方模板用到 exotic 写法（锚点/多文档/未加引号的模板表达式等）会被跳过；
> 指向不受信任的模板目录前仍应人工过一眼，不要把本审计当成通用模板安全扫描器。

### ⑤ `campaign` — 命中目标 → ARTEX

```bash
python3 tools/clue-pipeline/pipeline.py campaign --limit 3                          # 默认 dry-run: 只生成清单
python3 tools/clue-pipeline/pipeline.py campaign --from-targets tools/clue-pipeline/out/census/targets.json
python3 tools/clue-pipeline/pipeline.py campaign --limit 3 --fire                   # 真实下发
python3 tools/clue-pipeline/pipeline.py campaign --single-task --limit 10 --fire     # 合并成一个任务
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--affected` | `out/verify/affected.json` | 命中来源 |
| `--from-targets` | — | 跳过 verify，直接用 census `targets.json` 生成任务 |
| `--base-url` | `ARTEX_BASE_URL` 或 `http://127.0.0.1:8787` | ARTEX 地址 |
| `--limit` | `5` | 最多任务数 |
| `--single-task` | off | 所有目标合并为一个任务 |
| `--fire` | off | **真实下发**：登录 ARTEX 并 `POST /api/tasks`；不加则纯 dry-run |
| `--dry-run` / `--no-submit` | off | 显式只生成清单（与 `--fire` 互斥） |
| `--timeout` | `60` | ARTEX API 超时秒 |

真实下发的调用链（全部读凭据，不硬编码）：

```
$ARTEX_CREDENTIALS_FILE（默认 ~/.config/credentials/artex.env）
                                 →  ARTEX_BASE_URL / ARTEX_USERNAME / ARTEX_PASSWORD（或 ARTEX_BEARER_TOKEN）
POST /api/auth/login             →  {"token": "..."}（内存持有，不落盘）
GET  /api/health                 →  确认服务可用（非 2xx 立即终止，0 个任务已创建）
POST /api/tasks                  →  {name, description, goal, target_gate:true}
POST /api/tasks/{id}/scope       →  **每个目标一条** {kind, value, reason}（逐条校验返回码）
```

**scope 契约**（对齐同仓库 `server/server.go` `taskScopeAdd` 与 `db/task_scope.go`）：

- 请求体只有三个字段：`{"kind": ..., "value": ..., "reason": "clue-pipeline auto scope"}`；
  发数组（`{"scope":[...]}`）在真实服务端会被解成空 value → HTTP 400。
- `kind` 只能取 `company/root_domain/subdomain/ip/cidr/icp/keyword`，`value` 不能为空。
  本工具按目标自动推断：字面 IP → `ip`；CIDR → `cidr`；域名（含 `*.` 前缀）→ `subdomain`（精确主机名）；
  其他 → `keyword`；`host:port` / URL 会先剥掉端口、scheme 与路径。
- **逐条校验返回码**：任一条非 2xx 就 `ok=false`、`_exit_code=1`，明细写进
  `artex_tasks.json.scope_failed` 与 `submitted.json.scope_failed`（不会静默成功）。

- 环境变量优先于 `artex.env`；`ARTEX_CREDENTIALS_FILE` 可指向别的凭据文件（测试/mock 用）。
- 只打印「凭据来源 / 是否有 token」，**从不打印凭据值**；缺凭据 / 登录失败 / health 非 2xx
  都只输出单行错误并以 `rc=1` 退出，不抛 traceback。
- mock 集成测试（`TestCampaignFire` / `TestCampaignScopeContract`）用本地 HTTP server 复刻真实契约
  （scope 只认 `{kind,value,reason}`、非法 kind/空 value/数组 body 一律 400），断言
  「登录 → health → 建任务 → 逐条下发 scope」的请求序列、`Authorization: Bearer` 头，
  以及 scope 400 时 `rc=1` + `ok=false` + `scope_failed`，**不碰真实 ARTEX**。
- 任务 `goal` 固定为「只读评估 + 不发送利用载荷」，`constraints` 带上授权边界；`target_gate: true` 强制人工确认门。
- `next_stages` 里声明后续阶段状态；`artex_tasks.json` 可直接作为离线任务清单喂给 ARTEX/人工审核。

### 退出码与失败语义

| 场景 | 退出码 | 产物标记 |
| --- | --- | --- |
| 正常完成 / dry-run | `0` | `ok: true` |
| `census` 所有查询都失败（frs 非 0 / 无输出） | `1` | `targets.json.ok=false` + `query_failed` |
| `census` 部分失败、部分成功 | `0` | `query_failed>0`，目标清单保留成功部分 |
| `verify` 没有任何模板通过白名单 | `1` | `affected.json.ok=false` + `template_audit.blocked` |
| `verify` nuclei 退出码非 0 | `1` | `affected.json.ok=false`（结果仍汇总） |
| `campaign` ARTEX health 非 2xx、或任一任务下发失败 | `1` | `artex_tasks.json.ok=false` + `submitted.json` |
| `campaign --fire` 缺凭据 / 登录失败 / 与 `--dry-run` 同用 | `1` | `artex_tasks.json.ok=false` + `error` |
| `campaign --fire` 任一条 scope 下发非 2xx（含 kind/value 不符契约的 400） | `1` | `ok=false` + `scope_failed[]`（`artex_tasks.json` 与 `submitted.json`） |
| `collect-credentials` 没有任何输入、证据目录不存在、ARTEX 拉取失败 | `1` | `credentials.json.ok=false` + `error` |
| `lateral-movement --fire` 未给 `--allow`、或所有目标都未授权 | `1` | `lateral_plan.json.ok=false` + `skipped` |
| 坏输入（缺失文件/坏 JSON/越界端口/list 输入） | `1` | stderr 单行错误，不打印 traceback |

`--json` 的 stdout 是纯 JSON（日志走 stderr），可直接 `| jq`。

### ⑥ `collect-credentials` — 凭据收割（离线归类）

```bash
python3 tools/clue-pipeline/pipeline.py collect-credentials --findings out/findings.json
python3 tools/clue-pipeline/pipeline.py collect-credentials --evidence-dir ./dump --evidence-dir ./logs
python3 tools/clue-pipeline/pipeline.py collect-credentials --task-id <ARTEX 任务 ID>
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--findings` | — | ARTEX findings JSON（`/api/exploration/findings` 响应或导出文件） |
| `--evidence-dir` | — | 本地证据目录，可重复；只读递归扫描（跳过二进制/.git/__pycache__） |
| `--task-id` | — | 登录 ARTEX 后 `GET /api/exploration/findings?task=<id>&limit=200`（真实参数是 `task=`；加 `--dry-run` 则完全不触网） |
| `--include-plaintext` | off | 额外写 `credentials.plaintext.json`（`chmod 600`） |
| `--max-files` / `--max-file-bytes` | 200 / 2MB | 证据扫描上限 |

按类型归类：`ssh_private_key`（PEM 块）、`password`（`password=`/`pwd:` 赋值、URL basic 口令）、
`jwt`、`api_key`（`api_key=`/`x-api-key:`/`secret_key=` 赋值，以及 AWS `AKIA…`/GitHub `ghp_…`/GitLab `glpat-…`/Slack `xox…`/Google `AIza…`/Stripe `sk_live_…`/OpenAI `sk-…` 前缀指纹）、`db_url`（含口令的数据库连接串）。

- 每条记录只留 `type / subtype / source / location / masked / sha256 / length / confidence / context`，
  **明文不落盘**：`masked`、`context` 以及最终产物全都要能通过"全文 grep 不到任一口令"的检查。
- `context` 只取**匹配所在的那一行**（多行 PEM 只取首行前缀），并做**结构化再脱敏**：
  `://user:pass@` → `://***@`、URL 查询串 → `?***`、≥16 字符长 token → `***`、
  再用同一套提取规则识别窗口内的凭据值 + 对已知凭据做"完整值/≥6 字符前后缀"兜底替换。
  因此相邻行/相邻记录的口令**不会**出现在别的条目里（终审 S-B1 回归用例：
  相邻长 URL 口令、同行双 URL、多行 PEM 后接连接串，均断言默认 `credentials.json` 全文无明文）。
- `db_url` 的 `masked` 规则：`<scheme>://***@<host>:<port>/<db>?***` —— **userinfo 整段遮掉**
  （用户名/口令都可能含 `@`，逐字符正则会被绕过，所以按 `://[^/?#]*@` 整段替换），
  查询串无论叫什么参数名（`?password=`、`?sig=`、`?token=` …）**整体折叠成 `?***`**；
  `userinfo` 与 `?password=` 并存时两段**串联**替换（不提前返回，终审 S-B2）；
  没有 userinfo 的 `jdbc:...?user=&password=` 形态同样折叠成 `jdbc:...?***`，绝不回显原文。
- ARTEX findings 响应兼容**裸数组**、`{"items":[...]}`、`{"findings":[...]}` 三种形态；
  200 但 0 条时给 warning（不再静默 0 条）。
- 去重键是 `(type, sha256)`，上限 500 条；`--json` 输出 `summary.by_type` 统计。
- `--include-plaintext` 写 `credentials.plaintext.json`：`os.open(..., 0o600)` + `fchmod` **创建即 0600**
  （不是先按 umask 落盘再 chmod），单测把 `os.chmod` 打成不可用也仍是 0600。
- `--dry-run` 完全不触网，只用本地输入（默认即当前离线模式；只有显式给 `--task-id` 才会登录 ARTEX 拉取）。

### ⑦ `lateral-movement` — 横向侦察计划（默认只读计划）

```bash
python3 tools/clue-pipeline/pipeline.py lateral-movement --targets out/census/targets.json
python3 tools/clue-pipeline/pipeline.py lateral-movement --targets out/census/targets.json \
  --fire --allow 203.0.113.0/24 --allow '*.example.com' --port 22 --port 443
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--credentials` | `out/campaign/creds/credentials.json` | 上一步凭据清单（只用 `id`/`type`） |
| `--targets` | `out/census/targets.json` | 目标清单（JSON 或 URL/host 文本） |
| `--port` | `22,80,443`（可重复） | 探测端口 → 自动映射 `ssh/http/tls/db-banner` |
| `--allow` | — | 授权目标：精确 host / `*.domain` / `.domain` / CIDR；`--fire` 必填 |
| `--fire` | off | 执行被动 banner grab（TCP connect + 读取 ≤256B） |
| `--probe-timeout` / `--max-banner-bytes` | 2.0 / 256 | 单次探测超时与读取上限 |

行为约束：

- 计划里每个 probe 都标 `read_only: true`、`sends_bytes: 0`，并附 `command_preview`；
  `plan_hash` 便于审批留痕，`approvals` 固定列出「逐跳人工审批/禁止扩散」红线。
- `--fire` 时：未落在 `--allow` 的主机 → `skipped: not-in-allow-list`；
  组播/保留/链路本地地址 → 直接拒绝；全部跳过则 `ok=false` 且 `rc=1`。
- **建连前先解析域名**（`socket.getaddrinfo`）：解析结果里只要有一个落在保留/组播/链路本地段，
  整台主机就跳过（`skipped.reason = resolves-to-link-local` 等，并列出地址），随后按**解析出的 IP** 建连
  （同时缩小 DNS rebinding / TOCTOU 窗口）；DNS 解析失败记为 `dns-failed` 跳过，不会让整批失败。
- banner grab 只做 `connect()` + `recv()`，**不发送任何字节、不做认证、不投递载荷**
  （单测用本地 socket 断言服务端收到的数据为空）。

---

## 4. 依赖与环境

| 依赖 | 用途 | 缺失时行为 |
| --- | --- | --- |
| `python3`（≥3.9） | 运行 CLI | 必需 |
| sec-lab 网关 `:4000`（`qwen4-sec`） | `intel` | 明确报错并提示 `curl :4000/v1/models` |
| `fq` | `fingerprint` 的 FOFA lint | 报错，或 `--skip-lint` / `--fq <path>` |
| `nuclei` | 模板校验 + `verify` | 校验标记 skipped；`verify` 真实执行时报错 |
| `frs` | `census` 的 FOFA 采集 | 报错，或 `--from-file` / `--dry-run` |
| `~/.config/credentials/artex.env`（或 `ARTEX_CREDENTIALS_FILE`） | `campaign --fire` / `collect-credentials --task-id` | 只影响真实下发；dry-run 无需凭据 |

可选环境变量：

```bash
export SEC_LAB_GATEWAY=http://127.0.0.1:4000   # intel 网关
export CLUE_PIPELINE_MODEL=qwen4-sec          # 模型档位
export CLUE_PIPELINE_FQ=fq                    # 工具路径覆盖
export CLUE_PIPELINE_FRS=frs
export CLUE_PIPELINE_NUCLEI=nuclei
export SEC_LAB_API_KEY=...                    # 仅当网关要求鉴权（不会写进代码）
export ARTEX_BASE_URL / ARTEX_USERNAME / ARTEX_PASSWORD / ARTEX_BEARER_TOKEN
export ARTEX_CREDENTIALS_FILE=~/.config/credentials/artex.env   # 可选：换凭据文件（测试用 mock 端口）
```

`artex.env` 格式（凭据只放在这里，权限建议 `chmod 600`）：

```ini
ARTEX_BASE_URL=http://127.0.0.1:8787
ARTEX_USERNAME=<user>
ARTEX_PASSWORD=<password>
# 或者用 token 代替账号密码：
# ARTEX_BEARER_TOKEN=<jwt>
```

---

## 5. 实测记录（2026-12-11，复核返修后）

```bash
$ python3 tools/clue-pipeline/pipeline.py intel "CVE-2026-97229 GitLab Onigmo RCE"
[clue-pipeline] intel -> .../out/intel/intel.json  (product=GitLab Community Edition and Enterprise Edition (GitLab B.V.))
# model_requested=qwen4-sec, model_reported=sergiogmn/Qwen4-35B-A3B-Cyber-GGUF

$ python3 tools/clue-pipeline/pipeline.py fingerprint
[clue-pipeline] $ fq lint 'app="GitLab"'                      → ✓
[clue-pipeline] nuclei 模板骨架 -> .../out/nuclei/clue-gitlab-cve-2026-97229-fingerprint.yaml
[clue-pipeline] $ nuclei -t ... -validate -nc -duc             → All templates validated successfully

$ python3 tools/clue-pipeline/pipeline.py census --size 10 --dry-run
[clue-pipeline] --dry-run: 将执行 frs export --query 'app="GitLab"' ...
[clue-pipeline] --dry-run: 仅写计划 .../out/census/targets.json (未执行采集)

$ python3 tools/clue-pipeline/pipeline.py verify --dry-run
[clue-pipeline] verify (dry-run) -> .../out/verify/affected.json
# template_audit: found=1 allowed=1 blocked=0; -t 指向 out/verify/approved-templates

$ python3 -m unittest discover -s tools/clue-pipeline/tests
Ran 42 tests ... OK
```

本地回归（不碰第三方资产）：用 `http.server` 起一个返回 `GitLab 19.3.4` 的假目标，
`verify --targets` 经 `approved-templates` staging 命中 1 个、提取版本 `19.3.4`、rc=0，
证明白名单隔离后的模板匹配/JSONL 解析/汇总链路仍可用。
`verify` 对 `--templates` 为单文件 critical、子目录 POST、顶层 POST 三种复核绕过用例的拦截各有单测覆盖。

---

## 6. 常见问题

| 现象 | 处理 |
| --- | --- |
| `无法连接网关` | 起 sec-lab 网关；确认 `curl http://127.0.0.1:4000/v1/models` 返回列表 |
| `模型输出无法解析为 JSON` | 调大 `--max-tokens`（默认 2000 已够）；原始输出在 `out/intel/response.json` |
| `所有候选 FOFA 查询都未通过 fq lint` | 用 `--product` 指定更准确的产品名，或多跑一次 `intel` 换线索描述 |
| `FOFA 采集失败` | 检查 `~/.config/credentials/fofa_token` / `FOFA_TOKEN`，看 `query_records[].error` |
| `verify: 没有通过白名单的模板` | 模板必须是 GET + info/low + 安全 matcher；看 `affected.json.template_audit.blocked` 的 reasons |
| `缺少 ARTEX 凭据` | 补 `~/.config/credentials/artex.env`，或用 `--dry-run` 只出清单 |
| 想省 FOFA 额度 | `census --size 5 --max-queries 1`，或 `census --dry-run` 先看命令 |

---

## 7. 合规红线

1. **不投递利用载荷**：整条流水线只发只读 `GET`；模板白名单（GET + info/low + 安全 matcher）+ staging 物理隔离 + `-etags` 三重拦截。
2. **不硬编码密钥**：凭据只来自 `~/.config/credentials/` 或环境变量；日志/产物不含凭据值。
3. **不改仓库其他文件**：所有代码/文档/产物都在 `tools/clue-pipeline/` 内。
4. **不越界**：任务是「评估」而非「攻击」；`campaign` 生成的 goal 与 constraints 明确要求授权范围内、写操作需审批。
5. **只读 sec-lab**：不改 `/Users/will/sec-lab`，只通过其 CLI（`fq`/`frs`）与网关 API 调用。
