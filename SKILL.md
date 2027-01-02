---
name: artex-freshness-and-audit-gate
description: ARTEX Web 端威脅情報與 ATT&CK 更新檢查、下載與部署進度追蹤、定期程式安全稽核、Fail-Closed 人工簽核閘門、L4 受控重現作證與回灌、唯讀 Log 檢視，以及掃描與威脅手法知識庫規範。
---

# ARTEX 更新檢查、安全稽核、L4 作證與威脅知識庫 Skill（`SKILL.md`）

## 核心運作方式（問答引導式）
在每次執行更新、部署、掃描或 L4 重現前，先以簡短明確的問話確認現況與範圍：
1. **確認狀態**：「目前偵測到有進行中任務嗎？是否先以唯讀／staging 模式下載，不重啟線上容器？」
2. **確認更新範圍**：「本次要檢查更新哪些項目？（威脅情報同步 / 資產指紋與 CVE-KEV 比對 / ATT&CK 技術包 / 全部）」
3. **確認安全審核**：「掃描出 N 筆待確認項目（異常 URL / 外部上傳 / 高風險語法），你要 **修改程式**、**加入白名單**，還是 **暫緩上線**？」
4. **確認放行**：「所有 Fail-Closed 條件與多重 SHA256 / 數位簽章皆一致，是否現在部署並進入授權檢測？」

## Token 節約與精簡上下文原則
1. **先本地過濾，再送 LLM**：KEV、NVD、ATT&CK、L4 證據與容器日誌一律先由腳本（Python / `jq` / `grep`）篩選，禁止將完整 JSON、整包日誌或 `response_diff.redacted.txt` 塞入 Prompt。
2. **嚴格控制注入筆數**：單一資產 CVE/KEV 候選上限 **10–15 筆**；稽核摘要僅列異常筆數與前 30 筆關鍵項目，其餘指向 `audit_logs/latest.md`；`planner` 僅讀 `(asset_key, cve_id)` 與 `verdict` 標籤。
3. **只回傳差異與結論**：優先輸出 `git diff --stat`、版本差異與狀態標籤（`PASS` / `BLOCKED` / `verified_finding` / `confirmed_fp`）。
4. **無變更即短路**：TTL 快取未過期、雜湊未變且稽核為 `PASS` 時，直接回傳一行狀態。
5. **問答輸出精簡化**：確認時僅列必要選項與關鍵數據，不加客套開場或重複總結。

---

## 一、Web 端更新檢查與進度儀表板需求
於受控內網管理介面（須啟用存取驗證）提供以下模組：

### 1. 檢查更新面板（Check for Updates）
- **威脅情報同步**：CISA KEV（`scripts/kev_snapshot.json` 的 `catalogVersion` /
  `dateReleased` / `count`）、本地 TTL 與是否過期。
- **資產指紋與 CVE/KEV 關聯比對**：各 task 的 `target_fingerprint` fact
  （url / final_url / status / title / server / probe_paths / canonical_host）、
  「canonical host ≠ task target host」告警，以及 hints pack
  （`scripts/target_cve_hints.json`，上限 12 筆）的 `generated_at` 與命中候選 CVE。
- **ATT&CK 技術包**：`knowledge/data/sources.json` 內 attack / cwe / wstg 各 source
  的 entries、sha256、來源 URL 與 `generated_at`；finding → CWE 覆蓋率
  （`knowledge.CanonicalCWE()`）與未映射 vulnclass 清單。

#### 時效閾值（三項產物、兩套預算，不得合併）
| 產物 | 閾值 | 執行者 | 理由 |
|---|---|---|---|
| `knowledge/data/sources.json`（ATT&CK/CWE/WSTG 知識包） | **45d** | `scripts/pre_deploy_gate.sh`（`MAX_PACK_AGE`） | 上游每季發布，45d = 一個週期 + 一個月緩衝 |
| `scripts/kev_snapshot.json`（CISA KEV） | **14d** | `scripts/pre_deploy_gate.sh`（`MAX_KEV_AGE`） | KEV 每日重發，14d 已屬寬容 |
| `scripts/target_cve_hints.json`（由 KEV 衍生的 hints） | **14d** | `server/freshness_gate.go`（`maxFreshnessPackAge`） | 與 KEV 同源，必須同值 |

hints 與 KEV 同值是刻意的：兩者同源，面板（Go）與閘門（shell）若各自一套數字，
就會對「什麼算新鮮」給出矛盾答案。知識包則是獨立產物，週期不同，故不合併。

### 2. 下載狀態與部署進度
狀態持久化於 `./audit_logs/deploy_state.json`：
- **階段**：`idle` -> `checking` -> `downloading` -> `verifying_sha256` -> `auditing` -> `awaiting_approval` -> `deploying` -> `healthy` / `failed` / `rolled_back` / `rollback_failed`（合法轉換由 `scripts/deploy_state.py` 的 `TRANSITIONS` 定義，`transitions` 子命令可列印）。
- **進度明細**：下載進度、來源 Host（須符白名單）、staging 路徑、目標 image digest，以及 5 個容器（`artex`、`runner`、`worker`、`egress`、`postgres`）的 health check。
- **任務保護鎖**：有 `running` 任務時，鎖定重建／重啟按鈕，僅允許 staging 下載與靜態稽核。
- **失敗回滾**：部署後任一容器未通過 health check，保留現場日誌並標記 `failed`，提示切回前一個已驗證的 image digest（`rolled_back`）；若回滾亦失敗則標記 `rollback_failed` 並維持阻斷。

### 3. Image Digest 的可驗證性
「部署成功的定義是可驗證的 digest」在單機 stack 上需要降級規則，因為
`artex:local` 由本地 `docker build` 產出，**沒有 `RepoDigests`**：

- 有 registry 時：取 `RepoDigests`（`sha256:...`）為準。
- 無 registry（本機 build）：降級取 `docker image inspect` 的 `Id`（組態 image ID），
  並在 `deploy_state.json` 記為 `target_image_digest`，並在面板標註為
  「未確認／local image id」而非 registry digest。
- 兩者在 `recover` 眼中同義：只要欄位非空即視為已綁定；空字串才是
  `target_image_digest unconfirmed`（§十.2「Image Digest 無法確認：禁止部署」）。

---

## 二、定期安全稽核與 Fail-Closed 簽核閘門

### 1. 觸發時機
- **每次下載／更新後立即執行**（上游 Repo、ATT&CK 知識包、KEV/CVE Feed、外掛腳本）。
- **定期排程掃描**（每日／每週由系統排程觸發，不依賴 LLM 主動呼叫）。

### 2. 稽核範圍
- **疑似惡意程式與高風險行為**：`eval`、`exec`、`os.system`、`shell=True`、`base64.b64decode`、`zlib.decompress`、敏感路徑（`.env`、`.ssh/`、`/var/run/docker.sock`）、可疑落地執行（`/tmp/` 或 `/dev/shm/` 搭配 `chmod +x`）。
- **外部上傳行為**：`POST`、`PUT`、`multipart`、`curl -X POST` / `-T`、`wget --post-data`、`http.Post`。
- **異常下載 URL**：提取 `http://`、`https://`、`ws://`、`wss://`、`ftp://` 與硬編碼 IP，比對 `config/egress_allowlist.txt`。
- **Egress 白名單漂移**：確認靜態稽核白名單與容器 `egress` 放行清單完全一致。

### 3. 多重綁定簽核與處置
只要偵測到異常即轉為 **`BLOCKED / awaiting_approval`**，於 Web 列出 `嚴重度`、`類別`、`檔案:行號`、`命中內容`、`run_id`、`處置動作`：
1. **修改／移除**：修正後重跑掃描直至 `PASS`。
2. **人工核准（APPROVE）**：填寫審核者與備註，寫入 `audit_logs/approvals.jsonl`，**完整綁定第八節規範之 10 項欄位與數位簽章**（核心包含 `report_sha256`、`source_commit`、`image_digest`、`approval_id`、`run_id`、`approver_id`、`approval_timestamp`、`approval_expiry`、`decision`、`approval_signature`）。
3. **駁回（REJECT）**：維持阻斷並保留紀錄。

### 4. Fail-Closed 部署阻斷條件
安全稽核與部署阻斷必須由獨立腳本（`scripts/pre_deploy_gate.sh`）強制執行，**出現下列任一狀況即禁止正式部署（exit 1）**：
- 安全稽核未通過。
- 尚有未結案的異常項目。
- 簽核綁定的 `report_sha256`、`source_commit`、`image_digest` 或其餘 10 項簽核欄位／簽章任一不一致、過期或已撤銷。
- Egress 白名單發生未核准變更。
- 存在執行中的掃描任務。
- 待部署映像檔與核准版本不一致。

---

## 三、L4 受控重現作證、封存與回灌機制
> **安全邊界**：僅規範實驗室／授權視窗內的作證狀態機、去敏封存與雜湊校驗；不包含任何漏洞利用載荷、PoC 腳本或未授權攻擊指令。

### 1. 接入邊界與元件分工
- **L1–L3 先行降噪**：`banner_only` 或純 `cpe_match` 若缺修補比對與可達性，先標為 `candidate`，不直接進 L4。
- **`worker`**：僅輸出 L1–L3 證據，禁止自行宣告 `verified_finding`。
- **`retester`**：在有效授權視窗（`authorization_window_id`）與閘門未 `BLOCKED` 下執行，優先採 `lab_clone`。
- **`planner`**：依回灌裁決調整優先級與冷卻，不直接寫入簽核狀態。

### 2. 裁決狀態機
`candidate` -> `queued` -> `running` -> `verified_finding` / `confirmed_fp` / `inconclusive` / `failed`（視窗過期或閘門阻斷則轉 `expired` / `held`）。
- **兩次重現一致且排除 backport** -> `verified_finding`（寫入 `findings` 並升格報告）。
- **證實已修補或指紋誤判** -> `confirmed_fp`（寫入 `./audit_logs/l4_fp_cache.jsonl`，指紋或套件版本變動即失效）。
- **不一致、逾時或缺證據** -> `inconclusive`（`needs_manual_review`，不升格）。
- **執行異常或雜湊不符** -> `failed`（僅留 log，不回灌）。

### 3. 去敏封存與回灌門檻
由 `scripts/l4_bundle_pack.py` 封存至 `./audit_logs/l4_evidence/<task_id>/<finding_id>/`，內含去敏後的 `request_summary.redacted.json`、`response_diff.redacted.txt`、`service_config_snapshot.redacted.json`、`evidence_l4.json` 與 `manifest.sha256`。
- **Fail-Closed 回灌**：缺或逾期的 `authorization_window_id` 拒跑；`bundle_sha256` 或 `manifest.sha256` 校驗失敗時禁止回灌；L4 產出不得污染 `gate_events.jsonl` 的部署簽核狀態。

---

## 四、Log 留存與 Web 統一入口架構
整合於同一個受控內網 Web 入口（單臺設備建議用輕量 Nginx 反向代理統一驗證；亦支援 `127.0.0.1` 分埠 + SSH Tunnel）：
- **稽核快照**：`./audit_logs/YYYYMMDD-HHMMSS/`（`audit_report.json`、`audit_report.md`、`manifest.sha256`），並更新 `latest.json` / `latest.md`。
- **L4 證據與誤報快取**：`./audit_logs/l4_evidence/<task_id>/<finding_id>/`、`./audit_logs/l4_fp_cache.jsonl`。
- **事件與簽核流**：`./audit_logs/gate_events.jsonl`、`./audit_logs/approvals.jsonl`（不可覆寫追加）。
- **路徑分流**：
  - `/`：ARTEX 主控制台。
  - `/ops/`：更新檢查、下載與部署進度、安全稽核觸發、人工簽核面板。
  - `/logs/`：Dozzle 即時容器與 `egress` 日誌（須透過 **Docker Socket Proxy** 存取，僅開放唯讀 `CONTAINERS=1`、`LOGS=1`，禁止 Dozzle 直接掛載 `/var/run/docker.sock`）。
  - `/audit/`：Nginx 唯讀掛載 `./audit_logs:ro`，檢視歷史快照、L4 證據包與 JSONL 檔。

---

## 五、掃描與威脅手法知識庫保留與追蹤（授權測試與研究）
- **手法保留（Methodology Log）**：歸檔去識別化目標類型與服務指紋、對應 ATT&CK ID、檢測階段邏輯、L1–L4 驗證結果摘要與修補建議。
- **新手法與工具追蹤**：定期檢索 MITRE ATT&CK、CISA KEV/Advisories、NVD/OSV；所有新增開源檢測工具須先入 staging 並通過第二節稽核與人工簽核。

---

## 六、驗收標準清單
- [ ] 檔名已統一為標準 `SKILL.md` 且無損壞 Markdown 格式。
- [ ] 所有功能皆可透過統一受控內網 Web 入口操作與查閱（`/`、`/ops/`、`/logs/`、`/audit/`）。
- [ ] Dozzle 已改經 Docker Socket Proxy 唯讀限制 API 權限，不直掛 `/var/run/docker.sock`。
- [ ] Fail-Closed 6 項部署阻斷條件已由 `scripts/pre_deploy_gate.sh` 硬性強制執行。
- [ ] 簽核已完整綁定第八節 10 項欄位（含 `report_sha256`、`source_commit`、`image_digest` 與數位簽章）。
- [ ] L4 重現具備授權視窗檢查、`scripts/l4_bundle_pack.py` 去敏封存、`manifest.sha256` 校驗與 `confirmed_fp` 冷卻回灌。
- [ ] 已落實 Token 節約原則（本地過濾、候選上限 10–15 筆、只輸出差異、無變更短路）。
- [ ] `deploy_state.json` 已實作暫存檔原子寫入、`fsync` 持久化與程序互斥鎖，並涵蓋 `rollback_failed` 狀態。
- [ ] `approvals.jsonl` 已啟用過期／防重放驗證與數位簽章查核，並同步記錄至 `gate_events.jsonl`。
- [ ] 重啟恢復檢查（第十節）已納入啟動流程，任何無法確認狀態一律進入 `BLOCKED`。

### 驗收對應的自動化測試
| 規範 | 測試 | 掛載點 |
|---|---|---|
| §七 狀態機、原子寫入、互斥鎖、`recover` | `scripts/test-deploy-state.sh`（26 項） | `scripts/verify.sh`「deploy state tests」＋ shellcheck |
| §一.1 時效閾值（hints / KEV / 知識包） | `server/freshness_gate_test.go`、`server/intel_test.go` | `scripts/verify.sh` gofmt / vet / test |
| §七.1 deploy_state 進 API | `server/intel_test.go`（`TestIntelDeployState*`） | 同上（需 `ARTEX_PG_DSN`） |
| §一.2 面板渲染與 i18n | `web` 的 `rtl-logical.test.mjs`、`run-tests.mjs`、`test:i18n` | `scripts/verify.sh --web-only` |

`scripts/verify.sh` 是本機總開關，重現 CI 的檢查。但本機**沒有 Go toolchain**
（Go 跑在 `artex-gobuild` 容器裡，repo 掛為 `/src`），所以 Go 那半段要用 stub 才能跑：

```sh
# 一次性建立 stub（~/gobin 不在 PATH 上，用 GO_CMD/GOFMT_CMD 指過去）
mkdir -p ~/gobin
printf '#!/usr/bin/env bash\nexec docker exec artex-gobuild /usr/local/go/bin/go "$@"\n' > ~/gobin/go
printf '#!/usr/bin/env bash\nexec docker exec artex-gobuild /usr/local/go/bin/gofmt "$@"\n' > ~/gobin/gofmt
chmod +x ~/gobin/go ~/gobin/gofmt

GO_CMD=~/gobin/go GOFMT_CMD=~/gobin/gofmt GO_TEST_P=1 bash scripts/verify.sh --keep-going --go-only
```

三個必要的環境修正，缺一個就會紅：
1. `docker` 需要 `sg docker -c '...'`（本機 shell 不在 docker group，否則
   `permission denied while trying to connect to the Docker daemon socket`）。
2. 容器內 `/src` 的 uid 與掛載者不同，`go build` 的 VCS stamping 會
   `fatal: detected dubious ownership`；在容器內跑一次
   `git config --global --add safe.directory /src` 即解（不需要 `-buildvcs=false`）。
3. `server` 套件的測試（含 `TestIntel*`）需要 `ARTEX_PG_DSN`，否則
   `NewManager` 直接報 "no database config found"。DSN 走
   `artex-postgres-1:5432`，密碼取 `.env` 的 `POSTGRES_PASSWORD`。

`--go-only` / `--web-only` / `--full`（race、Biome CI、static build）/
`--security`（govulncheck）/ `--keep-going`。shellcheck 檔單已含
`test-deploy-state.sh` 與 `pre_deploy_gate.sh`。

已知的既有紅字（與本規格無關，非本次引入）：`codegraph`／`traffic` 等套件在
容器內會因 10m 測試上限逾時，`server` 的 `TestIsolationSelfTest*AsRoot` 系列需要
root 才能執行。

---

## 七、部署狀態持久化與交易一致性

### 1. 狀態紀錄規範
`./audit_logs/deploy_state.json` 必須包含：
- `run_id`：唯一任務識別碼。
- `current_stage`：目前執行階段。
- `updated_at`：最後更新時間。
- `source_commit`：來源 Repo commit SHA。
- `report_sha256`：安全稽核報告 SHA256。
- `target_image_digest`：目標映像 Digest。
- `previous_image_digest`：上一個已驗證映像 Digest。
- `approval_id`：對應人工簽核紀錄。
- `health_checks`：各容器健康檢查結果。
- `rollback_status`：回滾狀態。

### 2. 原子寫入與程序互斥
- 狀態更新必須使用暫存檔及原子替換（`rename`）。
- 寫入完成後執行必要的持久化同步（`fsync`）。
- 部署及簽核操作必須具有程序互斥鎖。
- 不允許多個 Worker 同時修改同一個部署任務。
- 程序異常中斷後，必須先恢復並核對狀態，不得直接從 `deploying` 跳到 `healthy`。

### 3. 回滾規範
- 部署前保存上一個已驗證的 Image Digest。
- 新版本健康檢查失敗時停止後續發布。
- 保留失敗版本的容器日誌及部署紀錄。
- 恢復上一個已驗證映像版本。
- 再次執行完整 Health Check。
- 只有恢復成功才能標記 `rolled_back`。
- 回滾失敗必須標記 `rollback_failed`，維持部署阻斷並要求人工介入。

---

## 八、簽核完整性、身分驗證與防重放

### 1. 簽核綁定
每筆 `APPROVE` 必須綁定：
- `approval_id`
- `run_id`
- `report_sha256`
- `source_commit`
- `image_digest`
- `approver_id`
- `approval_timestamp`
- `approval_expiry`
- `decision`
- `approval_signature`

### 2. 簽核驗證
- 審核者必須通過 Web 身分驗證。
- 高風險部署須使用具備相應權限的審核者。
- SHA256 用於內容完整性驗證，不得單獨當作身分認證。
- 簽核資料須具有可驗證的數位簽章或受保護的簽核紀錄。
- 已撤銷、過期或已使用於其他部署任務的簽核不得重複使用。
- 任一綁定欄位不一致即拒絕部署。

### 3. 簽核紀錄保護
- `approvals.jsonl` 採追加式紀錄，禁止一般操作覆寫或刪除歷史紀錄。
- 每次簽核及撤銷均須寫入 `gate_events.jsonl`。

---

## 九、L4 證據品質與回灌隔離

### 1. 證據來源可信度
每筆 L4 證據必須記錄：
- `task_id`
- `finding_id`
- `authorization_window_id`
- `target_asset_key`
- `evidence_timestamp`
- `source_component`
- `bundle_sha256`
- `manifest_sha256`
- `verification_status`

### 2. 證據完整性
- 封存前執行去識別化。
- 封存後計算每個檔案的 SHA256。
- Manifest 必須涵蓋所有封存檔案。
- 驗證時檢查檔案數量、雜湊及授權視窗。
- 缺少必要證據或雜湊不符時不得回灌。
- 不得將原始敏感請求、憑證、Cookie、Token 或個人資料寫入 LLM Prompt。

### 3. 回灌隔離
L4 裁決只能影響：
- Finding 信心等級。
- 資產誤報快取。
- 掃描優先級。
- 冷卻時間。
- 威脅知識庫摘要。

L4 不得直接修改：
- 部署簽核狀態。
- Egress 白名單。
- 人工授權紀錄。
- 部署 Image Digest。
- Fail-Closed 閘門結果。

---

## 十、系統恢復、故障處理與最終安全原則

### 1. 系統恢復
系統重新啟動時，必須檢查：
- 是否存在未完成的部署任務。
- 是否存在未結案的稽核異常。
- 是否存在過期授權視窗。
- 是否存在未完成的回滾。
- 是否存在簽核與實際映像不一致。
- 是否存在未完成的證據封存。

任何狀態無法確認時，一律進入 `BLOCKED`，等待人工確認。

### 2. 故障處理
- 稽核程序失敗：禁止部署。
- 簽核服務不可用：禁止部署。
- 狀態檔損毀：禁止部署。
- Egress 設定無法驗證：禁止部署。
- Image Digest 無法確認：禁止部署。
- L4 授權無法確認：禁止執行重現。
- 證據封存失敗：禁止回灌。

### 3. 最終安全原則
所有自動化流程均遵循：
- `Fail-Closed > Fail-Open`
- `Evidence Integrity > Execution Convenience`
- `Human Approval > Agent Autonomy`
- `Verified Digest > Mutable Image Tag`
- `完整稽核 > Token 節約`

Token 節約只能減少傳入 LLM 的資料量，不得刪減本地稽核範圍、阻斷條件、證據紀錄或人工簽核要求。