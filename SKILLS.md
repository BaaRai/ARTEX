---
name: freshness-audit-gate
description: "ARTEX 更新檢查、部署閘門與威脅知識庫的作業規格（土豆姐問話式）。Use when syncing threat intel (KEV/ATT&CK/CWE packs), auditing fetched content for malware/uploads/odd URLs, signing off a gate run, or deploying to the single-box stack (/、/ops/、/logs/、/audit/)."
---

# ARTEX Freshness + Audit Gate（SKILLS.md）

一句話：**先確認 → 隔離下載（staging）→ 安全稽核 → 人工簽核（SHA256 綁定）→ 才部署 → Health Check → 必要時回滾。**
部署成功的定義是「可驗證的 image digest ＋ 有效簽核 ＋ 完整稽核紀錄 ＋ 部署後 health check」，不是容器啟動。

## 核心運作方式（問答引導式）

每次更新、部署或掃描前，先用簡短問話確認現況與範圍，避免盲目覆蓋線上容器或未審先上：

1. **確認狀態**：「目前偵測到有進行中任務嗎？是否先以唯讀／staging 模式下載，不重啟線上容器？」
2. **確認更新範圍**：「本次要檢查更新哪些項目？（威脅情報同步 / 資產指紋與 CVE-KEV 比對 / ATT&CK 技術包 / 全部）」
3. **確認安全審核**：「剛下載或定期掃描出 N 筆待確認項目（異常 URL / 外部上傳 / 高風險語法），你要**修改程式**、**加入白名單**，還是**暫緩上線**？」
4. **確認放行**：「所有稽核項目已結案且簽核 SHA256 一致，是否現在更新部署並進入授權檢測？」

---

## 一、Web 端更新檢查與進度儀表板

內網管理介面（受控內網＋存取驗證）提供以下檢視與觸發模組。資料面已由後端
`GET /api/intel/overview` 聚合（server/intel.go），前端為 `/system/intel` 面板。

### 1. 檢查更新面板（Check for Updates）

支援單項或一鍵檢查下列模組的本地版本、上游最新版本與最後同步時間：

- **威脅情報同步（Threat Intel Feed）**：CISA KEV（`kev_snapshot.json` 的
  `catalogVersion` / `dateReleased` / `count`）、本地 TTL 與是否過期
  （`maxFreshnessPackAge = 14d`，`server/freshness_gate.go`）。
- **資產指紋與 CVE/KEV 關聯比對**：各 task 的 `target_fingerprint` fact
  （url / final_url / status / title / server / probe_paths / canonical_host），
  「canonical host ≠ task target host」告警；hints pack（`target_cve_hints.json`，
  cap 12 筆）的 `generated_at` 與命中候選 CVE。
- **ATT&CK 技術包（Knowledge Pack）**：`knowledge/data/sources.json` 內
  attack / wstg / cwe 各 source 的 entries、sha256、來源 URL 與 `generated_at`；
  finding → CWE 覆蓋率（`knowledge.CanonicalCWE()`）與未映射 vulnclass 清單。

### 2. 下載狀態與安裝部署進度（Download & Deployment Progress）

以步驟條與即時日誌串流呈現每個階段狀態，當前狀態寫入
`audit_logs/deploy_state.json`，頁面重整後仍可追蹤：

- **階段狀態機**：`idle → checking → downloading → verifying_sha256 → auditing →
  awaiting_approval → deploying → healthy / failed / rolled_back`（合法轉換見第六節）。
- **進度明細**：下載位元組／百分比、來源 Host（須符合 `config/egress_allowlist.txt`）、
  暫存路徑（staging）、目標映像 digest，以及 5 個容器
  （`artex`、`artex-runner`、`artex-worker`、`artex-egress-proxy`、`postgres`）
  的 health check 結果。
- **任務保護鎖**：偵測到 `running` 任務時，介面鎖定「立即重建／重啟」按鈕，
  僅允許下載至 staging 與靜態稽核。
- **失敗回滾**：部署後任一容器未過 health check，保留現場日誌並標記 `failed`，
  提示切回上一個已驗證 image tag（`rolled_back`）。
- **既有記錄面**：`audit_logs/gate_events.jsonl`（`{ts, verdict, blocked, report}`）
  ＋ `approvals.jsonl`（`{ts, run, decision, by, content_sha256, note}`）
  ＋ `latest.json`（逐項 INFO 明細）；部署版本用 `BuildVersion` / `currentBuildInfo`
  （commit / go_version / build_time / modified）。

---

## 二、定期程式安全稽核與人工確認閘門

### 1. 觸發時機

- **每次下載／更新後立即執行**（上游 repo 拉取、ATT&CK 知識包重建、KEV/CVE feed
  同步、外掛腳本變更）：`bash scripts/pre_deploy_gate.sh [--check-attack-sha] [--skip-urls]`。
- **定期排程掃描**（每日／每週對全專案腳本與設定檔重掃一次）。

### 2. 稽核檢查範圍（`scripts/pre_deploy_gate.sh` 已實作，各 BLOCKED → exit 1）

- **疑似惡意程式與高風險行為**：`curl|sh`、`wget|sh`、`eval`、`os.system`、
  `shell=True`、`base64.b64decode` / `zlib.decompress` 混淆解碼、敏感路徑讀取
  （`.env`、`.ssh/`、`/var/run/docker.sock`）、`/tmp/`、`/dev/shm/` 落地執行
  搭配 `chmod +x`。
- **外部上傳行為**：`POST` / `PUT` / `multipart` / `curl -X POST` / `-T` /
  `wget --post-data` / `http.Post` 等外送特徵。
- **異常／非白名單下載 URL**：抽取所有 `http(s)://`、`ws(s)://`、`ftp://` 與硬編碼
  IP，比對單一白名單 `config/egress_allowlist.txt`（suffix match，LAN/private IP 豁免）。
- **Egress 白名單漂移**：hint snapshot 內網域必須全部被 allowlist 涵蓋；
  靜態稽核允許網域與容器 egress 放行清單一致。
- **知識包完整性**：`sources.json` 的 `generated_at` 存在、entries > 0、
  attack pack sha256 與重算 digest 相符（`--check-attack-sha` 時）。

### 3. Web 端待確認與簽核上線流程

- 任一異常 → 狀態自動轉 `BLOCKED / awaiting_approval`，Web 介面列出待確認清單：
  嚴重度、類別、`檔案:行號`、命中 URL 或程式片段、`run_id`、處置動作。
- **處置選項**：
  1. **修改／移除**：修正程式或剔除異常來源，重跑掃描直至 `PASS`。
  2. **人工核准（APPROVE）**：確認為合法業務邏輯或官方情報源後，
     `python3 scripts/audit_approvals.py sign --latest --decision APPROVE --by NAME [--note TEXT]`，
     以 run 產物 SHA256 綁定寫入 `approvals.jsonl`。
  3. **駁回（REJECT）**：維持阻斷並保留紀錄。
- 報告內容一經改動，舊簽核 SHA256 自動失效（`audit_approvals.py verify` 檢查），
  必須重新確認才允許部署。

---

## 三、Log 留存與 Web 統一入口架構

- **單次稽核快照**：`audit_logs/YYYYMMDD-HHMMSS/`（`audit_report.json` +
  `audit_report.md`），並更新 `latest.json` / `latest.md`。
- **集中事件流**：`audit_logs/gate_events.jsonl`。
- **簽核紀錄**：`audit_logs/approvals.jsonl`（append-only，含 ts / 審核者 / decision /
  報告 SHA256）。
- **統一 Web 路徑分流**（綁定受控內網＋Basic Auth＋TLS）：
  - `/`：ARTEX 主控制台（既有 8787 服務）。
  - `/ops/`：更新檢查、下載與部署進度儀表板、稽核觸發、簽核操作面板。
  - `/logs/`：Dozzle 唯讀掛 `/var/run/docker.sock:ro`（需 WebSocket）。
  - `/audit/`：唯讀掛 `./audit_logs:ro`（`docker-compose.audit.yml`，:8790，
    `scripts/audit_server.py` 提供 `/latest.md`、`/events`、`/approvals`、`/cron`）。
- **單臺設備的反向代理彈性**：保留上述統一入口設計；單機用輕量 Nginx
  （綁受控內網＋Basic Auth）即可。初期不啟用反向代理時，退回 `127.0.0.1`
  分埠模式（主控制台 8787、稽核站 8790）＋ SSH Tunnel，功能不减。

---

## 四、掃描與威脅手法知識庫（Methodology Log）

> **安全邊界**：只記錄**已授權檢測的方法論索引、ATT&CK technique ID、防禦建議、
> 新興手法研究摘要**；不自動下載／生成／執行未經驗證的 PoC 或 exploit。

### 1. 手法完整保留

每次授權檢測任務結束後歸檔（去識別化或內網標籤）：目標類型與服務指紋、
對應 ATT&CK Tactic/Technique ID（如 `T1190`）、檢測階段與邏輯（偵察、指紋比對、
設定稽核、已知 CVE 查證）、驗證結果與證據摘要（命中條件、誤報排除、修補建議）。
落地位置：task findings（`vulnclass` → CWE 覆蓋率見 intel 面板）＋ `skills/`
目錄下對應手法 skill（如 nuclei-scan、codeaudit、api-security）。

### 2. 新手法與工具情報追蹤

- 定期查詢公開來源（MITRE ATT&CK release notes、CISA KEV/Advisories、NVD/OSV、
  廠商公告），整理新增技術 ID、IoC／規則與工具類別。
- 新開源檢測工具／腳本一律先入 **staging 隔離區**，通過第二節稽核閘門與人工簽核
  後，才可納入授權測試清單。

---

## 五、部署狀態持久化、交易一致性與災難回滾規範

### 1. `deploy_state.json` 欄位與原子性

必含：`run_id`（每次任務唯一）、`updated_at`、`current_stage`、`stage_started_at`、
`progress_bytes` / `total_bytes`、`previous_image_tag`（上一個已驗證版本）、
`target_image_digest`（本次目標 digest）、`approval_hash`（簽核報告雜湊）。
寫入一律 **tmp 檔 → fsync → 原子 rename**，避免程序中斷損毀 JSON。

### 2. 回滾不能只改狀態

1. 部署前保存上一個已驗證映像的 digest。
2. 新版本未過 health check → 停止進一步發布。
3. 恢復上一個已驗證版本 → 再跑一次 health check。
4. 確認恢復成功才標記 `rolled_back`；回滾也失敗 → `rollback_failed`，
   禁止自動宣告系統正常。

### 3. SHA256 簽核的版本綁定

簽核同時綁定：`audit_report_sha256`、`manifest_sha256`、`image_digest`、`run_id`、
`approver`、`approval_timestamp` —— 防止「報告通過、映像被換」。
（現行 `audit_approvals.py` 以 7 個產物檔的聚合 SHA256 綁定；image_digest 為待補強項。）

### 4. 任務鎖與程序互斥

OS 級檔案鎖（flock）＋ 單一部署 worker ＋ 任務逾時偵測 ＋ 異常中斷後恢復檢查；
禁止兩個 Agent 同時操作 Docker 部署。

### 5. 權限隔離

- Docker socket 唯讀掛載 ≠ 完整 Docker API 隔離；Dozzle 走獨立受限代理。
- `/ops/` 操作權限、`/logs/` 唯讀、`/audit/` 靜態唯讀各自分離。
- Nginx 綁受控內網介面，Basic Auth + TLS；部署操作不得由日誌檢視服務觸發。

### 6. 狀態機合法轉換限制

`idle → checking → downloading → verifying_sha256 → auditing →
awaiting_approval → deploying → healthy`；
`deploying → failed → rolled_back → healthy`；回滾失敗 → `rollback_failed`。
不允許跳過稽核或簽核階段（`awaiting_approval` 不可繞過）。

---

## 六、驗收標準清單

- [ ] 所有功能可經**同一受控內網 Web 入口**操作與查閱（`/`、`/ops/`、`/logs/`、`/audit/`；
      無代理時 127.0.0.1 分埠 + SSH Tunnel 等價）。
- [ ] Web 端可分別查看與觸發「威脅情報同步、資產指紋與 CVE/KEV 比對、ATT&CK 技術」的更新檢查。
- [ ] Web 端即時顯示下載進度、部署步驟與 5 容器 health 狀態；執行中任務自動鎖定重啟。
- [ ] 定期與更新後皆自動掃描惡意特徵、外部上傳與異常 URL，待確認項目呈現在 Web 介面。
- [ ] 未人工確認或修改至 `PASS` 前，部署閘門強制阻斷（exit 1）；簽核以 SHA256 防竄改。
- [ ] 每次稽核與更新留存 `gate_events.jsonl`、`approvals.jsonl` 與快照，唯讀 Web 可查。
- [ ] 威脅手法與新技術追蹤採索引＋授權驗證留檔，不繞過人工審核閘門。
- [ ] 部署成功＝可驗證 digest ＋ 有效簽核 ＋ 完整稽核紀錄 ＋ 部署後 health check。