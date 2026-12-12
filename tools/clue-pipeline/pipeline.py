#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""clue-pipeline — 任意线索 → 自动化攻击(评估) 五段流水线 CLI。

intel -> fingerprint -> census -> verify -> campaign
                 (+ collect-credentials / lateral-movement 后渗透规划段)

设计红线:
  * 纯 Python 3 标准库,无第三方依赖。
  * 不硬编码任何密钥/token/内网地址;凭据只从 ~/.config/credentials/
    (或 ARTEX_CREDENTIALS_FILE) 与进程环境读取,日志/产物一律脱敏。
  * 不投递利用载荷: verify 仅使用 info/low 级别的无害 GET 模板,
    并强制排除 dos/fuzz/intrusive 标签。
  * fingerprint 出双模板: -fingerprint(宽, 无 DSL) + -affected(窄, 版本区间 DSL),
    避免"目标只暴露产品名不暴露版本号"时被版本 DSL 拖成 0 命中。
  * campaign 默认只生成任务清单,真实下发必须显式 --fire。
  * collect-credentials 只做本地/已导出证据的离线归类。
  * lateral-movement 默认只产计划;--fire 只在显式 --allow 授权的目标上
    做被动 banner grab(TCP connect + 读取 ≤256 字节),不发送任何数据、
    不做认证尝试、不投递载荷。

输出统一落在 <repo>/tools/clue-pipeline/out/ 下,分段落盘,可单独重跑。
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

VERSION = "0.1.0"
SCHEMA_VERSION = 1

ROOT = Path(__file__).resolve().parent
DEFAULT_OUT = ROOT / "out"
CRED_DIR = Path(os.path.expanduser("~/.config/credentials"))
ARTEX_ENV_FILE = CRED_DIR / "artex.env"

DEFAULT_GATEWAY = os.environ.get("SEC_LAB_GATEWAY", "http://127.0.0.1:4000")
DEFAULT_MODEL = os.environ.get("CLUE_PIPELINE_MODEL", "qwen4-sec")
DEFAULT_FRS = os.environ.get("CLUE_PIPELINE_FRS", "frs")
DEFAULT_FQ = os.environ.get("CLUE_PIPELINE_FQ", "fq")
DEFAULT_NUCLEI = os.environ.get("CLUE_PIPELINE_NUCLEI", "nuclei")

SEVERITY_SAFE = {"info", "low"}
DANGEROUS_TAGS = {"dos", "fuzz", "fuzzing", "intrusive", "brute-force", "bruteforce", "dast"}

# verify 白名单：结构化解析后，逐请求要求显式 GET，只允许 info/low + 安全 matcher。
# matcher 只读响应，不会产生额外请求；不在此集合里的 matcher 一律跳过。
SAFE_MATCHER_TYPES = frozenset({"status", "word", "regex", "size", "binary", "dsl", "xpath", "jarm"})
SAFE_EXTRACTOR_TYPES = frozenset({"regex", "kval", "json", "xpath", "dsl", "size", "binary"})
# headers 采用正向白名单：只有这些无害请求头能随 GET 发出（名称在解码/YAML 转义后比较）。
SAFE_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "authorization",
        "cache-control",
        "content-type",
        "cookie",
        "origin",
        "pragma",
        "referer",
        "user-agent",
        "x-requested-with",
    }
)
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

# 顶层只允许这些键：任何 headless/network/file/flow/workflows/tcp/dns/raw/requests…
# 都会因为“未知顶层键”被拒绝（fail-closed）。
ALLOWED_TOP_LEVEL_KEYS = frozenset({"id", "info", "http", "variables"})
ALLOWED_INFO_KEYS = frozenset(
    {
        "name",
        "author",
        "severity",
        "description",
        "reference",
        "references",
        "tags",
        "metadata",
        "classification",
        "remediation",
    }
)
# 每个 http 请求项只允许这些键；未知键（raw/body/payloads/attack/fuzzing/race/unsafe…）一律拒绝。
ALLOWED_HTTP_ITEM_KEYS = frozenset(
    {
        "method",
        "path",
        "matchers",
        "matchers-condition",
        "extractors",
        "headers",
        "redirects",
        "max-redirects",
        "host",
        "req-condition",
        "cookie-reuse",
        "disable-cookie",
        "stop-at-first-match",
        "host-redirects",
        "skip-variables-check",
        "iterate-all",
    }
)
# 明确列出的危险键：仅用于给出更可读的跳过原因（未知键同样会被拒绝）。
BLOCKED_TEMPLATE_KEYS = frozenset(
    {
        "raw",
        "body",
        "payloads",
        "attack",
        "fuzzing",
        "unsafe",
        "race",
        "tcp",
        "udp",
        "dns",
        "whois",
        "code",
        "javascript",
        "websocket",
        "ssl",
        "workflows",
        "flow",
        "headless",
        "network",
        "file",
        "requests",
    }
)

INTEL_KEYS = ("product", "affected_versions", "fingerprint_hints", "exploit_prereq", "references")


# --------------------------------------------------------------------------
# 通用工具
# --------------------------------------------------------------------------


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def log(msg: str) -> None:
    print(f"[clue-pipeline] {msg}", file=sys.stderr, flush=True)


def one_line(text: Any, limit: Optional[int] = None) -> str:
    """强制单行：折叠换行/制表/控制字符。用于 YAML 注释、模板描述等嵌入点。

    多行 clue 曾导致生成的 YAML 顶层出现注入键（复核 P2），这里统一收敛。
    """
    s = str(text or "")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    if limit and len(s) > limit:
        s = s[: max(1, limit - 1)].rstrip() + "…"
    return s


def die(msg: str, code: int = 1) -> "None":
    print(f"[clue-pipeline] ERROR: {msg}", file=sys.stderr, flush=True)
    raise SystemExit(code)


def slugify(text: str, fallback: str = "clue") -> str:
    """ASCII slug; 非 ASCII 线索回退为短哈希,保证文件名安全。"""
    s = re.sub(r"[^a-zA-Z0-9]+", "-", (text or "").strip().lower()).strip("-")
    s = re.sub(r"-{2,}", "-", s)
    if len(s) > 48:
        s = s[:48].rstrip("-")
    if not s:
        s = hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:8]
    return s or fallback


def write_json(path: Path, obj: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    return path


def write_json_private(path: Path, obj: Any) -> Path:
    """明文/敏感 JSON：创建时就 0600（os.open 的 mode + fchmod），绝无 0644 窗口。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        os.chmod(path, 0o600)  # 兜底：即便 fchmod 不可用也收紧权限
    except OSError:
        pass
    return path


def read_json(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        die(f"缺少输入文件: {path}")
    except OSError as exc:
        die(f"无法读取 {path}: {exc}")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        die(f"JSON 解析失败 {path}: {exc}")


def read_json_object(path: Path, expect: str = "JSON 对象") -> Dict[str, Any]:
    """读取并强校验顶层为 object（复核 P3：list/标量输入不再 traceback）。"""
    data = read_json(path)
    if not isinstance(data, dict):
        die(f"{path} 顶层应为{expect},实际是 {type(data).__name__}")
    return data


def as_list(value: Any) -> List[str]:
    """把任意字段归一化为字符串列表。"""
    if value is None:
        return []
    if isinstance(value, str):
        parts = [p.strip() for p in re.split(r"[\n;]+", value) if p.strip()]
        return parts or ([value.strip()] if value.strip() else [])
    if isinstance(value, dict):
        for key in ("value", "url", "name", "text"):
            if key in value:
                return as_list(value[key])
        return [json.dumps(value, ensure_ascii=False)]
    if isinstance(value, (list, tuple, set)):
        out: List[str] = []
        for item in value:
            out.extend(as_list(item))
        return out
    return [str(value)]


def dedupe(items: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for item in items:
        key = item.strip()
        if key and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def which(cmd: str) -> Optional[str]:
    from shutil import which as _which

    return _which(cmd)


def run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    timeout: int = 600,
    stdin_text: Optional[str] = None,
    capture: bool = True,
) -> Tuple[int, str, str]:
    """执行外部命令并返回 (rc, stdout, stderr)。"""
    printable = " ".join(shlex.quote(str(c)) for c in cmd)
    log(f"$ {printable}" + (f"   (cwd={cwd})" if cwd else ""))
    try:
        proc = subprocess.run(
            [str(c) for c in cmd],
            cwd=str(cwd) if cwd else None,
            input=stdin_text,
            capture_output=capture,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired as exc:
        return 124, exc.stdout or "", (exc.stderr or "") + f"\n[timeout after {timeout}s]"


# --------------------------------------------------------------------------
# intel: 线索 -> 结构化漏洞情报 (本地 :4000 网关, OpenAI 兼容)
# --------------------------------------------------------------------------

INTEL_PROMPT_TEMPLATE = """你是漏洞情报分析员。基于你的安全知识,把下面的线索归一化为一条结构化漏洞情报。
线索: {clue}

只输出一个 JSON 对象,不要 markdown 代码块,不要解释文字。JSON 字段:
- product: string, 受影响产品全名(含厂商)
- affected_versions: array[string], 受影响版本区间(如 ">=19.2.0, <19.2.8")
- fingerprint_hints: array[string], 可用于资产测绘的指纹线索(页面标题/响应头/路径/特征串),最多 6 条
- exploit_prereq: array[string], 利用前提,最多 6 条
- references: array[string], 官方公告/分析文章 URL,不确定就用空数组,不要编造
每个数组最多 6 条,总输出控制在 400 token 内。"""


def call_gateway(
    messages: List[Dict[str, str]],
    *,
    gateway: str,
    model: str,
    timeout: int,
    max_tokens: int = 2000,
    temperature: float = 0.1,
) -> Dict[str, Any]:
    """调用 OpenAI 兼容 /v1/chat/completions。API key 只从环境读取,可选。"""
    url = gateway.rstrip("/") + "/v1/chat/completions"
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("SEC_LAB_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"), headers=headers
    )
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:800]
        die(f"网关返回 HTTP {exc.code}: {body}")
    except urllib.error.URLError as exc:
        die(
            f"无法连接网关 {url}: {exc.reason}。"
            "确认 sec-lab 网关已启动 (curl http://127.0.0.1:4000/v1/models)。"
        )
    except json.JSONDecodeError as exc:
        die(f"网关响应不是 JSON: {exc}")
    except (TimeoutError, OSError) as exc:
        die(f"网关请求超时或网络错误 ({url}): {type(exc).__name__}: {exc}")
    latency = round(time.time() - started, 2)
    try:
        choice = data["choices"][0]
    except (KeyError, IndexError, TypeError):
        die(f"网关响应缺少 choices: {str(data)[:500]}")
    content = (choice.get("message") or {}).get("content") or ""
    return {
        "content": content,
        "reasoning": (choice.get("message") or {}).get("reasoning_content") or "",
        "finish_reason": choice.get("finish_reason"),
        "usage": data.get("usage") or {},
        "model": data.get("model") or model,
        "latency_s": latency,
        "raw": data,
    }


def extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    """从可能带围栏/前后缀的模型输出中提取第一个合法 JSON 对象。"""
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    # 扫描配平的花括号,忽略字符串内的括号
    starts = [i for i, ch in enumerate(cleaned) if ch == "{"]
    for start in starts:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(cleaned)):
            ch = cleaned[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(cleaned[start : i + 1])
                    except json.JSONDecodeError:
                        break
                    if isinstance(obj, dict):
                        return obj
                    break
    return None


INTEL_FIELD_LIMITS = {
    "affected_versions": 8,
    "fingerprint_hints": 6,
    "exploit_prereq": 6,
    "references": 10,
}


def normalize_intel(obj: Dict[str, Any]) -> Dict[str, Any]:
    intel = {
        "product": one_line(obj.get("product") or "", limit=200),
        "affected_versions": dedupe(as_list(obj.get("affected_versions"))),
        "fingerprint_hints": dedupe(as_list(obj.get("fingerprint_hints"))),
        "exploit_prereq": dedupe(as_list(obj.get("exploit_prereq"))),
        "references": dedupe(as_list(obj.get("references"))),
    }
    missing = [k for k in INTEL_KEYS if not intel[k]]
    if not intel["product"]:
        die("intel 结果缺少 product 字段,无法继续 fingerprint")
    truncated = []
    for key, limit in INTEL_FIELD_LIMITS.items():
        if len(intel[key]) > limit:
            intel[key] = intel[key][:limit]
            truncated.append(key)
    intel["_meta"] = {
        "missing_fields": missing,
        "truncated_fields": truncated,
        "schema_version": SCHEMA_VERSION,
    }
    return intel


def intel_paths(out_dir: Path) -> Dict[str, Path]:
    return {
        "prompt": out_dir / "intel" / "prompt.txt",
        "response": out_dir / "intel" / "response.json",
        "intel": out_dir / "intel" / "intel.json",
    }


def stage_intel(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = intel_paths(out_dir)
    clue = " ".join(args.clue).strip()
    if not clue and not args.offline:
        die("intel: 线索不能为空 (用 --offline 复用已有结果时可不填)")

    prompt = INTEL_PROMPT_TEMPLATE.format(clue=clue)

    if args.offline:
        if not paths["intel"].exists():
            die(f"--offline 需要已有 intel 结果: {paths['intel']}")
        log(f"--offline: 复用 {paths['intel']},不调用网关")
        data = read_json_object(paths["intel"], "intel 对象")
        if not data.get("product"):
            die(f"--offline 读到的 {paths['intel']} 缺少 product 字段")
        data["_offline_reused_at"] = now_iso()
        return data

    paths["prompt"].parent.mkdir(parents=True, exist_ok=True)
    paths["prompt"].write_text(prompt + "\n", encoding="utf-8")
    log(f"线索: {clue}")
    log(f"网关: {args.gateway}  模型: {args.model}  prompt -> {paths['prompt']}")

    if args.dry_run:
        log("--dry-run: 只生成 prompt,不调用网关")
        return {"stage": "intel", "dry_run": True, "prompt_path": str(paths["prompt"]), "clue": clue}

    messages = [{"role": "user", "content": prompt}]
    call = call_gateway(
        messages,
        gateway=args.gateway,
        model=args.model,
        timeout=args.timeout,
        max_tokens=args.max_tokens,
    )
    parsed = extract_json_object(call["content"])

    if parsed is None:
        log("首次输出不是合法 JSON,发起一次修复请求")
        repair = messages + [
            {"role": "assistant", "content": call["content"]},
            {
                "role": "user",
                "content": "上面的输出不是合法 JSON。请只输出一个 JSON 对象,包含 product、"
                "affected_versions、fingerprint_hints、exploit_prereq、references 五个字段,"
                "不要 markdown 围栏,不要任何解释。",
            },
        ]
        call = call_gateway(
            repair,
            gateway=args.gateway,
            model=args.model,
            timeout=args.timeout,
            max_tokens=args.max_tokens,
        )
        parsed = extract_json_object(call["content"])
    if parsed is None:
        paths["response"].write_text(
            json.dumps(
                {"error": "unparseable model output", "content": call["content"], "at": now_iso()},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        die(f"模型输出无法解析为 JSON,原始响应已存 {paths['response']}")

    intel = normalize_intel(parsed)
    record = {
        "schema_version": SCHEMA_VERSION,
        "stage": "intel",
        "clue": clue,
        "generated_at": now_iso(),
        "gateway": args.gateway,
        "model_requested": args.model,
        "model_reported": call["model"],
        "latency_s": call["latency_s"],
        "usage": call["usage"],
        "finish_reason": call["finish_reason"],
        **{k: intel[k] for k in INTEL_KEYS},
        "_meta": intel["_meta"],
    }
    write_json(paths["intel"], record)
    paths["response"].write_text(
        json.dumps(
            {
                "content": call["content"],
                "reasoning_excerpt": (call["reasoning"] or "")[:4000],
                "finish_reason": call["finish_reason"],
                "usage": call["usage"],
                "model": call["model"],
                "saved_at": now_iso(),
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    log(f"intel -> {paths['intel']}  (product={record['product']})")
    return record


# --------------------------------------------------------------------------
# fingerprint: intel -> FOFA 查询(fq lint 校验) + nuclei 模板骨架
# --------------------------------------------------------------------------

FOFA_STOPWORDS = {
    "http", "https", "html", "html5", "body", "server", "header", "path", "paths",
    "page", "title", "meta", "css", "js", "json", "xml", "php", "asp", "jsp",
    "javascript", "webpack", "xhtml", "url", "uri", "登录", "页面", "响应",
    "路径", "特征", "指纹", "版本",
}


def product_short_name(product: str) -> str:
    """从产品全名提取一个用于 FOFA 值的关键词,如 'GitLab'。"""
    text = re.sub(r"[（(].*?[）)]", " ", product or "")
    text = text.split("/")[0]
    tokens = re.findall(r"[A-Za-z][A-Za-z0-9_.+-]{1,30}", text)
    if not tokens:
        # 全中文产品名: 取第一个非空片段
        tokens = [p for p in re.split(r"[\s,，、;；]+", text) if p]
    return tokens[0] if tokens else ""


def extract_hint_terms(hints: Sequence[str], limit: int = 8) -> List[str]:
    """从 fingerprint_hints 中抽取可放进 FOFA 值的字面量。"""
    terms: List[str] = []
    for hint in hints:
        quoted = re.findall(r"[\"“”']([^\"“”']{3,60})[\"“”']", hint)
        terms.extend(q.strip() for q in quoted)
        paths = re.findall(r"(/[A-Za-z0-9_\-./]{2,60})", hint)
        terms.extend(p.rstrip(".,;、") for p in paths)
        for word in re.findall(r"[A-Za-z][A-Za-z0-9_.+-]{3,30}", hint):
            if word.lower() not in FOFA_STOPWORDS:
                terms.append(word)
    cleaned = []
    for t in terms:
        t = t.strip().strip(".,;:。，；")
        if len(t) >= 3 and not t.lower().startswith("http"):
            cleaned.append(t)
    return dedupe(cleaned)[:limit]


def build_fofa_candidates(product: str, hints: Sequence[str]) -> List[Dict[str, str]]:
    """确定性构造候选 FOFA 查询,优先级从高到低。"""
    short = product_short_name(product)
    cands: List[Dict[str, str]] = []
    if short:
        cands.append({"kind": "app", "query": f'app="{short}"'})
        cands.append({"kind": "combined", "query": f'(app="{short}" || title="{short}")'})
        cands.append({"kind": "title", "query": f'title="{short}"'})
        cands.append({"kind": "body", "query": f'body="{short}"'})
    for term in extract_hint_terms(hints):
        if term.startswith("/"):
            cands.append({"kind": "hint-path", "query": f'body="{term}"'})
        else:
            cands.append({"kind": "hint-body", "query": f'body="{term}"'})
    # 去重且保留顺序
    seen, out = set(), []
    for c in cands:
        if c["query"] not in seen:
            seen.add(c["query"])
            out.append(c)
    return out


def lint_query(query: str, fq_cmd: str) -> Dict[str, Any]:
    """subprocess 调 `fq lint '<query>'`; rc!=0 或输出含 ✗ 视为不合法。"""
    rc, stdout, stderr = run_cmd([fq_cmd, "lint", query], timeout=60)
    output = (stdout or "") + (stderr or "")
    ok = rc == 0 and "✗" not in output
    warnings = [
        line.strip("  -")
        for line in output.splitlines()
        if line.strip().startswith("-")
    ]
    return {
        "ok": ok,
        "rc": rc,
        "warnings": [w.strip(" -") for w in warnings if w.strip(" -")],
        "detail": output.strip()[:1200],
    }


def _yaml_scalar(value: str) -> str:
    return json.dumps(str(value), ensure_ascii=False)


def _yaml_block(text: str, indent: int) -> str:
    pad = " " * indent
    return "\n".join(pad + line for line in (text or "").strip().splitlines())


def _safe_template_paths(hints: Sequence[str], limit: int = 3) -> List[str]:
    """从指纹线索里提取明确的 URL 路径。

    只接受紧跟空白/引号/冒号/顿号的路径，避免把 `meta/HTML` 里的 `/HTML`
    误当路径（复核 P5）；并过滤明显的静态资源扩展名。
    """
    paths = ["{{BaseURL}}/"]
    boundary = r"(?:(?<=[\s\"'（(：:，,、])|^)"
    for hint in hints:
        for p in re.findall(boundary + r"(/[A-Za-z0-9_\-./]{2,60})", hint):
            p = p.rstrip(".,;、")
            if re.search(r"\.(?:html?|css|js|json|xml|png|jpe?g|gif|svg|ico|woff2?)$", p, re.IGNORECASE):
                continue
            if p.startswith("/HTML") or p.startswith("/CSS") or p.startswith("/JS"):
                continue
            candidate = "{{BaseURL}}" + p
            if candidate not in paths and len(paths) < limit:
                paths.append(candidate)
    return paths


def _clue_for_template(text: Any, limit: int = 300) -> str:
    """单行化并截断 clue，但保证其中出现的 CVE 编号被保留。"""
    full = one_line(text)
    trimmed = one_line(full, limit=limit)
    missing = [cve for cve in re.findall(r"CVE-\d{4}-\d+", full) if cve not in trimmed]
    if missing:
        suffix = " ".join(dict.fromkeys(missing))
        base_limit = max(1, limit - len(suffix) - 1)
        trimmed = (one_line(trimmed, limit=base_limit) + " " + suffix).strip()
    return trimmed


# --------------------------------------------------------------------------
# 受影响版本区间 DSL
#
# 把线索里的版本区间（如 ">=3.4.0,<3.4.14"、"Spring Boot 3.5.0-3.5.11"）
# 编译成 nuclei 能校验、也能真正判定的 dsl matcher：
#   compare_versions(version, '>= 3.4.0', '< 3.4.14')
# 语义：逗号/空白分隔 = AND（同一个 compare_versions 调用），
#       `||` / `;` 分隔 = OR（多条 dsl 表达式）。
# 解析失败一律 fail-closed：不生成 matcher，并记录原因（避免误报）。
# --------------------------------------------------------------------------

VERSION_TOKEN_RE = re.compile(r"^v?[0-9]+(?:\.[0-9A-Za-z*]+)*(?:[-+][0-9A-Za-z.]+)?$")
VERSION_SCAN_RE = re.compile(
    r"\s*(>=|<=|!=|==|=|>|<|\^|~>)?\s*v?([0-9][0-9A-Za-z.*+]*(?:-[0-9A-Za-z.]+)?)"
)
# 简单区间简写: "3.5.0-3.5.11" / "3.5.0 - 3.5.11" / "3.5.0 to 3.5.11"
VERSION_HYPHEN_RANGE_RE = re.compile(
    r"^\s*v?([0-9][0-9A-Za-z.]*)\s*(?:-|~|to|thru|through|至|到)\s*v?([0-9][0-9A-Za-z.]*)\s*$",
    re.IGNORECASE,
)
VERSION_GROUP_SPLIT_RE = re.compile(r"\|\||[;；]")
# 允许 "Spring Boot 3.5.0-3.5.11" / "Version: 3.4" 这类带产品名前缀的写法；
# 前缀必须以空白或冒号结尾，避免把 "CVE-2024-1234" 误当版本区间。
VERSION_PREFIX_RE = re.compile(
    r"^[^0-9<>=!]{1,60}?(?=\s|[:：])\s*[:：]?\s*((?:>=|<=|!=|==|=|>|<)?\s*v?[0-9].*)$"
)
VERSION_LABEL_RE = re.compile(
    r"^(?:affected\s*versions?|version\s*range|versions?|affected|受影响版本|版本)\s*[:：]?\s*",
    re.IGNORECASE,
)
VERSION_TRANSLATE = str.maketrans(
    {
        "＜": "<",
        "＞": ">",
        "＝": "=",
        "，": ",",
        "、": ",",
        "；": ";",
        "（": "(",
        "）": ")",
        "–": "-",
        "—": "-",
        "～": "~",
        "－": "-",
        "．": ".",
        "。": ".",
        "：": ":",
        "\u3000": " ",
    }
    | {chr(0xFF10 + i): str(i) for i in range(10)}
)
VERSION_OPS = frozenset({">=", "<=", "!=", "==", "=", ">", "<"})


def normalize_version_spec(text: Any) -> str:
    """全角→半角，压缩空白，去掉 "Affected versions:" 之类标签。"""
    if not isinstance(text, str):
        text = str(text or "")
    text = text.translate(VERSION_TRANSLATE)
    text = re.sub(r"\s+", " ", text).strip()
    text = VERSION_LABEL_RE.sub("", text).strip()
    return text.strip(" \t,;")


def _version_numbers(value: str) -> List[int]:
    head = re.split(r"[-+]", value, maxsplit=1)[0]
    return [int(part) for part in head.split(".") if part.isdigit()]


def _version_key(value: str) -> Tuple[int, int, int, int]:
    nums = _version_numbers(value)[:4]
    nums += [0] * (4 - len(nums))
    return (nums[0], nums[1], nums[2], nums[3])


def _pad_version(value: str) -> str:
    """nuclei compare_versions 要 semver-ish：1.2 → 1.2.0（带预发布后缀则原样保留）。"""
    if re.search(r"[-+]", value):
        return value
    parts = value.split(".")
    while len(parts) < 3:
        parts.append("0")
    return ".".join(parts)


def _expand_wildcard(value: str) -> Optional[List[Tuple[str, str]]]:
    """3.4.x / 3.4.* / 3.* → 等价闭开区间。"""
    if re.search(r"[-+]", value):
        return None
    parts = value.split(".")
    for index, part in enumerate(parts):
        if part.lower() not in ("x", "*"):
            continue
        if index == 0:
            return []  # 全域通配: 不产生版本约束
        base = [int(p) if p.isdigit() else 0 for p in parts[:index]]
        while len(base) < 3:
            base.append(0)
        upper = list(base)
        upper[index - 1] += 1
        for tail in range(index, 3):
            upper[tail] = 0
        return [
            (">=", ".".join(str(n) for n in base)),
            ("<", ".".join(str(n) for n in upper)),
        ]
    return None


def _parse_version_group(text: str) -> Optional[List[Tuple[str, str]]]:
    """解析单个 AND 组：一组比较器，或一个 "a-b" 区间简写。"""
    text = text.strip().strip("()[]")
    if not text:
        return None
    prefixed = VERSION_PREFIX_RE.match(text)
    if prefixed:
        text = prefixed.group(1).strip()

    match = VERSION_HYPHEN_RANGE_RE.match(text)
    if match:
        low, high = match.group(1), match.group(2)
        if VERSION_TOKEN_RE.match(low) and VERSION_TOKEN_RE.match(high):
            low, high = _pad_version(low), _pad_version(high)
            if _version_key(low) <= _version_key(high):
                return [(">=", low), ("<=", high)]
            return None  # 反向区间判为坏输入

    comparators: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        scan = VERSION_SCAN_RE.match(text, pos)
        if not scan:
            return None
        op, version = scan.group(1), scan.group(2)
        pos = scan.end()
        while pos < len(text) and text[pos] in " \t,":
            pos += 1
        if op is not None and op not in VERSION_OPS:
            return None  # ^ / ~> 等语义不明确，拒绝生成 matcher
        expanded = _expand_wildcard(version)
        if expanded is not None:
            if expanded and op not in (None, "=", "=="):
                return None
            comparators.extend(expanded)
            continue
        if not VERSION_TOKEN_RE.match(version):
            return None
        comparators.append((op or "=", _pad_version(version)))
    return comparators or None


def parse_version_range(spec: Any) -> List[List[Tuple[str, str]]]:
    """解析区间文本 → [[(op, version), ...], ...]；外层 OR，内层 AND。"""
    groups: List[List[Tuple[str, str]]] = []
    for raw in VERSION_GROUP_SPLIT_RE.split(normalize_version_spec(spec)):
        group = _parse_version_group(raw)
        if group:
            seen: Set[Tuple[str, str]] = set()
            unique = [c for c in group if not (c in seen or seen.add(c))]
            groups.append(unique)
    return groups


def compile_version_dsl(groups: Sequence[Sequence[Tuple[str, str]]], extractor: str = "version") -> List[str]:
    """编译成 nuclei dsl 表达式（同一组 AND，多条表达式 OR）。"""
    exprs: List[str] = []
    for group in groups:
        if not group:
            continue
        args = ", ".join(f"'{op} {version}'" for op, version in group)
        exprs.append(f"compare_versions({extractor}, {args})")
    return exprs


def affected_version_specs(record: Dict[str, Any]) -> List[str]:
    """从 intel 记录里收集区间文本（兼容字符串/列表/多个别名键）。"""
    specs: List[str] = []
    for key in ("affected_versions", "affected", "versions", "version_range"):
        for item in as_list(record.get(key)):
            text = one_line(item, limit=200)
            if text and text not in specs:
                specs.append(text)
    return specs


def build_version_plan(specs: Sequence[str], extractor: str = "version") -> Dict[str, Any]:
    """区间文本 → {groups, dsl, matcher, used_specs, rejected_specs}。"""
    groups: List[List[Tuple[str, str]]] = []
    used: List[str] = []
    rejected: List[str] = []
    for spec in specs:
        parsed = parse_version_range(spec)
        if parsed:
            groups.extend(parsed)
            text = one_line(spec, limit=120)
            if text not in used:
                used.append(text)
        else:
            text = one_line(spec, limit=120)
            if text not in rejected:
                rejected.append(text)
    dsl = compile_version_dsl(groups, extractor)
    plan: Dict[str, Any] = {
        "extractor": extractor,
        "source_specs": [one_line(s, limit=200) for s in specs],
        "used_specs": used,
        "rejected_specs": rejected,
        "groups": [[list(pair) for pair in group] for group in groups],
        "dsl": dsl,
        "matcher": {"type": "dsl", "dsl": list(dsl)} if dsl else None,
    }
    return plan


def _template_context(record: Dict[str, Any]) -> Dict[str, Any]:
    """把 intel 记录整理成两份模板共用的上下文（单行化，防 YAML 注入）。"""
    clue = _clue_for_template(record.get("clue") or "")
    product = one_line(record.get("product") or "unknown product", limit=200)
    cve = re.findall(r"CVE-\d{4}-\d+", clue)
    short_name = product_short_name(product) or "clue"
    slug = slugify(f"{short_name} {cve[0] if cve else ''}")[:60]
    base = f"clue-{slug}" if slug else "clue"
    base = re.sub(r"[^a-z0-9-]", "-", base.lower())
    base = re.sub(r"-{2,}", "-", base).strip("-")
    tags = ["fingerprint", "detection"]
    if cve:
        tags = ["cve", cve[0].split("-")[1], "fingerprint", "detection"]
    if short_name and re.match(r"[A-Za-z0-9_-]+$", short_name):
        tags.insert(0, short_name.lower())
    return {
        "clue": clue,
        "product": product,
        "base": base or "clue",
        "short": one_line(product_short_name(product) or product, limit=80),
        "paths": _safe_template_paths(
            [one_line(h, limit=300) for h in as_list(record.get("fingerprint_hints"))]
        ),
        "versions": [one_line(v, limit=120) for v in as_list(record.get("affected_versions"))],
        "version_plan": build_version_plan(affected_version_specs(record)),
        "references": [one_line(r, limit=300) for r in as_list(record.get("references"))],
        "tags": tags,
    }


def _render_template(
    ctx: Dict[str, Any], *, template_id: str, role: str, dsl: Sequence[str]
) -> str:
    """渲染只读 GET 模板；role=fingerprint 不含 DSL，role=affected 含 DSL。"""
    clue = ctx["clue"]
    short = ctx["short"]
    paths = ctx["paths"]
    references = ctx["references"]
    version_plan = ctx["version_plan"]

    description_lines = [
        "Safe read-only GET template generated by tools/clue-pipeline.",
        f"Clue: {one_line(clue, limit=280)}",
        f"Product: {one_line(ctx['product'], limit=180)}",
    ]
    if ctx["versions"]:
        description_lines.append("Affected versions: " + one_line(" ; ".join(ctx["versions"]), limit=280))
    description_lines.append("Only read-only GET requests are sent; no exploitation payload is included.")
    if role == "affected":
        description_lines.append(
            "Role: NARROW version pass — fingerprint match AND affected-version range (from: "
            + one_line(" ; ".join(version_plan["used_specs"]), limit=200)
            + "). A hit means the extracted version is inside the affected range;"
        )
        description_lines.append("a target that shows no version number does not match this template by design.")
    else:
        description_lines += [
            "Role: WIDE fingerprint pass — status 200 + product keyword only, no version filter,",
            "so a target that exposes the product without a version number still matches.",
            "The version-range check lives in the '-affected' template.",
        ]

    lines: List[str] = [
        "# generated by tools/clue-pipeline/pipeline.py — SAFE fingerprint skeleton (GET only)",
        f"# clue: {clue}",
        f"# role: {role}",
        f"id: {template_id}",
        "",
        "info:",
        f"  name: {_yaml_scalar(short + (' — affected version check (clue-pipeline)' if role == 'affected' else ' — safe fingerprint (clue-pipeline)'))}",
        '  author: "clue-pipeline"',
        "  severity: info",
        "  description: |",
        _yaml_block("\n".join(description_lines), 4),
        "  reference:",
    ]
    if references:
        for ref in references[:10]:
            lines.append(f"    - {_yaml_scalar(ref)}")
    else:
        lines.append('    - "https://nvd.nist.gov/vuln/search"')
    lines += [
        "  metadata:",
        f"    max-request: {len(paths)}",
        "    verified: false",
        '    generated-by: "tools/clue-pipeline"',
        f"    role: {_yaml_scalar(role)}",
        f'  tags: {_yaml_scalar(",".join(ctx["tags"]))}',
        "",
        "http:",
        "  - method: GET",
        "    path:",
    ]
    for path in paths:
        lines.append(f"      - {_yaml_scalar(path)}")
    lines += [
        "    stop-at-first-match: true",
        "    matchers-condition: and",
        "    matchers:",
        "      - type: status",
        "        status:",
        "          - 200",
        "      - type: word",
        "        part: body",
        "        words:",
        f"          - {_yaml_scalar(short)}",
        "        condition: or",
    ]
    if dsl:
        lines += [
            "      - type: dsl",
            "        dsl:",
        ]
        for expr in dsl:
            lines.append(f"          - {_yaml_scalar(expr)}")
    lines += [
        "    extractors:",
        "      - type: regex",
        "        name: version",
        "        internal: true",
        "        group: 1",
        "        regex:",
        "          - '\\b([0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2}(?:-ee|-ce)?)\\b'",
        "",
    ]
    return "\n".join(lines)


def generate_nuclei_template(record: Dict[str, Any]) -> Tuple[str, str]:
    """宽指纹模板（纯指纹，不含版本 DSL）：有指纹无版本号的目标也能命中。

    注意：clue/product/hints/references 全部经 one_line() 收敛为单行，
    防止多行 clue 把后续行写进 YAML 顶层造成注入/语法错误（复核 P2）。
    """
    ctx = _template_context(record)
    template_id = f"{ctx['base']}-fingerprint"
    return template_id, _render_template(ctx, template_id=template_id, role="fingerprint", dsl=[])


def generate_affected_template(record: Dict[str, Any]) -> Tuple[str, str]:
    """窄版本模板（指纹 + compare_versions DSL）：解析不出区间时返回 ("", "")。"""
    ctx = _template_context(record)
    dsl = list(ctx["version_plan"]["dsl"])
    if not dsl:
        return "", ""
    template_id = f"{ctx['base']}-affected"
    return template_id, _render_template(ctx, template_id=template_id, role="affected", dsl=dsl)


def fingerprint_paths(out_dir: Path) -> Dict[str, Path]:
    return {
        "fingerprint": out_dir / "fingerprint" / "fingerprint.json",
        "templates": out_dir / "nuclei",
    }


def stage_fingerprint(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = fingerprint_paths(out_dir)
    intel_file = Path(args.intel).resolve() if args.intel else intel_paths(out_dir)["intel"]
    record = read_json_object(intel_file, "intel 对象")
    if "intel" in record and isinstance(record["intel"], dict):
        record = {**record, **record["intel"]}
    affected_override = [one_line(v, limit=200) for v in (getattr(args, "affected", None) or []) if one_line(v)]
    if affected_override:
        record = {**record, "affected_versions": affected_override}

    product = one_line(args.product or record.get("product") or "")
    hints = [one_line(h) for h in as_list(record.get("fingerprint_hints"))]
    if not product:
        die("fingerprint: intel 记录缺少 product (可用 --product 覆盖)")

    fq_cmd = args.fq or DEFAULT_FQ
    if args.skip_lint:
        log("--skip-lint: 不调用 fq lint(不推荐)")
        lint_results = {c["query"]: {"ok": True, "skipped": True} for c in build_fofa_candidates(product, hints)}
    else:
        if not which(fq_cmd):
            die(f"找不到 fq 命令 ({fq_cmd}); 用 --fq 指定路径,或 --skip-lint")
        lint_results = {}

    candidates = build_fofa_candidates(product, hints)
    if args.llm_queries:
        log("--llm-queries: 追加一次网关调用生成候选 FOFA 查询")
        llm_prompt = (
            "你是资产测绘专家。基于以下漏洞情报,给出 3-5 条可以直接在 FOFA 上执行的查询语句。"
            "只输出 JSON 数组,每个元素是字符串,不要解释。\n\n"
            + json.dumps({k: record.get(k) for k in INTEL_KEYS}, ensure_ascii=False, indent=2)
        )
        try:
            call = call_gateway(
                [{"role": "user", "content": llm_prompt}],
                gateway=args.gateway,
                model=args.model,
                timeout=args.timeout,
                max_tokens=800,
            )
            raw = call["content"].strip()
            raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw)
            suggested = json.loads(raw)
            if isinstance(suggested, list):
                for q in suggested:
                    if isinstance(q, str) and q.strip():
                        candidates.append({"kind": "llm", "query": q.strip()})
        except (SystemExit, json.JSONDecodeError, TypeError) as exc:
            log(f"--llm-queries 失败,忽略: {exc}")

    # 去重 + lint
    seen, queries = set(), []
    for cand in candidates:
        if cand["query"] in seen:
            continue
        seen.add(cand["query"])
        item = dict(cand)
        if not args.skip_lint:
            item["lint"] = lint_query(cand["query"], fq_cmd)
            lint_results[cand["query"]] = item["lint"]
        else:
            item["lint"] = {"ok": True, "skipped": True}
        queries.append(item)

    valid = [q for q in queries if q["lint"].get("ok")]
    if not valid:
        die("fingerprint: 所有候选 FOFA 查询都未通过 fq lint,检查 intel 指纹线索或使用 --product")

    selected = valid[: max(1, args.max_queries)]
    version_plan = build_version_plan(affected_version_specs(record))
    template_record = {**record, "product": product, "clue": args.clue or record.get("clue", "")}
    templates_dir = Path(args.templates_dir).resolve() if args.templates_dir else paths["templates"]
    templates_dir.mkdir(parents=True, exist_ok=True)

    # 双模板：宽指纹（无 DSL，有指纹无版本号也命中）+ 窄版本（带 compare_versions DSL）
    fp_id, fp_text = generate_nuclei_template(template_record)
    aff_id, aff_text = generate_affected_template(template_record)
    planned: List[Tuple[str, str, str, List[str]]] = [("fingerprint", fp_id, fp_text, [])]
    if aff_text:
        planned.append(("affected", aff_id, aff_text, list(version_plan["dsl"])))

    nuclei_cmd = args.nuclei or DEFAULT_NUCLEI
    template_entries: List[Dict[str, Any]] = []
    for role, tid, text, dsl in planned:
        template_file = templates_dir / f"{tid}.yaml"
        template_file.write_text(text, encoding="utf-8")
        log(f"nuclei 模板骨架 ({role}) -> {template_file}")
        entry_validate: Dict[str, Any] = {
            "validated": False,
            "skipped": bool(args.skip_template_validate),
        }
        if not args.skip_template_validate:
            if which(nuclei_cmd):
                rc, stdout, stderr = run_cmd(
                    [nuclei_cmd, "-t", str(template_file), "-validate", "-nc", "-duc"], timeout=120
                )
                entry_validate = {
                    "validated": rc == 0,
                    "rc": rc,
                    "detail": ((stdout or "") + (stderr or "")).strip()[-1500:],
                }
                if rc != 0:
                    log(f"警告: nuclei -validate 未通过 ({role}),模板仍已落盘供人工修订")
            else:
                entry_validate = {"validated": False, "detail": f"nuclei 未安装 ({nuclei_cmd})"}
        template_entries.append(
            {
                "role": role,
                "id": tid,
                "path": str(template_file),
                "version_dsl": list(dsl),
                "validation": entry_validate,
            }
        )

    validate = {
        "validated": bool(template_entries)
        and all(entry["validation"].get("validated") for entry in template_entries),
        "skipped": bool(args.skip_template_validate),
        "per_template": [
            {"role": entry["role"], "id": entry["id"], **entry["validation"]}
            for entry in template_entries
        ],
    }
    fp_entry = template_entries[0]
    template_id, template_file = fp_entry["id"], Path(fp_entry["path"])
    aff_entry = next((entry for entry in template_entries if entry["role"] == "affected"), None)

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "stage": "fingerprint",
        "generated_at": now_iso(),
        "clue": args.clue or record.get("clue", ""),
        "product": product,
        "intel_path": str(intel_file),
        "slug": slugify(product),
        "fofa": {
            "query_tool": fq_cmd,
            "lint_performed": not args.skip_lint,
            "candidates": queries,
            "selected": [q["query"] for q in selected],
        },
        "nuclei": {
            "template_id": template_id,
            "template_path": str(template_file),
            "templates_dir": str(templates_dir),
            "affected_template_id": (aff_entry["id"] if aff_entry else ""),
            "affected_template_path": (aff_entry["path"] if aff_entry else ""),
            "templates": template_entries,
            "severity": "info",
            "safe_get_only": True,
            "dual_template": True,
            "version_dsl": version_plan,
            "validation": validate,
        },
        "intel_summary": {k: record.get(k) for k in INTEL_KEYS},
    }
    write_json(paths["fingerprint"], artifact)
    log(f"fingerprint -> {paths['fingerprint']}")
    return artifact


# --------------------------------------------------------------------------
# census: FOFA 采集 (subprocess: frs export)
# --------------------------------------------------------------------------


def census_paths(out_dir: Path) -> Dict[str, Path]:
    return {
        "targets": out_dir / "census" / "targets.json",
        "work": out_dir / "census" / "work",
    }


def asset_to_target(asset: Dict[str, Any], source_query: str) -> Dict[str, Any]:
    hostname = str(asset.get("hostname") or asset.get("ip") or "").strip()
    port = str(asset.get("port") or "").strip()
    proto = str(asset.get("protocol") or "").lower().strip()
    scheme = proto if proto in ("http", "https") else ("https" if port in ("443", "8443") else "http")
    url = str(asset.get("link") or "").strip()
    if not url and hostname:
        url = f"{scheme}://{hostname}" + (f":{port}" if port and port not in ("80", "443") else "")
    return {
        "url": url,
        "host": f"{hostname}:{port}" if hostname and port else hostname,
        "hostname": hostname,
        "ip": str(asset.get("ip") or ""),
        "port": port,
        "protocol": proto,
        "title": str(asset.get("title") or ""),
        "country": str(asset.get("country") or ""),
        "server": str(asset.get("server") or ""),
        "signature": str(asset.get("signature") or f"{hostname}:{port}"),
        "source_query": source_query,
    }


def load_targets_from_file(path: Path) -> List[Dict[str, Any]]:
    """读取 URL/host 列表或 frs JSON。

    所有坏输入（缺失文件/坏 JSON/越界端口/不可解析主机）都以 die() 退出，
    不再抛 traceback（复核 P3）。
    """
    path = Path(path)
    if not path.exists():
        die(f"目标文件不存在: {path}")
    if path.is_dir():
        die(f"目标路径是目录,需要文件: {path}")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        die(f"无法读取目标文件 {path}: {exc}")
    text = text.strip()
    if not text:
        die(f"目标文件为空: {path}")

    targets: List[Dict[str, Any]] = []
    invalid = 0

    if text.lstrip().startswith(("[", "{")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            die(f"目标文件 JSON 解析失败 {path}: {exc}")
        if isinstance(data, dict):
            data = data.get("targets") or data.get("assets") or []
        if not isinstance(data, list):
            die(f"目标文件 {path} 的 JSON 顶层应为数组或含 targets/assets 的对象")
        for asset in data:
            if isinstance(asset, str):
                asset = {"link": asset}
            if not isinstance(asset, dict):
                invalid += 1
                continue
            try:
                target = asset_to_target(asset, str(path))
            except (TypeError, ValueError) as exc:
                invalid += 1
                log(f"跳过无效资产记录: {type(exc).__name__}: {exc}")
                continue
            if target["url"]:
                targets.append(target)
            else:
                invalid += 1
        if not targets:
            die(f"目标文件没有任何可用目标: {path} (跳过 {invalid} 条无效记录)")
        if invalid:
            log(f"目标文件 {path}: 忽略 {invalid} 条无效记录")
        return targets

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        url = line if "://" in line else f"http://{line}"
        try:
            parsed = urllib.parse.urlparse(url)
            port = parsed.port
        except ValueError as exc:
            invalid += 1
            log(f"跳过非法目标 {line!r}: {exc}")
            continue
        if not parsed.hostname:
            invalid += 1
            log(f"跳过无主机目标: {line!r}")
            continue
        targets.append(
            {
                "url": url,
                "host": parsed.netloc,
                "hostname": parsed.hostname,
                "ip": "",
                "port": str(port or ""),
                "protocol": parsed.scheme,
                "title": "",
                "country": "",
                "server": "",
                "signature": parsed.netloc,
                "source_query": str(path),
            }
        )
    if not targets:
        die(f"目标文件没有可用目标: {path} (跳过 {invalid} 条)")
    if invalid:
        log(f"目标文件 {path}: 忽略 {invalid} 条无效记录")
    return targets


def stage_census(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = census_paths(out_dir)
    paths["work"].mkdir(parents=True, exist_ok=True)

    queries: List[str] = []
    if args.query:
        queries = list(args.query)
    elif args.from_file:
        pass
    else:
        fp_file = Path(args.fingerprint).resolve() if args.fingerprint else fingerprint_paths(out_dir)["fingerprint"]
        fp = read_json(fp_file)
        fofa = fp.get("fofa") or {}
        raw_queries = fofa.get("selected") or fofa.get("candidates") or []
        queries = [q if isinstance(q, str) else str((q or {}).get("query") or "") for q in raw_queries]
        queries = [q for q in queries if q]
        if not queries:
            die(f"census: {fp_file} 中没有可用 FOFA 查询,用 --query 指定")

    size = max(1, min(int(args.size), 100))
    context: Dict[str, str] = {"clue": args.clue, "product": ""}
    fp_file = fingerprint_paths(out_dir)["fingerprint"]
    if not args.fingerprint and fp_file.exists():
        try:
            fp_data = read_json(fp_file)
            context["clue"] = context["clue"] or fp_data.get("clue") or ""
            context["product"] = fp_data.get("product") or ""
        except SystemExit:
            pass
    frs_cmd = args.frs or DEFAULT_FRS
    targets: List[Dict[str, Any]] = []
    query_records: List[Dict[str, Any]] = []

    if args.from_file:
        src = Path(args.from_file).resolve()
        if not src.exists():
            die(f"census: --from-file 不存在: {src}")
        targets = load_targets_from_file(src)
        query_records.append({"source": str(src), "count": len(targets), "mode": "from-file"})
        log(f"从文件载入 {len(targets)} 个目标: {src}")
    else:
        if not args.dry_run and not which(frs_cmd):
            die(f"census: 找不到 frs 命令 ({frs_cmd}); 用 --frs 指定路径,或 --dry-run / --from-file")
        for idx, query in enumerate(queries[: max(1, args.max_queries)]):
            digest = hashlib.sha256(query.encode("utf-8")).hexdigest()[:10]
            export_file = paths["work"] / f"fofa-{idx:02d}-{digest}.json"
            cmd = [
                frs_cmd,
                "export",
                "--query",
                query,
                "--size",
                str(size),
                "--format",
                "json",
                "--raw",
                "--to",
                str(export_file),
            ]
            if args.dry_run:
                log(f"--dry-run: 将执行 {shlex.join(cmd)}  (cwd={paths['work']})")
                query_records.append(
                    {"query": query, "count": 0, "dry_run": True, "cmd": shlex.join(cmd), "output": str(export_file)}
                )
                continue
            rc, stdout, stderr = run_cmd(cmd, cwd=paths["work"], timeout=args.timeout)
            record: Dict[str, Any] = {"query": query, "rc": rc, "ok": True, "output": str(export_file)}
            if rc != 0 or not export_file.exists():
                detail = (stderr or stdout or "").strip()[-1200:] or f"frs 退出码 {rc},未产出结果文件"
                record.update({"ok": False, "count": 0, "error": detail})
                log(f"FOFA 采集失败 (rc={rc}) 查询: {query}")
                query_records.append(record)
                continue
            try:
                assets = json.loads(export_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                record.update({"ok": False, "count": 0, "error": f"JSON 解析失败: {exc}"})
                query_records.append(record)
                continue
            if isinstance(assets, dict):
                assets = assets.get("assets") or assets.get("targets") or []
            added = 0
            for asset in assets:
                if not isinstance(asset, dict):
                    continue
                target = asset_to_target(asset, query)
                if target["url"]:
                    targets.append(target)
                    added += 1
            record.update({"count": added, "stdout_tail": (stdout or "").strip()[-400:]})
            query_records.append(record)
            log(f"FOFA 查询命中 {added} 条: {query}")

    # 按 signature 去重
    seen, uniq = set(), []
    for t in targets:
        key = t.get("signature") or t.get("url")
        if key in seen:
            continue
        seen.add(key)
        uniq.append(t)

    executed = [r for r in query_records if r.get("query") and not r.get("dry_run")]
    failed = [r for r in executed if not r.get("ok", True)]
    all_failed = bool(executed) and len(failed) == len(executed)

    write_json(
        paths["targets"],
        {
            "schema_version": SCHEMA_VERSION,
            "stage": "census",
            "ok": not all_failed,
            "dry_run": bool(args.dry_run),
            "generated_at": now_iso(),
            "clue": context["clue"],
            "product": context["product"],
            "size_limit_per_query": size,
            "query_records": query_records,
            "query_failed": len(failed),
            "query_executed": len(executed),
            "total": len(uniq),
            "targets": uniq,
        },
    )
    if args.dry_run:
        log(f"--dry-run: 仅写计划 {paths['targets']} (未执行采集)")
    else:
        log(f"census -> {paths['targets']} ({len(uniq)} 个去重目标)")

    result: Dict[str, Any] = {
        "stage": "census",
        "ok": not all_failed,
        "dry_run": bool(args.dry_run),
        "queries": [r.get("query") for r in query_records if r.get("query")],
        "query_records": query_records,
        "query_failed": len(failed),
        "query_executed": len(executed),
        "total": len(uniq),
        "targets_path": str(paths["targets"]),
        "targets": uniq,
    }
    if all_failed:
        log(f"census: 全部 {len(executed)} 条查询失败,标记 ok=false 并返回非零退出码")
        result["_exit_code"] = 1
    return result


# --------------------------------------------------------------------------
# verify: nuclei 无害验证 (subprocess: nuclei)
# --------------------------------------------------------------------------


def verify_paths(out_dir: Path) -> Dict[str, Path]:
    return {
        "dir": out_dir / "verify",
        "targets_txt": out_dir / "verify" / "targets.txt",
        "results": out_dir / "verify" / "results.jsonl",
        "affected": out_dir / "verify" / "affected.json",
    }


class TemplateParseError(ValueError):
    """YAML 子集解析失败（fail-closed：解析不了的模板一律跳过）。"""


_BLOCK_MAP_SCALAR_RE = re.compile(r"^(?P<head>[^|>]*?):\s*[|>][-+]?[0-9]*\s*$")
_BLOCK_SEQ_SCALAR_RE = re.compile(r"^-\s*[|>][-+]?[0-9]*\s*$")
_FLOW_CHARS = "{}[]"


def _strip_inline_comment(text: str) -> str:
    """去掉引号外的行内注释（` #...`）。"""
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i]
        i += 1
    return text


_YAML_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\u0085",
    "_": "\u00a0",
    "L": "\u2028",
    "P": "\u2029",
}


def _decode_double_quoted(body: str) -> str:
    """解码 YAML 双引号标量的全部标准转义；未知/不完整转义一律 fail-closed。

    复核三审发现 `"X-HTTP-Method-\\u004fverride"` 可绕过头部黑名单：
    nuclei 会解码 `\\u004f` 为 `O`，审计也必须用同一视角比较。
    """
    out: List[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= len(body):
            raise TemplateParseError("双引号转义不完整")
        esc = body[i]
        i += 1
        if esc in _YAML_ESCAPES:
            out.append(_YAML_ESCAPES[esc])
            continue
        if esc in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[esc]
            digits = body[i : i + width]
            if len(digits) != width or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
                raise TemplateParseError(f"非法的 \\{esc} 转义")
            code = int(digits, 16)
            if esc in ("u", "U") and (0xD800 <= code <= 0xDFFF or code > 0x10FFFF):
                raise TemplateParseError(f"非法的 Unicode 码点: \\{esc}{digits}")
            out.append(chr(code))
            i += width
            continue
        raise TemplateParseError(f"不支持的 YAML 转义 \\{esc}")
    return "".join(out)


def _unquote_scalar(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
        body = text[1:-1]
        if text[0] == '"':
            return _decode_double_quoted(body)
        return body.replace("''", "'")
    return text


class _YamlSubsetParser:
    """严格 YAML 子集解析器（纯 stdlib）。

    支持：block mapping/sequence、简单/引号标量、`|`/`>` 块标量（内容丢弃）、
          单行 flow `{}`/`[]`（递归展开）、引号键（规范化）。
    拒绝（fail-closed）：多文档、tab 缩进、anchor/alias/merge/tag、重复键、
          flow 之外的 `{}`/`[]`、块标量之外的多行标量、无法解析的构造。
    """

    def __init__(self, text: str, source: str = "<template>"):
        self.source = source
        self.tokens: List[Tuple[int, str, int]] = self._tokenize(text)
        self.i = 0

    # ----- tokenizer -----
    def _tokenize(self, text: str) -> List[Tuple[int, str, int]]:
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        tokens: List[Tuple[int, str, int]] = []
        idx = 0
        first_content = True
        while idx < len(lines):
            raw = lines[idx]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                idx += 1
                continue
            lead = raw[: len(raw) - len(raw.lstrip())]
            if "\t" in lead:
                raise TemplateParseError(f"line {idx + 1}: tab 缩进不被支持")
            indent = len(lead)
            content = stripped
            if content.startswith("%"):
                raise TemplateParseError(f"line {idx + 1}: YAML 指令不被支持")
            if content in ("---", "...") or content.startswith("--- "):
                if first_content and content == "---":
                    first_content = False
                    idx += 1
                    continue
                raise TemplateParseError(f"line {idx + 1}: 多文档 YAML 不被支持")
            first_content = False

            # 块标量：把 `key: |` / `- |` 归一成 null，内容整体丢弃
            map_match = _BLOCK_MAP_SCALAR_RE.match(content)
            if map_match or _BLOCK_SEQ_SCALAR_RE.match(content):
                if _BLOCK_SEQ_SCALAR_RE.match(content):
                    content = "- null"
                else:
                    content = map_match.group("head").rstrip() + ": null"
                j = idx + 1
                while j < len(lines):
                    nxt = lines[j]
                    if not nxt.strip():
                        j += 1
                        continue
                    nindent = len(nxt) - len(nxt.lstrip(" "))
                    if nindent > indent:
                        j += 1
                        continue
                    break
                tokens.append((indent, content, idx + 1))
                idx = j
                continue

            tokens.append((indent, content, idx + 1))
            idx += 1
        return tokens

    # ----- block parsing -----
    def parse(self) -> Any:
        if not self.tokens:
            raise TemplateParseError("空模板")
        value, idx = self._parse_block(0, self.tokens[0][0])
        if idx != len(self.tokens):
            raise TemplateParseError(f"line {self.tokens[idx][2]}: 多余的顶层内容")
        return value

    def _parse_block(self, idx: int, indent: int) -> Tuple[Any, int]:
        content = self.tokens[idx][1]
        if content == "-" or content.startswith("- "):
            return self._parse_seq(idx, indent)
        return self._parse_map(idx, indent)

    def _parse_map(self, idx: int, indent: int, seed: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], int]:
        result: Dict[str, Any] = dict(seed or {})
        while idx < len(self.tokens) and self.tokens[idx][0] == indent:
            _, content, lineno = self.tokens[idx]
            if content == "-" or content.startswith("- "):
                raise TemplateParseError(f"line {lineno}: mapping 中混入序列")
            split = self._split_key(content, lineno)
            if split is None:
                raise TemplateParseError(f"line {lineno}: 无法解析的 mapping 行")
            raw_key, rest = split
            key = self._normalize_key(raw_key, lineno)
            if key in result:
                raise TemplateParseError(f"line {lineno}: 重复键 {key!r}")
            rest = rest.strip()
            idx += 1
            if rest == "":
                if idx < len(self.tokens) and self.tokens[idx][0] > indent:
                    value, idx = self._parse_block(idx, self.tokens[idx][0])
                else:
                    value = None
            else:
                value = self._parse_value(rest, lineno)
            result[key] = value
        if idx < len(self.tokens) and self.tokens[idx][0] > indent:
            raise TemplateParseError(f"line {self.tokens[idx][2]}: 非预期缩进")
        return result, idx

    def _parse_seq(self, idx: int, indent: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while idx < len(self.tokens) and self.tokens[idx][0] == indent:
            _, content, lineno = self.tokens[idx]
            if not (content == "-" or content.startswith("- ")):
                raise TemplateParseError(f"line {lineno}: 序列中混入 mapping")
            item = content[1:].strip()
            idx += 1
            if item == "":
                if idx < len(self.tokens) and self.tokens[idx][0] > indent:
                    value, idx = self._parse_block(idx, self.tokens[idx][0])
                else:
                    value = None
                items.append(value)
                continue

            if item[0] in _FLOW_CHARS:
                # flow 风格列表项（如 - {method: POST, ...}）：结构化展开后再校验
                items.append(self._parse_value(item, lineno))
                continue

            split = self._split_key(item, lineno)
            if split is None:
                items.append(self._parse_value(item, lineno))
                continue

            raw_key, rest = split
            key = self._normalize_key(raw_key, lineno)
            mapping: Dict[str, Any] = {}
            rest = rest.strip()
            if rest == "":
                if idx < len(self.tokens) and self.tokens[idx][0] > indent:
                    value, idx = self._parse_block(idx, self.tokens[idx][0])
                else:
                    value = None
            else:
                value = self._parse_value(rest, lineno)
            mapping[key] = value
            if idx < len(self.tokens) and self.tokens[idx][0] > indent:
                extra, idx = self._parse_map(idx, self.tokens[idx][0])
                for extra_key, extra_value in extra.items():
                    if extra_key in mapping:
                        raise TemplateParseError(f"line {lineno}: 重复键 {extra_key!r}")
                    mapping[extra_key] = extra_value
            items.append(mapping)
        if idx < len(self.tokens) and self.tokens[idx][0] > indent:
            raise TemplateParseError(f"line {self.tokens[idx][2]}: 非预期缩进")
        return items, idx

    # ----- keys / values -----
    def _split_key(self, text: str, lineno: int) -> Optional[Tuple[str, str]]:
        quote = ""
        i = 0
        while i < len(text):
            ch = text[i]
            if quote:
                if ch == "\\" and quote == '"':
                    i += 2
                    continue
                if ch == quote:
                    quote = ""
                i += 1
                continue
            if ch in ('"', "'"):
                quote = ch
                i += 1
                continue
            if ch == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
                return text[:i], text[i + 1 :]
            i += 1
        return None

    def _normalize_key(self, raw_key: str, lineno: int) -> str:
        key = raw_key.strip()
        if not key:
            raise TemplateParseError(f"line {lineno}: 空键")
        if key.startswith("<<"):
            raise TemplateParseError(f"line {lineno}: merge key << 不被支持")
        if key[0] in "&*!":
            raise TemplateParseError(f"line {lineno}: anchor/alias/tag 不被支持")
        if len(key) >= 2 and key[0] == key[-1] and key[0] in ('"', "'"):
            key = _unquote_scalar(key)
            if not key:
                raise TemplateParseError(f"line {lineno}: 空键")
            if key[0] in "&*!" or key.startswith("<<"):
                raise TemplateParseError(f"line {lineno}: anchor/alias/tag 不被支持")
        if any(ch in _FLOW_CHARS for ch in key):
            raise TemplateParseError(f"line {lineno}: 键中包含 flow 字符")
        return key.lower()

    def _parse_value(self, text: str, lineno: int) -> Any:
        value = _strip_inline_comment(text).strip()
        if value == "":
            return None
        if value[0] in "&*!":
            raise TemplateParseError(f"line {lineno}: anchor/alias/tag 不被支持")
        if value[0] in _FLOW_CHARS:
            parsed, pos = self._parse_flow(value, 0, lineno)
            rest = _strip_inline_comment(value[pos:]).strip()
            if rest:
                raise TemplateParseError(f"line {lineno}: flow 值后有多余内容: {rest[:40]}")
            return parsed
        scalar = _unquote_scalar(value)
        if any(ch in _FLOW_CHARS for ch in scalar) and not (len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'")):
            # 未加引号的 {{...}} / [..] 等写法拒绝（避免 flow 歧义，fail-closed）
            raise TemplateParseError(f"line {lineno}: 未加引号的 flow/模板语法不被支持")
        return scalar

    # ----- flow parsing -----
    @staticmethod
    def _skip_ws(text: str, pos: int) -> int:
        while pos < len(text) and text[pos] in " \t":
            pos += 1
        return pos

    def _parse_flow(self, text: str, pos: int, lineno: int) -> Tuple[Any, int]:
        pos = self._skip_ws(text, pos)
        if pos >= len(text):
            raise TemplateParseError(f"line {lineno}: flow 值不完整")
        ch = text[pos]
        if ch == "[":
            items: List[Any] = []
            pos += 1
            while True:
                pos = self._skip_ws(text, pos)
                if pos < len(text) and text[pos] == "]":
                    return items, pos + 1
                value, pos = self._parse_flow(text, pos, lineno)
                items.append(value)
                pos = self._skip_ws(text, pos)
                if pos < len(text) and text[pos] == ",":
                    pos += 1
                    continue
                if pos < len(text) and text[pos] == "]":
                    return items, pos + 1
                raise TemplateParseError(f"line {lineno}: flow 序列格式错误")
        if ch == "{":
            mapping: Dict[str, Any] = {}
            pos += 1
            while True:
                pos = self._skip_ws(text, pos)
                if pos < len(text) and text[pos] == "}":
                    return mapping, pos + 1
                if pos < len(text) and text[pos] in ('"', "'"):
                    raw_key, pos = self._parse_flow_scalar(text, pos, lineno)
                else:
                    start = pos
                    while pos < len(text) and text[pos] not in ":,}":
                        pos += 1
                    raw_key = text[start:pos].strip()
                if not raw_key:
                    raise TemplateParseError(f"line {lineno}: flow mapping 空键")
                key = self._normalize_key(raw_key, lineno)
                if key in mapping:
                    raise TemplateParseError(f"line {lineno}: 重复键 {key!r}")
                pos = self._skip_ws(text, pos)
                if pos >= len(text) or text[pos] != ":":
                    raise TemplateParseError(f"line {lineno}: flow mapping 缺少 ':'")
                pos += 1
                value, pos = self._parse_flow(text, pos, lineno)
                mapping[key] = value
                pos = self._skip_ws(text, pos)
                if pos < len(text) and text[pos] == ",":
                    pos += 1
                    continue
                if pos < len(text) and text[pos] == "}":
                    return mapping, pos + 1
                raise TemplateParseError(f"line {lineno}: flow mapping 格式错误")
        if ch in ('"', "'"):
            return self._parse_flow_scalar(text, pos, lineno)

        start = pos
        while pos < len(text) and text[pos] not in ",]}":
            if text[pos] == ":" and (pos + 1 >= len(text) or text[pos + 1] in " ,]}"):
                break
            pos += 1
        raw = text[start:pos].strip()
        if not raw:
            raise TemplateParseError(f"line {lineno}: flow 空标量")
        if raw[0] in "&*!":
            raise TemplateParseError(f"line {lineno}: anchor/alias/tag 不被支持")
        if any(c in _FLOW_CHARS for c in raw):
            raise TemplateParseError(f"line {lineno}: flow 标量含非法字符")
        return raw, pos

    def _parse_flow_scalar(self, text: str, pos: int, lineno: int) -> Tuple[str, int]:
        quote = text[pos]
        start = pos
        pos += 1
        while pos < len(text):
            ch = text[pos]
            if quote == '"' and ch == "\\":
                pos += 2
                continue
            if quote == "'" and ch == "'" and pos + 1 < len(text) and text[pos + 1] == "'":
                pos += 2
                continue
            if ch == quote:
                raw = text[start : pos + 1]
                try:
                    return _unquote_scalar(raw), pos + 1
                except TemplateParseError as exc:
                    raise TemplateParseError(f"line {lineno}: {exc}")
            pos += 1
        raise TemplateParseError(f"line {lineno}: 引号未闭合")


def parse_template_text(text: str, source: str = "<template>") -> Any:
    """把模板文本解析成 Python 结构；解析失败抛 TemplateParseError。"""
    return _YamlSubsetParser(text, source).parse()


def _as_scalar(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return str(value)
    return None


def _template_reasons(tree: Any) -> Tuple[List[str], Dict[str, Any]]:
    """结构化校验：返回 (不合规原因, 供审计记录的事实)。"""
    reasons: List[str] = []
    facts: Dict[str, Any] = {
        "severity": None,
        "methods": [],
        "matcher_types": [],
        "tags": [],
        "top_level_keys": [],
        "http_items": 0,
    }
    if not isinstance(tree, dict):
        return ["root-not-mapping"], facts

    facts["top_level_keys"] = sorted(tree.keys())
    for key in tree:
        if key not in ALLOWED_TOP_LEVEL_KEYS:
            label = "request-key" if key in BLOCKED_TEMPLATE_KEYS else "top-level-key"
            reasons.append(f"{label}={key}")

    info = tree.get("info")
    if not isinstance(info, dict):
        reasons.append("info-not-mapping")
    else:
        for key in info:
            if key not in ALLOWED_INFO_KEYS:
                reasons.append(f"info-key={key}")
        severity = _as_scalar(info.get("severity"))
        facts["severity"] = (severity or "").strip().lower() or None
        if facts["severity"] not in SEVERITY_SAFE:
            reasons.append(f"severity={facts['severity'] or 'missing'}")

        raw_tags = info.get("tags")
        tags: List[str] = []
        if isinstance(raw_tags, str):
            tags = [t.strip().strip('"').strip("'").lower() for t in raw_tags.split(",") if t.strip()]
        elif isinstance(raw_tags, list):
            tags = [str(t).strip().lower() for t in raw_tags if isinstance(t, (str, int, float))]
        elif raw_tags is not None:
            reasons.append("tags-not-list")
        facts["tags"] = sorted(set(tags))
        dangerous = sorted(set(tags) & DANGEROUS_TAGS)
        if dangerous:
            reasons.append("tags=" + ",".join(dangerous))

    http = tree.get("http")
    if not isinstance(http, list) or not http:
        reasons.append("http-missing")
        return reasons, facts
    facts["http_items"] = len(http)

    for index, item in enumerate(http):
        prefix = f"http[{index}]"
        if not isinstance(item, dict):
            reasons.append(f"{prefix}: not-mapping")
            continue
        for key in item:
            if key not in ALLOWED_HTTP_ITEM_KEYS:
                label = "request-key" if key in BLOCKED_TEMPLATE_KEYS else "http-item-key"
                reasons.append(f"{label}={key}")

        method_raw = item.get("method")
        method = _as_scalar(method_raw)
        if method is None:
            reasons.append("no-method")
        else:
            method = method.strip().upper()
            facts["methods"].append(method)
            if method != "GET":
                reasons.append(f"method={method}")

        path = item.get("path")
        if path is not None:
            paths = path if isinstance(path, list) else [path]
            for raw_path in paths:
                path_text = _as_scalar(raw_path)
                if path_text is None:
                    reasons.append(f"{prefix}: path-not-string")
                    break
                if any(ch in path_text for ch in "\r\n\x00"):
                    reasons.append(f"{prefix}: path-control-char")
                    break

        headers = item.get("headers")
        if headers is not None:
            pairs: List[Tuple[str, Any]] = []
            if isinstance(headers, dict):
                pairs = [(str(k), v) for k, v in headers.items()]
            elif isinstance(headers, list):
                for entry in headers:
                    if not isinstance(entry, str) or ":" not in entry:
                        reasons.append(f"{prefix}: bad-header-entry")
                        continue
                    name, _, value = entry.partition(":")
                    pairs.append((name, value))
            else:
                reasons.append(f"{prefix}: headers-not-mapping")
            for header_name, header_value in pairs:
                # 名称已在 _unquote_scalar 中完成 YAML 转义解码，这里再规范化比较
                name = _unquote_scalar(str(header_name)).strip().lower()
                if not HEADER_NAME_RE.match(name):
                    reasons.append(f"{prefix}: bad-header-name")
                elif name not in SAFE_HEADER_NAMES:
                    reasons.append(f"{prefix}: header={name}")
                value = _as_scalar(header_value)
                if value is not None and any(ch in value for ch in "\r\n"):
                    reasons.append(f"{prefix}: header-control-char")

        matchers = item.get("matchers")
        if matchers is None:
            reasons.append(f"{prefix}: no-matchers")
        elif not isinstance(matchers, list) or not matchers:
            reasons.append(f"{prefix}: bad-matchers")
        else:
            for matcher in matchers:
                if not isinstance(matcher, dict):
                    reasons.append(f"{prefix}: matcher-not-mapping")
                    continue
                matcher_type = _as_scalar(matcher.get("type"))
                matcher_type = (matcher_type or "").strip().lower()
                facts["matcher_types"].append(matcher_type)
                if matcher_type not in SAFE_MATCHER_TYPES:
                    reasons.append(f"{prefix}: matcher-type={matcher_type or 'missing'}")

        extractors = item.get("extractors")
        if extractors is not None:
            if not isinstance(extractors, list):
                reasons.append(f"{prefix}: bad-extractors")
            else:
                for extractor in extractors:
                    if not isinstance(extractor, dict):
                        reasons.append(f"{prefix}: extractor-not-mapping")
                        continue
                    extractor_type = _as_scalar(extractor.get("type"))
                    extractor_type = (extractor_type or "").strip().lower()
                    if extractor_type not in SAFE_EXTRACTOR_TYPES:
                        reasons.append(f"{prefix}: extractor-type={extractor_type or 'missing'}")

    variables = tree.get("variables")
    if variables is not None and not isinstance(variables, dict):
        reasons.append("variables-not-mapping")

    return reasons, facts


def template_severity(text: str) -> Optional[str]:
    """兼容辅助：解析成功时返回 severity，否则 None。"""
    try:
        _, facts = _template_reasons(parse_template_text(text))
    except TemplateParseError:
        return None
    return facts.get("severity")


def audit_templates(templates_path: Path, staging_dir: Optional[Path] = None) -> Dict[str, Any]:
    """模板白名单审计：结构化解析 + 逐请求 GET + info/low + 安全 matcher。

    - 输入可以是单个文件或目录；目录用 rglob 递归遍历（nuclei -t <dir> 会递归）。
    - 解析器为严格 YAML 子集：支持 block/flow 集合与引号键（键名规范化），
      拒绝多文档、anchor/alias/merge/tag、重复键等无法安全判定的写法（fail-closed）。
    - 通过审计的模板复制进 staging_dir，verify 只把 staging_dir 交给 nuclei，
      因此被跳过的模板不会被加载。
    """
    src = Path(templates_path)
    audit: Dict[str, Any] = {
        "source": str(src),
        "mode": None,
        "root": None,
        "staging_dir": None,
        "parser": "strict-yaml-subset",
        "allowed": [],
        "blocked": [],
        "skipped": [],
        "counts": {"found": 0, "allowed": 0, "blocked": 0},
        "has_allowed": False,
        "ok": False,
    }
    if not src.exists():
        audit["error"] = f"模板路径不存在: {src}"
        return audit

    if src.is_file():
        audit["mode"] = "file"
        root = src.parent
        files = [src] if src.suffix.lower() in (".yaml", ".yml") else []
        if not files:
            audit["error"] = f"不是 .yaml/.yml 模板: {src}"
            return audit
    else:
        audit["mode"] = "dir"
        root = src
        files = sorted(
            p for p in src.rglob("*") if p.is_file() and p.suffix.lower() in (".yaml", ".yml")
        )
    audit["root"] = str(root)

    staging: Optional[Path] = None
    if staging_dir is not None:
        staging = Path(staging_dir)
        staging_resolved = staging.resolve()
        files = [
            f
            for f in files
            if staging_resolved != f.resolve() and staging_resolved not in f.resolve().parents
        ]
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True, exist_ok=True)
        audit["staging_dir"] = str(staging)

    for path in files:
        rel = path.name if audit["mode"] == "file" else str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            reasons = [f"unreadable: {exc}"]
            audit["blocked"].append({"template": str(path), "rel": rel, "reasons": reasons})
            audit["skipped"].append(rel)
            continue
        try:
            tree = parse_template_text(text, str(path))
            reasons, facts = _template_reasons(tree)
        except TemplateParseError as exc:
            reasons = [f"yaml-parse: {exc}"]
            facts = {
                "severity": None,
                "methods": [],
                "matcher_types": [],
                "tags": [],
                "top_level_keys": [],
                "http_items": 0,
            }
        entry: Dict[str, Any] = {
            "template": str(path),
            "rel": rel,
            "severity": facts["severity"],
            "methods": facts["methods"],
            "matcher_types": facts["matcher_types"],
            "tags": facts["tags"],
            "top_level_keys": facts["top_level_keys"],
            "http_items": facts["http_items"],
            "reasons": reasons,
        }
        if reasons:
            audit["blocked"].append(entry)
            audit["skipped"].append(rel)
            continue
        if staging is not None:
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dst)
            entry["staged"] = str(dst)
        audit["allowed"].append(entry)

    audit["counts"] = {
        "found": len(files),
        "allowed": len(audit["allowed"]),
        "blocked": len(audit["blocked"]),
    }
    audit["has_allowed"] = bool(audit["allowed"])
    audit["ok"] = audit["has_allowed"]
    return audit


def parse_nuclei_jsonl(path: Path) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not path.exists():
        return findings
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        findings.append(data)
    return findings


def stage_verify(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = verify_paths(out_dir)
    paths["dir"].mkdir(parents=True, exist_ok=True)

    # 1) 模板白名单审计（先做，dry-run 也做）：只有 GET + info/low 的模板进入 staging
    templates_path = (
        Path(args.templates).resolve() if args.templates else fingerprint_paths(out_dir)["templates"]
    )
    staging_dir = paths["dir"] / "approved-templates"
    audit = audit_templates(templates_path, staging_dir)
    if not audit["allowed"]:
        artifact = {
            "schema_version": SCHEMA_VERSION,
            "stage": "verify",
            "ok": False,
            "generated_at": now_iso(),
            "template_dir": str(templates_path),
            "template_audit": audit,
            "error": "模板白名单为空：只放行 GET + info/low + 安全 matcher 的模板",
            "scanned": 0,
            "matched": 0,
            "targets": [],
        }
        write_json(paths["affected"], artifact)
        if audit.get("error"):
            die(f"verify: {audit['error']}")
        detail = json.dumps(audit["blocked"][:5], ensure_ascii=False)
        die(f"verify: 没有通过白名单的模板（只允许 GET + info/low），已跳过: {detail}")
    if audit["blocked"]:
        log(
            f"verify: 跳过 {len(audit['blocked'])} 个不合规模板（记录在 affected.json.template_audit）: "
            + ", ".join(audit["skipped"][:5])
        )

    # 2) 目标清单
    if args.targets:
        targets = load_targets_from_file(Path(args.targets).resolve())
    else:
        census_file = Path(args.census).resolve() if args.census else census_paths(out_dir)["targets"]
        census = read_json_object(census_file, "census 对象")
        targets = [t for t in (census.get("targets") or []) if isinstance(t, dict)]
    targets = [t for t in targets if isinstance(t.get("url"), str) and t.get("url")]
    if not targets and not args.dry_run:
        die("verify: 目标清单为空 (先跑 census 或用 --targets 指定)")

    limit = max(1, int(args.limit))
    targets = targets[:limit]
    urls = dedupe(as_list([t.get("url") for t in targets]))
    paths["targets_txt"].write_text(("\n".join(urls) + "\n") if urls else "", encoding="utf-8")

    clue = args.clue
    if not clue:
        fp_file = fingerprint_paths(out_dir)["fingerprint"]
        if fp_file.exists():
            clue = str(read_json_object(fp_file, "fingerprint 对象").get("clue") or "")

    nuclei_cmd = args.nuclei or DEFAULT_NUCLEI
    cmd = [
        nuclei_cmd,
        "-l",
        str(paths["targets_txt"]),
        "-t",
        str(staging_dir),
        "-j",
        "-o",
        str(paths["results"]),
        "-silent",
        "-nc",
        "-duc",
        "-ni",
        "-etags",
        "dos,fuzz,fuzzing,intrusive,brute-force",
        "-timeout",
        str(args.http_timeout),
        "-retries",
        "1",
        "-rate-limit",
        str(args.rate_limit),
    ]

    if args.dry_run:
        log("--dry-run: 将执行 " + shlex.join(cmd))
        artifact = {
            "schema_version": SCHEMA_VERSION,
            "stage": "verify",
            "dry_run": True,
            "ok": True,
            "generated_at": now_iso(),
            "clue": clue,
            "template_dir": str(templates_path),
            "template_staging_dir": str(staging_dir),
            "template_audit": audit,
            "command": shlex.join(cmd),
            "scanned": 0,
            "planned_targets": urls,
            "matched": 0,
            "targets": [],
        }
        write_json(paths["affected"], artifact)
        log(f"verify (dry-run) -> {paths['affected']}")
        return artifact

    if not which(nuclei_cmd):
        die(f"verify: 找不到 nuclei 命令 ({nuclei_cmd}); 用 --nuclei 指定路径")
    if paths["results"].exists():
        paths["results"].unlink()
    rc, stdout, stderr = run_cmd(cmd, timeout=args.timeout)
    findings = parse_nuclei_jsonl(paths["results"])
    grouped: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        host = f.get("host") or f.get("ip") or ""
        url = f.get("url") or f.get("matched-at") or ""
        key = host or url
        if not key:
            continue
        bucket = grouped.setdefault(key, {"host": host, "url": url, "matches": []})
        template_id = f.get("template-id") or ""
        bucket["matches"].append(
            {
                "template_id": template_id,
                "name": ((f.get("info") or {}).get("name") or ""),
                "severity": ((f.get("info") or {}).get("severity") or ""),
                "matched_at": f.get("matched-at") or f.get("url") or "",
                "extracted": f.get("extracted-results") or [],
                "timestamp": f.get("timestamp") or "",
                "matcher": f.get("matcher-name") or "",
                # '-affected' 模板命中才代表版本区间也吻合；'-fingerprint' 只说明产品指纹
                "version_checked": template_id.endswith("-affected"),
            }
        )
        bucket["version_checked"] = bool(bucket.get("version_checked")) or template_id.endswith("-affected")

    artifact = {
        "schema_version": SCHEMA_VERSION,
        "stage": "verify",
        "ok": rc == 0,
        "generated_at": now_iso(),
        "clue": clue,
        "template_dir": str(templates_path),
        "template_staging_dir": str(staging_dir),
        "template_audit": audit,
        "command": shlex.join(cmd),
        "rc": rc,
        "scanned": len(urls),
        "matched": len(grouped),
        "verdict_note": (
            "宽指纹模板('-fingerprint')命中只说明产品指纹吻合;窄版本模板('-affected')"
            "带 compare_versions DSL,它的命中和 version_checked=true 才代表版本落在受影响区间。"
            "本段从不发送利用载荷。"
        ),
        "targets": list(grouped.values()),
    }
    write_json(paths["affected"], artifact)
    log(f"verify: 扫描 {len(urls)} 个目标,命中 {len(grouped)} 个 -> {paths['affected']}")
    result: Dict[str, Any] = dict(artifact)
    if rc != 0:
        log(f"nuclei 退出码 {rc}; 结果已汇总但标记 ok=false")
        result["_exit_code"] = 1
    return result


# --------------------------------------------------------------------------
# campaign: 命中目标 -> ARTEX 任务
# --------------------------------------------------------------------------


def campaign_paths(out_dir: Path) -> Dict[str, Path]:
    return {
        "dir": out_dir / "campaign",
        "tasks": out_dir / "campaign" / "artex_tasks.json",
        "submitted": out_dir / "campaign" / "submitted.json",
    }


def artex_credentials_file() -> Path:
    """凭据文件路径：ARTEX_CREDENTIALS_FILE 覆盖，否则 ~/.config/credentials/artex.env。"""
    override = os.environ.get("ARTEX_CREDENTIALS_FILE")
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return ARTEX_ENV_FILE


def load_artex_credentials() -> Dict[str, str]:
    """只从环境变量和 ~/.config/credentials/artex.env 读取凭据,绝不写死、绝不打印值。"""
    creds: Dict[str, str] = {}
    cred_file = artex_credentials_file()
    if cred_file.exists():
        try:
            mode = cred_file.stat().st_mode
            if mode & 0o077:
                log(f"警告: {cred_file} 权限过宽 (建议 chmod 600),不会打印任何凭据值")
        except OSError:
            pass
        for raw in cred_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key.startswith("export "):
                key = key[len("export ") :].strip()
            value = value.strip().strip('"').strip("'")
            if key and value:
                creds[key] = value
    for key in ("ARTEX_BASE_URL", "ARTEX_USERNAME", "ARTEX_PASSWORD", "ARTEX_BEARER_TOKEN", "ARTEX_API_TOKEN"):
        if os.environ.get(key):
            creds[key] = os.environ[key]
    return creds


SCOPE_KINDS = frozenset({"company", "root_domain", "subdomain", "ip", "cidr", "icp", "keyword"})
MAX_SCOPE_ITEMS = 200


def scope_item(value: Any, reason: str = "clue-pipeline auto scope") -> Dict[str, str]:
    """把一个目标地址归一成真实 ARTEX 的 scope 契约 {"kind","value","reason"}。

    server/server.go `taskScopeAdd` 只解这三个字段；db/task_scope.go 的 kind 枚举是
    company/root_domain/subdomain/ip/cidr/icp/keyword，value 为空或 kind 不支持都会 400。
    域名统一用 subdomain（按精确主机名登记，不会把整段父域放进来）。
    """
    text = str(value or "").strip()
    if not text:
        return {}
    candidate = text[2:] if text.startswith("*.") else text
    if "://" in candidate or candidate.startswith("//"):
        parsed = urllib.parse.urlparse(candidate if "://" in candidate else "http:" + candidate)
        candidate = parsed.hostname or ""
    candidate = candidate.strip()
    if not candidate:
        return {}
    if "/" in candidate:
        try:
            return {"kind": "cidr", "value": str(ipaddress.ip_network(candidate, strict=False)), "reason": reason}
        except ValueError:
            candidate = candidate.split("/", 1)[0]
    if candidate.startswith("["):
        end = candidate.find("]")
        if end > 0:
            candidate = candidate[1:end]
    elif candidate.count(":") == 1:
        host, _, port = candidate.partition(":")
        if port.isdigit():
            candidate = host
    candidate = candidate.strip().strip(".").lower()
    if not candidate:
        return {}
    try:
        return {"kind": "ip", "value": str(ipaddress.ip_address(candidate)), "reason": reason}
    except ValueError:
        pass
    if re.fullmatch(r"[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?", candidate):
        return {"kind": "subdomain", "value": candidate, "reason": reason}
    return {"kind": "keyword", "value": text, "reason": reason}


def build_campaign_tasks(
    targets: Sequence[Dict[str, Any]], *, clue: str, product: str, group: bool = False
) -> List[Dict[str, Any]]:
    constraints = [
        "只读侦察与验证,禁止投递利用载荷(dos/fuzz/brute-force 均禁用)",
        "任何写操作或凭据测试需人工审批",
        "遵守目标授权范围,越界目标立即停止",
    ]
    tasks: List[Dict[str, Any]] = []

    def make(name: str, scope: List[str], target_urls: List[str]) -> Dict[str, Any]:
        goal = (
            f"对 {', '.join(scope)} 做只读安全评估: 确认产品指纹与版本,"
            f"记录已知风险({clue or product})的暴露面,输出可复现证据。"
            "不要发送利用载荷。"
        )
        return {
            "name": name,
            "description": f"clue-pipeline 自动生成 · clue={clue} · product={product}",
            "goal": goal,
            "target": scope[0] if scope else "",
            "scope": scope,
            "constraints": list(constraints),
            "payload": {
                "source": "tools/clue-pipeline",
                "clue": clue,
                "product": product,
                "targets": target_urls,
                "stage": "campaign",
            },
        }

    if group:
        scope = [t.get("host") or t.get("url") or "" for t in targets]
        urls = [t.get("url") or "" for t in targets]
        scope = [s for s in scope if s]
        tasks.append(make(f"clue-pipeline: {product or clue} ({len(scope)} targets)", scope, urls))
        return tasks

    for target in targets:
        host = target.get("host") or target.get("hostname") or target.get("url") or ""
        url = target.get("url") or host
        if not host:
            continue
        tasks.append(make(f"clue-pipeline: {host}", [host], [url]))
    return tasks


def artex_request(
    method: str,
    path: str,
    *,
    base_url: str,
    token: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 30,
) -> Tuple[int, Any]:
    url = base_url.rstrip("/") + path
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(body) if body else {}
            except json.JSONDecodeError:
                return resp.status, {"raw": body[:2000]}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body) if body else {}
        except json.JSONDecodeError:
            return exc.code, {"raw": body[:2000]}
    except urllib.error.URLError as exc:
        return 0, {"error": str(exc.reason)}
    except (TimeoutError, OSError) as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def artex_login(base_url: str, username: str, password: str, timeout: int) -> Tuple[Optional[str], Dict[str, Any]]:
    code, body = artex_request(
        "POST",
        "/api/auth/login",
        base_url=base_url,
        payload={"username": username, "password": password},
        timeout=timeout,
    )
    token = None
    if isinstance(body, dict):
        token = body.get("token") or body.get("access_token")
    return (str(token) if token else None), {"status_code": code, "body_keys": list(body) if isinstance(body, dict) else []}


# --------------------------------------------------------------------------
# 会话凭据解析（campaign / collect-credentials / lateral-movement 共用）
# --------------------------------------------------------------------------

DEFAULT_ARTEX_BASE_URL = os.environ.get("ARTEX_BASE_URL", "http://127.0.0.1:8787")


def artex_ensure_token(
    creds: Dict[str, str], base_url: str, timeout: int
) -> Tuple[Optional[str], Dict[str, Any]]:
    """有 token 用 token，否则用用户名口令登录。返回 (token, info)，不含任何凭据值。"""
    token = creds.get("ARTEX_BEARER_TOKEN") or creds.get("ARTEX_API_TOKEN") or ""
    if token:
        return token, {"source": "token"}
    username = creds.get("ARTEX_USERNAME") or ""
    password = creds.get("ARTEX_PASSWORD") or ""
    if not username or not password:
        return None, {
            "error": (
                "缺少 ARTEX 凭据: 需要 ARTEX_BEARER_TOKEN,或 ARTEX_USERNAME/ARTEX_PASSWORD "
                f"(来源 {artex_credentials_file()} 或环境变量)"
            )
        }
    token, info = artex_login(base_url, username, password, timeout)
    info = dict(info)
    info["source"] = "login"
    return token, info


# --------------------------------------------------------------------------
# collect-credentials: ARTEX findings / 本地证据 → 结构化凭据清单
# --------------------------------------------------------------------------

MASK_TOKEN = "[REDACTED]"
MAX_CRED_ENTRIES = 500
CRED_TYPES = ("ssh_private_key", "password", "jwt", "api_key", "db_url")
SKIP_DIR_NAMES = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".idea", ".tox", ".pytest_cache"}
)

PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    re.DOTALL,
)
PEM_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
DB_URL_RE = re.compile(
    r"\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|oracle|"
    r"clickhouse|jdbc:[a-z0-9]+)://[^\s\"'<>`\\]{1,300}",
    re.IGNORECASE,
)
HTTP_BASIC_URL_RE = re.compile(r"\bhttps?://([A-Za-z0-9._%+-]{1,64}):([^\s\"'<>@/]{1,128})@([^\s\"'<>]+)")
GENERIC_URL_CRED_RE = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.\-]{1,20})://[^\s:/@\"'<>]{1,64}:([^\s\"'<>@]{3,64})@[^\s\"'<>]+"
)
# 高信号 token 指纹（gitleaks/厂商前缀思路，独立实现）：统一归到 api_key 类型。
TOKEN_FINGERPRINTS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_secret_key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("openai_api_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
)
DB_SCHEMES = frozenset(
    {
        "mysql",
        "mariadb",
        "postgres",
        "postgresql",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
        "amqp",
        "amqps",
        "mssql",
        "sqlserver",
        "oracle",
        "clickhouse",
    }
)
API_KEY_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|x-api-key|x-auth-token|access[_-]?key(?:[_-]?id)?|"
    r"secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token)"
    r"(?![A-Za-z0-9])\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{8,160})[\"']?"
)
PASSWORD_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(pass(?:word|wd|phrase)?|pwd)(?![A-Za-z0-9])"
    r"\s*[:=]\s*[\"']?([^\s\"'`;,}{\]]{3,128})[\"']?"
)
PLACEHOLDER_SECRET_RE = re.compile(
    r"(?i)^(?:\*+|x{3,}|\.{3,}|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"changeme|change[_-]?me|example|redacted|removed|secret|password|passwd|pwd|none|null|nil|"
    r"true|false|undefined|todo|placeholder|your[_-]?[a-z0-9_]*|«[^»]{0,20}»|\*\*\*.*)$"
)


def mask_credential(cred_type: str, value: str) -> str:
    """脱敏展示：保留类型/结构信息，永不回显明文。"""
    if cred_type == "ssh_private_key":
        header = PEM_PRIVATE_KEY_HEADER_RE.search(value)
        return f"-----BEGIN {header.group(1) if header else 'PRIVATE KEY'}----- {MASK_TOKEN}"
    if cred_type == "db_url":
        # 串行脱敏（不能提前 return，否则"userinfo + ?password="并存时查询串会漏）：
        #   1) userinfo 整段换成 ***（用户名/口令都可能含 @、:、/）；
        #   2) 查询串/片段整体折叠成 ?***（参数名不可枚举，宁可全丢也不猜）。
        masked = URL_USERINFO_RE.sub(r"\1***@", value)
        masked = URL_QUERY_TAIL_RE.sub("?***", masked)
        if "@" in value and "***@" not in masked:
            # userinfo 没被识别（例如口令里含未编码的 ? / #）→ 整体兜底，绝不冒险回显
            scheme = value.split("://", 1)[0] if "://" in value else ""
            return f"{scheme}://{MASK_TOKEN}" if scheme else f"{MASK_TOKEN} (len={len(value)})"
        if masked != value:
            return masked
        # 没匹配到任何可脱敏结构时兜底：绝不回显原文
        scheme = value.split("://", 1)[0] if "://" in value else ""
        return f"{scheme}://{MASK_TOKEN}" if scheme else f"{MASK_TOKEN} (len={len(value)})"
    if cred_type == "jwt":
        return value[:8] + "..." + MASK_TOKEN
    return f"{MASK_TOKEN} (len={len(value)})"


def secret_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _is_placeholder_secret(value: str) -> bool:
    return bool(PLACEHOLDER_SECRET_RE.match((value or "").strip()))


CONTEXT_WINDOW = 60
# 长 token 串（JWT/API key/私钥片段）整段打码。阈值取 16：短标识符（如
# DATABASE_URL=）保留可读性，真正的短口令由"已知明文完整值/前后缀"兜底遮掉。
CONTEXT_TOKEN_RUN_RE = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")
# 任意 scheme 的 userinfo：整段遮掉（用户名/口令都可能含 @）
URL_USERINFO_RE = re.compile(r"(://)[^/?#\s\"'<>]*@")
# 查询串/片段：参数名不可枚举（?password= / ?sig= / ?token= …），整体折叠。
# mask_credential 的输入一定是 URL，用尾部截断；context 里只折叠 URL 形态，
# 避免把自然语言里的问号也截掉。
URL_QUERY_TAIL_RE = re.compile(r"[?#].*$", re.S)
URL_WITH_QUERY_RE = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s?#]*)[?#][^\s]*")


def _collapse_url_queries(text: str) -> str:
    return URL_WITH_QUERY_RE.sub(lambda m: m.group(1) + "?***", text or "")


def _context_window(text: str, start: int, end: int, width: int = CONTEXT_WINDOW) -> str:
    """只取匹配**所在同一行**的上下文，避免把相邻行/相邻记录的口令带进来。

    跨行匹配（例如多行 PEM 私钥）只保留匹配所在行的前缀，不取后续行。
    """
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    if "\n" in text[start:end]:
        # 跨行：after 不再取（后面的行可能是别的凭据）
        line_end = max(end, start)
        after = ""
    else:
        after = one_line(text[end : min(line_end, end + width)], limit=width + 20)
    before = one_line(text[max(line_start, start - width) : start], limit=width + 20)
    return one_line(f"{before} «…» {after}", limit=200)


def _sanitize_context(window: str, secrets: Sequence[str] = ()) -> str:
    """对 context 窗口再做一次结构化脱敏（幂等、无递归）。

    步骤：长 token 串 → ***；`: //user:pass@` 整段 → `://***@`；查询串 → `?***`；
    再用同一套提取规则识别窗口里的凭据值（含截断后拼回的口令）全部置 ***，
    最后用已知明文（完整值或 ≥6 字符前后缀）兜底。
    """
    text = CONTEXT_TOKEN_RUN_RE.sub("***", window or "")
    text = URL_USERINFO_RE.sub(r"\1***@", text)
    text = _collapse_url_queries(text)
    values = [str(entry.get("_raw") or "") for entry in extract_credentials_from_text(
        text, "context", with_context=False
    )]
    values.extend(str(secret) for secret in secrets if secret)
    text = _redact_secrets_in_context(text, sorted(set(values), key=len, reverse=True))
    # 兜底再跑一次结构替换：上一步替换后可能又拼出新的 `://xxx@` / `?param=`
    text = URL_USERINFO_RE.sub(r"\1***@", text)
    text = _collapse_url_queries(text)
    text = CONTEXT_TOKEN_RUN_RE.sub("***", text)
    return one_line(text, limit=200)


def _redacted_context(text: str, start: int, end: int, value: str, width: int = CONTEXT_WINDOW) -> str:
    window = _context_window(text, start, end, width)
    return _sanitize_context(window, [value] if value else [])


def _redact_secrets_in_context(context: str, secrets: Sequence[str]) -> str:
    """把已知凭据的明文（含被上下文窗口截断的前后缀）全部替换成 ***。"""
    for secret in secrets:
        if secret and secret in context:
            context = context.replace(secret, "***")
    for secret in secrets:
        if not secret or secret in context:
            continue
        for size in range(min(len(secret) - 1, 64), 5, -1):
            replaced = False
            for part in (secret[:size], secret[-size:]):
                if part and part in context:
                    context = context.replace(part, "***")
                    replaced = True
            if replaced:
                break
    return context


def extract_credentials_from_text(
    text: str, source: str, location: str = "$", *, with_context: bool = True
) -> List[Dict[str, Any]]:
    """从任意文本里按类型提取凭据；返回条目含脱敏值与 sha256 指纹（不含明文）。

    with_context=False 供 context 脱敏内部复用（不再生成 context，避免递归）。
    """
    if not text or len(text) < 4:
        return []
    found: List[Dict[str, Any]] = []
    spans: List[Tuple[int, int]] = []

    def consumed(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in spans)

    def add(
        cred_type: str, subtype: str, value: str, start: int, end: int, confidence: str
    ) -> None:
        value = (value or "").strip()
        if not value or _is_placeholder_secret(value) or consumed(start, end):
            return
        spans.append((start, end))
        entry: Dict[str, Any] = {
            "type": cred_type,
            "subtype": subtype,
            "source": source,
            "location": location,
            "masked": mask_credential(cred_type, value),
            "sha256": secret_fingerprint(value),
            "length": len(value),
            "confidence": confidence,
            "_raw": value,
        }
        if with_context:
            entry["context"] = _redacted_context(text, start, end, value)
        found.append(entry)

    for match in PEM_PRIVATE_KEY_RE.finditer(text):
        add("ssh_private_key", "pem", match.group(0), match.start(), match.end(), "high")

    for match in DB_URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:)")
        if "@" not in url:
            continue  # 没有内嵌口令的连接串不算凭据
        add("db_url", url.split("://", 1)[0].lower(), url, match.start(), match.start() + len(url), "high")

    for match in HTTP_BASIC_URL_RE.finditer(text):
        add("password", "http-basic-url", match.group(2), match.start(2), match.end(2), "medium")

    for match in GENERIC_URL_CRED_RE.finditer(text):
        if match.group(1).lower() in DB_SCHEMES:
            continue
        add("password", "url-credential", match.group(2), match.start(2), match.end(2), "medium")

    for match in JWT_RE.finditer(text):
        add("jwt", "bearer-token", match.group(0), match.start(), match.end(), "high")

    for subtype, pattern in TOKEN_FINGERPRINTS:
        for match in pattern.finditer(text):
            add("api_key", subtype, match.group(0), match.start(), match.end(), "high")

    for match in API_KEY_ASSIGN_RE.finditer(text):
        add("api_key", match.group(1).lower(), match.group(2), match.start(2), match.end(2), "medium")

    for match in PASSWORD_ASSIGN_RE.finditer(text):
        add("password", match.group(1).lower(), match.group(2), match.start(2), match.end(2), "medium")

    return found


def _walk_json_strings(value: Any, path: str = "$", depth: int = 0) -> Iterator[Tuple[str, str]]:
    """遍历 JSON 里所有字符串值，返回 (json 路径, 文本)，用于定位证据来源。"""
    if depth > 12:
        return
    if isinstance(value, str):
        if 3 < len(value) <= 500_000:
            yield path, value
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key) in ("masked", "sha256"):
                continue  # 避免把已脱敏产物再次当凭据
            yield from _walk_json_strings(item, f"{path}.{key}", depth + 1)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_json_strings(item, f"{path}[{index}]", depth + 1)


def _read_evidence_text(path: Path, max_bytes: int) -> Optional[str]:
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None  # 二进制转储先跳过，避免把内存噪声当凭据
    return data.decode("utf-8", "replace")


def _iter_evidence_files(
    root: Path, skip_roots: Sequence[Path], max_files: int
) -> Iterator[Path]:
    root = Path(root)
    if not root.exists():
        die(f"证据目录不存在: {root}")
    if root.is_dir():
        candidates: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
            for name in sorted(filenames):
                candidates.append(Path(dirpath) / name)
                if len(candidates) >= max_files:
                    break
            if len(candidates) >= max_files:
                break
    else:
        candidates = [root]
    skip = []
    for item in skip_roots:
        try:
            skip.append(Path(item).resolve())
        except OSError:
            continue
    for path in candidates[:max_files]:
        try:
            if path.is_symlink():
                continue
            resolved = path.resolve()
        except OSError:
            continue
        if any(resolved == s or s in resolved.parents for s in skip):
            continue
        yield path


def creds_paths(out_dir: Path) -> Dict[str, Path]:
    base = out_dir / "campaign" / "creds"
    return {
        "dir": base,
        "credentials": base / "credentials.json",
        "plaintext": base / "credentials.plaintext.json",
    }


def fetch_artex_findings(
    base_url: str, token: str, task_id: str, *, timeout: int = 60, limit: int = 200
) -> Dict[str, Any]:
    """GET /api/exploration/findings?task=<id>&limit=<n>。

    真实服务端（server/server.go findings）：任务维度用 `task=` 选择；带 limit 时
    返回 {"items":[...],"total":...}，不带时返回裸数组。两种形态都必须兼容。
    """
    query = urllib.parse.urlencode({"task": task_id, "limit": max(1, int(limit))})
    code, body = artex_request(
        "GET", f"/api/exploration/findings?{query}", base_url=base_url, token=token, timeout=timeout
    )
    return {"status_code": code, "body": body}


def findings_items(body: Any) -> Tuple[List[Any], str]:
    """兼容裸数组 / {"items": [...]} / {"findings": [...]} 三种响应形态。"""
    if isinstance(body, list):
        return body, "$"
    if isinstance(body, dict):
        for key in ("items", "findings", "data", "results"):
            value = body.get(key)
            if isinstance(value, list):
                return value, f"$.{key}"
    return [], "$"


def collect_credentials_stage(
    task_id: str = "",
    *,
    base_url: str = "",
    token: Optional[str] = None,
    artifact_dir: Optional[Path] = None,
    findings: Optional[Path] = None,
    evidence_dirs: Sequence[Path] = (),
    dry_run: bool = True,
    include_plaintext: bool = False,
    max_files: int = 200,
    max_file_bytes: int = 2_000_000,
    findings_limit: int = 200,
    timeout: int = 60,
) -> Dict[str, Any]:
    """凭据收集阶段：ARTEX findings 与本地证据目录 → 结构化（脱敏）凭据清单。

    dry_run=True（默认）不触网：只用 --findings / --evidence-dir 的本地数据；
    仅当显式给 task_id 且 dry_run=False 时才登录 ARTEX 拉 findings。
    明文只在 include_plaintext=True 时另存 0600 文件（默认永不落盘）。
    """
    out_dir = (
        Path(artifact_dir).resolve()
        if artifact_dir
        else (DEFAULT_OUT / "campaign" / "creds").resolve()
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: Dict[str, Path] = {
        "dir": out_dir,
        "credentials": out_dir / "credentials.json",
        "plaintext": out_dir / "credentials.plaintext.json",
    }

    sources: List[Dict[str, Any]] = []
    warnings: List[str] = []
    errors: List[str] = []
    entries: List[Dict[str, Any]] = []

    def ingest(text: str, source: str, location: str) -> None:
        entries.extend(extract_credentials_from_text(text, source, location))

    if findings:
        fpath = Path(findings).resolve()
        if not fpath.exists():
            die(f"findings 文件不存在: {fpath}")
        data = read_json(fpath)
        strings = 0
        for location, text in _walk_json_strings(data):
            ingest(text, f"findings:{fpath.name}", location)
            strings += 1
        sources.append({"kind": "findings-file", "path": str(fpath), "strings": strings})

    for root in evidence_dirs or []:
        root_path = Path(root).resolve()
        files = 0
        text_files = 0
        for file_path in _iter_evidence_files(root_path, skip_roots=[out_dir], max_files=max_files):
            files += 1
            text = _read_evidence_text(file_path, max_file_bytes)
            if text is None:
                continue
            text_files += 1
            ingest(text, f"evidence:{root_path.name}", str(file_path))
        sources.append(
            {"kind": "evidence-dir", "path": str(root_path), "files": files, "text_files": text_files}
        )
        if files == 0:
            warnings.append(f"证据目录为空: {root_path}")

    if task_id:
        if dry_run:
            warnings.append("dry_run: 未向 ARTEX 拉取 findings（去掉 --dry-run 才会触网，或用 --findings 直接给导出）")
        else:
            creds = load_artex_credentials()
            base = base_url or creds.get("ARTEX_BASE_URL") or DEFAULT_ARTEX_BASE_URL
            session_token = token or ""
            info: Dict[str, Any] = {}
            if not session_token:
                session_token, info = artex_ensure_token(creds, base, timeout)
            if not session_token:
                errors.append(str(info.get("error") or "ARTEX 登录失败，token 为空"))
            else:
                fetched = fetch_artex_findings(
                    base, session_token, task_id, timeout=timeout, limit=findings_limit
                )
                code = int(fetched.get("status_code") or 0)
                if 200 <= code < 300:
                    body = fetched.get("body")
                    items, root = findings_items(body)
                    for location, text in _walk_json_strings(items, root):
                        ingest(text, f"artex:{task_id}", location)
                    sources.append(
                        {
                            "kind": "artex-findings",
                            "task_id": task_id,
                            "base_url": base,
                            "findings": len(items),
                            "response_root": root,
                        }
                    )
                    if not items:
                        warnings.append(
                            f"ARTEX findings 拉取成功但 0 条 (task={task_id})："
                            "确认任务 ID 是否正确、该任务是否已有 findings"
                        )
                else:
                    errors.append(f"ARTEX findings 拉取失败: HTTP {code or 'n/a'}")


    seen: Set[Tuple[str, str]] = set()
    credentials: List[Dict[str, Any]] = []
    duplicates = 0
    dropped = 0
    for entry in entries:
        key = (str(entry.get("type")), str(entry.get("sha256")))
        if key in seen:
            duplicates += 1
            continue
        if len(credentials) >= MAX_CRED_ENTRIES:
            dropped += 1
            continue
        seen.add(key)
        credentials.append(entry)

    # 交叉脱敏：任一凭据的明文都不得出现在其他条目的 context 里。
    # 结构化（://user:pass@ / ?param= / 截断 token）+ 已知明文兜底，双保险。
    raw_values = sorted({str(e["_raw"]) for e in credentials if e.get("_raw")}, key=len, reverse=True)
    for entry in credentials:
        entry["context"] = _sanitize_context(str(entry.get("context") or ""), raw_values)
    if dropped:
        warnings.append(f"凭据条目超过上限 {MAX_CRED_ENTRIES}，已截断 {dropped} 条")
    credentials.sort(key=lambda item: (str(item.get("type")), str(item.get("location")), str(item.get("sha256"))))

    public: List[Dict[str, Any]] = []
    for index, entry in enumerate(credentials, start=1):
        item = {key: value for key, value in entry.items() if key != "_raw"}
        item["id"] = f"cred-{index:03d}-{str(entry.get('type')).replace('_', '-')}"
        public.append(item)

    by_type: Dict[str, int] = {name: 0 for name in CRED_TYPES}
    for item in public:
        by_type[item["type"]] = by_type.get(item["type"], 0) + 1

    artifact: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "stage": "collect_credentials",
        "generated_at": now_iso(),
        "ok": not errors,
        "dry_run": bool(dry_run),
        "task_id": task_id,
        "sources": sources,
        "summary": {
            "total": len(public),
            "by_type": by_type,
            "deduped": duplicates,
            "redacted": True,
            "plaintext_written": False,
        },
        "credentials": public,
        "warnings": warnings,
        "errors": errors,
        "notes": [
            "凭据默认脱敏落盘（masked + sha256 指纹）；明文需显式 --include-plaintext。",
            "后续横向移动只允许在显式授权目标上做只读 banner grab；任何认证/写操作需人工审批。",
        ],
        "next_stage": {
            "name": "lateral_movement",
            "interface": "lateral_movement_stage",
            "cli": "lateral-movement --credentials <credentials.json> --targets <file> [--fire --allow ...]",
        },
    }

    if include_plaintext and credentials:
        plain: Dict[str, Any] = {
            "generated_at": now_iso(),
            "warning": "明文凭据，仅本机留存（chmod 600），禁止入库/外传",
            "credentials": [
                {
                    "id": item["id"],
                    "type": item["type"],
                    "source": item["source"],
                    "location": item["location"],
                    "value": entry["_raw"],
                }
                for item, entry in zip(public, credentials)
            ],
        }
        write_json_private(paths["plaintext"], plain)
        artifact["summary"]["plaintext_written"] = True
        artifact["plaintext_path"] = str(paths["plaintext"])

    if not sources:
        artifact["ok"] = False
        artifact["error"] = errors[0] if errors else (
            "需要至少一个输入: --findings <json> / --evidence-dir <dir> / --task-id <id>"
        )
        write_json(paths["credentials"], artifact)
        die("collect-credentials: " + artifact["error"])

    write_json(paths["credentials"], artifact)
    artifact["artifact_path"] = str(paths["credentials"])
    log(
        f"collect-credentials: {len(public)} 条凭据 "
        f"(ssh_key={by_type['ssh_private_key']} password={by_type['password']} "
        f"jwt={by_type['jwt']} api_key={by_type['api_key']} db_url={by_type['db_url']}) "
        f"-> {paths['credentials']}"
    )
    if errors:
        artifact["_exit_code"] = 1
    return artifact


# --------------------------------------------------------------------------
# lateral-movement: 凭据 × 目标 → 只读侦察计划 / 被动 banner grab
# --------------------------------------------------------------------------

DEFAULT_PROBE_PORTS = (22, 80, 443)
BANNER_MAX_BYTES = 256
PROBE_KIND_BY_PORT = {
    21: "ftp-banner",
    22: "ssh-banner",
    25: "smtp-banner",
    80: "http-banner",
    443: "tls-banner",
    445: "smb-banner",
    1433: "mssql-banner",
    3306: "mysql-banner",
    3389: "rdp-banner",
    5432: "postgres-banner",
    6379: "redis-banner",
    8080: "http-banner",
    8443: "tls-banner",
}
LATERAL_ACTIONS: Dict[str, Tuple[str, Tuple[int, ...]]] = {
    "ssh_private_key": ("确认该私钥在授权范围内对应哪台跳板机（人工审批后执行，禁止爆破）", (22,)),
    "password": ("确认口令归属的服务（人工审批后执行，禁止喷洒/爆破）", (22, 80, 443)),
    "jwt": ("在授权范围内验证 JWT 的只读作用域（只发只读请求）", (80, 443, 8080, 8443)),
    "api_key": ("验证 API Key 的只读权限边界（只发只读请求）", (80, 443, 8080, 8443)),
    "db_url": ("确认数据库端口可达性（仅 banner grab，不建立认证会话）", (3306, 5432, 6379, 1433)),
}
LATERAL_APPROVALS = [
    "逐跳执行前需人工审批，不允许自动扩散到未显式授权的主机",
    "--fire 只做被动 banner grab：TCP connect 后仅读取 ≤256 字节，不发送任何字节",
    "禁止认证尝试、口令喷洒、漏洞利用与任何写操作",
    "发现的新凭据只入库登记，不得自动用于下一跳",
]


def probe_kind(port: int) -> str:
    return PROBE_KIND_BY_PORT.get(int(port), "tcp-banner")


def parse_port_list(values: Optional[Sequence[Any]], defaults: Sequence[int] = DEFAULT_PROBE_PORTS) -> List[int]:
    ports: List[int] = []
    raw_values = list(values or [])
    if not raw_values:
        raw_values = [str(port) for port in defaults]
    for value in raw_values:
        for piece in str(value).replace(";", ",").split(","):
            piece = piece.strip()
            if not piece:
                continue
            try:
                port = int(piece)
            except ValueError:
                die(f"非法端口: {piece!r}")
            if not 1 <= port <= 65535:
                die(f"端口越界: {port}")
            if port not in ports:
                ports.append(port)
    return ports


def target_hostname(value: Any) -> str:
    """把 URL / host:port / 纯主机名统一成小写主机名。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "//" + text
    try:
        parsed = urllib.parse.urlparse(text)
        host = parsed.hostname or ""
    except ValueError:
        return ""
    return host.strip().strip(".").lower()


def host_allowed(host: str, allow: Sequence[str]) -> bool:
    """授权匹配：精确 host / *.domain / .domain / CIDR。"""
    host = (host or "").strip().strip(".").lower()
    if not host:
        return False
    for raw in allow or []:
        pattern = str(raw or "").strip().lower()
        if not pattern:
            continue
        if "/" in pattern:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False):
                    return True
            except ValueError:
                continue
        elif pattern.startswith("*."):
            base = pattern[2:]
            if host == base or host.endswith("." + base):
                return True
        elif pattern.startswith("."):
            if host.endswith(pattern) or host == pattern[1:]:
                return True
        elif host == pattern:
            return True
    return False


def blocked_host_reason(host: str) -> Optional[str]:
    """无论授权与否都拒绝的地址类别（广播/组播/保留/链路本地/未指定）。"""
    try:
        ip = ipaddress.ip_address(str(host).strip().strip("[]"))
    except ValueError:
        return None
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "multicast/unspecified/reserved"
    if ip.is_link_local:
        return "link-local"
    return None


def resolve_host_addresses(host: str, port: int) -> Tuple[List[str], Optional[str]]:
    """解析目标主机 → (地址列表, 错误原因)。字面 IP 不解析。

    只读探测前先拿到地址，既能在建连前拦截"域名解析到保留地址段"，
    也顺带缩小 TOCTOU（随后按解析出的 IP 建连）。
    """
    text = str(host or "").strip().strip("[]")
    if not text:
        return [], "empty-host"
    try:
        return [str(ipaddress.ip_address(text))], None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(text, int(port), type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        return [], f"dns-failed: {type(exc).__name__}"
    addresses: List[str] = []
    for info in infos:
        try:
            address = str(info[4][0]).split("%", 1)[0]
        except (IndexError, TypeError):
            continue
        if address and address not in addresses:
            addresses.append(address)
    if not addresses:
        return [], "dns-empty"
    return addresses, None


def blocked_addresses(addresses: Sequence[str]) -> List[Dict[str, str]]:
    """批量分类解析结果，返回被拒的 {address, reason}。"""
    blocked: List[Dict[str, str]] = []
    for address in addresses:
        reason = blocked_host_reason(address)
        if reason:
            blocked.append({"address": address, "reason": reason})
    return blocked


def sanitize_banner(data: bytes, limit: int = 200) -> str:
    text = data.decode("utf-8", "replace")
    text = "".join(ch if (ch.isprintable() or ch in " \t") else " " for ch in text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def banner_hint(banner: str) -> str:
    lowered = (banner or "").lower()
    for token, name in (
        ("ssh-", "ssh"),
        ("http/", "http"),
        ("smtp", "smtp"),
        ("ftp", "ftp"),
        ("redis", "redis"),
        ("mysql", "mysql"),
        ("-ERR", "redis"),
    ):
        if token in lowered:
            return name
    return "unknown"


def banner_grab(
    host: str,
    port: int,
    *,
    timeout: float = 2.0,
    max_bytes: int = BANNER_MAX_BYTES,
    connect_host: Optional[str] = None,
) -> Dict[str, Any]:
    """被动 banner grab：只建 TCP 连接并读取，绝不发送任何字节。

    connect_host 用于"已解析并校验过的 IP"建连（避免建连时再次解析）。
    """
    started = time.time()
    dial = str(connect_host or host)
    result: Dict[str, Any] = {
        "host": host,
        "port": int(port),
        "kind": probe_kind(port),
        "read_only": True,
        "sends_bytes": 0,
    }
    if connect_host and dial != host:
        result["connect_ip"] = dial
    try:
        with socket.create_connection((dial, int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                chunk = sock.recv(max(16, int(max_bytes)))
            except (socket.timeout, TimeoutError):
                chunk = b""
    except ConnectionRefusedError:
        return {**result, "status": "closed", "elapsed_ms": int((time.time() - started) * 1000)}
    except (socket.timeout, TimeoutError):
        return {**result, "status": "timeout", "elapsed_ms": int((time.time() - started) * 1000)}
    except OSError as exc:
        return {
            **result,
            "status": "error",
            "error": type(exc).__name__,
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    banner = sanitize_banner(chunk)
    result.update(
        {
            "status": "open",
            "banner": banner,
            "banner_bytes": len(chunk),
            "product_hint": banner_hint(banner),
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    )
    return result


def lateral_paths(out_dir: Path) -> Dict[str, Path]:
    base = out_dir / "campaign" / "lateral"
    return {"dir": base, "plan": base / "lateral_plan.json"}


def plan_lateral_movement(
    credentials: Sequence[Dict[str, Any]],
    hosts: Sequence[str],
    *,
    ports: Sequence[int],
    max_pairs: int = 20,
    source_host: str = "",
) -> Dict[str, Any]:
    """生成侦察计划：每台目标机要探测的端口/类型 + 每个凭据的只读动作建议。"""
    host_list: List[str] = []
    for host in hosts:
        name = target_hostname(host)
        if name and name not in host_list:
            host_list.append(name)
    port_list = [int(port) for port in ports]
    creds = [cred for cred in credentials if isinstance(cred, dict)]
    limit = max(1, int(max_pairs))

    steps: List[Dict[str, Any]] = []
    paths: List[Dict[str, Any]] = []
    for host in host_list:
        probes = [
            {
                "host": host,
                "port": port,
                "kind": probe_kind(port),
                "read_only": True,
                "sends_bytes": 0,
                "command_preview": f"tcp-connect {host}:{port} → read ≤{BANNER_MAX_BYTES}B banner",
            }
            for port in port_list
        ]
        candidates: List[Dict[str, Any]] = []
        for cred in creds:
            cred_type = str(cred.get("type") or "")
            action, relevant_ports = LATERAL_ACTIONS.get(
                cred_type, ("在授权范围内人工确认用途", ())
            )
            targets_here = [port for port in relevant_ports if port in port_list]
            if not targets_here:
                continue
            candidates.append(
                {
                    "credential_id": cred.get("id") or "",
                    "credential_type": cred_type,
                    "action": action,
                    "ports": targets_here,
                    "requires_approval": True,
                }
            )
            for port in targets_here[:limit]:
                paths.append(
                    {
                        "host": host,
                        "port": port,
                        "credential_id": cred.get("id") or "",
                        "credential_type": cred_type,
                        "action": action,
                        "mode": "banner-grab",
                        "requires_approval": True,
                    }
                )
        steps.append(
            {
                "host": host,
                "jump_from": source_host or "",
                "probes": probes,
                "credential_candidates": candidates[:limit],
            }
        )

    plan = {
        "source_host": source_host or "",
        "ports": port_list,
        "steps": steps,
        "paths": paths,
        "approvals": list(LATERAL_APPROVALS),
        "read_only": True,
        "sends_bytes": 0,
    }
    plan["plan_hash"] = hashlib.sha256(
        json.dumps(steps, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return plan


def lateral_movement_stage(
    task_id: str = "",
    *,
    base_url: str = "",
    token: Optional[str] = None,
    artifact_dir: Optional[Path] = None,
    source_host: str = "",
    credentials: Optional[Sequence[Dict[str, Any]]] = None,
    hosts: Optional[Sequence[str]] = None,
    allow: Sequence[str] = (),
    ports: Optional[Sequence[int]] = None,
    dry_run: bool = True,
    max_pairs: int = 20,
    timeout: float = 2.0,
    max_bytes: int = BANNER_MAX_BYTES,
) -> Dict[str, Any]:
    """横向移动阶段：只生成侦察计划（默认）；--dry-run 之外还需显式 --allow 授权清单。

    dry_run=False 时仅在 host_allowed() 命中的目标上做被动 banner grab（不发数据、
    不认证、不投递载荷）；未授权目标全部跳过并记录拒绝原因。
    """
    paths = lateral_paths(DEFAULT_OUT) if artifact_dir is None else {
        "dir": Path(artifact_dir),
        "plan": Path(artifact_dir) / "lateral_plan.json",
    }
    out_dir = Path(paths["dir"]).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    plan_path = out_dir / "lateral_plan.json"

    cred_list = [cred for cred in (credentials or []) if isinstance(cred, dict)]
    host_list = [str(host) for host in (hosts or []) if str(host).strip()]
    if not host_list:
        die("lateral-movement: 缺少目标清单（--targets <file> 或 census targets.json）")
    port_list = parse_port_list(ports)
    allow_list = [str(item).strip() for item in (allow or []) if str(item).strip()]

    plan = plan_lateral_movement(
        cred_list, host_list, ports=port_list, max_pairs=max_pairs, source_host=source_host
    )
    artifact: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "stage": "lateral_movement",
        "generated_at": now_iso(),
        "ok": True,
        "dry_run": bool(dry_run),
        "task_id": task_id,
        "source_host": source_host or "",
        "allow_list": allow_list,
        "credential_count": len(cred_list),
        "target_count": len(plan["steps"]),
        "plan": plan,
        "probes": [],
        "skipped": [],
        "warnings": [],
        "errors": [],
        "notes": [
            "默认只产计划；--fire 才执行被动 banner grab。",
            "--fire 必须配合 --allow（精确 host / *.domain / CIDR），否则拒绝执行。",
        ],
    }

    if dry_run:
        artifact["warnings"].append("dry_run: 未建立任何网络连接")
        write_json(plan_path, artifact)
        artifact["artifact_path"] = str(plan_path)
        log(f"lateral-movement 计划: {len(plan['steps'])} 主机 / {len(plan['paths'])} 条路径 -> {plan_path}")
        return artifact

    if not allow_list:
        die(
            "lateral-movement --fire 需要 --allow 授权目标"
            "（精确 host / *.domain / CIDR，可重复）；拒绝无授权探测"
        )

    results: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    for step in plan["steps"]:
        host = str(step["host"])
        reason = blocked_host_reason(host)
        if reason:
            skipped.append({"host": host, "reason": reason})
            continue
        if not host_allowed(host, allow_list):
            skipped.append({"host": host, "reason": "not-in-allow-list"})
            continue
        probe_port = int(step["probes"][0]["port"]) if step.get("probes") else 0
        addresses, dns_error = resolve_host_addresses(host, probe_port)
        if not addresses:
            skipped.append({"host": host, "reason": dns_error or "dns-failed"})
            log(f"跳过 {host}: {dns_error or 'dns-failed'}")
            continue
        blocked = blocked_addresses(addresses)
        if blocked:
            # 域名解析到保留/链路本地/组播段同样拒绝（不只是字面 IP）
            skipped.append(
                {
                    "host": host,
                    "reason": f"resolves-to-{blocked[0]['reason']}",
                    "addresses": [item["address"] for item in blocked],
                }
            )
            log(f"跳过 {host}: 解析到 {blocked[0]['reason']} ({blocked[0]['address']})")
            continue
        connect_ip = addresses[0]
        for probe in step["probes"]:
            result = banner_grab(
                host,
                int(probe["port"]),
                timeout=max(0.2, float(timeout)),
                max_bytes=max_bytes,
                connect_host=connect_ip,
            )
            results.append(result)
            log(f"banner grab {host} ({connect_ip}):{probe['port']} -> {result.get('status')}")

    artifact["probes"] = results
    artifact["skipped"] = skipped
    if skipped:
        artifact["warnings"].append("部分目标未授权或被地址类别拒绝，已跳过")
    if not results:
        artifact["ok"] = False
        artifact["errors"].append("没有任何目标被授权探测（检查 --allow / --targets）")
        artifact["_exit_code"] = 1
    write_json(plan_path, artifact)
    artifact["artifact_path"] = str(plan_path)
    log(
        f"lateral-movement: 探测 {len(results)} 条 / 跳过 {len(skipped)} 台 -> {plan_path}"
    )
    return artifact


def stage_campaign(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = campaign_paths(out_dir)
    paths["dir"].mkdir(parents=True, exist_ok=True)

    fire = bool(getattr(args, "fire", False))
    if fire and (args.dry_run or args.no_submit):
        die("campaign: --fire 与 --dry-run/--no-submit 互斥（--fire 才是真实下发）")

    if args.from_targets:
        src = Path(args.from_targets).resolve()
        data = read_json_object(src, "targets 对象")
        targets = [t for t in (data.get("targets") or []) if isinstance(t, dict)]
        clue = str(data.get("clue") or args.clue or "")
        product = str(data.get("product") or "")
        if not clue or not product:
            fp_file = fingerprint_paths(out_dir)["fingerprint"]
            if fp_file.exists():
                fp_data = read_json_object(fp_file, "fingerprint 对象")
                clue = clue or str(fp_data.get("clue") or "")
                product = product or str(fp_data.get("product") or "")
    else:
        affected_file = Path(args.affected).resolve() if args.affected else verify_paths(out_dir)["affected"]
        if not affected_file.exists() and not fire:
            log(f"campaign: 未下发(--fire)且 {affected_file} 不存在,生成空任务清单")
            affected = {"targets": [], "clue": args.clue or ""}
        else:
            affected = read_json_object(affected_file, "affected 对象")
        if affected.get("dry_run"):
            log("警告: verify 结果为 --dry-run 产物,命中列表为空")
        hits = affected.get("targets") or []
        targets = []
        for hit in hits:
            targets.append(
                {
                    "url": hit.get("url") or hit.get("host") or "",
                    "host": hit.get("host") or hit.get("url") or "",
                    "hostname": hit.get("host") or "",
                    "matches": hit.get("matches") or [],
                }
            )
        clue = str(affected.get("clue") or args.clue or "")
        product = ""
        fp_file = fingerprint_paths(out_dir)["fingerprint"]
        if fp_file.exists():
            product = str(read_json_object(fp_file, "fingerprint 对象").get("product") or "")

    targets = targets[: max(1, int(args.limit))]
    tasks = build_campaign_tasks(targets, clue=clue, product=product, group=args.single_task)

    artifact: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "stage": "campaign",
        "ok": True,
        "generated_at": now_iso(),
        "dry_run": not fire,
        "fire": fire,
        "clue": clue,
        "product": product,
        "target_count": len(targets),
        "task_count": len(tasks),
        "tasks": tasks,
        "next_stages": [
            {"name": "collect_credentials", "status": "implemented", "interface": "collect_credentials_stage", "cli": "collect-credentials"},
            {"name": "lateral_movement", "status": "implemented", "interface": "lateral_movement_stage", "cli": "lateral-movement"},
        ],
    }

    if not tasks:
        log("campaign: 没有命中目标,生成空任务清单 (先用 --from-targets 或跑真实 verify)")
        write_json(paths["tasks"], artifact)
        return artifact

    write_json(paths["tasks"], artifact)
    log(f"ARTEX 任务清单 -> {paths['tasks']} ({len(tasks)} 条)")

    if not fire:
        log("默认 dry-run: 只生成任务清单,未调用 ARTEX API (真实下发请加 --fire)")
        return artifact

    creds = load_artex_credentials()
    base_url = args.base_url or creds.get("ARTEX_BASE_URL") or DEFAULT_ARTEX_BASE_URL
    log(f"ARTEX: {base_url} (凭据来源: {'env/file' if creds else '无'})")

    submitted: Dict[str, Any] = {"generated_at": now_iso(), "base_url": base_url, "tasks": []}
    token, login_info = artex_ensure_token(creds, base_url, args.timeout)
    submitted["auth"] = login_info
    if not token:
        artifact["ok"] = False
        artifact["error"] = str(login_info.get("error") or "ARTEX 登录失败")
        write_json(paths["submitted"], submitted)
        write_json(paths["tasks"], artifact)
        die("campaign: " + artifact["error"])
    if login_info.get("source") == "login":
        log("ARTEX 登录成功")

    code, ping = artex_request("GET", "/api/health", base_url=base_url, token=token, timeout=args.timeout)
    submitted["health"] = {"status_code": code, "body": ping}
    if not (200 <= int(code) < 300):
        artifact["ok"] = False
        artifact["error"] = f"ARTEX /api/health 返回 {code}"
        write_json(paths["submitted"], submitted)
        write_json(paths["tasks"], artifact)
        die(f"campaign: ARTEX /api/health 返回 {code},终止下发 (0 个任务已创建)")

    scope_failed: List[Dict[str, Any]] = []
    scope_sent = 0
    for task in tasks:
        payload = {
            "name": task["name"],
            "description": task["description"],
            "goal": task["goal"],
            "target_gate": True,
        }
        code, body = artex_request(
            "POST", "/api/tasks", base_url=base_url, token=token, payload=payload, timeout=args.timeout
        )
        entry: Dict[str, Any] = {"name": task["name"], "create_status": code, "response": body}
        task_id = ""
        if isinstance(body, dict):
            task_id = str(body.get("id") or body.get("task_id") or (body.get("task") or {}).get("id") or "")
        if code in (200, 201) and task_id:
            entry["task_id"] = task_id
            scope_url = f"/api/tasks/{urllib.parse.quote(task_id, safe='')}/scope"
            items: List[Dict[str, Any]] = []
            bad_inputs: List[Dict[str, Any]] = []
            seen_items: Set[Tuple[str, str]] = set()
            raw_scopes = list(task.get("scope") or [])
            for raw_scope in raw_scopes[:MAX_SCOPE_ITEMS]:
                item = scope_item(raw_scope)
                if not item:
                    bad_inputs.append({"input": raw_scope, "error": "无法归一为 ARTEX scope 值"})
                    continue
                key = (item["kind"], item["value"])
                if key in seen_items:
                    continue
                seen_items.add(key)
                sc, sb = artex_request(
                    "POST", scope_url, base_url=base_url, token=token, payload=item, timeout=args.timeout
                )
                ok = 200 <= int(sc) < 300
                items.append({**item, "status_code": int(sc), "ok": ok, "response": sb})
                if ok:
                    scope_sent += 1
                    log(f"ARTEX scope 下发: task={task_id} {item['kind']}={item['value']} -> {sc}")
                else:
                    scope_failed.append(
                        {"task_id": task_id, **item, "status_code": int(sc), "response": sb}
                    )
                    log(f"ARTEX scope 下发失败: task={task_id} {item['kind']}={item['value']} -> {sc}")
            if not items and not bad_inputs:
                bad_inputs.append({"input": "", "error": "任务没有任何可下发的 scope 项"})
            for bad in bad_inputs:
                scope_failed.append({"task_id": task_id, **bad})
            entry["scope"] = {
                "ok": bool(items) and not bad_inputs and all(item["ok"] for item in items),
                "items": items,
                "unparsed": bad_inputs,
            }
            if len(raw_scopes) > MAX_SCOPE_ITEMS:
                entry["scope"]["truncated"] = len(raw_scopes) - MAX_SCOPE_ITEMS
        else:
            entry["scope"] = {"ok": False, "items": [], "error": "任务创建失败，未下发 scope"}
        submitted["tasks"].append(entry)
        log(f"ARTEX 任务下发: {task['name']} -> {code} id={task_id or '-'}")
    submitted["scope_sent"] = scope_sent
    submitted["scope_failed"] = scope_failed

    write_json(paths["submitted"], submitted)
    artifact["submitted_path"] = str(paths["submitted"])
    ok_count = sum(1 for t in submitted["tasks"] if t.get("task_id"))
    artifact["submitted_count"] = ok_count
    artifact["scope_sent"] = scope_sent
    artifact["scope_failed"] = scope_failed
    artifact["ok"] = ok_count == len(tasks) and not scope_failed
    if not artifact["ok"]:
        problems = []
        if ok_count != len(tasks):
            problems.append(f"{len(tasks) - ok_count}/{len(tasks)} 个 ARTEX 任务下发失败")
        if scope_failed:
            problems.append(f"{len(scope_failed)} 条 ARTEX scope 下发失败")
        artifact["error"] = "; ".join(problems)
    write_json(paths["tasks"], artifact)
    log(
        f"campaign: {ok_count}/{len(tasks)} 个任务下发成功, scope {scope_sent} 条成功/"
        f"{len(scope_failed)} 条失败 -> {paths['submitted']}"
    )
    result: Dict[str, Any] = dict(artifact)
    if not artifact["ok"]:
        result["_exit_code"] = 1
    return result


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def stage_collect_credentials(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = creds_paths(out_dir)
    findings = Path(args.findings).resolve() if args.findings else None
    evidence = [Path(item).resolve() for item in (args.evidence_dir or [])]
    if not findings and not evidence and not args.task_id:
        die("collect-credentials: 需要 --findings / --evidence-dir / --task-id 至少一个输入")
    if args.task_id and not args.dry_run:
        log("collect-credentials: 将向 ARTEX 拉取 findings（凭据只从 artex.env / 环境变量读取）")
    return collect_credentials_stage(
        args.task_id or "",
        base_url=args.base_url or "",
        token=None,
        artifact_dir=paths["dir"],
        findings=findings,
        evidence_dirs=evidence,
        dry_run=bool(args.dry_run),
        include_plaintext=bool(args.include_plaintext),
        max_files=max(1, int(args.max_files)),
        max_file_bytes=max(1024, int(args.max_file_bytes)),
        findings_limit=max(1, int(args.limit_findings)),
        timeout=max(1, int(args.timeout)),
    )


def stage_lateral_movement(args: argparse.Namespace) -> Dict[str, Any]:
    out_dir = Path(args.out_dir).resolve()
    paths = lateral_paths(out_dir)
    if args.fire and args.dry_run:
        die("lateral-movement: --fire 与 --dry-run 互斥")

    cred_file = (
        Path(args.credentials).resolve() if args.credentials else creds_paths(out_dir)["credentials"]
    )
    credentials: List[Dict[str, Any]] = []
    if cred_file.exists():
        data = read_json_object(cred_file, "credentials 对象")
        credentials = [item for item in (data.get("credentials") or []) if isinstance(item, dict)]
    else:
        log(f"警告: 凭据清单不存在 {cred_file}，计划只含端口探测")

    target_file = Path(args.targets).resolve() if args.targets else census_paths(out_dir)["targets"]
    if not target_file.exists():
        die(f"目标文件不存在: {target_file} (先跑 census 或加 --targets)")
    targets = load_targets_from_file(target_file)
    hosts = [str(item.get("hostname") or item.get("host") or "") for item in targets]

    return lateral_movement_stage(
        "",
        artifact_dir=paths["dir"],
        source_host=args.source_host or "",
        credentials=credentials,
        hosts=hosts,
        allow=args.allow or [],
        ports=args.port or None,
        dry_run=not bool(args.fire),
        max_pairs=max(1, int(args.max_pairs)),
        timeout=float(args.probe_timeout),
        max_bytes=max(16, int(args.max_banner_bytes)),
    )


def add_common(parser: argparse.ArgumentParser, with_clue: bool = True) -> None:
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT),
        help=f"输出根目录 (默认 {DEFAULT_OUT})",
    )
    parser.add_argument("--dry-run", action="store_true", help="只规划/落盘输入,不执行外部动作")
    parser.add_argument("--json", action="store_true", help="把本段结果 JSON 摘要打印到 stdout")
    if with_clue:
        parser.add_argument("--clue", default="", help="线索文本(默认沿用上游 intel/fingerprint 记录)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pipeline.py",
        description=(
            "clue-pipeline · 任意线索 → 自动化安全评估流水线\n"
            "intel → fingerprint → census → verify → campaign\n"
            "  (+ collect-credentials 凭据归类 / lateral-movement 只读侦察计划)\n"
            "纯 python3 标准库;凭据只读 ~/.config/credentials/;默认不投递任何利用载荷。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "用法:\n"
            "  intel       python3 tools/clue-pipeline/pipeline.py intel \"CVE-2026-97229 GitLab Onigmo RCE\"\n"
            "  fingerprint python3 tools/clue-pipeline/pipeline.py fingerprint [--intel out/intel/intel.json]\n"
            "              [--affected \">=3.4.0,<3.4.14\"]  # 版本区间 → nuclei dsl matcher\n"
            "  census      python3 tools/clue-pipeline/pipeline.py census --size 10 [--dry-run]\n"
            "  verify      python3 tools/clue-pipeline/pipeline.py verify --limit 10   [--dry-run]\n"
            "  campaign    python3 tools/clue-pipeline/pipeline.py campaign            # 默认只生成清单\n"
            "  campaign    python3 tools/clue-pipeline/pipeline.py campaign --fire      # 真实下发 ARTEX\n"
            "  collect-credentials  python3 tools/clue-pipeline/pipeline.py collect-credentials \\\n"
            "              --findings out/findings.json --evidence-dir ./evidence\n"
            "  lateral-movement     python3 tools/clue-pipeline/pipeline.py lateral-movement \\\n"
            "              --targets out/census/targets.json [--fire --allow 203.0.113.0/24]\n"
            "\n示例(端到端):\n"
            "  python3 tools/clue-pipeline/pipeline.py intel \"CVE-2026-97229 GitLab Onigmo RCE\"\n"
            "  python3 tools/clue-pipeline/pipeline.py fingerprint\n"
            "  python3 tools/clue-pipeline/pipeline.py census --size 20 --dry-run\n"
            "  python3 tools/clue-pipeline/pipeline.py verify --dry-run\n"
            "  python3 tools/clue-pipeline/pipeline.py campaign            # 清单\n"
            "\n所有产物落在 tools/clue-pipeline/out/,详见 README.md。"
        ),
    )
    parser.add_argument("--version", action="version", version=f"clue-pipeline {VERSION}")
    sub = parser.add_subparsers(
        dest="stage",
        required=True,
        metavar="{intel,fingerprint,census,verify,campaign,collect-credentials,lateral-movement}",
    )

    p = sub.add_parser(
        "intel",
        help="① 线索 → 结构化漏洞情报 (本地 :4000 网关, model=qwen4-sec)",
        description="调用 http://127.0.0.1:4000/v1/chat/completions 把任意线索归一化为结构化 JSON。",
    )
    p.add_argument("clue", nargs="*", help="线索:CVE 编号 / 产品名 / 推文文本 / 泄露描述")
    p.add_argument("--gateway", default=DEFAULT_GATEWAY, help=f":4000 网关地址 (默认 {DEFAULT_GATEWAY})")
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"网关模型档位 (默认 {DEFAULT_MODEL})")
    p.add_argument("--timeout", type=int, default=300, help="网关请求超时秒 (默认 300)")
    p.add_argument("--max-tokens", type=int, default=2000, help="最大生成 token (默认 2000)")
    p.add_argument("--offline", action="store_true", help="复用已有 out/intel/intel.json,不调用网关")
    add_common(p, with_clue=False)
    p.set_defaults(func=stage_intel)

    p = sub.add_parser(
        "fingerprint",
        help="② intel → FOFA 查询 (fq lint 校验) + 双 nuclei 模板(宽指纹/窄版本)",
        description=(
            "从 intel 结果确定性生成 FOFA 查询,逐条用 `fq lint` 校验,并生成两份安全 nuclei 模板:"
            "宽指纹(无 DSL, 有指纹无版本号也命中) + 窄版本(compare_versions DSL, 解析不出区间则只生成前者)。"
        ),
    )
    p.add_argument("--intel", help="intel.json 路径 (默认 out/intel/intel.json)")
    p.add_argument("--product", help="覆盖产品名(用于提取 FOFA 关键词)")
    p.add_argument("--fq", default=DEFAULT_FQ, help=f"fq 可执行文件 (默认 {DEFAULT_FQ})")
    p.add_argument("--nuclei", default=DEFAULT_NUCLEI, help=f"nuclei 可执行文件 (默认 {DEFAULT_NUCLEI})")
    p.add_argument("--max-queries", type=int, default=2, help="最终选用的 FOFA 查询条数 (默认 2)")
    p.add_argument(
        "--affected",
        action="append",
        help='覆盖受影响版本区间(可重复)，如 --affected ">=3.4.0,<3.4.14"（只进 -affected 窄版本模板）',
    )
    p.add_argument("--templates-dir", help="nuclei 模板输出目录 (默认 out/nuclei)")
    p.add_argument("--skip-lint", action="store_true", help="跳过 fq lint (不推荐)")
    p.add_argument("--skip-template-validate", action="store_true", help="跳过 nuclei -validate")
    p.add_argument("--llm-queries", action="store_true", help="额外让网关推荐 FOFA 查询(默认关闭)")
    p.add_argument("--gateway", default=DEFAULT_GATEWAY, help=":4000 网关地址(--llm-queries 时使用)")
    p.add_argument("--model", default=DEFAULT_MODEL, help="网关模型档位(--llm-queries 时使用)")
    p.add_argument("--timeout", type=int, default=180, help="网关请求超时秒")
    add_common(p)
    p.set_defaults(func=stage_fingerprint)

    p = sub.add_parser(
        "census",
        help="③ 普查: frs export 调 FOFA 采集目标清单",
        description="用 subprocess 调 `frs export --query ... --format json --raw` 采集,归一去重后写 targets.json。",
    )
    p.add_argument("--fingerprint", help="fingerprint.json 路径 (默认 out/fingerprint/fingerprint.json)")
    p.add_argument("--query", action="append", help="覆盖 FOFA 查询(可重复)")
    p.add_argument("--size", type=int, default=10, help="每条查询采集目标上限 (默认 10, 上限 100)")
    p.add_argument("--frs", default=DEFAULT_FRS, help=f"frs 可执行文件 (默认 {DEFAULT_FRS})")
    p.add_argument("--max-queries", type=int, default=2, help="最多执行几条查询 (默认 2)")
    p.add_argument("--from-file", help="离线模式: 从 URL/host 列表或 frs JSON 载入目标")
    p.add_argument("--timeout", type=int, default=300, help="单条 frs 采集超时秒")
    add_common(p)
    p.set_defaults(func=stage_census)

    p = sub.add_parser(
        "verify",
        help="④ 验证: nuclei 无害模板扫描并汇总目标(-affected 命中标记 version_checked)",
        description=(
            "模板白名单审计: 只放行 GET + info/low + 安全 matcher 的模板(其余跳过并记录),"
            "通过审计的模板复制到 out/verify/approved-templates 后交给 nuclei;命中汇总为 affected.json。"
        ),
    )
    p.add_argument("--census", help="targets.json 路径 (默认 out/census/targets.json)")
    p.add_argument("--targets", help="直接指定目标文件 (URL 列表或 frs JSON)")
    p.add_argument("--templates", help="nuclei 模板目录 (默认 out/nuclei)")
    p.add_argument("--nuclei", default=DEFAULT_NUCLEI, help=f"nuclei 可执行文件 (默认 {DEFAULT_NUCLEI})")
    p.add_argument("--limit", type=int, default=10, help="最多扫描目标数 (默认 10)")
    p.add_argument("--rate-limit", type=int, default=20, help="nuclei 每秒请求数 (默认 20)")
    p.add_argument("--http-timeout", type=int, default=10, help="nuclei 单请求超时秒 (默认 10)")
    p.add_argument("--timeout", type=int, default=600, help="nuclei 整体超时秒")
    add_common(p)
    p.set_defaults(func=stage_verify)

    p = sub.add_parser(
        "campaign",
        help="⑤ 出击: 命中目标 → ARTEX 任务清单 (--fire 真实下发)",
        description=(
            "把 verify 命中目标转成 ARTEX 任务清单；默认只生成清单（dry-run），"
            "加 --fire 才登录 ARTEX 并 POST /api/tasks 真实下发。"
            "凭据只从 ARTEX_CREDENTIALS_FILE / ~/.config/credentials/artex.env / 环境变量读取。"
        ),
    )
    p.add_argument("--affected", help="affected.json 路径 (默认 out/verify/affected.json)")
    p.add_argument("--from-targets", help="跳过 verify: 直接使用 census targets.json 生成任务")
    p.add_argument("--base-url", help="ARTEX 基地址 (默认读 ARTEX_BASE_URL / artex.env)")
    p.add_argument("--limit", type=int, default=5, help="最多生成任务数 (默认 5)")
    p.add_argument("--single-task", action="store_true", help="所有目标合并为一个 ARTEX 任务")
    p.add_argument(
        "--fire",
        action="store_true",
        help="真实下发: 登录 ARTEX 并 POST /api/tasks (默认不加则只生成清单)",
    )
    p.add_argument("--no-submit", action="store_true", help="兼容别名: 等同默认行为(只生成清单)")
    p.add_argument("--timeout", type=int, default=60, help="ARTEX API 超时秒")
    add_common(p)
    p.set_defaults(func=stage_campaign)

    p = sub.add_parser(
        "collect-credentials",
        help="⑥ 凭据收集: ARTEX findings / 本地证据 → 结构化脱敏凭据清单",
        description=(
            "从 ARTEX findings JSON 与/或本地证据目录提取凭据，按 ssh_private_key / password / "
            "jwt / api_key / db_url 归类；只读取本地文件，给 --task-id 才向 ARTEX 拉取 findings"
            "（--dry-run 可完全断网）；明文只在 --include-plaintext 时另存 0600 文件。"
        ),
    )
    p.add_argument("--findings", help="ARTEX findings JSON (export 结果或 /api/exploration/findings 响应)")
    p.add_argument(
        "--evidence-dir", action="append", default=[], help="本地证据目录(可重复，只读扫描)"
    )
    p.add_argument("--task-id", default="", help="从 ARTEX 拉取该任务的 findings(--dry-run 时不触网)")
    p.add_argument("--base-url", help="ARTEX 基地址 (默认读 ARTEX_BASE_URL / artex.env)")
    p.add_argument("--limit-findings", type=int, default=200, help="单次拉取 findings 上限 (默认 200)")
    p.add_argument("--max-files", type=int, default=200, help="证据目录最多扫描文件数 (默认 200)")
    p.add_argument("--max-file-bytes", type=int, default=2000000, help="单文件字节上限 (默认 2MB)")
    p.add_argument(
        "--include-plaintext",
        action="store_true",
        help="额外写 credentials.plaintext.json (chmod 600，默认不写)",
    )
    p.add_argument("--timeout", type=int, default=60, help="ARTEX API 超时秒")
    add_common(p, with_clue=False)
    p.set_defaults(func=stage_collect_credentials)

    p = sub.add_parser(
        "lateral-movement",
        help="⑦ 横向侦察计划: 凭据 × 目标 → 只读 banner grab (默认 dry-run)",
        description=(
            "用凭据清单和目标清单生成横向侦察计划；--fire 只在 --allow 显式授权的目标上做"
            "被动 banner grab (TCP connect + 读取 ≤256B)，不发送任何字节、不认证、不投递载荷。"
        ),
    )
    p.add_argument("--credentials", help="collect-credentials 产物 (默认 out/campaign/creds/credentials.json)")
    p.add_argument("--targets", help="目标清单(JSON targets 或 URL/host 文本；默认 out/census/targets.json)")
    p.add_argument("--port", action="append", type=int, default=[], help="探测端口(可重复，默认 22/80/443)")
    p.add_argument(
        "--allow",
        action="append",
        default=[],
        help="授权目标: 精确 host / *.domain / .domain / CIDR (可重复；--fire 必填)",
    )
    p.add_argument("--source-host", default="", help="已确认的跳板主机(仅记录在计划里)")
    p.add_argument("--max-pairs", type=int, default=20, help="每台目标最多生成的凭据路径数 (默认 20)")
    p.add_argument("--probe-timeout", type=float, default=2.0, help="单次 banner grab 超时秒 (默认 2.0)")
    p.add_argument("--max-banner-bytes", type=int, default=BANNER_MAX_BYTES, help="单次最多读取字节数")
    p.add_argument("--fire", action="store_true", help="执行被动 banner grab(默认只产计划)")
    add_common(p, with_clue=False)
    p.set_defaults(func=stage_lateral_movement)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.func(args)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("已中断", 130)
    except Exception as exc:  # 兜底: 任何意外输入都以非零码干净退出,不抛 traceback
        die(f"{args.stage}: {type(exc).__name__}: {exc}")
    exit_code = 0
    if isinstance(result, dict):
        exit_code = int(result.get("_exit_code", 0) or 0)
        printable = {k: v for k, v in result.items() if k != "_exit_code"}
    else:
        printable = result
    if getattr(args, "json", False) and printable is not None:
        print(json.dumps(printable, ensure_ascii=False, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
