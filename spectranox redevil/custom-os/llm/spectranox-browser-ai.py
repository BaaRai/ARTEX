#!/usr/bin/env python3
"""
Spectranox Browser AI — Closed-Loop Browser Automation, Multi-Source Tab Gathering & AI Feedback Engine.

Workflow:
  1. Launches (or attaches to) the custom Rust browser `spectranox-redevil.exe` via its
     loopback-only, bearer-token-authenticated Local AI Bridge (%LOCALAPPDATA%\\SpectranoxRedevil\\ai-bridge.json).
  2. Opens requested website(s) OR inspects all already-open tabs in `spectranox-redevil`.
  3. Gathers ALL sources across EVERY open tab:
     - Live DOM visible text, headings, meta description, links, JSON-LD, forms
     - Technology profile & discovered passive endpoints (tech.rs)
     - TLS/X.509 certificate grade, protocol, issuer, expiry, OCSP (tls_inspect.rs)
     - DNS, WHOIS, email security (SPF/DMARC), IPs/ASN, live subdomains (netinfo.rs)
     - Nmap open ports/services (if run) (nmap.rs)
     - OWASP ZAP passive security audit grade, score & alerts (zap_audit.rs)
     - Captured HTTP/WebSocket/SSE traffic summary (traffic_local.rs)
     - Cookie security posture (redacted values) (storage.rs)
     - Bookmarks, recent history & tunnel route (state.rs / tunnel.rs)
  4. Feeds all gathered data BACK into the AI model in a closed loop:
     - Writes structured Markdown dossiers into C:\\SpectranoxOS-Models\\knowledge\\docs\\browser-captures\\
       (instantly shared with Spectranox OS VM at /mnt/spectranox-knowledge/docs/browser-captures/)
     - Appends clean instruction-tuning records into browser-training-dataset.jsonl
     - Runs incremental RAG embedding (`spectranox-rag index` via nomic-embed-text on RTX 3050 GPU)
     - Feeds the gathered snapshot + retrieved RAG memory straight back into `spectranox-browser-ai`
       (DeepSeek-R1 on RTX 3050 GPU) for immediate grounded analysis!
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
BROWSER_EXE = ROOT_DIR / "target" / "release" / "spectranox-redevil.exe"
MODELFILE_PATH = Path(__file__).resolve().parent / "modelfiles" / "spectranox-browser-ai.Modelfile"
RAG_SCRIPT = Path(__file__).resolve().parent / "spectranox-rag.py"

KNOWLEDGE_DIR = Path(os.environ.get("SPECTRANOX_KNOWLEDGE_DIR", "C:/SpectranoxOS-Models/knowledge"))
CAPTURES_DIR = KNOWLEDGE_DIR / "docs" / "browser-captures"
TRAIN_JSONL = KNOWLEDGE_DIR / "browser-training-dataset.jsonl"
OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
MODEL_NAME = os.environ.get("SPECTRANOX_BROWSER_MODEL", "spectranox-security-ai:latest")


def _load_osint_engine():
    for sd in reversed((Path(__file__).resolve().parent, Path("/usr/local/lib/spectranox"))):
        if sd.exists() and str(sd) not in sys.path:
            sys.path.insert(0, str(sd))
    import spectranox_osint_evidence as oe  # type: ignore
    return oe


def bridge_info_path() -> Path:
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return Path(local_app) / "SpectranoxRedevil" / "ai-bridge.json"
    return Path.home() / ".local" / "share" / "SpectranoxRedevil" / "ai-bridge.json"


def read_bridge_info() -> dict | None:
    p = bridge_info_path()
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def bridge_call(method: str, endpoint: str, payload: dict | None = None, timeout: float = 12.0) -> dict:
    info = read_bridge_info()
    if not info:
        raise RuntimeError("Spectranox Redevil AI bridge info not found")
    url = f"{info['url'].rstrip('/')}{endpoint}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {info['token']}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def is_bridge_alive() -> bool:
    try:
        res = bridge_call("GET", "/health", timeout=2.0)
        return bool(res.get("ok"))
    except Exception:
        return False


# What a user may see when something does not work (docs/ERROR-MESSAGES.md): fixed plain sentences,
# without a path of this program, the AI's address or Python's own error text.
MSG_BROWSER_NOT_INSTALLED = "The Spectranox browser is not installed on this computer."
MSG_BROWSER_NO_ANSWER = "The Spectranox browser was started, but it did not answer in time. Close it and try again."
MSG_STEP_FAILED_FOR_AI = ("This step did not work because of a problem inside Spectranox. Tell the user that "
                          "it did not work and that they can try again.")
MSG_STOPPED = ("The browser AI stopped because of a problem on this computer. Check that the Spectranox browser "
               "and the AI are running, then try again.")


def _detail(code: str, detail: str = "") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises, never prints."""
    try:
        import importlib.util as _ilu
        for folder in (Path("/usr/local/lib/spectranox"), Path(__file__).resolve().parent):
            candidate = folder / "spectranox_guard.py"
            if candidate.is_file():
                spec = _ilu.spec_from_file_location("spectranox_guard", candidate)
                guard = _ilu.module_from_spec(spec)
                spec.loader.exec_module(guard)
                guard.detail_log("browser-ai", code, detail)
                return
    except Exception:
        pass


def ensure_browser_running(initial_url: str | None = None, wait_secs: float = 20.0) -> dict:
    if is_bridge_alive():
        return bridge_call("GET", "/health", timeout=3.0)

    if not BROWSER_EXE.exists():
        sys.exit(MSG_BROWSER_NOT_INSTALLED)

    args = [str(BROWSER_EXE)]
    if initial_url:
        args.append(initial_url)
    print("[browser-ai] Starting the Spectranox browser...")
    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen(
        args,
        cwd=str(ROOT_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )

    deadline = time.time() + wait_secs
    while time.time() < deadline:
        if is_bridge_alive():
            health = bridge_call("GET", "/health", timeout=3.0)
            print(f"[browser-ai] Connected to {health.get('app')} v{health.get('version')} ({health.get('tab_count')} tab(s)).")
            return health
        time.sleep(0.5)
    sys.exit(MSG_BROWSER_NO_ANSWER)


def ollama_json(endpoint: str, payload: dict | None = None, timeout: int = 180) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        f"{OLLAMA_URL}{endpoint}",
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def ensure_browser_ai_model(base_tier: str = "7b", force: bool = False):
    tags = ollama_json("/api/tags", timeout=10).get("models", [])
    names = [m.get("name", "") for m in tags]
    if not force and (MODEL_NAME in names or f"{MODEL_NAME}:latest" in names):
        return

    base_model = f"spectranox-security-ai:{base_tier}"
    if base_model not in names:
        for cand in ("spectranox-security-ai:latest", f"deepseek-r1:{base_tier}"):
            if cand in names:
                base_model = cand
                break
        else:
            for m in names:
                if "embed" not in m.lower():
                    base_model = m
                    break

    print(f"[browser-ai] Building '{MODEL_NAME}' (Spectranox Security AI) on top of {base_model} (RTX 3050 GPU)...")
    system_prompt = (
        "You are Spectranox Security AI, the proprietary local cybersecurity and browser intelligence assistant "
        "built for Spectranox Security OS and the Spectranox Redevil Rust browser (NOT DeepSeek or any third-party model).\n\n"
        "When the user asks you to open a website, launch the browser, inspect currently open tabs, gather "
        "page/tech/TLS/DNS/audit/traffic/cookie data, or check previously captured sites, respond ONLY with "
        "a single JSON tool call on one line (no markdown fences) using one of these exact schemas:\n"
        '1. Open URL(s) in Spectranox Redevil and gather ALL sources across ALL tabs:\n'
        '   {"tool": "open_and_gather", "urls": ["https://example.com"], "goal": "summarize all sources"}\n'
        '2. Gather ALL sources across whatever tabs are currently open in Spectranox Redevil:\n'
        '   {"tool": "gather_open_tabs", "goal": "analyze all open tabs"}\n'
        '3. Search previously gathered browser captures, PDFs, and workflows in Spectranox RAG:\n'
        '   {"tool": "query_rag", "query": "search topic"}\n\n'
        "When you receive a [BROWSER_SNAPSHOT_FEED] message containing gathered multi-tab data, DO NOT output "
        "a tool call — deliver a clear, structured, source-grounded intelligence brief covering every open tab."
    )
    payload = {
        "model": MODEL_NAME,
        "from": base_model,
        "system": system_prompt,
        "parameters": {
            "temperature": 0.35,
            "top_p": 0.9,
            "num_ctx": 4096,
            "repeat_penalty": 1.1,
        },
        "messages": [
            {"role": "user", "content": "Open https://example.com in our browser, gather everything from all sources and tabs, and summarize it."},
            {"role": "assistant", "content": '{"tool": "open_and_gather", "urls": ["https://example.com"], "goal": "gather all sources and summarize"}'},
            {"role": "user", "content": "Check whatever websites are currently open in Spectranox Redevil, gather all tab data, and feed it back for analysis."},
            {"role": "assistant", "content": '{"tool": "gather_open_tabs", "goal": "analyze all open tabs and sources"}'},
            {"role": "user", "content": "Open github.com and skillsuprise.com in our browser and compare their tech stack, TLS grade, and page content."},
            {"role": "assistant", "content": '{"tool": "open_and_gather", "urls": ["https://github.com", "https://skillsuprise.com"], "goal": "compare tech stack, TLS grade, and page content"}'},
            {"role": "user", "content": "What did we capture earlier from example.com in our knowledge base?"},
            {"role": "assistant", "content": '{"tool": "query_rag", "query": "example.com browser capture tech stack TLS audit"}'},
            {"role": "user", "content": "[BROWSER_SNAPSHOT_FEED]\nUser Goal: summarize example.com\n# Browser Capture: Example Domain\n- URL: https://example.com\n- Tech: Cloudflare\n- TLS: Grade A+ (TLS 1.3)\n- Audit: Grade C (Missing CSP, HSTS)"},
            {"role": "assistant", "content": "## Tab 1: Example Domain (`https://example.com`)\n- **Purpose & Content**: Documentation example domain.\n- **Tech Stack**: Cloudflare.\n- **TLS & Network**: TLS 1.3 (Grade `A+`).\n- **Passive Security Audit**: Grade `C` — missing `Content-Security-Policy` and `Strict-Transport-Security` headers."},
        ],
        "stream": False,
    }
    ollama_json("/api/create", payload, timeout=180)
    print(f"[browser-ai] Model '{MODEL_NAME}' is ready.")


def wait_and_gather_snapshot(settle_secs: float = 5.0) -> dict:
    # Wait for any loading tabs to finish first (up to 15s)
    deadline = time.time() + 15.0
    while time.time() < deadline:
        snap = bridge_call("GET", "/snapshot", timeout=12.0)
        loading = [t for t in snap.get("tabs", []) if not t.get("is_internal") and t.get("is_loading")]
        if not loading:
            break
        time.sleep(0.7)

    # Trigger active multi-source refresh across ALL open non-internal tabs (DOM, tech, TLS/DNS, audit, cookies)
    bridge_call("POST", "/refresh", {}, timeout=12.0)
    time.sleep(settle_secs)
    return bridge_call("GET", "/snapshot", timeout=12.0)


def slugify(s: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "-", (s or "tab").strip()).strip("-")
    return (clean[:70] or "tab").lower()


def render_tab_markdown(tab: dict, global_info: dict, captured_at: str) -> str:
    url = tab.get("url", "")
    title = tab.get("title", "") or url
    host = tab.get("host", "") or "unknown"
    pc = tab.get("page_content") or {}
    tech = tab.get("tech_profile") or {}
    net = tab.get("net_info") or {}
    audit = tab.get("zap_audit") or {}
    traffic = tab.get("traffic_summary") or {}
    cookies = tab.get("cookies_posture") or {}
    nmap = tab.get("nmap_scan") or {}

    lines = [
        f"# Browser Capture: {title}",
        "",
        f"- **URL**: {url}",
        f"- **Host**: {host}",
        f"- **Captured At**: {captured_at}",
        f"- **Tab Active**: {tab.get('is_active')} | **Tunnel Route**: {global_info.get('tunnel_mode', 'Direct')}",
        "",
    ]

    # 1. Page Metadata, Headings & Visible Content
    if pc:
        lines.append("## Page Metadata & DOM Content")
        if pc.get("meta_description"):
            lines.append(f"- **Meta Description**: {pc['meta_description']}")
        if pc.get("canonical"):
            lines.append(f"- **Canonical URL**: {pc['canonical']}")
        lines.append(f"- **Forms Count**: {pc.get('forms_count', 0)} | **Links Captured**: {len(pc.get('links') or [])}")
        headings = pc.get("headings") or []
        if headings:
            lines.append("\n### Key Headings")
            for h in headings[:20]:
                lines.append(f"- {h}")
        vis = (pc.get("visible_text") or "").strip()
        if vis:
            lines.append("\n### Extracted Visible Text")
            lines.append(vis[:12000])
        links = pc.get("links") or []
        if links:
            lines.append("\n### Key Links")
            for lk in links[:20]:
                lbl = lk.get("text") or lk.get("href")
                lines.append(f"- [{lbl}]({lk.get('href')})")
        lines.append("")

    # 2. Technology Stack & Passive Endpoints
    techs = tech.get("technologies") or []
    eps = tech.get("discovered_endpoints") or []
    if techs or eps:
        lines.append("## Technology Profile & Discovered Endpoints")
        for t in techs[:30]:
            ver = f" {t['version']}" if t.get("version") else ""
            lines.append(f"- **{t.get('name')}**{ver} ({t.get('category')}, confidence {t.get('confidence')}%)")
        if eps:
            lines.append("\n### Discovered Passive Endpoints")
            for ep in eps[:25]:
                lines.append(f"- `{ep.get('method', 'GET')}` {ep.get('url')} ({ep.get('kind')}, via {ep.get('source')})")
        lines.append("")

    # 3. TLS, DNS, WHOIS & Network Intelligence
    if net:
        lines.append("## TLS, DNS, WHOIS & Network Intelligence")
        tls = net.get("tls") or {}
        if tls:
            lines.append(
                f"- **TLS**: Grade `{tls.get('grade')}` | {tls.get('protocol')} | Cipher `{tls.get('cipher_suite')}` "
                f"| Verification: {tls.get('verification')} | Issuer: {tls.get('issuer')} | Expires: {tls.get('not_after')}"
            )
        whois = net.get("whois") or {}
        if whois.get("registrar") or whois.get("created_at"):
            lines.append(
                f"- **WHOIS**: Registrar `{whois.get('registrar')}` | Created `{whois.get('created_at')}` | Expires `{whois.get('expires_at')}`"
            )
        es = net.get("email_security") or {}
        if es.get("spf") or es.get("dmarc"):
            lines.append(f"- **Email Security**: DMARC policy `{es.get('dmarc_policy')}` | SPF `{es.get('spf')}`")
        if net.get("ips"):
            lines.append(f"- **IPv4**: {', '.join(net['ips'][:8])}")
        if net.get("asn"):
            asns = [f"{a.get('asn')} ({a.get('asn_org')}, {a.get('country')})" for a in net["asn"] if a.get("asn")]
            if asns:
                lines.append(f"- **ASN / Network**: {', '.join(asns[:4])}")
        subs = net.get("live_subdomains") or []
        if subs:
            lines.append(f"- **Live Passive Subdomains ({net.get('passive_subdomains_count', len(subs))} total)**: {', '.join(subs[:15])}")
        lines.append("")

    # 4. Passive OWASP Security Audit Summary
    if audit and (audit.get("security_grade") or audit.get("alerts")):
        lines.append("## OWASP Passive Security Audit Summary")
        lines.append(
            f"- **Grade**: `{audit.get('security_grade')}` (Score: {audit.get('security_score')}) | "
            f"High: {audit.get('high_count', 0)}, Medium: {audit.get('medium_count', 0)}, "
            f"Low: {audit.get('low_count', 0)}, Info: {audit.get('info_count', 0)}"
        )
        for al in (audit.get("alerts") or [])[:15]:
            lines.append(
                f"- **[{al.get('risk')}] {al.get('name')}** ({al.get('owasp_code')} / CWE-{al.get('cwe_id')}, "
                f"{al.get('verification')}): {al.get('description', '')[:220]}"
            )
        lines.append("")

    # 5. Traffic, Cookies Posture & Nmap
    exchanges = traffic.get("exchanges") or []
    if exchanges:
        lines.append(f"## Captured Traffic Summary ({traffic.get('captured_count', len(exchanges))} exchanges)")
        for ex in exchanges[:20]:
            lines.append(f"- `{ex.get('method')} {ex.get('status')}` {ex.get('url')} ({ex.get('content_type')})")
        lines.append("")

    posture = cookies.get("posture") or []
    if posture:
        lines.append(f"## Cookie Security Posture ({cookies.get('cookie_count', len(posture))} cookies, values redacted)")
        for c in posture[:20]:
            lines.append(
                f"- `{c.get('name')}` (domain `{c.get('domain')}`): "
                f"HttpOnly={c.get('http_only')}, Secure={c.get('secure')}, SameSite={c.get('same_site')}"
            )
        lines.append("")

    open_ports = nmap.get("open_ports") or []
    if open_ports:
        lines.append("## Nmap Open Ports")
        for p in open_ports[:20]:
            lines.append(f"- `{p.get('port')}/{p.get('protocol')}` {p.get('service')} {p.get('product')} {p.get('version')}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def _load_browser_customization():
    for sd in reversed((Path(__file__).resolve().parent, Path("/usr/local/lib/spectranox"))):
        if sd.exists() and str(sd) not in sys.path:
            sys.path.insert(0, str(sd))
    try:
        from spectranox_customization import customization_for_user  # type: ignore
        return customization_for_user(KNOWLEDGE_DIR)
    except Exception:
        return None


def save_and_feed_snapshot(snapshot: dict, run_rag_index: bool = True) -> tuple[list[Path], str]:
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    captured_at = snapshot.get("captured_at") or datetime.now(timezone.utc).isoformat()
    global_info = snapshot.get("global") or {}
    saved_files: list[Path] = []
    compact_summaries: list[str] = []

    cm = _load_browser_customization()
    gr_priv: dict = {}
    if cm is not None:
        gr_priv = ((cm.get_topic("guardrails_and_permissions").get("config") or {}).get("policy") or {}).get("privacy_and_persistence") or {}
    allow_log_jsonl = bool(gr_priv.get("auto_log_training_jsonl", True))
    allow_rag_index = bool(gr_priv.get("auto_index_rag", True))
    redact_saved = bool(gr_priv.get("redact_secrets_before_saving", True))
    red_pats = cm.get_compiled_boundary_patterns().get("secret_redaction_patterns", []) if (cm is not None and redact_saved) else []

    web_tabs = [t for t in snapshot.get("tabs", []) if not t.get("is_internal")]
    for idx, tab in enumerate(web_tabs, 1):
        md = render_tab_markdown(tab, global_info, captured_at)
        for pat, repl in red_pats:
            md = pat.sub(repl, md)
        host = slugify(tab.get("host") or f"tab-{idx}")
        url_hash = hashlib.sha256((tab.get("url") or "").encode("utf-8")).hexdigest()[:8]
        out_md = CAPTURES_DIR / f"{host}-{url_hash}.md"
        out_md.write_text(md, encoding="utf-8", newline="\n")
        saved_files.append(out_md)

        if allow_log_jsonl:
            rec = {
                "instruction": f"Analyze the Spectranox Redevil browser capture for {tab.get('url')} across page content, tech stack, TLS/DNS, security audit, and traffic sources.",
                "input": "",
                "output": md[:6000],
                "url": tab.get("url"),
                "captured_at": captured_at,
            }
            with TRAIN_JSONL.open("a", encoding="utf-8", newline="\n") as jf:
                jf.write(json.dumps(rec, ensure_ascii=False) + "\n")

        compact_summaries.append(md[:4500])

    # Save latest raw JSON snapshot at knowledge root (outside docs/) so RAG indexes only clean Markdown dossiers
    (KNOWLEDGE_DIR / "latest-browser-snapshot.json").write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False),
        encoding="utf-8",
        newline="\n",
    )

    if run_rag_index and allow_rag_index and saved_files:
        print(f"[browser-ai] Feeding {len(saved_files)} captured tab dossier(s) into Spectranox RAG (RTX 3050 GPU)...")
        subprocess.run(
            [sys.executable, str(RAG_SCRIPT), "--dir", str(KNOWLEDGE_DIR), "--host", OLLAMA_URL, "index"],
            check=False,
        )

    combined_feed = "\n\n========================================\n\n".join(compact_summaries)
    if global_info.get("bookmarks") or global_info.get("recent_history"):
        bm_count = len(global_info.get("bookmarks") or [])
        hist_count = len(global_info.get("recent_history") or [])
        combined_feed += f"\n\n[Global Browser Context: {len(web_tabs)} open web tab(s), {bm_count} bookmarks, {hist_count} recent history entries, tunnel={global_info.get('tunnel_mode')}]"

    return saved_files, combined_feed


def stream_ollama_chat(messages: list[dict], show_think: bool = False, num_ctx: int = 8192) -> str:
    payload = {
        "model": MODEL_NAME,
        "messages": messages,
        "stream": True,
        "options": {"temperature": 0.35, "num_ctx": num_ctx},
    }
    req = urllib.request.Request(
        f"{OLLAMA_URL}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    full = ""
    in_think = False
    buf = ""
    with urllib.request.urlopen(req, timeout=300) as resp:
        for raw in resp:
            if not raw.strip():
                continue
            obj = json.loads(raw.decode("utf-8"))
            tok = obj.get("message", {}).get("content", "")
            if not tok:
                continue
            full += tok
            if show_think:
                print(tok, end="", flush=True)
            else:
                buf += tok
                while buf:
                    if in_think:
                        ei = buf.find("</think>")
                        if ei != -1:
                            buf = buf[ei + len("</think>"):].lstrip("\n")
                            in_think = False
                        else:
                            if len(buf) > 16:
                                buf = buf[-16:]
                            break
                    else:
                        si = buf.find("<think>")
                        if si != -1:
                            if si > 0:
                                print(buf[:si], end="", flush=True)
                            buf = buf[si + len("<think>"):]
                            in_think = True
                        else:
                            safe = max(0, len(buf) - 7)
                            if safe > 0:
                                print(buf[:safe], end="", flush=True)
                                buf = buf[safe:]
                            break
    if not show_think and not in_think and buf:
        print(buf, end="", flush=True)
    print()
    return full


def strip_think(text: str) -> str:
    return re.sub(r"(?s)<think>.*?</think>\s*", "", text).strip()


def try_parse_tool_call(text: str) -> dict | None:
    clean = strip_think(text).strip()
    m = re.search(r"\{[^{}]*\"tool\"\s*:[^{}]*\}", clean)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        if isinstance(obj, dict) and "tool" in obj:
            return obj
    except Exception:
        return None
    return None


def analyze_feed(feed: str, user_goal: str, show_think: bool = False):
    print(f"\n[browser-ai] Sending the gathered pages to '{MODEL_NAME}'...\n")
    cm = _load_browser_customization()
    messages = []
    if cm is not None:
        sys_txt = cm.get_active_system_prompt_base()
        rsn = cm.build_reasoning_grounding(user_goal)
        if rsn:
            sys_txt = sys_txt + "\n\n" + rsn
        messages.append({"role": "system", "content": sys_txt})
    messages.append(
        {
            "role": "user",
            "content": (
                f"[BROWSER_SNAPSHOT_FEED]\n"
                f"User Goal: {user_goal}\n\n"
                f"{feed[:20000]}\n\n"
                "Synthesize ALL gathered sources across EVERY open tab into a clear, actionable intelligence report "
                "(covering: Page Content & Purpose, Technology Stack & Endpoints, TLS/DNS/Network Posture, "
                "Security Audit Findings, Traffic/Cookies Posture, and Cross-Tab Insights)."
            ),
        }
    )
    stream_ollama_chat(messages, show_think=show_think)


def cmd_open(urls: list[str], ask: str | None, settle: float, show_think: bool):
    ensure_browser_ai_model()
    was_running = is_bridge_alive()
    ensure_browser_running(initial_url=urls[0] if (not was_running and urls) else None)

    start_idx = 1 if (not was_running and urls) else 0
    for u in urls[start_idx:]:
        res = bridge_call("POST", "/open", {"url": u, "new_tab": True}, timeout=12.0)
        print(f"[browser-ai] Opened tab -> {res.get('url')} (total tabs: {res.get('tab_count')})")

    snap = wait_and_gather_snapshot(settle_secs=settle)
    files, feed = save_and_feed_snapshot(snap, run_rag_index=True)
    if not files:
        print("[browser-ai] No external website tabs are open yet. Open a website in Spectranox Redevil and retry.")
        return
    print(f"[browser-ai] Saved & indexed {len(files)} tab capture(s) into {CAPTURES_DIR}")
    goal = ask or f"Summarize and analyze all data gathered from all sources across the {len(files)} open tab(s)."
    analyze_feed(feed, goal, show_think=show_think)


def cmd_gather(ask: str | None, settle: float, show_think: bool):
    ensure_browser_ai_model()
    ensure_browser_running()
    snap = wait_and_gather_snapshot(settle_secs=settle)
    files, feed = save_and_feed_snapshot(snap, run_rag_index=True)
    if not files:
        print("[browser-ai] Spectranox Redevil is open on spectranox://home (no external websites open yet).")
        print("             Open any website in the browser, or run this program again with: open https://example.com")
        return
    print(f"[browser-ai] Gathered & indexed {len(files)} open tab(s) -> {CAPTURES_DIR}")
    goal = ask or f"Analyze all data from all sources across the {len(files)} currently open tab(s)."
    analyze_feed(feed, goal, show_think=show_think)


def cmd_watch(interval: float):
    ensure_browser_ai_model()
    ensure_browser_running()
    print(f"[browser-ai] Live Auto-Feed Watcher active (polling every {interval:.0f}s; Ctrl+C to stop).")
    print(f"             Every opened website in Spectranox Redevil is automatically captured & indexed into {KNOWLEDGE_DIR}!\n")
    last_sig = ""
    try:
        while True:
            if is_bridge_alive():
                snap = bridge_call("GET", "/snapshot", timeout=10.0)
                web_tabs = [t for t in snap.get("tabs", []) if not t.get("is_internal") and not t.get("is_loading")]
                sig = hashlib.sha256(
                    json.dumps([(t.get("id"), t.get("url"), (t.get("page_content") or {}).get("captured_at")) for t in web_tabs]).encode()
                ).hexdigest()
                if web_tabs and sig != last_sig:
                    bridge_call("POST", "/refresh", {}, timeout=10.0)
                    time.sleep(3.0)
                    snap = bridge_call("GET", "/snapshot", timeout=10.0)
                    files, _ = save_and_feed_snapshot(snap, run_rag_index=True)
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] Auto-fed {len(files)} open tab(s) into Spectranox RAG + training JSONL.")
                    last_sig = sig
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[browser-ai] Watcher stopped.")


def cmd_chat(show_think: bool):
    ensure_browser_ai_model()
    print(f"=== Spectranox Browser AI ({MODEL_NAME}) ===")
    print("Ask in plain English to open websites in Spectranox Redevil, gather all tabs/sources, or query past captures.")
    print("Type '/exit' to quit.\n")
    history: list[dict] = []
    while True:
        try:
            user_text = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user_text:
            continue
        if user_text in ("/exit", "/quit", "exit", "quit"):
            break

        # Non-streaming first turn to check whether the trained model requests a browser tool call
        probe_resp = ollama_json(
            "/api/chat",
            {
                "model": MODEL_NAME,
                "messages": history + [{"role": "user", "content": user_text}],
                "stream": False,
                "options": {"temperature": 0.25, "num_ctx": 4096},
            },
            timeout=180,
        )
        raw_reply = probe_resp.get("message", {}).get("content", "")
        tool_call = try_parse_tool_call(raw_reply)

        if tool_call:
            tname = tool_call.get("tool")
            print(f"[agent-action] {json.dumps(tool_call)}")
            if tname == "open_and_gather":
                urls = [u for u in (tool_call.get("urls") or []) if isinstance(u, str) and u.strip()]
                was_up = is_bridge_alive()
                ensure_browser_running(initial_url=urls[0] if (not was_up and urls) else None)
                for u in (urls[1:] if (not was_up and urls) else urls):
                    bridge_call("POST", "/open", {"url": u, "new_tab": True}, timeout=12.0)
                snap = wait_and_gather_snapshot(settle_secs=5.0)
                files, feed = save_and_feed_snapshot(snap, run_rag_index=True)
                print(f"[agent-feed] Indexed {len(files)} tab(s) -> feeding back to {MODEL_NAME}...\n")
                print("ai> ", end="", flush=True)
                feed_msg = f"[BROWSER_SNAPSHOT_FEED]\nUser Goal: {tool_call.get('goal') or user_text}\n\n{feed[:20000]}"
                final = stream_ollama_chat(history + [{"role": "user", "content": feed_msg}], show_think=show_think)
                history.append({"role": "user", "content": user_text})
                history.append({"role": "assistant", "content": strip_think(final)})
            elif tname == "gather_open_tabs":
                ensure_browser_running()
                snap = wait_and_gather_snapshot(settle_secs=4.0)
                files, feed = save_and_feed_snapshot(snap, run_rag_index=True)
                if not files:
                    print("ai> No external website tabs are currently open in Spectranox Redevil.\n")
                else:
                    print(f"[agent-feed] Indexed {len(files)} open tab(s) -> feeding back to {MODEL_NAME}...\n")
                    print("ai> ", end="", flush=True)
                    feed_msg = f"[BROWSER_SNAPSHOT_FEED]\nUser Goal: {tool_call.get('goal') or user_text}\n\n{feed[:20000]}"
                    final = stream_ollama_chat(history + [{"role": "user", "content": feed_msg}], show_think=show_think)
                    history.append({"role": "user", "content": user_text})
                    history.append({"role": "assistant", "content": strip_think(final)})
            elif tname == "query_rag":
                q = tool_call.get("query") or user_text
                print("ai> ", end="", flush=True)
                subprocess.run(
                    [sys.executable, str(RAG_SCRIPT), "--dir", str(KNOWLEDGE_DIR), "--host", OLLAMA_URL, "ask", q],
                    check=False,
                )
        else:
            clean = strip_think(raw_reply)
            print(f"ai> {clean}\n")
            history.append({"role": "user", "content": user_text})
            history.append({"role": "assistant", "content": clean})

        if len(history) > 10:
            history = history[-10:]


def _resolve_active_model() -> str:
    """Resolve the best available local Ollama model without recreating profiles unnecessarily."""
    try:
        tags = ollama_json("/api/tags", timeout=8).get("models", [])
        names = [m.get("name", "") for m in tags if m.get("name")]
    except Exception:
        return MODEL_NAME
    for cand in (MODEL_NAME, f"{MODEL_NAME}:latest", "spectranox-security-ai:latest", "spectranox-browser-ai:latest"):
        if cand in names:
            return cand
    for n in names:
        if "embed" not in n.lower():
            return n
    return MODEL_NAME


def _render_public_record_md(bundle: dict) -> str:
    lines = [
        f"# Public OSINT Record: {bundle.get('source_label') or bundle.get('source')}",
        "",
        f"- **Query**: `{bundle.get('query', '')}`",
        f"- **Source URL**: {bundle.get('url', '')}",
        f"- **Captured (UTC)**: `{bundle.get('captured_at', '')}`",
        f"- **Response SHA-256**: `{bundle.get('response_sha256', '')}`",
        f"- **Total Matches**: {bundle.get('total', len(bundle.get('records') or []))}",
        "",
    ]
    if not bundle.get("ok"):
        lines.append(f"- **Status**: Unavailable / Gated — {bundle.get('error', 'unknown error')}")
        return "\n".join(lines) + "\n"
    for idx, rec in enumerate((bundle.get("records") or [])[:15], 1):
        lines.append(f"## Record {idx}")
        for k, v in rec.items():
            if v in (None, "", []):
                continue
            lines.append(f"- **{k}**: {v}")
        lines.append("")
    if bundle.get("subdomains"):
        lines.append("## Certificate Transparency Subdomains")
        lines.append(", ".join(bundle["subdomains"][:40]))
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def cmd_investigate(
    case_id: str,
    *,
    title: str = "",
    query: str = "",
    urls: list[str] | None = None,
    domains: list[str] | None = None,
    emails: list[str] | None = None,
    usernames: list[str] | None = None,
    phones: list[str] | None = None,
    sources: list[str] | None = None,
    do_crawl: bool = False,
    open_matches: bool = False,
    settle: float = 5.0,
    run_ai: bool = True,
    show_think: bool = False,
):
    """End-to-end automated public-source OSINT + Redevil browser evidence preservation."""
    oe = _load_osint_engine()
    store = oe.OsintCaseStore(KNOWLEDGE_DIR, case_id, title=title or query or case_id)
    print(f"[osint-case] Case '{store.case_id}' -> {store.case_dir}")
    print(f"[osint-case] Policy: {store.meta['policy']}")

    urls_clean: list[str] = []
    for raw_u in (urls or []):
        u = raw_u.strip()
        if u and not re.match(r"^https?://", u, re.I):
            u = "https://" + u
        ok, reason = oe.validate_public_osint_url(u)
        if not ok:
            print(f"[osint-policy] BLOCKED URL {raw_u!r}: {reason}")
            continue
        urls_clean.append(u)
        store.add_subject(u)

    for dom in (domains or []):
        d = re.sub(r"^https?://", "", dom.strip(), flags=re.I).split("/")[0].lower()
        if d:
            u = f"https://{d}"
            ok, reason = oe.validate_public_osint_url(u)
            if not ok:
                print(f"[osint-policy] BLOCKED domain {dom!r}: {reason}")
                continue
            store.add_subject(d)
            if u not in urls_clean:
                urls_clean.append(u)

    if query:
        store.add_subject(query)

    # 1. Query official public records registries (FBI Wanted, INTERPOL Red Notices, CourtListener, GLEIF, Wikipedia)
    matched_urls_to_open: list[str] = []
    if query:
        src_list = [s.strip() for s in ",".join(sources or ["all"]).split(",") if s.strip()]
        print(f"[osint-case] Querying official public open-data registries for: {query!r} ...")
        bundles = oe.run_public_records_bundle(query, sources=src_list, limit=8)
        for b in bundles:
            src = b.get("source") or "public_record"
            cnt = len(b.get("records") or [])
            # "needs a sign-in" only when the site really asked for one; a network failure is said as such.
            status_lbl = (f"{cnt} record(s)" if b.get("ok")
                          else f"needs a sign-in or is closed to programs ({b.get('error')})" if b.get("gated")
                          else f"no result ({b.get('error') or 'no answer'})")
            print(f"  - {src}: {status_lbl}")
            ev = store.record_evidence(
                src,
                b.get("url") or "",
                b,
                summary=f"{src} query='{query}' -> {status_lbl}",
                markdown_body=_render_public_record_md(b),
            )
            store.graph.ingest_public_record(b, ev["evidence_id"])
            if open_matches and b.get("ok"):
                for rec in (b.get("records") or [])[:2]:
                    u = (rec.get("url") or "").strip()
                    if u and oe.validate_public_osint_url(u)[0] and u not in matched_urls_to_open:
                        matched_urls_to_open.append(u)

    # 2. Public domain infrastructure & historical archive OSINT (RDAP, crt.sh, Wayback Machine)
    unique_domains = sorted({
        re.sub(r"^https?://", "", d.strip(), flags=re.I).split("/")[0].lower()
        for d in (domains or [])
        if d.strip()
    })
    for dom in unique_domains:
        print(f"[osint-case] Gathering public infrastructure/archive OSINT for domain '{dom}'...")
        for fn in (oe.query_rdap, oe.query_crtsh, oe.query_wayback_snapshots):
            b = fn(dom)
            src = b.get("source") or "domain_osint"
            status_lbl = f"ok ({b.get('total', 'meta')})" if b.get("ok") else f"unavailable ({b.get('error')})"
            print(f"  - {src}({dom}): {status_lbl}")
            ev = store.record_evidence(
                src,
                b.get("url") or f"https://{dom}",
                b,
                summary=f"{src} domain='{dom}' -> {status_lbl}",
                markdown_body=_render_public_record_md(b),
            )
            store.graph.ingest_public_record(b, ev["evidence_id"])

    # 3. Drive Spectranox Redevil browser via Local AI Bridge
    all_browser_urls = urls_clean + matched_urls_to_open[:4]
    browser_connected = False
    try:
        was_running = is_bridge_alive()
        ensure_browser_running(initial_url=all_browser_urls[0] if (not was_running and all_browser_urls) else None)
        browser_connected = True
    except SystemExit as exc:
        print(f"[osint-case] {exc} Continuing with the public records collected so far.")

    if browser_connected:
        start_idx = 1 if (not was_running and all_browser_urls) else 0
        for u in all_browser_urls[start_idx:]:
            res = bridge_call("POST", "/open", {"url": u, "new_tab": True}, timeout=12.0)
            print(f"[browser-ai] Opened tab -> {res.get('url')} (tabs: {res.get('tab_count')})")

        # Trigger Redevil's native keyless OSINT enrichment (/osint) so its in-browser graph updates live!
        for kind, vals in (("email", emails or []), ("username", usernames or []), ("phone", phones or [])):
            for subj in vals:
                subj = subj.strip()
                if not subj:
                    continue
                store.add_subject(f"{kind}:{subj}")
                ores = bridge_call("POST", "/osint", {"kind": kind, "subject": subj}, timeout=12.0)
                print(f"[browser-ai] Triggered Redevil /osint ({kind}: {subj}) -> ok={ores.get('ok')}")
                ev = store.record_evidence(
                    "browser_osint",
                    f"spectranox-redevil://osint/{kind}/{urllib.parse.quote(subj)}",
                    ores,
                    summary=f"Redevil native OSINT enrichment ({kind}: {subj})",
                )
                store.graph.ingest_browser_osint_subject(kind, subj, ev["evidence_id"])

        # Optional polite same-origin crawl via Redevil /crawl
        if do_crawl and all_browser_urls:
            cres = bridge_call("POST", "/crawl", {"max_pages": 15, "max_depth": 2}, timeout=12.0)
            print(f"[browser-ai] Triggered Redevil /crawl -> started={cres.get('started')}")
            time.sleep(min(max(settle, 3.0), 10.0))
            crawl_data = bridge_call("GET", "/crawl-results", timeout=12.0)
            ev = store.record_evidence(
                "browser_crawl",
                (crawl_data.get("crawl") or {}).get("start_url") or all_browser_urls[0],
                crawl_data,
                summary="Redevil polite same-origin crawl snapshot",
            )
            for pg in ((crawl_data.get("crawl") or {}).get("pages") or [])[:25]:
                if isinstance(pg, dict) and pg.get("url"):
                    p_id = store.graph.add_node("endpoint", pg["url"], url=pg["url"], evidence_id=ev["evidence_id"])
                    store.graph.add_edge(store.graph.root_id, p_id, "crawled_page", ev["evidence_id"])

        # Snapshot all open external tabs in Redevil and preserve with SHA-256 chain-of-custody
        snap = wait_and_gather_snapshot(settle_secs=settle)
        captured_at = snap.get("captured_at") or oe.utc_now()
        global_info = snap.get("global") or {}
        web_tabs = [t for t in snap.get("tabs", []) if not t.get("is_internal")]
        for tab in web_tabs:
            tab_url = tab.get("url") or ""
            ok_u, reason_u = oe.validate_public_osint_url(tab_url)
            if not ok_u:
                print(f"[osint-policy] Skipped tab {tab_url!r}: {reason_u}")
                continue
            md = render_tab_markdown(tab, global_info, captured_at)
            ev = store.record_evidence(
                "browser_tab",
                tab_url,
                tab,
                summary=f"Redevil tab capture: {tab.get('title') or tab_url}",
                markdown_body=md,
            )
            store.graph.ingest_browser_tab(tab, ev["evidence_id"])
            print(f"[evidence] Sealed {ev['evidence_id']} ({tab_url}) sha256={ev['json_sha256'][:16]}...")

        # Also keep standard RAG capture sync
        if web_tabs:
            save_and_feed_snapshot(snap, run_rag_index=False)

    # 4. Export Maltego .mtgx, Interactive HTML Graph, graph.json, and CASE_REPORT.md
    exports = store.export_all()
    ver = store.verify_chain()
    print(f"\n[osint-case] Chain-of-Custody Verification: {'VALID' if ver['ok'] else 'FAILED'} ({ver['evidence_count']} artifacts)")
    print(f"  - Case Report   : {exports['report']}")
    print(f"  - Maltego .mtgx : {exports['mtgx']}")
    print(f"  - HTML Graph    : {exports['html_graph']}")
    print(f"  - Ledger JSONL  : {exports['manifest']}")

    # Copy CASE_REPORT.md into docs/osint-cases/ so spectranox-rag indexes it too
    rag_cases_dir = KNOWLEDGE_DIR / "docs" / "osint-cases"
    rag_cases_dir.mkdir(parents=True, exist_ok=True)
    (rag_cases_dir / f"{store.case_id}.md").write_text(exports["report"].read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
    if RAG_SCRIPT.exists():
        subprocess.run(
            [sys.executable, str(RAG_SCRIPT), "--dir", str(KNOWLEDGE_DIR), "--host", OLLAMA_URL, "index"],
            check=False,
        )

    # 5. Local AI Case Analyst synthesis (grounded strictly in captured EVID-xxxx artifacts)
    if run_ai:
        active_model = _resolve_active_model()
        report_text = exports["report"].read_text(encoding="utf-8")[:6500]
        print(f"\n[osint-ai] Analyzing the case evidence with the AI on this computer ('{active_model}')...\n")
        messages = [
            {
                "role": "system",
                "content": (
                    "You are Spectranox Security AI operating as a lawful public-source OSINT & Digital Forensics "
                    "Case Analyst. Analyze ONLY the verified evidence artifacts provided below. Cite exact Evidence IDs "
                    "(EVID-xxxx) and SHA-256 prefixes. Distinguish verified public facts from unverified leads. "
                    "Never invent records or claim access to non-public/darkweb databases."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"[OSINT_CASE_EVIDENCE]\nCase ID: {store.case_id}\nQuery/Focus: {query or title or case_id}\n\n"
                    f"{report_text}\n\n"
                    "Produce a concise, structured OSINT Evidence Brief:\n"
                    "1. Executive Summary of Verified Public Findings (citing EVID-xxxx)\n"
                    "2. Key Entities & Relationships Discovered\n"
                    "3. Evidence Integrity & Gaps (note any gated/unavailable sources honestly)\n"
                    "4. Recommended Lawful Public-Source Follow-Up Steps"
                ),
            },
        ]
        old_model = globals().get("MODEL_NAME")
        globals()["MODEL_NAME"] = active_model
        try:
            ai_summary = strip_think(stream_ollama_chat(messages, show_think=show_think, num_ctx=8192))
        finally:
            globals()["MODEL_NAME"] = old_model
        (store.case_dir / "AI_ANALYSIS.md").write_text(
            f"# AI Case Analysis ({active_model} @ {oe.utc_now()})\n\n{ai_summary}\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"[osint-ai] Saved AI analysis -> {store.case_dir / 'AI_ANALYSIS.md'}")


def cmd_osint_chat(case_id: str | None, show_think: bool):
    """Interactive LLM-driven Public-Source OSINT & Browser Evidence Investigator."""
    oe = _load_osint_engine()
    cid = case_id or f"case-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    store = oe.OsintCaseStore(KNOWLEDGE_DIR, cid, title=cid)
    active_model = _resolve_active_model()
    system_prompt = (
        "You are Spectranox OSINT AI connected to the Spectranox Redevil Rust browser and public open-data registries.\n"
        "POLICY: You ONLY collect evidence from PUBLIC, UNAUTHENTICATED open-web sources and official public registries. "
        "Refuse darkweb/.onion scraping, breach/leak dumps, private-PII doxxing, or auth/CAPTCHA bypasses.\n"
        "When action is needed, reply ONLY with a single-line JSON tool call (no markdown fences):\n"
        '- Open public URL(s) in Redevil browser & seal SHA-256 evidence: {"tool":"open_and_gather","urls":["https://..."]}\n'
        '- Gather currently open Redevil tabs into case evidence: {"tool":"gather_open_tabs"}\n'
        '- Search official public registries (FBI Wanted, INTERPOL Red Notices, CourtListener dockets, GLEIF LEI, Wikipedia): '
        '{"tool":"search_public_records","query":"...","sources":["fbi","interpol","courtlistener","gleif","wikipedia"]}\n'
        '- Domain public OSINT (RDAP + crt.sh + Wayback Machine): {"tool":"domain_osint","domain":"example.com"}\n'
        '- Trigger Redevil browser keyless OSINT (email/username/phone): {"tool":"browser_osint","kind":"username","subject":"..."}\n'
        '- Polite same-origin site crawl in Redevil: {"tool":"crawl_site","max_pages":15,"max_depth":2}\n'
        '- Export Maltego .mtgx + interactive HTML graph + CASE_REPORT.md + verify SHA-256 chain: {"tool":"export_case"}\n'
        '- Search past cases/captures via RAG: {"tool":"query_rag","query":"..."}\n'
        "After receiving [TOOL_RESULT], summarize verified findings citing EVID-xxxx IDs and SHA-256 hashes."
    )
    print(f"=== Spectranox Browser OSINT Agent ({active_model}) ===")
    print(f"Active Case : {store.case_id} ({store.case_dir})")
    print("Policy      : Public open-web & official registries only (SHA-256 chain-of-custody + Maltego .mtgx)")
    print("Type '/export' to build .mtgx/HTML/report, '/verify' to check SHA-256 chain, '/exit' to quit.\n")

    history: list[dict] = [{"role": "system", "content": system_prompt}]
    while True:
        try:
            user_text = input(f"osint[{store.case_id}]> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user_text:
            continue
        if user_text in ("/exit", "/quit", "exit", "quit"):
            break
        if user_text == "/verify":
            print(json.dumps(store.verify_chain(), indent=2))
            continue
        if user_text == "/export":
            ex = store.export_all()
            print(json.dumps({k: str(v) for k, v in ex.items()}, indent=2))
            continue

        probe = ollama_json(
            "/api/chat",
            {
                "model": active_model,
                "messages": history + [{"role": "user", "content": user_text}],
                "stream": False,
                "options": {"temperature": 0.2, "num_ctx": 6144},
            },
            timeout=180,
        )
        raw_reply = probe.get("message", {}).get("content", "")
        tc = try_parse_tool_call(raw_reply)
        if not tc:
            clean = strip_think(raw_reply)
            print(f"ai> {clean}\n")
            history.extend([{"role": "user", "content": user_text}, {"role": "assistant", "content": clean}])
            continue

        tname = tc.get("tool")
        print(f"[osint-action] {json.dumps(tc)}")
        result_obj: Any = {}
        try:
            if tname == "open_and_gather":
                raw_urls = [u for u in (tc.get("urls") or []) if isinstance(u, str) and u.strip()]
                allowed, blocked = [], []
                for u in raw_urls:
                    if not re.match(r"^https?://", u, re.I):
                        u = "https://" + u
                    ok, reason = oe.validate_public_osint_url(u)
                    if ok:
                        allowed.append(u)
                    else:
                        blocked.append({"url": u, "reason": reason})
                sealed = []
                if allowed:
                    was_up = is_bridge_alive()
                    ensure_browser_running(initial_url=allowed[0] if not was_up else None)
                    for u in (allowed[1:] if not was_up else allowed):
                        bridge_call("POST", "/open", {"url": u, "new_tab": True}, timeout=12.0)
                    snap = wait_and_gather_snapshot(settle_secs=5.0)
                    for tab in [t for t in snap.get("tabs", []) if not t.get("is_internal")]:
                        tu = tab.get("url") or ""
                        if oe.validate_public_osint_url(tu)[0]:
                            md = render_tab_markdown(tab, snap.get("global") or {}, snap.get("captured_at") or oe.utc_now())
                            ev = store.record_evidence("browser_tab", tu, tab, summary=f"Tab: {tab.get('title') or tu}", markdown_body=md)
                            store.graph.ingest_browser_tab(tab, ev["evidence_id"])
                            sealed.append({"evidence_id": ev["evidence_id"], "url": tu, "sha256": ev["json_sha256"][:16]})
                result_obj = {"sealed": sealed, "blocked": blocked, "exports": {k: str(v) for k, v in store.export_all().items()}}
            elif tname == "gather_open_tabs":
                ensure_browser_running()
                snap = wait_and_gather_snapshot(settle_secs=4.0)
                sealed = []
                for tab in [t for t in snap.get("tabs", []) if not t.get("is_internal")]:
                    tu = tab.get("url") or ""
                    if oe.validate_public_osint_url(tu)[0]:
                        md = render_tab_markdown(tab, snap.get("global") or {}, snap.get("captured_at") or oe.utc_now())
                        ev = store.record_evidence("browser_tab", tu, tab, summary=f"Tab: {tab.get('title') or tu}", markdown_body=md)
                        store.graph.ingest_browser_tab(tab, ev["evidence_id"])
                        sealed.append({"evidence_id": ev["evidence_id"], "url": tu, "sha256": ev["json_sha256"][:16]})
                result_obj = {"sealed": sealed, "exports": {k: str(v) for k, v in store.export_all().items()}}
            elif tname == "search_public_records":
                q = str(tc.get("query") or user_text)
                srcs = tc.get("sources") if isinstance(tc.get("sources"), list) else ["all"]
                store.add_subject(q)
                bundles = oe.run_public_records_bundle(q, sources=srcs, limit=8)
                summaries = []
                for b in bundles:
                    ev = store.record_evidence(
                        b.get("source") or "public_record",
                        b.get("url") or "",
                        b,
                        summary=f"{b.get('source')} query='{q}'",
                        markdown_body=_render_public_record_md(b),
                    )
                    store.graph.ingest_public_record(b, ev["evidence_id"])
                    summaries.append({
                        "evidence_id": ev["evidence_id"],
                        "source": b.get("source"),
                        "ok": b.get("ok"),
                        "count": len(b.get("records") or []),
                        "error": b.get("error"),
                        "sample": (b.get("records") or [])[:3],
                    })
                result_obj = {"results": summaries, "exports": {k: str(v) for k, v in store.export_all().items()}}
            elif tname == "domain_osint":
                dom = str(tc.get("domain") or tc.get("target") or "").strip()
                store.add_subject(dom)
                summaries = []
                for fn in (oe.query_rdap, oe.query_crtsh, oe.query_wayback_snapshots):
                    b = fn(dom)
                    ev = store.record_evidence(b.get("source") or "domain_osint", b.get("url") or "", b, summary=f"{b.get('source')}({dom})", markdown_body=_render_public_record_md(b))
                    store.graph.ingest_public_record(b, ev["evidence_id"])
                    summaries.append({"evidence_id": ev["evidence_id"], "source": b.get("source"), "ok": b.get("ok"), "total": b.get("total"), "error": b.get("error")})
                result_obj = {"domain": dom, "results": summaries, "exports": {k: str(v) for k, v in store.export_all().items()}}
            elif tname == "browser_osint":
                ensure_browser_running()
                kind = str(tc.get("kind") or "username")
                subj = str(tc.get("subject") or "")
                ores = bridge_call("POST", "/osint", {"kind": kind, "subject": subj}, timeout=12.0)
                ev = store.record_evidence("browser_osint", f"spectranox-redevil://osint/{kind}/{urllib.parse.quote(subj)}", ores, summary=f"Browser OSINT {kind}:{subj}")
                store.graph.ingest_browser_osint_subject(kind, subj, ev["evidence_id"])
                result_obj = {"evidence_id": ev["evidence_id"], "bridge": ores, "exports": {k: str(v) for k, v in store.export_all().items()}}
            elif tname == "crawl_site":
                ensure_browser_running()
                mp = int(tc.get("max_pages") or 15)
                md_depth = int(tc.get("max_depth") or 2)
                bridge_call("POST", "/crawl", {"max_pages": mp, "max_depth": md_depth}, timeout=12.0)
                time.sleep(5.0)
                cdata = bridge_call("GET", "/crawl-results", timeout=12.0)
                ev = store.record_evidence("browser_crawl", (cdata.get("crawl") or {}).get("start_url") or "", cdata, summary="Browser crawl snapshot")
                result_obj = {"evidence_id": ev["evidence_id"], "pages": len((cdata.get("crawl") or {}).get("pages") or [])}
            elif tname == "export_case":
                result_obj = {"verify": store.verify_chain(), "exports": {k: str(v) for k, v in store.export_all().items()}}
            elif tname == "query_rag":
                q = str(tc.get("query") or user_text)
                proc = subprocess.run([sys.executable, str(RAG_SCRIPT), "--dir", str(KNOWLEDGE_DIR), "--host", OLLAMA_URL, "search", q], capture_output=True, text=True, check=False)
                result_obj = {"rag": (proc.stdout or proc.stderr or "")[:6000]}
            else:
                result_obj = {"error": f"Unknown tool: {tname}"}
        except Exception as exc:
            # Handed to the AI model, which repeats it: a fixed sentence, the error to the log.
            _detail("step_failed", f"{tname}: {type(exc).__name__}: {exc}")
            result_obj = {"ok": False, "error": MSG_STEP_FAILED_FOR_AI}

        print("ai> ", end="", flush=True)
        old_model = globals().get("MODEL_NAME")
        globals()["MODEL_NAME"] = active_model
        try:
            final = stream_ollama_chat(
                history + [
                    {"role": "user", "content": user_text},
                    {"role": "assistant", "content": json.dumps(tc)},
                    {"role": "user", "content": f"[TOOL_RESULT]\n{json.dumps(result_obj, indent=2)[:7000]}"},
                ],
                show_think=show_think,
                num_ctx=8192,
            )
        finally:
            globals()["MODEL_NAME"] = old_model
        history.extend([{"role": "user", "content": user_text}, {"role": "assistant", "content": strip_think(final)}])
        if len(history) > 13:
            history = [history[0]] + history[-12:]


def main():
    """The command. A failure nobody handled ends in one plain sentence, never in a traceback."""
    try:
        return _main()
    except KeyboardInterrupt:
        print()
        sys.exit(130)
    except Exception as exc:
        _detail("stopped", f"an error nobody caught: {type(exc).__name__}: {exc}")
        sys.exit(MSG_STOPPED)


def _main():
    ap = argparse.ArgumentParser(prog="spectranox-browser-ai", description="Spectranox Redevil Closed-Loop Browser AI & Public-Source OSINT Engine")
    ap.add_argument("--show-think", action="store_true", help="Display <think> reasoning trace")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-model", help="Build/update the trained spectranox-browser-ai Ollama profile")
    p_init.add_argument("--tier", default="7b", choices=["1.5b", "7b", "8b"])

    p_open = sub.add_parser("open", help="Open URL(s) in Spectranox Redevil, gather all tabs/sources & feed back to AI")
    p_open.add_argument("urls", nargs="+")
    p_open.add_argument("--ask", "-a", help="Specific question to ask the AI after gathering")
    p_open.add_argument("--settle", type=float, default=5.0, help="Seconds to let passive analyzers settle")

    p_gath = sub.add_parser("gather", help="Gather all open tabs/sources in Spectranox Redevil & feed back to AI")
    p_gath.add_argument("--ask", "-a", help="Specific question to ask the AI after gathering")
    p_gath.add_argument("--settle", type=float, default=4.0)

    p_watch = sub.add_parser("watch", help="Continuously capture & index every website opened in Spectranox Redevil")
    p_watch.add_argument("--interval", type=float, default=8.0)

    sub.add_parser("chat", help="Interactive AI agent chat that launches & controls Spectranox Redevil")

    p_inv = sub.add_parser("investigate", help="Run automated public-source OSINT & SHA-256 evidence preservation into a case vault + Maltego .mtgx")
    p_inv.add_argument("case_id", help="Case identifier (e.g. case-2026-001)")
    p_inv.add_argument("--title", default="", help="Human-readable case title")
    p_inv.add_argument("--query", "-q", default="", help="Public-record search query (official FBI/INTERPOL/CourtListener/GLEIF/Wikipedia)")
    p_inv.add_argument("--urls", nargs="*", default=[], help="Public URL(s) to open and preserve in Spectranox Redevil")
    p_inv.add_argument("--domains", nargs="*", default=[], help="Domain(s) for browser capture + RDAP + crt.sh + Wayback OSINT")
    p_inv.add_argument("--emails", nargs="*", default=[], help="Public email(s) to enrich via Redevil /osint")
    p_inv.add_argument("--usernames", nargs="*", default=[], help="Public username(s) to enrich via Redevil /osint")
    p_inv.add_argument("--phones", nargs="*", default=[], help="Phone number(s) for E.164/region lookup via Redevil /osint")
    p_inv.add_argument("--sources", nargs="*", default=["all"], help="Public registries: all, fbi, interpol, courtlistener, gleif, wikipedia")
    p_inv.add_argument("--crawl", action="store_true", help="Run polite same-origin Redevil /crawl on opened site")
    p_inv.add_argument("--open-matches", action="store_true", help="Open top matched official public record URLs in Redevil tabs")
    p_inv.add_argument("--settle", type=float, default=5.0, help="Seconds for browser analyzers to settle")
    p_inv.add_argument("--no-ai", action="store_true", help="Skip local Ollama AI synthesis step")

    p_ochat = sub.add_parser("osint-chat", help="Interactive local-AI OSINT investigator controlling Redevil browser & public registries")
    p_ochat.add_argument("--case", dest="case_id", default=None, help="Case ID to record SHA-256 evidence under")

    p_ver = sub.add_parser("verify-case", help="Cryptographically verify SHA-256 chain-of-custody for a case")
    p_ver.add_argument("case_id", help="Case ID under <knowledge_dir>/cases/")

    args = ap.parse_args()
    if args.cmd == "init-model":
        ensure_browser_ai_model(base_tier=args.tier, force=True)
    elif args.cmd == "open":
        cmd_open(args.urls, args.ask, args.settle, args.show_think)
    elif args.cmd == "gather":
        cmd_gather(args.ask, args.settle, args.show_think)
    elif args.cmd == "watch":
        cmd_watch(args.interval)
    elif args.cmd == "chat":
        cmd_chat(args.show_think)
    elif args.cmd == "investigate":
        cmd_investigate(
            args.case_id,
            title=args.title,
            query=args.query,
            urls=args.urls,
            domains=args.domains,
            emails=args.emails,
            usernames=args.usernames,
            phones=args.phones,
            sources=args.sources,
            do_crawl=args.crawl,
            open_matches=args.open_matches,
            settle=args.settle,
            run_ai=not args.no_ai,
            show_think=args.show_think,
        )
    elif args.cmd == "osint-chat":
        cmd_osint_chat(args.case_id, args.show_think)
    elif args.cmd == "verify-case":
        oe = _load_osint_engine()
        store = oe.OsintCaseStore(KNOWLEDGE_DIR, args.case_id)
        ver = store.verify_chain()
        print(json.dumps(ver, indent=2))
        sys.exit(0 if ver.get("ok") else 1)


if __name__ == "__main__":
    main()
