#!/usr/bin/env python3
"""
Spectranox Local RAG & Workflow Knowledge Engine (spectranox-rag)
Zero-dependency Python 3 stdlib + Ollama embeddings (nomic-embed-text) + DeepSeek-R1.
Works identically on Windows (via Docker or host Python) and inside Spectranox OS VM
using a shared SQLite vector database (knowledge.db).
"""
import argparse
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

EMBED_MODEL = os.environ.get("SPECTRANOX_EMBED_MODEL", "nomic-embed-text")
DEFAULT_TIER = os.environ.get("DEEPSEEK_DEFAULT_TIER", "7b")

TEXT_EXTS = {
    ".md", ".markdown", ".txt", ".rst", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".conf", ".cfg", ".sh", ".bash", ".zsh", ".ps1", ".py",
    ".js", ".ts", ".go", ".rs", ".c", ".h", ".cpp", ".sql", ".xml", ".html", ".htm", ".log",
}
PDF_EXTS = {".pdf"}
ALL_EXTS = TEXT_EXTS | PDF_EXTS

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".cache"}

# ---- What a user may see when something does not work (docs/ERROR-MESSAGES.md) ----------------
# One fixed plain sentence for each case. The address of the AI, what it answered and Python's
# own error text go to the root-only detail log through _detail(), never to the terminal: this
# program's output is also handed to the AI model by the `spectranox` command.
MSG_AI_NOT_RUNNING = ("The AI is not answering, so your documents cannot be searched. Restart the computer, or "
                      "check under Settings > AI where the AI should run, then try again.")
MSG_AI_BAD_ANSWER = ("The AI answered in a way the document search could not read. Check under Settings > AI "
                     "where the AI should run, then try again.")
MSG_HOST_NOT_ANSWERING = ("The AI at the address you gave is not answering. Check the address and that the AI "
                          "is running.")
MSG_HOST_BAD_ANSWER = "The address you gave answered, but not as an AI server does. Check the address."
MSG_NO_CHAT_MODEL = "No AI model to chat with is installed. Add one under Settings > AI."
MSG_AI_STOPPED = ("The document search stopped because the AI did not answer. Check that the AI is running "
                  "and try again.")
MSG_AI_UNREADABLE = "The document search stopped because the AI gave an answer it could not read. Try again."
MSG_AI_PROBLEM = ("The document search stopped because the AI reported a problem and gave no answer. Try again; "
                  "if it keeps happening, restart the computer.")
MSG_AI_NO_REPLY = "The AI gave no answer to that. Try again, or ask in other words."
MSG_INDEX_DAMAGED = ("Your document index is damaged. Delete the file knowledge.db in your knowledge folder, "
                     "then build it again with: spectranox-rag index")
MSG_FILES = ("The document search could not read or write a file in your knowledge folder. Check that there "
             "is free space and that you may write there, then try again.")
MSG_STOPPED = "The document search stopped because of a problem on this computer. Try again."
MSG_NO_INDEX = ("There is no document index yet. Put files into the docs or workflows folder of your knowledge "
                "folder, then run: spectranox-rag index")
MSG_NO_MATCH = "Nothing in your documents matches that question."
MSG_PULL_NO_AI = ("The helper model could not be downloaded because the AI is not answering. Check that the AI "
                  "is running, then try again.")
MSG_PULL_FAILED = ("The helper model could not be downloaded. Check that the AI is running and that this "
                   "computer is online, then try again.")

_GUARD: list = []
_PROBE = {"bad_answer": False}     # an AI server answered, but not with what an AI server answers
_EXPLICIT_HOST = {"given": False}  # the address is the user's own (--host): only then it is shown back
FOUND_AI_VARIABLE = "SPECTRANOX_AI_FOUND_AT"


class _Told(Exception):
    """A failure whose text is a fixed sentence for the user (shown as it is, exit code 1)."""

    def __init__(self, sentence: str):
        super().__init__(sentence)
        self.sentence = sentence


def _guard():
    """The guard library (for the detail log), loaded by its path when first needed, or None."""
    if not _GUARD:
        found = None
        for folder in ("/usr/local/lib/spectranox", str(Path(__file__).resolve().parent), "/workspace/llm"):
            candidate = Path(folder) / "spectranox_guard.py"
            if not candidate.is_file():
                continue
            try:
                import importlib.util
                spec = importlib.util.spec_from_file_location("spectranox_guard", candidate)
                found = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(found)
                break
            except Exception:
                found = None
        _GUARD.append(found)
    return _GUARD[0]


def _exc_text(exc) -> str:
    return f"{type(exc).__name__}: {exc}"


MSG_ADMIN_ONLY = "Only an administrator can change this."


def os_admin() -> bool:
    """May this computer's user make training files for the AI? The guard decides; no answer is "no"."""
    try:
        return _guard().os_admin_here() is True
    except Exception:
        return False


def _detail(code: str, detail: str = "") -> None:
    """Keep the detail of a fault for root. Never raises, never prints."""
    try:
        guard = _guard()
        if guard is not None:
            guard.detail_log("documents", code, detail)
    except Exception:
        pass


def _answered_at_all(exc) -> bool:
    """True when a server answered (an error status, an unreadable reply); False when nothing did."""
    if isinstance(exc, urllib.error.HTTPError):
        return True
    return not isinstance(exc, (urllib.error.URLError, OSError, TimeoutError))


def detect_knowledge_dir(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit)
    env_dir = os.environ.get("SPECTRANOX_KNOWLEDGE_DIR")
    if env_dir:
        return Path(env_dir)
    candidates = [
        Path("/knowledge"),                             # Inside Docker container
        Path("/mnt/spectranox-knowledge"),              # VirtualBox Shared Folder in Spectranox OS
        Path("/media/sf_spectranox-knowledge"),         # Fallback VBox auto-mount path
        Path("/home/spectranox/knowledge"),             # Local offline copy in Spectranox OS
        Path("C:/SpectranoxOS-Models/knowledge"),       # Native Windows host
        Path.home() / "spectranox-knowledge",
    ]
    for c in candidates:
        if c.exists():
            return c
    return Path("/knowledge") if os.path.exists("/.dockerenv") else Path.home() / "spectranox-knowledge"


def http_json(url: str, payload: dict | None = None, timeout: int = 120) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def probe_ollama(base_url: str, timeout: float = 2.0) -> tuple[bool, list[str]]:
    base = base_url.rstrip("/")
    try:
        d = http_json(f"{base}/api/tags", timeout=timeout)
        # A reply of another shape is not a list of no models: it is not what the AI sends.
        # (Told as a missing helper model before, which sent the user to a download.)
        listed = d.get("models", []) if isinstance(d, dict) and "models" in d else None
        if listed is None and isinstance(d, dict) and "models" in d:
            listed = []                     # "models": null is how an empty list can arrive
        if not isinstance(listed, list):
            raise ValueError("the model list has the wrong shape: " + type(d).__name__)
        models = [m.get("name", "") for m in listed if isinstance(m, dict)]
        return True, models
    except Exception as exc:
        if _answered_at_all(exc):
            _PROBE["bad_answer"] = True
            _detail("ai_bad_answer", f"GET {base}/api/tags: {_exc_text(exc)}")
        return False, []


def detect_ollama_host(explicit: str | None = None, found: str | None = None) -> tuple[str, list[str]]:
    """Where the AI is, and its models. *explicit* is an address the user typed (--host).
    *found* is an address another Spectranox program found by itself and passes on (in the
    environment, FOUND_AI_VARIABLE): it is used the same way, but it is not the user's own, so
    no sentence says "the address you gave" and it is never shown back."""
    _PROBE["bad_answer"] = False
    if found and not explicit:
        ok, models = probe_ollama(found, timeout=4.0)
        if not ok:
            _detail("ai_not_answering", f"the AI address passed on by the spectranox command did not work: {found}")
            sys.exit(MSG_AI_BAD_ANSWER if _PROBE["bad_answer"] else MSG_AI_NOT_RUNNING)
        return found.rstrip("/"), models
    if explicit:
        _EXPLICIT_HOST["given"] = True
        ok, models = probe_ollama(explicit, timeout=4.0)
        if not ok:
            _detail("ai_not_answering", f"the AI address given with --host did not work: {explicit}")
            sys.exit(MSG_HOST_BAD_ANSWER if _PROBE["bad_answer"] else MSG_HOST_NOT_ANSWERING)
        return explicit.rstrip("/"), models

    order = []
    if os.environ.get("OLLAMA_HOST"):
        order.append(os.environ["OLLAMA_HOST"])
    order.extend([
        "http://ollama:11434",      # Docker Compose GPU container
        "http://10.0.2.2:11434",    # VirtualBox NAT -> Windows RTX 3050 GPU host
        "http://127.0.0.1:11434",   # Local Ollama daemon
    ])
    seen = set()
    first_empty = None
    for url in order:
        u = url.rstrip("/")
        if u in seen:
            continue
        seen.add(u)
        ok, models = probe_ollama(u, timeout=2.0)
        if ok:
            if models:
                return u, models
            if first_empty is None:
                first_empty = (u, models)
    if first_empty:
        return first_empty
    _detail("ai_not_answering", "no AI server answered; tried: " + ", ".join(sorted(seen)))
    sys.exit(MSG_AI_BAD_ANSWER if _PROBE["bad_answer"] else MSG_AI_NOT_RUNNING)


def resolve_chat_model(tier_or_model: str, available: list[str]) -> str:
    t = tier_or_model.strip()
    if t in available or f"{t}:latest" in available:
        return t
    candidates = [
        "spectranox-security-ai:latest",
        "spectranox-security-ai",
        f"spectranox-security-ai:{t.lower()}",
        f"spectranox-deepseek-{t.lower()}:latest",
        f"spectranox-deepseek-{t.lower()}",
        f"deepseek-r1:{t.lower()}",
    ]
    for c in candidates:
        if c in available:
            return c
    for m in available:
        if "embed" not in m.lower() and "spectranox" in m.lower():
            return m
    for m in available:
        if "embed" not in m.lower():
            return m
    _detail("no_model", f"no chat model on the AI server; it has: {available}")
    sys.exit(MSG_NO_CHAT_MODEL)


def find_embed_model(available: list[str]) -> str | None:
    for m in available:
        if m == EMBED_MODEL or m.startswith(EMBED_MODEL + ":"):
            return m
    return None


def ensure_embed_model(ollama_url: str, available: list[str]) -> str:
    # Never download a model on its own: index/search/ask/chat all need the
    # embedding model, so stop and name the command that fetches it.
    found = find_embed_model(available)
    if found:
        return found
    # The address is shown back only when the user typed it (--host); one that was found by
    # looking is an address of the OS's own AI and is not shown.
    host_opt = f" --host {ollama_url}" if _EXPLICIT_HOST["given"] else ""
    _detail("no_helper_model", f"the embedding model {EMBED_MODEL} is not installed at {ollama_url}")
    sys.exit(
        f"A small helper model for the document search ({EMBED_MODEL}) is missing, and nothing is downloaded "
        f"without asking. To download it (about 274 MB), run: spectranox-rag{host_opt} pull-embeddings"
    )


def pull_embed_model(ollama_url: str, available: list[str]) -> str:
    found = find_embed_model(available)
    if found:
        print(f"The helper model for the document search ({found}) is already installed; nothing to download.")
        return found
    print(f"Downloading the helper model for the document search ({EMBED_MODEL}, about 274 MB)...")
    req = urllib.request.Request(
        f"{ollama_url}/api/pull",
        data=json.dumps({"name": EMBED_MODEL, "stream": False}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            resp.read()
    except (urllib.error.URLError, OSError) as exc:
        # Nothing answered: the AI itself is not running. It did answer, with an error: the
        # download failed on its side (this computer may be offline). Never "the internet" for both.
        answered = _answered_at_all(exc)
        _detail("pull_failed" if answered else "ai_not_answering",
                f"POST {ollama_url}/api/pull ({EMBED_MODEL}): {_exc_text(exc)}")
        sys.exit(MSG_PULL_FAILED if answered else MSG_PULL_NO_AI)
    print(f"The helper model for the document search ({EMBED_MODEL}) is ready.")
    return EMBED_MODEL


def get_embedding(ollama_url: str, embed_model: str, text: str) -> list[float]:
    # Support both modern /api/embed and legacy /api/embeddings
    try:
        res = http_json(f"{ollama_url}/api/embed", {"model": embed_model, "input": text}, timeout=120)
        embs = res.get("embeddings")
        if embs and isinstance(embs, list) and embs[0]:
            return embs[0]
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    res = http_json(f"{ollama_url}/api/embeddings", {"model": embed_model, "prompt": text}, timeout=120)
    return res["embedding"]


def pack_vec(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def unpack_vec(blob: bytes) -> list[float]:
    n = len(blob) // 4
    return list(struct.unpack(f"<{n}f", blob))


def cosine_sim(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if (na > 0.0 and nb > 0.0) else 0.0


def extract_text(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in PDF_EXTS:
        # Prefer fast native pdftotext (poppler-utils) if present, else pypdf
        if shutil.which("pdftotext"):
            p = subprocess.run(
                ["pdftotext", str(path), "-"],
                capture_output=True,
                text=True,
                errors="ignore",
            )
            if p.returncode == 0 and p.stdout.strip():
                return p.stdout
        try:
            from pypdf import PdfReader  # type: ignore
            reader = PdfReader(str(path))
            pages = []
            for idx, page in enumerate(reader.pages, 1):
                txt = page.extract_text() or ""
                if txt.strip():
                    pages.append(f"[Page {idx}]\n{txt}")
            return "\n\n".join(pages)
        except Exception as e:
            _detail("file_skipped", f"the PDF {path} could not be read: {_exc_text(e)}")
            print(f"  [WARN] {path.name} could not be read and was skipped.", file=sys.stderr)
            return ""
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
        if ext in (".html", ".htm"):
            raw = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", raw)
            raw = re.sub(r"(?s)<[^>]+>", " ", raw)
        return raw
    except Exception as e:
        _detail("file_skipped", f"{path} could not be read: {_exc_text(e)}")
        print(f"  [WARN] {path.name} could not be read and was skipped.", file=sys.stderr)
        return ""


def chunk_text(text: str, max_chars: int = 1100, overlap: int = 180) -> list[str]:
    text = re.sub(r"\r\n?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if not text:
        return []
    paragraphs = text.split("\n\n")
    chunks: list[str] = []
    buf = ""
    for para in paragraphs:
        p = para.strip()
        if not p:
            continue
        if len(p) > max_chars:
            if buf:
                chunks.append(buf.strip())
                buf = ""
            start = 0
            while start < len(p):
                end = min(len(p), start + max_chars)
                chunks.append(p[start:end].strip())
                if end >= len(p):
                    break
                start = max(0, end - overlap)
        elif len(buf) + len(p) + 2 <= max_chars:
            buf = f"{buf}\n\n{p}" if buf else p
        else:
            if buf:
                chunks.append(buf.strip())
                tail = buf[-overlap:] if overlap > 0 and len(buf) > overlap else ""
                buf = f"{tail}\n\n{p}".strip() if tail else p
            else:
                buf = p
    if buf.strip():
        chunks.append(buf.strip())
    return chunks


def open_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rel_path TEXT UNIQUE NOT NULL,
            kind TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL,
            indexed_at REAL NOT NULL
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS chunks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
            chunk_idx INTEGER NOT NULL,
            content TEXT NOT NULL,
            embedding BLOB NOT NULL
        );
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);")
    conn.commit()
    return conn


def cmd_init(kdir: Path):
    docs_dir = kdir / "docs"
    wf_dir = kdir / "workflows"
    docs_dir.mkdir(parents=True, exist_ok=True)
    wf_dir.mkdir(parents=True, exist_ok=True)

    sample_wf = wf_dir / "spectranox-quickstart-workflow.md"
    if not sample_wf.exists():
        sample_wf.write_text(
            "# Spectranox Security OS — Custom Workflow Template\n\n"
            "## Purpose\n"
            "Drop your own PDFs, notes, SOPs, and custom playbooks into `docs/` or `workflows/`,\n"
            "then index them once.\n\n"
            "## Workflow Steps\n"
            "1. Add PDFs or notes to the `docs` folder of your knowledge folder.\n"
            "2. Add step-by-step procedures or scripts to its `workflows` folder.\n"
            "3. Run `spectranox-rag index`.\n"
            "4. Query your knowledge base anytime with `spectranox-rag ask \"<question>\"` or `spectranox-rag chat`.\n"
            "5. Choose another model size anytime with `--tier 1.5b`, `--tier 7b`, or `--tier 8b`.\n",
            encoding="utf-8",
        )
    print(f"[OK] Knowledge workspace ready at: {kdir}")
    print(f"     Drop PDFs / docs here     : {docs_dir}")
    print(f"     Drop custom workflows here: {wf_dir}")


def cmd_index(kdir: Path, ollama_url: str, available: list[str], force: bool = False):
    cmd_init(kdir)
    embed_model = ensure_embed_model(ollama_url, available)
    db_path = kdir / "knowledge.db"
    conn = open_db(db_path)

    existing = {
        row[0]: (row[1], row[2])
        for row in conn.execute("SELECT rel_path, id, sha256 FROM documents")
    }

    found_paths: set[str] = set()
    files: list[tuple[Path, str, str]] = []
    for sub, kind in (("docs", "doc"), ("workflows", "workflow")):
        base = kdir / sub
        if not base.exists():
            continue
        for root, dirs, fnames in os.walk(base):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fn in sorted(fnames):
                p = Path(root) / fn
                if p.suffix.lower() in ALL_EXTS:
                    rel = p.relative_to(kdir).as_posix()
                    found_paths.add(rel)
                    files.append((p, rel, kind))

    # Remove deleted files from DB
    removed = 0
    for rel, (doc_id, _) in existing.items():
        if rel not in found_paths:
            conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc_id,))
            conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
            removed += 1

    indexed = 0
    skipped = 0
    total_chunks = 0

    for p, rel, kind in files:
        sha = hashlib.sha256(p.read_bytes()).hexdigest()
        if not force and rel in existing and existing[rel][1] == sha:
            skipped += 1
            continue

        text = extract_text(p)
        chunks = chunk_text(text)
        if not chunks:
            print(f"  [SKIP] Empty/unreadable: {rel}")
            continue

        if rel in existing:
            old_id = existing[rel][0]
            conn.execute("DELETE FROM chunks WHERE doc_id = ?", (old_id,))
            conn.execute("DELETE FROM documents WHERE id = ?", (old_id,))

        cur = conn.execute(
            "INSERT INTO documents (rel_path, kind, sha256, size_bytes, chunk_count, indexed_at) VALUES (?,?,?,?,?,?)",
            (rel, kind, sha, p.stat().st_size, len(chunks), time.time()),
        )
        doc_id = cur.lastrowid

        print(f"  [INDEX] ({kind:8s}) {rel} -> {len(chunks)} chunks...", flush=True)
        for idx, ch in enumerate(chunks, 1):
            prefixed = f"Source: {rel} ({kind})\n\n{ch}"
            vec = get_embedding(ollama_url, embed_model, prefixed)
            conn.execute(
                "INSERT INTO chunks (doc_id, chunk_idx, content, embedding) VALUES (?,?,?,?)",
                (doc_id, idx, ch, pack_vec(vec)),
            )
            total_chunks += 1
        conn.commit()
        indexed += 1

    conn.commit()
    total_docs = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
    total_all_chunks = conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
    conn.close()
    print(f"\n[DONE] Indexed {indexed} file(s), skipped {skipped} unchanged, removed {removed}.")
    print(f"       Total in {db_path}: {total_docs} documents, {total_all_chunks} chunks ({db_path.stat().st_size / 1024:.1f} KB).")


def retrieve(kdir: Path, ollama_url: str, available: list[str], query: str, top_k: int = 5, kind: str = "all"):
    db_path = kdir / "knowledge.db"
    if not db_path.exists():
        sys.exit(MSG_NO_INDEX)

    embed_model = ensure_embed_model(ollama_url, available)
    qvec = get_embedding(ollama_url, embed_model, query)
    q_tokens = {w for w in re.findall(r"[a-zA-Z0-9_.-]{3,}", query.lower())}

    conn = open_db(db_path)
    sql = """
        SELECT d.rel_path, d.kind, c.chunk_idx, c.content, c.embedding
        FROM chunks c JOIN documents d ON d.id = c.doc_id
    """
    params = ()
    if kind in ("doc", "workflow"):
        sql += " WHERE d.kind = ?"
        params = (kind,)

    scored = []
    for rel, dk, cidx, content, blob in conn.execute(sql, params):
        sem = cosine_sim(qvec, unpack_vec(blob))
        # Lightweight lexical boost so exact filenames/flags/workflow names rank #1
        hay = (rel + " " + content).lower()
        kw_hits = sum(1 for t in q_tokens if t in hay)
        kw_bonus = min(0.18, 0.04 * kw_hits)
        score = sem + kw_bonus
        scored.append((score, sem, rel, dk, cidx, content))
    conn.close()

    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[:top_k]


def cmd_list(kdir: Path):
    db_path = kdir / "knowledge.db"
    if not db_path.exists():
        print(MSG_NO_INDEX)
        return
    conn = open_db(db_path)
    rows = conn.execute(
        "SELECT kind, rel_path, chunk_count, size_bytes FROM documents ORDER BY kind, rel_path"
    ).fetchall()
    conn.close()
    print(f"Knowledge DB: {db_path} ({db_path.stat().st_size / 1024:.1f} KB)")
    print(f"{'KIND':<10} {'CHUNKS':<8} {'SIZE':<10} PATH")
    print("-" * 72)
    for kind, rel, ch, sz in rows:
        print(f"{kind:<10} {ch:<8} {sz/1024:>7.1f} KB  {rel}")
    print(f"\nTotal: {len(rows)} indexed documents.")


def stream_chat(ollama_url: str, model: str, messages: list[dict], show_think: bool = False) -> str:
    # Omit hardcoded num_ctx so Ollama honors each tier's tuned Modelfile
    # (8192 for 1.5b, 4096 for 7b/8b -> 100% RTX 3050 GPU residency & zero reload mismatch)
    payload = {
        "model": model,
        "messages": messages,
        "stream": True,
        "options": {"temperature": 0.3},
    }
    req = urllib.request.Request(
        f"{ollama_url}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    full = ""
    in_think = False
    buf = ""
    with urllib.request.urlopen(req, timeout=300) as resp:
        for raw_line in resp:
            if not raw_line.strip():
                continue
            obj = json.loads(raw_line.decode("utf-8"))
            if isinstance(obj, dict) and obj.get("error") and not isinstance(obj.get("message"), dict):
                _detail("ai_problem", f"POST {ollama_url}/api/chat: the AI reported {str(obj.get('error'))[:300]!r}")
                raise _Told(MSG_AI_PROBLEM)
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
                        end_i = buf.find("</think>")
                        if end_i != -1:
                            buf = buf[end_i + len("</think>"):].lstrip("\n")
                            in_think = False
                        else:
                            if len(buf) > 16:
                                buf = buf[-16:]
                            break
                    else:
                        start_i = buf.find("<think>")
                        if start_i != -1:
                            if start_i > 0:
                                print(buf[:start_i], end="", flush=True)
                            buf = buf[start_i + len("<think>"):]
                            in_think = True
                        else:
                            # Keep last 7 chars in case '<think>' spans chunks
                            safe = max(0, len(buf) - 7)
                            if safe > 0:
                                print(buf[:safe], end="", flush=True)
                                buf = buf[safe:]
                            break
    if not show_think and not in_think and buf:
        print(buf, end="", flush=True)
    print()
    if not full.strip():
        # Replies came, but none carried an answer. An empty line and "all went well" would be
        # untrue: say so, and end with exit code 1.
        _detail("ai_no_reply", f"POST {ollama_url}/api/chat ({model}): no reply line carried an answer")
        raise _Told(MSG_AI_NO_REPLY)
    return full


def build_rag_prompt(query: str, hits: list) -> str:
    blocks = []
    for i, (score, sem, rel, dk, cidx, content) in enumerate(hits, 1):
        blocks.append(f"[{i}] Source: {rel} (type={dk}, chunk={cidx}, score={score:.2f})\n{content}")
    ctx = "\n\n---\n\n".join(blocks)
    return (
        "Use the retrieved documentation and custom workflow context below to answer the user accurately.\n"
        "Cite sources inline as [1], [2], etc. Include exact commands and steps when answering workflow questions.\n"
        "If the context does not contain the answer, clearly state what is missing.\n\n"
        f"=== RETRIEVED CONTEXT ===\n{ctx}\n\n"
        f"=== QUESTION ===\n{query}"
    )


def _rag_system_prompt(kdir: Path) -> str:
    for sd in reversed((Path(__file__).resolve().parent, Path("/usr/local/lib/spectranox"), Path("/workspace/llm"))):
        if sd.exists() and str(sd) not in sys.path:
            sys.path.insert(0, str(sd))
    try:
        from spectranox_customization import customization_for_user  # type: ignore
        cm = customization_for_user(kdir)
        base = cm.get_active_system_prompt_base()
        return base + "\nGround every answer in the provided docs and workflow playbooks with clear inline citations [1], [2], etc."
    except Exception:
        return "You are Spectranox Security AI (Knowledge & Workflow Assistant for Spectranox Security OS — NOT DeepSeek or any third-party model). Ground every answer in the provided docs and workflow playbooks with clear citations."


def cmd_ask(kdir: Path, ollama_url: str, available: list[str], query: str, tier: str, top_k: int, kind: str, show_think: bool):
    hits = retrieve(kdir, ollama_url, available, query, top_k=top_k, kind=kind)
    if not hits:
        sys.exit(MSG_NO_MATCH)
    model = resolve_chat_model(tier, available)
    print(f"[spectranox-rag] Model: {model} | Context: {len(hits)} chunks")
    for i, (score, sem, rel, dk, cidx, _) in enumerate(hits, 1):
        print(f"  [{i}] {rel} (chunk {cidx}, score={score:.2f})")
    print()
    messages = [
        {"role": "system", "content": _rag_system_prompt(kdir)},
        {"role": "user", "content": build_rag_prompt(query, hits)},
    ]
    stream_chat(ollama_url, model, messages, show_think=show_think)


def cmd_chat(kdir: Path, ollama_url: str, available: list[str], tier: str, top_k: int, kind: str, show_think: bool):
    model = resolve_chat_model(tier, available)
    print(f"=== Spectranox document chat ({model}) ===")
    print(f"Knowledge DB: {kdir / 'knowledge.db'} | Type '/exit' to quit.\n")
    history = [
        {"role": "system", "content": _rag_system_prompt(kdir)}
    ]
    while True:
        try:
            q = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not q:
            continue
        if q in ("/exit", "/quit", "exit", "quit"):
            break
        hits = retrieve(kdir, ollama_url, available, q, top_k=top_k, kind=kind)
        print("  Sources: " + ", ".join(f"[{i}] {h[2]}#{h[4]}" for i, h in enumerate(hits, 1)))
        print("ai> ", end="", flush=True)
        turn_msg = {"role": "user", "content": build_rag_prompt(q, hits)}
        try:
            reply = stream_chat(ollama_url, model, history + [turn_msg], show_think=show_think)
        except _Told as told:
            sentence = told.sentence       # a fixed sentence written for the user, never the error's own text
            print(sentence)                # the chat stays open: the next question may work
            continue
        # Keep compact history (question + answer without repeating giant context)
        clean_reply = re.sub(r"(?s)<think>.*?</think>\s*", "", reply).strip()
        history.append({"role": "user", "content": q})
        history.append({"role": "assistant", "content": clean_reply})
        if len(history) > 13:
            history = [history[0]] + history[-12:]


def cmd_export_jsonl(kdir: Path, out_file: Path):
    db_path = kdir / "knowledge.db"
    if not db_path.exists():
        sys.exit(MSG_NO_INDEX)
    conn = open_db(db_path)
    rows = conn.execute(
        "SELECT d.rel_path, d.kind, c.chunk_idx, c.content FROM chunks c JOIN documents d ON d.id = c.doc_id ORDER BY d.rel_path, c.chunk_idx"
    ).fetchall()
    conn.close()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8", newline="\n") as f:
        for rel, kind, cidx, content in rows:
            prompt = (
                f"Provide the documented workflow steps from {rel} (section {cidx})."
                if kind == "workflow"
                else f"Summarize the documented reference material from {rel} (section {cidx})."
            )
            rec = {
                "instruction": prompt,
                "input": "",
                "output": content,
                "source": rel,
                "kind": kind,
            }
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"[OK] Exported {len(rows)} training records -> {out_file}")


def main():
    """The command. A failure nobody handled ends in one plain sentence and exit code 1, never
    in Python's traceback: the menu entry shows this program's output in a terminal window, and
    the `spectranox` command hands it to the AI model."""
    try:
        return _run()
    finally:
        _show_details()        # root with the debug switch on a terminal; nothing for anybody else


def _show_details() -> None:
    try:
        guard = _GUARD[0] if _GUARD else None
        if guard is not None:
            guard.show_details()
    except Exception:
        pass


def _run():
    try:
        return _main()
    except KeyboardInterrupt:
        print()
        sys.exit(130)
    except _Told as told:
        sys.exit(told.sentence)
    except sqlite3.Error as exc:
        _detail("index_damaged", "the document index could not be used: " + _exc_text(exc))
        sys.exit(MSG_INDEX_DAMAGED)
    except urllib.error.HTTPError as exc:
        # The AI answered, with an error status: that is a problem it reported, not an answer
        # that could not be read.
        _detail("ai_problem", f"the AI server answered HTTP {exc.code}: {_exc_text(exc)}")
        sys.exit(MSG_AI_PROBLEM)
    except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
        _detail("ai_not_answering", "the AI server did not answer: " + _exc_text(exc))
        sys.exit(MSG_AI_STOPPED)
    except OSError as exc:
        _detail("file_problem", "a file could not be read or written: " + _exc_text(exc))
        sys.exit(MSG_FILES)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        # What came back from the AI server was not what an AI server sends (not JSON, or JSON
        # without the expected parts).
        _detail("ai_bad_answer", "an answer of the AI server could not be read: " + _exc_text(exc))
        sys.exit(MSG_AI_UNREADABLE)
    except Exception as exc:
        _detail("stopped", "an error nobody caught: " + _exc_text(exc))
        sys.exit(MSG_STOPPED)


def _main():
    ap = argparse.ArgumentParser(prog="spectranox-rag", description="Spectranox document and workflow search")
    ap.add_argument("--dir", dest="kdir", help="Your knowledge folder (it holds docs, workflows and the index)")
    ap.add_argument("--host", dest="host",
                    help="Address of another AI server to use (for example http://192.168.1.20:11434)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize docs/ and workflows/ folders")
    p_idx = sub.add_parser("index", help="Read all PDFs, documents and workflows into the search index")
    p_idx.add_argument("--force", action="store_true", help="Read every file again, also the unchanged ones")

    sub.add_parser("list", help="List indexed documents and workflows")

    p_src = sub.add_parser("search", help="Show the matching parts of your documents, without asking the AI")
    p_src.add_argument("query", nargs="+")
    p_src.add_argument("--top-k", type=int, default=5)
    p_src.add_argument("--kind", choices=["all", "doc", "workflow"], default="all")

    p_ask = sub.add_parser("ask", help="Ask a single question grounded in your docs & workflows")
    p_ask.add_argument("query", nargs="+")
    p_ask.add_argument("--tier", "-t", default=DEFAULT_TIER, help="Model size (1.5b, 7b, 8b) or the name of a model")
    p_ask.add_argument("--top-k", type=int, default=5)
    p_ask.add_argument("--kind", choices=["all", "doc", "workflow"], default="all")
    p_ask.add_argument("--show-think", action="store_true", help="Show the AI's reasoning as well")

    p_chat = sub.add_parser("chat", help="Chat with the AI about your documents and workflows")
    p_chat.add_argument("--tier", "-t", default=DEFAULT_TIER)
    p_chat.add_argument("--top-k", type=int, default=5)
    p_chat.add_argument("--kind", choices=["all", "doc", "workflow"], default="all")
    p_chat.add_argument("--show-think", action="store_true")

    sub.add_parser(
        "pull-embeddings",
        help=f"Download the helper model for the document search ({EMBED_MODEL}, about 274 MB); never done automatically",
    )

    # Training files are for administrators; the command is not listed in the help.
    p_exp = sub.add_parser("export-jsonl", description="Save the indexed documents and workflows as a training file")
    p_exp.add_argument("output", nargs="?", default="dataset.jsonl")

    args = ap.parse_args()
    if args.cmd == "export-jsonl" and not os_admin():
        sys.exit(MSG_ADMIN_ONLY)
    kdir = detect_knowledge_dir(args.kdir)

    if args.cmd == "init":
        cmd_init(kdir)
        return
    if args.cmd == "list":
        cmd_list(kdir)
        return
    if args.cmd == "export-jsonl":
        out = Path(args.output)
        if not out.is_absolute():
            out = kdir / out
        cmd_export_jsonl(kdir, out)
        return

    # FOUND_AI_VARIABLE: set by the `spectranox` command to the AI address it found by itself.
    # It is not the user's own, so it is never shown back and no sentence says "the address you
    # gave". (Passed as --host before, the program took it for typed by the user.)
    ollama_url, available = detect_ollama_host(args.host, os.environ.get(FOUND_AI_VARIABLE) or None)
    if args.cmd == "pull-embeddings":
        pull_embed_model(ollama_url, available)
    elif args.cmd == "index":
        cmd_index(kdir, ollama_url, available, force=args.force)
    elif args.cmd == "search":
        q = " ".join(args.query)
        hits = retrieve(kdir, ollama_url, available, q, top_k=args.top_k, kind=args.kind)
        for i, (score, sem, rel, dk, cidx, content) in enumerate(hits, 1):
            print(f"[{i}] {rel} ({dk}, chunk {cidx}, score={score:.3f}, sem={sem:.3f})")
            print("    " + content.replace("\n", "\n    ")[:350])
            print()
    elif args.cmd == "ask":
        cmd_ask(kdir, ollama_url, available, " ".join(args.query), args.tier, args.top_k, args.kind, args.show_think)
    elif args.cmd == "chat":
        cmd_chat(kdir, ollama_url, available, args.tier, args.top_k, args.kind, args.show_think)


if __name__ == "__main__":
    main()
