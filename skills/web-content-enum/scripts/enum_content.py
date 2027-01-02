#!/usr/bin/env python3
"""Enumeração de conteúdo (ffuf) + varredura HTTP (nuclei). Idempotente."""
from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

EXIT_BAD_ARGS = 2
EXIT_MISSING_TOOL = 3
EXIT_TOOL_FAILED = 4
DEFAULT_WORDLIST = "/opt/wordlists/common.txt"
EXIST_STATUS = {200, 204, 301, 302, 307, 308}
PROTECTED_STATUS = {401, 403}
MC_ALL = ",".join(str(s) for s in sorted(EXIST_STATUS | PROTECTED_STATUS))
CURL_MAX = 20
SOFT404_MATCH = {200, 204}


def die(msg, code=EXIT_BAD_ARGS):
    print(f"erro: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="enumeração de conteúdo web")
    p.add_argument("--target", required=True, help="URL base, ex. http://alvo")
    p.add_argument("--out", required=True, help="diretório de evidência")
    p.add_argument("--wordlist", action="append", default=None,
                   help=f"wordlist, repetível (padrão: {DEFAULT_WORDLIST})")
    p.add_argument("--severity", default="medium,high,critical")
    p.add_argument("--rate-limit", type=int, default=40)
    p.add_argument("--threads", type=int, default=30)
    p.add_argument("--timeout", type=int, default=900, help="segundos por ferramenta")
    p.add_argument("--no-soft404", action="store_true", help="pula o pré-voo de soft-404")
    p.add_argument("--force", action="store_true")
    return p.parse_args(argv)


def check_tools():
    missing = [t for t in ("ffuf", "nuclei", "curl") if shutil.which(t) is None]
    if missing:
        print("ferramenta ausente no PATH: " + ", ".join(missing), file=sys.stderr)
        print("worker padrão inclui as três; se sumiram, o worker foi substituído.", file=sys.stderr)
        sys.exit(EXIT_MISSING_TOOL)


def run(cmd, timeout, log):
    """Executa e devolve (ok, stdout). Nunca levanta."""
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        log.append({"cmd": cmd, "status": "timeout", "seconds": timeout})
        return False, ""
    except OSError as exc:
        log.append({"cmd": cmd, "status": "exec_error", "error": str(exc)})
        return False, ""
    log.append({
        "cmd": cmd,
        "status": "ok" if proc.returncode == 0 else "failed",
        "rc": proc.returncode,
        "seconds": round(time.time() - started, 2),
        "stderr_tail": proc.stderr[-500:],
    })
    return proc.returncode == 0, proc.stdout


def build_url_template(target):
    """Preserva a query original do alvo; o FUZZ vai no caminho."""
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    template = f"{base}/FUZZ"
    if parsed.query:
        template += "?" + parsed.query
    return template


def soft404_probe(target, timeout):
    """Mede a página de erro com um caminho aleatório. None se não der para medir."""
    probe_url = f"{target.rstrip('/')}/{secrets.token_hex(8)}"
    cmd = [
        "curl", "-sS", "-k", "-o", "/dev/null",
        "-w", "%{http_code} %{size_download}",
        "--max-time", str(min(timeout, CURL_MAX)), probe_url,
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=min(timeout, CURL_MAX) + 5, check=False
        )
    except subprocess.TimeoutExpired:
        return None
    except OSError:
        return None
    code, _, size = proc.stdout.strip().partition(" ")
    if not code.isdigit():
        return None
    return {"status": int(code), "size": int(size) if size.isdigit() else 0}


def split_routes(results):
    """Separa rotas existentes de protegidas (401/403) por status."""
    routes, protected = [], []
    for r in results:
        status = r.get("status")
        entry = {
            "url": r.get("url"),
            "status": status,
            "length": r.get("length"),
            "words": r.get("words"),
            "lines": r.get("lines"),
            "wordlist": r.get("wordlist"),
        }
        if status in PROTECTED_STATUS:
            protected.append(entry)
        elif status in EXIST_STATUS:
            routes.append(entry)
    return routes, protected


def parse_ffuf_json(path, wordlist):
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    results = data.get("results", [])
    for r in results:
        r["wordlist"] = wordlist
    return results


def main(argv=None):
    args = parse_args(argv)
    parsed = urlparse(args.target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        die("--target precisa ser http(s)://host")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    evidence = out / "evidence.json"
    if evidence.exists() and not args.force:
        print(f"evidência já existe, use --force: {evidence}")
        return
    check_tools()

    wordlists = args.wordlist or [DEFAULT_WORDLIST]
    for wl in wordlists:
        if not Path(wl).is_file():
            die(f"wordlist inexistente: {wl}")

    soft404 = None if args.no_soft404 else soft404_probe(args.target, args.timeout)
    log: list[dict[str, object]] = []
    ffuf_json = out / "ffuf.json"
    nuclei_jsonl = out / "nuclei.jsonl"
    template = build_url_template(args.target)

    fs_args = []
    if soft404 and soft404["status"] in SOFT404_MATCH:
        fs_args = ["-fs", str(soft404["size"])]
    if soft404 and soft404["status"] in PROTECTED_STATUS:
        print(
            f"aviso: caminho aleatório devolveu {soft404['status']}; "
            "provável auth default, protected_routes vai inflar",
            file=sys.stderr,
        )

    ffuf_ok = True
    all_results = []
    for wl in wordlists:
        per_list = out / f".ffuf-{Path(wl).stem}.json"
        per_list.unlink(missing_ok=True)
        ok, _ = run(
            [
                "ffuf", "-u", template,
                "-w", wl,
                "-mc", MC_ALL, *fs_args,
                "-rate", str(args.rate_limit),
                "-t", str(args.threads),
                "-k",
                "-of", "json", "-o", str(per_list),
                "-noninteractive",
            ],
            args.timeout, log,
        )
        ffuf_ok = ffuf_ok and ok
        all_results.extend(parse_ffuf_json(per_list, wl))
        per_list.unlink(missing_ok=True)

    nuclei_ok, _ = run(
        [
            "nuclei", "-u", args.target,
            "-severity", args.severity,
            "-rate-limit", str(args.rate_limit),
            "-insecure",
            "-jsonl", "-o", str(nuclei_jsonl),
            "-silent",
        ],
        args.timeout, log,
    )

    ffuf_json.write_text(
        json.dumps({"results": all_results}, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    routes, protected = split_routes(all_results)

    nuclei_findings = []
    if nuclei_jsonl.exists():
        for line in nuclei_jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                nuclei_findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    evidence_body = {
        "target": args.target,
        "wordlists": wordlists,
        "soft404": soft404,
        "soft_401": bool(soft404 and soft404["status"] in PROTECTED_STATUS),
        "ffuf_ok": ffuf_ok,
        "nuclei_ok": nuclei_ok,
        "routes": routes,
        "protected_routes": protected,
        "nuclei": nuclei_findings,
        "tool_log": log,
    }
    evidence.write_text(
        json.dumps(evidence_body, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    txt = [
        f"# evidência — {args.target}",
        f"ffuf_ok: {ffuf_ok}  nuclei_ok: {nuclei_ok}  soft404: {soft404}",
        "",
        f"## routes ({len(routes)})",
        *[f"- {r['status']} {r['url']} ({r['length']}b, {r['wordlist']})" for r in routes],
        "",
        f"## protected_routes ({len(protected)})",
        *[f"- {r['status']} {r['url']} ({r['wordlist']})" for r in protected],
        "",
        f"## nuclei ({len(nuclei_findings)})",
        *[f"- {f.get('template-id', '?')} {f.get('matched-at', '?')}" for f in nuclei_findings],
    ]
    (out / "evidence.txt").write_text("\n".join(txt) + "\n", encoding="utf-8")

    if not ffuf_ok or not nuclei_ok:
        sys.exit(EXIT_TOOL_FAILED)


if __name__ == "__main__":
    main()
