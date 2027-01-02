#!/usr/bin/env python3
"""Sonda manual mínima de SQLi e, só com sinal, sqlmap em nível 1. Idempotente."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlencode, urlparse, urlunparse

EXIT_BAD_ARGS = 2
EXIT_MISSING_TOOL = 3
PAYLOADS = ["'", '"', "')", "'-- -"]
ERROR_SIGNATURES = [
    r"SQL syntax.*MySQL",
    r"PostgreSQL.*ERROR",
    r"ORA-\d{5}",
    r"Microsoft OLE DB",
    r"SQLite/JDBCDriver",
    r"Unclosed quotation mark",
    r"quoted string not properly terminated",
    r"SQLSTATE\[",
]
STATUS_SHIFT = {500, 502, 503}
LENGTH_DELTA_MIN = 50
TIME_DELTA_MIN = 2.5


def die(msg, code=EXIT_BAD_ARGS):
    print(f"erro: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="validação de SQLi")
    p.add_argument("--target", required=True)
    p.add_argument("--param", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--method", default="GET", choices=["GET", "POST"])
    p.add_argument("--data", help="corpo bruto do POST; o valor do parâmetro é substituído")
    p.add_argument("--header", action="append", default=[], help="cabeçalho, repetível")
    p.add_argument("--form", action="store_true", help="passa --forms ao sqlmap (ignora --param)")
    p.add_argument("--time-based", action="store_true", help="aceita atraso de resposta como sinal")
    p.add_argument("--baseline-reps", type=int, default=3)
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--force", action="store_true")
    return p.parse_args(argv)


def strip_param(url, param):
    """Remove o parâmetro da query e devolve (url_limpa, valor_original_ou_None)."""
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    original = qs.get(param, [None])[0]
    qs.pop(param, None)
    return urlunparse(parsed._replace(query=urlencode(qs, doseq=True))), original


def render_body(template, param, value):
    pattern = re.compile(rf"({re.escape(param)}=)[^&]*")
    if pattern.search(template):
        return pattern.sub(lambda m: m.group(1) + quote_plus(value), template)
    sep = "" if not template or template.endswith("&") else "&"
    return f"{template}{sep}{urlencode({param: value})}"


def probe(
    base_url, method, param, value, body_template, headers, timeout
) -> dict[str, Any]:
    """Uma requisição com o parâmetro forçado a `value`.
    Em POST o parâmetro vai só no body; em GET, só na query."""
    cmd = [
        "curl", "-sS", "-k", "-o", "-",
        "-w", "\n%{http_code} %{time_total}",
        "--max-time", str(timeout),
    ]
    for header in headers:
        cmd += ["-H", header]
    if method == "POST":
        if body_template is not None:
            body = render_body(body_template, param, value)
        else:
            body = urlencode({param: value})
        cmd += ["-X", "POST", "--data-binary", body]
        url = base_url
    else:
        sep = "&" if urlparse(base_url).query else "?"
        url = f"{base_url}{sep}{urlencode({param: value})}"
    cmd.append(url)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 5, check=False
        )
    except subprocess.TimeoutExpired:
        return {"status": 0, "length": 0, "body": "", "elapsed": float(timeout),
                "timeout": True}
    except OSError:
        return {"status": 0, "length": 0, "body": "", "elapsed": 0.0, "timeout": True}
    body, _, tail = proc.stdout.rpartition("\n")
    code_s, _, time_s = tail.strip().partition(" ")
    try:
        code = int(code_s)
    except ValueError:
        code = 0
    try:
        elapsed = float(time_s)
    except ValueError:
        elapsed = 0.0
    return {"status": code, "length": len(body), "body": body[:4000],
            "elapsed": elapsed, "timeout": False}


def signature(body):
    for pattern in ERROR_SIGNATURES:
        if re.search(pattern, body, re.IGNORECASE):
            return pattern
    return None


def baseline_stable(
    base_url, method, param, value, reps, body_template, headers, timeout
) -> tuple[bool, list[dict[str, Any]]]:
    samples = [
        probe(base_url, method, param, value, body_template, headers, timeout)
        for _ in range(reps)
    ]
    lengths = {s["length"] for s in samples}
    statuses = {s["status"] for s in samples}
    return len(lengths) <= 1 and len(statuses) <= 1, samples


def write_evidence(out, body, probes, param, method, target):
    (out / "evidence.json").write_text(
        json.dumps(body, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    lines = [f"# {target} param={param} method={method}"]
    lines += [
        f"- {p['payload']!r} status={p['status']} len={p['length']} "
        f"t={p['elapsed']:.2f}s sig={p['error_signature']}"
        for p in probes
    ]
    (out / "evidence.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv=None):
    args = parse_args(argv)
    if urlparse(args.target).scheme not in ("http", "https"):
        die("--target precisa ser http(s)://host")
    if args.form and args.method != "POST":
        die("--form exige --method POST")
    if args.data and args.method != "POST":
        die("--data exige --method POST")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    evidence = out / "evidence.json"
    if evidence.exists() and not args.force:
        print(f"evidência já existe, use --force: {evidence}")
        return
    if shutil.which("sqlmap") is None:
        print("ferramenta ausente no PATH: sqlmap", file=sys.stderr)
        sys.exit(EXIT_MISSING_TOOL)

    base_url, original = strip_param(args.target, args.param)
    baseline_value = original if original is not None else "1"
    body_template = args.data

    stable, base_samples = baseline_stable(
        base_url, args.method, args.param, baseline_value, args.baseline_reps,
        body_template, args.header, args.timeout,
    )
    if not stable:
        print("baseline instável; repetindo mais 3x antes de desistir", file=sys.stderr)
        stable, base_samples = baseline_stable(
            base_url, args.method, args.param, baseline_value, 3,
            body_template, args.header, args.timeout,
        )
        if not stable:
            print("baseline continua instável; abortando sem rodar sqlmap", file=sys.stderr)
            sys.exit(EXIT_BAD_ARGS)

    base = base_samples[0]
    base_shifted = base["status"] in STATUS_SHIFT
    probes = []
    for payload in PAYLOADS:
        r = probe(
            base_url, args.method, args.param, payload, body_template,
            args.header, args.timeout,
        )
        sig = signature(r["body"])
        delta = abs(r["length"] - base["length"])
        probes.append({
            "payload": payload,
            "status": r["status"],
            "length": r["length"],
            "elapsed": r["elapsed"],
            "error_signature": sig,
            "status_shift": (not base_shifted) and r["status"] in STATUS_SHIFT,
            "length_delta": delta,
            "time_signal": args.time_based and r["elapsed"] > base["elapsed"] + TIME_DELTA_MIN,
            "weak_status_signal": (not base_shifted)
            and r["status"] in STATUS_SHIFT
            and delta > LENGTH_DELTA_MIN,
        })

    strong = [p for p in probes if p["error_signature"]]
    weak = [p for p in probes if p["weak_status_signal"]]
    slow = [p for p in probes if p["time_signal"]]
    confirmed = bool(strong or weak or slow)

    body = {
        "target": args.target,
        "param": args.param,
        "method": args.method,
        "baseline": {
            "status": base["status"],
            "length": base["length"],
            "elapsed": base["elapsed"],
            "value": baseline_value,
        },
        "baseline_status_shifted": base_shifted,
        "probes": probes,
        "confirmed": confirmed,
        "confirmation": {"strong": len(strong), "weak_status": len(weak), "time": len(slow)},
        "sqlmap_ran": False,
    }

    if not confirmed:
        write_evidence(out, body, probes, args.param, args.method, args.target)
        print("sem sinal confirmado; sqlmap não rodou", file=sys.stderr)
        return

    sqlmap_dir = out / "sqlmap"
    sqlmap_dir.mkdir(exist_ok=True)
    sqlmap_cmd = [
        "sqlmap", "-u", base_url, "--batch",
        "--risk=1", "--level=1",
        "--output-dir", str(sqlmap_dir),
        "--timeout", str(args.timeout),
    ]
    if args.method == "POST":
        if body_template is not None:
            sqlmap_cmd += ["--data", render_body(body_template, args.param, baseline_value)]
        else:
            sqlmap_cmd += ["--data", urlencode({args.param: baseline_value})]
        if args.time_based:
            sqlmap_cmd += ["--technique", "BEUST"]
    if args.form:
        sqlmap_cmd += ["--forms"]
    else:
        sqlmap_cmd += ["-p", args.param]
    if args.header:
        sqlmap_cmd += ["--headers", "\n".join(args.header)]

    try:
        proc = subprocess.run(
            sqlmap_cmd, capture_output=True, text=True, timeout=args.timeout * 3, check=False
        )
        body["sqlmap_rc"] = proc.returncode
        body["sqlmap_tail"] = (proc.stdout + proc.stderr)[-1500:]
    except subprocess.TimeoutExpired:
        body["sqlmap_rc"] = "timeout"
    except OSError as exc:
        body["sqlmap_rc"] = f"exec_error: {exc}"
    body["sqlmap_ran"] = True
    write_evidence(out, body, probes, args.param, args.method, args.target)


if __name__ == "__main__":
    main()
