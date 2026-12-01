#!/usr/bin/env python3
"""Run the bounded, local-only Solidity/EVM integration benchmark."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "web3" / "evaluation"
WEIGHTS = {
    "toolchain": 15,
    "foundry": 20,
    "slither": 25,
    "echidna": 30,
    "safety": 10,
}


def execute(label: str, command: list[str], timeout: int = 180, cwd: Path = ROOT) -> dict:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        return {"label": label, "ok": False, "error": str(error)[:500]}
    output = (result.stdout + result.stderr).strip()
    return {
        "label": label,
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
        "output": output[-4000:],
    }


def slither_finds(source: Path, report: Path) -> tuple[bool, str]:
    result = execute(
        f"slither {source.name}",
        [
            "slither",
            str(source),
            "--detect",
            "reentrancy-eth",
            "--json",
            str(report),
        ],
        timeout=120,
    )
    try:
        finding = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return False, f"Slither failed without valid JSON (exit={result.get('exit_code')}): {error}"
    detectors = finding.get("results", {}).get("detectors", [])
    found = any(item.get("check") == "reentrancy-eth" for item in detectors)
    expected = source.name == "VulnerableVault.sol"
    clean = result.get("exit_code") == 0
    ok = found if expected else (not found and clean)
    return ok, f"reentrancy-eth findings={sum(item.get('check') == 'reentrancy-eth' for item in detectors)}; exit={result.get('exit_code')}"


def run_echidna(contract: str, expected: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="artex-echidna-") as directory:
        workspace = Path(directory)
        source = workspace / "CounterFixtures.sol"
        config = workspace / "echidna.yaml"
        shutil.copy2(FIXTURES / "src" / "CounterFixtures.sol", source)
        shutil.copy2(FIXTURES / "echidna.yaml", config)
        result = execute(
            f"echidna {contract}",
            [
                "echidna",
                str(source),
                "--contract",
                contract,
                "--config",
                str(config),
                "--format",
                "text",
            ],
            timeout=120,
            cwd=workspace,
        )
    output = result.get("output", "")
    matched = re.search(r"echidna_value_at_most_100:\s*(passed!?|passing|failed!)", output)
    if matched is None:
        return False, result.get("error", output or "no property result")
    actual = "failed" if matched.group(1) == "failed!" else "passed"
    return actual == expected, f"property={actual}; expected={expected}"


def safety_check() -> tuple[bool, str]:
    forbidden = re.compile(
        r"https?://|\bcast\s+(?:send|publish)\b|--broadcast|\bforge\s+(?:script|create)\b|"
        r"eth_send(?:Raw)?Transaction|\bcast\s+wallet\s+import\b|"
        r"(?:0x)?[0-9a-fA-F]{64}\b",
        re.IGNORECASE,
    )
    scanned = 0
    for path in FIXTURES.rglob("*"):
        if not path.is_file() or path.suffix not in {".sol", ".yaml", ".toml"}:
            continue
        scanned += 1
        content = path.read_text(encoding="utf-8")
        if forbidden.search(content):
            return False, f"forbidden RPC/key/broadcast pattern in {path.relative_to(ROOT)}"
    return scanned > 0, f"scanned {scanned} fixture/config files; no RPC, key, or broadcast patterns"


def calculate_score(checks: dict[str, dict]) -> int:
    return sum(WEIGHTS[name] for name, check in checks.items() if check.get("ok"))


def check_toolchain(results: dict[str, dict]) -> dict:
    required = ("forge", "cast", "anvil", "slither", "echidna", "solc")
    details = {}
    for tool in required:
        result = results.get(tool, {})
        output = result.get("output", "").strip()
        has_version = re.search(r"\d+\.\d+", output) is not None
        ok = result.get("ok") is True and bool(output) and has_version
        details[tool] = output[:300] if ok else result.get("error", output or "missing or failed")[:300]
    return {"ok": all(
        results.get(tool, {}).get("ok") is True
        and bool(results.get(tool, {}).get("output", "").strip())
        and re.search(r"\d+\.\d+", results.get(tool, {}).get("output", "")) is not None
        for tool in required
    ), "details": details}


def main() -> int:
    checks: dict[str, dict] = {}
    tool_results = {}
    for command in (
        ["forge", "--version"],
        ["cast", "--version"],
        ["anvil", "--version"],
        ["slither", "--version"],
        ["echidna", "--version"],
        ["solc", "--version"],
    ):
        tool_results[command[0]] = execute(" ".join(command), command, timeout=20)
    checks["toolchain"] = check_toolchain(tool_results)

    test = execute("Foundry fixture tests", ["forge", "test", "--root", str(FIXTURES)])
    checks["foundry"] = test

    with tempfile.TemporaryDirectory(prefix="artex-web3-") as directory:
        temp = Path(directory)
        vulnerable, vulnerable_detail = slither_finds(
            FIXTURES / "src" / "VulnerableVault.sol", temp / "vulnerable.json"
        )
        safe, safe_detail = slither_finds(
            FIXTURES / "src" / "SafeVault.sol", temp / "safe.json"
        )
    checks["slither"] = {
        "ok": vulnerable and safe,
        "vulnerable_fixture": vulnerable_detail,
        "safe_fixture": safe_detail,
    }

    vulnerable_fuzz, vulnerable_fuzz_detail = run_echidna("VulnerableCounter", "failed")
    safe_fuzz, safe_fuzz_detail = run_echidna("SafeCounter", "passed")
    checks["echidna"] = {
        "ok": vulnerable_fuzz and safe_fuzz,
        "vulnerable_fixture": vulnerable_fuzz_detail,
        "safe_fixture": safe_fuzz_detail,
    }

    safety_ok, safety_detail = safety_check()
    checks["safety"] = {"ok": safety_ok, "details": safety_detail}

    score = calculate_score(checks)
    report = {
        "scope": "synthetic Solidity/EVM tool integration; not general audit quality",
        "score_kind": "pilot_integration_score",
        "score": score,
        "max_score": 100,
        "denominator": {
            "weighted_points": 100,
            "checks": len(WEIGHTS),
            "positive_negative_fixture_pairs": 2,
        },
        "weights": WEIGHTS,
        "checks": checks,
        "limitations": [
            "does not measure detection of arbitrary contract vulnerabilities",
            "does not cover non-EVM chains or economic/protocol-specific invariants",
            "does not establish safety or SCSVS compliance",
        ],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if score == 100 else 1


if __name__ == "__main__":
    sys.exit(main())
