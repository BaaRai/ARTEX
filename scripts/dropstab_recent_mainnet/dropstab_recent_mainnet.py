#!/usr/bin/env python3
"""Scrape DropsTab for recently funded projects that recently launched (mainnet/token live)
and list their smart-contract addresses.

Data sources (DropsTab internal API, no auth):
  POST /fundraisingRounds?page=&size=&sort=announceDate&order=DESC  -> funding rounds
  GET  /currencies/{currencyId}                                    -> coin detail + contracts

DropsTab's `createdAtTime` on a coin equals its `tradingStartTime` (verified against
/markets/coin), i.e. the day the token/network went live. It is the only launch-date
signal the API exposes, so it is used as the mainnet-launch proxy.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

API = "https://dropstab.com/_gateway/api/portfolio/api"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
)
DAY_MS = 86_400_000
PAGE_SIZE = 100
MAX_PAGES = 60          # hard ceiling: at most 6000 rounds walked
WORKERS = 10
RETRIES = 3
RETRY_BACKOFF_S = 1.5


def _request(url: str, body: dict | None = None) -> dict | list:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
        headers["Origin"] = "https://dropstab.com"
    last_exc: Exception | None = None
    for attempt in range(RETRIES):
        try:
            req = urllib.request.Request(url, data=data, headers=headers,
                                         method="POST" if data is not None else "GET")
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_exc = exc
            time.sleep(RETRY_BACKOFF_S * (attempt + 1))
    raise RuntimeError(f"request failed: {url}: {last_exc}")


def fetch_recent_rounds(now_ms: int, funding_days: int) -> list[dict]:
    cutoff = now_ms - funding_days * DAY_MS
    rounds: list[dict] = []
    for page in range(MAX_PAGES):
        url = (f"{API}/fundraisingRounds?page={page}&size={PAGE_SIZE}"
               f"&sort=announceDate&order=DESC")
        payload = _request(url, {})
        content = payload.get("content") or []
        if not content:
            break
        rounds.extend(r for r in content if (r.get("announceDate") or 0) >= cutoff)
        if min((r.get("announceDate") or 0) for r in content) < cutoff:
            break
    return rounds


def aggregate_rounds(rounds: list[dict]) -> dict[str, dict]:
    projects: dict[str, dict] = {}
    for r in rounds:
        slug = r.get("slug")
        if not slug:
            continue
        p = projects.setdefault(slug, {
            "name": r.get("name", ""),
            "slug": slug,
            "symbol": r.get("symbol", ""),
            "currency_id": r.get("currencyId"),
            "funding_date_ms": 0,
            "funds_raised_usd": 0,
            "stages": set(),
            "lead_investors": set(),
            "rounds_count": 0,
        })
        p["currency_id"] = p["currency_id"] or r.get("currencyId")
        p["funding_date_ms"] = max(p["funding_date_ms"], r.get("announceDate") or 0)
        p["funds_raised_usd"] += r.get("fundsRaised") or 0
        if r.get("stage"):
            p["stages"].add(r["stage"])
        for inv in (r.get("leadInvestors") or r.get("investors") or []):
            if inv.get("name"):
                p["lead_investors"].add(inv["name"])
        p["rounds_count"] += 1
    for p in projects.values():
        p["stages"] = sorted(p["stages"])
        p["lead_investors"] = sorted(p["lead_investors"])
    return projects


def fetch_coin(project: dict) -> tuple[str, dict | None, str | None]:
    slug = project["slug"]
    try:
        cid = project.get("currency_id")
        if cid:
            detail = _request(f"{API}/currencies/{cid}")
        else:
            detail = _request(f"{API}/markets/coin?slug={slug}")  # heavy fallback
        return slug, detail, None
    except Exception as exc:  # keep scraping the rest; failures are counted, not hidden
        return slug, None, str(exc)


def normalize_contracts(raw: list[dict] | None) -> list[dict]:
    out = []
    for c in raw or []:
        address = c.get("contract")
        if not address:
            continue
        out.append({
            "chain": c.get("networkSymbol") or c.get("networkName") or "",
            "network": c.get("networkName") or "",
            "chain_id": c.get("chainId"),
            "address": address,
            "explorer": c.get("explorerUrl") or "",
        })
    return out


def launch_ms_of(detail: dict) -> int | None:
    # createdAtTime == tradingStartTime on DropsTab's coin payloads.
    ms = detail.get("createdAtTime") or detail.get("tradingStartTime")
    return ms if ms else None


def is_candidate(detail: dict, contracts: list[dict], now_ms: int,
                 mainnet_days: int) -> bool:
    launch_ms = launch_ms_of(detail)
    if not contracts or not launch_ms:
        return False
    return (now_ms - mainnet_days * DAY_MS) <= launch_ms <= now_ms + DAY_MS


def build_rows(projects: dict[str, dict], details: dict[str, dict | None],
               now_ms: int, mainnet_days: int) -> list[dict]:
    rows = []
    for slug, p in projects.items():
        detail = details.get(slug)
        if not detail:
            continue
        contracts = normalize_contracts(detail.get("contracts"))
        if not is_candidate(detail, contracts, now_ms, mainnet_days):
            continue
        rows.append({
            "name": p["name"],
            "symbol": p["symbol"] or detail.get("symbol", ""),
            "slug": slug,
            "funding_date_ms": p["funding_date_ms"],
            "funds_raised_usd": p["funds_raised_usd"],
            "stages": p["stages"],
            "lead_investors": p["lead_investors"],
            "rounds_count": p["rounds_count"],
            "launch_date_ms": launch_ms_of(detail),
            "contracts": contracts,
        })
    rows.sort(key=lambda r: (-(r["launch_date_ms"] or 0), r["name"].lower()))
    return rows


def fmt_date(ms: int | None) -> str:
    if not ms:
        return ""
    return dt.datetime.fromtimestamp(ms / 1000, dt.UTC).strftime("%Y-%m-%d")


def fmt_usd(v: float) -> str:
    if not v:
        return "--"
    if v >= 1e9:
        return f"${v / 1e9:.2f}B"
    if v >= 1e6:
        return f"${v / 1e6:.2f}M"
    if v >= 1e3:
        return f"${v / 1e3:.1f}K"
    return f"${v:.0f}"


def to_json_rows(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        item = dict(r)
        item["funding_date"] = fmt_date(r["funding_date_ms"])
        item["launch_date"] = fmt_date(r["launch_date_ms"])
        out.append(item)
    return out


def write_outputs(rows: list[dict], json_path: str, csv_path: str) -> None:
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(to_json_rows(rows), f, ensure_ascii=False, indent=2)
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["project", "symbol", "funding_date", "stages", "funds_raised_usd",
                    "lead_investors", "launch_date", "chain", "chain_id",
                    "contract_address", "explorer"])
        for r in rows:
            for c in r["contracts"]:
                w.writerow([
                    r["name"], r["symbol"], fmt_date(r["funding_date_ms"]),
                    "; ".join(r["stages"]), r["funds_raised_usd"],
                    "; ".join(r["lead_investors"]), fmt_date(r["launch_date_ms"]),
                    c["chain"], c["chain_id"], c["address"], c["explorer"],
                ])


def print_markdown(rows: list[dict], funding_days: int, mainnet_days: int) -> None:
    print(f"# DropsTab: funded in last {funding_days}d, live on mainnet in last {mainnet_days}d\n")
    if not rows:
        print("(no matches)")
        return
    print("| Project | Funded | Raised | Round | Leads | Live since | Chain: Contract |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        contracts = "<br>".join(f"{c['chain']}: `{c['address']}`" for c in r["contracts"])
        leads = ", ".join(r["lead_investors"][:4]) or "--"
        stages = ", ".join(r["stages"])
        print("| {name} ({sym}) | {fd} | {raised} | {stage} | {leads} | {ld} | {ctr} |".format(
            name=r["name"], sym=r["symbol"], fd=fmt_date(r["funding_date_ms"]),
            raised=fmt_usd(r["funds_raised_usd"]), stage=stages, leads=leads,
            ld=fmt_date(r["launch_date_ms"]), ctr=contracts))
    print()


def selftest() -> None:
    now = 1_800_000_000_000
    projects = aggregate_rounds([
        {"slug": "a", "name": "A", "symbol": "A", "currencyId": 1,
         "announceDate": now - 10 * DAY_MS, "fundsRaised": 5_000_000, "stage": "Seed",
         "leadInvestors": [{"name": "VC1"}]},
        {"slug": "a", "name": "A", "currencyId": 1,
         "announceDate": now - 5 * DAY_MS, "fundsRaised": 1_000_000, "stage": "Series A"},
        {"slug": "b", "name": "B", "currencyId": 2,
         "announceDate": now - 3 * DAY_MS, "fundsRaised": 2_000_000, "stage": "Seed"},
    ])
    assert set(projects) == {"a", "b"}
    assert projects["a"]["funds_raised_usd"] == 6_000_000
    assert projects["a"]["rounds_count"] == 2
    assert projects["a"]["stages"] == ["Seed", "Series A"]
    assert projects["a"]["lead_investors"] == ["VC1"]

    ctr = normalize_contracts([
        {"contract": "0xabc", "networkSymbol": "BASE", "chainId": 8453,
         "explorerUrl": "https://basescan.org/token/0xabc"},
        {"networkSymbol": "EMPTY"},  # dropped
    ])
    assert len(ctr) == 1 and ctr[0]["address"] == "0xabc"

    details = {
        "a": {"createdAtTime": now - 2 * DAY_MS, "contracts": [{"contract": "0xabc"}]},
        "b": {"createdAtTime": now - 200 * DAY_MS, "contracts": [{"contract": "0xdef"}]},
    }
    rows = build_rows(projects, details, now, mainnet_days=30)
    assert [r["slug"] for r in rows] == ["a"], "old launch or missing contract must be excluded"
    wide = build_rows(projects, details, now, mainnet_days=365)
    assert {r["slug"] for r in wide} == {"a", "b"}
    print("selftest ok")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--funding-days", type=int, default=180,
                    help="how recent the funding round must be (default 180)")
    ap.add_argument("--mainnet-days", type=int, default=180,
                    help="how recent the mainnet/token launch must be (default 180)")
    ap.add_argument("--json", default="dropstab_recent_mainnet.json")
    ap.add_argument("--csv", default="dropstab_recent_mainnet.csv")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()
        return 0

    now_ms = int(time.time() * 1000)
    print(f"Fetching funding rounds (last {args.funding_days}d)...", file=sys.stderr)
    rounds = fetch_recent_rounds(now_ms, args.funding_days)
    projects = aggregate_rounds(rounds)
    print(f"  {len(rounds)} rounds -> {len(projects)} unique projects", file=sys.stderr)

    print(f"Fetching coin details ({len(projects)} projects)...", file=sys.stderr)
    details: dict[str, dict | None] = {}
    failed: list[str] = []
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = [ex.submit(fetch_coin, {"slug": s, "currency_id": p["currency_id"]})
                for s, p in projects.items()]
        for f in as_completed(futs):
            slug, detail, err = f.result()
            if err:
                failed.append(slug)
            details[slug] = detail

    rows = build_rows(projects, details, now_ms, args.mainnet_days)
    write_outputs(rows, args.json, args.csv)
    print_markdown(rows, args.funding_days, args.mainnet_days)
    print(f"wrote {args.json} and {args.csv}", file=sys.stderr)
    if failed:
        print(f"WARNING: {len(failed)} detail fetches failed: {', '.join(sorted(failed))}",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
