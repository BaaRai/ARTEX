"""A hard spending cap for the paid cloud AI providers (Claude, OpenAI).

The device talks to a paid cloud model only through the provider layer
(`spectranox_ai_providers.chat` / `iter_chat`). This module is the single
money meter those two functions consult:

  * before a paid call  -> `check(backend)` refuses it if the cap is reached,
  * after a paid call    -> `record(backend, usage)` adds the real cost.

The local routes (the built-in Ollama model, a self-hosted server) cost no
money per request, so they are never metered.

The ledger lives at $SPECTRANOX_BUDGET_VAR/budget.json (default
/var/lib/spectranox/budget), mode 0600, owned by root.  It holds the running
total so the cap survives reboots and separate command runs.  The limit is
$100 unless the machine's own config sets another value.

Nothing in here prints a provider name, a key, a path or an exception to the
user; the caller turns a BudgetExceeded into one plain sentence.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------------------------
# Where the running total is kept
# --------------------------------------------------------------------------------------------

VAR_DIR = Path(os.environ.get("SPECTRANOX_BUDGET_VAR", "/var/lib/spectranox/budget"))
LEDGER_PATH = VAR_DIR / "budget.json"

#: The cap, in US dollars, when the ledger does not carry its own.
DEFAULT_LIMIT_USD = 100.0

_LOCK = threading.Lock()


class BudgetExceeded(Exception):
    """Raised by `check` when the paid cloud spend has reached the cap."""

    def __init__(self, spent: float, limit: float):
        self.spent = spent
        self.limit = limit
        super().__init__(f"budget reached ({spent:.2f}/{limit:.2f})")


# --------------------------------------------------------------------------------------------
# Price list  (US dollars per one million tokens: input, output)
# --------------------------------------------------------------------------------------------
#
# Matched by the longest model-id prefix.  An unknown cloud model falls back to
# the most expensive entry on purpose, so the cap can only ever stop spending
# early, never let it run past the limit because a price was missing.

_PRICES: dict[str, tuple[float, float]] = {
    # Anthropic (Claude)
    "claude-opus":   (15.0, 75.0),
    "claude-sonnet": (3.0, 15.0),
    "claude-haiku":  (0.80, 4.0),
    "claude-3-opus": (15.0, 75.0),
    "claude-3-5-sonnet": (3.0, 15.0),
    "claude-3-5-haiku":  (0.80, 4.0),
    "claude-3-haiku":    (0.25, 1.25),
    # OpenAI
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o":      (2.50, 10.0),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1-nano": (0.10, 0.40),
    "gpt-4.1":     (2.0, 8.0),
    "o4-mini":     (1.10, 4.40),
    "o3-mini":     (1.10, 4.40),
    "o3":          (2.0, 8.0),
}

#: Used when the model id matches nothing above (deliberately dear).
_FALLBACK_PRICE = (15.0, 75.0)


def price_for(model: str) -> tuple[float, float]:
    """(input, output) dollars per million tokens for this model id."""
    name = (model or "").strip().lower()
    best: tuple[int, tuple[float, float]] | None = None
    for prefix, price in _PRICES.items():
        if name.startswith(prefix) and (best is None or len(prefix) > best[0]):
            best = (len(prefix), price)
    return best[1] if best else _FALLBACK_PRICE


def cost_of(model: str, prompt_tokens: Any, completion_tokens: Any) -> float:
    """Dollar cost of one call.  Missing counts are treated as zero."""
    pin, pout = price_for(model)
    p = prompt_tokens if isinstance(prompt_tokens, int) and prompt_tokens > 0 else 0
    c = completion_tokens if isinstance(completion_tokens, int) and completion_tokens > 0 else 0
    return (p / 1_000_000.0) * pin + (c / 1_000_000.0) * pout


# --------------------------------------------------------------------------------------------
# Is this request billed by a cloud provider?
# --------------------------------------------------------------------------------------------

#: Routes whose provider charges per token.
_PAID_ROUTES = frozenset({"anthropic", "openai"})


def is_metered(backend: Any) -> bool:
    """True when this backend reaches a paid cloud model (so it must be metered).

    A local model (Ollama, a self-hosted server) is free per request and is
    never metered.  An explicit backend flag `metered` overrides the guess, so
    a rented cloud endpoint can opt in.
    """
    if not isinstance(backend, dict):
        return False
    if "metered" in backend:
        return bool(backend.get("metered"))
    if backend.get("local"):
        return False
    route = str(backend.get("route") or "")
    provider = str(backend.get("provider") or "")
    return route in _PAID_ROUTES or provider in _PAID_ROUTES


# --------------------------------------------------------------------------------------------
# The ledger
# --------------------------------------------------------------------------------------------

_DEFAULT_SYSTEM_DIR = Path("/var/lib/spectranox/budget")


def _target_paths() -> tuple[Path, Path]:
    """(dir, ledger_path): system path when root/overridden/writable, else ~/.config/spectranox."""
    if LEDGER_PATH != _DEFAULT_SYSTEM_DIR / "budget.json":
        return VAR_DIR, LEDGER_PATH
    if (hasattr(os, "geteuid") and os.geteuid() == 0) or os.access(
            VAR_DIR if VAR_DIR.exists() else VAR_DIR.parent, os.W_OK):
        return VAR_DIR, LEDGER_PATH
    udir = Path.home() / ".config" / "spectranox"
    return udir, udir / "budget.json"


def _read() -> dict:
    _, lpath = _target_paths()
    for cand in ((lpath,) if lpath == LEDGER_PATH else (lpath, LEDGER_PATH)):
        try:
            text = cand.read_text(encoding="utf-8")
            data = json.loads(text)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            continue
    return {}


def _limit_from(data: dict) -> float:
    env = os.environ.get("SPECTRANOX_BUDGET_LIMIT")
    if env:
        try:
            v = float(env)
            if v > 0:
                return v
        except ValueError:
            pass
    v = data.get("limit_usd")
    if isinstance(v, (int, float)) and v > 0:
        return float(v)
    return DEFAULT_LIMIT_USD


def _spent_from(data: dict) -> float:
    v = data.get("spent_usd")
    return float(v) if isinstance(v, (int, float)) and v > 0 else 0.0


def _write(data: dict) -> None:
    """Replace the ledger atomically, mode 0600; a write that fails is swallowed."""
    vdir, lpath = _target_paths()
    try:
        vdir.mkdir(parents=True, exist_ok=True)
        tmp = lpath.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, lpath)
    except OSError:
        pass


# --------------------------------------------------------------------------------------------
# Public API, used by the provider layer and the Settings/terminal status line
# --------------------------------------------------------------------------------------------

def status() -> dict:
    """{'limit_usd', 'spent_usd', 'remaining_usd', 'calls'} for display."""
    with _LOCK:
        data = _read()
        limit = _limit_from(data)
        spent = _spent_from(data)
    return {
        "limit_usd": round(limit, 2),
        "spent_usd": round(spent, 4),
        "remaining_usd": round(max(0.0, limit - spent), 4),
        "calls": int(data.get("calls") or 0),
    }


def check(backend: Any) -> None:
    """Refuse the call when the paid cloud spend has reached the cap.

    A no-op for a free local backend.  Raises `BudgetExceeded` otherwise.
    """
    if os.environ.get("SPECTRANOX_BUDGET_DISABLED"):
        return
    if not is_metered(backend):
        return
    with _LOCK:
        data = _read()
        limit = _limit_from(data)
        spent = _spent_from(data)
    if spent >= limit:
        raise BudgetExceeded(spent, limit)


def record(backend: Any, usage: Any, model: str | None = None) -> float:
    """Add one paid call's cost to the ledger; returns the dollars added.

    `usage` is the provider's {'prompt_tokens', 'completion_tokens'} dict.  A
    free local backend, a disabled meter, or a call with no token counts adds
    nothing.
    """
    if os.environ.get("SPECTRANOX_BUDGET_DISABLED"):
        return 0.0
    if not is_metered(backend):
        return 0.0
    use = usage if isinstance(usage, dict) else {}
    mdl = model or (backend.get("model") if isinstance(backend, dict) else "") or ""
    cost = cost_of(mdl, use.get("prompt_tokens"), use.get("completion_tokens"))
    if cost <= 0:
        return 0.0
    with _LOCK:
        data = _read()
        limit = _limit_from(data)
        data["limit_usd"] = limit
        data["spent_usd"] = round(_spent_from(data) + cost, 6)
        data["calls"] = int(data.get("calls") or 0) + 1
        _write(data)
    return cost


def set_limit(limit_usd: float) -> None:
    """Set the cap, in dollars (the owner's choice; default $100)."""
    with _LOCK:
        data = _read()
        data["limit_usd"] = float(limit_usd)
        _write(data)


def reset(limit_usd: float | None = None) -> None:
    """Zero the running total (new billing window); optionally set a new cap."""
    with _LOCK:
        data = _read()
        data["spent_usd"] = 0.0
        data["calls"] = 0
        if limit_usd is not None:
            data["limit_usd"] = float(limit_usd)
        _write(data)
