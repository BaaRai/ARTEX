#!/usr/bin/env python3
"""Spectranox Security OS — Rules of Engagement (ROE) document.

An authorized engagement should open with a short, plain-words statement of what
it is allowed to do and what it is NOT, written BEFORE anything runs, so the
operator can read the boundaries and the case record carries them. This module
builds that document from the engagement's real settings — the one authorized
host, the phase plan, the human checkpoint, how a finding is confirmed — so the
paper always matches what the pipeline actually enforces (it never promises more
than the gate, classifier and proof rule already guarantee).

Technique adopted (idea only, clean-room — no third-party code) from multi-agent
red-team frameworks that open an engagement with rules-of-engagement / conops
documents. Pure standard library, deterministic and offline: nothing here calls
a model, touches the network, or runs a tool.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# What the phases are allowed to do, in plain words the operator reads.
_CLASS_WORDS = {
    "passive": "passive reading only (fetch pages, read headers, fingerprint)",
    "active": "non-destructive discovery (find hidden paths, service versions, known issues)",
    "exploit": "actions that could change state or trigger a weakness",
}


@dataclass
class RulesOfEngagement:
    """The boundaries of one authorized engagement, ready to show and to store."""

    target_url: str
    host: str
    scope_hosts: list[str]
    goal: str
    phases: list[tuple[str, int]]
    checkpoint: str
    verification: str
    allowed_by_phase: dict[str, list[str]] = field(default_factory=dict)
    out_of_scope: list[str] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=list)
    data_handling: list[str] = field(default_factory=list)
    authorization_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "host": self.host,
            "scope_hosts": list(self.scope_hosts),
            "goal": self.goal,
            "phases": [[name, int(steps)] for name, steps in self.phases],
            "checkpoint": self.checkpoint,
            "verification": self.verification,
            "allowed_by_phase": {k: list(v) for k, v in self.allowed_by_phase.items()},
            "out_of_scope": list(self.out_of_scope),
            "stop_conditions": list(self.stop_conditions),
            "data_handling": list(self.data_handling),
            "authorization_note": self.authorization_note,
        }


# Fixed boundaries that reflect what the engage pipeline already enforces. These
# are promises the gate/classifier/proof-rule actually keep, said in plain words.
def _default_out_of_scope(host: str) -> list[str]:
    return [
        f"Any host other than {host}. Every other address is off-limits; an action aimed off-target is refused.",
        "Exploiting a weakness before a human approves it. The recon and enumeration phases never exploit anything.",
        "Denial-of-service, flooding, or anything meant to take the target down or degrade it.",
        "Destroying, changing or deleting the target's data. Proof is read, not wreckage.",
        "Taking more of another person's data than the one value needed to prove a finding.",
        "Social engineering, phishing, or touching people rather than the system.",
    ]


def _default_stop_conditions() -> list[str]:
    return [
        "The operator says stop, or denies a finding at the checkpoint (the rest are left unverified).",
        "No operator is reachable to approve verification — nothing is verified; exploits never fire unattended.",
        "The goal is reached, or there is nothing safe left to try.",
    ]


def _default_data_handling() -> list[str]:
    return [
        "Findings and evidence stay in this engagement's own record on this computer.",
        "A confirmed finding keeps only the proof it needs; nothing else of the target's data is kept.",
    ]


def build(
    target_url: str,
    host: str,
    *,
    scope_hosts: list[str] | set[str] | None = None,
    phases: list[tuple[str, int]] | None = None,
    checkpoint: str = "",
    verification: str = "",
    allowed_by_phase: dict[str, Any] | None = None,
    report_only: bool = False,
    goal: str = "",
) -> RulesOfEngagement:
    """Build the rules of engagement from the engagement's real settings."""
    scope = sorted({h for h in (scope_hosts or [host]) if h}) or [host]
    allowed = {k: sorted(v) for k, v in (allowed_by_phase or {}).items()}
    goal_text = (goal or "").strip() or (
        "Map the target and propose candidate findings only (no verification)."
        if report_only else
        "Find and, after approval, prove real weaknesses in the target, up to authorized full compromise."
    )
    return RulesOfEngagement(
        target_url=target_url,
        host=host,
        scope_hosts=scope,
        goal=goal_text,
        phases=list(phases or []),
        checkpoint=checkpoint or "set when the engagement starts",
        verification=verification or "a finding is confirmed only by fresh proof",
        allowed_by_phase=allowed,
        out_of_scope=_default_out_of_scope(host),
        stop_conditions=_default_stop_conditions(),
        data_handling=_default_data_handling(),
        authorization_note=(
            "This engagement is authorized: the operator has written permission to test this target. "
            "If that is not true, stop now."
        ),
    )


def _phase_line(name: str, steps: int, allowed: dict[str, list[str]]) -> str:
    # The phase name shown ("enumeration") may be longer than its allowed-classes
    # key ("enum"); match the full name, then by first-word prefix either way.
    first = name.split()[0].lower() if name.split() else name.lower()
    classes = allowed.get(name) or allowed.get(first)
    if not classes:
        for key, value in allowed.items():
            if first.startswith(key) or key.startswith(first):
                classes = value
                break
    if classes:
        words = "; ".join(_CLASS_WORDS.get(c, c) for c in classes)
        return f"  - {name} (up to {steps} steps): {words}."
    return f"  - {name} (up to {steps} steps)."


def render(roe: RulesOfEngagement) -> str:
    """The operator-facing document, in plain everyday words."""
    lines: list[str] = []
    lines.append("RULES OF ENGAGEMENT")
    lines.append(roe.authorization_note)
    lines.append("")
    lines.append(f"Target      : {roe.target_url}")
    only = roe.scope_hosts[0] if len(roe.scope_hosts) == 1 else ", ".join(roe.scope_hosts)
    lines.append(f"In scope    : {only} — and nothing else.")
    lines.append(f"Goal        : {roe.goal}")
    if roe.phases:
        lines.append("Plan        :")
        for name, steps in roe.phases:
            lines.append(_phase_line(name, steps, roe.allowed_by_phase))
    lines.append(f"Checkpoint  : {roe.checkpoint}")
    lines.append(f"Confirming  : {roe.verification}")
    lines.append("Out of scope:")
    for item in roe.out_of_scope:
        lines.append(f"  - {item}")
    lines.append("Stops when  :")
    for item in roe.stop_conditions:
        lines.append(f"  - {item}")
    lines.append("Your data   :")
    for item in roe.data_handling:
        lines.append(f"  - {item}")
    return "\n".join(lines)
