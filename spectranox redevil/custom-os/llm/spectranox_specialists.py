#!/usr/bin/env python3
"""Spectranox Security OS — engagement specialists (focused per-role context).

A single general prompt asks the model to be good at everything at once. A
red-team engagement goes better when each step runs with the focused context of
the specialist that step needs — a recon specialist, a surface-mapping
specialist, an API specialist, an authentication specialist, a findings analyst.
This module is that routing layer: given the current phase and a few signals read
from the evidence so far, it returns a short guidance block to ADD to the phase's
own system prompt, so the model works with the right specialist's mindset while
the one engagement loop stays in charge.

It only ADDS focus; it never relaxes a phase's rule. Every block restates the
non-destructive boundary of its phase, so a specialist can only ever make the
engagement more careful, never less. The safety classifier, the human checkpoint
and the proof rule are unchanged and remain the real authority.

Technique adopted (idea only, clean-room — no third-party code) from multi-agent
red-team frameworks that split an orchestrator from specialist agents each with
their own context. Pure standard library, deterministic and offline.
"""
from __future__ import annotations

import re

# Focused guidance per specialist. NONE of these contains the phrase the pipeline
# uses to recognize the candidate/analyst phase, so adding a specialist to a recon
# or enumeration prompt can never make it look like the analyst phase.
_RECON = (
    "\n\n[RECON SPECIALIST] Your focus now is a quiet first look. Prefer, in order: the landing page and its "
    "headers, robots.txt and sitemap.xml, the technology fingerprint, then TLS and DNS. Note every link, form, "
    "comment and referenced path you see for later — but do not touch them yet. Stay passive: read, do not poke."
)
_ENUM = (
    "\n\n[SURFACE SPECIALIST] Your focus now is mapping what exists, without setting anything off. Widen coverage "
    "rather than digging one spot: directories and files, then services and versions, then known-issue checks. "
    "Record each path and its status. Still do not log in, submit a form, or send a payload — only discover."
)
_API = (
    "\n\n[API SPECIALIST] The evidence shows an API (an OpenAPI/Swagger document or JSON endpoints). Read the "
    "document for every declared path, method and parameter, and note which ones expect an object id or a role. "
    "Map them; do not call a state-changing method or send a crafted body in this phase."
)
_AUTH = (
    "\n\n[AUTH SPECIALIST] The evidence shows a login, token or session surface. Map how authentication works — the "
    "login endpoint, what a session cookie or token looks like, and which areas sit behind it. Note it for later; "
    "do not attempt to log in, guess credentials, or reuse a session in this phase."
)
_CONTENT = (
    "\n\n[CONTENT SPECIALIST] The evidence hints at exposed content (backups, configs, dotfiles, source, listings). "
    "Map which of these paths exist and what kind of file each is. Read only what a normal visitor could; do not "
    "harvest secrets beyond noting that the exposure exists."
)
_ANALYST = (
    "\n\n[FINDINGS ANALYST] Work only from the evidence given. For each weakness you suspect, name the single safe "
    "proof-of-concept that would confirm it and the exact distinctive string that would prove it. Suspect, do not "
    "conclude: nothing here is confirmed until a human approves the proof and it actually appears."
)

_BY_SIGNAL = {"api": _API, "auth": _AUTH, "content": _CONTENT}

# Cheap, deterministic signal detection from the gathered evidence text.
_SIGNAL_PATTERNS = {
    "api": re.compile(r'"openapi"|"swagger"|/openapi|/swagger|application/json|/api/|\bgraphql\b', re.IGNORECASE),
    "auth": re.compile(r"\blogin\b|\bsign[\s-]?in\b|\bauthorization:|set-cookie:|\btoken\b|\bsession\b|\boauth\b|\bjwt\b", re.IGNORECASE),
    "content": re.compile(r"\.bak\b|\.old\b|\.swp\b|/\.git|/\.env\b|\bbackup\b|\bindex of /|directory listing|\.config\b|\.sql\b", re.IGNORECASE),
}


def signals(evidence_text: str) -> set[str]:
    """Which specialist surfaces the evidence so far points at (api/auth/content)."""
    text = evidence_text or ""
    return {name for name, pat in _SIGNAL_PATTERNS.items() if pat.search(text)}


def guidance(phase: str, signals_seen: set[str] | None = None) -> str:
    """The specialist block to append for a phase. Empty string for an unknown phase."""
    ph = (phase or "").strip().lower()
    seen = signals_seen or set()
    if ph == "recon":
        return _RECON
    if ph in ("enum", "enumeration"):
        extra = "".join(_BY_SIGNAL[s] for s in ("api", "auth", "content") if s in seen)
        return _ENUM + extra
    if ph in ("candidates", "candidate", "analyst"):
        return _ANALYST
    return ""


def compose(base_system: str, phase: str, signals_seen: set[str] | None = None) -> str:
    """The phase's own system prompt with the right specialist focus appended.

    The base prompt is returned unchanged for an unknown phase, and the specialist
    text is only ever ADDED, so the phase's existing rules and markers are kept."""
    return (base_system or "") + guidance(phase, signals_seen)
