#!/usr/bin/env python3
"""Regenerates the bridge-layer UML diagrams in docs/diagrams/ (stdlib only).

    python docs/diagrams/gen_bridge_diagrams.py

Diagrams (kept deliberately small; the details are in the docs):
  bridge-deployment.svg      what runs on the host, in Docker, and on the internet
  claude-bridge-classes.svg  the main classes on the Go and Node sides
  claude-bridge-sequence.svg one tool call: first call, then the continuation
  claude-bridge-states.svg   subscription hold and task wait

Edit the layout here, not the SVGs. The script fails if two boxes overlap or a
line of text is wider than its box, so a change that breaks the layout shows up.
"""
from __future__ import annotations

import sys
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent
MONO = "Consolas, 'SFMono-Regular', 'Liberation Mono', Menlo, monospace"
SANS = "'Segoe UI', system-ui, -apple-system, 'Helvetica Neue', Arial, sans-serif"
CW = 7.0  # width of one 12.5px monospace character (Consolas ~6.9)
LH = 18  # line height of compartment text

INK = "#2b2b2b"
LINE = "#4a4a4a"
C_AGENT = "#dbe7fb"
C_SIDECAR = "#d9f0de"
C_SERVER = "#fdefc7"
C_HOST = "#f9dcd8"
C_EXT = "#ececec"
C_NOTE = "#fffbe6"

STYLE = f"""<style>
  .m {{ font-family: {MONO}; font-size: 12.5px; fill: {INK}; }}
  .ms {{ font-family: {MONO}; font-size: 12px; fill: {INK}; }}
  .s {{ font-family: {SANS}; font-size: 12px; fill: {INK}; }}
  .ss {{ font-family: {SANS}; font-size: 10.5px; fill: #555; }}
  .h {{ font-family: {SANS}; font-size: 14.5px; font-weight: 600; fill: {INK}; }}
  .st {{ font-family: {SANS}; font-size: 11.5px; font-style: italic; fill: #444; }}
  .title {{ font-family: {SANS}; font-size: 19px; font-weight: 600; fill: {INK}; }}
  .sub {{ font-family: {SANS}; font-size: 13px; fill: #666; }}
  .lbl {{ font-family: {MONO}; font-size: 12px; fill: #1d3b6e; paint-order: stroke; stroke: #fff; stroke-width: 3px; stroke-linejoin: round; }}
  .frm {{ font-family: {SANS}; font-size: 13px; font-weight: 600; fill: #333; }}
  .it {{ font-style: italic; }}
</style>"""

DEFS = f"""<defs>
  <marker id="open" viewBox="0 0 12 12" refX="11" refY="6" markerWidth="12" markerHeight="12" orient="auto" markerUnits="userSpaceOnUse">
    <path d="M1,1 L11,6 L1,11" fill="none" stroke="{LINE}" stroke-width="1.3"/></marker>
  <marker id="fill" viewBox="0 0 12 12" refX="11" refY="6" markerWidth="11" markerHeight="11" orient="auto" markerUnits="userSpaceOnUse">
    <path d="M1,1 L11,6 L1,11 z" fill="{LINE}"/></marker>
  <marker id="tri" viewBox="0 0 16 16" refX="15" refY="8" markerWidth="16" markerHeight="16" orient="auto" markerUnits="userSpaceOnUse">
    <path d="M1,1 L15,8 L1,15 z" fill="#fff" stroke="{LINE}" stroke-width="1.2"/></marker>
  <marker id="dia" viewBox="0 0 18 10" refX="1" refY="5" markerWidth="18" markerHeight="10" orient="auto" markerUnits="userSpaceOnUse">
    <path d="M1,5 L9,1 L17,5 L9,9 z" fill="{LINE}"/></marker>
  <marker id="odia" viewBox="0 0 18 10" refX="1" refY="5" markerWidth="18" markerHeight="10" orient="auto" markerUnits="userSpaceOnUse">
    <path d="M1,5 L9,1 L17,5 L9,9 z" fill="#fff" stroke="{LINE}" stroke-width="1.1"/></marker>
</defs>"""


class Svg:
    def __init__(self, name: str, w: int, h: int, title: str, sub: str):
        self.name, self.w, self.h = name, w, h
        self.parts: list[str] = []
        self.boxes: list[tuple[str, float, float, float, float]] = []
        self.errors: list[str] = []
        self.title = title
        self.t(20, 32, title, "title")
        self.t(20, 53, sub, "sub")

    # -- primitives -------------------------------------------------------
    def add(self, s: str) -> None:
        self.parts.append(s)

    def t(self, x, y, s, cls="m", anchor="start") -> None:
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" class="{cls}" text-anchor="{anchor}">{escape(s)}</text>')

    def fits(self, what: str, s: str, width: float, cw: float = CW) -> None:
        if len(s) * cw > width:
            self.errors.append(f"{self.name}: text too wide for {what} ({len(s) * cw:.0f} > {width:.0f}): {s!r}")

    def box(self, key, x, y, w, h, track=True) -> dict:
        if track:
            for k, bx, by, bw, bh in self.boxes:
                if x < bx + bw and bx < x + w and y < by + bh and by < y + h:
                    self.errors.append(f"{self.name}: {key} overlaps {k}")
            self.boxes.append((key, x, y, w, h))
        return {"x": x, "y": y, "w": w, "h": h, "r": x + w, "b": y + h, "cx": x + w / 2, "cy": y + h / 2}

    def rect(self, x, y, w, h, fill="#fff", rx=0, dash=False, sw=1.2) -> None:
        d = ' stroke-dasharray="5 4"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{LINE}" stroke-width="{sw}"{d}/>')

    def edge(self, pts, dashed=False, start=None, end="open", label=None, lpos=None, anchor="start") -> None:
        d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        attrs = ' stroke-dasharray="6 4"' if dashed else ""
        if start:
            attrs += f' marker-start="url(#{start})"'
        if end:
            attrs += f' marker-end="url(#{end})"'
        self.add(f'<path d="{d}" fill="none" stroke="{LINE}" stroke-width="1.2"{attrs}/>')
        if label:
            lines = label if isinstance(label, list) else [label]
            lx, ly = lpos
            for i, s in enumerate(lines):
                self.t(lx, ly + i * 12, s, "lbl", anchor)

    def frame(self, x, y, w, h, label, fill="none") -> None:
        """UML package / region frame with a name tab."""
        tw = len(label) * 7.6 + 18
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="#8a8a8a" stroke-width="1.1"/>')
        self.add(f'<path d="M{x},{y + 20} L{x + tw},{y + 20} L{x + tw + 8},{y + 12} L{x + tw + 8},{y} L{x},{y} z" fill="#f3f3f3" stroke="#8a8a8a" stroke-width="1.1"/>')
        self.t(x + 7, y + 15, label, "frm")

    def note(self, key, x, y, w, lines, cls="ms") -> dict:
        h = len(lines) * 16 + 12
        b = self.box(key, x, y, w, h)
        self.add(f'<path d="M{x},{y} L{x + w - 10},{y} L{x + w},{y + 10} L{x + w},{y + h} L{x},{y + h} z" fill="{C_NOTE}" stroke="{LINE}" stroke-width="1"/>')
        self.add(f'<path d="M{x + w - 10},{y} L{x + w - 10},{y + 10} L{x + w},{y + 10}" fill="none" stroke="{LINE}" stroke-width="1"/>')
        for i, s in enumerate(lines):
            self.fits(key, s, w - 14, 6.8)
            self.t(x + 7, y + 19 + i * 16, s, cls)
        return b

    # -- UML shapes -------------------------------------------------------
    def cls(self, key, x, y, w, name, stereo=None, attrs=(), ops=(), fill=C_AGENT, abstract=False) -> dict:
        hh = 28 + (15 if stereo else 0)
        ah = len(attrs) * LH + 8
        oh = len(ops) * LH + 8
        h = hh + ah + oh
        b = self.box(key, x, y, w, h)
        self.rect(x, y, w, h)
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{hh}" fill="{fill}" stroke="{LINE}" stroke-width="1.2"/>')
        if stereo:
            self.t(x + w / 2, y + 15, f"«{stereo}»", "st", "middle")
        self.t(x + w / 2, y + hh - 9, name, "h it" if abstract else "h", "middle")
        self.fits(key, name, w - 10, 8.6)
        self.add(f'<line x1="{x}" y1="{y + hh + ah}" x2="{x + w}" y2="{y + hh + ah}" stroke="{LINE}" stroke-width="1"/>')
        for i, s in enumerate(attrs):
            self.fits(key, s, w - 12)
            self.t(x + 8, y + hh + 4 + 13 + i * LH, s)
        for i, s in enumerate(ops):
            self.fits(key, s, w - 12)
            self.t(x + 8, y + hh + ah + 4 + 13 + i * LH, s)
        return b

    def state(self, key, x, y, w, name, lines=(), fill="#fff") -> dict:
        h = 32 + (len(lines) * 17 + 8 if lines else 0)
        b = self.box(key, x, y, w, h)
        self.rect(x, y, w, h, fill, rx=12)
        self.t(x + w / 2, y + 21, name, "h", "middle")
        if lines:
            self.add(f'<line x1="{x}" y1="{y + 30}" x2="{x + w}" y2="{y + 30}" stroke="{LINE}" stroke-width="0.9"/>')
            for i, s in enumerate(lines):
                self.fits(key, s, w - 14, 6.8)
                self.t(x + 8, y + 48 + i * 17, s, "ms")
        return b

    def rbox(self, key, x, y, w, h, name, lines=(), fill="#fff") -> dict:
        b = self.box(key, x, y, w, h)
        self.rect(x, y, w, h, fill, rx=8)
        self.t(x + w / 2, y + 26, name, "h", "middle")
        self.fits(key, name, w - 16, 8.6)
        for i, ln in enumerate(lines):
            self.fits(key, ln, w - 16, 6.8)
            self.t(x + w / 2, y + 50 + i * 17, ln, "ms", "middle")
        return b

    def write(self) -> None:
        body = "\n".join(self.parts)
        svg = (f'<?xml version="1.0" encoding="UTF-8"?>\n'
               f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}">\n'
               f'<title>{escape(self.title)}</title>\n{STYLE}\n{DEFS}\n'
               f'<rect width="100%" height="100%" fill="#ffffff"/>\n{body}\n</svg>\n')
        (OUT / self.name).write_text(svg, encoding="utf-8")


# =========================================================================
# 1. Deployment: what runs in Docker, what runs on the host
# =========================================================================
C_DOCK = "#e3edf0"


def deployment() -> Svg:
    s = Svg("bridge-deployment.svg", 1180, 730,
            "Bridge layer: what runs where",
            "Left: the Docker host (outside the containers). Right: the containers. Top: internet services.")
    s.frame(20, 75, 1140, 115, "Internet")
    s.frame(20, 210, 340, 500, "Docker host")
    s.frame(380, 210, 780, 500, "Docker")
    s.frame(400, 245, 300, 445, "container: artex")

    anth = s.rbox("anth", 440, 105, 240, 64, "Anthropic API", ["Claude subscription"], fill=C_EXT)
    tg = s.rbox("tg", 740, 105, 240, 64, "test targets", ["approved task scope"], fill=C_EXT)

    login = s.rbox("login", 40, 250, 260, 90, "Claude login", ["claude setup-token", "-> profile token field"], fill=C_HOST)
    web = s.rbox("web", 40, 590, 260, 90, "browser", ["ARTEX console", "LLM profiles · dashboard"], fill=C_HOST)

    cli = s.rbox("cli", 420, 280, 260, 70, "Claude Code CLI", ["one per conversation"], fill=C_SIDECAR)
    side = s.rbox("side", 420, 380, 260, 70, "claude-bridge sidecar", ["Node + Claude Agent SDK"], fill=C_SIDECAR)
    panel = s.rbox("panel", 420, 470, 260, 160, "ARTEX panel (Go)", [
        "planner · workers", "main agent · chat", "tools · approvals", "quota wait · usage"], fill=C_AGENT)

    eg = s.rbox("eg", 740, 280, 240, 70, "egress proxy", ["one per task · scope check"], fill=C_DOCK)
    wk = s.rbox("wk", 740, 380, 240, 70, "artex-worker", ["one per task · sandbox"], fill=C_DOCK)
    rn = s.rbox("rn", 740, 480, 240, 70, "artex-runner", ["starts the task containers"], fill=C_DOCK)
    pg = s.rbox("pg", 740, 600, 240, 64, "postgres", ["tasks, profiles, waits"], fill=C_DOCK)

    # model path, inside the artex container
    s.edge([(550, panel["y"]), (550, side["b"])])
    s.edge([(550, side["y"]), (550, cli["b"])])
    s.edge([(560, cli["y"]), (560, anth["b"])], label="HTTPS", lpos=(568, 230))
    # task commands
    s.edge([(panel["r"], 515), (rn["x"], 515)])
    s.edge([(rn["cx"], rn["y"]), (wk["cx"], wk["b"])])
    s.edge([(panel["r"], 492), (712, 492), (712, 415), (wk["x"], 415)], label="Bash", lpos=(716, 470))
    s.edge([(wk["cx"], wk["y"]), (eg["cx"], eg["b"])])
    s.edge([(eg["cx"], eg["y"]), (tg["cx"], tg["b"])])
    s.edge([(panel["r"], 618), (pg["x"], 618)])
    # what the host provides
    s.edge([(login["r"], 315), (cli["x"], 315)], label="token", lpos=(306, 309))
    s.edge([(web["r"], 615), (panel["x"], 615)], label="HTTPS", lpos=(306, 609))
    return s


# =========================================================================
# 2. Class diagram: the core classes only
# =========================================================================
def classes() -> Svg:
    s = Svg("claude-bridge-classes.svg", 1120, 660,
            "claude-oauth bridge: main classes",
            "Left: Go (agent/claude_bridge*.go). Right: the Node sidecar (sidecar/claude-bridge/src).")
    s.frame(20, 70, 700, 570, "Go · package agent")
    s.frame(740, 70, 360, 570, "Node sidecar")

    iface = s.cls("llm", 50, 110, 280, "llm.Provider", "interface",
                  ops=["Stream(ctx, req)"], fill="#fff")
    prov = s.cls("prov", 50, 250, 280, "claudeBridgeProvider",
                 attrs=["sessions  (one per conversation)"], ops=["Stream(ctx, req)"])
    sess = s.cls("sess", 50, 450, 280, "bridgeSession",
                 attrs=["synced   (history already sent)", "pending  (tool calls waiting)"])
    host = s.cls("host", 410, 250, 280, "bridgeHost",
                 attrs=["proc   (the Node process)", "quota  (subscription hold)"],
                 ops=["ensure()  (start if needed)"])
    quota = s.cls("quota", 410, 450, 280, "bridgeQuota",
                  attrs=["hold  (until the window resets)"], ops=["check() · observe(rate_limit)"])
    bridge = s.cls("bridge", 770, 250, 300, "Bridge",
                   attrs=["sessions"], ops=["handle(command)"], fill=C_SIDECAR)
    ts = s.cls("ts", 770, 450, 300, "Session",
               attrs=["one SDK query() = one CLI", "parked tool calls"],
               ops=["start() · continueTurn()"], fill=C_SIDECAR)

    s.edge([(iface["cx"], prov["y"]), (iface["cx"], iface["b"])], dashed=True, end="tri",
           label="implements", lpos=(iface["cx"] + 10, (prov["y"] + iface["b"]) / 2 + 4))
    s.edge([(prov["cx"], prov["b"]), (prov["cx"], sess["y"])], start="dia",
           label="1 → many", lpos=(prov["cx"] + 12, (prov["b"] + sess["y"]) / 2 + 4))
    s.edge([(prov["r"], prov["cy"]), (host["x"], prov["cy"])], label="uses", lpos=(prov["r"] + 22, prov["cy"] - 8))
    s.edge([(host["cx"], host["b"]), (host["cx"], quota["y"])], start="dia",
           label="1 → 1", lpos=(host["cx"] + 12, (host["b"] + quota["y"]) / 2 + 4))
    s.edge([(host["r"], host["cy"]), (bridge["x"], host["cy"])], dashed=True,
           label="stdio", lpos=(host["r"] + 22, host["cy"] - 8))
    s.edge([(bridge["cx"], bridge["b"]), (bridge["cx"], ts["y"])], start="dia",
           label="1 → many", lpos=(bridge["cx"] + 12, (bridge["b"] + ts["y"]) / 2 + 4))
    s.note("n", 410, 572, 290, ["Over the limit: every call fails", "with ClaudeQuotaError and the", "task waits (see the state diagram)."])
    return s


# =========================================================================
# 3. Sequence: one tool call
# =========================================================================
def sequence() -> Svg:
    s = Svg("claude-bridge-sequence.svg", 1120, 700,
            "claude-oauth bridge: one tool call",
            "ARTEX resends the whole history every time; the bridge forwards only what is new.")
    lanes = [("agent", "Agent", C_AGENT), ("prov", "Provider (Go)", C_AGENT),
             ("side", "Sidecar (Node)", C_SIDECAR), ("cli", "Claude Code CLI", C_SIDECAR),
             ("api", "Anthropic API", C_EXT)]
    xs = {}
    top, bottom = 72, 680
    for i, (k, name, fill) in enumerate(lanes):
        x = 120 + i * 220
        xs[k] = x
        s.rect(x - 85, top, 170, 38, fill, rx=4)
        s.t(x, top + 24, name, "h", "middle")
        s.add(f'<line x1="{x}" y1="{top + 38}" x2="{x}" y2="{bottom}" stroke="#9a9a9a" stroke-width="1" stroke-dasharray="4 4"/>')

    def msg(y, a, b, label, ret=False):
        x1, x2 = xs[a], xs[b]
        s.edge([(x1, y), (x2, y)], dashed=ret, end="open" if ret else "fill")
        s.t((x1 + x2) / 2, y - 7, label, "lbl", "middle")

    def phase(y, label):
        s.add(f'<line x1="20" y1="{y}" x2="1100" y2="{y}" stroke="#bbb" stroke-width="1"/>')
        s.t(24, y + 17, label, "frm")

    phase(128, "1st call: new conversation")
    msg(170, "agent", "prov", "Stream(full history)")
    msg(205, "prov", "side", "open (history as text)")
    msg(240, "side", "cli", "query()")
    msg(275, "cli", "api", "request")
    msg(310, "api", "cli", "tool_use", ret=True)
    msg(345, "cli", "side", "call tool (parked)")
    msg(380, "side", "prov", "turn_done", ret=True)
    msg(415, "prov", "agent", "reply: run this tool", ret=True)
    s.edge([(xs["agent"], 438), (xs["agent"] + 34, 438), (xs["agent"] + 34, 456), (xs["agent"] + 4, 456)], end="fill")
    s.t(xs["agent"] + 42, 452, "run tool in sandbox", "lbl")

    phase(478, "2nd call: same conversation")
    msg(520, "agent", "prov", "Stream(history + result)")
    msg(555, "prov", "side", "continue (only the result)")
    msg(590, "side", "cli", "tool returns result", ret=True)
    msg(625, "cli", "api", "request (cache hit)")
    msg(660, "prov", "agent", "final reply", ret=True)
    return s


# =========================================================================
# 4. State machines: subscription hold and task wait
# =========================================================================
def states() -> Svg:
    s = Svg("claude-bridge-states.svg", 1000, 500,
            "claude-oauth bridge: hitting the subscription limit",
            "No switch to another LLM profile: the work stops cleanly and resumes after the reset.")
    s.frame(20, 70, 960, 190, "Claude subscription (shared by the whole ARTEX process)")
    s.frame(20, 280, 960, 200, "Each task")

    free = s.state("free", 90, 135, 180, "Free", ["calls go through"], fill=C_AGENT)
    held = s.state("held", 700, 135, 220, "Held", ["every call fails at once", "running turn finishes"], fill=C_AGENT)
    s.edge([(free["r"], 152), (held["x"], 152)], label="limit used up · near limit · extra usage",
           lpos=((free["r"] + held["x"]) / 2, 144), anchor="middle")
    s.edge([(held["x"], 192), (free["r"], 192)], label="reset time passed · manual resume",
           lpos=((free["r"] + held["x"]) / 2, 210), anchor="middle")

    run = s.state("run", 90, 340, 180, "Running", ["planner and workers", "keep working"], fill=C_SERVER)
    wait = s.state("wait", 700, 340, 220, "Waiting", ["work paused, progress kept", "timeout clock stopped", "survives a restart"], fill=C_SERVER)
    s.edge([(run["r"], 360), (wait["x"], 360)], label="model call refused",
           lpos=((run["r"] + wait["x"]) / 2, 352), anchor="middle")
    s.edge([(wait["x"], 410), (run["r"], 410)], label="reset time passed · Save and resume",
           lpos=((run["r"] + wait["x"]) / 2, 428), anchor="middle")
    return s


def main() -> int:
    errors: list[str] = []
    for build in (deployment, classes, sequence, states):
        svg = build()
        errors += svg.errors
        svg.write()
        print(f"wrote {OUT / svg.name}")
    for e in errors:
        print("LAYOUT:", e, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
