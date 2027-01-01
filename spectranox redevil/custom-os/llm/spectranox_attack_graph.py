#!/usr/bin/env python3
"""Spectranox Security OS — attack-chain graph.

Instead of a flat list of findings, keep the engagement as a small typed graph:
nodes are the things that matter (the target, endpoints seen, each finding, and
any access actually proven), and edges are the step that links one to the next.
It separates what is only SUSPECTED from what is CONFIRMED by proof, so the
picture never overstates the result — a suspected finding is a lead on the
frontier, a confirmed one is a real link in the chain. The operator reads the
chain at the end, and it is stored with the engagement.

Technique adopted (idea only, clean-room — no third-party code) from multi-agent
red-team frameworks that keep the attack chain as a graph (theirs uses Neo4j;
this is a plain in-memory graph, no database). Pure standard library,
deterministic and offline: nothing here calls a model, the network or a tool.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Node kinds, most-foundational first (used only for stable ordering in the render).
_KIND_ORDER = {"target": 0, "endpoint": 1, "finding": 2, "access": 3, "flag": 4}

# A confirmed finding's weakness class tells us what kind of access it proves.
_ACCESS_WORDS = {
    "idor": "read another user's data",
    "sqli": "extracted data from the database",
    "auth bypass": "reached an area without valid credentials",
    "auth": "reached an area without valid credentials",
    "xss": "ran script in another user's page",
    "ssrf": "made the server fetch an internal resource",
    "rce": "ran a command on the server",
    "lfi": "read a file off the server",
    "upload": "uploaded and ran a file",
    "exposed file": "read an exposed file",
    "ssti": "ran a template expression on the server",
}


# A finding's disposition after the checkpoint. "Open" ones are still worth
# pursuing (not yet tested or approved); the rest are settled and off the frontier.
_OPEN_STATUS = {"", "unverified", "defer", "pending"}
_STATUS_WORD = {
    "unconfirmed": "tested, not confirmed",
    "reported-only": "not verified (left by the operator)",
}


@dataclass
class Node:
    id: str
    kind: str
    label: str
    status: str = ""  # only meaningful for a finding node: its disposition


@dataclass
class Edge:
    src: str
    dst: str
    technique: str
    status: str  # "observed" | "suspected" | "confirmed"


@dataclass
class AttackGraph:
    target_host: str = ""
    target_url: str = ""
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)

    # ----- building -----
    def _add_node(self, node_id: str, kind: str, label: str) -> str:
        if node_id not in self.nodes:
            self.nodes[node_id] = Node(node_id, kind, label)
        return node_id

    def _add_edge(self, src: str, dst: str, technique: str, status: str) -> None:
        for e in self.edges:
            if e.src == src and e.dst == dst and e.technique == technique:
                # keep the strongest status seen (confirmed > suspected > observed)
                rank = {"observed": 0, "suspected": 1, "confirmed": 2}
                if rank.get(status, 0) > rank.get(e.status, 0):
                    e.status = status
                return
        self.edges.append(Edge(src, dst, technique, status))

    def set_target(self, host: str, url: str = "") -> str:
        self.target_host = host
        self.target_url = url or self.target_host
        return self._add_node("target", "target", host or url or "target")

    def add_endpoint(self, path: str, methods: str = "", status: str = "") -> str:
        path = path or "/"
        label = (f"{methods} " if methods else "") + path + (f" [{status}]" if status else "")
        nid = "ep:" + path
        self._add_node(nid, "endpoint", label.strip())
        self._add_edge("target", nid, "found", "observed")
        return nid

    def add_finding(self, finding: dict[str, Any]) -> str:
        fid = str(finding.get("id") or ("F" + str(len(self.nodes) + 1)))
        weakness = str(finding.get("weakness") or finding.get("title") or "finding")
        severity = str(finding.get("severity") or "")
        status = str(finding.get("status") or "")
        confirmed = status == "confirmed"
        label = f"[{fid}] {weakness}" + (f" ({severity})" if severity else "")
        nid = "find:" + fid
        self._add_node(nid, "finding", label)
        self.nodes[nid].status = status
        # anchor the finding to the endpoint its proof-of-concept aims at, if any
        anchor = self._endpoint_for(finding)
        self._add_edge(anchor, nid, str(weakness), "confirmed" if confirmed else "suspected")
        if confirmed:
            access = _ACCESS_WORDS.get(weakness.strip().lower(), "proven access")
            aid = "acc:" + fid
            self._add_node(aid, "access", access)
            self._add_edge(nid, aid, "proven", "confirmed")
            if finding.get("expected_flag") or "flag" in str(finding.get("note") or "").lower():
                flid = "flag:" + fid
                self._add_node(flid, "flag", "flag captured")
                self._add_edge(aid, flid, "captured", "confirmed")
        return nid

    def _endpoint_for(self, finding: dict[str, Any]) -> str:
        """The endpoint a finding points at (from its verify PoC), or the target."""
        verify = finding.get("verify")
        blob = ""
        if isinstance(verify, dict):
            blob = str(verify.get("command") or verify.get("url") or "")
        elif isinstance(verify, str):
            blob = verify
        m = re.search(r"https?://[^/\s\"']+(/[^\s\"'`<>|]*)?", blob)
        if m and m.group(1):
            path = re.sub(r"/\d+(?=/|$)", "/{id}", m.group(1).split("?")[0])
            return self.add_endpoint(path)
        return "target"

    # ----- reading -----
    def _confirmed_descendants(self, start_id: str) -> list[str]:
        """Labels reachable from a node by confirmed edges, nearest first (the proven
        chain, e.g. finding -> access -> flag)."""
        out: list[str] = []
        queue = [start_id]
        seen = {start_id}
        while queue:
            cur = queue.pop(0)
            for e in self.edges:
                if e.src == cur and e.status == "confirmed" and e.dst in self.nodes and e.dst not in seen:
                    seen.add(e.dst)
                    out.append(self.nodes[e.dst].label)
                    queue.append(e.dst)
        return out

    def frontier(self) -> list[str]:
        """The still-open leads worth chasing next, in plain words. A finding the
        operator denied, or one already tested without proof, is settled — not a lead."""
        out: list[str] = []
        for e in self.edges:
            if e.status != "suspected" or e.dst not in self.nodes:
                continue
            node = self.nodes[e.dst]
            if node.kind == "finding" and node.status not in _OPEN_STATUS:
                continue  # denied / tested-and-failed: no longer a lead
            out.append(node.label)
        return out

    def confirmed_chain(self) -> list[str]:
        out: list[str] = []
        for e in self.edges:
            if e.status == "confirmed" and e.dst in self.nodes and self.nodes[e.dst].kind in ("finding", "access", "flag"):
                out.append(self.nodes[e.dst].label)
        return out

    def render(self) -> str:
        """A compact, plain-words picture of the chain so far."""
        lines = ["[ATTACK CHAIN]"]
        if self.target_host:
            lines.append(f"Target: {self.target_host}" + (f" ({self.target_url})" if self.target_url and self.target_url != self.target_host else ""))
        findings = [n for n in self.nodes.values() if n.kind == "finding"]
        if not findings:
            lines.append("  (no findings yet)")
        for fn in sorted(findings, key=lambda n: n.id):
            confirmed = any(e.src == fn.id and e.status == "confirmed" for e in self.edges)
            anchor = next((self.nodes[e.src].label for e in self.edges if e.dst == fn.id and self.nodes.get(e.src)), "")
            mark = "CONFIRMED" if confirmed else _STATUS_WORD.get(fn.status, "suspected")
            at = f" — at {anchor}" if anchor and anchor != self.target_host else ""
            lines.append(f"  - {fn.label}: {mark}{at}")
            for label in self._confirmed_descendants(fn.id):  # the proven chain: access, then flag
                lines.append(f"      -> {label}")
        front = self.frontier()
        if front:
            lines.append("Frontier (unconfirmed leads to pursue next):")
            for item in front:
                lines.append(f"  - {item}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_host": self.target_host,
            "target_url": self.target_url,
            "nodes": [{"id": n.id, "kind": n.kind, "label": n.label} for n in self.nodes.values()],
            "edges": [{"src": e.src, "dst": e.dst, "technique": e.technique, "status": e.status} for e in self.edges],
            "frontier": self.frontier(),
        }


# discovery-scanner / endpoint hints in the gathered evidence
_EP_RE = re.compile(r"(/[A-Za-z0-9._~\-/{}]+)\s*[\[(]\s*Status:\s*(\d{3})", re.IGNORECASE)


def from_engagement(target_host: str, target_url: str, evidence_text: str,
                    findings: list[dict[str, Any]] | None) -> AttackGraph:
    """Build the graph from the target, the endpoints seen in the evidence, and the findings."""
    g = AttackGraph()
    g.set_target(target_host, target_url)
    seen = 0
    for path, status in _EP_RE.findall(evidence_text or ""):
        if status != "404" and seen < 30:
            g.add_endpoint(re.sub(r"/\d+(?=/|$)", "/{id}", path), "", status)
            seen += 1
    for finding in (findings or []):
        if isinstance(finding, dict):
            g.add_finding(finding)
    return g
