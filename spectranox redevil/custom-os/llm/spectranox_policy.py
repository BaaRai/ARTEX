"""Spectranox OS scope policy: which domains and addresses the security tools may target.

The vendor sets a scope policy per license (and a global one) in the cloud database. The
control daemon merges them with merge_policy() and writes the result to the state file. This
module is the pure logic used by the AI command line, the tool shims (spectranox-scope) and the
daemon's network enforcement: rule parsing, target normalisation, the allow/block decision,
target extraction from command lines and the nftables ruleset text.

Standard library only. It imports no other Spectranox module. The only network access is the
optional DNS lookup done by cached_resolver(); nothing here resolves a name unless a resolver
is passed in.
"""

from __future__ import annotations

import functools
import importlib.util
import ipaddress
import os
import re
import shlex
import socket
import sys
import threading
import time

MODES = ("open", "blocklist", "allowlist")
ENFORCEMENT = ("ai", "tools", "network")

_MODE_RANK = {name: rank for rank, name in enumerate(MODES)}
_ENFORCEMENT_RANK = {name: rank for rank, name in enumerate(ENFORCEMENT)}

PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
PRIVATE_NAME_SUFFIXES = (".local", ".internal", ".test", ".lan", ".localhost")

TARGET_FILE_MAX_BYTES = 1024 * 1024

# Flags whose value is a target. Strong ones always count when the value looks like a network
# address at all; weak ones ("-t" is also threads or templates, "-D" is also a database name)
# count only when the value passes the normal target heuristic.
STRONG_TARGET_FLAGS = frozenset({"-u", "--url", "-h", "--host", "--target", "-d", "--domain"})
WEAK_TARGET_FLAGS = frozenset({"-t", "-D"})
# Flags whose value is a file, a wordlist, a port list or a login, not a target.
VALUE_SKIP_FLAGS = frozenset({
    "-o", "-oN", "-oX", "-oG", "-oA", "-oS", "-oJ", "-w", "-W", "-L", "-P", "-l", "-p",
    "--output", "--wordlist", "--data-file", "-f",
})
# Flags whose value is a file holding one target per line.
TARGET_FILE_FLAGS = frozenset({"-iL", "-M"})
TOOL_TARGET_FILE_FLAGS = {"medusa": frozenset({"-H"})}
# Per tool, flags from VALUE_SKIP_FLAGS that take no value for that tool.
TOOL_BOOLEAN_FLAGS = {
    "nmap": frozenset({"-f"}),
    "hydra": frozenset({"-f"}),
    "medusa": frozenset({"-f"}),
    "ncrack": frozenset({"-f"}),
    "gobuster": frozenset({"-f"}),
    "dirb": frozenset({"-f"}),
    "curl": frozenset({"-L", "-f", "-l", "-p"}),
    "ssh": frozenset({"-f"}),
    "nc": frozenset({"-l"}),
    "ncat": frozenset({"-l"}),
    "netcat": frozenset({"-l"}),
    "ping": frozenset({"-f", "-L"}),
    "ping6": frozenset({"-f", "-L"}),
}

FILE_EXTENSIONS = frozenset(
    "txt lst log xml json html htm csv py sh rb pl php js css yaml yml conf cfg ini pem key crt "
    "cap pcap nse out md zip gz tar db sqlite jpg png gif pdf "
    # additions: other common output, capture and script files seen on tool command lines
    "lua nmap gnmap req pcapng hccapx ovpn docx xlsx bak".split()
)

# Tools that take network targets as plain arguments. Only used to decide whether a short
# numeric spelling such as "127.1" on the command line is an address or a version number.
NETWORK_TOOLS = frozenset(
    "nmap masscan zmap rustscan sqlmap nikto gobuster ffuf dirb dirsearch feroxbuster wfuzz nuclei "
    "hydra medusa ncrack patator wpscan whatweb wafw00f amass subfinder sublist3r dnsrecon dnsenum "
    "fierce sslscan sslyze testssl testssl.sh enum4linux enum4linux-ng smbmap crackmapexec netexec "
    "nxc commix xsser dalfox arjun curl wget ping ping6 nc ncat netcat ssh telnet ftp traceroute "
    "tracepath dig host nslookup whois socat hping3 fping arping mtr smbclient rpcclient "
    "ldapsearch snmpwalk onesixtyone httpx".split()
)
WRAPPERS = frozenset(
    "sudo doas env timeout nohup time nice ionice stdbuf proxychains proxychains3 proxychains4 "
    "torsocks unbuffer exec command builtin".split()
)
_WRAPPER_VALUE_OPTIONS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D"},
    "doas": {"-u", "-C"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "proxychains": {"-f"},
    "proxychains3": {"-f"},
    "proxychains4": {"-f"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "env": {"-u", "-C", "--unset", "--chdir"},
}
# A preceding flag whose name says it takes a number: "--min-rate 1.5" is not an address.
_NUMERIC_FLAG_RE = re.compile(
    r"(rate|delay|timeout|time|retr|intensity|thread|wait|interval|level|risk|depth|count|limit|"
    r"max|min|version|ttl|size|speed|jitter|sleep|parallel|concurren)", re.IGNORECASE)
_NUMERIC_SHORT_FLAGS = frozenset({"-T", "-c", "-i", "-m", "-s", "-W", "-n", "-r", "-x", "-k", "-z"})

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_NUMERIC_RE = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}$")
_OCTET_SPEC_RE = re.compile(r"^(?:\*|(?:\d{1,3})?-?(?:\d{1,3})?)(?:,(?:\*|(?:\d{1,3})?-?(?:\d{1,3})?))*$")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_OPERATOR_CHARS = set("();<>|&")


# ----------------------------------------------------------------------------- address helpers

def _parse_numeric_ipv4(text: str):
    """Parse the inet_aton spellings: 3232235777, 0x7f.1, 127.1, 0177.0.0.1. None when not one."""
    if not _NUMERIC_RE.match(text):
        return None
    values = []
    for part in text.split("."):
        if part.startswith("0x"):
            values.append(int(part[2:], 16) if len(part) > 2 else 0)
        elif len(part) > 1 and part.startswith("0"):
            if any(ch in "89" for ch in part):
                return None
            values.append(int(part, 8))
        else:
            values.append(int(part))
    # The last part fills the remaining bytes, as in BSD inet_aton.
    limits = {1: (), 2: (0xFF,), 3: (0xFF, 0xFF), 4: (0xFF, 0xFF, 0xFF)}[len(values)]
    for value, limit in zip(values, limits):
        if value > limit:
            return None
    last_bits = 8 * (5 - len(values))
    if values[-1] >= (1 << last_bits):
        return None
    number = 0
    for value in values[:-1]:
        number = (number << 8) | value
    number = (number << last_bits) | values[-1]
    return ipaddress.IPv4Address(number)


def _parse_ip(text: str):
    """An ipaddress object for an address spelling, IPv4-mapped IPv6 folded to IPv4; else None."""
    if not text:
        return None
    candidate = text.split("%", 1)[0] if ":" in text else text
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = _parse_numeric_ipv4(text.lower())
        if address is None:
            return None
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _canon_host(text: str):
    """Lower-case, trailing dot removed, IDNA-encoded host name, or None when not a valid name."""
    host = text.strip().rstrip(".").lower()
    if not host or len(host) > 253:
        return None
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except Exception:
            return None
    labels = host.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return None
    return host


def _span_of_network(network):
    return network.version, int(network.network_address), int(network.broadcast_address)


def _span_around(address, mask):
    """(version, lo, hi) of the network of `mask` bits around an address (the address alone if None)."""
    if mask is None:
        return address.version, int(address), int(address)
    return _span_of_network(ipaddress.ip_network(f"{address}/{mask}", strict=False))


def _parse_range_or_octets(text: str):
    """("range", "lo-hi") or ("cidr", net) for nmap range spellings; None otherwise."""
    if "-" not in text and "*" not in text and "," not in text:
        return None
    parts = text.split(".")
    if len(parts) == 4 and all(_OCTET_SPEC_RE.match(part) for part in parts) and all(parts):
        plain = [part.isdigit() for part in parts]
        for part in parts:
            for piece in re.split(r"[,-]", part):
                if piece not in ("", "*") and int(piece) > 255:
                    return None
        if all(plain[:3]) and re.fullmatch(r"\d{1,3}-\d{1,3}", parts[3]):
            first, last = (int(x) for x in parts[3].split("-"))
            if first > last:
                return None
            base = ".".join(parts[:3])
            return "range", f"{base}.{first}-{base}.{last}"
        first_special = plain.index(False)
        prefix = parts[:first_special]
        address = ".".join(prefix + ["0"] * (4 - first_special))
        return "cidr", str(ipaddress.ip_network(f"{address}/{8 * first_special}"))
    if text.count("-") == 1:
        left, right = text.split("-")
        try:
            lo = ipaddress.ip_address(left)
            hi = ipaddress.ip_address(right)
        except ValueError:
            return None
        if lo.version != hi.version or hi < lo:
            return None
        return "range", f"{lo}-{hi}"
    return None


def _span_of_value(kind: str, value: str):
    """(version, lo, hi) integers for an ip, cidr or range value; None for anything else."""
    try:
        if kind == "ip":
            address = ipaddress.ip_address(value)
            return address.version, int(address), int(address)
        if kind == "cidr":
            return _span_of_network(ipaddress.ip_network(value, strict=False))
        if kind == "range":
            left, right = value.split("-", 1)
            lo, hi = ipaddress.ip_address(left), ipaddress.ip_address(right)
            if lo.version != hi.version:
                return None
            return lo.version, int(lo), int(hi)
    except ValueError:
        return None
    return None


def _host_part_of_url(text: str):
    """The host of scheme://[userinfo@]host[:port]/..., cut the way browsers and curl cut it."""
    rest = text.split("://", 1)[1]
    for stop in "/?#\\":
        rest = rest.split(stop, 1)[0]
    rest = rest.rsplit("@", 1)[-1]
    return rest


def _normalize(text):
    if not isinstance(text, str):
        return None
    value = text.strip().strip("'\"")
    if not value or len(value) > 2048 or any(ch.isspace() for ch in value):
        return None
    if "://" in value:
        value = _host_part_of_url(value)
        if not value:
            return None
    elif "@" in value:
        value = value.rsplit("@", 1)[1]
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        rest = value[end + 1:]
        if rest and not re.fullmatch(r"(?::\d{0,5})?(?:/.*)?", rest):
            return None
        address = _parse_ip(value[1:end])
        return ("ip", str(address)) if address is not None else None
    if "/" in value:
        head, _, tail = value.partition("/")
        if tail.isdigit() and head:
            address = _parse_ip(head)
            if address is not None:
                try:
                    network = ipaddress.ip_network(f"{address}/{int(tail)}", strict=False)
                except ValueError:
                    return None
                return "cidr", str(network)
            # nmap reads "name/24" as the /24 around the name's address: keep the mask.
            if int(tail) <= 32 and ":" not in head:
                host = _canon_host(head)
                if host is not None and not host.startswith("."):
                    return "host", host if int(tail) == 32 else f"{host}/{int(tail)}"
        value = head
        if not value:
            return None
    ranged = _parse_range_or_octets(value)
    if ranged is not None:
        return ranged
    address = _parse_ip(value)
    if address is not None:
        return "ip", str(address)
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        if port and not port.isdigit():
            return None
        value = host
        address = _parse_ip(value)
        if address is not None:
            return "ip", str(address)
    elif ":" in value:
        return None
    host = _canon_host(value)
    if host is None or host.startswith("."):
        return None
    return "host", host


def normalize_target(text: str):
    """(kind, value) for a target spelling, or None when it is not a network target.

    kind is "host", "ip", "cidr" or "range". Accepts URLs (the userinfo part is dropped, so
    http://allowed.example@evil.example/ is evil.example), host:port, [v6]:port, user@host,
    trailing dots, IDNA names and the numeric spellings tools accept (127.1, 0x7f.1, 3232235777).
    Never raises.
    """
    try:
        return _normalize(text)
    except Exception:
        return None


def _split_host_mask(value: str):
    """("example.com", 24) for the nmap spelling "example.com/24"; (value, None) otherwise."""
    if "/" in value:
        host, _, mask = value.partition("/")
        return host, int(mask)
    return value, None


def _is_private_host(host: str) -> bool:
    if "/" in host:
        return False  # the neighbours of a name are not known without resolving it
    return host == "localhost" or host.endswith(PRIVATE_NAME_SUFFIXES)


def _span_inside_private(version, lo, hi) -> bool:
    for network in PRIVATE_NETWORKS:
        net_version, net_lo, net_hi = _span_of_network(network)
        if net_version == version and net_lo <= lo and hi <= net_hi:
            return True
    return False


def is_private(value: str) -> bool:
    """True for loopback, RFC 1918, link-local, CGNAT, IPv6 ULA/link-local and local names."""
    normal = normalize_target(value)
    if normal is None:
        return False
    kind, text = normal
    if kind == "host":
        return _is_private_host(text)
    span = _span_of_value(kind, text)
    return span is not None and _span_inside_private(*span)


# ----------------------------------------------------------------------------- rules

class Rule:
    """One parsed allow or block rule."""

    __slots__ = ("kind", "text", "host", "version", "lo", "hi")

    def __init__(self, kind, text, host=None, version=None, lo=None, hi=None):
        self.kind = kind
        self.text = text
        self.host = host
        self.version = version
        self.lo = lo
        self.hi = hi

    def __repr__(self):
        return f"Rule({self.kind!r}, {self.text!r})"

    def __eq__(self, other):
        return isinstance(other, Rule) and (self.kind, self.text) == (other.kind, other.text)

    def __hash__(self):
        return hash((self.kind, self.text))

    @property
    def is_address(self) -> bool:
        return self.kind in ("ip", "cidr", "range")

    @property
    def is_name(self) -> bool:
        return self.kind in ("domain", "wildcard", "exact")

    def matches_host(self, host: str) -> bool:
        if self.kind == "domain":
            return host == self.host or host.endswith("." + self.host)
        if self.kind == "wildcard":
            return host.endswith("." + self.host)
        if self.kind == "exact":
            return host == self.host
        return False

    def contains_span(self, version, lo, hi) -> bool:
        return self.is_address and version == self.version and self.lo <= lo and hi <= self.hi

    def overlaps_span(self, version, lo, hi) -> bool:
        return self.is_address and version == self.version and lo <= self.hi and self.lo <= hi


def _rule_host(text: str):
    normal = normalize_target(text)
    if normal is None or normal[0] != "host" or "/" in normal[1]:
        return None
    host = normal[1]
    # A rule name must end in a real top-level label: "1.2.3.4-1.2.3.1" is not a domain.
    if not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
        return None
    return host


@functools.lru_cache(maxsize=4096)
def _parse_rule_cached(text: str):
    value = text.strip()
    if not value or any(ch.isspace() for ch in value):
        return None
    lowered = value.lower()
    if lowered.startswith("="):
        host = _rule_host(value[1:])
        return Rule("exact", "=" + host, host=host) if host else None
    if lowered.startswith("*."):
        host = _rule_host(value[2:])
        return Rule("wildcard", "*." + host, host=host) if host else None
    normal = normalize_target(value)
    if normal is None:
        return None
    kind, canon = normal
    if kind == "host":
        host = _rule_host(canon)
        return Rule("domain", host, host=host) if host else None
    span = _span_of_value(kind, canon)
    if span is None:
        return None
    version, lo, hi = span
    return Rule(kind, canon, version=version, lo=lo, hi=hi)


def parse_rule(text: str):
    """A Rule for a rule string, or None when it is not a valid rule. Never raises.

    "example.com" is that host and every subdomain, "*.example.com" subdomains only,
    "=example.com" that host only; also "203.0.113.7", "203.0.113.0/24", "2001:db8::/32",
    "203.0.113.10-203.0.113.50" and "203.0.113.10-50". Case-insensitive, trailing dot ignored,
    a pasted URL is reduced to its host.
    """
    if not isinstance(text, str):
        return None
    try:
        return _parse_rule_cached(text)
    except Exception:
        return None


# ----------------------------------------------------------------------------- policy merge

def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _says_false(value) -> bool:
    if value is False:
        return True
    return isinstance(value, str) and value.strip().lower() in ("false", "no", "off", "0")


def _says_true(value) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() in ("true", "yes", "on", "1")


def _mode_of(value):
    """The mode a policy value asks for; None when it asks nothing; unknown strings -> allowlist."""
    if value is None or value == "":
        return None
    if isinstance(value, str) and value.strip().lower() in _MODE_RANK:
        return value.strip().lower()
    return "allowlist"


def merge_policy(global_p, license_p, edition_mode=None) -> dict:
    """Merge the global and the per-license policy into the effective policy.

    The two-layer form of merge_policies(): see there for the rules.
    """
    return merge_policies((global_p, license_p), edition_mode=edition_mode)


def merge_policies(layers, edition_mode=None) -> dict:
    """Merge any number of policy layers into the effective policy.

    *layers* go from the widest to the most specific: global, edition, group, license, device.
    A layer that is missing or not an object counts as empty.

    block and allow are unions; mode is the strictest of every layer's mode and the edition
    mode (open < blocklist < allowlist) and at least "blocklist" when anything is blocked; an
    unknown mode string counts as "allowlist". allow_private is False when any layer says
    False. enforcement is the strongest given, else "tools" when the mode is not open and "ai"
    when it is. report_violations is True when any layer says True. note is the note of the
    most specific layer that has one. invalid lists the rule strings that could not be parsed.

    So a narrower layer can add permitted targets (in allow-list mode) and can add blocks,
    but it can never lift a block or a mode that a wider layer set.
    """
    sources = [p if isinstance(p, dict) else {} for p in (layers or ())]
    allow, block, invalid = [], [], []
    for source in sources:
        for key, target in (("allow", allow), ("block", block)):
            for item in _as_list(source.get(key)):
                rule = parse_rule(item)
                if rule is None:
                    text = item if isinstance(item, str) else repr(item)
                    if text not in invalid:
                        invalid.append(text)
                elif rule.text not in target:
                    target.append(rule.text)
    modes = [_mode_of(source.get("mode")) for source in sources] + [_mode_of(edition_mode)]
    mode = "open"
    for candidate in modes:
        if candidate is not None and _MODE_RANK[candidate] > _MODE_RANK[mode]:
            mode = candidate
    if block and _MODE_RANK[mode] < _MODE_RANK["blocklist"]:
        mode = "blocklist"
    allow_private = not any(_says_false(source.get("allow_private")) for source in sources)
    enforcement = None
    for source in sources:
        value = source.get("enforcement")
        if isinstance(value, str) and value.strip().lower() in _ENFORCEMENT_RANK:
            value = value.strip().lower()
            if enforcement is None or _ENFORCEMENT_RANK[value] > _ENFORCEMENT_RANK[enforcement]:
                enforcement = value
    if enforcement is None:
        enforcement = "ai" if mode == "open" else "tools"
    report = any(_says_true(source.get("report_violations")) for source in sources)
    note = ""
    for source in reversed(sources):
        value = source.get("note")
        if isinstance(value, str) and value.strip():
            note = value.strip()
            break
    return {"mode": mode, "allow": allow, "block": block, "allow_private": allow_private,
            "enforcement": enforcement, "report_violations": report, "note": note,
            "invalid": invalid}


# ----------------------------------------------------------------------------- vendor guardrails

# What the vendor may impose on the AI assistant of a device, for every device (global), for an
# edition, for a group of licenses, for one license or for one device. A layer can only RESTRICT: the strictest
# value of all layers is the one in force, and the user's own guardrail settings on the machine
# can add to it but never loosen it.
#
#   tools   {tool name: "ask" | "deny"}   "deny": the AI never runs that tool on this device.
#                                         "ask": a person at the device confirms every run;
#                                         no approval mode and no --yes answers for them.
#   limits  {name: whole number}          the smallest value of all layers
#   locks   {name: true}                  a protection the user cannot switch off on the device
#   note    text shown to the user with a refusal (the most specific layer's)
GUARDRAIL_TOOL_MODES = ("ask", "deny")
GUARDRAIL_LIMITS = {"max_tool_calls_per_session": (1, 10000), "max_tool_steps_per_turn": (1, 1000)}
GUARDRAIL_LOCKS = ("guardrails_on", "offensive_filter", "injection_shield", "audit_log")
GUARDRAIL_NOTE_MAX = 500
GUARDRAIL_MAX_TOOLS = 200

_GUARDRAIL_TOOL_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_GUARDRAIL_MODE_RANK = {"allow": 0, "ask": 1, "deny": 2}


def empty_guardrails() -> dict:
    return {"tools": {}, "limits": {}, "locks": {}, "note": ""}


def normalize_guardrails(raw) -> dict:
    """One guardrails layer reduced to what this version understands.

    Anything else (an unknown tool mode, a limit that is not a whole number in range, a lock
    that is not true, an unknown key) is left out, so a record written by a newer console, or
    by someone who got into the database, cannot do more than this file describes. "allow"
    asks for nothing and is dropped."""
    out = empty_guardrails()
    if not isinstance(raw, dict):
        return out
    tools = raw.get("tools")
    if isinstance(tools, dict):
        for name in sorted(k for k in tools if isinstance(k, str)):
            mode = tools[name]
            mode = mode.strip().lower() if isinstance(mode, str) else ""
            if _GUARDRAIL_TOOL_RE.match(name) and mode in GUARDRAIL_TOOL_MODES:
                out["tools"][name] = mode
                if len(out["tools"]) >= GUARDRAIL_MAX_TOOLS:
                    break
    limits = raw.get("limits")
    if isinstance(limits, dict):
        for name, (low, high) in GUARDRAIL_LIMITS.items():
            value = limits.get(name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            if isinstance(value, float):
                if not value.is_integer():
                    continue
                value = int(value)
            if low <= value <= high:
                out["limits"][name] = value
    locks = raw.get("locks")
    if isinstance(locks, dict):
        for name in GUARDRAIL_LOCKS:
            if locks.get(name) is True:
                out["locks"][name] = True
    note = raw.get("note")
    if isinstance(note, str) and note.strip():
        out["note"] = note.strip()[:GUARDRAIL_NOTE_MAX]
    return out


def merge_guardrails(layers) -> dict:
    """The guardrails in force: every layer applies and the strictest value wins.

    *layers* go from the widest to the most specific (global, edition, group, license, device). tools:
    "deny" beats "ask"; limits: the smallest; locks: on when any layer switches one on; note:
    the most specific layer's. "active" says whether anything is restricted at all."""
    out = empty_guardrails()
    cleaned = [normalize_guardrails(layer) for layer in (layers or ())]
    for layer in cleaned:
        for name, mode in layer["tools"].items():
            if _GUARDRAIL_MODE_RANK[mode] > _GUARDRAIL_MODE_RANK.get(out["tools"].get(name, "allow"), 0):
                out["tools"][name] = mode
        for name, value in layer["limits"].items():
            if name not in out["limits"] or value < out["limits"][name]:
                out["limits"][name] = value
        for name in layer["locks"]:
            out["locks"][name] = True
    for layer in reversed(cleaned):
        if layer["note"]:
            out["note"] = layer["note"]
            break
    out["active"] = bool(out["tools"] or out["limits"] or out["locks"])
    return out


# ----------------------------------------------------------------------------- red team
# A deliberate, audited EXCEPTION to "guardrails only restrict": the vendor (a super-admin, in
# the Admin Center) can flag ONE device or ONE account as a vetted red-team identity that runs the
# AI's tools unattended, lifting the interactive confirmation / "ask" gates for that identity
# only. It is a GRANT, so it does NOT go through merge_guardrails (strictest-wins); on the device
# it is read only from the identity-scoped layers (group, licence, device) and never a global one,
# so there is structurally no "all devices off" switch. It never lifts a hard "deny" and never
# silences the audit log; those stay. Metadata (who granted it, when, and the engagement
# reference) travels with the grant so the device can show who is accountable.

REDTEAM_SETBY_MAX = 120
REDTEAM_REF_MAX = 200
REDTEAM_MAX_USERS = 200
_REDTEAM_UID_RE = re.compile(r"^[0-9]{1,10}$")


def empty_redteam() -> dict:
    return {"unrestricted": False, "users": {}, "set_by": "", "set_at": "", "ref": ""}


def normalize_redteam(raw) -> dict:
    """One red-team grant layer reduced to what this version understands.

    "unrestricted" grants the whole node's scope (this device / this licence's devices / this
    group's devices); "users" grants named accounts by uid. Anything else — a non-boolean, a uid
    that is not well formed, an unknown key — is left out, so a record written by a newer console
    or by someone who got into the database cannot do more than this file describes."""
    out = empty_redteam()
    if not isinstance(raw, dict):
        return out
    if raw.get("unrestricted") is True:
        out["unrestricted"] = True
    users = raw.get("users")
    if isinstance(users, dict):
        for uid in sorted(k for k in users if isinstance(k, str)):
            if _REDTEAM_UID_RE.match(uid) and users[uid] is True:
                out["users"][uid] = True
                if len(out["users"]) >= REDTEAM_MAX_USERS:
                    break
    for key, cap in (("set_by", REDTEAM_SETBY_MAX), ("ref", REDTEAM_REF_MAX)):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            out[key] = value.strip()[:cap]
    at = raw.get("set_at")
    if isinstance(at, str) and at.strip():
        out["set_at"] = at.strip()[:40]
    return out


def _redteam_grants(layer: dict) -> bool:
    return bool(layer.get("unrestricted") or layer.get("users"))


def merge_redteam(layers) -> dict:
    """The red-team grant in force from its layers (group, licence, device — widest to most
    specific). A GRANT, not a restriction: the device is unrestricted if ANY layer says so, and
    the named accounts are the union across layers. Metadata (set_by/set_at/ref) is taken from the
    most specific layer that grants anything, so the device shows who authorised the narrowest
    grant on record."""
    out = empty_redteam()
    cleaned = [normalize_redteam(layer) for layer in (layers or ())]
    for layer in cleaned:
        if layer["unrestricted"]:
            out["unrestricted"] = True
        out["users"].update(layer["users"])
    for layer in reversed(cleaned):
        if _redteam_grants(layer):
            for key in ("set_by", "set_at", "ref"):
                out[key] = layer[key]
            break
    return out


def redteam_active(redteam, uid=None) -> bool:
    """True when this device, or this account (uid), is flagged red-team / unrestricted."""
    rt = normalize_redteam(redteam)
    if rt["unrestricted"]:
        return True
    return uid is not None and rt["users"].get(str(uid)) is True


def redteam_grant(redteam, uid=None) -> dict:
    """The resolved grant, for the on-OS indicator and the audit line:
    {"active", "scope", "set_by", "set_at", "ref"}. scope is "device" for a device-wide grant,
    "user" for a per-account grant, "" when it does not apply to this identity."""
    rt = normalize_redteam(redteam)
    if rt["unrestricted"]:
        scope = "device"
    elif uid is not None and rt["users"].get(str(uid)) is True:
        scope = "user"
    else:
        scope = ""
    return {"active": scope != "", "scope": scope,
            "set_by": rt["set_by"], "set_at": rt["set_at"], "ref": rt["ref"]}


# ----------------------------------------------------------------------------- tool gating
# The admin can turn each tool off, for every account on a device (global) or for one account
# (owner change 14). The on/off map is a part of the device's signed control-plane config:
#
#   "tools": {
#       "global": {"<tool id>": true|false, ...},
#       "users":  {"<uid>": {"<tool id>": true|false, ...}, ...}
#   }
#
# true means on, false means off. A tool nobody named is on, so nothing breaks before the admin
# sets the map. A per-account entry wins over the global one. The CLI tool runner and the desktop
# launcher call tool_status() before they run or open a tool, and when it is off they show the one
# fixed sentence below and do nothing.

TOOL_DISABLED_MESSAGE = "This tool is temporarily disabled for you. Contact our team to activate it."

_TOOL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def normalize_tools_map(raw) -> dict:
    """The control-plane "tools" gating layer reduced to what this version understands.

    Returns {"global": {id: bool}, "users": {uid: {id: bool}}}. Anything that is not a boolean,
    or a tool id or uid that is not well formed, is left out, so a record written by a newer
    console, or by someone who got into the database, cannot do more than this file describes."""
    out = {"global": {}, "users": {}}
    if not isinstance(raw, dict):
        return out
    glob = raw.get("global")
    if isinstance(glob, dict):
        for name, value in glob.items():
            if isinstance(name, str) and _TOOL_ID_RE.match(name) and isinstance(value, bool):
                out["global"][name] = value
    users = raw.get("users")
    if isinstance(users, dict):
        for uid, per in users.items():
            if not isinstance(uid, str) or not uid or len(uid) > 64 or not isinstance(per, dict):
                continue
            clean = {name: value for name, value in per.items()
                     if isinstance(name, str) and _TOOL_ID_RE.match(name) and isinstance(value, bool)}
            if clean:
                out["users"][uid] = clean
    return out


def _tool_setting(tools, tool_id, uid):
    """True (on), False (off) or None (not set) for one tool; a per-account entry wins."""
    tools = normalize_tools_map(tools)
    if uid is not None:
        per = tools["users"].get(str(uid))
        if isinstance(per, dict) and tool_id in per:
            return per[tool_id]
    if tool_id in tools["global"]:
        return tools["global"][tool_id]
    return None


def tool_allowed(tools, tool_id, uid=None) -> bool:
    """Whether a tool may run, given a control-plane tools map. Default (unset) is True."""
    setting = _tool_setting(tools, tool_id, uid)
    return True if setting is None else bool(setting)


def tool_decision(tools, tool_id, uid=None) -> dict:
    """{"allowed": bool, "reason": str} for a tool against a given tools map (pure, never raises).

    When the tool is off the reason is the one fixed sentence TOOL_DISABLED_MESSAGE; when it is
    on the reason is empty."""
    allowed = tool_allowed(tools, tool_id, uid)
    return {"allowed": allowed, "reason": "" if allowed else TOOL_DISABLED_MESSAGE}


def _device_tools_map() -> dict:
    """The device's signed control-plane "tools" map, or {} when it cannot be read.

    Loaded lazily through the control hub, so this module still imports no other Spectranox
    module at import time. Any failure gives {}, which leaves every tool allowed (nothing breaks
    before the admin sets the map)."""
    try:
        name = "spectranox_control"
        mod = sys.modules.get(name)
        if mod is None:
            here = os.path.dirname(os.path.abspath(__file__))
            for base in (here, "/usr/local/lib/spectranox", "/workspace/llm"):
                path = os.path.join(base, name + ".py")
                if os.path.isfile(path):
                    spec = importlib.util.spec_from_file_location(name, path)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    sys.modules[name] = mod
                    break
        getter = getattr(mod, "tools_gating", None) if mod is not None else None
        if callable(getter):
            got = getter()
            if isinstance(got, dict):
                return got
    except Exception:
        return {}
    return {}


def tool_status(tool_id, uid=None, *, tools=None) -> dict:
    """Whether a tool may run for a user: {"allowed": bool, "reason": str}. Never raises.

    *tool_id* is the tool's id; *uid* is the account the device knows, or None for the device as
    a whole. By default (nothing set) a tool is allowed. When a tool is off the reason is the one
    fixed sentence TOOL_DISABLED_MESSAGE. *tools* may be passed in (tests); otherwise the
    device's signed control-plane tools map is read."""
    if not isinstance(tool_id, str) or not tool_id:
        return {"allowed": True, "reason": ""}
    tools_map = tools if tools is not None else _device_tools_map()
    return tool_decision(tools_map, tool_id, uid)


def gating_active(uid=None, *, tools=None) -> bool:
    """True when the admin has turned at least one tool off that affects this device or user.

    The desktop uses it to decide whether it must route the Applications menu through its own
    menu (where each launch is checked) instead of the system's own menu (which it cannot
    intercept). Any failure gives False, so the fast path is kept when nothing is set."""
    tools_map = normalize_tools_map(tools if tools is not None else _device_tools_map())
    if any(v is False for v in tools_map.get("global", {}).values()):
        return True
    if uid is not None:
        per = tools_map.get("users", {}).get(str(uid))
        if isinstance(per, dict) and any(v is False for v in per.values()):
            return True
    else:
        for per in tools_map.get("users", {}).values():
            if isinstance(per, dict) and any(v is False for v in per.values()):
                return True
    return False


# ----------------------------------------------------------------------------- decisions

class Decision:
    """The answer for one target, a list of targets or a command."""

    __slots__ = ("allowed", "reason", "rule", "target", "kind")

    def __init__(self, allowed, reason, rule=None, target="", kind="none"):
        self.allowed = bool(allowed)
        self.reason = reason
        self.rule = rule
        self.target = target
        self.kind = kind

    def __repr__(self):
        state = "allowed" if self.allowed else "denied"
        return f"Decision({state}, {self.target!r}, {self.reason!r})"

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "reason": self.reason, "rule": self.rule,
                "target": self.target, "kind": self.kind}


class _Compiled:
    __slots__ = ("mode", "allow", "block", "allow_private")

    def __init__(self, policy):
        if not isinstance(policy, dict):
            policy = {}
        self.mode = _mode_of(policy.get("mode")) or "open"
        self.allow = [r for r in (parse_rule(x) for x in _as_list(policy.get("allow"))) if r]
        self.block = [r for r in (parse_rule(x) for x in _as_list(policy.get("block"))) if r]
        self.allow_private = not _says_false(policy.get("allow_private"))


def _resolve(resolver, host):
    """Resolved addresses of host as ipaddress objects; [] on any failure."""
    if resolver is None:
        return []
    try:
        answers = resolver(host) or []
    except Exception:
        return []
    addresses = []
    for answer in answers:
        address = _parse_ip(str(answer)) if answer is not None else None
        if address is not None and address not in addresses:
            addresses.append(address)
    return addresses


def _blocked(value, rule):
    return Decision(False, f"{value} is blocked by your license policy (rule: {rule.text})",
                    rule.text, value, "")


def _check_normal(kind, value, compiled, resolver):
    span = _span_of_value(kind, value)
    host, mask = _split_host_mask(value) if kind == "host" else (value, None)
    # 2. block rules
    if kind == "host":
        for rule in compiled.block:
            if rule.is_name and rule.matches_host(host):
                return _blocked(value, rule)
        address_rules = [rule for rule in compiled.block if rule.is_address]
        if address_rules and resolver is not None:
            for address in _resolve(resolver, host):
                around = _span_around(address, mask)
                for rule in address_rules:
                    if rule.overlaps_span(*around):
                        return _blocked(value, rule)
    else:
        for rule in compiled.block:
            if rule.overlaps_span(*span):
                return _blocked(value, rule)
    if kind == "host" and mask is not None and compiled.mode == "allowlist":
        # "name/24" scans the neighbours of the name too: every resolved network must be
        # permitted by an address rule or be private space; no answer means no permission.
        addresses = _resolve(resolver, host)
        for address in addresses:
            around = _span_around(address, mask)
            if not any(rule.contains_span(*around) for rule in compiled.allow) and not (
                    compiled.allow_private and _span_inside_private(*around)):
                break
        else:
            if addresses:
                return Decision(True, f"{value} lies inside the permitted addresses", None, value)
        return Decision(False, f"{value} is not in the list of targets your license permits",
                        None, value)
    # 3. allowlist
    if compiled.mode == "allowlist":
        if kind == "host":
            for rule in compiled.allow:
                if rule.is_name and rule.matches_host(value):
                    return Decision(True, f"{value} is permitted (rule: {rule.text})", rule.text, value)
            if compiled.allow_private and _is_private_host(value):
                return Decision(True, f"{value} is a local name and private targets are permitted",
                                None, value)
        else:
            for rule in compiled.allow:
                if rule.contains_span(*span):
                    return Decision(True, f"{value} is permitted (rule: {rule.text})", rule.text, value)
            if compiled.allow_private and _span_inside_private(*span):
                return Decision(True, f"{value} is private and private targets are permitted",
                                None, value)
            if kind == "ip" and resolver is not None:
                address = ipaddress.ip_address(value)
                for rule in compiled.allow:
                    if rule.kind in ("domain", "exact") and address in _resolve(resolver, rule.host):
                        return Decision(True, f"{value} is an address of {rule.host} (rule: {rule.text})",
                                        rule.text, value)
        return Decision(False, f"{value} is not in the list of targets your license permits",
                        None, value)
    # 4. otherwise allowed
    return Decision(True, f"{value} is not blocked by your license policy", None, value)


def check_target(target: str, policy: dict, *, resolver=None) -> Decision:
    """Decide one target against a policy (see the decision rules in the module contract)."""
    normal = normalize_target(target)
    shown = target if isinstance(target, str) else repr(target)
    if normal is None:
        return Decision(True, "not a network target", None, shown, "none")
    kind, value = normal
    compiled = _Compiled(policy)
    if compiled.mode == "open" and not compiled.block:
        decision = Decision(True, MSG_NO_LIMIT, None, value)
    else:
        decision = _check_normal(kind, value, compiled, resolver)
    decision.kind = kind
    return decision


def check_targets(targets: list, policy: dict, *, resolver=None) -> Decision:
    """First denial wins; allowed when the list is empty."""
    targets = [t for t in (targets or [])]
    if not targets:
        return Decision(True, "no network targets", None, "", "none")
    decisions = []
    for target in targets:
        decision = check_target(target, policy, resolver=resolver)
        if not decision.allowed:
            return decision
        decisions.append(decision)
    if len(decisions) == 1:
        return decisions[0]
    return Decision(True, f"all {len(decisions)} targets are permitted", None,
                    ", ".join(d.target for d in decisions), "list")


# ----------------------------------------------------------------------------- extraction

def _base(token: str) -> str:
    return os.path.basename(str(token))


def _tokenize(command: str):
    """Shell words with operators (; | & && || ( ) < >) as separate tokens."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return command.split()


def _segments(command, tool):
    """[(tool, args)] for each simple command of a shell string, or the one argv."""
    if isinstance(command, (list, tuple)):
        return [_split_tool([str(x) for x in command], tool)]
    if not isinstance(command, str):
        return []
    segments, current, skip_next = [], [], False
    for token in _tokenize(command):
        if token and set(token) <= _SHELL_OPERATOR_CHARS:
            if "<" in token or ">" in token:
                skip_next = True
                continue
            if current:
                segments.append(current)
            current = []
            continue
        if skip_next:
            skip_next = False
            continue
        current.append(token)
    if current:
        segments.append(current)
    result = []
    for index, words in enumerate(segments):
        result.append(_split_tool(words, tool if index == 0 else None))
    return result


def _strip_wrappers(words):
    words = list(words)
    while words and _ASSIGNMENT_RE.match(words[0]):
        words.pop(0)
    while words and _base(words[0]) in WRAPPERS:
        wrapper = _base(words.pop(0))
        value_options = _WRAPPER_VALUE_OPTIONS.get(wrapper, set())
        while words and (words[0].startswith("-") or (wrapper == "env" and _ASSIGNMENT_RE.match(words[0]))):
            option = words.pop(0)
            if option in value_options and words:
                words.pop(0)
        if wrapper == "timeout" and words and re.fullmatch(r"[0-9.]+[smhd]?", words[0]):
            words.pop(0)
        while words and _ASSIGNMENT_RE.match(words[0]):
            words.pop(0)
    return words


def _split_tool(words, tool):
    """(tool name, arguments). The tool name is dropped from the head when it is there."""
    words = list(words)
    tool = _base(tool) if tool else None
    if tool is None or tool in WRAPPERS or (words and _base(words[0]) == tool):
        words = _strip_wrappers(words)
        if words and not words[0].startswith("-"):
            tool = _base(words.pop(0))
    return (tool or ""), words


def _has_file_extension(text: str) -> bool:
    name = text.rstrip("/").rsplit("/", 1)[-1]
    if "." not in name:
        return False
    return name.rsplit(".", 1)[1].lower() in FILE_EXTENSIONS


def _looks_like_hostname(host: str) -> bool:
    """A dotted name with an alphabetic top-level label of two or more letters, or localhost."""
    if host == "localhost":
        return True
    if "." not in host:
        return False
    top = host.rsplit(".", 1)[1]
    return top.startswith("xn--") or (len(top) >= 2 and top.isalpha())


def _clear_target(token: str):
    """The normalised value when the token is unmistakably a target, else None."""
    if "://" in token or token.startswith("["):
        normal = normalize_target(token)
        return normal[1] if normal else None
    normal = normalize_target(token)
    if normal is None:
        return None
    kind, value = normal
    if kind in ("cidr", "range"):
        return value
    if kind == "ip" and (re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", token.split(":")[0]) or ":" in token):
        return value
    if kind == "host" and re.fullmatch(r"[^:/]+:\d{1,5}", token.rsplit("@", 1)[-1]) \
            and _looks_like_hostname(value):
        return value
    return None


def _numeric_counts(token, tool, previous):
    """Whether a numeric spelling such as 3232235777, 0x7f.1 or 127.1 is an address here."""
    lowered = token.lower()
    parts = lowered.split(".")
    if "0x" in lowered:
        return True
    if len(parts) == 4:
        return True
    if len(parts) == 1:
        return lowered.isdigit() and int(lowered) >= (1 << 24)
    # Two or three parts ("127.1", "10.1.1") read like version numbers ("5.0", "1.2.3"): they
    # count only as an argument of a network tool, and not right after a numeric option.
    if tool not in NETWORK_TOOLS:
        return False
    if previous and previous.startswith("-"):
        flag = previous.split("=", 1)[0]
        if flag in _NUMERIC_SHORT_FLAGS or _NUMERIC_FLAG_RE.search(flag):
            return False
    return True


def _heuristic_target(token: str, tool: str, previous: str):
    """The normalised value when a free-standing argument is a target, else None."""
    token = token.strip()
    if not token or token.startswith("-"):
        return None
    clear = _clear_target(token)
    if clear is not None:
        return clear
    if "=" in token:
        return None
    if token.startswith(("/", "./", "../", "~")):
        return None
    if _has_file_extension(token):
        return None
    candidate = token.rsplit("@", 1)[-1]
    if "/" in candidate and not re.fullmatch(r"[^/]+/\d{1,2}", candidate):
        candidate = candidate.split("/", 1)[0]
        if not candidate:
            return None
    host_only = candidate.rsplit(":", 1)[0] if candidate.count(":") == 1 else candidate
    if _NUMERIC_RE.match(host_only.lower()):
        if not _numeric_counts(host_only, tool, previous):
            return None
        normal = normalize_target(candidate)
        return normal[1] if normal else None
    normal = normalize_target(candidate)
    if normal is None:
        return None
    kind, value = normal
    if kind == "host":
        if not _looks_like_hostname(_split_host_mask(value)[0]):
            return None
        if "/" in token and os.path.exists(token):
            return None
    return value


def _strong_flag_target(value: str):
    """A strong target flag's value counts when it looks like a network address at all."""
    value = value.strip()
    if not value or value.startswith(("-", "/", "./", "../", "~")):
        return None
    if "://" in value:
        normal = normalize_target(value)
        return normal[1] if normal else None
    candidate = value.rsplit("@", 1)[-1]
    if "/" in candidate:
        head, _, tail = candidate.partition("/")
        if not tail.isdigit():
            if not head or not tail and "." not in head:
                return None
    normal = normalize_target(value)
    if normal is None:
        return None
    kind, canon = normal
    if kind == "host" and "." not in canon and canon != "localhost":
        return None
    if kind == "ip" and value.isdigit() and int(value) < (1 << 24):
        return None
    return canon


# A variable whose name says it holds a target: its value counts when it looks like a host name.
_TARGET_NAME_RE = re.compile(r"(target|host|url|uri|domain|site|addr|server|victim|^ip$|_ip$|^ip_)",
                             re.IGNORECASE)
_MAX_NESTING = 3


def _assignment_target(token: str):
    """The target in a NAME=value word ("TARGET=evil.example nmap $TARGET"), else None.

    A value that is unmistakably an address (URL, IP, network, host:port) always counts; a
    plain host name counts only when the variable name says it is one, so that words such as
    USER=john.doe are left alone.
    """
    match = _ASSIGNMENT_RE.match(token)
    if not match:
        return None
    name, value = token[:match.end() - 1], token[match.end():].strip()
    if not value:
        return None
    clear = _clear_target(value)
    if clear is not None:
        return clear
    if _TARGET_NAME_RE.search(name):
        return _heuristic_target(value, "", "")
    return None


def _is_expansion(token: str) -> bool:
    """A word the shell will replace at run time: its real value cannot be known here."""
    return "$" in token or "`" in token


def _read_target_file(path: str, found: list, problems: list):
    if path == "-":
        problems.append((path, "stdin"))
        return
    if not os.path.exists(path):
        return
    try:
        size = os.path.getsize(path)
        if size > TARGET_FILE_MAX_BYTES:
            problems.append((path, "too_large"))
            return
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(TARGET_FILE_MAX_BYTES + 1)
    except OSError:
        # The file is the user's own and is named back to them; the system's words for why it
        # could not be read are not passed on.
        problems.append((path, "unreadable"))
        return
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        for entry in line.split():
            normal = normalize_target(entry)
            if normal is not None:
                found.append(normal[1])


def _extract(command, tool=None, depth=0, opaque=None):
    """(targets, problems): problems are target files that exist but cannot be checked.

    opaque, when given, collects the arguments of network tools that are shell variables or
    substitutions ("nmap $TARGET"): their real value cannot be checked.
    """
    found, problems = [], []
    # Values of NAME=value words anywhere on the line ("TARGET=evil.example nmap $TARGET").
    if isinstance(command, str):
        words = _tokenize(command)
    elif isinstance(command, (list, tuple)):
        words = [str(x) for x in command]
    else:
        words = []
    for word in words:
        hit = _assignment_target(word)
        if hit:
            found.append(hit)
    for tool_name, args in _segments(command, tool):
        boolean_flags = TOOL_BOOLEAN_FLAGS.get(tool_name, frozenset())
        file_flags = TARGET_FILE_FLAGS | TOOL_TARGET_FILE_FLAGS.get(tool_name, frozenset())
        index, previous = 0, ""
        while index < len(args):
            token = args[index]
            nxt = args[index + 1] if index + 1 < len(args) else None
            index += 1
            if token == "--" or not token:
                previous = token
                continue
            if not token.startswith("-") and depth < _MAX_NESTING \
                    and any(ch.isspace() for ch in token.strip()):
                # A quoted argument that is itself a command line: bash -c "...", ssh host "...".
                sub_found, sub_problems = _extract(token, None, depth + 1, opaque)
                found.extend(sub_found)
                problems.extend(sub_problems)
                previous = token
                continue
            if opaque is not None and tool_name in NETWORK_TOOLS and not token.startswith("-") \
                    and _is_expansion(token):
                opaque.append(token)
            if token.startswith("-") and len(token) > 1:
                previous = token
                if token.startswith("--") and "=" in token:
                    flag, _, value = token.partition("=")
                    if flag in STRONG_TARGET_FLAGS:
                        hit = _strong_flag_target(value) or _heuristic_target(value, tool_name, "")
                    elif flag in WEAK_TARGET_FLAGS:
                        hit = _heuristic_target(value, tool_name, "")
                    elif flag in VALUE_SKIP_FLAGS:
                        hit = _clear_target(value)
                    else:
                        hit = _heuristic_target(value, tool_name, flag)
                    if hit:
                        found.append(hit)
                    continue
                if nxt is None:
                    continue
                if token in file_flags:
                    _read_target_file(nxt, found, problems)
                    index += 1
                    previous = ""
                elif token in STRONG_TARGET_FLAGS:
                    hit = _strong_flag_target(nxt) or _heuristic_target(nxt, tool_name, "")
                    if hit:
                        found.append(hit)
                    index += 1
                    previous = ""
                elif token in WEAK_TARGET_FLAGS:
                    hit = _heuristic_target(nxt, tool_name, "")
                    if hit:
                        found.append(hit)
                    index += 1
                    previous = ""
                elif token in VALUE_SKIP_FLAGS and token not in boolean_flags:
                    hit = _clear_target(nxt) if not nxt.startswith("-") else None
                    if hit:
                        found.append(hit)
                    if not nxt.startswith("-"):
                        index += 1
                    previous = ""
                continue
            if "://" in token or _parse_range_or_octets(token) is not None:
                pieces = [token]  # nmap's "10.0.0.1,2,3" is one target, not three
            else:
                pieces = token.split(",")
            for piece in pieces:
                hit = _heuristic_target(piece, tool_name, previous)
                if hit:
                    found.append(hit)
            previous = token
    unique = []
    for value in found:
        if value not in unique:
            unique.append(value)
    return unique, problems


def extract_targets(command, tool=None) -> list:
    """Network targets named on a command line (shell string or argv list), in order, unique.

    When tool is given, the command may or may not start with the tool name. Values are
    normalised: a URL gives its host, "10.0.0-2.*" gives "10.0.0.0/16". Never raises.
    """
    try:
        return _extract(command, tool)[0]
    except Exception:
        return []


MSG_NO_LIMIT = "your license sets no limit on targets"


def _target_file_text(path: str, why: str) -> str:
    """Why a command with a list of targets is refused, in plain words and in the form of the
    other reasons (the caller puts "blocked by license policy: " in front). *path* is what the
    person typed; *why* is a code from _read_target_file (stdin, too_large, unreadable)."""
    if why == "stdin":
        return ("the targets are read from typed input, so they cannot be checked against the targets your "
                "license permits; put the targets in a file or write them out")
    if why == "too_large":
        return (f"the target list {path} is larger than 1 MiB, so it cannot be checked and the scan was not "
                "started")
    return f"the target list {path} could not be read, so the scan was not started"


def check_command(command, policy: dict, tool=None, *, resolver=None) -> Decision:
    """Decide every target of a command line; a target file that cannot be read is a denial."""
    compiled = _Compiled(policy)
    if compiled.mode == "open" and not compiled.block:
        return Decision(True, MSG_NO_LIMIT, None, "", "none")
    opaque = []
    try:
        targets, problems = _extract(command, tool, 0, opaque)
    except Exception:
        targets, problems, opaque = [], [], []
    if problems:
        path, why = problems[0]
        return Decision(False, _target_file_text(path, why), None, path, "file")
    decision = check_targets(targets, policy, resolver=resolver)
    if decision.allowed and opaque and compiled.mode == "allowlist":
        # Only listed targets are permitted, and this one is not written out.
        return Decision(False,
                        f"the target {opaque[0]} is a shell variable or substitution, so it cannot be "
                        "checked against the targets your license permits; write the target out",
                        None, opaque[0], "opaque")
    return decision


# ----------------------------------------------------------------------------- DNS

def cached_resolver(ttl=600, timeout=2.0):
    """A callable host -> [address strings] with a cache. Never raises; [] on failure.

    Each lookup runs in a daemon thread and is abandoned after `timeout` seconds. Answers are
    kept for `ttl` seconds, failures for at most 60 seconds.
    """
    cache = {}
    lock = threading.Lock()

    def lookup(host):
        holder = []

        def work():
            try:
                infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
                holder.append(infos)
            except Exception:
                holder.append([])

        worker = threading.Thread(target=work, name="spectranox-scope-dns", daemon=True)
        worker.start()
        worker.join(timeout)
        if not holder:
            return []
        addresses = []
        for info in holder[0]:
            try:
                address = _parse_ip(str(info[4][0]))
            except Exception:
                address = None
            if address is not None and str(address) not in addresses:
                addresses.append(str(address))
        return addresses

    def resolve(host):
        try:
            normal = normalize_target(host)
            if normal is None:
                return []
            kind, value = normal
            if kind == "ip":
                return [value]
            if kind != "host":
                return []
            now = time.monotonic()
            with lock:
                entry = cache.get(value)
                if entry is not None and entry[0] > now:
                    return list(entry[1])
            addresses = lookup(value)
            keep = ttl if addresses else min(ttl, 60)
            with lock:
                cache[value] = (now + keep, addresses)
            return list(addresses)
        except Exception:
            return []

    return resolve


# ----------------------------------------------------------------------------- nftables

def _collect_spans(rules, resolved, include_names):
    """IPv4 and IPv6 networks for address rules plus resolved addresses of name rules."""
    v4, v6 = [], []

    def add_address(text):
        address = _parse_ip(str(text))
        if address is not None:
            (v4 if address.version == 4 else v6).append(ipaddress.ip_network(address))

    for rule in rules:
        if rule.is_address:
            make = ipaddress.IPv4Address if rule.version == 4 else ipaddress.IPv6Address
            networks = ipaddress.summarize_address_range(make(rule.lo), make(rule.hi))
            (v4 if rule.version == 4 else v6).extend(networks)
        elif include_names and isinstance(resolved, dict):
            for key in (rule.text, rule.host):
                for address in _as_list(resolved.get(key)):
                    add_address(address)
    return v4, v6


def _element_text(networks):
    collapsed = list(ipaddress.collapse_addresses(networks))
    items = []
    for network in collapsed:
        if network.num_addresses == 1:
            items.append(str(network.network_address))
        else:
            items.append(str(network))
    return items


def _set_block(name, family_type, networks):
    lines = [f"\tset {name} {{", f"\t\ttype {family_type}", "\t\tflags interval"]
    items = _element_text(networks)
    if items:
        lines.append("\t\telements = { " + ", ".join(items) + " }")
    lines.append("\t}")
    return lines


def nft_ruleset(policy: dict, resolved: dict, vendor_ips: list) -> str:
    """The text of the one nftables table `inet spectranox_scope` for network enforcement.

    policy is the effective policy, resolved maps a rule name (or its host) to its addresses,
    vendor_ips are the database, update and gateway addresses that must stay reachable.
    """
    compiled = _Compiled(policy)
    vendor4, vendor6 = [], []
    for text in _as_list(vendor_ips):
        address = _parse_ip(str(text)) if text is not None else None
        if address is not None:
            (vendor4 if address.version == 4 else vendor6).append(ipaddress.ip_network(address))
    lines = ["table inet spectranox_scope {"]
    lines += _set_block("vendor4", "ipv4_addr", vendor4)
    lines += _set_block("vendor6", "ipv6_addr", vendor6)
    # A block rule wins in every mode, so the block sets exist whenever there is a block rule.
    has_block = bool(compiled.block) or compiled.mode == "blocklist"
    if has_block:
        block4, block6 = _collect_spans(compiled.block, resolved, include_names=True)
        lines += _set_block("block4", "ipv4_addr", block4)
        lines += _set_block("block6", "ipv6_addr", block6)
    if compiled.mode == "allowlist":
        allow4, allow6 = _collect_spans(compiled.allow, resolved, include_names=True)
        lines += _set_block("allow4", "ipv4_addr", allow4)
        lines += _set_block("allow6", "ipv6_addr", allow6)
        if compiled.allow_private:
            private4 = [n for n in PRIVATE_NETWORKS if n.version == 4]
            private6 = [n for n in PRIVATE_NETWORKS if n.version == 6]
            lines += _set_block("private4", "ipv4_addr", private4)
            lines += _set_block("private6", "ipv6_addr", private6)
    body = [
        "\t\tct state established,related accept",
        '\t\toif "lo" accept',
        "\t\tudp dport { 67, 68, 546, 547 } accept",
        "\t\tudp dport 53 accept",
        "\t\ttcp dport 53 accept",
        "\t\tudp dport 123 accept",
        "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
        # The vendor's own servers come first: a mistaken block rule must never cut the device off
        # from the database that would deliver the corrected policy.
        "\t\tip daddr @vendor4 accept",
        "\t\tip6 daddr @vendor6 accept",
    ]
    if has_block:
        body += [
            "\t\tip daddr @block4 counter reject with icmpx admin-prohibited",
            "\t\tip6 daddr @block6 counter reject with icmpx admin-prohibited",
        ]
    if compiled.mode == "allowlist":
        if compiled.allow_private:
            body += ["\t\tip daddr @private4 accept", "\t\tip6 daddr @private6 accept"]
        body += [
            "\t\tip daddr @allow4 accept",
            "\t\tip6 daddr @allow6 accept",
            "\t\tcounter reject with icmpx admin-prohibited",
        ]
    # "output" covers every program on this machine. "forward" covers traffic that this machine
    # passes on for a container or a virtual machine behind its own address translation.
    for hook in ("output", "forward"):
        lines += [f"\tchain {hook} {{", f"\t\ttype filter hook {hook} priority 0; policy accept;"]
        lines += body
        lines += ["\t}"]
    lines += ["}"]
    return "\n".join(lines) + "\n"
