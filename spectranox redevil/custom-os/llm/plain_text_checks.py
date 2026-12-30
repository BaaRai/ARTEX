#!/usr/bin/env python3
"""Checks for the texts a user can see. A test helper: it is NOT installed in the OS.

The owner's rule (2026-12-24, docs/ERROR-MESSAGES.md): a message a user can see says in plain
everyday words what did not work and what the person can do. It never holds exception text, a
file path of the OS, an address of a Spectranox server, a raw server reply, the name of an
internal part, or a key, token, id or hash.

    from plain_text_checks import assert_plain, problems_in, assert_answer_plain

    assert_plain(text)                          # fails and lists every problem found
    assert_plain(text, sentence=True)           # also: one or more whole sentences
    assert_plain(text, allow=("example.com",))  # the user's own input may be echoed back
    assert_plain(text, skip=("technical word",))  # leave one kind of check out (say why)
    assert_answer_plain(answer)                 # {"code": a lower-case word, "reason": a sentence}
    problems_in(text)                           # -> ["exception wording: 'Errno'", ...]
    problems_in_shell_output(line)              # the same, plus the rules for what a shell command prints
    shell_problems_in(line)                     # only those shell rules (SHELL_RULES)

Use it on every string a user can see, after forcing a real failure (a web page instead of
JSON, a refused connection, a full disk, a missing file, a bad signature).

For the other half of the rule (the detail goes to the root-only detail log and nowhere else):

    log = DetailLog(self, module.guard)         # self: the TestCase; the guard copy the code uses
    ... force the failure ...
    self.assertIn("HTTP Error 404", log.text())

    FakeTerminal()                              # a stream that is "a terminal", for the debug switch
    exception_text_uses(source)                 # where the code turns a caught exception into text
"""
from __future__ import annotations

import ast
import io
import os
import re
import tempfile
from pathlib import Path
from unittest import mock

# A code is for programs: lower case, digits and underscores (offline, server_problem ...).
CODE_RE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")

# What the system says about a failed call (strerror). Matched in any letter case, apart from
# the three that are also everyday words in small letters ("if the file exists ...").
_STRERROR = ("Permission denied|No such file or directory|No such file|No space left on device|"
             "Read-only file system|Operation not permitted|Device or resource busy|"
             "Too many open files|Input/output error|Connection refused|Connection reset(?: by peer)?|"
             "Connection aborted|Connection timed out|Network is unreachable|No route to host|Broken pipe|"
             "Name or service not known|Temporary failure in name resolution|Remote end closed connection|"
             "Disk quota exceeded|Stale file handle|Exec format error|Text file busy|No such device|"
             "No such process|Cannot allocate memory|Out of memory|Too many levels of symbolic links|"
             "Bad file descriptor|Address already in use|Argument list too long|File name too long|"
             "Cross-device link|Interrupted system call|Resource temporarily unavailable|"
             "Could not resolve host|Empty reply from server|Segmentation fault|core dumped|"
             "command not found|unbound variable|syntax error near|cannot open display|"
             "Invalid argument|Function not implemented|Protocol error|Software caused connection abort")
_STRERROR_EXACT = "Is a directory|Not a directory|File exists|Directory not empty"
_ERRNO_NAMES = ("ENOENT|EACCES|EPERM|ENOSPC|EEXIST|EISDIR|ENOTDIR|EBUSY|EIO|EINVAL|EAGAIN|EPIPE|ECONNREFUSED|"
                "ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|EADDRINUSE|EMFILE|EROFS|EDQUOT|EINTR|ENOMEM|"
                "ENOTEMPTY|ELOOP|EXDEV")
# What Python, a browser script or a database says when code breaks.
_CODE_SAYS = ("list index out of range|index out of range|division by zero|is not defined|"
              "indices must be integers|maximum recursion depth exceeded|expected str, bytes or|"
              "object, not \\w+|must be (?:str|int|bytes|a string|an integer)\\b|not enough values to unpack|"
              "too many values to unpack|object is not|unsupported operand|unexpected keyword|"
              "takes no arguments|missing \\d+ required|dictionary changed size|"
              "Failed to fetch|Cannot read propert(?:y|ies) of|is not a function|is undefined|"
              "Unexpected token|no such element|Unable to locate element|"
              "file is not a database|database is locked|no such table|no such column|"
              "database disk image|Cannot iterate over|password authentication failed")
_HTTP_WORDS = ("OK|Not Found|Forbidden|Unauthorized|Bad Request|Internal Server Error|Bad Gateway|"
               "Service Unavailable|Gateway Time-?out|Too Many Requests|Moved Permanently|Found")
_TECH_WORDS = ("traceback|stack trace|stderr|stdout|stdin|errno|metadata|malformed|manifest|sha-?256|sha-?1|md5|"
               "base64|ed25519|hmac|control plane|legacy channel|daemon|socket|payload|endpoint|schema|runtime|"
               "urllib|urlopen|subprocess|getaddrinfo|openssl|pkeyutl|firebase|nonetype|segfault|core dump|"
               "syscall|mutex|deadlock|regex|boolean|null|initramfs|udev|squashfs|chroot|overlayfs|dpkg|"
               "kernel panic|runner process|return ?code|exit code|exit status|handshake failed|"
               "(?:dns|tls|ssl) (?:lookup|handshake|error|failure)|json (?:decode|parse|could not be parsed)|"
               "(?:invalid|not valid|bad|broken) json|the api (?:returned|answered|failed|call|error)|"
               "unit (?:failed|not found)|signature verification failure|verification failure|verified ok")
# Programs the OS is built from. A person never has to know them; a text that names one is
# talking about the insides. (The security tools a person runs themselves are not listed, and
# neither is "apt": "Install it with: sudo apt install git" is a command for the person to type.)

_PROGRAMS = ("ollama|llama(?:\\.cpp)?|systemctl|systemd|journalctl|journald|nvidia-smi|amdgpu|nouveau|curl|wget|"
             "apt-get|nft|nftables|iptables|nmcli|networkmanager|psql|postgres(?:ql)?|pg_isready|jq|bash|"
             "python3?|openvt|modprobe|plymouth|lightdm|polkit|pkexec|debconf|live-build|grub")
# The systems this OS is built on: never named to a user.
_BASE_NAMES = "kali|offsec|offensive security|backtrack|debian"
# The short words of security people for a kind of attack or fault. A refusal or an error says
# in whole words what would happen ("It would download a program and run it at once"), never
# "RCE blocked". These four are no everyday word in any letter case, so they are found in any
# letter case and with an s behind them ("rce blocked", "Ssrf blocked", "RCEs").
# XSS, CSRF and SQLi are NOT in the rule: the people who use this OS know them from their work
# and ask for them by name ("The scan detected XSS on 3 pages.", "No XSS was detected.").
_SEC_SHORT = "RCE|SSRF|LFI|RFI"
# "binary" counts where it is the programmers' noun for a program ("the nmap binary is not
# installed", "sensitive binaries"). Before one of these words it describes a kind of file or
# of data, which is everyday enough ("Binary file (text preview skipped).").
_BINARY_DESCRIBES = "files?|data|search|format|numbers?|digits?|code|mode|content"
_FILE_ENDINGS = ("py|pyc|sh|json|jsonl|pem|sig|sock|service|timer|target|conf|cfg|ini|log|lock|tmp|part|zst|"
                 "gguf|so|desktop|yaml|yml|toml|db|pid")
_TLDS = "in|com|org|net|io|dev|app|ai|co|info|cloud|local|lan|internal|invalid|test|example"

# (kind of problem, what gives it away). The kinds are the names to use with skip=.
RULES: tuple[tuple[str, re.Pattern], ...] = (
    # ---- text that Python, the system or a tool wrote, not a person ---------------------------------
    ("exception name", re.compile(
        r"\b[A-Z][A-Za-z0-9]*(?:Error|Exception|Warning|Interrupt)\b"
        r"|\b(?:Traceback|NoneType|IncompleteRead|RemoteDisconnected|BadStatusLine|TimeoutExpired|"
        r"StopIteration|SystemExit|GeneratorExit)\b")),
    ("exception wording", re.compile(
        r"\[?\bErrno\b|\berrno\b|most recent call last"
        r"|line \d+,? column \d+|\(char \d+\)|Expecting (?:value|property name|'.' delimiter)|Extra data"
        r"|Unterminated string|codec can't|can't (?:decode|encode)|invalid (?:start|continuation) byte"
        r"|ordinal not in range|has no attribute|is not subscriptable|is not callable|is not iterable"
        r"|\d+ positional arguments?\b|keyword argument|invalid literal for|not supported between instances"
        r"|urlopen error|unknown url type|certificate verify failed|CERTIFICATE_VERIFY_FAILED|\bSSL:"
        r"|_ssl\.c|EOF occurred in violation|WRONG_VERSION_NUMBER|unable to get local issuer"
        r"|non-zero exit status|\bexit (?:status|code) \d+|\brc ?[=:] ?-?\d+|\b(?:pid|uid|gid) ?[=:]? ?\d+"
        r"|\b0x[0-9a-fA-F]+\b|\\x[0-9a-fA-F]{2}|error:[0-9A-Fa-f]{6,}|\broutines::?|\btimed out\b"
        r"|<[\w.]+ (?:object|instance) at |<class '|<urlopen|\bb'[^']*'"
        r"|(?i:\b(?:" + _STRERROR + r")\b)|\b(?:" + _STRERROR_EXACT + r")\b"
        r"|\b(?:" + _ERRNO_NAMES + r")\b|(?i:" + _CODE_SAYS + r")"
        r"|^'[\w.-]{1,60}'$"                                     # all a KeyError says: 'size'
        # the line of a tool: "jq: error ...", "curl: (6) ...", "bash: line 51: ...", "systemd[1]: ..."
        r"|(?m:^[\w][\w.+-]*: (?:error|warning|fatal)\b)|\b[\w.+-]+: \(\d+\) |: line \d+:"
        r"|\b[\w.+-]+\[\d+\]:|\b(?:FATAL|PANIC|ERROR):"
        r"|(?i:\bexit(?:ed)?(?: with)? \d+\b|\breturn ?code:? -?\d+\b|\breturned(?: error:?)? -?\d+\b"
        r"|\b(?:killed by )?signal:? ?\d+\b|\bsignal: \w+|\bprocess \d+\b)"
        r"|(?i:certificate (?:has expired|verify|problem)|self-signed certificate)")),
    ("python value", re.compile(r"[:=]\s*(?:True|False|None)\b|\{['\"][\w-]+['\"]\s*:|\[\s*['\"][\w-]+['\"]\s*,")),
    ("unfilled template", re.compile(r"\{[A-Za-z_][\w.!:\[\]'\"]*\}|%[sdr]\b|%\([a-z_]+\)[sdr]")),
    # ---- where things are inside the OS ---------------------------------------------------------------
    ("internal path", re.compile(
        r"(?<![\w.~-])/(?:etc|usr|var|proc|tmp|opt)(?:/[^\s'\"),;]*)?(?![\w-])"
        r"|(?<![\w.~-])/(?:run|home|root|dev|sys|lib|lib64|bin|sbin|boot|mnt|media|srv|workspace|snap)/[^\s'\"),;]+"
        r"|(?<![\w.~-])/workspace(?![\w-])"
        r"|(?<![\w/])~/[\w.]|\b[A-Za-z]:[\\/]\w|\$\{?HOME\b")),
    ("file name of the OS", re.compile(r"\b[\w.-]*\w\.(?:" + _FILE_ENDINGS + r")\b")),
    # ---- addresses and what a server answered ----------------------------------------------------------
    ("address", re.compile(
        r"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>)]+"
        r"|\b(?:[A-Za-z][\w-]*(?:\.[\w-]+)*|\d{1,3}(?:\.\d{1,3}){3}):\d{2,5}\b"
        r"|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
        r"|(?<![\w:.])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?![\w:])"
        r"|(?<![\w:])(?:[0-9A-Fa-f]{1,4})?::[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*"
        r"|\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:" + _TLDS + r")\b|\blocalhost\b")),
    ("server reply", re.compile(
        r"HTTP Error|\bHTTP/\d|\bHTTPS? \d{3}\b|\bstatus(?: code)? \d{3}\b|\b(?:error|status) [45]\d\d\b"
        r"|\b[1-5]\d\d (?:" + _HTTP_WORDS + r")\b|\([45]\d\d\)"
        r"|\b[A-Za-z][\w-]*/\d+(?:\.\d+)+\b"                    # a server's name and version (nginx/1.24)
        # a status without the word HTTP: "answered 503", "with code 404", "got a 502", "code 403"
        r"|(?i:\b(?:answered|replied|responded|returned|got)(?: (?:with|a|an|the|error|code|status))* [1-5]\d\d\b)"
        r"|(?i:\b(?:code|error):? [1-5]\d\d\b)"
        r"|(?i:\b(?:at|on|to)? ?port \d{2,5}\b)"
        r"|Missing or insufficient permissions|PERMISSION_DENIED|\bquota exceeded\b"
        r"|(?i:<!doctype|<html|</?(?:head|body|title|div|span|script|pre|h[1-6])\b)")),
    # ---- keys, tokens, ids, hashes --------------------------------------------------------------------------
    ("key-like text", re.compile(
        r"\b[0-9a-fA-F]{16,}\b"
        r"|\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,}\b"     # the start of a hash
        r"|\b[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){3,}\b"                         # an id written in groups
        r"|\b(?=[0-9A-F-]*[A-F])(?=[0-9A-F-]*\d)[0-9A-F]{4}(?:-[0-9A-F]{4}){1,2}\b"   # ... in two or three
        r"|\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"            # a signed web token
        r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bAIza[0-9A-Za-z_-]{20,}"
        r"|(?<![A-Za-z0-9+/_=-])(?=[A-Za-z0-9+/_-]*\d)(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[A-Z])"
        r"[A-Za-z0-9+/_-]{32,}={0,2}"
        r"|\b(?!X{5}-X{5})[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b"
        r"|\b(?:sk|pk|rk|spx1)[-_.][A-Za-z0-9_.\-]{6,}"
        r"|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        r"|(?i:\bbearer\s+\S{6,})")),
    # ---- names of the OS's own parts ---------------------------------------------------------------------------
    ("internal name", re.compile(
        r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b"                      # SPECTRANOX_DEBUG
        r"|\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b"                     # update_url
        r"|(?<![\w.])_{1,2}[A-Za-z]\w*"                           # _check_channel, __main__
        r"|\b[a-z][a-z0-9_]+(?:\.[a-z][a-z0-9_]+)+\b"             # update.check, ai.offline
        r"|\b[A-Za-z_][\w.]*\(\)"                                 # load_config()
        r"|\b[A-Za-z_][\w.]*=(?=[^\s=])"                          # integrity_after=True
        r"|\$\{?[A-Za-z_]\w*\}?"                                   # $HOME, ${VAR}
        r"|\bspectranox-[a-z][a-z-]* (?:is|was|has|did|does|could|cannot|failed|crashed|returned|stopped)\b"
        r"|(?i:\b(?:revocation|tamper|license|licence|enforcement) mode\b)")),
    # ---- the programs and the systems underneath ------------------------------------------------------------
    ("program name", re.compile(r"(?i)(?<![\w/.-])(?:" + _PROGRAMS + r")(?![\w-])")),
    ("base name", re.compile(r"(?i)(?<![a-z])(?:" + _BASE_NAMES + r")(?![a-z])")),
    ("unreadable character", re.compile("[\ufffd\u202a-\u202e\u2066-\u2069\ufeff]")),
    # ---- the shorthand of security people and of programmers ------------------------------------------------
    ("security shorthand", re.compile(
        r"(?i:\b(?:" + _SEC_SHORT + r")s?\b)"
        r"|(?i:\bpip(?:e|es|ed|ing)[- ]to[- ](?:(?:a|an|the)[- ])?shell\b)"   # pipe-to-shell, piped to a shell
        r"|(?i:\bfork[- ]?bombs?\b|\bsudoers\b)"
        r"|(?i:\bbinaries\b|\bbinary\b(?![- ](?:" + _BINARY_DESCRIBES + r")\b))"
        r"|(?i:\b\d+[- ]?chars?\b|\bchars\b)")),             # "64 chars", "64-char limit", "Too many chars"
    ("technical word", re.compile(
        r"(?i)\b(?:" + _TECH_WORDS + r")\b"
        # "exception" as code says it; "the one exception is ..." and "with the exception of" are everyday
        r"|(?i:\b(?:unhandled|uncaught) exceptions?\b|\bexceptions? (?:occurred|was raised|was thrown|"
        r"happened|in|while|during|raised|thrown)\b|\b(?:raised|threw|throws|raises|caught) an exception\b"
        r"|\bexception:)")),
)
KINDS = tuple(name for name, _ in RULES)

# ---- what a shell command lets through ---------------------------------------------------------------------
# When a tool inside one of the OS's shell commands fails, its own error line can reach the
# person: the tool's line, the shell's, the system's. RULES looks for the shapes of Python and of
# a server; these are the shapes of the shell commands. They are stricter than RULES ("killed",
# "signal", "code 3" and the names of sed, grep and awk count), so they are for lines one of the
# OS's own commands prints, not for every sentence: use problems_in_shell_output() there.
# Taken from SHELL_NOISE in test_scripts_show_no_internals.py (review rv4-10), where the three
# shell commands are run for real against them. One difference: the name of a signal (SIGTERM,
# SIGKILL) is looked for in capital letters only. There it is looked for in any letter case and
# so finds the everyday words "signed", "signature" and "significant" as well.
SHELL_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("a tool's own error line", re.compile(
        r"(?:^|[\s(])[\w.+/-]*\w: (?:(?i:error|warning|fatal|panic)\b|\(\d+\))"      # jq: error ..., curl: (60) ...
        r"|: line \d+:|\bline \d+: "                                                 # bash: line 51: ...
        r"|\b(?:ERROR|FATAL|PANIC|WARNING):|\[\d+\]: ")),                             # FATAL:  ..., systemd[1]: ...
    ("the shell's own words", re.compile(
        r"(?i)command not found|unbound variable|argument list too long|syntax error near|bad substitution"
        r"|no such file or directory|not a valid identifier|ambiguous redirect|cannot (?:open|create|execute|access|stat)\b"
        r"|can't (?:read|open)|couldn't open|here-document")),
    ("the system's own words", re.compile(
        r"(?i)cannot allocate memory|out of memory|disk quota exceeded|segmentation fault|core dumped|bus error"
        r"|\bkilled\b|\bsignal\b|(?-i:\bSIG[A-Z]{3,}\b)|text file busy|exec format error|invalid argument|bad file descriptor"
        r"|resource temporarily unavailable|too many levels of symbolic links|function not implemented"
        r"|interrupted system call|\bexit(?:ed)? (?:with )?-?\d+\b|\bcode \d+\b")),
    ("a network tool's own words", re.compile(
        r"(?i)empty reply from server|could not resolve host|failed to connect|couldn't connect|returned error"
        r"|ssl certificate problem|self-signed certificate|recv failure|operation timed out|\bport \d+\b"
        r"|connection to server|password authentication failed|cannot iterate over|cannot be divided|cannot index")),
    ("the name of an inner program", re.compile(
        r"(?i)\b(?:ollama|llama|postgres(?:ql)?|psql|systemd|systemctl|journal(?:ctl|d)?|jq|curl|nginx|dpkg|apt-get|"
        r"unzip|sha256sum|mktemp|sed|grep|awk|python3?|bash)\b")),
    # (in SHELL_NOISE this one is called "key-like text", a name RULES has already)
    ("short key-like text", re.compile(r"\b[0-9A-F]{4}(?:-[0-9A-F]{4})+\b")),
)
SHELL_KINDS = tuple(name for name, _ in SHELL_RULES)

_SENTENCE_END = re.compile(r"[.!?][\"')\]]?$")
# An e-mail address with its name starred out is shown on purpose (a***@example.com).
_MASKED_EMAIL = re.compile(r"(?<![\w.])[\w.]{0,3}\*{2,}[\w.]{0,3}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def problems_in(text, allow=(), skip=()) -> list[str]:
    """What in *text* a user must not see, as a list of "kind: 'the piece found'". Empty = plain.

    *allow*: pieces that may be there because they are the user's own (what they typed, their
    own file, the version number, a public help address): they are taken out before checking.
    *skip*: kinds of check to leave out (names from KINDS)."""
    if not isinstance(text, str):
        return [f"not a text: {type(text).__name__}"]
    unknown = [k for k in skip if k not in KINDS]
    if unknown:
        raise ValueError(f"unknown kind in skip: {unknown} (the kinds are {KINDS})")
    work = text
    for piece in sorted((str(a) for a in allow if a), key=len, reverse=True):
        work = work.replace(piece, " ")
    work = _MASKED_EMAIL.sub(" ", work)
    found: list[str] = []
    for kind, rx in RULES:
        if kind in skip:
            continue
        for m in rx.finditer(work):
            item = f"{kind}: {m.group(0)[:60]!r}"
            if item not in found:
                found.append(item)
    return found


def shell_problems_in(text, allow=(), skip=()) -> list[str]:
    """What in *text* is a tool's, the shell's or the system's own wording, the name of an inner
    program or a short key, as a list of "kind: 'the piece found'" (SHELL_RULES only). Empty when
    there is none. *allow* as in problems_in; *skip*: names from SHELL_KINDS."""
    if not isinstance(text, str):
        return [f"not a text: {type(text).__name__}"]
    unknown = [k for k in skip if k not in SHELL_KINDS]
    if unknown:
        raise ValueError(f"unknown kind in skip: {unknown} (the shell kinds are {SHELL_KINDS})")
    work = text
    for piece in sorted((str(a) for a in allow if a), key=len, reverse=True):
        work = work.replace(piece, " ")
    found: list[str] = []
    for kind, rx in SHELL_RULES:
        if kind in skip:
            continue
        for m in rx.finditer(work):
            item = f"{kind}: {m.group(0).strip()[:60]!r}"
            if item not in found:
                found.append(item)
    return found


def problems_in_shell_output(text, allow=(), skip=()) -> list[str]:
    """For a line one of the OS's own shell commands prints: everything problems_in finds and
    everything the shell rules find. *skip* takes names from KINDS and from SHELL_KINDS."""
    if not isinstance(text, str):
        return [f"not a text: {type(text).__name__}"]
    unknown = [k for k in skip if k not in KINDS + SHELL_KINDS]
    if unknown:
        raise ValueError(f"unknown kind in skip: {unknown} (the kinds are {KINDS + SHELL_KINDS})")
    return (problems_in(text, allow, tuple(k for k in skip if k in KINDS))
            + shell_problems_in(text, allow, tuple(k for k in skip if k in SHELL_KINDS)))


def sentence_problems(text) -> list[str]:
    """What keeps *text* from being one or more whole sentences."""
    if not isinstance(text, str) or not text:
        return ["empty"]
    found = []
    if text != text.strip() or "\n" in text or "  " in text:
        found.append("spare spaces or a line break")
    if not (text[:1].isupper() or text[:1].isdigit()):
        found.append("does not start with a capital letter")
    if not _SENTENCE_END.search(text):
        found.append("does not end with a full stop, ! or ?")
    if len(text) > 300:
        found.append(f"long ({len(text)} characters; 300 at most)")
    return found


def assert_plain(text, allow=(), skip=(), sentence=False, where="") -> None:
    """Fail when *text* shows something a user must not see (see problems_in). With
    *sentence* it must also be one or more whole sentences. *where* names the text in the failure."""
    found = problems_in(text, allow, skip)
    if sentence and isinstance(text, str):
        found += [f"not a sentence: {p}" for p in sentence_problems(text)]
    if found:
        label = f" ({where})" if where else ""
        raise AssertionError(f"not plain{label}: {text!r}\n  " + "\n  ".join(found))


def _answer_texts(value, data, where=""):
    """Every text inside *value* with the way to it: ("problems[0]", "..."). A field named in
    *data* is left out with everything in it."""
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            if key in data:
                continue
            yield from _answer_texts(item, data, f"{where}.{key}" if where else str(key))
    elif isinstance(value, (list, tuple)):
        for n, item in enumerate(value):
            yield from _answer_texts(item, data, f"{where}[{n}]")


# Fields of an answer that are records for the program itself, by the project's convention,
# and are not read as texts for a person: "arg" (the name of the refused field of a request,
# for the program that sent it) and "meta" (the release record inside the updater; the root
# service passes on only a few named fields of it).
DATA_FIELDS = ("arg", "meta")


def assert_answer_plain(answer, text_keys=("reason",), allow=(), skip=(), data=()) -> None:
    """Fail unless *answer* follows the convention: "code" is a short lower-case word for
    programs, every text in *text_keys* is there and is a plain whole sentence, and NO other
    text anywhere in the answer (in any field, at any depth) shows something a user must not
    see. A leak beside the sentence ("error", "detail", a list of problems) fails as well.

    *data*: names of more fields that are meant for programs and may hold what a sentence may
    not (a path the user chose, a record). They are not checked, like the ones in DATA_FIELDS;
    name them one by one and say in the test why. Fields named "code" or "codes" are checked
    as codes, and so are fields whose name ends in "_code" or "_codes"."""
    if not isinstance(answer, dict):
        raise AssertionError(f"the answer is not a dictionary: {answer!r}")
    code = answer.get("code")
    if not isinstance(code, str) or not CODE_RE.fullmatch(code) or len(code) > 40:
        raise AssertionError(f"the answer has no usable code: {code!r} (lower case, digits, underscores)")
    for key in text_keys:
        assert_plain(answer.get(key), allow, skip, sentence=True, where=f"{key!r} of the answer {code!r}")
    for where, text in _answer_texts(answer, DATA_FIELDS + tuple(data) + tuple(text_keys)):
        last = where.rsplit(".", 1)[-1].split("[", 1)[0]
        if last in ("code", "codes") or last.endswith(("_code", "_codes")):
            if text and not CODE_RE.fullmatch(text):
                raise AssertionError(f"{where!r} of the answer {code!r} is not a code: {text!r}")
            continue
        assert_plain(text, allow, skip, where=f"{where!r} of the answer {code!r}")


class FakeTerminal(io.StringIO):
    """A stream that says it is a terminal. The debug switch prints details only to a terminal:
    in a test give it this as stderr, then read getvalue()."""

    def isatty(self) -> bool:
        return True


class DetailLog:
    """The root-only detail log, sent to a temporary folder for one test.

        log = DetailLog(self, u.guard)      # self: the TestCase; every guard copy the code under test uses
        ... force a failure ...
        self.assertIn("Expecting value", log.text())

    A program started by the test (a child process) is sent to the same folder with
    env=dict(os.environ, **log.env()). Run without root rights the test still writes the log, as
    root would."""

    def __init__(self, case, *guards):
        self.folder = Path(case.enterContext(tempfile.TemporaryDirectory())) / "detail"
        self.path = self.folder / "detail.log"
        self.older = self.folder / "detail.log.1"
        case.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SPECTRANOX_DETAIL_LOG_DIR", None)
        for guard in guards:
            case.enterContext(mock.patch.object(guard, "DETAIL_LOG_DIR", self.folder))
            if not guard._is_root():
                case.enterContext(mock.patch.object(guard, "_is_root", return_value=True))

    def env(self) -> dict:
        return {"SPECTRANOX_DETAIL_LOG_DIR": str(self.folder)}

    def text(self) -> str:
        """Everything in the log (the older file first)."""
        out = ""
        for path in (self.older, self.path):
            try:
                out += path.read_text(encoding="utf-8")
            except OSError:
                pass
        return out

    def lines(self) -> list[str]:
        return self.text().splitlines()

    def clear(self) -> None:
        for path in (self.older, self.path):
            try:
                path.unlink()
            except OSError:
                pass


def _names_in(node) -> set:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


# Attributes of an exception that hold the system's or a server's own words (".code", ".errno",
# ".status" are for decisions and are not listed; ".message" is not listed either: the
# project's own exceptions keep their fixed plain sentence there).
_TEXT_ATTRS = ("strerror", "args", "filename", "filename2", "reason", "msg", "output", "stderr", "stdout",
               "doc", "__str__", "__repr__", "__cause__", "__context__", "__traceback__", "with_traceback")
_TEXT_CALLS = ("str", "repr", "format", "print", "ascii")
# Functions that show or keep what they are given: handing them the exception itself is
# turning it into text.
_SINK_NAME = re.compile(r"(?i)^_?(?:log(?:_\w+)?|warn(?:ing)?|error|info|debug|critical|exception|fail|fatal|die|"
                        r"abort|say|echo|notify|emit|exit|quit|write|writelines|perror|print\w*)$")
_CLASS_NAME = re.compile(r"^[A-Z]\w*$")
_TRACE_CALLS = ("format_exc", "format_exception", "format_exception_only", "print_exc", "print_exception",
                "format_tb", "print_tb", "exc_info", "format_stack")


def _call_name(node) -> str:
    func = node.func
    return func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")


def exception_text_uses(source: str, allowed_calls=("detail_log", "_detail", "_exc_text"), strict=False) -> list[str]:
    """Where *source* (Python) turns a caught exception into text. Inside a call to one of
    *allowed_calls* (the way to the detail log) it is fine and is not listed. Found are, for
    the name bound by "except ... as name" and for names it is copied to (e2 = exc):

    - an f-string, str(), repr(), format(), print(), "%" and "+" with a text, map(str, ...)
    - the attributes that hold the system's own words: .strerror, .args, .filename, .reason,
      .msg, .output, .stderr, .__str__() ... (also through getattr), and type(exc).__name__
    - the exception handed to something that shows or keeps it: a function with a name like
      log, warn, fail, write, exit; sys.exit(exc); raise Something(exc)
    - in ANY handler, named or not: traceback.format_exc() and its relatives, sys.exc_info()

    With *strict* every other call that is handed the exception is listed too.
    Returns "line N: the code". A net, not a proof: an exception that travels through a
    helper's return value or an object's attribute slips through."""
    tree = ast.parse(source)
    parents: dict = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent

    def inside_allowed(node, stop) -> bool:
        while node is not None and node is not stop:
            if isinstance(node, ast.Call) and _call_name(node) in allowed_calls:
                return True
            node = parents.get(node)
        return False

    found: list[tuple[int, str]] = []

    def note(node, handler, fallback) -> None:
        if inside_allowed(node, handler):
            return
        line = getattr(node, "lineno", handler.lineno)
        item = (line, f"line {line}: {ast.get_source_segment(source, node) or fallback}"[:160])
        if item not in found:
            found.append(item)

    for handler in (n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler)):
        names = {handler.name} if handler.name else set()
        grew = True
        while grew and names:                 # e2 = exc; e3 = e2
            grew = False
            for node in ast.walk(handler):
                if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Name)
                        and node.value.id in names):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id not in names:
                            names.add(target.id)
                            grew = True

        def is_exc(node) -> bool:
            return isinstance(node, ast.Name) and node.id in names

        def holds(node) -> bool:
            return bool(names & _names_in(node))

        for node in ast.walk(handler):
            hit = False
            if isinstance(node, ast.Call):
                name = _call_name(node)
                func = node.func
                args = list(node.args) + [k.value for k in node.keywords]
                if name in _TRACE_CALLS and (isinstance(func, ast.Attribute) or name in ("format_exc", "exc_info")):
                    hit = True                                        # traceback.format_exc(), sys.exc_info()
                elif not names:
                    hit = False
                elif isinstance(func, ast.Name) and name in _TEXT_CALLS:
                    hit = any(holds(a) for a in args)
                elif isinstance(func, ast.Attribute) and name == "format":
                    hit = any(holds(a) for a in args)
                elif isinstance(func, ast.Name) and name == "map" and args:
                    hit = (isinstance(args[0], ast.Name) and args[0].id in _TEXT_CALLS
                           and any(holds(a) for a in args[1:]))
                elif isinstance(func, ast.Name) and name == "getattr" and len(args) >= 2:
                    hit = (is_exc(args[0]) and isinstance(args[1], ast.Constant)
                           and args[1].value in _TEXT_ATTRS)
                elif any(is_exc(a) for a in args):
                    raised = (isinstance(parents.get(node), ast.Raise) and parents[node].exc is node
                              and bool(_CLASS_NAME.match(name or "")))          # raise Something(exc)
                    hit = bool(strict or raised or _SINK_NAME.match(name or ""))
                    if name in ("isinstance", "issubclass", "type", "id", "getattr", "hasattr"):
                        hit = False
            elif not names:
                continue
            elif isinstance(node, ast.FormattedValue):
                hit = holds(node.value)
            elif isinstance(node, ast.Attribute):
                if is_exc(node.value) and node.attr in _TEXT_ATTRS:
                    hit = True
                elif node.attr in ("__name__", "__qualname__"):
                    inner = node.value                                # type(exc).__name__, exc.__class__.__name__
                    hit = ((isinstance(inner, ast.Call) and _call_name(inner) == "type" and inner.args
                            and is_exc(inner.args[0]))
                           or (isinstance(inner, ast.Attribute) and inner.attr == "__class__"
                               and is_exc(inner.value)))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
                hit = holds(node.right) and isinstance(node.left, (ast.Constant, ast.JoinedStr))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                hit = is_exc(node.left) or is_exc(node.right)
            if hit:
                note(node, handler, handler.name or "except")
    return [text for _line, text in sorted(found)]
