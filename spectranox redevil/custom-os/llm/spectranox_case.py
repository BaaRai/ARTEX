#!/usr/bin/env python3
"""Spectranox evidence locker: an encrypted case file for a security engagement.

While a case is active, every command typed in a recorded terminal, every tool the AI runs,
every screenshot and every piece of loot is written, with its time, into one case folder:

    <cases>/<case id>/case.json     who may read it: public keys, and the private keys locked
                                    with the passphrase (scrypt + ChaCha20-Poly1305)
    <cases>/<case id>/log.bin       the records, one sealed frame each, chained by SHA-256
    <cases>/<case id>/blobs/        large outputs and files, each encrypted with its own key
    <cases>/<case id>/seals.jsonl   signed statements of the chain head (made on every report)

Writing needs no secret: a record is sealed to the case's public key (X25519, a fresh key
pair per record, HKDF-SHA256, ChaCha20-Poly1305). Only reading needs the passphrase, so a
laptop taken in the middle of an engagement gives nothing away, and nothing secret has to
stay unlocked while the work goes on.

Every frame carries the hash of the frame before it. A record that is changed, removed or
moved breaks the chain; `verify` finds that without the passphrase. A seal signs the chain
head (Ed25519), so records added later cannot pass as part of an earlier report.

The report (findings, CVSS, ATT&CK, remediation) is written by spectranox_case_report.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

FORMAT = 1
FRAME_MAGIC = b"SPXR"
BLOB_MAGIC = b"SPXB"
BLOB_CHUNK = 1024 * 1024
INLINE_MAX = 48 * 1024            # larger text goes to a blob
OUTPUT_MAX = 16 * 1024 * 1024     # per command; the rest is counted, not kept
FILE_MAX = 512 * 1024 * 1024
PASSPHRASE_MIN = 8
SCRYPT_N = 2 ** 15
EVIDENCE_KINDS = ("command", "tool", "file", "note")
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
SCREENSHOT_NAME = re.compile(r"screen ?shot|^shot[-_ ]|^scrot|^capture", re.I)
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$")
OWN_COMMAND = re.compile(r"^\s*(sudo\s+)?(spectranox\s+case|spectranox-case)\b")


class CaseError(Exception):
    """A problem the user can act on. The text is safe to show as it is."""


# --------------------------------------------------------------------------------------
# Places
# --------------------------------------------------------------------------------------

def _user_home() -> Path:
    """The home of the person at the keyboard, also under sudo."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            import pwd
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except Exception:
            pass
    return Path.home()


def cases_root() -> Path:
    env = os.environ.get("SPECTRANOX_CASES_DIR")
    return Path(env) if env else _user_home() / ".local" / "share" / "spectranox" / "cases"


def state_dir() -> Path:
    env = os.environ.get("SPECTRANOX_CASE_STATE")
    return Path(env) if env else _user_home() / ".local" / "state" / "spectranox" / "case"


def reports_root() -> Path:
    env = os.environ.get("SPECTRANOX_CASE_REPORTS")
    return Path(env) if env else _user_home() / "Documents" / "Spectranox Reports"


def _own(path: Path) -> None:
    """Under sudo, give what was written to the person, not to root."""
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("SUDO_UID"):
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "-1")))
    except Exception:
        pass


def _mkdir_private(path: Path) -> None:
    made = []
    p = path
    while not p.exists():
        made.append(p)
        p = p.parent
    path.mkdir(parents=True, exist_ok=True)
    for m in made:
        try:
            os.chmod(m, 0o700)
        except OSError:
            pass
        _own(m)


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp%d" % os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    _own(path)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# --------------------------------------------------------------------------------------
# Encryption
# --------------------------------------------------------------------------------------

_CRYPTO: dict[str, Any] = {}


def _crypto() -> dict[str, Any]:
    if _CRYPTO:
        return _CRYPTO
    try:
        from cryptography.exceptions import InvalidSignature, InvalidTag
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except Exception:
        raise CaseError("The evidence locker cannot start: the encryption part of the system is missing. "
                        "Update or reinstall Spectranox OS.") from None
    _CRYPTO.update(InvalidTag=InvalidTag, InvalidSignature=InvalidSignature, hashes=hashes,
                   serialization=serialization, Ed25519PrivateKey=Ed25519PrivateKey,
                   Ed25519PublicKey=Ed25519PublicKey, X25519PrivateKey=X25519PrivateKey,
                   X25519PublicKey=X25519PublicKey, AEAD=ChaCha20Poly1305, HKDF=HKDF, Scrypt=Scrypt)
    return _CRYPTO


def _raw_public(key: Any) -> bytes:
    ser = _crypto()["serialization"]
    return key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def _raw_private(key: Any) -> bytes:
    ser = _crypto()["serialization"]
    return key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())


def _record_key(shared: bytes, eph_pub: bytes, seal_pub: bytes) -> bytes:
    c = _crypto()
    return c["HKDF"](algorithm=c["hashes"].SHA256(), length=32, salt=None,
                     info=b"spectranox-case-record-v1" + eph_pub + seal_pub).derive(shared)


def _passphrase_key(passphrase: str, salt: bytes, n: int) -> bytes:
    return _crypto()["Scrypt"](salt=salt, length=32, n=n, r=8, p=1).derive(passphrase.encode("utf-8"))


def _wrap_secret(passphrase: str, case_id: str, secret: dict[str, str]) -> dict[str, Any]:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = _passphrase_key(passphrase, salt, SCRYPT_N)
    ct = _crypto()["AEAD"](key).encrypt(nonce, json.dumps(secret).encode(), case_id.encode())
    return {"kdf": "scrypt", "n": SCRYPT_N, "r": 8, "p": 1, "salt": _b64(salt), "nonce": _b64(nonce),
            "data": _b64(ct)}


def _unwrap_secret(passphrase: str, case_id: str, wrapped: dict[str, Any]) -> dict[str, str]:
    c = _crypto()
    try:
        key = _passphrase_key(passphrase, _unb64(wrapped["salt"]), int(wrapped["n"]))
        plain = c["AEAD"](key).decrypt(_unb64(wrapped["nonce"]), _unb64(wrapped["data"]), case_id.encode())
        return json.loads(plain)
    except c["InvalidTag"]:
        raise CaseError("That passphrase does not open this case.") from None
    except (KeyError, ValueError, TypeError):
        raise CaseError("The case file is damaged: its key part cannot be read.") from None


# --------------------------------------------------------------------------------------
# The log: frames and the chain
# --------------------------------------------------------------------------------------

def _genesis(case_id: str) -> bytes:
    return hashlib.sha256(b"spectranox-case:" + case_id.encode()).digest()


def _iter_frames(log_path: Path) -> Iterator[tuple[int, bytes, bytes]]:
    """(offset, body, frame hash) of every complete frame. Stops at a cut-off last frame;
    raises CaseError when the file holds something that is not a frame."""
    if not log_path.exists():
        return
    with log_path.open("rb") as f:
        offset = 0
        while True:
            head = f.read(8)
            if not head:
                return
            if len(head) < 8:
                return                              # cut off in the middle of a frame header
            if head[:4] != FRAME_MAGIC:
                raise CaseError("The case file is damaged: a record is not in the expected form.")
            (length,) = struct.unpack(">I", head[4:])
            body = f.read(length)
            if len(body) < length:
                return                              # cut off in the middle of a frame
            yield offset, body, hashlib.sha256(head + body).digest()
            offset += 8 + length


def verify_chain(case_dir: Path) -> dict[str, Any]:
    """Check the chain without the passphrase. Never raises for a damaged file."""
    case_dir = Path(case_dir)
    out: dict[str, Any] = {"ok": False, "records": 0, "head": "", "problems": [], "seals": 0, "heads": []}
    try:
        header = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
        case_id = header["id"]
    except Exception:
        out["problems"].append("The case description cannot be read.")
        return out
    prev = _genesis(case_id)
    count, end = 0, 0
    heads: list[str] = []
    log_path = case_dir / "log.bin"
    try:
        for offset, body, digest in _iter_frames(log_path):
            count += 1
            if len(body) < 76 or body[:32] != prev:
                out["problems"].append(f"Record {count} does not follow the record before it: "
                                       f"something was changed, removed or moved.")
                break
            prev = digest
            heads.append(digest.hex())
            end = offset + 8 + len(body)
    except CaseError as exc:
        out["problems"].append(str(exc))
    try:
        size = log_path.stat().st_size if log_path.exists() else 0
    except OSError:
        size = end
    if size != end and not out["problems"]:
        out["problems"].append("The last record is cut off (the computer may have stopped while writing it).")
    out.update(records=count, head=prev.hex(), heads=heads)
    # The seals: each must be signed by the case's key and name a point the chain really passed.
    seals_path = case_dir / "seals.jsonl"
    if seals_path.exists():
        try:
            c = _crypto()
            pub = c["Ed25519PublicKey"].from_public_bytes(_unb64(header["sign_public"]))
            for line in seals_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                out["seals"] += 1
                try:
                    seal = json.loads(line)
                    pub.verify(_unb64(seal["sig"]), _seal_message(case_id, seal["seq"], seal["head"], seal["ts"]))
                except Exception:
                    out["problems"].append(f"Seal {out['seals']} is not signed by this case's key.")
                    continue
                seq = int(seal["seq"])
                if seq > count or (seq > 0 and heads[seq - 1] != seal["head"]) or \
                        (seq == 0 and seal["head"] != _genesis(case_id).hex()):
                    out["problems"].append(f"Seal {out['seals']} (made {seal['ts']}) no longer matches the "
                                           f"records: records from before that seal were changed or removed.")
        except CaseError as exc:
            out["problems"].append(str(exc))
        except Exception:
            out["problems"].append("The seals cannot be read.")
    out["ok"] = not out["problems"]
    return out


def _seal_message(case_id: str, seq: Any, head: str, ts: str) -> bytes:
    return f"spectranox-case-seal|{case_id}|{int(seq)}|{head}|{ts}".encode()


class _Lock:
    """One writer at a time for a case, across terminals."""

    def __init__(self, path: Path):
        self.path = path
        self.fh: Any = None

    def __enter__(self) -> "_Lock":
        self.fh = open(self.path, "a+b")
        try:
            import fcntl
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
        except ImportError:                          # not a POSIX system
            import msvcrt
            self.fh.seek(0)
            for _ in range(600):
                try:
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
        return self

    def __exit__(self, *exc: Any) -> None:
        try:
            try:
                import fcntl
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
            except ImportError:
                import msvcrt
                self.fh.seek(0)
                try:
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            self.fh.close()


# --------------------------------------------------------------------------------------
# A case: writing (no secret) and reading (passphrase)
# --------------------------------------------------------------------------------------

def _load_header(case_dir: Path) -> dict[str, Any]:
    try:
        header = json.loads((Path(case_dir) / "case.json").read_text(encoding="utf-8"))
        if not isinstance(header, dict) or header.get("format") != FORMAT or not header.get("id"):
            raise ValueError
        return header
    except FileNotFoundError:
        raise CaseError("That case does not exist on this computer.") from None
    except Exception:
        raise CaseError("That case cannot be opened: its description is damaged or from a newer version.") from None


class CaseWriter:
    """Adds records to a case. Needs no passphrase."""

    def __init__(self, case_dir: Path):
        self.dir = Path(case_dir)
        self.header = _load_header(self.dir)
        self.id: str = self.header["id"]
        self.label: str = self.header.get("label", self.id)
        try:
            self._seal_pub_raw = _unb64(self.header["seal_public"])
            self._seal_pub = _crypto()["X25519PublicKey"].from_public_bytes(self._seal_pub_raw)
        except CaseError:
            raise
        except Exception:
            raise CaseError("That case cannot be opened: its description is damaged.") from None
        self.log_path = self.dir / "log.bin"
        self.blob_dir = self.dir / "blobs"

    # -- the chain head ---------------------------------------------------------------

    def _head(self) -> tuple[int, bytes]:
        """(number of records, hash of the last one); call with the lock held."""
        size = self.log_path.stat().st_size if self.log_path.exists() else 0
        try:
            head = json.loads((self.dir / "head.json").read_text(encoding="utf-8"))
            if int(head["size"]) == size:
                return int(head["seq"]), bytes.fromhex(head["hash"])
        except Exception:
            pass
        seq, prev, end = 0, _genesis(self.id), 0
        for offset, body, digest in _iter_frames(self.log_path):
            seq, prev, end = seq + 1, digest, offset + 8 + len(body)
        if end != size:                              # a frame cut off by a crash: drop the fragment
            with self.log_path.open("r+b") as f:
                f.truncate(end)
        return seq, prev

    def count(self) -> int:
        with _Lock(self.dir / "lock"):
            return self._head()[0]

    # -- records ----------------------------------------------------------------------

    def append(self, kind: str, fields: dict[str, Any], ts: str | None = None) -> int:
        """Seal one record to the case and chain it. Returns its number."""
        c = _crypto()
        with _Lock(self.dir / "lock"):
            seq, prev = self._head()
            record = {"seq": seq + 1, "ts": ts or now_iso(), "kind": kind}
            record.update(fields)
            plain = b"\x01" + zlib.compress(json.dumps(record, ensure_ascii=False).encode("utf-8"), 6)
            eph = c["X25519PrivateKey"].generate()
            eph_pub = _raw_public(eph.public_key())
            key = _record_key(eph.exchange(self._seal_pub), eph_pub, self._seal_pub_raw)
            nonce = secrets.token_bytes(12)
            body = prev + eph_pub + nonce + c["AEAD"](key).encrypt(nonce, plain, prev)
            frame = FRAME_MAGIC + struct.pack(">I", len(body)) + body
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, frame)
                os.fsync(fd)
            finally:
                os.close(fd)
            _own(self.log_path)
            _write_private(self.dir / "head.json", json.dumps(
                {"seq": seq + 1, "hash": hashlib.sha256(frame).hexdigest(),
                 "size": self.log_path.stat().st_size}).encode())
            return seq + 1

    # -- blobs ------------------------------------------------------------------------

    def put_blob(self, source: bytes | Path, compress: bool = False) -> dict[str, Any]:
        """Encrypt data or a file into blobs/ with a key of its own; the returned reference
        (which holds that key) belongs inside a sealed record."""
        aead_cls = _crypto()["AEAD"]
        _mkdir_private(self.blob_dir)
        key, prefix = secrets.token_bytes(32), secrets.token_bytes(4)
        aead = aead_cls(key)
        name = secrets.token_hex(12) + ".bin"
        path = self.blob_dir / name
        plain_hash, cipher_hash = hashlib.sha256(), hashlib.sha256()
        packer = zlib.compressobj(6) if compress else None
        size = 0

        def chunks() -> Iterator[bytes]:
            nonlocal size
            if isinstance(source, (bytes, bytearray)):
                data = bytes(source)
                size = len(data)
                plain_hash.update(data)
                for i in range(0, len(data), BLOB_CHUNK):
                    yield data[i:i + BLOB_CHUNK]
            else:
                with Path(source).open("rb") as src:
                    while True:
                        piece = src.read(BLOB_CHUNK)
                        if not piece:
                            break
                        size += len(piece)
                        plain_hash.update(piece)
                        yield piece

        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            def emit(data: bytes) -> None:
                cipher_hash.update(data)
                out.write(data)

            emit(BLOB_MAGIC + prefix)
            counter = 0
            pending = b""

            def seal(piece: bytes, final: bool) -> None:
                nonlocal counter
                ct = aead.encrypt(prefix + struct.pack(">Q", counter), piece, b"\x01" if final else b"\x00")
                emit(struct.pack(">I", len(ct)) + ct)
                counter += 1

            for piece in chunks():
                if packer is not None:
                    piece = packer.compress(piece)
                pending += piece
                while len(pending) > BLOB_CHUNK:
                    seal(pending[:BLOB_CHUNK], False)
                    pending = pending[BLOB_CHUNK:]
            if packer is not None:
                pending += packer.flush()
                while len(pending) > BLOB_CHUNK:
                    seal(pending[:BLOB_CHUNK], False)
                    pending = pending[BLOB_CHUNK:]
            seal(pending, True)
            out.flush()
            os.fsync(out.fileno())
        _own(path)
        return {"blob": name, "key": _b64(key), "size": size, "sha256": plain_hash.hexdigest(),
                "csha256": cipher_hash.hexdigest(), "z": bool(compress)}

    def text_fields(self, text: str, name: str = "output") -> dict[str, Any]:
        """A text as record fields: inline when small, else a compressed blob plus its start."""
        raw = text.encode("utf-8", "replace")
        if len(raw) <= INLINE_MAX:
            return {name: text}
        return {name + "_head": text[:4000], name + "_blob": self.put_blob(raw, compress=True)}

    # -- what gets captured -------------------------------------------------------------

    def capture_command(self, command: str, output: str, exit_code: int | None, cwd: str = "",
                        started: str | None = None, ended: str | None = None, source: str = "shell",
                        raw_sha256: str = "", truncated: int = 0, session: str = "") -> int:
        fields: dict[str, Any] = {"command": command, "exit": exit_code, "cwd": cwd, "source": source,
                                  "started": started or now_iso(), "ended": ended or now_iso()}
        fields.update(self.text_fields(output))
        if raw_sha256:
            fields["raw_sha256"] = raw_sha256
        if truncated:
            fields["truncated_bytes"] = truncated
        if session:
            fields["session"] = session
        return self.append("command", fields, ts=fields["started"])

    def capture_tool(self, tool: str, args: dict[str, Any], output: str, label: str = "") -> int:
        fields: dict[str, Any] = {"tool": tool, "args": _jsonable(args), "label": label, "source": "ai"}
        fields.update(self.text_fields(output))
        return self.append("tool", fields)

    def add_note(self, text: str, loot: bool = False) -> int:
        return self.append("note", {"text": text, "loot": bool(loot)})

    def add_file(self, path: Path, kind: str = "file", note: str = "", finding: str = "") -> int:
        path = Path(path)
        try:
            st = path.stat()
            if not path.is_file():
                raise CaseError(f"{path} is not a file.")
        except OSError:
            raise CaseError(f"{path} cannot be read.") from None
        if st.st_size > FILE_MAX:
            raise CaseError(f"{path.name} is larger than {FILE_MAX // (1024 * 1024)} MB and was not added.")
        try:
            ref = self.put_blob(path)
        except OSError:
            raise CaseError(f"{path} cannot be read.") from None
        fields = {"filekind": kind, "name": path.name, "origin": str(path), "note": note, "file": ref,
                  "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")
                  .replace("+00:00", "Z")}
        if finding:
            fields["finding"] = finding
        return self.append("file", fields)


def _jsonable(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return json.loads(json.dumps(value, default=str))


class CaseReader(CaseWriter):
    """Opens a case with its passphrase: reads, signs seals, changes the passphrase."""

    def __init__(self, case_dir: Path, passphrase: str):
        super().__init__(case_dir)
        c = _crypto()
        secret = _unwrap_secret(passphrase, self.id, self.header.get("secret") or {})
        try:
            self._seal_priv = c["X25519PrivateKey"].from_private_bytes(_unb64(secret["seal"]))
            self._sign_priv = c["Ed25519PrivateKey"].from_private_bytes(_unb64(secret["sign"]))
        except Exception:
            raise CaseError("The case file is damaged: its key part cannot be read.") from None

    def records(self) -> list[dict[str, Any]]:
        """Every record, in order, after checking the chain. A broken chain stops the read."""
        c = _crypto()
        prev = _genesis(self.id)
        out: list[dict[str, Any]] = []
        for _offset, body, digest in _iter_frames(self.log_path):
            n = len(out) + 1
            if len(body) < 76 or body[:32] != prev:
                raise CaseError(f"Record {n} of this case does not follow the record before it: the case "
                                f"was changed outside the locker. Run: spectranox case verify")
            eph_pub, nonce = body[32:64], body[64:76]
            try:
                shared = self._seal_priv.exchange(c["X25519PublicKey"].from_public_bytes(eph_pub))
                plain = c["AEAD"](_record_key(shared, eph_pub, self._seal_pub_raw)).decrypt(nonce, body[76:], prev)
                record = json.loads(zlib.decompress(plain[1:]))
            except Exception:
                raise CaseError(f"Record {n} of this case cannot be read: it was changed or was not written "
                                f"by the locker. Run: spectranox case verify") from None
            record["seq"] = n                        # the place in the chain is the truth
            record["_hash"] = digest.hex()
            out.append(record)
            prev = digest
        return out

    def read_blob(self, ref: dict[str, Any]) -> bytes:
        c = _crypto()
        name = str(ref.get("blob", ""))
        if not re.fullmatch(r"[0-9a-f]{24}\.bin", name):
            raise CaseError("A stored file of this case cannot be found.")
        try:
            raw = (self.blob_dir / name).read_bytes()
        except OSError:
            raise CaseError("A stored file of this case is missing.") from None
        if hashlib.sha256(raw).hexdigest() != ref.get("csha256") or raw[:4] != BLOB_MAGIC:
            raise CaseError("A stored file of this case was changed outside the locker.")
        aead = c["AEAD"](_unb64(ref["key"]))
        prefix, pos, counter, parts, final_seen = raw[4:8], 8, 0, [], False
        try:
            while pos < len(raw):
                (length,) = struct.unpack(">I", raw[pos:pos + 4])
                ct = raw[pos + 4:pos + 4 + length]
                pos += 4 + length
                final = pos >= len(raw)
                parts.append(aead.decrypt(prefix + struct.pack(">Q", counter), ct, b"\x01" if final else b"\x00"))
                final_seen = final
                counter += 1
        except Exception:
            raise CaseError("A stored file of this case was changed outside the locker.") from None
        if not final_seen:
            raise CaseError("A stored file of this case is cut off.")
        data = b"".join(parts)
        if ref.get("z"):
            data = zlib.decompress(data)
        if hashlib.sha256(data).hexdigest() != ref.get("sha256"):
            raise CaseError("A stored file of this case was changed outside the locker.")
        return data

    def text_of(self, record: dict[str, Any], name: str = "output") -> str:
        if name in record:
            return str(record[name] or "")
        ref = record.get(name + "_blob")
        if isinstance(ref, dict):
            return self.read_blob(ref).decode("utf-8", "replace")
        return ""

    def seal(self) -> dict[str, Any]:
        """Sign the chain head as it is now and keep the statement beside the log."""
        with _Lock(self.dir / "lock"):
            seq, prev = self._head()
        seal = {"ts": now_iso(), "seq": seq, "head": prev.hex()}
        seal["sig"] = _b64(self._sign_priv.sign(_seal_message(self.id, seq, seal["head"], seal["ts"])))
        path = self.dir / "seals.jsonl"
        with _Lock(self.dir / "lock"):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(seal) + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        _own(path)
        return seal

    def key_fingerprint(self) -> str:
        return hashlib.sha256(_unb64(self.header["sign_public"])).hexdigest()[:32]

    def change_passphrase(self, new_passphrase: str) -> None:
        secret = {"seal": _b64(_raw_private(self._seal_priv)), "sign": _b64(_raw_private(self._sign_priv))}
        header = dict(self.header)
        header["secret"] = _wrap_secret(new_passphrase, self.id, secret)
        _write_private(self.dir / "case.json", json.dumps(header, indent=2).encode())
        self.header = header


def create_case(label: str, passphrase: str, meta: dict[str, Any] | None = None) -> CaseWriter:
    label = (label or "").strip()
    if not LABEL_RE.match(label):
        raise CaseError("A case name is 1 to 60 letters, digits, spaces, dots, dashes or underscores, "
                        "and starts with a letter or digit.")
    if len(passphrase) < PASSPHRASE_MIN:
        raise CaseError(f"The passphrase needs at least {PASSPHRASE_MIN} characters.")
    if find_case(label, quiet=True) is not None:
        raise CaseError(f'A case named "{label}" already exists. Pick another name, or continue it with: '
                        f'spectranox case use "{label}"')
    c = _crypto()
    case_id = datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + secrets.token_hex(3)
    case_dir = cases_root() / case_id
    _mkdir_private(case_dir)
    seal_priv, sign_priv = c["X25519PrivateKey"].generate(), c["Ed25519PrivateKey"].generate()
    header = {
        "format": FORMAT, "id": case_id, "label": label, "created": now_iso(),
        "seal_public": _b64(_raw_public(seal_priv.public_key())),
        "sign_public": _b64(_raw_public(sign_priv.public_key())),
        "secret": _wrap_secret(passphrase, case_id, {"seal": _b64(_raw_private(seal_priv)),
                                                     "sign": _b64(_raw_private(sign_priv))}),
    }
    _write_private(case_dir / "case.json", json.dumps(header, indent=2).encode())
    writer = CaseWriter(case_dir)
    writer.append("meta", {"meta": dict(meta or {}, label=label)})
    return writer


def list_cases() -> list[dict[str, Any]]:
    out = []
    root = cases_root()
    if not root.is_dir():
        return out
    for child in sorted(root.iterdir()):
        try:
            header = _load_header(child)
        except CaseError:
            continue
        out.append({"id": header["id"], "label": header.get("label", ""), "created": header.get("created", ""),
                    "dir": child})
    return out


def find_case(name: str, quiet: bool = False) -> Path | None:
    name = (name or "").strip()
    matches = [c for c in list_cases() if name and (c["id"] == name or c["label"].lower() == name.lower())]
    if len(matches) == 1:
        return matches[0]["dir"]
    if quiet:
        return None
    if not matches:
        raise CaseError(f'There is no case named "{name}". See the cases with: spectranox case list')
    raise CaseError(f'More than one case is named "{name}". Use its id from: spectranox case list')


# --------------------------------------------------------------------------------------
# The active case
# --------------------------------------------------------------------------------------

def set_active(case_dir: Path, auto: bool = True) -> None:
    header = _load_header(case_dir)
    _mkdir_private(state_dir())
    _write_private(state_dir() / "active.json", json.dumps(
        {"dir": str(case_dir), "id": header["id"], "label": header.get("label", ""), "since": now_iso()}).encode())
    marker = state_dir() / "auto"
    if auto:
        _write_private(marker, b"1\n")
    elif marker.exists():
        marker.unlink()


def clear_active() -> None:
    for name in ("active.json", "auto"):
        try:
            (state_dir() / name).unlink()
        except OSError:
            pass


def active_info() -> dict[str, Any] | None:
    env = os.environ.get("SPECTRANOX_CASE")
    if env:
        path = Path(env) if os.sep in env or "/" in env else find_case(env, quiet=True)
        if path and (Path(path) / "case.json").exists():
            return {"dir": str(path)}
    try:
        info = json.loads((state_dir() / "active.json").read_text(encoding="utf-8"))
        if (Path(info["dir"]) / "case.json").exists():
            return info
    except Exception:
        pass
    return None


def active_writer() -> CaseWriter | None:
    """The writer of the active case, or None. Never raises: capture must not break a tool."""
    if os.environ.get("SPECTRANOX_CASE_OFF"):
        return None
    try:
        info = active_info()
        return CaseWriter(Path(info["dir"])) if info else None
    except Exception:
        return None


def capture_tool(tool: str, args: dict[str, Any], output: Any, label: str = "") -> bool:
    """Hook for the AI's tool runs. Silent and safe: returns False when nothing was written."""
    try:
        writer = active_writer()
        if writer is None:
            return False
        writer.capture_tool(str(tool or ""), args if isinstance(args, dict) else {"args": args},
                            "" if output is None else str(output), str(label or ""))
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------------------
# Terminal text
# --------------------------------------------------------------------------------------

_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ESC_OTHER = re.compile(r"\x1b[PX^_][^\x1b]*\x1b\\|\x1b[()*+][0-9A-Za-z]|\x1b[=>78DEHMNOZc]")
_CTRL = re.compile(r"[\x00-\x07\x0b\x0c\x0e-\x1f\x7f]")


def clean_terminal_text(raw: bytes | str) -> str:
    """What a person would read on the screen: no colour codes, no cursor moves; a line that was
    redrawn (a progress bar) keeps its last state."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw
    text = _OSC.sub("", text)
    text = _CSI.sub("", text)
    text = _ESC_OTHER.sub("", text)
    text = text.replace("\r\n", "\n")
    lines = []
    for line in text.split("\n"):
        if "\r" in line:
            parts = [p for p in line.split("\r") if p]
            line = parts[-1] if parts else ""
        while "\x08" in line:
            new = re.sub(r"[^\x08]\x08", "", line, count=1)
            if new == line:
                line = line.replace("\x08", "")
                break
            line = new
        lines.append(_CTRL.sub("", line).rstrip())
    return "\n".join(lines).strip("\n")


# --------------------------------------------------------------------------------------
# The recorded terminal
# --------------------------------------------------------------------------------------

MARK = b"\x1b]7771;"


class MarkerFilter:
    """Splits the shell's output stream into what the user should see and the recorder's own
    marks. A mark counts only with this session's token, so a file that is printed to the
    screen cannot forge a command record."""

    def __init__(self, token: str):
        self.token = token.encode()
        self.buf = b""

    def feed(self, data: bytes) -> list[tuple]:
        self.buf += data
        events: list[tuple] = []
        while True:
            i = self.buf.find(MARK)
            if i < 0:
                keep = 0
                for k in range(min(len(MARK) - 1, len(self.buf)), 0, -1):
                    if self.buf.endswith(MARK[:k]):
                        keep = k
                        break
                if len(self.buf) > keep:
                    events.append(("out", self.buf[:len(self.buf) - keep]))
                self.buf = self.buf[len(self.buf) - keep:]
                return events
            if i > 0:
                events.append(("out", self.buf[:i]))
                self.buf = self.buf[i:]
            j = self.buf.find(b"\x07")
            if j < 0:
                if len(self.buf) > 1024 * 1024:      # not a mark of ours: let it through
                    events.append(("out", self.buf))
                    self.buf = b""
                return events
            body, self.buf = self.buf[len(MARK):j], self.buf[j + 1:]
            parts = body.split(b";")
            try:
                if parts[0] != self.token:
                    raise ValueError
                if parts[1] == b"C":
                    events.append(("C", base64.b64decode(parts[2]).decode("utf-8", "replace")))
                elif parts[1] == b"D":
                    events.append(("D", int(parts[2]), base64.b64decode(parts[3]).decode("utf-8", "replace")))
                else:
                    raise ValueError
            except Exception:
                events.append(("out", MARK + body + b"\x07"))


_ZSH_RC = r"""
if [ -n "$SPX_REAL_ZDOTDIR" ]; then ZDOTDIR="$SPX_REAL_ZDOTDIR"; else unset ZDOTDIR; fi
unset SPX_REAL_ZDOTDIR
[ -f "${ZDOTDIR:-$HOME}/.zshrc" ] && source "${ZDOTDIR:-$HOME}/.zshrc"
__spx_b64() { printf %s "$1" | base64 | tr -d '\n' }
__spx_preexec() { printf '\033]7771;__TOKEN__;C;%s\a' "$(__spx_b64 "$1")" }
__spx_precmd() { local e=$?; printf '\033]7771;__TOKEN__;D;%s;%s\a' "$e" "$(__spx_b64 "$PWD")"; return $e }
preexec_functions=(__spx_preexec $preexec_functions)
precmd_functions=(__spx_precmd $precmd_functions)
"""

_ZSH_ENV = r"""
[ -f "${SPX_REAL_ZDOTDIR:-$HOME}/.zshenv" ] && source "${SPX_REAL_ZDOTDIR:-$HOME}/.zshenv"
"""

_BASH_RC = r"""
[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"
__spx_pre() { local c; c=$(HISTTIMEFORMAT= builtin history 1 | sed 's/^ *[0-9]* *//'); printf '\033]7771;__TOKEN__;C;%s\a' "$(printf %s "$c" | base64 | tr -d '\n')"; }
__spx_post() { local e=$?; printf '\033]7771;__TOKEN__;D;%s;%s\a' "$e" "$(printf %s "$PWD" | base64 | tr -d '\n')"; return $e; }
HISTCONTROL=
PS0='$(__spx_pre)'"$PS0"
if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
  PROMPT_COMMAND=(__spx_post "${PROMPT_COMMAND[@]}")
else
  PROMPT_COMMAND="__spx_post${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
fi
"""


def _pick_shell(shell: str | None) -> tuple[str, str]:
    candidates = [shell, os.environ.get("SHELL"), "/bin/zsh", "/usr/bin/zsh", "/bin/bash", "/usr/bin/bash"]
    for cand in candidates:
        if not cand:
            continue
        base = os.path.basename(cand)
        kind = "zsh" if base == "zsh" else "bash" if base == "bash" else ""
        path = cand if os.path.isabs(cand) else shutil.which(cand)
        if kind and path and os.access(path, os.X_OK):
            return path, kind
    raise CaseError("The recorded terminal works with the zsh and bash shells, and neither was found.")


def screenshot_dirs() -> list[Path]:
    home = _user_home()
    return [home / "Pictures" / "Screenshots", home / "Pictures", home / "Desktop", home]


def import_new_screenshots(writer: CaseWriter, since: float) -> int:
    """Take screenshots made since the case became active (by the screenshot key or a tool) into
    the case. A picture is taken once; the original stays where it is."""
    seen_path = writer.dir / "seen.json"
    try:
        seen = set(json.loads(seen_path.read_text(encoding="utf-8")))
    except Exception:
        seen = set()
    added = 0
    for folder in screenshot_dirs():
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_file() or not entry.name.lower().endswith(IMAGE_SUFFIXES):
                    continue
                if folder.name != "Screenshots" and not SCREENSHOT_NAME.search(entry.name):
                    continue
                st = entry.stat()
                if st.st_mtime < since or time.time() - st.st_mtime < 1.0:   # still being written
                    continue
                mark = hashlib.sha256(f"{entry.path}|{st.st_mtime_ns}|{st.st_size}".encode()).hexdigest()[:24]
                if mark in seen:
                    continue
                writer.add_file(Path(entry.path), kind="screenshot", note="taken during the engagement")
                seen.add(mark)
                added += 1
            except Exception:
                continue
    if added:
        try:
            _write_private(seen_path, json.dumps(sorted(seen)).encode())
        except Exception:
            pass
    return added


def _active_since(writer: CaseWriter) -> float:
    try:
        info = json.loads((state_dir() / "active.json").read_text(encoding="utf-8"))
        if info.get("id") == writer.id:
            return datetime.fromisoformat(info["since"].replace("Z", "+00:00")).timestamp()
    except Exception:
        pass
    return time.time()


def record_shell(writer: CaseWriter, shell: str | None = None, quiet: bool = False) -> int:
    """Run the user's shell inside a recorder. Every command, with what it printed, its exit
    status, folder and times, becomes a record of the case. Returns the shell's exit status."""
    if os.name != "posix":
        raise CaseError("The recorded terminal runs on Spectranox OS only.")
    if os.environ.get("SPECTRANOX_CASE_RECORDING"):
        raise CaseError("This terminal is already being recorded.")
    import errno
    import fcntl
    import pty
    import select
    import signal
    import termios
    import tty

    shell_path, kind = _pick_shell(shell)
    token = secrets.token_hex(8)
    session = secrets.token_hex(4)
    tmp = Path(tempfile.mkdtemp(prefix="spx-case-"))
    env = dict(os.environ)
    env["SPECTRANOX_CASE_RECORDING"] = writer.label
    env["SHELL"] = shell_path
    if kind == "zsh":
        (tmp / ".zshenv").write_text(_ZSH_ENV, encoding="utf-8")
        (tmp / ".zshrc").write_text(_ZSH_RC.replace("__TOKEN__", token), encoding="utf-8")
        env["SPX_REAL_ZDOTDIR"] = os.environ.get("ZDOTDIR", "")
        env["ZDOTDIR"] = str(tmp)
        argv = [shell_path, "-i"]
    else:
        (tmp / "rc").write_text(_BASH_RC.replace("__TOKEN__", token), encoding="utf-8")
        argv = [shell_path, "--rcfile", str(tmp / "rc"), "-i"]

    since = _active_since(writer)
    is_tty = os.isatty(0)
    if not quiet:
        sys.stderr.write(f"Recording this terminal into the case \"{writer.label}\". "
                         f"Type exit to stop recording.\n")
        sys.stderr.flush()
    pid, master = pty.fork()
    if pid == 0:                                     # the shell
        try:
            os.execve(shell_path, argv, env)
        finally:
            os._exit(127)

    def copy_size(*_a: Any) -> None:
        try:
            size = fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8)
            fcntl.ioctl(master, termios.TIOCSWINSZ, size)
        except Exception:
            pass

    old_tty = None
    old_winch = None
    if is_tty:
        old_tty = termios.tcgetattr(0)
        tty.setraw(0)
        copy_size()
        old_winch = signal.signal(signal.SIGWINCH, copy_size)

    marks = MarkerFilter(token)
    current: dict[str, Any] | None = None
    warned = False
    tmp_removed = False

    def save(exit_code: int | None, cwd: str) -> None:
        nonlocal current, warned
        cmd, current = current, None
        if cmd is None or not cmd["command"].strip():
            return
        try:
            raw = bytes(cmd["buf"])
            if OWN_COMMAND.match(cmd["command"]):
                text = "[output of the evidence locker's own command is not recorded]"
            else:
                text = clean_terminal_text(raw)
            writer.capture_command(cmd["command"], text, exit_code, cwd or cmd.get("cwd", ""),
                                   started=cmd["started"], ended=now_iso(), source="shell",
                                   raw_sha256=hashlib.sha256(raw).hexdigest(), truncated=cmd["dropped"],
                                   session=session)
        except Exception:
            if not warned:
                warned = True
                os.write(2, b"\r\n[evidence locker] This command could not be saved to the case. "
                            b"Check the free disk space.\r\n")

    try:
        writer.append("session", {"event": "start", "session": session, "shell": kind})
    except Exception:
        pass
    last_cwd = ""
    fds = [master, 0]
    try:
        while True:
            try:
                ready, _, _ = select.select(fds, [], [], 1.0)
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                break
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    data = b""
                if not data:
                    break
                for event in marks.feed(data):
                    if event[0] == "out":
                        try:
                            os.write(1, event[1])
                        except OSError:
                            pass
                        if current is not None:
                            room = OUTPUT_MAX - len(current["buf"])
                            if room > 0:
                                current["buf"] += event[1][:room]
                            current["dropped"] += max(0, len(event[1]) - max(room, 0))
                    elif event[0] == "C":
                        current = {"command": event[1], "started": now_iso(), "buf": bytearray(),
                                   "dropped": 0, "cwd": last_cwd}
                    else:
                        last_cwd = event[2]
                        save(event[1], event[2])
                        if not tmp_removed:          # the shell has read its start file by now
                            shutil.rmtree(tmp, ignore_errors=True)
                            tmp_removed = True
                        try:
                            import_new_screenshots(writer, since)
                        except Exception:
                            pass
            if 0 in ready:
                try:
                    typed = os.read(0, 4096)
                except OSError:
                    typed = b""
                if not typed:
                    fds.remove(0)
                    try:
                        os.write(master, b"\x04")
                    except OSError:
                        pass
                else:
                    try:
                        os.write(master, typed)
                    except OSError:
                        break
    finally:
        if old_tty is not None:
            termios.tcsetattr(0, termios.TCSADRAIN, old_tty)
        if old_winch is not None:
            signal.signal(signal.SIGWINCH, old_winch)
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            os.close(master)
        except OSError:
            pass
    status = 0
    try:
        _, raw_status = os.waitpid(pid, 0)
        status = os.waitstatus_to_exitcode(raw_status)
    except Exception:
        pass
    if current is not None and current["command"].strip() not in ("exit", "logout"):
        save(None, last_cwd)
    try:
        writer.append("session", {"event": "end", "session": session})
    except Exception:
        pass
    if not quiet:
        sys.stderr.write("Recording stopped.\n")
    return max(status, 0)


def run_captured(writer: CaseWriter, argv: list[str]) -> int:
    """Run one command, show its output and keep it in the case (for scripts)."""
    if not argv:
        raise CaseError("Give the command to run, for example: spectranox case run -- nmap -sV 10.0.0.5")
    started = now_iso()
    shown = " ".join(argv) if len(argv) > 1 else argv[0]
    buf = bytearray()
    dropped = 0
    try:
        proc = subprocess.Popen(argv if len(argv) > 1 else argv[0], shell=len(argv) == 1,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError:
        raise CaseError(f"The command could not be started: {argv[0]}") from None
    assert proc.stdout is not None
    while True:
        piece = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(65536)
        if not piece:
            break
        try:
            sys.stdout.buffer.write(piece)
            sys.stdout.buffer.flush()
        except Exception:
            pass
        room = OUTPUT_MAX - len(buf)
        if room > 0:
            buf += piece[:room]
        dropped += max(0, len(piece) - max(room, 0))
    code = proc.wait()
    writer.capture_command(shown, clean_terminal_text(bytes(buf)), code, os.getcwd(), started=started,
                           ended=now_iso(), source="run", raw_sha256=hashlib.sha256(bytes(buf)).hexdigest(),
                           truncated=dropped)
    return code


def take_screenshot(writer: CaseWriter, mode: str = "full", note: str = "", finding: str = "") -> int:
    """Take a picture of the screen with the tool the system has and put it in the case."""
    tmp = Path(tempfile.mkdtemp(prefix="spx-shot-"))
    target = tmp / (datetime.now().strftime("Screenshot_%Y-%m-%d_%H-%M-%S") + ".png")
    tools = [
        ("xfce4-screenshooter", {"full": ["-f"], "window": ["-w"], "region": ["-r"]}, ["-s", str(target)]),
        ("scrot", {"full": [], "window": ["-u"], "region": ["-s"]}, [str(target)]),
        ("grim", {"full": [], "window": [], "region": []}, [str(target)]),
        ("gnome-screenshot", {"full": [], "window": ["-w"], "region": ["-a"]}, ["-f", str(target)]),
        ("import", {"full": ["-window", "root"], "window": ["-window", "root"], "region": []}, [str(target)]),
    ]
    try:
        for name, modes, tail in tools:
            exe = shutil.which(name)
            if not exe:
                continue
            try:
                subprocess.run([exe, *modes.get(mode, []), *tail], timeout=120, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if target.exists() and target.stat().st_size > 0:
                return writer.add_file(target, kind="screenshot", note=note, finding=finding)
        raise CaseError("The screen could not be captured. Take the picture with the screenshot key instead "
                        "(a recorded terminal picks it up), or add a picture file with: spectranox case add FILE")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------------------
# The command: spectranox case ...
# --------------------------------------------------------------------------------------

def _read_passphrase(prompt: str = "Case passphrase: ") -> str:
    path = os.environ.get("SPECTRANOX_CASE_PASSPHRASE_FILE")
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").splitlines()[0]
        except Exception:
            raise CaseError("The passphrase file cannot be read.") from None
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        raise CaseError("No passphrase was given.") from None
    except Exception:
        raise CaseError("The passphrase can only be typed in a terminal.") from None


def _new_passphrase() -> str:
    first = _read_passphrase("New case passphrase (at least 8 characters): ")
    if len(first) < PASSPHRASE_MIN:
        raise CaseError(f"The passphrase needs at least {PASSPHRASE_MIN} characters.")
    if not os.environ.get("SPECTRANOX_CASE_PASSPHRASE_FILE"):
        if _read_passphrase("Type it again: ") != first:
            raise CaseError("The two passphrases are not the same. Nothing was created.")
    return first


def _resolve(name: str | None) -> Path:
    if name:
        return find_case(name)  # type: ignore[return-value]
    info = active_info()
    if not info:
        raise CaseError('No case is active. Start one with: spectranox case start "Client name"   '
                        '(or name the case with --case)')
    return Path(info["dir"])


def open_reader(name: str | None = None) -> CaseReader:
    case_dir = _resolve(name)
    _load_header(case_dir)
    return CaseReader(case_dir, _read_passphrase())


def evidence_id(seq: int) -> str:
    return f"E-{int(seq):04d}"


def parse_evidence_id(text: str) -> int:
    m = re.fullmatch(r"(?:[Ee]-?)?0*(\d{1,7})", (text or "").strip())
    if not m:
        raise CaseError(f'"{text}" is not an evidence number. They look like E-0012.')
    return int(m.group(1))


def case_meta(records: list[dict[str, Any]]) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for rec in records:
        if rec.get("kind") == "meta" and isinstance(rec.get("meta"), dict):
            for key, value in rec["meta"].items():
                if value in (None, "", []):
                    meta.pop(key, None)
                else:
                    meta[key] = value
    return meta


def _one_line(rec: dict[str, Any]) -> str:
    kind = rec.get("kind")
    if kind == "command":
        code = rec.get("exit")
        return f"$ {rec.get('command', '')}" + ("" if code in (0, None) else f"   [exit {code}]")
    if kind == "tool":
        return f"AI tool {rec.get('tool', '')} {json.dumps(rec.get('args', {}), ensure_ascii=False)[:120]}"
    if kind == "file":
        return f"{rec.get('filekind', 'file')}: {rec.get('name', '')}" + (f" ({rec['note']})" if rec.get("note") else "")
    if kind == "note":
        return ("loot: " if rec.get("loot") else "note: ") + str(rec.get("text", ""))[:160]
    if kind == "finding":
        return f"finding {rec.get('fid', '')} {rec.get('status', '')}: {rec.get('title', '')}"
    if kind == "session":
        return f"recorded terminal {rec.get('event', '')}"
    if kind == "meta":
        return "case details set"
    return str(kind)


def _meta_from_args(args: argparse.Namespace) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for key in ("client", "tester", "company", "scope", "title", "contact"):
        value = getattr(args, key, None)
        if value is not None:
            meta[key] = value.strip()
    targets = getattr(args, "target", None)
    if targets:
        meta["targets"] = [t.strip() for t in targets if t.strip()]
    return meta


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="spectranox case",
        description="Evidence locker: keeps every command, output, screenshot and loot of an engagement in "
                    "an encrypted case file, and writes the client report from it.")
    sub = ap.add_subparsers(dest="action")

    def details(p: argparse.ArgumentParser) -> None:
        p.add_argument("--client", help="who the work is for")
        p.add_argument("--target", action="append", help="a system in scope (repeat for more)")
        p.add_argument("--scope", help="what is in and out of scope, in your words")
        p.add_argument("--tester", help="your name, as it should stand on the report")
        p.add_argument("--company", help="your company, as it should stand on the report")
        p.add_argument("--title", help="report title (default: Penetration Test Report)")
        p.add_argument("--contact", help="contact line for the report")

    p = sub.add_parser("start", help="create a case and start capturing into it")
    p.add_argument("label", help="a short name for the case (it is visible without the passphrase)")
    details(p)
    p.add_argument("--no-auto", action="store_true", help="do not record new terminals by themselves")

    p = sub.add_parser("set", help="set or change the case details shown on the report")
    details(p)
    p.add_argument("--case")

    sub.add_parser("status", help="show the active case and what it holds")
    sub.add_parser("list", help="list the cases on this computer")
    p = sub.add_parser("use", help="continue an earlier case")
    p.add_argument("label")
    p.add_argument("--no-auto", action="store_true")
    sub.add_parser("stop", help="stop capturing (the case stays, encrypted)")

    p = sub.add_parser("shell", help="open a recorded terminal")
    p.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--shell", help=argparse.SUPPRESS)
    p = sub.add_parser("run", help="run one command and keep its output: spectranox case run -- CMD")
    p.add_argument("argv", nargs=argparse.REMAINDER)

    p = sub.add_parser("note", help="add a note")
    p.add_argument("text", nargs="+")
    p = sub.add_parser("loot", help="add loot: a file, or a text such as a password or hash")
    p.add_argument("item", nargs="+")
    p.add_argument("--note", default="")
    p = sub.add_parser("add", help="add files (screenshots, exports, anything)")
    p.add_argument("files", nargs="+")
    p.add_argument("--kind", choices=("file", "screenshot", "loot"), default=None)
    p.add_argument("--note", default="")
    p.add_argument("--finding", default="", help="attach to a finding, for example F-003")
    p = sub.add_parser("shot", help="take a screenshot into the case")
    p.add_argument("--window", action="store_true")
    p.add_argument("--region", action="store_true")
    p.add_argument("--note", default="")
    p.add_argument("--finding", default="")

    p = sub.add_parser("log", help="show what the case holds (asks for the passphrase)")
    p.add_argument("-n", type=int, default=0, help="only the last N entries")
    p.add_argument("--case")
    p = sub.add_parser("show", help="show one piece of evidence in full, for example E-0012")
    p.add_argument("evidence")
    p.add_argument("--out", help="write a stored file here instead of describing it")
    p.add_argument("--case")

    p = sub.add_parser("verify", help="check that nothing in the case was changed (no passphrase needed)")
    p.add_argument("--case")
    p = sub.add_parser("seal", help="sign the case as it stands now")
    p.add_argument("--case")
    p = sub.add_parser("passphrase", help="change the passphrase of a case")
    p.add_argument("--case")
    p = sub.add_parser("delete", help="delete a case for good")
    p.add_argument("label")

    p = sub.add_parser("findings", help="list the findings")
    p.add_argument("--case")
    p = sub.add_parser("finding", help="add, change, confirm or reject a finding")
    p.add_argument("verb", choices=("add", "edit", "confirm", "reject", "show"))
    p.add_argument("fid", nargs="?")
    p.add_argument("--title")
    p.add_argument("--affected")
    p.add_argument("--cvss", help="CVSS 3.1 vector, for example AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    p.add_argument("--description")
    p.add_argument("--impact")
    p.add_argument("--remediation")
    p.add_argument("--evidence", action="append", help="evidence number, for example E-0012 (repeat for more)")
    p.add_argument("--attack", action="append", help="ATT&CK technique, for example T1190 (repeat for more)")
    p.add_argument("--case")

    p = sub.add_parser("report", help="write the client report from the case")
    p.add_argument("--no-ai", action="store_true", help="do not ask the AI; use the built-in checks only")
    p.add_argument("--final", action="store_true", help="only findings you confirmed; no drafts")
    p.add_argument("--out", help="folder to write the report into")
    p.add_argument("--no-pdf", action="store_true")
    p.add_argument("--show-secrets", action="store_true", help="do not mask passwords and hashes in the report")
    p.add_argument("--case")
    return ap


def handle(argv: list[str], chat: Callable[[list[dict[str, str]]], str] | None = None,
           out: Callable[[str], None] = print) -> int:
    """Run one `spectranox case` command. `chat` is the AI (messages -> reply text) when there is one."""
    parser = build_parser()
    if not argv:
        parser.print_help()
        return 0
    try:
        args = parser.parse_args(argv)
        return _dispatch(args, chat, out)
    except CaseError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    except KeyboardInterrupt:
        sys.stderr.write("Stopped.\n")
        return 130
    except OSError:
        sys.stderr.write("The case could not be read or written. Check the free disk space and that the "
                         "case folder is yours.\n")
        return 1


def _report_module() -> Any:
    name = "spectranox_case_report"
    if name in sys.modules:
        return sys.modules[name]
    import importlib.util
    here = Path(__file__).resolve().parent
    for base in (here, Path("/usr/local/lib/spectranox")):
        path = base / (name + ".py")
        if path.is_file():
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
            try:
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                sys.modules[name] = mod
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return mod
    raise CaseError("The report writer is not installed on this system.")


def _dispatch(args: argparse.Namespace, chat: Any, out: Callable[[str], None]) -> int:
    action = args.action

    if action == "start":
        writer = create_case(args.label, _new_passphrase(), _meta_from_args(args))
        set_active(writer.dir, auto=not args.no_auto)
        out(f'Case "{writer.label}" created and active.')
        out("Keep the passphrase safe: without it nobody, including you, can open the case.")
        if args.no_auto:
            out("Open a recorded terminal with: spectranox case shell")
        else:
            out("Every new terminal is now recorded. To record this one too, run: spectranox case shell")
        out("Tools the AI runs are captured by themselves. Screenshots: spectranox case shot")
        return 0

    if action == "list":
        cases = list_cases()
        active = active_info() or {}
        if not cases:
            out('No cases yet. Start one with: spectranox case start "Client name"')
            return 0
        for c in cases:
            mark = "*" if str(c["dir"]) == active.get("dir") else " "
            out(f"{mark} {c['id']}  {c['created'][:10]}  {c['label']}")
        return 0

    if action == "use":
        case_dir = find_case(args.label)
        set_active(case_dir, auto=not args.no_auto)  # type: ignore[arg-type]
        out(f'Case "{_load_header(case_dir)["label"]}" is active again.')  # type: ignore[arg-type]
        return 0

    if action == "stop":
        info = active_info()
        clear_active()
        out("Capturing stopped. The case stays on this computer, encrypted." if info else "No case was active.")
        if os.environ.get("SPECTRANOX_CASE_RECORDING"):
            out("This terminal is still recorded until you type exit.")
        return 0

    if action == "status":
        info = active_info()
        if not info:
            out('No case is active. Start one with: spectranox case start "Client name"')
            return 0
        writer = CaseWriter(Path(info["dir"]))
        check = verify_chain(writer.dir)
        out(f'Active case: "{writer.label}" ({writer.id})')
        out(f"Entries: {check['records']}    Seals: {check['seals']}    "
            f"Unchanged: {'yes' if check['ok'] else 'NO - run: spectranox case verify'}")
        recording = os.environ.get("SPECTRANOX_CASE_RECORDING")
        out("This terminal: " + ("recorded" if recording else "not recorded (spectranox case shell)"))
        out("New terminals: " + ("recorded by themselves" if (state_dir() / "auto").exists()
                                 else "not recorded by themselves"))
        return 0

    if action == "shell":
        if args.auto:
            # Called from the shell's start file. Any reason not to record must leave the
            # plain terminal usable: say nothing and return "not recorded".
            if os.environ.get("SPECTRANOX_CASE_RECORDING") or not (state_dir() / "auto").exists():
                return 3
            writer_or_none = active_writer()
            if writer_or_none is None or not os.isatty(0) or not os.isatty(1):
                return 3
            try:
                record_shell(writer_or_none, args.shell)
            except Exception:
                return 3
            return 0
        writer = CaseWriter(_resolve(None))
        return record_shell(writer, args.shell)

    if action == "run":
        argv = list(args.argv)
        if argv and argv[0] == "--":
            argv = argv[1:]
        return run_captured(CaseWriter(_resolve(None)), argv)

    if action == "note":
        seq = CaseWriter(_resolve(None)).add_note(" ".join(args.text))
        out(f"Noted as {evidence_id(seq)}.")
        return 0

    if action == "loot":
        writer = CaseWriter(_resolve(None))
        joined = " ".join(args.item)
        if len(args.item) == 1 and Path(args.item[0]).expanduser().is_file():
            seq = writer.add_file(Path(args.item[0]).expanduser(), kind="loot", note=args.note)
        else:
            seq = writer.add_note(joined + (f"  ({args.note})" if args.note else ""), loot=True)
        out(f"Loot kept as {evidence_id(seq)}.")
        return 0

    if action == "add":
        writer = CaseWriter(_resolve(None))
        for name in args.files:
            path = Path(name).expanduser()
            kind = args.kind or ("screenshot" if path.suffix.lower() in IMAGE_SUFFIXES else "file")
            seq = writer.add_file(path, kind=kind, note=args.note, finding=_fid(args.finding))
            out(f"{path.name} kept as {evidence_id(seq)}. The original file was left where it is, not encrypted.")
        return 0

    if action == "shot":
        mode = "window" if args.window else "region" if args.region else "full"
        seq = take_screenshot(CaseWriter(_resolve(None)), mode, args.note, _fid(args.finding))
        out(f"Screenshot kept as {evidence_id(seq)}.")
        return 0

    if action == "verify":
        case_dir = _resolve(args.case)
        check = verify_chain(case_dir)
        if check["ok"]:
            out(f"Nothing was changed: {check['records']} entries, each following the one before. "
                f"{check['seals']} seal(s) match.")
            out(f"Chain head: {check['head']}")
            return 0
        out("THE CASE WAS CHANGED OUTSIDE THE LOCKER, or is damaged:")
        for problem in check["problems"]:
            out(f"  - {problem}")
        return 2

    if action == "delete":
        case_dir = find_case(args.label)
        header = _load_header(case_dir)  # type: ignore[arg-type]
        sys.stderr.write(f'This deletes the case "{header["label"]}" and all its evidence for good. '
                         f"It cannot be undone.\nType the case name to delete it: ")
        sys.stderr.flush()
        if sys.stdin.readline().strip() != header["label"]:
            out("Not deleted.")
            return 1
        active = active_info() or {}
        if active.get("dir") == str(case_dir):
            clear_active()
        shutil.rmtree(case_dir)  # type: ignore[arg-type]
        out("Deleted.")
        return 0

    if action == "set":
        meta = _meta_from_args(args)
        if not meta:
            raise CaseError("Say what to set, for example: spectranox case set --client \"Acme Ltd\"")
        CaseWriter(_resolve(args.case)).append("meta", {"meta": meta})
        out("Case details saved.")
        return 0

    # Everything below reads the case, so it needs the passphrase.
    reader = open_reader(getattr(args, "case", None))

    if action == "passphrase":
        reader.change_passphrase(_new_passphrase())
        out("The passphrase was changed.")
        return 0

    if action == "seal":
        seal = reader.seal()
        out(f"Sealed at entry {seal['seq']}. Chain head: {seal['head']}")
        return 0

    records = reader.records()

    if action == "log":
        shown = [r for r in records if r.get("kind") != "meta"]
        if args.n > 0:
            shown = shown[-args.n:]
        for rec in shown:
            ident = evidence_id(rec["seq"]) if rec.get("kind") in EVIDENCE_KINDS else "      "
            out(f"{ident}  {str(rec.get('ts', ''))[:19].replace('T', ' ')}  {_one_line(rec)}")
        if not shown:
            out("The case holds nothing yet.")
        return 0

    if action == "show":
        seq = parse_evidence_id(args.evidence)
        rec = next((r for r in records if r["seq"] == seq and r.get("kind") in EVIDENCE_KINDS), None)
        if rec is None:
            raise CaseError(f"There is no evidence {evidence_id(seq)} in this case.")
        out(f"{evidence_id(seq)}  {rec.get('ts', '')}  {_one_line(rec)}")
        if rec.get("kind") == "file":
            ref = rec["file"]
            if args.out:
                target = Path(args.out).expanduser()
                _write_private(target, reader.read_blob(ref))
                out(f"Written to {target} (not encrypted there).")
            else:
                out(f"File of {ref.get('size', 0)} bytes, SHA-256 {ref.get('sha256', '')}. "
                    f"Get it out with: spectranox case show {evidence_id(seq)} --out FILE")
        elif rec.get("kind") == "note":
            out(str(rec.get("text", "")))
        else:
            if rec.get("cwd"):
                out(f"In folder: {rec['cwd']}")
            out(reader.text_of(rec))
        return 0

    report = _report_module()
    if action == "findings":
        return report.cmd_findings(reader, records, out)
    if action == "finding":
        return report.cmd_finding(reader, records, args, out)
    if action == "report":
        return report.cmd_report(reader, records, args, chat, out)
    parser = build_parser()
    parser.print_help()
    return 1


def _fid(text: str) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    m = re.fullmatch(r"(?:[Ff]-?)?0*(\d{1,5})", text)
    if not m:
        raise CaseError(f'"{text}" is not a finding number. They look like F-003.')
    return f"F-{int(m.group(1)):03d}"


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "report" and not os.environ.get("SPECTRANOX_CASE_NO_DELEGATE"):
        # The report wants the AI, which the main command knows how to reach.
        main_cmd = shutil.which("spectranox")
        if main_cmd:
            env = dict(os.environ, SPECTRANOX_CASE_NO_DELEGATE="1")
            try:
                return subprocess.call([main_cmd, "case", *argv], env=env)
            except OSError:
                pass
    return handle(argv)


if __name__ == "__main__":
    sys.exit(main())
