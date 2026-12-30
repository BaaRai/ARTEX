"""Files on the Bunny CDN: profile pictures today, any file the console keeps later.

The console uses the same Bunny storage as the owner's Skills Uprise platform, in a folder of
its own (default "spectranox/admin-center"). It talks to Bunny's Storage API with the storage
zone's access key, which never leaves this server: the pages do not get CDN links, they ask the
console, which checks who is asking and reads the file from Bunny itself. A file is never kept
on this server's disk instead: without Bunny settings, nothing is uploaded at all.

Settings: <keydir>/bunny.json (keep it out of the repository and out of any OS image)
    {"storage_zone": "...", "storage_key": "...", "storage_host": "storage.bunnycdn.com",
     "folder": "spectranox/admin-center"}
storage_host is Bunny's main storage endpoint or a regional one ("sg.storage.bunnycdn.com").
For tests only, "storage_url": "http://127.0.0.1:PORT" points at a stand-in on this PC."""
from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from pathlib import Path

_ZONE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_HOST = re.compile(r"^([a-z]{2,4}\.)?storage\.bunnycdn\.com$")
_KEY = re.compile(r"^[A-Za-z0-9-]{20,120}$")
_FOLDER = re.compile(r"^[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*){0,4}$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_.-]*){0,4}$")
_LOOPBACK = re.compile(r"^http://(127\.0\.0\.1|localhost|\[::1\]):\d{2,5}$")
MAX_GET = 4 * 1024 * 1024
TIMEOUT = 20
CACHE_ITEMS, CACHE_BYTES = 300, 32 * 1024 * 1024


class FileStoreError(Exception):
    def __init__(self, message: str, status: int = 502, code: str = "file_store"):
        super().__init__(message)
        self.status, self.code = status, code


class Bunny:
    """One storage zone of the Bunny CDN, inside one folder of it."""

    def __init__(self, settings: dict | None = None, problem: str = ""):
        self.problem = problem
        self.zone = self.key = self.base = ""
        self.folder = "spectranox/admin-center"
        self.host = "storage.bunnycdn.com"
        self._cache: OrderedDict = OrderedDict()
        self._cached_bytes = 0
        self._lock = threading.Lock()
        if settings is not None and not problem:
            self.problem = self._load(settings)

    @classmethod
    def from_file(cls, path) -> "Bunny":
        file = Path(path)
        if not file.is_file():
            return cls(None, "")
        try:
            settings = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return cls(None, f"{file.name} could not be read: {exc}")
        if not isinstance(settings, dict):
            return cls(None, f"{file.name} must hold one JSON object")
        return cls(settings)

    def _load(self, s: dict) -> str:
        zone, key = str(s.get("storage_zone") or "").strip(), str(s.get("storage_key") or "").strip()
        host = str(s.get("storage_host") or "storage.bunnycdn.com").strip().lower()
        folder = str(s.get("folder") or self.folder).strip().strip("/").lower()
        url = str(s.get("storage_url") or "").strip().rstrip("/")
        if not _ZONE.fullmatch(zone):
            return "storage_zone is missing or not a Bunny storage zone name"
        if not _KEY.fullmatch(key):
            return "storage_key is missing or not a Bunny access key"
        if url:
            if not _LOOPBACK.fullmatch(url):
                return "storage_url is only for a stand-in on this PC (http://127.0.0.1:PORT)"
            base = url
        elif _HOST.fullmatch(host):
            base = "https://" + host
        else:
            return "storage_host must be Bunny's storage endpoint, such as storage.bunnycdn.com"
        if not _FOLDER.fullmatch(folder) or ".." in folder:
            return "folder must be one to five lowercase names, such as spectranox/admin-center"
        self.zone, self.key, self.host, self.folder, self.base = zone, key, host, folder, base
        return ""

    @property
    def configured(self) -> bool:
        return bool(self.base and self.key and not self.problem)

    def status(self) -> dict:
        """What the pages may know: never the key."""
        return {"provider": "Bunny CDN", "configured": self.configured, "zone": self.zone, "host": self.host,
                "folder": self.folder, "problem": self.problem}

    # ------------------------------------------------------------------ the storage API
    def _url(self, name: str) -> str:
        if not _NAME.fullmatch(name) or ".." in name:
            raise FileStoreError("That file name is not allowed.", 400, "bad_name")
        parts = [self.zone] + self.folder.split("/") + name.split("/")
        return self.base + "/" + "/".join(urllib.parse.quote(p, safe="") for p in parts)

    def _call(self, method: str, name: str, data: bytes | None = None, mime: str = "") -> bytes:
        if not self.configured:
            raise FileStoreError("Files are kept on the Bunny CDN, which is not set up on this console yet"
                                 + (f" ({self.problem})" if self.problem else "") + ".", 409, "no_file_store")
        headers = {"AccessKey": self.key, "Accept": "*/*"}
        if data is not None:
            headers["Content-Type"] = mime or "application/octet-stream"
        req = urllib.request.Request(self._url(name), data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:      # noqa: S310 (Bunny or loopback only)
                body = resp.read(MAX_GET + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
            if status == 404:
                raise FileStoreError("The file is not on the Bunny CDN.", 404, "not_found") from None
            if status in (401, 403):
                raise FileStoreError("The Bunny CDN refused the access key.", 502, "file_store_auth") from None
            raise FileStoreError(f"The Bunny CDN answered {status}.", 502) from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise FileStoreError(f"The Bunny CDN could not be reached: {getattr(exc, 'reason', exc)}.", 502) from None
        if len(body) > MAX_GET:
            raise FileStoreError("The file on the Bunny CDN is larger than this console reads.", 502)
        return body

    def put(self, name: str, data: bytes, mime: str) -> None:
        self._call("PUT", name, data, mime)
        self._remember(name, mime, data)

    def get(self, name: str, mime: str) -> bytes:
        with self._lock:
            hit = self._cache.get(name)
            if hit is not None:
                self._cache.move_to_end(name)
                return hit[1]
        data = self._call("GET", name)
        self._remember(name, mime, data)
        return data

    def delete(self, name: str) -> None:
        with self._lock:
            old = self._cache.pop(name, None)
            if old is not None:
                self._cached_bytes -= len(old[1])
        try:
            self._call("DELETE", name)
        except FileStoreError as exc:
            if exc.code != "not_found":
                raise

    def _remember(self, name: str, mime: str, data: bytes) -> None:
        with self._lock:
            old = self._cache.pop(name, None)
            if old is not None:
                self._cached_bytes -= len(old[1])
            self._cache[name] = (mime, data)
            self._cached_bytes += len(data)
            while self._cache and (len(self._cache) > CACHE_ITEMS or self._cached_bytes > CACHE_BYTES):
                _, (_, gone) = self._cache.popitem(last=False)
                self._cached_bytes -= len(gone)
