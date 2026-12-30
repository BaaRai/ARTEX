#!/usr/bin/env python3
"""Spectranox OS AI provider layer: one chat function for every backend.

A backend is a plain dict made by spectranox_ai_settings.resolve_backend(). This module turns it
into HTTP requests for one of four routes:

  ollama      a local (or LAN) Ollama server, POST <base>/api/chat
  openai      any OpenAI-compatible server (OpenAI, vLLM, llama.cpp, LM Studio, Ollama /v1)
  anthropic   the Claude API, POST <base>/v1/messages (raw HTTPS: the OS runtime is stdlib-only)
  spectranox  the vendor gateway, which speaks the openai route with its own headers

Every route returns the same Ollama-shaped dict from chat(), and iter_chat() yields text pieces.
Tool calls in this product are plain JSON text inside "content", so no route ever sends native
tool definitions.

Standard library only. This module does not import any other Spectranox module.
"""

from __future__ import annotations

import email.utils
import http.client
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
USER_AGENT = "spectranox-ai/" + VERSION

MAX_BODY_BYTES = 32 * 1024 * 1024          # cap on any reply body, streamed or not
MAX_LINE_BYTES = 8 * 1024 * 1024           # cap on one line of a streamed reply
MAX_MESSAGE_CHARS = 300                    # cap on server text kept in an exception message

ROUTES = ("ollama", "openai", "anthropic", "spectranox")
DEFAULT_OLLAMA_BASE = "http://127.0.0.1:11434"
ANTHROPIC_DEFAULT_BASE = "https://api.anthropic.com"
ANTHROPIC_DEFAULT_VERSION = "2026-10-21"
ANTHROPIC_FALLBACK_BETA = "server-side-fallback-2026-07-01"
ANTHROPIC_FALLBACK_MODELS = frozenset({
    "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5",
})
DEFAULT_MAX_TOKENS = 16000
MAX_MODEL_PAGES = 5

RETRY_CODES = frozenset({"rate", "server", "network"})
DEFAULT_RETRY_SECONDS = 2.0
MAX_RETRY_SECONDS = 10.0

PRIVATE_NAMES = frozenset({"localhost", "ollama"})
PRIVATE_SUFFIXES = (".local", ".internal", ".lan", ".test")

ERROR_CODES = ("auth", "credits", "rate", "refused", "bad_request", "not_found", "server",
               "network", "timeout", "blocked", "config", "budget")
# What a "config" error is about; error_text() has one fixed sentence for each.
CONFIG_HINTS = ("not_ready", "no_address", "no_model", "bad_address", "insecure", "redirect")

# Error codes in a reply body that mean "no credits / no quota" whatever the HTTP status says.
_CREDIT_CODES = frozenset({"insufficient_credits", "insufficient_quota", "billing_error"})

# Anthropic error types (HTTP error bodies and streamed error events).
_ANTHROPIC_ERROR_TYPES = {
    "invalid_request_error": "bad_request",
    "request_too_large": "bad_request",
    "authentication_error": "auth",
    "billing_error": "credits",
    "permission_error": "blocked",
    "not_found_error": "not_found",
    "rate_limit_error": "rate",
    "api_error": "server",
    "overloaded_error": "server",
    "timeout_error": "timeout",
}

# Vendor gateway error codes, used for streamed errors where there is no HTTP status.
_GATEWAY_ERROR_CODES = {
    "insufficient_credits": "credits",
    "license_inactive": "auth",
    "tier_not_allowed": "blocked",
    "device_not_allowed": "blocked",
    "rate_limited": "rate",
    "bad_request": "bad_request",
    "upstream": "server",
}

_SECRET_HEADER_HINTS = ("authorization", "key", "token", "secret", "cookie")

_sleep = time.sleep          # patched by tests


class ProviderError(Exception):
    """A failed AI request, with a short code the UI can act on.

    code: auth | credits | rate | refused | bad_request | not_found | server | network | timeout |
    blocked | config. The message never holds an API key or token.

    The message and *detail* are for a log that only root reads: they can hold an HTTP status,
    the server's own words or the kind of a system error. A person is shown error_text(exc,
    backend), never str(exc). *hint* says which part of the settings a "config" error is about
    (CONFIG_HINTS); error_text() chooses its sentence by it.
    """

    def __init__(self, code: str, message: str = "", *, status: int | None = None,
                 retry_after: float | None = None, provider: str = "", hint: str = "",
                 detail: str = ""):
        self.code = code if code in ERROR_CODES else "server"
        self.message = message or self.code
        self.status = status
        self.retry_after = retry_after
        self.provider = provider or ""
        self.hint = hint if hint in CONFIG_HINTS else ""
        self.detail = detail or ""
        super().__init__(self.message)

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return (f"ProviderError(code={self.code!r}, status={self.status!r}, "
                f"provider={self.provider!r}, message={self.message!r})")


# --------------------------------------------------------------------------------------------
# Backend preparation and secret handling
# --------------------------------------------------------------------------------------------

class _Call:
    """The parts of a backend dict one request needs, checked once."""

    def __init__(self, backend: dict):
        self.backend = backend
        self.route = backend.get("route")
        self.provider = str(backend.get("provider") or self.route or "")
        self.model = str(backend.get("model") or "")
        self.label = str(backend.get("label") or self.provider or "the AI service")
        self.local = bool(backend.get("local"))
        self.allow_insecure = bool(backend.get("allow_insecure"))
        opts = backend.get("options")
        self.options = opts if isinstance(opts, dict) else {}
        raw_headers = backend.get("headers")
        self.headers = {}
        if isinstance(raw_headers, dict):
            for name, value in raw_headers.items():
                if isinstance(name, str) and isinstance(value, str) and name:
                    self.headers[name] = value
        self.api_version = str(backend.get("api_version") or ANTHROPIC_DEFAULT_VERSION)
        #: Token counts gathered while a stream plays, read by iter_chat for the budget meter.
        self.usage = {"prompt_tokens": None, "completion_tokens": None}
        self.secrets = _collect_secrets(self.headers, str(backend.get("base_url") or ""))
        base = str(backend.get("base_url") or "").strip()
        if not base:
            if self.route == "ollama":
                base = DEFAULT_OLLAMA_BASE
            elif self.route == "anthropic":
                base = ANTHROPIC_DEFAULT_BASE
        if base.endswith("/"):
            base = base[:-1]
        self.base = base

    def error(self, code: str, message: str, **kw) -> ProviderError:
        if kw.get("detail"):
            kw["detail"] = _scrub(kw["detail"], self.secrets)
        return ProviderError(code, _scrub(message, self.secrets), provider=self.provider, **kw)


def _prepare(backend) -> _Call:
    if not isinstance(backend, dict):
        raise ProviderError("config", "No AI backend is configured.", hint="not_ready")
    provider = str(backend.get("provider") or backend.get("route") or "")
    if backend.get("ok") is False:
        raise ProviderError("config", "The selected AI backend is not ready.", provider=provider, hint="not_ready")
    if backend.get("route") not in ROUTES:
        raise ProviderError("config", "The AI backend has an unknown route.", provider=provider, hint="not_ready")
    call = _Call(backend)
    if not call.base:
        raise call.error("config", "No server address is set for this AI backend.", hint="no_address")
    if not call.model:
        raise call.error("config", "No model is selected for this AI backend.", hint="no_model")
    return call


def _collect_secrets(headers: dict, base_url: str) -> list:
    """Every header value (and token part) that must never appear in a message."""
    found = []
    for name, value in headers.items():
        lname = name.lower()
        if not any(hint in lname for hint in _SECRET_HEADER_HINTS):
            continue
        found.append(value)
        token = value
        if value.lower().startswith("bearer "):
            token = value[7:].strip()
            found.append(token)
        for part in token.split("."):
            if len(part) >= 8:
                found.append(part)
    try:
        password = urllib.parse.urlsplit(base_url).password
    except ValueError:
        password = None
    if password:
        found.append(password)
    return sorted({s for s in found if len(s) >= 4}, key=len, reverse=True)


def _mask(secret: str) -> str:
    return "..." + secret[-4:] if len(secret) > 8 else "..."


def _scrub(text, secrets) -> str:
    text = str(text or "")
    for secret in secrets:
        if secret in text:
            text = text.replace(secret, _mask(secret))
    text = " ".join(text.split())
    if len(text) > MAX_MESSAGE_CHARS:
        text = text[:MAX_MESSAGE_CHARS - 3] + "..."
    return text


# --------------------------------------------------------------------------------------------
# Address checks
# --------------------------------------------------------------------------------------------

def _resolve(host: str) -> list:
    """Addresses a host name resolves to; empty when it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError, ValueError):
        return []
    return [info[4][0] for info in infos]


def _ip_is_private(text: str) -> bool:
    try:
        addr = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _host_is_private(host: str) -> bool:
    """True for loopback, private and link-local addresses and local network names.

    A literal address is judged by ipaddress. The names localhost and ollama and the suffixes
    .local, .internal, .lan and .test count as private. Any other name is resolved and counts as
    private only when every address it resolves to is private.
    """
    name = (host or "").strip().strip("[]").rstrip(".").lower()
    if not name:
        return False
    try:
        ipaddress.ip_address(name.split("%", 1)[0])
        return _ip_is_private(name)
    except ValueError:
        pass
    if name in PRIVATE_NAMES or name.endswith(PRIVATE_SUFFIXES):
        return True
    addrs = _resolve(name)
    return bool(addrs) and all(_ip_is_private(a) for a in addrs)


def _check_url(url: str, allow_insecure: bool) -> bool:
    """Refuse unusable or unsafe addresses. Returns True when the host is private.

    https addresses are not resolved here: the transport is encrypted wherever the host is.
    """
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        raise ProviderError("config", "The server address is not a valid URL.", hint="bad_address") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ProviderError("config", "The server address must start with http:// or https://.",
                            hint="bad_address")
    if not host:
        raise ProviderError("config", "The server address has no host name.", hint="bad_address")
    if scheme == "https":
        return False
    private = _host_is_private(host)
    if not private and not allow_insecure:
        raise ProviderError(
            "config",
            f"Plain http is allowed only to this device or the local network; use https for {host}.",
            hint="insecure")
    return private


# --------------------------------------------------------------------------------------------
# HTTP transport
# --------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the request carries credentials that must not go elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(private: bool):
    handlers = [_NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())]
    if private:
        handlers.append(urllib.request.ProxyHandler({}))   # never send local traffic to a proxy
    return urllib.request.build_opener(*handlers)


def _retry_after(headers) -> float | None:
    if headers is None:
        return None
    value = headers.get("retry-after")
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _network_error(call: _Call, reason, timeout: float) -> ProviderError:
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return call.error("timeout", f"The server did not answer within {timeout:g} seconds.")
    if isinstance(reason, ssl.SSLCertVerificationError):
        return call.error("network", "The server's TLS certificate could not be verified.")
    if isinstance(reason, ssl.SSLError):
        return call.error("network", "The secure connection to the server failed.")
    if isinstance(reason, ConnectionRefusedError):
        return call.error("network", "The server refused the connection.")
    if isinstance(reason, socket.gaierror):
        return call.error("network", "The server's host name could not be resolved.")
    if isinstance(reason, (ConnectionResetError, http.client.RemoteDisconnected,
                           http.client.IncompleteRead, BrokenPipeError)):
        return call.error("network", "The connection to the server was dropped.")
    # The kind of the system's error is a detail for a log, not a part of the message.
    return call.error("network", "The server could not be reached.",
                      detail=f"{type(reason).__name__}: {reason}"[:MAX_MESSAGE_CHARS])


def _error_info(body: bytes) -> tuple:
    """(message, code_or_type) from an error body in any of the four route formats."""
    try:
        obj = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        text = body.decode("utf-8", "replace").strip()
        return text[:MAX_MESSAGE_CHARS], ""
    return _error_info_obj(obj)


def _error_info_obj(obj) -> tuple:
    if not isinstance(obj, dict):
        return "", ""
    err = obj.get("error")
    if isinstance(err, str):
        return err, ""
    if isinstance(err, dict):
        code = err.get("code") or err.get("type") or ""
        return str(err.get("message") or ""), str(code)
    return str(obj.get("message") or ""), ""


def _status_code(status: int) -> str:
    if status == 401:
        return "auth"
    if status == 402:
        return "credits"
    if status == 403:
        return "blocked"
    if status == 404:
        return "not_found"
    if status == 429:
        return "rate"
    if status >= 500:
        return "server"
    return "bad_request"


def _http_error(call: _Call, exc: urllib.error.HTTPError) -> ProviderError:
    status = exc.code
    try:
        body = exc.read(MAX_BODY_BYTES) or b""
    except Exception:  # noqa: BLE001 - an unreadable error body is not worth a second error
        body = b""
    finally:
        try:
            exc.close()
        except Exception:  # noqa: BLE001
            pass
    if 300 <= status < 400:
        return call.error("config", f"The server answered with a redirect (HTTP {status}); "
                                    "enter its final address in AI settings.", status=status, hint="redirect")
    message, kind = _error_info(body)
    code = _status_code(status)
    if kind in _CREDIT_CODES:
        code = "credits"
    text = f"HTTP {status} from {call.label}"
    if message:
        text += f": {message}"
    return call.error(code, text, status=status, retry_after=_retry_after(exc.headers))


def _send(call: _Call, method: str, url: str, payload=None, *, headers: dict, timeout: float):
    """Open one request. Returns the response object or raises ProviderError."""
    private = _check_url(url, call.allow_insecure)
    data = None
    all_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        all_headers["Content-Type"] = "application/json"
    all_headers.update(headers)
    try:
        request = urllib.request.Request(url, data=data, method=method, headers=all_headers)
    except ValueError:
        raise call.error("config", "The server address is not a valid URL.", hint="bad_address") from None
    try:
        return _opener(private).open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise _http_error(call, exc) from None
    except urllib.error.URLError as exc:
        raise _network_error(call, exc.reason, timeout) from None
    except ValueError:
        raise call.error("config", "The server address is not a valid URL.", hint="bad_address") from None
    except (OSError, http.client.HTTPException) as exc:
        raise _network_error(call, exc, timeout) from None


def _read_json(call: _Call, resp, timeout: float):
    try:
        body = resp.read(MAX_BODY_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise _network_error(call, exc, timeout) from None
    if len(body) > MAX_BODY_BYTES:
        raise call.error("server", "The server's reply is larger than 32 MiB.")
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise call.error("server", f"{call.label} sent a reply that is not JSON.") from None


def _request_json(call: _Call, method: str, url: str, payload=None, *, headers: dict,
                  timeout: float):
    """A non-streaming request with exactly one retry for rate, server and network errors."""
    retried = False
    while True:
        try:
            resp = _send(call, method, url, payload, headers=headers, timeout=timeout)
            with resp:
                return _read_json(call, resp, timeout)
        except ProviderError as exc:
            if retried or exc.code not in RETRY_CODES:
                raise
            retried = True
            _sleep(min(exc.retry_after or DEFAULT_RETRY_SECONDS, MAX_RETRY_SECONDS))


def _lines(call: _Call, resp, timeout: float):
    """Decoded lines of a streamed reply, without line endings, with the size caps applied."""
    total = 0
    while True:
        try:
            line = resp.readline(MAX_LINE_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise _network_error(call, exc, timeout) from None
        if not line:
            return
        total += len(line)
        if len(line) > MAX_LINE_BYTES or total > MAX_BODY_BYTES:
            raise call.error("server", "The server's streamed reply is too large.")
        yield line.decode("utf-8", "replace").rstrip("\r\n")


def _sse_events(call: _Call, resp, timeout: float):
    """(event, data) pairs from a server-sent-events stream."""
    event, data = "", []
    for line in _lines(call, resp, timeout):
        if line == "":
            if data or event:
                yield event or "message", "\n".join(data)
            event, data = "", []
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            event = value
        elif field == "data":
            data.append(value)
    if data:
        yield event or "message", "\n".join(data)


def _stream_ended_early(call: _Call) -> ProviderError:
    return call.error("network", "The connection closed before the reply was complete.")


# --------------------------------------------------------------------------------------------
# Messages
# --------------------------------------------------------------------------------------------

def runtime_note(backend: dict) -> str:
    """"" for a local backend, else the honesty note added to the system message."""
    if not isinstance(backend, dict) or backend.get("local"):
        return ""
    label = str(backend.get("label") or backend.get("provider") or "remote service")
    return ("Runtime note: in this session your answers are generated by a remote model service "
            f"({label}), not on this device. If asked where you run or which model answers, say "
            "that plainly. You are still Spectranox Security AI and you follow the same rules.")


def _clean_messages(messages) -> list:
    if not isinstance(messages, (list, tuple)):
        raise ProviderError("bad_request", "The conversation must be a list of messages.")
    out = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role not in ("system", "user", "assistant"):
            role = "user"
        content = msg.get("content")
        out.append({"role": role, "content": "" if content is None else str(content)})
    return out


def _join(first: str, second: str) -> str:
    if first and second:
        return first + "\n\n" + second
    return first or second


def _with_note(messages: list, note: str) -> list:
    if not note:
        return messages
    if messages and messages[0]["role"] == "system":
        return [{"role": "system", "content": _join(messages[0]["content"], note)}] + messages[1:]
    return [{"role": "system", "content": note}] + messages


def _anthropic_messages(messages: list) -> tuple:
    """(system, messages) for the Messages API.

    System messages are lifted out, empty messages are skipped, leading assistant messages are
    dropped, consecutive same-role messages are merged with a blank line, and the list always
    ends with a user message.
    """
    system = ""
    turns = []
    for msg in messages:
        if msg["role"] == "system":
            system = _join(system, msg["content"])
            continue
        if not msg["content"].strip():
            continue
        if not turns and msg["role"] == "assistant":
            continue
        if turns and turns[-1]["role"] == msg["role"]:
            turns[-1]["content"] = _join(turns[-1]["content"], msg["content"])
        else:
            turns.append({"role": msg["role"], "content": msg["content"]})
    if not turns or turns[-1]["role"] == "assistant":
        turns.append({"role": "user", "content": "Continue."})
    return system, turns


# --------------------------------------------------------------------------------------------
# Route: ollama
# --------------------------------------------------------------------------------------------

def _ollama_request(call, messages, stream, temperature, num_ctx, top_p, repeat_penalty):
    if num_ctx is None:
        num_ctx = call.options.get("num_ctx")
    options = {}
    for key, value in (("temperature", temperature), ("num_ctx", num_ctx), ("top_p", top_p),
                       ("repeat_penalty", repeat_penalty)):
        if value is not None:
            options[key] = value
    body = {"model": call.model,
            "messages": _with_note(messages, runtime_note(call.backend)),
            "stream": stream}
    if options:
        body["options"] = options
    keep_alive = call.options.get("keep_alive")
    if keep_alive is not None and keep_alive != "":
        body["keep_alive"] = keep_alive
    return call.base + "/api/chat", body, dict(call.headers)


def _ollama_stream(call, resp, timeout):
    for line in _lines(call, resp, timeout):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            raise call.error("server", "The local AI server sent an unreadable stream line.") from None
        if not isinstance(obj, dict):
            continue
        if obj.get("error"):
            message, _ = _error_info_obj(obj)
            raise call.error("server", f"{call.label} reported an error: {message}")
        msg = obj.get("message")
        text = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(text, str) and text:
            yield text
        if obj.get("done"):
            return
    raise _stream_ended_early(call)


# --------------------------------------------------------------------------------------------
# Route: openai (and spectranox, the vendor gateway)
# --------------------------------------------------------------------------------------------

def _openai_request(call, messages, stream, temperature, top_p):
    body = {"model": call.model,
            "messages": _with_note(messages, runtime_note(call.backend)),
            "stream": stream}
    if call.provider != "openai":
        if temperature is not None:
            body["temperature"] = temperature
        if top_p is not None:
            body["top_p"] = top_p
    if stream:
        body["stream_options"] = {"include_usage": True}
    return call.base + "/chat/completions", body, dict(call.headers)


def _openai_body_error(call, obj) -> ProviderError:
    message, kind = _error_info_obj(obj)
    code = "server"
    if kind in _CREDIT_CODES:
        code = "credits"
    elif kind in _GATEWAY_ERROR_CODES:
        code = _GATEWAY_ERROR_CODES[kind]
    return call.error(code, f"{call.label} reported an error: {message or kind or 'unknown'}")


def _openai_stream(call, resp, timeout):
    finished = False
    for _event, data in _sse_events(call, resp, timeout):
        if data.strip() == "[DONE]":
            return
        if not data.strip():
            continue
        try:
            chunk = json.loads(data)
        except ValueError:
            raise call.error("server", f"{call.label} sent an unreadable stream event.") from None
        if not isinstance(chunk, dict):
            continue
        if chunk.get("error"):
            raise _openai_body_error(call, chunk)
        u = chunk.get("usage")
        if isinstance(u, dict):
            if isinstance(u.get("prompt_tokens"), int):
                call.usage["prompt_tokens"] = u["prompt_tokens"]
            if isinstance(u.get("completion_tokens"), int):
                call.usage["completion_tokens"] = u["completion_tokens"]
        choices = chunk.get("choices")
        if not isinstance(choices, list) or not choices:
            continue                                   # the usage chunk has no choices
        choice = choices[0] if isinstance(choices[0], dict) else {}
        delta = choice.get("delta")
        text = delta.get("content") if isinstance(delta, dict) else None
        if isinstance(text, str) and text:
            yield text
        if choice.get("finish_reason"):
            finished = True
    if not finished:
        raise _stream_ended_early(call)


# --------------------------------------------------------------------------------------------
# Route: anthropic
# --------------------------------------------------------------------------------------------

def _anthropic_headers(call) -> dict:
    headers = dict(call.headers)
    if not any(name.lower() == "x-api-key" for name in headers):
        for name in list(headers):
            if name.lower() == "authorization":
                value = headers.pop(name)
                if value.lower().startswith("bearer "):
                    headers["x-api-key"] = value[7:].strip()
    for name in list(headers):
        if name.lower() in ("anthropic-version", "anthropic-beta"):
            headers.pop(name)
    headers["anthropic-version"] = call.api_version
    if call.model in ANTHROPIC_FALLBACK_MODELS:
        headers["anthropic-beta"] = ANTHROPIC_FALLBACK_BETA
    return headers


def _anthropic_request(call, messages, stream):
    system, turns = _anthropic_messages(messages)
    system = _join(system, runtime_note(call.backend))
    try:
        max_tokens = int(call.options.get("max_tokens") or DEFAULT_MAX_TOKENS)
    except (TypeError, ValueError):
        max_tokens = DEFAULT_MAX_TOKENS
    body = {"model": call.model, "max_tokens": max_tokens, "messages": turns, "stream": stream}
    if system:
        body["system"] = system
    effort = call.options.get("effort")
    if effort:
        body["output_config"] = {"effort": effort}
    if call.model in ANTHROPIC_FALLBACK_MODELS:
        body["fallbacks"] = "default"
    return call.base + "/v1/messages", body, _anthropic_headers(call)


def _anthropic_refusal(call, details) -> ProviderError:
    category = details.get("category") if isinstance(details, dict) else None
    text = "The online model declined this request"
    if category:
        text += f" (category: {category})"
    return call.error("refused", text + ".")


def _anthropic_event_error(call, obj) -> ProviderError:
    err = obj.get("error") if isinstance(obj, dict) else None
    err = err if isinstance(err, dict) else {}
    kind = str(err.get("type") or "")
    message = str(err.get("message") or kind or "unknown error")
    return call.error(_ANTHROPIC_ERROR_TYPES.get(kind, "server"),
                      f"{call.label} reported an error: {message}")


def _anthropic_stream(call, resp, timeout):
    for event, data in _sse_events(call, resp, timeout):
        if not data.strip():
            continue
        try:
            obj = json.loads(data)
        except ValueError:
            raise call.error("server", f"{call.label} sent an unreadable stream event.") from None
        if not isinstance(obj, dict):
            continue
        kind = obj.get("type") or event
        if kind == "error":
            raise _anthropic_event_error(call, obj)
        if kind == "message_start":
            msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
            u = msg.get("usage") if isinstance(msg.get("usage"), dict) else {}
            if isinstance(u.get("input_tokens"), int):
                call.usage["prompt_tokens"] = u["input_tokens"]
            if isinstance(u.get("output_tokens"), int):
                call.usage["completion_tokens"] = u["output_tokens"]
        if kind == "content_block_delta":
            delta = obj.get("delta")
            if isinstance(delta, dict) and delta.get("type") == "text_delta":
                text = delta.get("text")
                if isinstance(text, str) and text:
                    yield text
        elif kind == "message_delta":
            delta = obj.get("delta") if isinstance(obj.get("delta"), dict) else {}
            u = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
            if isinstance(u.get("output_tokens"), int):
                call.usage["completion_tokens"] = u["output_tokens"]
            if delta.get("stop_reason") == "refusal":
                raise _anthropic_refusal(call, delta.get("stop_details") or obj.get("stop_details"))
        elif kind == "message_stop":
            return
    raise _stream_ended_early(call)


# --------------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------------

_BUDGET_MOD: Any = None
_BUDGET_TRIED = False


def _budget():
    """The spending-cap module, loaded once; None if it is not installed."""
    global _BUDGET_MOD, _BUDGET_TRIED
    if not _BUDGET_TRIED:
        _BUDGET_TRIED = True
        try:
            import spectranox_budget as mod  # noqa: PLC0415 - optional, loaded on first use
            _BUDGET_MOD = mod
        except Exception:  # noqa: BLE001 - no meter installed is fine; calls just are not capped
            _BUDGET_MOD = None
    return _BUDGET_MOD


def _budget_check(backend) -> None:
    """Stop a paid cloud call before it starts once the cap is reached."""
    mod = _budget()
    if mod is None:
        return
    try:
        mod.check(backend)
    except mod.BudgetExceeded as exc:
        raise ProviderError(
            "budget",
            "The AI spending limit for this computer has been reached, so the cloud "
            "model was not used. Raise or reset the limit to continue.",
            provider=str(backend.get("provider") or ""), hint="budget",
            detail=f"spent {exc.spent:.2f} of {exc.limit:.2f} USD") from None


def _budget_record(backend, usage, model=None) -> None:
    """Add a finished paid cloud call's cost to the ledger (best effort)."""
    mod = _budget()
    if mod is None:
        return
    try:
        mod.record(backend, usage, model)
    except Exception:  # noqa: BLE001 - metering must never break a reply
        pass


def _usage(prompt, completion) -> dict:
    return {"prompt_tokens": prompt if isinstance(prompt, int) else None,
            "completion_tokens": completion if isinstance(completion, int) else None}


def _result(call, content, usage, model) -> dict:
    final_model = model if isinstance(model, str) and model else call.model
    _budget_record(call.backend, usage, final_model)
    return {"message": {"role": "assistant", "content": content}, "done": True, "usage": usage,
            "model": final_model, "route": call.route}


def chat(backend: dict, messages: list, *, temperature=None, num_ctx=None, top_p=None,
         repeat_penalty=None, timeout: float = 180.0) -> dict:
    """One complete reply, in the same Ollama-shaped dict for every route."""
    call = _prepare(backend)
    _budget_check(backend)
    msgs = _clean_messages(messages)
    if call.route == "ollama":
        url, body, headers = _ollama_request(call, msgs, False, temperature, num_ctx, top_p,
                                             repeat_penalty)
        obj = _request_json(call, "POST", url, body, headers=headers, timeout=timeout)
        if not isinstance(obj, dict):
            raise call.error("server", f"{call.label} sent an unexpected reply.")
        if obj.get("error"):
            message, _ = _error_info_obj(obj)
            raise call.error("server", f"{call.label} reported an error: {message}")
        msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
        content = msg.get("content") if isinstance(msg.get("content"), str) else ""
        return _result(call, content, _usage(obj.get("prompt_eval_count"), obj.get("eval_count")),
                       obj.get("model"))
    if call.route in ("openai", "spectranox"):
        url, body, headers = _openai_request(call, msgs, False, temperature, top_p)
        obj = _request_json(call, "POST", url, body, headers=headers, timeout=timeout)
        if not isinstance(obj, dict):
            raise call.error("server", f"{call.label} sent an unexpected reply.")
        if obj.get("error"):
            raise _openai_body_error(call, obj)
        choices = obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise call.error("server", f"{call.label} sent a reply without an answer.")
        msg = choices[0].get("message") if isinstance(choices[0].get("message"), dict) else {}
        content = msg.get("content") if isinstance(msg.get("content"), str) else ""
        usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
        return _result(call, content, _usage(usage.get("prompt_tokens"),
                                             usage.get("completion_tokens")), obj.get("model"))
    url, body, headers = _anthropic_request(call, msgs, False)
    obj = _request_json(call, "POST", url, body, headers=headers, timeout=timeout)
    if not isinstance(obj, dict):
        raise call.error("server", f"{call.label} sent an unexpected reply.")
    if obj.get("type") == "error":
        raise _anthropic_event_error(call, obj)
    if obj.get("stop_reason") == "refusal":
        raise _anthropic_refusal(call, obj.get("stop_details"))
    blocks = obj.get("content") if isinstance(obj.get("content"), list) else []
    content = "".join(b.get("text") or "" for b in blocks
                      if isinstance(b, dict) and b.get("type") == "text"
                      and isinstance(b.get("text"), str))
    usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
    return _result(call, content, _usage(usage.get("input_tokens"), usage.get("output_tokens")),
                   obj.get("model"))


def iter_chat(backend, messages, *, temperature=None, num_ctx=None, top_p=None,
              repeat_penalty=None, timeout: float = 360.0):
    """Yield the reply as text pieces. Raises ProviderError, also when the stream stops early.

    Streams are never retried: part of the answer may already be on screen.
    """
    call = _prepare(backend)
    _budget_check(backend)
    msgs = _clean_messages(messages)
    if call.route == "ollama":
        url, body, headers = _ollama_request(call, msgs, True, temperature, num_ctx, top_p,
                                             repeat_penalty)
        parser = _ollama_stream
    elif call.route in ("openai", "spectranox"):
        url, body, headers = _openai_request(call, msgs, True, temperature, top_p)
        headers.setdefault("Accept", "text/event-stream")
        parser = _openai_stream
    else:
        url, body, headers = _anthropic_request(call, msgs, True)
        headers.setdefault("Accept", "text/event-stream")
        parser = _anthropic_stream
    resp = _send(call, "POST", url, body, headers=headers, timeout=timeout)
    try:
        yield from parser(call, resp, timeout)
    finally:
        _budget_record(call.backend, call.usage, call.model)
        try:
            resp.close()
        except Exception:  # noqa: BLE001 - closing a dead connection may fail; nothing to do
            pass


def _parse_params_b(text) -> float | None:
    """'1.5B' -> 1.5, '8.0B' -> 8.0, '500M' -> 0.5."""
    if not isinstance(text, str):
        return None
    text = text.strip().upper()
    scale = {"B": 1.0, "M": 0.001, "T": 1000.0}.get(text[-1:]) if text else None
    if scale is None:
        return None
    try:
        return round(float(text[:-1]) * scale, 3)
    except ValueError:
        return None


def list_models(backend: dict, timeout: float = 8.0) -> list:
    """[{"id", "label", "params_b", "size_mb"}] for the backend's server."""
    probe = dict(backend) if isinstance(backend, dict) else backend
    if isinstance(probe, dict) and not probe.get("model"):
        probe["model"] = "(none)"          # listing models does not need a selected model
    call = _prepare(probe)
    models = []
    if call.route == "ollama":
        obj = _request_json(call, "GET", call.base + "/api/tags", headers=dict(call.headers),
                            timeout=timeout)
        for item in (obj.get("models") if isinstance(obj, dict) else None) or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            details = item.get("details") if isinstance(item.get("details"), dict) else {}
            size = item.get("size")
            models.append({"id": str(item["name"]), "label": str(item["name"]),
                           "params_b": _parse_params_b(details.get("parameter_size")),
                           "size_mb": size // (1024 * 1024) if isinstance(size, int) else None})
        return models
    if call.route in ("openai", "spectranox"):
        obj = _request_json(call, "GET", call.base + "/models", headers=dict(call.headers),
                            timeout=timeout)
        for item in (obj.get("data") if isinstance(obj, dict) else None) or []:
            if isinstance(item, dict) and item.get("id"):
                models.append({"id": str(item["id"]), "label": str(item["id"]),
                               "params_b": None, "size_mb": None})
        return models
    headers = _anthropic_headers(call)
    headers.pop("anthropic-beta", None)
    after = None
    for _page in range(MAX_MODEL_PAGES):
        url = call.base + "/v1/models"
        if after:
            url += "?" + urllib.parse.urlencode({"after_id": after})
        obj = _request_json(call, "GET", url, headers=headers, timeout=timeout)
        if not isinstance(obj, dict):
            break
        for item in obj.get("data") or []:
            if isinstance(item, dict) and item.get("id"):
                models.append({"id": str(item["id"]),
                               "label": str(item.get("display_name") or item["id"]),
                               "params_b": None, "size_mb": None})
        after = obj.get("last_id")
        if not obj.get("has_more") or not after:
            break
    return models


def test(backend: dict, timeout: float = 20.0, on_error=None) -> dict:
    """Check that the backend answers. Never raises.

    "detail" is one plain sentence for the person (error_text). What really failed is handed
    to *on_error*(exception), when one is given: the caller keeps it in a log only root reads."""
    start = time.monotonic()

    def elapsed() -> int:
        return int((time.monotonic() - start) * 1000)

    def tell(failure) -> None:
        if callable(on_error):
            try:
                on_error(failure)
            except Exception:  # noqa: BLE001 - a log that fails must not fail the test
                pass

    try:
        models = list_models(backend, timeout=timeout)
    except ProviderError as exc:
        tell(exc)
        return {"ok": False, "latency_ms": elapsed(), "detail": error_text(exc, backend),
                "models": None, "code": exc.code}
    except Exception as exc:  # noqa: BLE001 - a settings screen must get an answer, not a traceback
        tell(exc)
        return {"ok": False, "latency_ms": elapsed(),
                "detail": "The connection test did not work; check the AI settings and try again.",
                "models": None, "code": "server"}
    ms = elapsed()
    label = str(backend.get("label") or backend.get("provider") or "the server")
    detail = f"Connected to {label} in {ms} ms; {len(models)} models available."
    model = str(backend.get("model") or "")
    if model and models:
        ids = {m["id"] for m in models}
        names = ids | {i[:-len(":latest")] for i in ids if i.endswith(":latest")}
        if model not in names and model + ":latest" not in ids:
            detail += f" The selected model {model} is not on that server."
    return {"ok": True, "latency_ms": ms, "detail": detail, "models": len(models), "code": None}


def _host_of(backend) -> str:
    if not isinstance(backend, dict):
        return ""
    try:
        return urllib.parse.urlsplit(str(backend.get("base_url") or "")).hostname or ""
    except ValueError:
        return ""


MSG_CLOUD_UNREACHED = "Could not reach Spectranox Cloud; check the internet connection and try again."
MSG_CLOUD_NOT_NOW = "Spectranox Cloud cannot be used right now; try again later."
# A "config" error, by its hint: what the person can do about it in AI settings.
_CONFIG_TEXTS = {
    "not_ready": "The AI is not set up yet; open AI settings and choose where the AI should run.",
    "no_address": "No server address is set; enter it in AI settings.",
    "no_model": "No model is chosen; choose one in AI settings.",
    "bad_address": ('The server address is not valid; it must start with "http://" or "https://" and name '
                    "the server."),
    "insecure": ('An address that starts with "http://" is allowed only on this computer or the local '
                 'network; use one that starts with "https://".'),
    "redirect": "The server sent this request on to another address; enter the server's exact address in "
                "AI settings.",
}


def error_text(exc, backend=None) -> str:
    """One plain sentence that tells the user what to do. Never a traceback, never a key, never
    a host name or an HTTP status, and nothing the server said: the sentence is chosen by the
    error's code (and, for "config", its hint) from fixed texts."""
    if not isinstance(exc, ProviderError):
        return ("The AI request failed unexpectedly; try again, and check the AI settings if it "
                "keeps happening.")
    local = isinstance(backend, dict) and bool(backend.get("local"))
    provider = str(backend.get("provider") or "") if isinstance(backend, dict) else ""
    cloud = provider == "spectranox"         # Spectranox Cloud: the user has no address to change
    builtin = provider == "builtin"          # the AI engine of this OS: no address to change either
    code = exc.code
    if code == "auth":
        return ("The AI service rejected the sign-in details; check the API key or the license in "
                "AI settings.")
    if code == "credits":
        return ("The AI service account has no credits left; add credits or switch to an "
                "on-device model in AI settings.")
    if code == "rate":
        if exc.retry_after:
            return (f"The AI service is limiting requests right now; wait about "
                    f"{max(1, round(exc.retry_after))} seconds and try again.")
        return "The AI service is limiting requests right now; wait a minute and try again."
    if code == "refused":
        return ("The online model declined this request; rephrase it or switch to an on-device "
                "model in AI settings.")
    if code == "bad_request":
        return ("The AI service could not accept this request; start a new conversation or pick "
                "another model in AI settings.")
    if code == "not_found":
        return ("The AI server does not have the selected model; pick another model in AI "
                "settings.")
    if code == "server":
        if builtin:
            return ("The AI on this computer had a problem; try again, or restart the computer if it "
                    "keeps failing.")
        if local:
            return "The local AI server had a problem; try again, or restart it if it keeps failing."
        return "The AI service had a problem on its side; try again in a minute."
    if code == "network":
        if builtin:
            return ("The AI on this computer is not answering; wait a moment and try again, or restart "
                    "the computer.")
        if local:
            return ("Could not reach the local AI server; check that it is running and that its "
                    "address in AI settings is right.")
        if cloud:
            return MSG_CLOUD_UNREACHED
        if provider == "custom":
            return ("Could not reach the custom AI server; check the internet connection and the "
                    "server address in AI settings.")
        return "Could not reach the AI service; check the internet connection and try again."
    if code == "timeout":
        return ("The AI did not answer in time; try again, or pick a smaller model in AI "
                "settings.")
    if code == "blocked":
        # Only Spectranox Cloud knows a license, a device and a plan. A person's own server
        # and the other AI services refuse for reasons of their own.
        if cloud:
            return ("The AI service does not allow this license or device to use that model; check "
                    "your plan in AI settings.")
        if builtin:
            return ("The AI on this computer refused this request; try again, or restart the computer "
                    "if it keeps happening.")
        if local:
            return ("The local AI server refused this request; check that it accepts requests from "
                    "this computer and offers the chosen model.")
        return ("The server refused this request; check the API key and that this key may use the "
                "chosen model.")

    if code == "config":
        hint = getattr(exc, "hint", "")
        if cloud and hint in ("no_address", "bad_address", "insecure", "redirect"):
            return MSG_CLOUD_NOT_NOW             # nothing the person could correct in a field
        return _CONFIG_TEXTS.get(hint) or "The AI connection settings need attention; open AI settings and check them."
    if code == "budget":
        return ("The AI spending limit set for this computer has been reached, so the paid online "
                "model was not used; raise or reset the limit in AI settings to continue, or use an "
                "on-device model.")
    return "The AI request failed; try again, and check the AI settings if it keeps happening."
