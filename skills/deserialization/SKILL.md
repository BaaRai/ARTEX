---
name: deserialization
description: Invoke this skill when a target accepts a serialized object (Java, PHP, Python pickle, .NET, Ruby Marshal, Node.js) as input — gadget-chain discovery, deserialization-sink identification, and safe proof-of-concept construction for insecure deserialization leading to remote code execution or object injection.
trigger: deserialization, insecure deserialization, gadget chain, ysoserial, phar deserialization, pickle rce, viewstate, java rce, .net deserialization, ruby marshal, ropgadget serialization
---

# Insecure Deserialization

Deserialization bugs are a gadget-chain-discovery problem, not a payload-guessing one: the
vulnerable sink (where untrusted bytes are deserialized) and the gadget chain (classes
already on the classpath/codebase whose side effects can be chained into code execution)
are two separate things to find before anything is sent.

## Boundaries

- **No destructive testing.** The proof-of-concept must be a side-effect-free action that
  proves control over execution (DNS/HTTP callback to an operator-approved listener, a
  sleep/time-delay, or writing to a scratch path created for the test) — never a payload
  that deletes files, drops a persistent shell, modifies production data, or pivots
  further than confirming the primitive.
- Blind RCE confirmation needs an OOB channel the operator actually controls (same
  constraint `ssrf-url-bypass` and `api-security` carry) — don't burn turns on
  callback-based payloads when no collaborator/DNS-log infrastructure is configured;
  record the hypothesis and the missing infrastructure instead.
- Identifying a vulnerable library/gadget chain by version fingerprint (e.g., a known-bad
  Jackson/Fastjson/Apache Commons Collections version) is not itself proof of
  exploitability on this target — the sink must actually be reachable with
  attacker-controlled input before this is reported as more than a hypothesis.
- Do not use a gadget chain found this way as a stepping stone to further compromise the
  host beyond confirming the primitive, without the engagement's separate authorization
  for that.

## Phase 1: Identify the sink

Look for a point where the application takes a byte stream or encoded string and turns it
back into a live object, rather than parsing structured data (JSON/XML) into a DTO.

| Language | Sink indicators |
|---|---|
| Java | `ObjectInputStream.readObject()`, `XMLDecoder`, Jackson `enableDefaultTyping`/polymorphic `@class` field, Fastjson `autoType`, a `rO0AB...` (base64) or `\xac\xed\x00\x05` (raw) blob in a cookie/param/header |
| PHP | `unserialize()` on user input, a `phar://` stream wrapper reachable via a file-operation function (`file_exists`, `getimagesize`), a serialized string starting with `O:`/`a:`/`s:` |
| Python | `pickle.loads()`/`yaml.load()` (unsafe loader)/`eval()` on a cookie or cache value — look for a base64 blob starting with `gAS` (pickle protocol 4/5 magic) |
| .NET | `BinaryFormatter`, `ObjectStateFormatter`, `LosFormatter`, a `__VIEWSTATE` parameter, `JavaScriptSerializer`/`Json.NET` with `TypeNameHandling != None` |
| Ruby | `Marshal.load()` on a cookie/session value (a string starting with `\x04\x08`) |
| Node.js | `node-serialize`'s `unserialize()` (look for `_$$ND_FUNC$$_` markers), unsafe `eval`-based deserializers |

- Check cookies, hidden form fields, cache keys, message-queue payloads, and
  inter-service RPC bodies, not just obvious API parameters — deserialization sinks are
  often in session/state handling rather than the main request body.

## Phase 2: Confirm and identify the gadget surface

- Fingerprint the stack (framework, library versions) from error messages, response
  headers, or `third-party-code-review`/`codeaudit` findings on accessible source.
- Java: `ysoserial` (`java -jar ysoserial.jar <gadget> '<cmd>' | base64`) against the
  identified library version — pick the gadget chain matching the fingerprinted
  dependency (CommonsCollections, Spring, Groovy, etc.), not a blind sweep of every chain.
- PHP: search reachable source (if available) for a `__wakeup`/`__destruct`/`__toString`
  magic-method chain ending in a dangerous sink (`file_put_contents`, `system`,
  `include`) — PHPGGC for known-framework gadget chains (Laravel, Symfony, Monolog).
- Python pickle: build a minimal `__reduce__` payload that calls a benign, observable
  command (`id`, a callback) — never a payload with persistence or destructive intent.
- .NET: ysoserial.net against the fingerprinted formatter/library (ObjectDataProvider,
  TypeConfuseDelegate, etc.); for ViewState, confirm whether `MachineKey` validation is
  enabled before attempting a forged payload — if validation is on, this sink needs the
  key to be separately leaked/weak, not just guessed.

## Phase 3: Safe proof of concept

- Prefer a time-based or OOB-callback payload over a reverse shell: `sleep(10)`/`ping -c
  1`, or a DNS/HTTP hit to an operator-approved collaborator domain, proves code
  execution without leaving a persistent artifact.
- If no OOB infrastructure is available and a time-delay isn't observable (e.g., async
  processing), the next-safest proof is writing a single uniquely-named marker file to a
  scratch/temp path and confirming its existence through an already-available read
  primitive — never to a path that could overwrite existing application files.
- Record the exact serialized payload (or its generation command), the sink location, and
  the library/version that made the gadget chain viable.

## Verification

A deserialization finding is confirmed only once code execution (or object-injection side
effect) is independently observed — the callback landed, the delay was measured, or the
marker file was read back — not merely because a payload was accepted without an error.
