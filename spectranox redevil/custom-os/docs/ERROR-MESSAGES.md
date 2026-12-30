# Error messages in Spectranox Security OS

This is the reference for every text a user can see when something does not work.
Read it before you change such a text, add one, or write code that can fail.

## 1. The owner's rule

On 2026-12-24 the page Settings > Updates showed:

> Could not check for updates: could not reach the update channel: Expecting value: line 1 column 1 (char 0).

The owner's answer: **"this is a security issue, no error should disclose about OS data"**.

That sentence showed text written by Python, not by a person. It was also untrue: the
update address had been reached and had answered (with the website's own page).

## 2. The policy

A message a user can see says, in plain everyday words, **what did not work** and
**what the person can do**. It must also be **true**.

"A user can see" means: a window, a dialog, a notification, what the OS's own commands
print in a terminal, a local web page or an answer to a browser, a screen at start-up,
at sign-in or in the installer.

| Never in a message | Examples |
|---|---|
| Text of an exception, or the name of its kind | `Expecting value: line 1 column 1`, `[Errno 28]`, `KeyError`, a traceback |
| A file path of the OS's own parts | `/etc/spectranox/guard.json`, `/var/lib/...`, `control.sock` |
| An address of a Spectranox server | a web address, a host name, an IP address, a port |
| What a server answered | `HTTP Error 404`, a status number, a piece of the reply |
| The name of an internal part | a module, a function, a setting key (`update_url`), an operation (`update.check`), an environment variable |
| A key, a token, an id, a hash | a license key, a device id, a checksum |

Allowed: what the user typed or chose, shown back to them; the output of a tool the
user ran; the OS version; plain words such as "no internet connection"; the name of a
page in Settings ("Settings > License"); a command the person should type.

Words: simple and everyday. Say "the update service", not "the update channel"; "could
not be confirmed as a real Spectranox update", not "signature invalid".

## 3. How it is done

1. **The raw text is taken out where it is made.** A library or a service answers with
   a short stable `code` (lower case, for programs) and a `reason` that is one **fixed**
   plain sentence, safe to show as it is. Never `str(exc)`, never a path, an address or
   a reply inside `reason` or inside any other field that leaves the process: an answer
   on the service's socket, a job or state file other users can read, what a command
   prints.
2. **The detail goes to the root-only detail log**, through one shared function
   (`detail_log`, section 5), and nowhere else. The detail is the exception's kind and
   text, the path, the address, the HTTP status, the first bytes of a reply. A program
   without root rights hands the line to the root service, or drops it. It never writes
   it where users can read.
3. **Only root, and only with the debug switch, sees the detail on a terminal**
   (`SPECTRANOX_DEBUG=1`, section 5).
4. **Code never compares the text of a message.** It compares the `code`. A sentence can
   then be reworded without breaking anything.
5. **Lines a service writes to the system journal are short and plain too**: what failed
   and the code. The desktop user can read the journal, so the detail goes to the detail
   log there as well.

Cleaning the window alone is not enough. The service's socket is open to every local
user, `spectranox-control call <operation>` prints the raw answer, and job and state
files are readable by everyone. That is why the text has to be right at the place where
the answer is made.

## 4. Before and after: checking for updates

Before (`llm/spectranox_update.py`): one `try` around "download and read", and one
`except` for everything, also for a reply that is not an update list.

```python
try:
    meta = json.loads(_http_get(url, ...).decode("utf-8"))
except _NET_ERRORS as exc:                      # ValueError was in this list
    out["reason"] = f"could not reach the update channel: {exc}"
    out["unreachable"] = True
```

After: the request and the reading are two steps. Each case gets its own code and its
own fixed sentence, and the exception goes to the detail log.

```python
try:
    raw = _http_get(url, _timeout(cfg), 64 * 1024, seen)
except _REQUEST_ERRORS as exc:                  # no ValueError in this list
    answered, cause = _why(exc)                 # did a server answer at all?
    code = "server_problem" if answered else "offline"
    _detail(code, f"{cause}: GET {url}: {_exc_text(exc)}")     # -> the root-only log
    if not answered:
        out["unreachable"] = True
    return _answer(out, code), cause            # code + its fixed sentence
```

| | Before | After |
|---|---|---|
| The address answers with a web page (the real case) | `could not reach the update channel: Expecting value: line 1 column 1 (char 0)`; counted as "no network"; the timer's run ends with 75, which counts as success; the vendor is told nothing | code `server_problem`: "The update service is not ready right now. Nothing is wrong with your computer. Try again later."; the run ends with 76, which the timer's service does not count as a failure (the fault is not the computer's); the vendor gets an `update_failed` report (stage `check`), once a day while the cause stays the same |
| No internet | `could not reach the update channel: <urlopen error [Errno -3] Temporary failure in name resolution>` | code `offline`: "Could not check for updates. Check the internet connection and try again."; the run ends with 75, as before |
| No update address | `no update_url configured`, shown in red as an error | code `not_set_up`: "Updates are not set up on this computer."; not an error |
| In the root-only log | nothing was kept | `2026-12-24T07:11:02Z update server_problem not_json: GET https://.../stable/latest.json: HTTP 200, text/html, 10315 bytes, begins b'<!doctype html>...'; JSONDecodeError: Expecting value: line 1 column 1 (char 0)` |

## 5. The shared pieces

They live at the end of `llm/spectranox_guard.py`, in one block. That file is already
installed in the OS, already signed, and already loaded by the libraries, so nothing had
to be added to an install script. A program that does not load the guard yet loads it
the usual way, by its path (`/usr/local/lib/spectranox/spectranox_guard.py`, then the
folder of the program itself).

### `detail_log(part, code, detail="", origin="") -> bool`

Keeps the detail of a fault for root, and for nobody else. It never raises and never
prints. Call it at the place where the fault is caught.

```python
except OSError as exc:
    guard.detail_log("models", "disk_full", f"writing {path}: {type(exc).__name__}: {exc}")
    return {"ok": False, "code": "disk_full", "reason": MSG_DISK_FULL}
```

- `part`: which program ("update", "settings", "control", "license", "ai" ...).
- `code`: the short code of the answer the user got.
- `detail`: anything that helps to find the fault. It is made one line, license keys, API
  keys, tokens and passwords are taken out (`scrub_detail(text)` does that and can be used
  on its own; the list is under "What is taken out of a detail"), and it is cut to 2,000
  **bytes** as the file stores it (`DETAIL_MAX_BYTES`; a line handed in for a user's
  program: 600 bytes, `DETAIL_USER_MAX_BYTES`). For plain letters a byte is a character;
  a letter of another script takes two to four. Paths, addresses and exception texts stay:
  they are what the log is for.
- `origin`: only for the root service, when it stores a line for another program
  (see "Programs without root rights").
- Returns `True` when the line was stored (or taken by the root service).

**As root** the line is appended to `/var/log/spectranox/detail.log`:

```
2026-12-24T07:11:02Z update server_problem not_json: GET https://.../latest.json: HTTP 200, text/html, ...
```

The folder is kept at rights 0700 and the file at 0600, both owned by root. Neither is
opened through a link, and a folder or file of another user is never written to.

How large the log can get:

| Limit | Value | Name in the guard |
|---|---|---|
| One detail of root's own lines | 2,000 bytes | `DETAIL_MAX_BYTES` |
| One detail handed in for a user's program | 600 bytes | `DETAIL_USER_MAX_BYTES` |
| Root's own lines in `detail.log` | 1 MiB; a line of root's that would go over it makes the file `detail.log.1` (one older file is kept) and starts a new one | `DETAIL_LOG_MAX_BYTES` |
| All lines handed in for users' programs, together, in `detail.log` | 256 KiB; when that share is full the oldest of them go, never a line of root's, and such a line never makes the file the older one | `DETAIL_USER_SHARE_BYTES` |
| One file | at most 1 MiB + 256 KiB | |
| The whole log (`detail.log` and `detail.log.1`) | at most 2.5 MiB | |

Root reads it with:

```
sudo cat /var/log/spectranox/detail.log
```

**Programs without root rights** (Settings, a command typed without sudo) write
nothing. `detail_log` hands the line, cut to 600 bytes, to the root service: one request
`{"op": "detail.log", "args": {"part", "code", "detail"}}` on the service's socket,
which must belong to root. When the service is not running, does not know the operation
or refuses, the line is dropped. A service that does not answer within a second is not
asked again by that program for 60 seconds (`DETAIL_HAND_OFF_PAUSE_SEC`); the details of
that minute are dropped. The service stores the line with
`guard.detail_log(part, code, detail, origin="uid:1000")`, which adds `[from uid:1000]`
to the line: such a line comes from a user's program and is not proof of anything.

**What one user can put into the log, through the root service.** The service's socket
is open to every local user, so the service (`llm/spectranox-control.py`, `UserLines`)
counts for each user:

- the lines the user's programs hand in (`[from uid:1000]`), and
- the lines the user's other requests make any part of the OS write while the service
  answers them: a request that fails, a sync without internet, a model that is not in the
  list. Such a line is written with `[from request-of-uid:1000]`, whichever library wrote
  it (the service puts a gate in front of `detail_log` of every copy of the guard in its
  process).

Both come out of one budget for each user, counted in **bytes** as the file counts them:
one detail is cut to 600 bytes; 30 lines and 16 KiB a minute; 240 lines and 128 KiB an
hour. Over the budget a handed-in line is answered with the code `rate`, a line caused by
a request is dropped, and root finds `N lines were left out` in the log afterwards. The
same line again within a minute is not written again: `the line before this one came N
more times`. The journal has its own budget: the requests of one user leave at most 20
lines a minute there, then one line that more are left out. The service's own work (its
timers and connections) and root's own requests are not limited and not marked.

A request whose text cannot be written as UTF-8 (half of a character pair, sent as
`\ud800`) is refused as `bad_args`, and every answer is written in plain ASCII, so no
text inside an answer can make the sending of it fail.

### What is taken out of a detail

`scrub_detail(text, limit=2000)` makes the text one line and takes out what must not be
kept even for root. `limit` counts characters (`DETAIL_MAX_CHARS`); `detail_log` then cuts
by bytes as said above. In place of what was taken out stands `[hidden]`, `[key]`,
`[license key]` or `[private key]`.

| Taken out | Examples |
|---|---|
| A license key | with dashes, spaces, long dashes, underscores or nothing between its five groups |
| The value after a name that holds a secret word (`token`, `secret`, `password`, `passwd`, `passphrase`, `api_key`, `private_key`, `credential`, `cookie`, `auth`, `verifier`, `grant`, `proof`, `session`, `psk`, `csrf`, `xsrf`, `appcheck`) | `password: ...`, `PGPASSWORD=...`, `"cloud_token": "..."`, `X-Api-Key: ...`, `--password ...`, `password '...'`, also `key=` and `sig=` |
| Sign-in headers | `Authorization: Bearer ...` and `Basic ...` keep the first word. With any other word for the kind (`Token`, `Bot`, `GenieKey`, `SharedAccessSignature`, a vendor's own word; no list of kinds is kept) the kind and what follows it go: one word, or a list of fields with commas between them (`Digest`, `Signature`). A value with no kind before it goes as well. `Cookie:` and `Set-Cookie:` with every pair |
| A private key between its BEGIN and END lines, also one that is cut off | `-----BEGIN ... PRIVATE KEY-----`, the `PGP PRIVATE KEY BLOCK`, the form with four dashes |
| Keys known by their beginning | `sk-`, `pk-`, `rk-`, `spx1-`, `AIza`, `AKIA`, `ASIA`, `ghp_` and its relatives, `github_pat_`, `glpat-`, `hf_`, `gsk_`, `npm_`, `pypi-AgE`, `ya29.`, `xox.-`, signed tokens (`eyJ...`). Each needs the length of a real key after it, so a short word stays; `glpat-` followed by ordinary words with dashes between them stays too |
| A name and password in an address, and what follows its `?` | `https://user:password@host`, `http://:password@host` |
| One-time codes | 6 to 8 digits after `code`, `otp` or `pin`; the code of a first set-up (`Setup token for the /setup page: ...`), also when an address or a time stands before it |
| A long hash, after its first 12 characters; any other piece of 40 or more letters and digits with capitals, small letters and digits | |
| Characters that are not seen | control characters and line breaks become a space; text direction marks, zero width characters, the byte-order mark, private-use and unassigned characters, halves of a character pair, fillers and variation selectors are removed |

The word `signature` is treated on its own, because it is also an everyday word of the log
("signature: the bundle of release 1.1.0 does not match"). After a name that holds it, only
a value with the shape of a real signature is taken out: 16 or more hex digits, or 16 or
more base64 letters in one piece that hold capitals, small letters and a digit, or that end
in `=`. A word for the kind may stand before it (`sha256=...`). Ordinary words, paths, file
names and names put together from words and numbers (`bundle-release-2026-12-24`,
`release_1_1_0_stable_amd64`, `expected-ed25519-got-rsa`, `updates/stable/spectranox-1`)
stay.

After `Authorization:` only what can be a credential is taken out, and the rest of the line
stays. `authorization: token abc123 status=401 path=/etc/x took=3s` keeps everything from
`status=401` on, and a sentence such as `authorization: key not found in /etc/x` stays as it
is. A word of 6 or more characters counts as a credential by its shape: it has a digit, or
capitals and small letters mixed (a program's own name such as `PermissionError` is not
one), or `=` at its end, or it is 20 or more characters that are not ordinary words. A path
and an address are not one. A line that ends right after
`Authorization: <one word>` or `Authorization: <kind> <one word>` loses those words whatever
they look like, because a header on its own holds nothing else.

What it cannot know: a password of several words without quotes (only its first word
goes), a key of 25 characters glued to other letters without dashes, a secret that
stands after no name and has no known shape, and a password of small letters only after
`Authorization: <kind>` when more words follow it on the line. Do not put a secret into a detail and rely
on this; it is the second net. A public key and a certificate are not secrets and stay.

### `debug_details(stream=None) -> bool`: the debug switch

The one test for "may a detail be printed here?". It is `True` only when **all three**
hold: the program runs as root, `SPECTRANOX_DEBUG=1` is set, and `stream` (default:
stderr) is a terminal. A service has no terminal, so it can never print a detail into
the journal, whatever its environment says.

```python
if guard.debug_details():
    print("detail: the update address is " + url, file=sys.stderr)
```

### `show_details(stream=None) -> int`

For a command typed in a terminal. It prints the details this process logged (each line
starts with `detail: `) and forgets them. It prints only while `debug_details(stream)`
is true, so it can be called without a check, once, at the end of `main()`. Details are
remembered for it only while the switch is on, and each copy of the guard remembers its
own: call it on the copy the code used (`spectranox_update.guard`, for example).

```python
guard.show_details()
```

For root:

```
sudo env SPECTRANOX_DEBUG=1 spectranox-update check
```

### Shell scripts

A shell script hands the detail in on standard input, never as an argument (every user
can see the arguments of a running program):

```sh
spx_fail() {    # spx_fail PART CODE "plain sentence" "detail"
    echo "$3" >&2
    printf '%s' "$4" | python3 /usr/local/lib/spectranox/spectranox_guard.py detail-log "$1" "$2" >/dev/null 2>&1 || true
    if [ "$(id -u)" = 0 ] && [ "${SPECTRANOX_DEBUG:-}" = 1 ] && [ -t 2 ]; then echo "detail: $4" >&2; fi
}
```

### Names in the guard, for reference

| Name | What it is |
|---|---|
| `detail_log(part, code, detail="", origin="")` | keep one detail line for root |
| `debug_details(stream=None)` | the debug switch |
| `show_details(stream=None)` | print the logged details of this process, for root on a terminal |
| `scrub_detail(text, limit=2000)` | one line, with keys and tokens taken out; `limit` in characters |
| `DETAIL_LOG_DIR`, `DETAIL_LOG_NAME`, `DETAIL_LOG_MAX_BYTES` | `/var/log/spectranox`, `detail.log`, 1 MiB |
| `DETAIL_MAX_CHARS`, `DETAIL_MAX_BYTES` | 2,000 characters for `scrub_detail`; 2,000 bytes of one detail in the file |
| `DETAIL_USER_MAX_BYTES`, `DETAIL_USER_SHARE_BYTES` | 600 bytes of one handed-in detail; 256 KiB for all handed-in lines together |
| `DETAIL_HAND_OFF_PAUSE_SEC` | 60 seconds without asking a service that did not answer |
| `os_version(cfg=None)` | the installed version; a version file that cannot be read gives the version of the settings and one line (`guard version_unreadable`) |
| `DETAIL_HAND_OFF_OP`, `CONTROL_SOCKET_PATH` | `"detail.log"`, the root service's socket |

A copy of the guard that runs from the source tree (the tests, and the programs they
start) never writes the real log of the machine it runs on. It writes only where a test
sends it (section 7). The installed program always writes to `/var/log/spectranox` and
ignores the environment.

## 6. The codes of the updater

`spectranox_update.check()` and `apply()` answer with `code` and `reason`; the sentences
are the table `REASONS` in `llm/spectranox_update.py`. `check()` also says `checked`:
true only when it really learned which version is offered.

| Code | The sentence | When |
|---|---|---|
| `up_to_date` | Spectranox OS is up to date. | nothing newer is offered |
| `available` | A new version of Spectranox OS is ready to install. | a newer version is offered |
| `offline` | Could not check for updates. Check the internet connection and try again. | nothing answered: no internet, the name was not found, the connection was refused, dropped or could not be made securely, no answer in time |
| `server_problem` | The update service is not ready right now. Nothing is wrong with your computer. Try again later. | the address answered, but not with an update list: an HTTP error of any status, a web page, an empty or too large reply, text that is not UTF-8 or not JSON, JSON of the wrong shape |
| `not_set_up` | Updates are not set up on this computer. | no update address. Not an error |
| `setup_problem` | Updates are not set up correctly on this computer. Contact support. | the update address or the channel name cannot be used |
| `auto_off` | Automatic updates are switched off, so nothing was installed. To install an update now, run 'sudo spectranox-update apply --force' in a terminal. | `apply` without `--force`, automatic updates off |
| `license_revoked` | Updates are paused because the license on this computer is no longer valid. Open Settings > License to see why. | |
| `license_place` | Updates are paused because this computer has no place in your license. Open Settings > License to see what to do. | |
| `license_expired` | Updates are paused because the license on this computer has run out. Open Settings > License to see what to do. | |
| `license_stale` | Updates are paused because this computer has been offline for too long. Connect to the internet and try again. | |
| `needs_root` | Run this command with sudo. | `apply` typed without sudo, when there is an update to install |
| `download_offline` | The update could not be downloaded. Check the internet connection and try again. | nothing answered while downloading the update or its signature |
| `download_problem` | The update could not be downloaded because the update service is not ready right now. Nothing is wrong with your computer. Try again later. | the download address answered with an error, or the file is larger than allowed |
| `not_confirmed` | The update was not installed because it could not be confirmed as a real Spectranox update. Nothing was changed. | the checksum or the signature does not match, the signature cannot be checked, or the version inside is not the announced one or not newer |
| `faulty_update` | The update was not installed because the update file is faulty. Nothing was changed. Try again later. | the signed file holds something that is not allowed, or cannot be unpacked |
| `install` | The update could not be installed, so nothing was changed. Free some disk space or restart the computer, then try again. | this computer could not unpack or write it; everything was put back |
| `restore` | The update could not be installed, and some files could not be put back as they were. Restart the computer, then check for updates again. | a write failed and the undo failed as well |
| `updated` | Spectranox OS was updated. | |
| `updated_unconfirmed` | Spectranox OS was updated, but the system files could not be confirmed as original afterwards. Restart the computer. If Settings > About still shows a problem, contact support. | installed, but the integrity check does not pass afterwards |

How the command `spectranox-update` ends:

| Exit code | `check` | `apply` |
|---|---|---|
| 0 | up to date, or updates are not set up | done, or nothing to do |
| 10 | an update is ready | |
| 75 | no connection (`offline`) | no connection (`offline`). The timer's service counts 75 as success and asks again later |
| 76 | the update service answered, but not with an update list (`server_problem`) | the same. The timer's service counts 76 as success too and asks again later |
| 1 | any other fault | any other fault |
| 3 | a part of Spectranox is missing or damaged | the same |

Only "nothing answered" ends with 75. An update address that answers with something
else is a fault on the vendor's side, not of the computer: the run ends with 76 and
`apply` sends an `update_failed` report (stage `check`, the code, and one short cause word
such as `not_json` or `http_error`; never an address or a text). That report is sent at
most once a day while the code and the cause stay the same, and again at once when either
changes or after a check that worked. A fault of the set-up of the computer
(`setup_problem`) ends with 1.

`spectranox-update.service` lists 75 and 76 under `SuccessExitStatus`; they are
`UNIT_SUCCESS_EXIT_CODES` in `llm/spectranox-update.py`, and a test keeps the two the same.

## 7. Testing

Every fixed message gets a test that fails when the fix is undone. Force a real failure
(a web page instead of JSON, a refused connection, a full disk, a missing file, a bad
signature) and look at what the user would see.

`llm/plain_text_checks.py` is the shared checker. It is a test helper and is never
installed.

```python
sys.path.insert(0, str(Path(__file__).resolve().parent))
from plain_text_checks import assert_plain, assert_answer_plain, problems_in, DetailLog, FakeTerminal
```

| Call | What it does |
|---|---|
| `assert_plain(text)` | fails and lists every problem: exception names and wording (also what the system, a shell, a tool, a database or a browser script says, in any letter case), internal paths and file names, addresses, server replies (also a bare status: "answered 503", "code 404", "port 8443"), key-like text, internal names, the names of programs the OS is built from, the names of the systems underneath, unreadable characters, technical words, unfilled `{templates}` |

| `assert_plain(text, sentence=True)` | also: starts with a capital letter, ends with `.`, `?` or `!`, at most 300 characters |
| `assert_plain(text, allow=("example.com",))` | the user's own input may be shown back: name it and it is left out of the check |
| `assert_plain(text, skip=("technical word",))` | leaves one kind of check out; say in the test why. The kinds are in `KINDS` |
| `assert_answer_plain(answer)` | `answer["code"]` is a lower-case code, `answer["reason"]` a plain whole sentence (`text_keys=` for other fields), and **every other text in the answer, in any field at any depth,** is plain too: a leak beside the sentence fails. Fields named `code`, `codes`, `..._code` are checked as codes. Fields for programs are left out only when they are named: `data=("path",)`; `arg` and `meta` (`DATA_FIELDS`) always are |
| `problems_in(text)` | the list of problems, empty when the text is plain |
| `exception_text_uses(source)` | where Python code turns a caught exception into text outside a call to the detail log; use it on a finished file: `assertEqual(exception_text_uses(path.read_text()), [])`. It follows a copy of the name (`e2 = exc`) and finds `str()`, f-strings, `+`, `%`, `.strerror`, `.args`, `.filename`, `.reason`, `.msg`, `type(exc).__name__`, `traceback.format_exc()`, `sys.exc_info()`, the exception handed to `print`, `log_...`, `sys.exit` or `raise Something(exc)`. `allowed_calls=` names more ways to the detail log; `strict=True` lists every function that is handed the exception |


The checker finds the shapes of a leak. It cannot tell whether a sentence is true or
helpful: read every sentence yourself as well.

The detail log in a test:

```python
log = DetailLog(self, module.guard)      # a temporary folder; give it every guard copy the code uses
res = module.do_something()              # the forced failure
self.assertEqual(res["code"], "server_problem")
assert_answer_plain(res)
self.assertIn("HTTP Error 404", log.text())      # the detail is in the root-only log ...
self.assertNotIn("404", json.dumps(res))         # ... and nowhere in the answer
```

- A program the test starts as its own process is sent to the same folder with
  `env=dict(os.environ, **log.env())` (the variable `SPECTRANOX_DETAIL_LOG_DIR`, which
  only a copy run from the source tree obeys). Name a folder that does not exist yet, or
  one with rights 0700: a folder that is open to others is left as it is and nothing is
  written into it.
- The debug switch prints to a terminal only. In a test give it one:
  `contextlib.redirect_stderr(FakeTerminal())`, with `guard._is_root` patched and
  `SPECTRANOX_DEBUG=1` in `os.environ`.
- Several modules hold their own copy of the guard (`spectranox_update.guard` is one).
  Patch the copy the code under test uses.

The tests of the shared pieces are in `llm/test_errors_show_no_internals.py`; the tests
of the updater, with every failure case, in `llm/test_spectranox_update.py` and
`llm/test_spectranox_update_control.py`.

## 8. Still to do, by the other parts

**The root service (`llm/spectranox-control.py`)**
- Add the operation `detail.log`, so that programs without root rights can hand a line
  in. It takes `part` and `code` (text, 40 characters at most) and `detail` (text,
  2,000 at most), keeps a limit for each user (for example 30 lines a minute; over it
  the answer is the code `rate`), and calls
  `guard.detail_log(part, code, detail, origin=f"uid:{uid}")`. The answer is
  `{"stored": true}`. The line must not be copied into the journal.
- `Daemon._report()` writes the exception's kind and text into the journal today. The
  journal line becomes short and plain; the kind and text go to
  `guard.detail_log("control", code, ...)`.
- The answers of the service follow section 3 (`code` and a fixed sentence).

**Settings (`live-build/home-ui/spectranox-settings.py`)**, the Updates page
- Show `check["reason"]` as it is. Do not put "Could not check for updates:" in front.
- Choose colour and icon by `check["code"]`: `not_set_up` is plain information, not an
  error; `offline`, `server_problem` and `setup_problem` are problems.
- Replace the comparison with the text "up to date" by the code (or by `checked`).
- Write "Last checked" only when `check["checked"]` is true.

**The license parts (`llm/spectranox_guard.py` and others)**
- The block at the end of `spectranox_guard.py` (from "Error details" to the end of the
  file) stays in one piece.
- `verify_signature()` and `verify_integrity()` still hand back the output of a tool and
  file paths as their reason. The updater keeps those out of its answers; other callers
  must do the same, or the reasons become codes.

**Shell scripts**: the function in section 5.

**The terminal programs** (`spectranox-cli.py` and the others, later): the bare test of
`SPECTRANOX_DEBUG` becomes `guard.debug_details()`.

## 9. Check list for a change

1. Does the answer carry a `code` and a fixed `reason`? Is the sentence true in every
   case that leads to it? Does it say what the person can do?
2. Does the detail go to `detail_log`, and to nothing else (no answer field, no state
   file, no journal line, no `print`)?
3. Does any code compare the text of a message? Change it to the code first.
4. Is there a test that forces the failure, checks the code, the exact sentence and
   `assert_plain`, and finds the detail in the detail log?
5. Does that test fail when the fix is undone? Try it on a scratch copy.

## Decisions taken while the owner was away (2026-12-24)

Choices a review left to the owner. Each writer took the cautious one and names it here; the
owner can turn any of them back.

**The shell commands and the build scripts (review rv4)**
- *The menu entry "<OS name> DeepSeek AI"* (hook 0200) is now named "<OS name> AI Chat
  (Terminal)", its window "<OS name> AI Chat". Reason: the name of the model family is a
  detail of the inside of the OS, and the AI itself is told never to call itself by it. What
  the entry runs is unchanged. The second entry, which
  `live-build/scripts/build-desktop-branding-pack.py` writes, was changed in the round after:
  it now also says "Spectranox AI Chat (Terminal)", and its window "Spectranox AI Chat". Not
  changed: the name of the command `deepseek-ctl` (its other name `spectranox-ai` exists).
- *`deepseek-ctl list` and `deepseek-ctl use`* no longer print the engine's own names of the
  models. The list reads "Size / Downloaded / In use" with "yes", "no" and "yes, not set up
  yet". Root sees the names with the debug switch. `deepseek-ctl status` still names the
  models that are on the computer: that list is what the command is for.
- *The settings file `/etc/spectranox/os-config.env`* (readable by every user): hook 0300, the
  last hook that reads it, now takes out the build computer's folders (`BUILD_ROOT`,
  `OLLAMA_MODELS_DIR`) and the first password (`OS_PASSWORD`), and sets the engine's address
  to this computer's own. `deepseek-ctl` never takes the engine's address from that file.
  `build-iso.sh` still copies the whole file in; hooks 0100 and 0200 need it until then.
- *A locked-down computer* (`protocol lockdown`, `protocol doomsday`): `deepseek-ctl` says "The
  AI is switched off while this computer is locked down. It works again when the lockdown is
  lifted." and `artex-ctl status` says "AI engine: switched off while this computer is locked
  down". This tells every user of the computer that it is locked down. The other choice was
  to keep "not running yet. Wait a minute", which is not true there.
- *The AI engine that starts when it is first used*: `deepseek-ctl help` and `use` no longer
  connect to the engine, and `artex-ctl status` says "AI engine: starts when it is first used"
  without connecting. Not confirmed on a real start of the OS (it needs systemd).
- *"Running" means the right kind of reply.* `deepseek-ctl` and `artex-ctl` call the engine
  or ARTEX running only when the address answers with a JSON object. Any other reply is
  "did not answer as expected" or "not running".
- *Passwords in the detail log.* `artex-ctl` and `artex-bootstrap.sh` take out what follows a
  name such as `password:`, `PGPASSWORD=` or "Setup token ...:" before a detail is handed on
  (`spx_hide_secrets`). `guard.scrub_detail` hides all three forms itself as well (section
  5, "What is taken out of a detail"), so a detail that reaches the log another way is
  covered too.
- *The checker.* The shapes of a tool's own error line (`jq: error ...`, `bash: line 51: ...`,
  `curl: (60) ...`, "Argument list too long", "port 11434", the names of inner programs) are
  rules in `llm/test_scripts_show_no_internals.py` (`SHELL_NOISE`, `shell_noise_in`,
  `all_problems_in`), used by every test of the shell commands. The shared
  `plain_text_checks.py` got the same rules later in the day (see the block of the root
  service below); the scripts' own helper still works.

**The license parts and the detail log (review rv3, and rv2-7)**
- *The start-up script and a damaged license command.* When `spectranox-guard gate-needed`
  ends with anything but 0 or 1 (a part is missing or damaged; the command now says that in
  one plain line and ends with 3), the script still goes on to the desktop without the license
  screen, as before. It now writes "the license could not be checked on this computer" into
  its root-only log. The other choice, showing the license screen, was not taken: the screen
  and the text prompt need the same damaged part, so the computer would never reach a desktop.
  Which of the two is wanted is the owner's to decide.
- *Lines a user's program hands in to the detail log* stay in `detail.log`, but can no longer
  push out a line root made: one such detail is cut to 600 bytes, all of them together take at
  most 256 KiB of the file, the oldest of them go first, and only root's own lines make the
  file the older one. A separate file for them was the other choice; it was not taken because
  the tests of the other parts and their shared helper look in `detail.log`. One file can now
  be up to 1 MiB + 256 KiB, so the log takes at most 2.5 MiB (section 5 has the table).
- *A detail is cut by bytes:* 2,000 bytes for root's own lines (for plain letters that is the
  same as characters), 600 for a handed-in one.
- *A service that does not answer a hand-off in time* is not asked again by that program for
  60 seconds; the details of that minute are dropped. Before, every detail waited a second.
- *The state of a license is told by a code and a fixed sentence* (`LICENSE_REASONS` in
  `spectranox_guard.py`): `active`, `not_activated`, `needs_root`, `revoked_by_vendor`,
  `no_longer_exists`, `revoked`, `expired`, `device_limit`, `device_removed`, `offline_too_long`. The words kept in the license
  record are never shown, and "offline for too long" no longer says how many days are allowed.
  The record gets a new field `revoked_code`; `revoked_reason` and the vendor's report stay.
- *The number of computers of a plan* (`docs/COMPUTER-LIMIT.md`) has its own codes and sentences:
  - `device_limit`: "This key is already used on 1 computer, the most your plan allows." (with the plan's
    number; without a number that can be read, "on as many computers as your plan allows"). Answer to a typed
    key, at start, and the state of the license after a re-check.
  - `device_removed`: "This computer was removed from your license. Type your license key to use it again."
    The same places; Settings says "Enter" in place of "Type" after a key was entered there.
  - `device_blocked`: "This license cannot be used on this computer right now. Contact support." Answer to
    a typed key and at start only; the computer, the license or its owner's account is paused.
  - `throttled`: "Too many tries. Wait 5 minutes and try again." Answer to a key only; nothing is activated.
  - Notices, the AI assistant, updates (`license_place`) and the terminal have their own words for the first
    two; they never say that the license was revoked.

  The license screen and Settings show "Upgrade" and "Manage my computers" with the first two. No answer from
  the website (no page yet, no connection, a fault, a wrong proof) is not told to anyone: it is
  `place_no_answer` in the detail log, and activation goes on. Nothing about other computers is ever shown.
- *An empty reply of the license server* is now a fault of the server (`server_problem`), not
  "this key is not recognised". At the regular check this means an empty reply no longer marks
  a license as gone; the database's own answer for a key that does not exist (`null`) still does.
- *The account's masked e-mail address* is shown and kept only when it has the shape of one
  (a name with at least one masking character, one @, a host name with a dot). Anything else
  the account service sends is left out; `spectranox-account status` then says "This system
  is registered to an account."
- *`spectranox-account` ends with 3*, like the other commands, when a part is missing or
  damaged (it ended with 1).
- *One spelling:* "license" in every sentence of the account parts, as in the rest of the OS.
- *The three background units* are named "Spectranox check after connecting", "Spectranox
  regular background check" and "Spectranox background check timer".
- *Start-up lines off the screen* (`ShowStatus=no`, audit licence-11) were NOT switched off:
  that hides every unit's line, also on the fail-safe start that exists to show them, and it
  cannot be tried without starting the OS. The descriptions themselves are plain. Owner's call.
- *What the scrubber now takes out as well:* a key typed without dashes, with spaces, long
  dashes or underscores; `name: value` and `name=value` for every name that holds a secret
  word (`cloud_token`, `SPECTRANOX_SECRET`, `X-Api-Key`, `passphrase`); cookies; `--password
  x`; `password 'x'`; a network tool's command line; `grant`, `verifier` and `proof` fields;
  one-time codes; Google, AWS, GitHub and signed tokens; private keys; characters that are
  not seen. It cannot know an unquoted password of several words, or a key of 25 characters
  glued to other letters without dashes.

**Updates (f-update)**
- The update address was left as it is. Nothing is published there yet and only the owner
  can publish it, so it still answers with the website's own page.
- "The update service answered something unexpected" (`server_problem`) got its own exit
  code, 76, and `spectranox-update.service` counts it as finished without a failure. A
  computer no longer sits in the failed state after every run of the timer for a fault that
  is not its own. Settings > Updates still shows the plain red line.
- The `update_failed` report for the stage `check` is sent at most once a day for each
  computer while the code and the cause stay the same, and again when either changes.
- A fault while downloading an offered update (`download_problem`) still ends with 1 and
  is reported every time. For the owner: should it be treated like `server_problem`?
- Not changed, waiting for the owner (review finding rv1-9): the page Settings > Emergency
  protocols still names the start-up switch used to get back in after doomsday; the Device
  ID is still shown on Settings > License and Settings > About; the About window of the
  desktop still shows the kernel's version (now with the base system's name taken out in
  every form it can have).

**The terminal programs (f-terminal), second round**
- *Details for root at the end of a command* (review finding rv5-10): the document was right
  and the programs were not. `spectranox`, `spectranox-rag`, `spectranox-scope`, `protocol`
  and the Studio now call `show_details()` once when they end. Each part of `spectranox`
  holds its own copy of the guard, so every copy is asked. An error nobody caught is shown to
  root this way too (one line, at most 2,000 characters), no longer as a second printed copy.
- *The AI address for the document search* is handed over in the environment
  (`SPECTRANOX_AI_FOUND_AT`, and `OLLAMA_HOST` for an older copy of the search program),
  never as `--host`. `--host` means "the user typed this address"; only then a sentence says
  "the address you gave" and the address is shown back in the command to type.
- *Exit code of `spectranox ask`:* 1 when the AI gave no usable answer (a reply of the wrong
  shape, an error in place of a reply, an empty answer). It was 0 with an empty line. Every
  other exit code is as it was.
- *A setting that cannot be saved* (`/guardrails preset`, `reset`, `on`, `off`, `/mode`,
  `/policy reset`, `add-rule`, `add-framework`): the change stays in use until the program
  ends, the sentence says so, the command ends with 1 and the chat session stays open.
- *After a step that broke inside Spectranox* the AI model is told that the fault says nothing
  about the user's target, not to guess a cause and not to run that step again. The line "All
  tool actions above succeeded" is sent only when no step of the batch failed; a failure is
  known from a flag of the step, and a result that carries an error without `"ok": true`
  counts as one.
- *`spectranox opsec on|off --dry-run` without root rights* shows in words which parts of the
  computer a real run would change. The step list (command lines, files of the OS, local
  ports) is for root, as with `protocol`. No extra option is needed for root.
- *The refusals of the command step* were reworded as sentences. What is refused did not
  change (the patterns are the same).
- *The extra tool collection* answers with `base_system_package`, `apt_package`,
  `portable_source` and `not_portable`. The list file keeps its own keys.
- *The Studio page* says "NOT CHECKED" for the AI when the Studio itself did not answer, and
  the Studio answers a request it has no route for (another method, an unreadable request
  line) with its own sentence as JSON and the standard short status phrase.
- *Left as they are, for the owner:* `sudo protocol ... -v` shows the error's own text to
  root without `SPECTRANOX_DEBUG`, and the lockdown engine keeps the system's words in its
  record of steps (shown to root with `-v` only). The page of the Studio still calls the AI
  engine by its name ("Ollama") beside the model list.
- *The cover switch and the Tor identity* (review finding rv5-8; done in the round after):
  `spectranox_opsec_switch.py` and `spectranox_tor_identity.py` now send the detail of every
  fault to the root-only detail log through `guard.detail_log` (parts `opsec` and `tor`) and
  keep no log of faults of their own. Their notes are kept in a checked folder: the one
  `SPECTRANOX_STATE_DIR` names and no other, or else `spectranox` in the user's state folder
  (for root, `/run/spectranox/state` when that one does not pass). The folder must be a real
  folder, not a link, belong to whoever runs the program and have the rights 0700; for root,
  no folder above it may belong to another user or be open to others' changes. There is no
  folder under `/tmp` any more: when no folder passes, nothing is written and the answer has
  the code `no_safe_folder`. The one file left in that folder that grows is the output of
  the rotation worker, `tor-rotate.log`: rights 0600, never opened through a link, and cut
  to its last 256 KiB (`ROTATE_LOG_MAX_BYTES`) when rotation starts and after every round.

**The root service, its libraries and the checker (review rv2)**
- *What a user's requests may write into the root-only log and the journal* is limited for
  each user (section 5, "What one user can put into the log"): 30 lines and 16 KiB a minute,
  240 lines and 128 KiB an hour, one detail 600 bytes, the same line once with a count; 20
  journal lines a minute. The numbers are a choice: `DETAIL_*` and `JOURNAL_LIMIT` at the top
  of `llm/spectranox-control.py`. A line that a failing request causes is cut to 600 bytes
  like a handed-in one, so a long exception text of such a request is kept only in part.
  Lines written by a download after its request was answered are not marked with the user;
  they are bounded by the next point.
- *Model downloads:* a user may start 10 a minute; a name that is not in the list of models
  is refused at once (`no_list`, `unknown_model`) and no longer becomes a job; 30 finished
  jobs are kept, on the disk and in the service's memory; the job record every user can read
  no longer holds the service's process number and the number of the computer's start (they
  are in `jobs-owner.json`, readable by root only).
- *What the service hands out on its socket:* the answer about one model (`models.plan`) now
  holds only what a person reads (may it be downloaded, why not, how large), for every
  caller. The whole state (`state`) goes to root as it is; every other caller gets it without
  the download links, the addresses, checksums and signatures of files, the license's
  fingerprint and the addresses of the Spectranox servers. No program of the OS asked the
  service for those.
- *NOT changed, the owner's call:* the same data stays readable for local users in three
  files of the control layer (`state.json`, `public.json`, `license.json` under
  `/var/lib/spectranox/control`, rights 0644). The programs a user runs (the AI settings, the
  Settings window, the `spectranox` command) read them directly, and the first two hold what
  Spectranox publishes for every device without a sign-in. Closing them (0640 and a reduced
  copy for users) would need those programs changed and a real start of the OS to try it, so
  it was not done. `spectranox-control call` and `--raw` are for root because their output
  names inner fields, not because the data is secret; the comments in the code say so now.
- *"That took too long and was stopped"* was not true: the request is not stopped and may
  still finish. The sentence is now "That is taking longer than expected. It may still
  finish: wait a moment and look again before you try again." Stopping the request itself was
  not attempted.
- *A sync that could not store its answer* says "Free some disk space" only when the disk is
  full (code `disk_full`); in every other case "Restart the computer and try again" (code
  `not_saved`). `spectranox-control sync` typed by a user while the service is down no longer
  asks Spectranox at all and says that the service is not running.
- *An answer of the wrong shape to a sync* (a list, a text, nothing at all) now counts as
  `server_problem` instead of "done". It is still stored as before, so what the OS does with
  such an answer is unchanged; only what the person is told changed. A Spectranox database in
  which nothing is published yet therefore gives "Spectranox answered, but the answer could
  not be used."
- *A request an AI server refuses (403):* only Spectranox Cloud is told about the license, the
  device and the plan. The other online services: "check the API key and that this key may
  use the chosen model"; a person's own server and the AI on this computer get sentences
  without a key.
- *The shared checker `llm/plain_text_checks.py`* got the rules all five reviews asked for,
  among them the shell rules the scripts' tests kept for themselves. Choices in it: "Debian"
  counts as a name of the system underneath, like "Kali"; "apt" alone is not flagged ("sudo
  apt install git" is a command for the person to type); security words such as "RCE" are not
  flagged (the AI talks about them on purpose); `arg` and `meta` are the two fields of an
  answer that are never read as texts for a person (`DATA_FIELDS`).

**The rules of the detail log and the version file (g-guard), fourth round**
- *The word "signature"* no longer hides the ordinary word that follows it. After such a name
  only a value with the shape of a real signature is taken out (the exact shape is in the
  block of the fifth round below). The other choice was to keep hiding
  every word after it; it made the updater's own lines unreadable. The updater's lines that
  start with `sign_check:` work with either rule and were left as they are.
- *The code of a first set-up* ("Setup token for the /setup page: ...") is taken out when it
  has a digit in it and is 6 or more characters long. A word without a digit after "setup
  code ...:" stays, so that a sentence such as "the setup code page could not be opened:
  timeout" keeps its last word.
- *Sign-in headers of another kind than Bearer and Basic* lose the word for the kind as well
  ("Authorization: [hidden]"). Since the fifth round this holds for every word, not for a
  list of known kinds.
- *A public key and a certificate stay in the log.* They are not secrets, and the log names
  the public key of the OS in several faults. Only private keys are taken out.
- *Characters that are not seen:* private-use and unassigned characters and halves of a
  character pair are now removed as well. A new picture character that this version of the
  system does not know yet goes with them. Letters of every script and their marks stay.
- *A version file that cannot be read* (damaged, not UTF-8, a folder in its place) gives the
  version of the settings, exactly as a file that is not there always did, and one line
  `guard version_unreadable` in the root-only log: one for each kind of fault in each
  program run, not one for each time the version is asked. A file that is not there is not
  noted: that is the usual state of a computer that was never updated.
- *How many lines one user may hand in* was checked, not changed: the root service counts
  them for each user (section 5). The review's other proposal, about 30 lines an hour, or a
  file of their own, was not taken; the numbers stay the owner's to change.

**The rules of the detail log (h-guard), fifth round**
- *Any word may name the kind after "Authorization:".* No list of kinds is kept: a vendor's
  own word ("Bot", "GenieKey", "SharedAccessSignature") is treated like "Token". The price is
  that the rule has to tell a credential from an ordinary word by its shape (section 5, "What
  is taken out of a detail"). Where the two cannot be told apart, the choice was: a line that
  ends right after the header loses the words (hidden too much rather than too little), a
  longer sentence keeps them. So "authorization: not given" becomes "authorization:
  [hidden]", and a password of small letters only, in the middle of a longer line, stays.
- *The rest of the line stays.* Fields with only a space between them ("status=401
  path=... took=3s") are no longer read as part of the header. A list of fields is taken out
  only when commas or semicolons hold it together and one of its values is quoted or looks
  like a credential.
- *After "signature" only a real shape goes:* 16 or more hex digits, or 16 or more base64
  letters with capitals, small letters and a digit, or with "=" at the end. A lower-case name
  with numbers in it ("release_1_1_0_stable_amd64") stays, and so does a value of small
  letters and digits that is not hex. A signature is not a secret, so what is left in by this
  does no harm.
- *The code of a first set-up* is looked for up to 80 characters after "setup token" or
  "setup code" (also written "setup-token" or "setup_code"), behind the last ":" or "=" that
  is followed by a code. An address or a time before the code no longer stops the rule.
- *"pypi-" and "glpat-"* count as keys only with the shape of a real one: "pypi-AgE" and 16
  or more characters, "glpat-" and 20 or more characters that are not three or more
  small-letter words or numbers with dashes between them.
