# Spectranox OS control plane: operator's manual

This is how Spectranox OS is steered after it has shipped: licenses, editions and credits, AI model
downloads, OS updates, notices to users, the scan permission lists, and the addresses the OS talks to.
There is no admin panel yet. Everything here is done with one command-line program, the vendor
console (`spectranox-admin.py`), which signs and writes the data the OS reads from the Firebase
Realtime Database.

For what the license guard itself does (activation screen, image signing, tamper checks, the update
bundle format) read `README.md` in this folder. For the plan and the reasons behind this design read
`docs/AI-SETTINGS-AND-CONTROL-PLAN.md`.

## 1. The picture

```
 your PC (builder container)                 Firebase Realtime Database            a user's machine
 ---------------------------                 --------------------------            ----------------
 spectranox-admin.py  --- signs, writes -->  spectranox/public   (anyone reads)  -> spectranox-control (root service)
   guard-private.pem (never leaves here)     spectranox/licenses/<hash>          ->   keeps a verified copy in
                                             spectranox/events   (devices write) <-   /var/lib/spectranox/control
 RunPod: spectranox_gateway.py  <----------  spectranox/gateway  (gateway only)       and answers the Settings app,
   your trained models behind it                                                      the AI command line, the tools
```

Two kinds of data, and the difference matters:

- **Signed documents**: the config, the model catalog and each OS release. They decide what code and
  which model files a machine accepts and where prompts are sent, so each one is signed with the
  vendor key (`guard-private.pem`) and every machine checks the signature with the public key baked
  into its image. Someone who breaks into the database cannot forge them, replay an old one (each has
  a revision number that only goes up) or point machines at their own files.
- **Plain records**: the license record (edition, credits, revoked, policy, features), notices, the
  global scan policy and the download mirror lists. They are protected by the database rules only.
  That is why the rules in section 2 have to be deployed before anything else.

Download addresses are deliberately plain data. A model file and an update bundle are checked
against a signed hash after download, so a mirror can be changed in seconds, without signing
anything, when a website is down or a domain changes.

## 2. First set-up (once)

1. **Deploy the database rules.** Done on 2026-12-22: the rules in
   `live-build/security/firebase-rules.json` are the ones live in the console (project
   `spectranox-os`), and what they replaced is kept in `firebase-rules.before-2026-12-22.txt`.
   Repeat this step after every change to the rules file. Print them and paste them into the
   Firebase console (Realtime Database, Rules):

   ```powershell
   .\manage.ps1 control rules print
   ```

   Before you press Publish, try the change in "Rules playground" on the same page: it runs the
   real rules against a read or write you describe, without touching the data. (The stand-in
   database used by the tests does not read the rules file, so passing tests say nothing about
   the rules.) Check from outside afterwards:

   ```powershell
   .\manage.ps1 control doctor
   ```

   `doctor` must print PASS five times: the whole database cannot be read without credentials,
   devices can read `spectranox/public`, a device can read its own license record, nobody can write
   to `spectranox/public` without credentials, and nothing else can be written without credentials.
   Devices have no credentials, so the rules let anyone write exactly four kinds of small, bounded
   records: events (`spectranox/events`), activation rows (`spectranox/activations`, only once per
   machine and key, and only for a license that exists and is not revoked), machine bindings
   (`spectranox/machines`, only after the activation row) and presence (`spectranox/presence`, only
   for a license that exists). Each has a fixed list of fields and a length limit on each field.
   The last doctor check tries ten writes without credentials that the rules must refuse: writes
   outside those four places (the root, licenses, usage, gateway) and records of the four kinds
   that break a rule (an unknown field, a detail that is too long, a license that does not exist).
   (While the database is still open its write tests leave nothing behind: they remove their probes
   again. The probes use random names, so they never touch a real license or machine.)

   **What the rules cannot do.** They cannot limit how many events are written, or how often the
   public data is read: the database has no rate limits without a server of your own in between.
   The database address is inside every image, so a stranger who takes it out can fill the events
   with junk and use up the free plan's quotas (stored data, downloads, connections), and then the
   database can stop answering real machines until the quota resets. The remedies are a paid plan with a
   budget alert (you are told before the bill grows), or a small server in between that devices talk
   to instead of the database.

2. **Give the console a way to write.** With the rules deployed, writes need credentials. In the
   Firebase console open Project settings, Service accounts, and generate a new private key. Save
   the file as `C:\SpectranoxOS-Build\keys\service-account.json` (the builder sees it as
   `/build/keys/service-account.json`). It is a secret: it never goes into the repository or into an
   image. Then every command takes `--auth /build/keys/service-account.json`.

   Without credentials the console still works with `--export DIR`: it writes `<node>-to-import.json`
   files that you load by hand with the Firebase console's Import JSON.

3. **Publish the first config and an empty catalog:**

   ```powershell
   .\manage.ps1 control --auth /build/keys/service-account.json init
   ```

4. **Back up `C:\SpectranoxOS-Build\keys`.** `guard-private.pem` signs every image, update, config and
   model. If it is lost, machines in the field can never be updated again. If it is missing at build
   time the build now stops instead of silently making a new key (`SPECTRANOX_NEW_VENDOR_KEY=yes`
   only on the very first set-up).

In the examples below `ADMIN` stands for
`.\manage.ps1 control --auth /build/keys/service-account.json`.

## 3. Everyday work

Add `--dry-run` to any command to see what it would write without writing it. `KEY` is a license
key or its 32-character hash.

### The admin panel

Everything in this section can also be done in the browser:

```powershell
.\manage.ps1 panel
```

It opens `http://127.0.0.1:8765` and stays up until that window is closed. The panel is a face for
this console and nothing more: each button builds one of the commands below, shows the command and
what it would write (the console's own `--dry-run`), and runs it when you press Apply. Pages:
Overview (first set-up, rules check), Licenses (new keys, edition and limits, credits, suspend,
revoke, cancel, features, machines, a license's own scan targets), Scan targets, Notices, AI models,
OS updates & links, Addresses & switches, Device reports, and Console & history for anything typed
by hand.

- **Where it writes.** With `C:\SpectranoxOS-Build\keys\service-account.json` in place it is live.
  Without it the panel runs in export mode: nothing is sent, and the changes are written to
  `C:\SpectranoxOS-Build\import\<node>-to-import.json` for the Firebase console's Import JSON. A
  banner on every page says which of the two it is.
- **Who can reach it.** Only this PC. It listens on 127.0.0.1, answers only requests that carry the
  token it put into its own page, and runs only this console's commands. The signing key never
  leaves the builder. It is not a website and must not be put behind a public address.
- **Files:** `live-build/security/admin-panel/` (`panel.py` the server, `bridge.py` the part that
  runs beside the console in the builder, `index.html` the page).
- **Testing it without the real database:** start `mock-rtdb.py PORT` in the builder, make a
  throwaway key folder, then
  `python panel.py --port 8766 --console-arg=--db --console-arg=http://127.0.0.1:PORT --console-arg=--keydir --console-arg=/tmp/scratch-keys`.

### The Admin Center (the super admin website)

The admin panel above is a one-person page for this PC. The **Admin Center** is the website for a
team: administrators with roles and one-time codes, an audit log, guardrails at four levels (all
devices, a group, a license, one device), user accounts with password recovery, security alerts
with detection rules and SIEM connectors, and an interface every administrator can arrange.

- **Try it:** `.\manage.ps1 admin-center trial` (stand-in database, throwaway key, sample data).
- **Run it:** `.\manage.ps1 admin-center`. Its own database (administrators, users, audit log,
  alerts) is kept in `D:\SpectranoxOS-Admin`; it uses the keys in `C:\SpectranoxOS-Build\keys`
  and, like the panel, runs in export mode until `service-account.json` is there.
- **What it adds to the database:** `public/guardrails` (the AI guardrails of all devices) and,
  inside a license record, `group`, `guardrails` and `devices/<machine>/{policy, guardrails,
  features, config}`. The database rules did not have to change.
- **User accounts:** a device finds the account service through `endpoints.account` in the signed
  configuration (Settings in the Admin Center). Names, e-mail addresses and phone numbers are
  kept in the Admin Center's own database only, never in the license database.
- **Manual:** `live-build/security/admin-center/README.md`.

### Licenses, editions, credits

| To do this | Command |
|---|---|
| Sell a license | `ADMIN license new --edition student` (also `security`, `enterprise`; options `--credits N`, `--expires 2027-12-31`, `--max-devices N`, `--label "order 1042"`, and a count: `license new 25 --edition student`) |
| See a license as the database has it | `ADMIN license show KEY` |
| Upgrade or change it | `ADMIN license set KEY edition=security` (also `max_tier=8b`, `max_devices=3`, `expires=2028-01-01`) |
| Add, remove or set credits | `ADMIN license credits KEY add 500` (`remove`, `set`) |
| Revoke for good | `ADMIN license revoke KEY --reason "refund"` (undo: `unrevoke`) |
| Pause (failed payment) and resume | `ADMIN license suspend KEY`, `ADMIN license resume KEY` |
| Mark a subscription cancelled | `ADMIN license cancel KEY --period-end 2027-03-01` |
| Switch one feature on or off for one license | `ADMIN license feature KEY ai.cloud=false` (`null` returns to the edition's default) |
| See its machines, block one | `ADMIN license devices KEY`, `ADMIN license devices KEY block MACHINE` |
| Block machines over the device limit | `ADMIN license enforce-devices` |

A revoke, a suspension, a credit change and a feature switch reach a connected machine within a few
seconds (measured: under 3 seconds). A revoke is final on the machine: after `unrevoke` the user has
to enter the key again (Settings, License, "Enter a license key", or the license screen at the next
start). To stop a license for a while and bring it back without the user doing anything, use
`suspend` and `resume`. An offline machine learns of it when it next connects; the
guard's own offline grace period (14 days by default, `guard.json`) limits how long that can be.

Editions and what they include are in `control.json` beside this file (baked into the image) and can
be changed for all machines with a signed config:

| Name people see | Its id in commands and records | Largest model size | Devices |
|---|---|---|---|
| Free Edition | `student` | 4B | 1 |
| Security Edition | `security` | 24B | 2 |
| Ultimate Security Edition | `enterprise` | 92B | 5 |

The names were changed on 2026-12-23 (they were Student, Security and Enterprise Edition). Only the
names changed: the ids are the same, so every licence record, command and signed config that names
an edition goes on working. A signed config that carries its own edition names overrides the names
baked into the image, so a config published before that date still shows the old names until it is
published again.

Feature names: `ai.offline` (models on the device), `ai.local_server` (another server on the user's
network), `ai.byo` (the user's own OpenAI, Claude or custom server key), `ai.cloud` (Spectranox
Cloud), `ai.cap_custom_local` (the size limit also applies to models the user brings), `models.download`,
`ctf`, `updates`.

**An edition's own rules.** Besides what it includes, an edition can carry the same rules a group,
a licence or a device can: a scan policy, AI guardrails and configuration, in the signed config
under `editions.<id>.policy`, `editions.<id>.guardrails` and `editions.<id>.config`. A machine
applies them as a level of its own between the rules for every device and its group's: for
restrictions the strictest level wins, for configuration the most specific one. So the Free
Edition can be limited (for example `run_nmap: ask`, a lower limit of tool calls) while the
Ultimate Security Edition carries no rules at all. Set them in the Admin Center (Guardrails,
Editions, an edition), or with `ADMIN config set "editions.student.guardrails={...}"`.

**Credit prices.** What one use of an AI tool or a feature costs, in credits of the licence:
`prices` = `{"tools": {"run_nmap": 2}, "features": {"ctf": 10, "models.download": 5}}` for every
edition, and `editions.<id>.prices` for one edition, whose own entry wins (0 there: included in
that edition). Both are part of the signed config; set them on the Admin Center's Credits page.
When something with a price starts, the machine's control service (`credits.spend`, root only
holds the licence proof) asks the Admin Center's account service to charge the licence
(`POST /device/v1/credits/spend` with the licence hash, the machine ID, the licence proof and a
one-time number). The Admin Center works the price out from its own copy, charges once per
one-time number, never takes a balance below nothing, and refuses a blocked machine or a
suspended, revoked or expired licence. On the machine: the AI assistant says the price and
charges a priced tool only once it is approved; `spectranox ctf` and a model download that cost
credits do not start without the charge. Spectranox Cloud is charged by the gateway per call,
as before; a tool typed by hand in a terminal is not charged.

### What a machine may scan

A policy has a mode and two lists. `open`: anything. `blocklist`: anything but the block list.
`allowlist`: only the allow list. A block rule always wins. There is one global policy and one per
license; the license's applies on top of the global one.

```powershell
ADMIN policy global block add "*.gov" "*.mil"
ADMIN policy license KEY mode allowlist
ADMIN policy license KEY allow add client.example 203.0.113.0/24
ADMIN policy license KEY set enforcement=tools report_violations=true "note=Scan only the client site named in your authorisation letter."
ADMIN policy license KEY show
ADMIN policy license KEY clear
```

Rule forms: `example.com` (the site and its subdomains), `*.example.com` (subdomains only),
`=example.com` (that host only), an address, a range `10.0.0.5-10.0.0.9`, a network `10.0.0.0/8`.
`allow_private=true` (the default) keeps the user's own lab network reachable in allowlist mode.

`enforcement` says how deep the rule goes:

| Value | What checks the target |
|---|---|
| `ai` | The AI assistant, before it runs any tool. |
| `tools` | Also every scanning tool started by hand in a terminal (nmap, sqlmap, nikto, ffuf and about thirty more are wrapped). |
| `network` | Also the machine's firewall: connections to anything else are rejected, whatever program makes them. |

**What this can and cannot do.** A user who has administrator rights on their own machine can remove
any local restriction; the OS is honest about that. The protections are: `report_violations=true`
sends you every refused attempt (tool, target, rule), the image's signed file list shows tampering
at the next start, and you can revoke the license. For a hard guarantee, do not rely on the client:
put the scanning behind your own server.

### Notices to users

```powershell
ADMIN notice post --title "Maintenance tonight" --body "Spectranox Cloud is offline from 22:00 to 23:00 IST." --severity warning --days 2
ADMIN notice post --title "Your invoice" --body "..." --license KEY
ADMIN notice post --title "New 8B model" --body "..." --edition security enterprise --url https://spectranox.in/securityos/updates --url-label "Read more"
ADMIN notice list
ADMIN notice remove NOTICE_ID
```

A notice pops up on connected machines within seconds and stays under Settings, Notices. Severity
`critical` stays on screen until the user opens it. A link is shown as a button only when it points
at a host in the config's `trusted_link_hosts`. The OS also raises its own notices (license revoked or
about to expire, update ready, credits low).

### AI models

```powershell
ADMIN catalog add spectranox-security-ai-4b --tier 4b --version 1.0.0 `
      --gguf /models/knowledge/trained-model/spectranox-security-ai-4b.gguf `
      --ollama-name spectranox-security-ai:4b-v1.0.0 --title "Spectranox Security AI 4B" `
      --system-file /build/keys/system-prompt.txt --param temperature=0.35 top_p=0.9 `
      --url https://files.example.com/spectranox-security-ai-4b.gguf --alias-latest
ADMIN catalog show
ADMIN catalog remove spectranox-security-ai-4b
```

The console hashes the file and signs that hash with the model's id and version; the machine
downloads, checks size, hash and signature, and only then hands the file to its AI engine. The file
itself is not uploaded by the console: put it on any https host (a release page, object storage, your
website) and name the address with `--url`; several addresses are mirrors, tried in order.

- A newer `--version` of the same id shows as "Update available" on machines that have the old one.
- `--gated`: the addresses are not published; only the gateway hands them out, to a licensed machine
  whose edition includes that size.
- `--edition-min security`: the lowest edition that may download it.
- Change where a file is fetched from, at any time, without signing: `ADMIN links set ARTIFACT URL...`
  (`ADMIN links show` lists the ids).
- A mirror on a classroom network may be plain `http://` to a private address; everywhere else https.
- To put a model into the image itself, so the AI works offline at first start:
  `bash live-build/scripts/bake-model.sh ROOT FILE.gguf MODEL_ID VERSION TIER OLLAMA_NAME` on the
  unpacked root, before the image is signed. (The image built so far has no model in it.)

### OS updates

Build the bundle as before (`README.md`, Updates), then announce it:

```powershell
ADMIN release publish --channel stable --dir /build/output/updates/stable --notes "Fixes the scan report page." --rollout 20
ADMIN release publish --channel stable --dir /build/output/updates/stable --rollout 100
```

`--rollout 20` offers it to one machine in five first. `--mandatory` installs without asking. The
record is signed and carries the bundle's hash and signature; the addresses can be mirrors
(`--url`, or later `links set os--<version> URL...`). Machines without the control layer keep using
the old `latest.json` on the update site, so publish there too.

Limits of an update bundle: it replaces files under `usr/`, `etc/` and `opt/`. It cannot add a
service that starts by itself or change the kernel; those need a new image. A live USB without a
persistent partition starts from the image again at every boot, so a bundle must contain every file
changed since that image, not only the newest change.

### Addresses that may change

```powershell
ADMIN endpoints cloud https://ai.example.com --key /build/keys/gateway-public.pem
ADMIN endpoints set buy_url=https://spectranox.in/securityos/license support_url=https://spectranox.in/securityos/support
ADMIN config set kill.cloud=true          # emergency: switch Spectranox Cloud off on every machine
ADMIN config set min_version=1.0.2        # older machines are told that an update is required
ADMIN config set poll_interval_sec=600
ADMIN config show
```

Machines pick a new address up within seconds. `kill.cloud`, `kill.byo` and `kill.downloads` are the
emergency switches.

### What machines report

```powershell
ADMIN events tail                         # everything, newest first
ADMIN events tail scope_violation --limit 50
ADMIN errors list                         # error reports
ADMIN feedback list                       # what users sent from Settings
ADMIN presence list                       # machines that are online
```

## 4. Spectranox Cloud (your models on RunPod)

`gateway/spectranox_gateway.py` runs next to your model server. A machine signs in to it with a token
derived from its license key (the key itself is never sent); the gateway checks the license record,
the edition's size limit and the credits, forwards the request to your model, and charges the credits
by tokens used. It also hands out the addresses of gated model files. Set-up, pricing and the model
table are in `gateway/README.md`. Tell machines where it is with `ADMIN endpoints cloud URL --key PEM`;
moving it later is the same command.

The Firebase free plan allows 100 connections at once, and a connected machine holds two (one for
the public data, one for its own license): about 50 machines online at the same moment. The paid
plan allows 200,000 connections. `ADMIN config set realtime=license` keeps only the license
connection open (about 100 machines; public data is then fetched every few minutes), and
`realtime=poll` makes machines ask every few minutes instead of staying connected at all.

## 5. On the user's machine

| What | Where |
|---|---|
| Settings window | Applications menu, Spectranox Settings; also the Spectranox OS menu, the shield menu and the bell |
| Same settings without a screen | `spectranox-ai-settings status`, `tiers`, `recommend`, `mode online`, `provider claude`, `key openai`, `models list`, `models download ID`, `test` |
| The service | `spectranox-control status`, `doctor`, `entitlements`, `notices`, `policy`; unit `spectranox-control.service` |
| Scan permission | `spectranox-scope status`, `spectranox-scope check HOST...` |
| Verified copy of your data | `/var/lib/spectranox/control/state.json` (readable by everyone on the machine) |
| The user's choices | `/var/lib/spectranox/settings/ai.json`; API keys in `secrets.json` beside it (root only) |
| Baked defaults | `/usr/local/lib/spectranox/control.json` (in the signed file list) |

What a machine sends, and the user's switch for it, are listed on the Settings page "Privacy and
feedback". Never sent: prompts, the targets the user scans (except a refused attempt when you asked
for that), file contents, user and host names, the license key. The website's privacy page has to say
the same.

Answers from another provider's model (the user's own OpenAI or Claude key) are not kept as training
material: those providers' terms do not allow training another model on them.

## 6. Testing without touching the real database

- All tests: `docker exec -w /workspace/llm spectranox-kali-builder python3 -m unittest discover -p "test_*.py"`
  and, in `live-build/security/gateway`, `python3 -m unittest test_spectranox_gateway`. None of them
  contacts an outside host.
- A stand-in database: `python3 live-build/scripts/mock-rtdb.py 18765`, then run the console with
  `--db http://127.0.0.1:18765 --keydir SCRATCH` (a throwaway key).
- The real desktop without building an image: `live-build/scripts/test-settings-ui.sh open | install |
  start | app PAGE SCENARIO | shot OUT.png | close` draws the Settings window and the pop-up in the
  image's own session on a virtual display.

## 7. Files

| File | What it is |
|---|---|
| `live-build/security/spectranox-admin.py` | the vendor console (this manual) |
| `live-build/security/control.json` | baked defaults: editions, model sizes, provider presets, intervals |
| `live-build/security/firebase-rules.json` | the database rules to deploy |
| `live-build/security/gateway/` | the cloud gateway, its tests, a Dockerfile and its README |
| `live-build/scripts/apply-control.sh` | installs the control layer into an image root (called by `apply-guard.sh`) |
| `live-build/scripts/bake-model.sh` | puts a model into an image root |
| `live-build/scripts/mock-rtdb.py` | stand-in database for tests |
| `live-build/scripts/test-settings-ui.sh` | pictures of the Settings window from the real image |
| `llm/spectranox_control.py`, `spectranox-control.py` | the device hub and the root service |
| `llm/spectranox_policy.py`, `spectranox-scope.py` | scan permission and the tool wrapper |
| `llm/spectranox_hardware.py` | what the machine has and which model size fits |
| `llm/spectranox_ai_settings.py`, `spectranox-ai.py` | the AI settings and the `spectranox-ai-settings` command |
| `llm/spectranox_ai_providers.py` | talking to the local engine, OpenAI-compatible servers and Claude |
| `llm/spectranox_models.py` | model downloads and installs |
| `live-build/home-ui/spectranox-settings.py`, `spectranox-notifier.py` | the Settings window and the pop-up |
