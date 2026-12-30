# Spectranox OS: AI settings, licensing and remote control

The plan, how it works, how you run it, and what is still missing. Written 2026-12-22.
The status of each part (built, tested, not yet done) is in section 16.

---

## 1. What you asked for, and how it is delivered

| You asked for | How it is delivered |
|---|---|
| A settings screen where users choose how the AI works | **Spectranox Settings**, a desktop app with seven pages: AI, License, Updates, Notices, Permitted targets, Privacy and feedback, About |
| A recommended model size from the graphics card and computing power | The OS reads the graphics card, its driver, memory, processor and free disk, and marks one size "Recommended". Each size shows why it fits or does not |
| Sizes 1.5B, 2B, 4B, 8B, 16B, 24B, 48B, 72B, 92B, all visible | All nine are always shown. A size with no model yet says "Not released yet". A size above the edition says which edition it needs |
| Student up to 4B, Security up to 24B, Enterprise up to 92B | Edition is a field on the license. The cap comes from the edition and can be overridden per license. Changeable from the database without a new OS |
| Offline AI with models inside the OS | "On this device" mode: the built-in engine (Ollama) with a model baked into the image and more sizes downloadable |
| A local model on another port or server | "Another server on this machine or network": any Ollama or OpenAI-compatible server (your Spectranox AI, llama.cpp, LM Studio, vLLM) |
| Online AI: OpenAI, Claude, your RunPod | "Online" mode with four providers: Spectranox Cloud (your RunPod models, paid with credits), OpenAI, Claude, Custom server |
| Licensing with credits | Credits live on the license record. Your gateway server takes them off as cloud models are used. The user sees the balance update live |
| Models downloadable and upgradable | A signed model catalog in the database. The OS downloads from the links, checks size, hash and signature, and installs. A newer version shows "Update available" |
| Links stored in Firebase because the website can move | Download links for OS updates and models are plain entries in the database that you can edit at any time. The OS trusts the signature, not the link |
| Notify users when an update exists | The OS is told in realtime. A toast appears, the bell shows a dot, the Updates page shows the notes and an Install button |
| Realtime notices to users | Notices to everyone, to one edition, or to one license. Shown as a toast and kept on the Notices page |
| RunPod address can change | Devices talk to one gateway address. The pods behind it are a list in the database that the gateway re-reads every minute |
| Error logs and feedback | Error reports (no prompts, targets or file contents) and a feedback form, queued offline and delivered when online |
| Revoke a license, cancel a subscription, add or remove credits | One command each today (section 13). Takes effect on the device within seconds when it is online |
| Every feature per license customisable | Each license can override any feature flag, the size cap, the update channel and the diagnostics level |
| Allow lists and block lists of domains and IPs, global and per user | A target policy: global block and allow lists plus per-license lists, with three strengths of enforcement (section 11) |
| Buy a license on the website and activate | The license screen and the Settings app open your purchase page. The website has to create the license (section 6.4) |

---

## 2. The picture in one page

```
                          YOU (vendor)
            signing key  +  admin tool (later: admin panel)
                 |                         |
        signs config, model      manages licenses, credits,
        catalog, OS releases     notices, target policies
                 |                         |
                 v                         v
        +---------------------------------------------+
        |        Firebase Realtime Database           |
        |  public/   config, catalog, releases (signed)|
        |            links, notices, policy            |
        |  licenses/ one record per license            |
        |  events/   reports, feedback (write-only)    |
        +---------------------------------------------+
            ^  realtime stream           ^  license + credits
            |  (falls back to polling)   |  (server side)
            |                            |
   +------------------------+     +-----------------------+
   |   Spectranox OS device |     |   Your AI gateway     |
   |  control service (root)|     |  checks license,      |
   |  Settings app, toast   |---->|  edition and credits, |----> RunPod pods
   |  AI command line       |     |  charges credits      |      (your models)
   |  scope policy          |     +-----------------------+
   |  built-in engine       |
   +------------------------+----> OpenAI / Claude / custom server (the user's own key)
```

Four parts:

1. **The device.** A small root service (`spectranox-control`) keeps a connection to the database, verifies
   what it receives, and keeps a local copy so everything still works offline. The Settings app and the AI
   read that copy. The existing guard still does activation, the integrity check and the boot gate.
2. **The database.** The control channel. It holds configuration, the model catalog, release records,
   download links, notices, target policies and one record per license.
3. **The gateway.** A small server you run in front of your RunPod models. It is the only place that can
   take credits off safely, because a device cannot be trusted to charge itself.
4. **You.** Today a command-line console (`.\manage.ps1 control ...`). Later an admin panel that writes the
   same database nodes.

---

## 3. The Settings screen

| Page | What it shows and does |
|---|---|
| **AI** | Switch "On this device" / "Online". This device's graphics, memory, processor and storage with the recommended size. The nine sizes as tiles (in use, installed, download, update available, needs more memory, needs a higher edition, not released yet). Download with progress. Engine choice (automatic, built-in only, another local server). Online provider with its form: API key, model, test connection. A line stating exactly which model the AI uses now |
| **License** | Edition, status, expiry, devices allowed, plan. Credits balance, live. Connect or disconnect Spectranox Cloud. Enter a different key. Buy or upgrade |
| **Updates** | OS version, channel, last check, release notes, Install now. Model updates |
| **Notices** | Vendor notices and system notices (update available, license expiring, credits low), newest first, with read marks |
| **Permitted targets** | Which targets the license may scan, in one sentence, the allowed and blocked lists, and a box to check a target |
| **Privacy and feedback** | Diagnostics level with exactly what each level sends. A feedback form |
| **About** | Version, integrity check result, device ID, links |

The same actions exist as a command for terminals and scripts: `spectranox-ai-settings`.
Inside the AI: `/settings`, `/license`, `/feedback`.

---

## 4. Editions and model sizes

The memory figures are for 4-bit model files and come from Ollama's own load logs and published file
sizes. "Graphics memory" means the whole model on the graphics card at a context of 8192 tokens.

| Size | File | Graphics memory | Memory on processor only | Smallest card that holds it | Free (was Student) | Security | Ultimate Security (was Enterprise) |
|---|---|---|---|---|---|---|---|
| 1.5B | 1.1 GB | 2.9 GB | 2.8 GB | 4 GB | yes | yes | yes |
| 2B | 1.7 GB | 4.0 GB | 3.6 GB | 6 GB | yes | yes | yes |
| 4B | 2.5 GB | 5.1 GB | 4.5 GB | 6 GB | yes | yes | yes |
| 8B | 5.0 GB | 7.5 GB | 6.8 GB | 8 GB | no | yes | yes |
| 16B | 9.9 GB | 13.0 GB | 12.2 GB | 16 GB | no | yes | yes |
| 24B | 14.4 GB | 16.5 GB | 15.9 GB | 24 GB | no | yes | yes |
| 48B | 29 GB | 32.5 GB | 30.8 GB | 48 GB | no | no | yes |
| 72B | 47 GB | 49.4 GB | 48 GB | 80 GB | no | no | yes |
| 92B | 56 GB | 58 GB | 56 GB | 80 GB | no | no | yes |

How the recommendation is made:

1. The largest size the edition allows, that exists (installed or downloadable), and that fits entirely
   on an accelerated graphics card.
2. If none: the largest allowed size that runs on the processor at a usable speed (up to 2B on any
   processor, up to 4B with 8 or more threads).
3. If the machine cannot run a size the edition allows, the screen says that size runs in Spectranox Cloud.

Honest facts the screen states:

- An NVIDIA card without the NVIDIA driver is **not** used. The current image has no NVIDIA driver, so on
  NVIDIA machines the AI runs on the processor today (section 14, point 3).
- A virtual machine has no graphics card. It uses the processor, or the host's engine.
- 48B and larger need server-class cards. For almost every user they are cloud sizes.
- On a live USB without persistence, downloaded models sit in memory and are lost at shutdown.

Everything in this table can be changed from the database (the signed config), including the caps per edition.

---

## 5. Offline and online

**On this device (offline).** Prompts never leave the machine.

- *Automatic*: the built-in engine; in a virtual machine with no local model, the host's engine (today's behaviour).
- *Built-in engine only*.
- *Another server on this machine or network*: an address such as `http://192.168.1.20:8080/v1`. Only private
  or loopback addresses are accepted here; anything else belongs under Online.

**Online.**

| Provider | Who pays | What is needed |
|---|---|---|
| Spectranox Cloud | The user's credits | License connected to this device (the key is typed once), credits above zero |
| OpenAI | The user, to OpenAI | Their own API key |
| Claude | The user, to Anthropic | Their own API key. Default model `claude-opus-5-5` |
| Custom server | The user | Address, model name, optional key |

Rules that are built in:

- API keys are stored in a root-only file, are never shown again and never leave the machine except to the
  provider they belong to.
- If the online model cannot be reached, the AI can fall back to the model on the device and says so (a switch).
- When a remote model answers, the AI is told so and says so if asked. The shipped identity text ("runs
  100% locally") is true only in offline mode.
- OpenAI and Anthropic apply their own rules. Their models may decline security-testing requests. Your own
  models on RunPod are the dependable path for that work.
- The edition cap applies to Spectranox models (local and cloud) and to other local models by their
  reported size. A user's own OpenAI or Claude key is not capped by default (a flag per edition).

---

## 6. Licenses, editions and credits

### 6.1 The license record

One record per license in the database, found by the hash of the key (the key itself is never stored there):
`edition`, `expires`, `revoked`, `status` (active or suspended), `max_tier` (optional override), `features`
(optional overrides), `credits` (balance, granted, used), `plan`, `max_devices`, `devices` (block one device),
`policy` (its target lists), `notices`, `config` (update channel, diagnostics level).

### 6.2 What each state does on the device

| State | Effect |
|---|---|
| Active | Everything the edition allows |
| Suspended (for example a payment problem) | The desktop keeps working. Spectranox AI, cloud use and model downloads stop, with a notice that says why |
| Revoked or expired | Spectranox AI and model downloads stop within seconds, with a notice. As today the license screen returns at the next start (at once in enforce mode). A revoke is final on the machine: after an un-revoke the user enters the key again (Settings > License). For a pause that ends by itself, suspend and resume |
| Subscription cancelled | Stays active until the period end you set, then expires |
| Device blocked | That one machine is treated as unlicensed for Spectranox features |

### 6.3 Credits

- The balance is a number on the license. You add, remove or set it.
- A device connects to Spectranox Cloud with a token derived from the license key. The key itself is never sent.
- The gateway checks, for every request: the license exists, the token matches, not revoked, expired or
  suspended, the device is not blocked, the requested size is within the edition, the balance is above zero.
- After the answer it charges `tokens x price for that size` and writes a usage record. The device shows the
  new balance within seconds.
- At zero the device shows "credits have run out" with a button to your credits page, and can fall back to
  the local model.

### 6.4 Buying and activating (what the website must do)

1. The user buys an edition on your site and pays.
2. Your site creates the key and the license record (the same thing `.\manage.ps1 control license new` does)
   and e-mails the key.
3. The user types the key on the license screen (new machine) or under Settings > License.
4. Upgrades, renewals and credit packs only change fields on the same record.

Until the website does this, you issue licenses by hand with the console.

---

## 7. What is in the database

| Node | The device may | Written by | Signed |
|---|---|---|---|
| `public/config` | read | you | yes |
| `public/catalog` (models) | read | you | yes |
| `public/releases/<channel>` (OS updates) | read | you | yes |
| `public/links/...` (download links, gateway address) | read | you | no: the file or the gateway proves itself |
| `public/notices/...` | read | you | no |
| `public/policy` (global target lists) | read | you | no |
| `licenses/<key hash>` | read its own | you, the gateway, later the website | no |
| `activations/<key hash>/<device>` | create once (a row per machine, stamped with the database's own clock) | devices | - |
| `machines/<device>` | read its own; write only when its activation row exists | devices | - |
| `presence/<key hash>/<device>` | write | devices (last seen, version) | - |
| `events/...` (reports, errors, feedback, violations) | create only, one small record at a time | devices | - |
| `usage/...`, `gateway/...` | nothing | the gateway, you | - |

The rules file (`live-build/security/firebase-rules.json`) allows exactly this and nothing else. It was
published on 2026-12-22 (section 16). Every record a device may write has a fixed shape: only the listed
fields, each with a largest size (an event is at most about 12,000 characters), and nothing a device wrote
can be changed or deleted by a device afterwards. What the rules cannot do is count: see section 14, point 1.

---

## 8. Why some things are signed

Signed: anything that decides **what code or model gets installed** or **where prompts and keys are sent**
(config, model catalog, OS releases). The device checks the signature against the public key baked into the
image, refuses an older version than the one it already accepted, and keeps the last good copy if a new one fails.

Not signed: license records, credits, notices, target lists, download links. They are protected by the
database rules (only you can write them).

What that buys you: if someone took over the database, they could annoy users (revoke, post a notice, change
a link) but could **not** install software or a model on customer machines and could **not** redirect prompts
or keys. A changed link only makes a download fail its check.

The cost: publishing config, a model or a release needs the private key (one command on your PC). Credits,
licenses, notices, policies and links do not.

---

## 9. Updates and model downloads

**An OS update**

1. Build and sign the bundle: `.\manage.ps1 guard publish-update <folder> <version>` (as today).
2. Upload the bundle anywhere (your site, object storage, both).
3. Publish the release record with its links: `.\manage.ps1 control release publish --channel stable --dir <folder> --url <link> --notes "..."`.
4. Devices learn of it at once, show a notice, and install it automatically if auto-update is on (always for a
   release marked mandatory). They try each link in turn and only install a bundle whose hash and signature match.
5. A link died or the site moved: `.\manage.ps1 control links set os--<version> <new link>`. No signing needed.

Also available: staged rollout by percentage, a beta channel per license, a minimum version below which the
OS asks for the update.

**A model**

1. Train and export the model file (GGUF).
2. `.\manage.ps1 control catalog add <id> --tier 4b --version 1.0.0 --gguf <file> --ollama-name ... --url <link>` (it hashes the file, signs and publishes at once).
3. The size tile turns into "Download". The device checks the signature before downloading, downloads with
   resume, checks size and hash, and installs it into the built-in engine.
4. A newer version in the catalog shows "Update available". The previous model is kept as a fallback tag.
5. Paid sizes: add them with `--gated`. Their links then go to the gateway only, which hands them to valid
   licenses whose edition includes that size; they never appear in the public catalog.
6. A classroom without good internet: a mirror on the local network may be plain `http://` to a private
   address; the file is still checked against its signature.

---

## 10. Notices in realtime

- To everyone, to one or more editions, to a version range, or to one license.
- Severity: info, warning, critical. Optional expiry. Optional link (clickable only to your own site).
- On the device: a toast under the top bar, a dot on the bell, and the Notices page. Do Not Disturb is
  respected except for critical notices.
- The OS adds its own, and they pop up like yours: update available, update required, license expiring,
  suspended, revoked or expired, this device blocked, credits low or out.

---

## 11. Domain and IP restrictions

**Rules** (the same form everywhere):
`example.com` (the site and its subdomains), `*.example.com` (subdomains only), `=example.com` (exactly that
host), `203.0.113.7`, `203.0.113.0/24`, a range `203.0.113.10-50`.

**Three modes**: open; block list (everything except the listed targets); allow list (only the listed
targets, plus the user's own lab network unless you switch that off).

**Where they come from**: a global list for all users, plus a list per license. A block always wins.

**Three strengths of enforcement**, set per license or globally:

| Strength | What is checked |
|---|---|
| AI | Every tool the AI runs (recon, any Kali tool, shell commands, the browser, downloads). Local edits of the AI's own guardrails cannot loosen it |
| Tools (default once any list exists) | Also the scanners typed by hand: nmap, sqlmap, nikto, gobuster, ffuf, nuclei, hydra, wpscan and about thirty more are checked before they run |
| Network | Also a firewall rule set: in allow-list mode the machine can reach only the allowed addresses and your servers |

Attempts outside the permitted targets can be reported to you (a flag in the policy), so an instructor or
you can act on them.

**The honest limit.** The user is administrator of their own machine. A determined user can remove any local
check. These are deterrents with an audit trail, the same as the rest of the guard. For students in a lab the
"network" strength plus reports is the practical answer; nothing on the device can be made unbreakable.

Example: a student who may test only your client's site:
`.\manage.ps1 control policy license <KEY> mode allowlist` then `... allow add client-site.example`.

---

## 12. Error logs, feedback and privacy

| Sent | When | Contains | Never contains |
|---|---|---|---|
| Error report | A Spectranox program fails (level "errors" or "full") | Program, error type, a cleaned message, function names, OS version, edition, mode, size | Prompts, commands, targets, file contents, user or host names, keys |
| Feedback | The user presses Send | Their text, category, rating, optional contact, optional system summary | Anything they did not type or tick |
| Target violation | Only when the policy asks for it | Tool name, the target tried, the rule | Anything else |
| Presence | Every 6 hours when licensed | Device ID, OS version, edition, mode, size | Anything personal |
| Existing guard events | As today | As today | As today |

The user can set diagnostics to Off unless the license requires a level (the screen then says so).
Everything is queued on the machine while offline and delivered later.

**This goes beyond what the product promises today.** The guard's documents and the privacy page say only an
anonymous device ID, a key hash, the version and an event kind are sent. The privacy page and the license
terms must be updated before launch (section 14, point 8).

---

## 13. What you can do remotely today

All through `.\manage.ps1 control <command>` on your PC. The full manual with every option is
`live-build/security/CONTROL-PLANE.md`.

| You want to | Command |
|---|---|
| Issue 30 student licenses with 100 credits | `license new 30 --edition student --credits 100 --expires 2027-06-30 --label "Batch 12"` |
| Change a license to the Security edition | `license set <KEY> edition=security` |
| Add or remove credits | `license credits <KEY> add 500` / `remove 200` / `set 0` |
| Suspend, resume, revoke | `license suspend <KEY> --reason "payment"` / `resume` / `revoke` |
| Cancel a subscription at a date | `license cancel <KEY> --period-end 2027-01-31` |
| Switch one feature for one license | `license feature <KEY> ai.cloud=false` |
| Limit or block devices | `license set <KEY> max_devices=1`, `license devices <KEY> block <DEVICE>` |
| Notice to everyone / an edition / one license | `notice post --title ... --body ... [--edition student] [--license <KEY>]` |
| Global block list | `policy global block add *.gov *.mil` |
| Allow only one site for one license | `policy license <KEY> mode allowlist`, `policy license <KEY> allow add site.example` |
| Publish an OS update / a model | `release publish ...` / `catalog add ...` |
| Change a download link | `links set <artifact> <url>` |
| Move the cloud gateway | `endpoints cloud https://new-address --key gateway-public.pem` |
| Read feedback and error reports | `feedback list`, `errors list`, `events tail` |
| Check the database is set up safely | `doctor` |

Credits, status and notices can also be edited by hand in the Firebase console; devices follow at once.

---

## 14. Points that were missing

1. **The database was open; it is closed now.** On the morning of 2026-12-22 the console still had its
   30-day "test mode" rules: anyone could read and write everything. The rules were published the same day
   (section 16). One limit stays, and no rule can remove it: devices carry no sign-in, so the database
   address inside the image is all a stranger needs to write small fake reports without end, or to read the
   public data over and over. Rules cannot count or slow down requests. On the free plan that can use up
   the monthly quota (1 GB stored, 10 GB downloaded), and license checks stop when it does. The remedies
   are the pay-as-you-go plan with a budget alert, or a small server between devices and the database
   (section 17, "Hardening").
2. **No AI model is inside the image.** On a real machine the built-in engine starts with nothing to run;
   the AI works today only in the virtual machine, through the engine on your PC. A step that bakes the 1.5B
   model into the image is part of this work (`bake-model.sh`); it adds about 1.7 GB to the ISO.
3. **No NVIDIA driver in the image.** Graphics cards from NVIDIA are not used by the AI until the driver is
   added. Without it every local model runs on the processor, and anything above 4B is too slow. Adding the
   driver is a separate packaging job (and it cannot load in a live session unless it is in the image).
4. **Credits need a server.** A database alone cannot take credits off safely. The gateway does it. It has
   to run somewhere that stays up, under one stable address with HTTPS (a small VPS or container host; not on
   a pod that gets recreated).
5. **The website has to create licenses.** Payment, key creation, e-mail delivery, upgrades, renewals and
   refunds are website work. The record format is fixed, so the site can be built against it.
6. **Firebase plan.** The free plan allows 100 simultaneous connections. Each device uses up to two, so
   about 50 devices online. The OS falls back to checking every 15 minutes when it cannot connect, so nothing
   breaks, but notices stop being instant. Move to the pay-as-you-go plan before that point; at this data
   size the cost is small. Set a billing alert.
7. **The signing key is the crown jewel.** `C:\SpectranoxOS-Build\keys\guard-private.pem` signs images,
   updates, config and models. It exists in one place. Back it up offline now. If it is lost you cannot update
   existing machines; if it leaks, someone else can.
8. **Privacy page, terms and consent.** Error reports, feedback, presence and target reports are new. The
   privacy page, the license terms and the first-run text must say so. Students may be minors: check what
   consent you need. Scanning needs written permission from the target's owner: say so in the terms.
9. **Local limits are deterrents.** Edition caps and target limits on the device can be removed by a user
   with administrator rights. What cannot be bypassed is what your servers control: cloud models, credits,
   gated downloads, the license itself.
10. **Device limits need a server-side job.** `license enforce-devices` blocks activations beyond the limit.
    Run it on a schedule, or let the later admin panel do it.
11. **Third-party AI providers have their own rules.** Sending security-testing prompts to OpenAI or
    Anthropic is the user's choice with their own key; those services may refuse some requests and their terms apply.
12. **Institutions.** A college buying 200 licenses needs bulk issue (exists), one policy for the group
    (use the same lists per license today; a group object comes with the admin panel) and an instructor view (later).
13. **Support.** The device ID on the license screen and the About page is what support asks for. With it
    you find the license and its events.
14. **The image is behind the source.** The ISO on disk predates the latest guard work, and drive C: has
    between 22 and 48 GB free during this work, while a rebuild needs room for a 12 GB image plus about 26 GB unpacked. Check the space before the next bake.
15. **Still not included**: UEFI Secure Boot (as before); per-device cryptographic identity (planned hardening:
    section 17); an automatic "previous model" rollback button (the previous tag is kept, switching back is manual).

---

## 15. Launch checklist

1. ~~Publish the database rules~~ Done on 2026-12-22 (section 16). After any later change to `live-build/security/firebase-rules.json`: Firebase console > Realtime Database > Rules > paste the file > try the cases in "Rules playground" > Publish. Then `.\manage.ps1 control doctor`.
2. Back up `C:\SpectranoxOS-Build\keys` offline.
3. Create a service account for the console (Firebase console > Project settings > Service accounts > Generate new private key), keep the file in the keys folder, never in the image.
4. `.\manage.ps1 control init` (publishes the first signed config and an empty catalog).
5. Issue yourself an Enterprise license and a Student license for testing.
6. Free disk space, then bake: guard and control layer into the ISO (`.\manage.ps1 guard bake`), the 1.5B model, the AI command line (`.\manage.ps1 patch-iso`).
7. Boot the image in the virtual machine: activate, open Settings, check every page, change a credit balance from the console and watch it move.
8. Put the gateway on a server with HTTPS, register the RunPod upstream, publish its address (`endpoints cloud ...`), test a cloud request and the credit charge.
9. Publish the first model to the catalog and download it on a test machine.
10. Publish a test update on a beta channel, then on stable.
11. Update the privacy page, the terms and the documentation pages.
12. Connect the website's purchase flow to the license record.
13. Move the database to the pay-as-you-go plan and set a billing alert before real users arrive.

---

## 16. Status on 2026-12-22

### Built

| Part | Where |
|---|---|
| Settings window (AI, License, Updates, Notices, Permitted targets, Privacy and feedback, About) | `live-build/home-ui/spectranox-settings.py` |
| Pop-up for notices, the dot on the bell, entries in the Spectranox OS, shield and bell menus | `live-build/home-ui/spectranox-notifier.py`, `spectranox-shell.py` |
| The same settings as a command | `spectranox-ai-settings` (`llm/spectranox-ai.py`, `spectranox_ai_settings.py`) |
| Hardware check and model-size recommendation | `llm/spectranox_hardware.py` |
| Local engine, another local server, OpenAI-compatible servers, Claude, Spectranox Cloud | `llm/spectranox_ai_providers.py` |
| Model catalog downloads: signature, size and hash checks, resume, mirrors, install, upgrade, remove | `llm/spectranox_models.py` |
| The realtime link to the database, signed documents, editions, credits, notices, remote actions | `llm/spectranox_control.py`, `llm/spectranox-control.py` (root service) |
| Scan permission: rules, the check in the AI, wrappers for about thirty tools, firewall rules | `llm/spectranox_policy.py`, `llm/spectranox-scope.py` |
| Update announcements with mirrors and staged rollout | `llm/spectranox_update.py` |
| Wiring into the AI command line (license gate, size limit, providers, scan permission, error reports) | `llm/spectranox-cli.py` and its two helpers |
| The vendor console | `live-build/security/spectranox-admin.py` (`.\manage.ps1 control ...`) |
| The cloud gateway for RunPod models and credits | `live-build/security/gateway/` |
| Image wiring: installer, database rules, model bake, image check list | `apply-control.sh` (called by `apply-guard.sh`), `firebase-rules.json`, `bake-model.sh`, `verify-iso.sh` |

### Tested

- All 1,242 automated tests in `llm/` pass, in the normal and in the reverse file order, plus 51 gateway tests
  (the count includes the tests of the older parts and 13 that another piece of work added to the folder that day).
  Five are skipped inside the builder container: three need files that are not mounted there (they pass on
  the PC), one needs the firewall tool (checked by hand, below), one is an opt-in system test.
- An end-to-end test written by a second engineer who did not build the parts (`llm/test_control_e2e.py`,
  19 tests: console to database to device and back, real signatures, real HTTP on this machine only).
- No test contacts the real database or any outside host.

### Checked in the real OS image

The image on disk was opened as an overlay (nothing written to it), the current code installed into it the
way a bake does, and the image's own desktop session started on a virtual display, with a stand-in database
on this PC.

| Checked | Result |
|---|---|
| `apply-guard.sh` installs guard and control layer in one run | 15 files and 32 tool wrappers; every one of those files is in the signed file list; a second run changes nothing |
| The image's Python (3.14.10) loads every module; the service unit is valid | yes (`systemd-analyze verify`); the service also starts with the bare environment a unit gets |
| Activation, then `spectranox-control doctor` | license active, signed config and catalog verified; it reports the stand-in database as open, which is the check the real database failed when it was looked at earlier that day |
| `bake-model.sh` with the real 1.5B model | in the image's engine in 25 seconds; the engine answered a question |
| Download through the service (1.65 GB from a mirror on this PC) | progress on the tile, hash and signature checked, installed, shown as in use |
| The AI command line with that model, as the desktop user | answers |
| A license limited to one site | `nmap` and `sqlmap` typed by hand refuse another site (exit 126), the AI refuses it, the lab network still works; the change arrived in 3 seconds |
| Firewall rules | accepted by the image's own `nft`; in a private network namespace, connections to blocked or unlisted addresses were rejected at once and allowed ones passed |
| A notice posted from the console | pop-up on the desktop 4 seconds later, dot on the bell, count in the bell menu |
| Revoke from the console | AI off and license shown as revoked within 5 seconds, pop-up that stays; an environment variable does not undo it |
| The Settings window | every page at 1672x941, the AI page also at 1920x1080 and 1366x768; pictures in `reports/settings-*.png` |

### Compared with the real thing

References looked at on 2026-12-22: GNOME Settings (the Sound and Appearance pages pictured on
apps.gnome.org/Settings), the LM Studio model catalog (lmstudio.ai/models), and this OS's own license screen.

Taken from them and checked on the pictures: a sidebar of about a quarter of the window in a slightly
different shade with a hairline, icon-and-label rows, the selected row as an inset rounded bar, the app name
over the sidebar and a round close button at the far right, one centred column of about 60% of the window,
a bold label above each card, rows with the label left and the value right, three tiles per row with a
coloured outline on the chosen one, a chip that says where a model runs, rounded window corners with a soft
shadow, and the license screen's colours, buttons, entries and type.

What still differs from those references: the page title is in the page, not in the header bar as GNOME has
it; a model tile carries a size and a status, not a description and a footer line as LM Studio's cards do.
Both are deliberate.

Found by looking and fixed: the window opened in a corner (now centred between the bar and the dock at every
size, and the dock stays visible); a square, flat window frame; a stale recommendation after a download; no
visible reason when a license stops the AI (now a red line at the top of the page); the provider list below
the fold in Online mode (now directly under the switch); the action for a chosen size off screen (the page now
scrolls to it); overlapping sample pop-ups; repeated words in the recommendation sentence.

### Faults found in existing code, fixed with tests

- The Studio answered anyone on the machine and could be reached by a web page: it now needs its one-time
  link, checks the Host header and refuses a non-local address unless asked. A crafted snapshot or workflow
  name could delete or read files outside its folder: refused now.
- Guardrail edits made in the Studio never reached the AI command line in the installed OS; a tool switched
  off in the Studio still ran; three settings did nothing; the three copies of the guardrail defaults differed.
- A missing module made features vanish without a word (now listed in `spectranox status`); a root command
  line could load code from a user-writable folder.
- Six defects in the AI command line (an embedding model chosen as the chat model, a wrong `--model` name
  accepted silently, a command cut at a quote, reasoning text run as a tool call, a stream error ignored, the
  model helper ignoring the configured address), and three in `deepseek-ctl`.
- The build made a new vendor key silently when the real one was missing: it now stops. The AI engine was
  downloaded without a version or a checksum: now pinned to 0.40.25 with its published checksum. Enabling
  bundled models copied the whole 16 GB store: now only the sizes named. Builder file lists had drifted.
- ARTEX pointed at an address that exists only in a virtual machine; the knowledge search downloaded a model
  without asking; the model import tool could not run inside the OS.
- Several older tests passed only on a machine without an AI engine or with an empty home folder: they now
  bring what they need.

### The database rules, published on 2026-12-22

You asked for the rules to be published. Before that they were reviewed twice and tightened, because the
first version let anyone store records of any size and had never been run by a real rules engine (the
stand-in database used in the tests does not read the rules file).

| What | How it was checked |
|---|---|
| The rules as written | 90 cases in the console's own "Rules playground", which is the real rules engine: every device operation that must work, and every abuse that must be refused (records with extra fields, oversized text, a made-up time, another machine's name, deletes, writes to licenses and public data). The size limit counts as the code does: 6,000 emoji pass, 6,001 do not |
| The rules as published | 29 real requests without credentials from outside: the three permitted reads answered, every other read and every write and delete was refused with "Permission denied"; the database was still empty afterwards |
| That the console holds this exact file | The published text was read back from the console and its fingerprint is the file's |
| The rules that were replaced | Kept in `live-build/security/firebase-rules.before-2026-12-22.txt` (the 30-day test mode; do not publish it again) |

Not checked with a real license: the three writes that need one to exist (activation row, machine binding,
presence). They were checked in the playground with the "license exists" clause taken out for the test, and
refused from outside as they must be while no license exists. The first real activation will show them.

The code was changed to match, and reviewed by a second reader whose eight findings were all fixed:
an event's details travel as one text of bounded length; an activation row carries the database's clock, so
the order of a license's machines cannot be forged, and "block the machines over the limit" blocks the
newest, never the first; a write the database refuses no longer holds back the reports queued behind it, and
is tried again after a wait that doubles from 15 minutes to 6 hours, for two days; the console removes
anything in device-written text that could drive or imitate its own output; the gateway refuses to start
without a credential it could really load; and `control doctor` tries ten writes that must be refused.
`llm/test_rules_contract.py` reads the rules file and checks what the device code really sends against it;
it fails on any rule it cannot read, so the two cannot drift apart unnoticed.

### Not done, and what each one waits for

| Open | Waits for |
|---|---|
| ~~None of this is in the ISO~~ **It is in the ISO since 2026-12-22 11:38**, baked together with the `protocol` command by the deploy you approved. Checked in the image without starting it: every Spectranox file is identical to the source tree, the signed file list verifies (74 files, none changed or missing), the image's detached signature is valid, and nothing secret is inside | A real start of the new image (below). The image now stops at the license screen until a license exists: section 15, steps 3 to 5 |
| The console has no credentials; `control init` has not run on the real database; no license exists in it | You, in the Firebase console (section 15, steps 2 to 5). The rules are published (below); nothing else in your Firebase project was touched |
| Not checked on a real start of the OS (virtual machine or hardware): the service starting at boot, the pop-up agent at login, a real NVIDIA card | A start of the new image in a virtual machine (the session that baked it plans one for the `protocol` command; the same start can show these) |
| The gateway has only met stand-ins | A host with HTTPS and a RunPod model |
| Real OpenAI and Claude requests were not sent | No keys were used; both were tested against stand-in servers that speak the same protocols |
| Website: purchase, key delivery, the privacy page text | Website work |
| NVIDIA driver in the image | A packaging job of its own |
| Changes that only a full build exercises: the builder image's package list, the pinned engine download, staging models by size | The next full build |

---

## 17. Later phases

| Phase | Content |
|---|---|
| Admin panel | A web panel over the same database nodes: licenses, credits, notices, policies, links, reports, device list. Signing of config, catalog and releases stays with the key holder (in the browser with the key file, or the console) |
| Website | Purchase, key delivery, account page with credits and devices, renewals |
| Hardening | A sign-in per device (the gateway issues short-lived tokens, the database rules then check them), so license records are no longer readable by anyone who knows the hash and write paths cannot be spammed. A second signing key for day-to-day documents. Secure Boot |
| Product | NVIDIA driver in the image, more model sizes, groups for institutions, instructor view, ARTEX following the same AI setting |

---

## 18. Costs to expect

| Item | Cost |
|---|---|
| Firebase Realtime Database, pay-as-you-go | First 1 GB stored and about 10 GB downloaded per month are free; then about $5 per GB stored and $1 per GB downloaded. At this data size: a few dollars a month for thousands of devices |
| Gateway host | A small VPS or container |
| RunPod | By the hour or per request, depending on the model size you serve. The serverless endpoint keeps one stable address |
| File hosting for models and updates | Any static hosting or object storage; models are 1 to 60 GB each |
