# Spectranox Guard

Licensing, image signing, tamper checks and remote updates for Spectranox Security OS.

These are deterrents and signals, not locks. Someone with root on their own machine
can remove any of them. What they give you: a license you can issue and revoke, a
way for a student to prove an image is yours and unaltered, a report when a copy is
started or modified, and a way to push fixes without a new ISO.

## What happens on a student's machine

1. The boot animation plays to its end.
2. If the machine is not activated, the **license screen** appears instead of the
   desktop. The student types the license key: 25 letters and numbers,
   `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (the dashes type themselves).
   Activation needs the internet; the screen has its own Wi-Fi page.
3. The license server confirms the key was issued by you and is not revoked or
   expired. The desktop starts.
4. The server remembers the machine. At later starts the machine is recognised
   without the key (a live system keeps nothing between boots, so it asks the
   server again each time; an installed system also remembers locally).
   The text consoles do not log anyone in until this is done.
5. Whenever the machine is online it re-checks its key. A key you revoked or
   deleted brings the license screen back at the next start.

A key is never activated offline. With no connection the screen says so; on a
network that blocks the license server (some campus networks do) it says that
instead and suggests another network.

What is sent to your server: a one-way hash of the key, an anonymous device ID
(a hash of hardware identifiers), the OS version, a timestamp and the event kind.
No user name, host name or file content. The key itself never leaves the machine.

## Website pages the OS refers to

Everything hangs below one address, `site_url` in `guard.json`
(`OS_HOMEPAGE` in `os-config.env` for a full build):

| Page | Address | Where the OS shows or uses it |
|---|---|---|
| Product page | `spectranox.in/securityos` | `HOME_URL` in `/etc/os-release` |
| Documentation | `spectranox.in/securityos/documentation` | `DOCUMENTATION_URL`; the login message of the day |
| Find your license key | `spectranox.in/securityos/license` | License screen, "Where can I find my key?"; the text-mode activation |
| Support | `spectranox.in/securityos/support` | License screen help page (with the device ID to quote); the "access locked" notice; `SUPPORT_URL`, `BUG_REPORT_URL` |
| Privacy | `spectranox.in/securityos/privacy` | License screen help page (what activation sends); `PRIVACY_POLICY_URL` |
| Verify a download | `spectranox.in/securityos/verify` | `VERIFY.txt` beside every ISO. **This page must show the key fingerprint** (`manage.ps1 guard fingerprint`) and should explain the three checking steps |
| Updates | `spectranox.in/securityos/updates/stable/` | Not a page: three plain files the OS downloads (`latest.json`, the bundle, its `.sig`). Serve them as they are, over HTTPS, with no login and no redirect to a web page |

The support page should ask for the **device ID**: it is the name of the machine
under `spectranox/machines` and `spectranox/activations` in the database.

## One-time setup

### 1. Lock down the Firebase database (do this first)

A new Realtime Database starts open to everyone. Until the rules below are in
place anyone can add themselves a license or read your reports.

Firebase console → Realtime Database → **Rules** → replace everything with the
contents of `firebase-rules.json` → **Publish**.

The rules allow a device to: look up one license by its hash, create a report,
record its activation, and store which key it used. Nothing else. Only you (in
the console) can read reports or change licenses.

### 2. Issue license keys

```powershell
.\manage.ps1 guard new-license 30 --label "Batch 12" --expires 2027-06-30
.\manage.ps1 guard export-licenses
```

Then Firebase console → Realtime Database → open `spectranox/licenses` → ⋮ →
**Import JSON** → `C:\SpectranoxOS-Build\keys\licenses-to-import.json`.
Importing replaces that node, which is why the export always contains every key.
A key works only after this import.

To revoke: `.\manage.ps1 guard revoke <key>`, export, import again.
`.\manage.ps1 guard licenses` lists every key and its state.

### 3. Publish the key fingerprint

```powershell
.\manage.ps1 guard fingerprint
```

Put this 64-character fingerprint on `spectranox.in/securityos/verify`. It is how
a student tells your image from a copy someone rebuilt: see *Checking an image*.

### 4. Back up the keys folder

`C:\SpectranoxOS-Build\keys` holds `guard-private.pem` (signs every image and
update; it cannot be recreated) and `licenses.json` (every key you issued).
Neither is ever copied into an image.

The vendor key is never created by accident: when `guard-private.pem` is missing,
every build and update stops with an error naming the path, and the fix is to
restore the file from this backup. Only on the very first set-up, when no vendor
key exists anywhere yet, create it with the first build:
`docker exec -it -e SPECTRANOX_NEW_VENDOR_KEY=yes spectranox-kali-builder build-custom-os`
(the key is made in `C:\SpectranoxOS-Build\keys` and the build goes on to sign the image with it).

## Settings: `guard.json`

Baked into the image and covered by the signature, so a change takes effect at the
next build, bake or update.

| Setting | Default | Meaning |
|---|---|---|
| `firebase_db_url` | your database | License and report server |
| `require_activation` | `true` | Desktop waits for activation |
| `require_online_activation` | `true` | A key can never be activated offline |
| `require_issued_license` | `true` | Only keys you published activate |
| `license_mode` | `warn` | `warn`: a revocation takes effect at the next start. `enforce`: the session ends at once, and an activated machine must be online at least every `offline_grace_days` |
| `tamper_mode` | `warn` | `warn`: a failed integrity check is reported. `enforce`: the desktop also refuses to start |
| `site_url`, `docs_url`, `license_url`, `support_url`, `privacy_url`, `verify_url` | `https://spectranox.in/securityos/...` | The website pages above |
| `update_url`, `update_channel`, `auto_update` | `.../securityos/updates`, `stable`, `true` | Remote updates (below) |

Locked out of your own build: add `spectranox-noactivate` to the kernel command
line for one boot (press `E` in the UEFI boot menu, `Tab` in the BIOS one), or set
`require_activation` to `false` and rebuild.

## The license screen

`live-build/home-ui/spectranox-activation.py` draws your design
(`home-ui/activation-design/license-screen.png`, 1671 × 941) scaled to the real
screen. Its artwork is in `home-ui/activation/`: your background, the wordmark,
and the shield traced from the design (`scripts/make-activation-shield.py`
rebuilds it from a new design picture). Besides the design's page it has a Wi-Fi
page and a "Find your license key" page in the same style.

To check it against the design after a change (in the builder container):

```bash
T=/workspace/live-build/scripts/test-activation-screen.sh; R=/lb-work/screen-test/root
bash $T open && bash $T setup $R && bash $T start $R 1671x941 && bash $T shot /build/shot.png
python3 /workspace/live-build/scripts/compare-activation-screen.py \
  /workspace/live-build/home-ui/activation-design/license-screen.png /build/shot.png /build/compare
bash $T close
```

It prints, for every element, how many pixels its edges are from the design's
and how differently its shape is covered. Every element is within 2 pixels. The
lettering is Inter (the closest of the fonts in the OS, measured against twelve);
the design's own letters differ from it by up to 2 pixels at the tips of tall
letters.

## Checking an image

Every script that writes the ISO finishes by signing it. Beside the ISO:
`.sha512`, `.sha512.sig`, `.guard-public.pem`, `.VERIFY.txt`.

```
verify-iso-signature.sh spectranox-1.0-amd64.iso <the published fingerprint>
```

It checks that the key beside the image has your fingerprint, that the checksum is
signed by it, and that the image matches the checksum. A key that merely arrived
with the download is not trusted. `.\manage.ps1 guard verify-iso` does the same on
your machine using the key in the keys folder.

Inside the running OS, `spectranox-guard verify` checks the Spectranox programs,
their settings and the license screen's artwork against the signed manifest; the
same check runs at every start. The ISO's own `sha256sum.txt` is kept correct too.

## What the reports mean

Reports appear under `spectranox/events/<kind>` in the database.

| Kind | Sent when |
|---|---|
| `unseal` | The OS starts on a machine (once per boot on a live system, once ever when installed) |
| `license_activated` | A key was activated |
| `license_unknown_activation_attempt`, `license_revoked_activation_attempt`, `license_expired_activation_attempt` | Someone tried a key that is not valid |
| `activation_blocked` | An activation could not reach the server (`why`: `offline`, `blocked` by the network, or `denied` by the database rules) |
| `license_revoked` | A running machine found its key revoked |
| `integrity_mismatch` | A Spectranox program or its settings differ from the signed manifest |
| `update_applied`, `update_failed` | Remote update result |

`spectranox/activations/<key hash>/<device>` lists the machines each key was
activated on. A report raised with no network is kept on the machine and sent when
it is next online.

The reports cannot tell you that someone opened or copied the ISO without starting
it. Nothing can: a file that is only read does not run any code.

## Remote updates

Lets you replace Spectranox programs and settings on machines that already run the
OS. The kernel and base system still need a new ISO. On a live system an update
lasts until shutdown (the system comes from the ISO at each boot); on an installed
system it stays.

```powershell
# payload: a folder laid out from the filesystem root, e.g. payload\usr\local\bin\spectranox
.\manage.ps1 guard publish-update /build/update-src/payload 1.1.0
```

This writes `C:\SpectranoxOS-Build\updates\stable\` (`latest.json`, the bundle, its
signature). Upload those three files to `spectranox.in/securityos/updates/stable/`.
Machines check 3 minutes after start and every 12 hours. How `spectranox-update apply`
ends, and what `spectranox-update.service` makes of it:

| Exit code | When | The unit |
|---|---|---|
| 0 | the update was installed, or there was nothing to do | success |
| 75 | no connection: nothing answered at the update address | counts as success; the timer asks again 12 hours later |
| 76 | the update service answered, but not with an update list (a web page, an error) | counts as success; you get an `update_failed` report (stage `check`) at most once a day while the cause stays the same, and again at once when the cause changes; the timer asks again |
| 1 | a fault of this computer (updates not set up correctly, no room, a file that cannot be written), of an offered download (it cannot be fetched, a bad signature, a faulty bundle), or a license that is revoked, has run out, or was not checked for too long (the computer was offline): updates are paused until the license is in order | failed |
| 3 | a part of Spectranox is missing or damaged on the computer | failed |

So a machine with no network, or one that asks while the update address answers with
something else, is not left in the failed state. The unit says `SuccessExitStatus=75 76`;
the two numbers are `UNIT_SUCCESS_EXIT_CODES` in `llm/spectranox-update.py`.

A machine installs a bundle only if it is signed by your key, is newer than what is
installed (the version is read from inside the signed bundle), and contains only
plain files under `usr/`, `etc/` or `opt/`. Replaced files are backed up and
everything is undone if a write fails.

If a bundle changes a file the integrity manifest covers, build it with
`--manifest-root <unpacked OS root>` so it carries a re-signed manifest; otherwise
updated machines report `integrity_mismatch`.

## Disk space

The ISO scripts work on `/lb-work`. That is not a disk of its own: it lives inside
Docker Desktop's disk, **one file on drive C:**
(`%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx`). The file grows when the work
volume is written to and does not shrink when files are deleted. If it grows until
C: is full, Docker Desktop stops and every container on the PC stops with it.

What the scripts do about it (`space-guard.sh`):

- hand deleted space back to the disk as they go, so later writes reuse it
  instead of growing the file;
- refuse to start a repack when C: has less than 8 GB free
  (`SPECTRANOX_MIN_FREE_MB`), before anything large is written;
- `guard bake` also watches C: while it works and stops cleanly below that limit,
  leaving the ISO in the output folder untouched;
- replace the finished ISO without a spare copy: when C: has room for two images
  the one before is kept as `<iso>.previous` (one generation), otherwise the ISO
  is overwritten in place from the checked new image.

To give C: back the space the file no longer uses, run from PowerShell opened
with **Run as administrator** (Docker Desktop and every container stop for a few
minutes):

```powershell
powershell -ExecutionPolicy Bypass -File ".\live-build\security\shrink-docker-disk.ps1"
```

or the same by hand: `docker exec spectranox-kali-builder fstrim -v /lb-work`,
`docker desktop stop`, `wsl --shutdown`, then in `diskpart`:
`select vdisk file="<the .vhdx>"`, `attach vdisk readonly`, `compact vdisk`,
`detach vdisk`, and `docker desktop start`.

## Not included

- **UEFI Secure Boot.** That needs a boot loader signed through Microsoft's shim
  programme or a key each student enrols by hand. The image signature and the
  start-up integrity check above do not depend on it.
- **A limit on machines per key.** You can see every machine a key was activated on
  and revoke the key; the server does not count for you.

## Files

| File | Runs | Purpose |
|---|---|---|
| `llm/spectranox_guard.py` | in the OS | Core: license, integrity, reports |
| `llm/spectranox-guard.py` | in the OS | `spectranox-guard` command |
| `llm/spectranox_update.py`, `llm/spectranox-update.py` | in the OS | Remote updates |
| `live-build/home-ui/spectranox-activation.py`, `home-ui/activation/*.png` | in the OS | License screen and its artwork |
| `live-build/home-ui/activation-design/license-screen.png` | nowhere | The design the screen is measured against |
| `live-build/scripts/apply-guard.sh` | builder | Installs all of the above and the boot wiring, then the control layer (`apply-control.sh`) |
| `CONTROL-PLANE.md`, `spectranox-admin.py`, `control.json`, `gateway/` | builder / your server | The control layer: AI settings, editions and credits, model catalog, notices, scan permission, the vendor console. Its manual is `CONTROL-PLANE.md` |
| `live-build/scripts/sign-manifest.sh` | builder | Builds and signs the integrity manifest |
| `guard-root.sh`, `finish-iso.sh` | builder | The two steps every ISO patch script calls |
| `apply-guard-to-iso.sh` | builder | Puts the guard into a built ISO (`guard bake`) |
| `space-guard.sh` | builder | Keeps the ISO scripts from filling drive C: |
| `shrink-docker-disk.ps1` | Windows, as administrator | Returns unused space in Docker's disk to C: |
| `sign-iso.sh`, `verify-iso-signature.sh` | builder / anyone | ISO signature |
| `new-license.py` | builder | Issue, revoke, list and export keys |
| `build-update-bundle.sh` | builder | Build and sign an update |
| `firebase-rules.json` | Firebase | Database rules |
| `scripts/compare-activation-screen.py`, `scripts/make-activation-shield.py` | builder | Measure the screen against the design; rebuild the shield from it |
| `scripts/test-activation-screen.sh`, `scripts/mock-license-server.py`, `scripts/make-boot-test-disk.sh` | builder / this PC | Screen tests, the stand-in license server, the disk for real-boot tests |

## Testing

```bash
# in the builder container
cd /workspace/llm && python3 -m unittest test_spectranox_guard test_spectranox_update
```

`live-build/scripts/test-activation-screen.sh` runs the real license screen from
a throwaway overlay of the ISO (`open` / `close`) on a bare X server against
`mock-license-server.py`, takes screenshots and drives it with real key presses.

**A real boot without rebuilding the ISO.** `make-boot-test-disk.sh ISO OUT.img`
builds a small disk labelled `persistence` that lays the current guard and license
screen over the ISO's system. Convert it for VirtualBox
(`VBoxManage convertfromraw OUT.img OUT.vdi --format VDI`), attach it to a test
machine as a second disk, start `mock-license-server.py 18081` on this PC, boot the
ISO and pick **Live with USB persistence**. The boot animation, the license
screen, activation, a machine the server already knows, a saved license with no
network, and revocation were all checked this way. Things found only on a real
boot are written where they were fixed: the console hand-over from the animation
(`apply-guard.sh`, the launcher) is the main one.

Tests never contact the real database and open no connection to any outside host.
