# Build report, 24 December 2026

Four images were built. Each one was started and tried for real, and each trial found something that the
next one fixed. The image to use is the last one, run 20.

| Image | Where | State |
|---|---|---|
| Run 17 | `D:\SpectranoxOS-Images\run17\` | Do not use: turning the cover off left the firewall closed. |
| Run 18 | `D:\SpectranoxOS-Images\run18\` | Works, but one command printed a raw program error when its output was cut short. |
| Run 19 | `D:\SpectranoxOS-Images\run19\` | Good. Same as run 18 plus that fix. Its installer still says "Debian" on a few rare screens. |
| Run 20 | `D:\SpectranoxOS-Images\run20\` | The one to use. Run 19 plus the installer renamed (owner's yes, 24 December). |

## What is in the image (new today)

- **Plans on the licence screen and in Settings.** Free, Security and Ultimate with prices read live from the
  website; Upgrade, Downgrade and Renew lead to the website (address and a code to scan on the licence screen).
- **Doomsday screens.** The `protocol` command and the Settings page "Emergency protocols" have a designed look
  with icons, a state banner, numbered steps and a recovery section. What the command does is unchanged.
- **Cover (OPSEC).** `sudo spectranox opsec on / off`, a Settings page, a light in the top bar, the AI can answer
  "am I covered".
- **Remote control and AI Chat page, paid plans only.** Free users see both, disabled, with an upgrade screen.
  They work for a normal desktop user through the protected background service.
- **`spectranox help`**, `spectranox remote`, launchers for AI Chat, AI Studio and Cover.
- **Timed scans** (from the scheduler session), with the "done" pop-up fix.
- **Error messages** in plain words everywhere, details only in the administrator's log.
- **Installer** asks for name, user name and password; finishing texts in plain words.

## Seen working for real (started images, not only tests)

- Live start to the licence screen; plans page with the website's live prices (runs 17 and 18).
- Desktop; `protocol status` in its new look (run 17, 18).
- Cover ON: "COVERED", eight checks passed, a Tor address, green light (runs 17 and 18).
  Cover OFF: firewall open again, a direct connection works (run 18).
- Paid-plans screens on a computer without a license: Settings shows "Paid feature" and the upgrade button;
  `spectranox remote status` says it is not part of the plan (run 18).
- Full installation, twice (run 17 and run 18, about 17 minutes each on one processor): asks name, user name,
  password; the installed system starts, the account signs in, the desktop runs, timer and background service
  are on, the three artwork packages are held, nothing failed.
- Run 19, started for real: commands whose output is cut short print no error; the AI Chat page opens in the
  OS's browser with the "A paid feature" panel and the website's live prices.
- Timed scan fired at its minute, three tools ran, results saved (scheduler session, on the test machine).

## Tests

3,817 automatic tests; 3,816 pass. The one failure is in the vendor console's own tests (not part of the OS
image); its session has been told.

## Not seen working

- **Remote control end to end** (website sends a command, the laptop answers). Needs the website upload and a
  licensed test computer.
- **A real lockdown or doomsday** is never run in tests, by rule. Their screens were seen; their effect was not.
- **Run 20 was installed for real** (started 23:47, about 18 minutes): its fallback menu reads "Spectranox installer
  main menu", the installer accepted its 21 renamed parts, the installed system starts and the account signs in.
  The live start of run 20 (licence screen, cover) was not repeated; those parts are the same files as run 19.
- **Installer texts in other languages** were renamed by rule and read by a checker, not by native speakers.
  17 translated sentences in 12 languages still show an address of the base project (the sentence would break).
- **Real hardware.** Everything was in virtual machines. With several processors VirtualBox on this PC freezes
  guests; tests used one processor.
- Once, with two test machines and several jobs running, the installed desktop stopped responding after
  sign-in. It did not happen again with the machine alone (twice). Treated as a test-setup effect.

## Waits for you

0. **For the website session:** when someone upgrades on the website, their license record must also get remote
   control switched on, or an upgraded customer still sees the "paid feature" lock. The vendor console does this
   now; the website's own upgrade code needs the same.

1. **Website upload:** extract `reports/remote-deploy/spectranox-site-fixes.zip` into `public_html`. Until then
   the plan buttons lead to a "page not found" (`/securityos/license`, `/portal/security-os/buy/...`) and
   computers say updates are not available.
3. **Smaller choices the writers took the cautious way** (each can be turned back): they are listed in
   `docs/ERROR-MESSAGES.md` and `docs/REMOTE-CONTROL.md`.
4. **Loading animation:** waits for your vector files.

Pictures: `reports/plans-in-os-2026-12-24/`, `reports/doomsday-screens-2026-12-24/`,
`reports/integration-2026-12-24/`.
