# Morning report, 24 December 2026

No ISO was built. Everything below was tried in the test machine on top of the last image (run 15).

## Done

- **Error messages.** Every message a user can see was gone through three more times by independent checkers.
  All points they found are fixed. Details of a fault now go only to a log that the administrator alone can read,
  with passwords, keys and codes taken out. All 2,957 tests pass.
- **Settings > Updates.** The message you sent a picture of now reads in plain words
  (picture: `reports/test-mode-2026-12-24/dev-07-settings-updates.png`).
- **Installer.** Tried for real, twice. It asks for the full name, the user name and the password
  (pictures `inst-02` to `inst-04`). The installed system started, and I signed in with the account I had typed.
  The computer name is set without a question.
- **Cover switch.** `spectranox opsec` was missing from the build lists, so it would not have worked on a
  built OS. It is in the lists now and answers in the test machine.
- **Test machine.** Rebuilt with all of this (5 minutes) and handed to the clock session for its checks.

## Found and fixed on the way

- The installer showed "Running update-initramfs..." and similar program names while finishing. Each such
  step now has a plain text. This is checked by tests only: the fix came after the test installation.
- Two test files wrote into real folders of the build container. They use temporary folders now.

## Not checked

- An installed system that holds today's changes. The test mode installs run 15's system; only a new image
  can show this.
- The update timer on a real start of the OS.

## Seen, not ours

- On this network the installer proposes the router's network name "hgu_lan", says it is not valid and asks
  again. The router gives that name. Every installer of this family does the same.
- The installed system froze on the loading screen with 3 processors in VirtualBox and started with 1.
  This is the known VirtualBox problem on this PC.

## Your decisions

1. **"Debian" in the installer.** A few rare screens (when a step fails, or a wrong disc) say "Debian".
   Rename them to Spectranox too? I recommend yes.
2. **Update address.** Nothing is published there yet. Until then computers say "updates are not available
   right now" and this does not count as a fault. Publish an update list, or leave updates off for version one?
3. **Device ID** on the License and About pages: keep it shown, or hide it?
4. **Recovery switch.** Its name is written on Settings > Emergency protocols (the only written way back in
   after doomsday). Keep it there, or remove it?
5. **Cover switch status.** Typed without sudo it says "EXPOSED" even when the cover is on. Fixing it changes
   how the switch decides, and the file belongs to another session. May I fix it?
6. **Work area off C:.** The image builder keeps its work on C: (Docker). I can move it to D:. Say yes and I
   give sizes first.
7. The clock session waits for your go on three laptop login changes (ask in that session).
8. The loading animation waits for your vector files (`live-build/boot-animation/README.md` says what to send).

Longer notes: `docs/ERROR-MESSAGES.md` (choices the writers took, each can be turned back).
