# Parked work: plans, edition limits and old versions (do not copy these files back)

These are unfinished versions, taken out of the project folder on 23 December 2026 at about 19:55 so that the folder
held only finished, tested work. The project folder has the versions from before this work again (the same as
`../backup/`).

| Parked file | What it holds compared with `../backup/` | State |
|---|---|---|
| `llm/spectranox_control.py` | the `32b` size, Free = 8B without Spectranox Cloud or an own online key, Security = 32B, and `endpoints()` gives `plans_url`, `plans_api`, `buy_page` | complete, tests not run |
| `live-build/security/control.json` | the same size and edition defaults (a test checks it equals `DEFAULTS` key by key) | complete, tests not run |
| `live-build/security/spectranox-admin.py` | the first part of the Admin Center helper's change (constants for the new keys and the `32b` size) | half done |

**Never copy one of these over the current file.** Other sessions changed those files since (on 24 December the
main session started changing error texts in most device files, see `docs/ERROR-MESSAGES.md`). To resume, apply the
same changes again on the current file, by hand or as a patch made with `diff -u ../backup/<path> <parked path>`,
then run the tests before the file goes back into the project folder.

The plan these belong to: `docs/PLANS-LIMITS-AND-OLD-VERSIONS.md`.
