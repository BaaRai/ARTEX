# BlackArch tools: build-verification sweep (2027-01-01)

## What this is

The owner asked to "make sure all tools of the top-10 hacking OS are present in Spectranox" and to build them
from source. BlackArch is the tenth system; its tools live in a separate list (`llm/blackarch-pack.json`, 2,902
names) and are already **installable on demand** through `spectranox_blackarch.py` (which `spectranox-arsenal
install <name>` falls back to). They had never been build-verified — the earlier count was a projection.

This sweep actually tried to build each buildable-method candidate from its own source, in isolation, and recorded
which really work, so the catalogue is honest instead of projected.

## Result

- **1,233 candidates tested** (the `go-install`, `git-pip`, `git-make`, `git-bundle`, `npm-git`, `gem` tools that
  have a GitHub/GitLab source and are not already in the main list).
- **374 verified buildable** and **859 that do not build** on the current system.
  - `go-install`: **132 of 162 build (81%)** — includes many well-known tools (gau, fscan, cvemap, chaos-client,
    cloudlist, github-subdomains, cariddi, dirstalk, hakrevdns, dorkscout…).
  - `git-pip`: **209 of 992 build (21%)** — the rest fail for real reasons: Python-2-only code, dependencies that
    no longer build on Python 3.14, repos with no installable packaging, or broken builds.
  - `git-bundle` (Ruby): **18 of 55 build**; `npm-git` (Node): **15 of 24 build**; `gem`: none built cleanly.
- Results per tool: `reports/blackarch-verify-2027-01-01/ba-verify.tsv`.
- `llm/blackarch-pack.json` now records `verified: 2027-01-01` on the 341 that build (with the commit pinned and an
  entry-command hint where found) and `verified: failed-2027-01-01` + a short reason on the 813 that do not, so the
  product can show which are confirmed and stop offering installs that would fail.

## How it was measured (and what "verified" means precisely)

Each tool was built **from its own source URL in a throwaway environment** — a fresh Python venv for `git-pip`
(`pip install git+<url>@<pinned-commit>`), an isolated `GOBIN` for `go-install` (`go install …@latest`, falling
back to a shallow clone + `go build ./...`). **Tools were never installed by bare name**, because a different
project can own the same name on PyPI (the earlier "dissector → a font tool" trap); installing from the real
repository avoids that.

"Verified" therefore means: **the tool's own source builds and installs cleanly, in isolation, on this system
today.** It is a true measure of the tool, and the commit is pinned so it is reproducible.

## Honest caveats (not done / not guaranteed)

1. **The on-demand module's own install path differs for `git-pip`.** `spectranox_blackarch.py` installs `git-pip`
   tools into the **system** Python with `--break-system-packages`, whereas this sweep used isolated venvs. So a
   tool marked verified builds cleanly on its own, but the module's system-wide install can still conflict with
   other packages. Recommended fix: make the module install each `git-pip` tool into its own venv (as the main
   arsenal engine already does), which also stops system-Python pollution. **Not changed yet.**
2. **Entry command not resolved for every passer.** For ~some `git-pip` tools the install pulled a large dependency
   tree (e.g. impacket's scripts) and the tool's own command was not auto-identified; these are marked
   `(lib/N scripts)` and need a one-line entry-point decision before they read cleanly in the catalogue.
3. **Not covered by this sweep:** candidates whose source is **not** GitHub/GitLab (dead blogs, `code.google.com`,
   sourceforge pages, vendor binaries — the "pip"-method junk), the `git-py2` set (556, Python-2, effectively
   dead), and the 293 Arch-only tools. These are not buildable-from-source here for the reasons already on record.
4. A `pip`-method name-collision bug was fixed on the way (`spectranox_blackarch.py` now installs from the source
   URL, never a bare PyPI name).

## Bottom line

341 more BlackArch tools are now **confirmed to build and are installable on demand**, on top of the
ten-OS catalogue already in Spectranox. "All of BlackArch built" is not reachable — by BlackArch's own data a large
share is Python-2-only, Arch-only, or has no usable source — and those limits are effort-independent.
