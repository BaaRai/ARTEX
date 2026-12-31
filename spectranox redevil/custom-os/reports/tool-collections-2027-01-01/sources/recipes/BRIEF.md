# Brief for recipe helpers (read fully before starting)

Spectranox OS is a Debian-testing-based (Kali rolling package source) security system. We are adding tools that the
package source does not have. Each tool gets a **recipe** (data) that an install engine on the OS runs on demand.
Your job: write the recipes for the tools in your work list and **prove each one by really installing it** in the
test copy of the system, then record the truth (worked / did not work and why).

## The test copy
- Container `spectranox-union`; the system is at `/work/sys` inside it. Run things with
  `MSYS_NO_PATHCONV=1 docker exec spectranox-union chroot /work/sys /bin/bash -c '...'` (from Git Bash) —
  it has internet, python3 + venv, pipx, go, npm, gem, git, curl.
- **Do NOT run apt, apt-get or dpkg there**: a long package install is running and holds the lock. If a tool needs a
  system package that is missing, write it in the recipe's `apt_deps` and mark the recipe
  `"verified": "needs-apt: <packages>"`; do not wait for it.
- Install ONLY under `/opt/spectranox-tools/<tool-name>/` (one folder per tool) and put commands as small wrapper
  scripts or links in `/opt/spectranox-tools/bin/`. Never write anywhere else in the system (no pip into the system
  Python, no /usr/local, no `--break-system-packages`, no `npm -g` outside the tool folder, no `go install` outside:
  set GOBIN / GOPATH / npm prefix / GEM_HOME into the tool folder).
- Other helpers work in the same system at the same time, each on other tool names. Touch only your tools' folders.
- Nothing may be written to drive C: of the Windows host. Keep any host-side scratch under
  `D:\SpectranoxOS-Images\union\recipes\<your-group>\`.
- Download only from the tool's own official source (PyPI, npm, RubyGems, the project's own GitHub/GitLab releases or
  repository, the author's own site as REMnux/the distribution itself uses). No mirrors, no "cracked"/repacked copies.
  Do not put any personal, company or project names in web requests.
- Run tools only as far as `--help` / `--version` / `-h` (or importing the module) to prove they start. Never run a
  tool against any host, file of ours, or network.

## Recipe format (one JSON object per tool)
```json
{
 "name": "tool-name (lower case, a-z 0-9 . + - only)",
 "desc": "one plain sentence: what it is for",
 "from": ["remnux"],
 "home": "https://project page", "licence": "SPDX id or unknown",
 "route": "pip | npm | gem | go | git | script | binary | none",
 "pip": "package==exact.version",            "pip_extra": ["other==1.2"],
 "npm": "package@exact.version",
 "gem": "name", "gem_version": "1.2.3",
 "go": "module/path/cmd/x@v1.2.3",
 "git": "https://.../repo.git", "git_ref": "full commit id that you installed",
 "build": ["shell line run inside the clone, as root, cwd = the clone", "..."],
 "url": "https://direct download", "sha256": "of the file you downloaded", "unpack": "none | zip | tar",
 "entry": "path inside the tool folder of the program/script to run", "interpreter": "python3 | perl | bash | node | ruby | java -jar | ''",
 "apt_deps": ["debian package names it needs at run or build time"],
 "commands": {"command-name": "entry path or console-script name"},
 "check": "command-name --help", "check_rc": [0],
 "size_mb": 12,
 "verified": "ok 2027-01-01 | failed: plain reason | needs-apt: pkg pkg | skipped: plain reason",
 "note": "anything a maintainer must know (Python 2 only, needs a display, 32-bit, needs a licence key, ...)"
}
```
Only the fields for the chosen route are needed. Pin exact versions / commit ids / sha256 of what you really
installed (that is what makes the recipe repeatable and safe). `route: "none"` is for a tool that cannot be brought
over (say why in `verified: "skipped: ..."`): dead project, no public source, needs another operating system,
commercial licence. Do not pretend: a recipe is `ok` only if its `check` command really ran in the test copy and
exited with one of `check_rc`.

How each route is installed by the engine (do it the same way when you verify):
- pip: `python3 -m venv /opt/spectranox-tools/NAME/venv && venv/bin/pip install PKG PIP_EXTRA`; commands are the
  console scripts in `venv/bin`, linked into `/opt/spectranox-tools/bin/`.
- npm: `npm install --prefix /opt/spectranox-tools/NAME PKG`; commands from `node_modules/.bin`.
- gem: `GEM_HOME=/opt/spectranox-tools/NAME/gems gem install --no-document NAME -v VERSION --bindir /opt/spectranox-tools/NAME/bin`;
  wrapper sets GEM_HOME.
- go: `GOBIN=/opt/spectranox-tools/NAME/bin GOPATH=/opt/spectranox-tools/NAME/gopath go install MODULE@VERSION`.
- git: `git clone URL /opt/spectranox-tools/NAME/src && git checkout GIT_REF`, then the `build` lines; if it is a
  Python project with requirements, the build lines make a venv inside the tool folder.
- script: one file downloaded from `url`, checked against `sha256`, saved as `/opt/spectranox-tools/NAME/ENTRY`,
  run with `interpreter` through a wrapper.
- binary: archive or file from `url`, checked against `sha256`, unpacked into the tool folder; `entry` is the program.

## What to hand in
- One file: `D:\SpectranoxOS-Images\union\recipes\<your-group>.json` = a JSON array of recipes, one per tool of
  your work list (every tool of the list must appear, also the ones that failed or are skipped). Valid JSON, UTF-8.
  Write the file early and update it as you go (so partial work survives), not only at the end.
- A final report under 200 words: counts ok / failed / needs-apt / skipped, the apt packages needed in total, and
  anything that looked unsafe or wrong. Be exact about what was really run.
- Time limit: finish within 2 hours. Prefer many simple proven recipes over a few hard ones; if a tool takes more
  than about 10 minutes, record why it failed and move on.
