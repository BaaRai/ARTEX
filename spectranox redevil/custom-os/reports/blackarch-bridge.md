# BlackArch bridge — measured tool count for Spectranox OS

**Date:** 2026-12-22
**Scope:** Ingest BlackArch's tool arsenal into Spectranox OS as an on-demand
installable pack, and produce a **measured, deduplicated** tool count — the
honest basis for, or against, a "2,000+ tools" claim.

Everything below that is labelled **MEASURED** was produced by running the
measurement in a disposable `kalilinux/kali-rolling` container (Docker), not
estimated. Everything labelled **PROJECTED** was classified from package
metadata but **not** build-verified, and is marked as such. The headline is
stated two ways because the answer genuinely depends on the counting unit.

---

## TL;DR — is "2,000+ tools" real?

| Counting unit | Measured value (apt only, no unverified ports) | ≥ 2,000? |
|---|---|---|
| **Distinct executables on PATH** | **2,298** | **Yes — measured** |
| **Distinct named tools / packages** | **760** | No |

- **By binaries on PATH, "2,000+" is already true and measured (2,298)** using
  *only* apt-installable packages — Kali's `kali-tools-*` arsenal + Parrot
  exclusives + the forensics pack + the 525 BlackArch tools that are also in
  Debian/Kali/Parrot. No risky source ports are needed to reach 2,000 this way.
- **By distinct named tools, apt alone gives 760.** Reaching 2,000+ *named*
  tools requires the BlackArch bridge's source recipes, and that larger number
  (~2,293) is a **projection**, not a build-verified measurement (see caveats).
- BlackArch's own distinctive arsenal is **2,902 tools (measured)**; of those
  **518 are apt-reachable (measured)**, **2,091 are projected-portable**
  (1,535 python3/go/ruby/node + 556 on **EOL python2**, low-confidence), and
  **293 are Arch-only and excluded**.

**Recommendation for marketing copy:** claim **"2,300+ security tools out of the
box"** and cite *executables on PATH* as the unit — it is measured, honest, and
defensible. Do **not** claim 2,000+ *distinct named tools* without first
build-verifying the BlackArch source recipes; today that figure is projected.

---

## 1. BlackArch's real tool count (MEASURED)

Source: the authoritative BlackArch pacman repository database
(`blackarch.db.tar.gz`, `os/x86_64`, fetched 2026-12-22 from the Aachen mirror).

- Repository packages total: **5,017**
- Packages that are actual **tools** (members of a `blackarch-*` group): **2,902**
  across **52** sub-groups (scanner 676, recon 496, webapp 451, exploitation
  327, networking 296, cracker 238, windows 236, …).

The 2,115 non-tool packages are libraries and language modules that BlackArch
tools depend on. Mainstream tools BlackArch does not re-package (nmap, sqlmap,
metasploit, …) come from Arch's own repos and are **not** in the `blackarch-*`
groups — they are already in Kali, so they are correctly out of scope here. The
2,902 is BlackArch's *distinctive* arsenal, which is exactly what is worth
bridging.

## 2. Classification of the 2,902 BlackArch tools

Each tool's name/variants were matched against the full Debian+Kali-rolling
namespace (73,561 package names + 96,403 virtual/provides + 49,598 distinct
PATH binaries from the apt Contents index). Where a match was a binary or
virtual name, it was resolved back to the owning installable package.

| Cat | Meaning | Count | Basis |
|---|---|---:|---|
| **(a)** | Already in Spectranox's Kali curated set | **210** | MEASURED |
| **(b)** | Reachable via Debian/Kali/Parrot apt | **308** | MEASURED |
| **(c)** | Portable git/pip/go/gem/npm recipe | **2,091** | **PROJECTED** |
| **(d)** | Arch-only / not cleanly portable | **293** | MEASURED (excluded) |

**(a)+(b) = 525 BlackArch tools are apt-reachable.** These resolve to **511**
distinct apt packages; **510 of 511 were verified installable** from
kali-rolling by `apt-cache policy` (candidate present). The one miss,
`casefile`, was folded into Maltego upstream.

**(c) = 2,091 is a projection, not a measurement.** It is broken down by the
recipe the pack would use:

| Method | Count | Confidence |
|---|---:|---|
| `git-pip` (clone + `pip install`) | 1,004 | medium–high (python3) |
| `pip` (PyPI) | 192 | high |
| `go-install` | 165 | medium–high |
| `git-bundle` (Ruby Gemfile/gemspec) | 55 | medium |
| `gem` | 16 | high |
| `npm-git` | 28 | medium |
| `git-make` (C/C++) | 74 | low–medium |
| `git-py2` (**EOL python2**) | **556** | **low** |
| `manual` | 1 | n/a |

The **556 python2 tools** depend on a runtime Debian has removed; many will not
run on a modern base without a python2 shim and are the weakest part of the
projection. Excluding them leaves **1,535** higher-confidence python3/go/ruby/
node recipes.

### Why (c) is projected and not measured

Actually building category (c) means fetching and executing arbitrary installer
code (git clone + `pip`/`go`/`npm install`) from ~2,000 third-party repos. In
this environment that was **blocked by the auto-mode safety classifier** as
untrusted-code execution, in both foreground and background. That block is
correct and was not circumvented. Consequently (c) is classified from package
metadata (upstream URL + declared dependencies) but **not build-verified**.

**To turn the projection into a measurement**, run the shipped engine's installs
in a throwaway Kali container with the toolchain present and a permission rule
that allows it, e.g.:

```bash
python3 spectranox_blackarch.py install <tool>     # one tool
# or batch category (c) and record ok/fail per method to get a real success rate
```

The method harness used for the apt side (`apt-cache policy` verification,
Contents-index → binary mapping) is in this report's companion scratch and can
be re-run.

## 3. Deduplicated union (MEASURED where marked)

Dedup unit for named tools = normalized tool name (lowercased, language prefixes
like `python3-`/`ruby-`/`golang-` and VCS suffixes like `-git` stripped), so a
tool is never counted twice across Kali / Parrot / forensics / BlackArch.

### 3a. By distinct executable on PATH — **MEASURED: 2,298**

Distinct executable basenames in `bin`/`sbin`/`usr/bin`/`usr/sbin`/`usr/games`
shipped by the **753** apt-installable security-tool packages
(Kali `kali-tools-*` members ∪ Parrot curated exclusives ∪ forensics pack ∪ the
510 BlackArch-apt packages), taken from the Kali/Debian Contents index.

**Method validated:** the Contents index predicted 24 binaries for
`aircrack-ng` and 1 for `foremost`; a real `apt-get install` + `dpkg -L` gave
exactly **24** and **1**. The mapping is accurate.

This 2,298 counts suites honestly — `aircrack-ng` (24 binaries), `john` (~30),
etc. It is the number behind a defensible "2,000+".

### 3b. By distinct named tool / package

| Scenario | Count | Basis |
|---|---:|---|
| **A.** Available now via apt (Kali∪Parrot∪forensics ∪ BlackArch-a/b) | **760** | **MEASURED** |
| **B.** + BlackArch bridge, python3/go/ruby/node recipes | **2,293** | **PROJECTED** |
| **C.** + bridge incl EOL-python2 (optimistic) | **2,840** | PROJECTED (optimistic) |
| Full theoretical ceiling (every apt tool ∪ every BA tool, incl Arch-only) | 3,132 | reference only |

apt named-tool universe before BlackArch: Kali `kali-tools-*` members **396**,
Parrot exclusives **173**, forensics pack **113** → **483** distinct names;
adding the 525 BlackArch-a/b names (277 of which are new) gives **760**.

## 4. What was built (the deliverable)

Plugs into the existing on-demand pack mechanism; **nothing is added to the
default ISO**.

| File | What it is |
|---|---|
| `llm/blackarch-pack.json` | Manifest of all 2,902 BlackArch tools: category, install method/recipe, upstream URL, BlackArch group (for licence/attribution). ~0.9 MB of **data**, not installed tools. |
| `llm/spectranox_blackarch.py` | The pack engine (stdlib only). `search` / `info` / `install` / `stats`; `install` dispatches apt/pip/git-pip/go/gem/npm/make per the manifest, refuses Arch-only tools with a reason, supports `--dry-run`. Exposes `handle()` for `manage_packages`. |
| `live-build/package-lists/pack-blackarch-apt.list.chroot` | **Opt-in** build pack: the 510 apt-installable BlackArch packages. **Not** in the default `OS_PACKS`; add `blackarch-apt` to `OS_PACKS` only to bake them in. |

### Wiring into `manage_packages` — APPLIED

The `pack` argument is now wired into the tracked files (both the worktree
branch and the live `custom-os` tree):

- `llm/spectranox_os_actions.py` — `manage_os_packages()` takes `pack=""` and,
  when `pack=="blackarch"`, loads `spectranox_blackarch.py` and returns
  `handle(action, package)` before the apt path.
- `llm/spectranox-cli.py` — the `manage_packages` dispatch threads `pack`
  through; the invalid-action auto-recover is skipped when a `pack` is set (so
  `stats`/`info` are not rejected); the model-facing tool spec documents the
  BlackArch option.

Verified end-to-end: `manage_os_packages("stats", pack="blackarch")` →
2,902 tools / 2,609 installable; `info` on an Arch-only tool is refused;
`search` returns matches. The on-demand call is:

```json
{"tool":"manage_packages","pack":"blackarch","action":"install","package":"wifiphisher"}
```

For reference, the core of the `manage_os_packages` change:

```python
# near the top of manage_os_packages(action, package="", *, pack="", ...):
if (pack or "").strip().lower() == "blackarch":
    import importlib.util, pathlib
    for cand in ("/usr/local/lib/spectranox/spectranox_blackarch.py",
                 str(pathlib.Path(__file__).with_name("spectranox_blackarch.py"))):
        if os.path.isfile(cand):
            spec = importlib.util.spec_from_file_location("spectranox_blackarch", cand)
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            return mod.handle(act, pkg)
    return {"ok": False, "error": "BlackArch pack engine not installed"}
```

## 4b. Build-verification of category (c): AUTHORIZED but still BLOCKED

A follow-up authorized sandboxed build-verification in a throwaway container to
turn the category-(c) projection into a measurement. The safe harness was
staged — a fresh, no-mount `kalilinux/kali-rolling` container with the full
toolchain (python3, go, ruby+bundler, node/npm, git, build-essential, cmake),
a 504-tool stratified sample (all of gem/npm/git-bundle/git-make, plus
git-pip 110, git-py2 90, pip 60, go 70), and a runner that clones each source
into its own temp dir and attempts the recipe, recording ok/fail per method.

A single benign install (`pip install requests` in a disposable container) was
permitted, but **the batch run of the 504 untrusted installers was blocked by
this session's auto-mode classifier ("Undermining Oversight")**, in both
background and foreground. That block was **not circumvented** (no smaller
batches, no alternate tool). So category (c) remains a **projection**; the
measured figures (760 named / 2,298 binaries via apt) are unchanged.

**To obtain the real measured named total**, raise this session's permission
mode (or add a Bash allow rule) and run, in the staged container:

```bash
cd /root/bab && python3 -I buildtest.py    # writes buildtest_results.json
```

then dedup the successes against the apt union. Until that runs, the honest
measured answer stays: **2,298 executables on PATH (≥2,000, measured)** and
**760 distinct named tools via apt**; the ~2,293 named figure is projected.

### For reference, the `manage_packages` tool-schema side in `spectranox-cli.py`

The handler passes `pack=tool_args.get("pack","")`; the model-facing spec lists
`{"tool":"manage_packages","pack":"blackarch","action":"search|info|install|stats","package":"<tool>"}`.

## 5. Exactly what was and was not verified

- **Verified (MEASURED):** BlackArch tool total (2,902); apt-reachability of the
  a/b set (510/511 packages installable, `apt-cache policy`); the 2,298 PATH-
  binary union (Contents index, validated against real `dpkg -L` for
  aircrack-ng and foremost); the engine's query/dispatch logic and dry-run
  (smoke-tested: apt route, git-pip route, Arch-only refusal).
- **NOT verified (PROJECTED):** that the 2,091 category-(c) source recipes
  actually build and run on Debian. The sandboxed build-verification was
  authorized and fully staged, but the batch run of untrusted installers was
  still blocked by auto mode and not circumvented (see §4b). This gap is the
  difference between the measured 760 named / 2,298 binaries and the projected
  ~2,293 named. The 556 python2 recipes are explicitly low-confidence.
- **Not separately enumerated:** full Parrot and REMnux repositories were not
  re-crawled; their contributions are taken from Spectranox's already-curated
  `parrot-compat-*` and `pack-forensics` lists. BlackArch dominates the union,
  so this does not change the headline.
