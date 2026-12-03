# Skills shipped with the image: the sync step

The image carries the built-in skills twice: `/app/skills.dist` (the shipped reference set, never mounted over) and
`/app/skills` (the live directory the server loads; without a volume it is the image's own copy). The standard
`docker-compose.yml` mounts `./skills` over `/app/skills`, which hides the image's copy. Before the sync step an
upgraded image therefore never delivered new or corrected skills to an existing installation, and an empty `./skills`
meant no skills at all. The sync step copies from `skills.dist` into the live directory without destroying local work.

## What it does

It runs (a) at every server start, before skills are loaded, unless `ARTEX_SKILLS_SYNC=off`, and (b) on demand:

```
docker compose exec artex /app/artex skills sync --dry-run   # print what would change, write nothing
docker compose exec artex /app/artex skills sync            # do it
artex skills sync [--dry-run] [--skills-dir DIR] [--dist DIR]  # binary installs; defaults as the server
```

`ARTEX_SKILLS_DIST` overrides the shipped directory (default `skills.dist` next to the binary). If it does not exist
(a source checkout, a release archive) the start-up step does nothing and the command says so.

A manifest `.artex-shipped.json` in the live directory records, per skill, the content hash that an earlier run
installed and the image version. For each skill directory (one with a `SKILL.md`; the unit is the whole directory):

| situation | action | report |
|---|---|---|
| shipped, missing locally | added | `added` |
| local copy has the hash the manifest recorded (unmodified built-in), shipped version differs | replaced as a whole | `updated` |
| local copy differs from the manifest hash (you edited it) | kept; if the image has a newer version it is written to `.shipped/<skill>/` | `kept-modified` |
| in both places, no manifest entry, content differs | kept (operator-owned) | `kept-untracked` |
| in both places, no manifest entry, content identical | nothing changes on disk; recorded in the manifest, so later image versions update it | `adopted` |
| only local | untouched | `kept-local` |
| in the manifest, no longer shipped | kept | `removed-upstream` |

The hash covers relative paths, the executable bit and file content (not times, owners or directory modes). A symbolic
link or special file inside a local skill counts as a local change; one inside a shipped skill makes the sync skip that
skill and report an error (the shipped set contains none).

The log gets one content-free line per run, names only:
`[skills-sync] skills sync: added=1[x] updated=0 kept-modified=1[y] kept-untracked=0 kept-local=1[z] removed-upstream=0 adopted=0 unchanged=8`.
A run with nothing to do ends with `nothing to do`. A failure at start is logged and never stops the server.

## What it never does

- It never deletes a skill. It removes only its own work directory (`.artex-sync/`) and the previous
  version of a skill it just replaced.
- It never overwrites a skill you edited, and never writes into a live skill except by replacing a never-edited
  built-in as a whole. The `.shipped/` directory sits beside the skills, and the skill loader ignores it (a `<skill>.shipped/` directory would be loaded as a second skill, which is why the name differs from the issue's suggestion).
- It never downloads anything: it copies only from the shipped directory of the image or archive it runs in.
- It never touches the database. Built-in skill visibility is seeded by the database on start (`seedBuiltinSkillVisibility`,
  insert if absent): a new built-in gets its default agents, and an existing visibility row is never changed. Skills that
  are not in the default list stay invisible until you enable them. Known behaviour of that seed, unrelated to the sync:
  switching a default-visible skill off removes its row (`ToggleSkillVisibility`), so the seed restores it at the next start.
  Today that concerns `api-recon` only.
- It does not make anything agent-writable. Files are written 0644 (0755 where the shipped file is executable) and
  directories 0755 whatever the umask, owned by the server user (root in the image). Isolation check C5 (the skills
  directory must not be writable by the tool uid) is unaffected. Skills are instructions and scripts that agents execute,
  so keep it that way: do not `chmod` the directory to be writable by uid 30002. Skills written into a host mount are
  owned by the server user (root in the image), so editing them on the host may need `sudo`. The sync refuses to write
  through `.shipped` or `.artex-sync` if either is a link or a file.

Atomicity: each skill is built in a temporary directory inside the live directory and swapped in with one step
(`renameat2(RENAME_EXCHANGE)` on Linux; elsewhere a rename pair, which a later run repairs). The manifest is replaced by
rename. A run that is interrupted leaves every skill in its old or its new state; a manifest that lags behind is
corrected by the next run, because a live copy equal to the shipped one is simply recorded. A second run changes
nothing. A manifest that is not valid JSON stops the run before anything is written.

## Upgrade notes

- First start after upgrading to a release with the sync: no manifest exists, so every skill you already have is
  operator-owned: skills identical to the shipped ones are recorded (and follow the image from now on); all others stay
  as they are and are listed as `kept-untracked`. Skills missing from your directory are added, which includes an empty
  `./skills`. To receive a newer shipped version of a skill you have edited or that was listed as `kept-untracked`,
  compare it with the shipped one (`/app/skills.dist/<name>` in the container) and either copy it over or delete your copy
  and run `skills sync`.
- A locally modified skill with a newer shipped version: compare `./skills/.shipped/<name>/` with `./skills/<name>/`,
  merge by hand. To adopt the shipped version as is, replace your copy by it
  (`rm -r skills/<name> && mv skills/.shipped/<name> skills/<name>`) and run `skills sync`, which records it.
  Delete `.shipped/` at any time; it is rebuilt when a newer version exists.
- A built-in skill you delete is added again by the next sync (the sync cannot tell a deletion from a missing mount).
  To keep a built-in switched off, leave it in place and disable it in System, Skill.
- Rollback: an older image ignores `.artex-shipped.json`, `.artex-sync/` and `skills.dist` and loads the live directory as
  before. It does list `.shipped/` as an empty-looking skill folder in the skill list (its loader ignores it, the listing does
  not): delete `.shipped/` before rolling back. Skills that a newer image updated stay updated.
- Opt out: `ARTEX_SKILLS_SYNC=off` (the explicit command still works).
- Release archives ship `skills/` next to the binary and no `skills.dist`, so there is nothing to sync; the documented
  upgrade (overwrite `skills/` from the new archive) replaces the directory as before, including edits you made. Copy
  your own skills aside first, or unpack only the new skill directories. `install.sh` and `update.sh` leave `./skills`
  alone; the Docker route gets the sync at the next container start.
