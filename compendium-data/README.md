# compendium-data

Runtime home for **operator-imported** Compendium corpora. It is bind-mounted
into the container at `/app/compendium` (see `docker-compose.yml`), which is the
default `ARTEX_COMPENDIUM_DIR`, so imported corpora survive container rebuilds
and can be inspected or backed up on the host.

- Each subdirectory with a `corpus.json` is one corpus (see `compendium/README.md`
  for the format). These are **customer-tier** by origin.
- The **base** corpora shipped with ARTEX are embedded in the binary
  (`compendium/data/`), not here.
- Corpora an agent builds with `compendium_build`, and corpora imported through
  the UI / `POST /api/compendium/import`, land here too.

The contents are git-ignored (runtime data); only this README is tracked.
