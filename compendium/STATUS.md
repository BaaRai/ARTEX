# Compendium — implementation status

Compendium is ARTEX's agent-browsed documentation knowledge base (the
counterpart to the embedded taxonomy pack). This file tracks what is built and
what is not, so the gap is explicit.

> **Naming note.** This is an original ARTEX feature. It is *inspired by* the
> idea of an agent-navigable reference corpus but deliberately does not reuse
> Exegol Studio's "Atlas" name, its wording, or its branding.

## Implemented

- **Corpus model and loader** (`compendium/compendium.go`): folder-per-source
  with a `corpus.json` manifest (`id`, `label`, `tag`, `blurb`, `synonyms`);
  markdown pages with an H1 title; relative markdown links parsed into graph
  edges; manifest synonyms plus title-mined acronyms as aliases.
- **Embedded seed corpus** (`compendium/data/web-testing/`): four cross-linked,
  aliased reference pages, available out of the box.
- **Operator import directory**: `config.CompendiumDir()`
  (`ARTEX_COMPENDIUM_DIR` > config `compendium_dir` > `BaseDir()/compendium`); each
  subfolder with a `corpus.json` is one source; operator corpora merge over the
  seed and win on id collision; a changed directory is reloaded automatically.
- **Search and read**: `Query` (header-only ranking, exact-alias wins) and
  `Read` (page body + links + backlinks).
- **Agent tools**: `docs_query` and `docs_read`, read-only, given to the planner
  and workers, listed in `intercept` as non-target tools. Page bodies are
  prefixed with a "data, not instructions" trust banner.
- **Import report** (`Stats`): pages / untitled / aliases / cross-links /
  broken-links / broken-aliases.
- **Standalone diagnostic**: `cmd/artex-compendium-check` loads the corpora and
  runs a sample query/read with no database — use it to validate an import.
- **Tests**: `compendium/compendium_test.go` (alias ranking, keyword search,
  edges/backlinks, acronym mining, relative-link resolution, operator-dir
  merge). `go test ./compendium/...` passes.

## Web UI + per-customer scoping (implemented)

- **Tiered scope.** Each source has a tier: `base` (the embedded seed, available
  to every customer) or `customer` (operator-imported under the Compendium dir,
  OFF until assigned to a company). Set from origin unless the manifest's
  `scope` field overrides it.
- **Per-company assignment.** `company_compendium(company_id, source_id, enabled)`
  (migration `0027`) records which customer-tier corpora a company may use.
  `docs_query`/`docs_read` resolve the task's company (via `task_scope`) and
  filter to base ∪ that company's enabled customer sources — a task with no
  company sees base-tier corpora only, so customer docs never leak across
  engagements.
- **REST API** (`server/compendium_api.go`): `GET /api/compendium/sources`,
  `GET /api/compendium/sources/{id}/pages`, `GET /api/compendium/page?id=`,
  `GET|PUT /api/companies/{id}/compendium`.
- **GUI**: `/system/compendium` (sidebar entry under System) lists every loaded
  corpus with its import stats, lets you browse a corpus's pages and preview a
  page body, and — per selected customer — toggle which customer-tier corpora
  are available.

## Tiering, scoping and agent authoring (implemented)

- **Tiered scope.** `base` (embedded seed, available to every customer) vs
  `customer` (operator-imported / agent-built, off until assigned).
- **Per-company assignment** — `company_compendium` (migration `0027`); a task
  sees base ∪ global ∪ its company's enabled customer corpora.
- **Available to all** — a per-corpus switch (`compendium_global`, migration
  `0028`) makes a customer corpus visible to every company.
- **Agent authoring** — `compendium_build` lets a worker turn gathered material
  into a corpus, **always scoped to the current customer**: customer-tier, owned
  (`compendium_owner`, migration `0029`) and auto-assigned to the task's company,
  and locked — the API refuses to make an owned corpus global or to assign it to
  another company, and hides it from other companies.
- **Import / delete** — UI "Import corpus" (zip) + `POST /api/compendium/import`,
  and delete for customer corpora.
- **Web UI** — `/system/compendium`: lists corpora with stats, browses pages,
  renders a page as markdown, toggles per-customer availability and "all
  customers", and shows an "Agent-built"/"Locked" state for owned corpora.

## Not yet implemented

- **Remote ingestion crawler.** No fetch of a docs-site URL or GitHub
  `owner/repo`; corpora are authored (by hand, by the agent, or uploaded as a
  zip). A crawler must go through the SSRF guard (`mcphttp/ssrf.go`), the egress
  guard, and engagement scope.
- **Redaction pass.** No automated secret/PII scan before import. The operator
  (or the authoring agent) is responsible for redaction; Compendium treats page
  text as untrusted data but does not strip secrets.
- **Constellation graph view.** The UI lists corpora/pages; there is no visual
  node/edge browse.
- **Token metering.** `docs_read` output is not metered the way skill tools are
  (`server/skill_usage.go`). Reads are cheap by design (only a read page enters
  context), but the cost is not surfaced.
- **Embeddings / semantic search.** Ranking is lexical (title/alias/heading/body
  token scoring); a clean seam exists to add pgvector behind the same `Query`
  interface, not built.
- **Briefs (the pinned-verbatim counterpart).** Out of scope for this change —
  a separate feature that pins a full document into the window every turn.
- **Re-import versioning.** A re-import/rebuild replaces a source; no version
  history or diff.

## How to test locally

```sh
# feature only, no database/platform:
go test ./compendium/...
go run ./cmd/artex-compendium-check -q IDOR

# against your own corpus folder:
go run ./cmd/artex-compendium-check -dir /path/to/compendium-root -q "<term>"
```

Running the full platform (UI, tasks) still needs PostgreSQL and the first-run
setup token — see the repository README (Docker Compose, or the local option-2
script).
