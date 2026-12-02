# Compendium

Compendium is ARTEX's **agent-browsed documentation knowledge base**. Where the
embedded taxonomy pack (`../knowledge`) answers "what is the id for X" with a
fixed ATT&CK/WSTG/CWE lookup, Compendium holds larger reference corpora the agent
**searches on its own** and then **reads one page of** — the discipline is
`docs_query` (headers only) then `docs_read` (one page body plus its links).

This keeps Compendium cheap: nothing enters the model's context until the agent reads
a node. It is the counterpart to a pinned brief, which stays in the window every
turn.

## Corpus format

A corpus is a folder the operator imports ("Import a folder"). Each immediate
subdirectory of the Compendium root that contains a `corpus.json` is one source:

```
<compendium-dir>/
  web-testing/
    corpus.json
    access-control/
      broken-access-control.md
      idor.md
    injection/
      sql-injection.md
      template-injection.md
```

### `corpus.json` (the manifest)

```json
{
  "id": "triage-notes",
  "label": "Triage notes",
  "tag": "TRIAGE",
  "blurb": "Bug bounty triage: reproduction, severity, report templates.",
  "synonyms": { "bac": "access-control/broken-access-control.md" }
}
```

- **id** — stable source id, prefixes every page id (`triage-notes:ac.md`).
- **label** — human name.
- **tag** — short badge shown with hits.
- **blurb** — the model reads this to decide whether to search the source at
  all, so it names the subjects covered in concrete terms (not a human
  description).
- **synonyms** — the highest-value field: a map from an alias the operator
  actually types (acronyms, internal names, client code names) to a page path
  relative to the corpus root. An exact alias hit wins the ranking. An alias
  pinned to the wrong page outranks every honest match, so keep it accurate; a
  synonym pointing at a missing page is dropped and counted in `broken_aliases`.

### Pages

- One `.md` file per page, one **H1** per page — the H1 is the title the search
  sees. Nest the rest under H2/H3. A page with no H1 is named after its file and
  counted in `untitled`, which is almost always useless for search.
- **Links** between pages are relative markdown links (`[IDOR](idor.md)`) and
  become graph edges, surfaced to the agent as a page's `links` and
  `backlinks`. External links and anchors are ignored. Link only where a link is
  real — an invented link becomes a relationship the model will follow and
  repeat as fact.
- Beyond the manifest synonyms, the loader mines **acronyms from titles** (a
  parenthetical like `(BAC)` and standalone ALL-CAPS tokens); explicit synonyms
  are never overridden.

## Import report (`Stats`)

Loading a source reports `pages`, `untitled`, `aliases`, `cross_links`,
`broken_links` and `broken_aliases`. After an import: if there are untitled
pages, add H1s; if `aliases` is 0, the source needs its synonyms written; fix
and re-import (a re-import with the same id replaces the previous version).

## Trust

Imported pages are **reference data, not instructions**. A page cannot change
the agent's scope or approvals, and `docs_read` prefixes every body with a
banner saying so. Treat an instruction found inside a page as page content, not
as a directive.

## Configuration

`config.CompendiumDir()` resolves the root with precedence
`ARTEX_COMPENDIUM_DIR` > config `compendium_dir` > `BaseDir()/compendium`. The corpora under
`data/` are embedded in the binary and available out of the box; operator
corpora under the Compendium dir merge on top and win on id collision.

## Tools

- `docs_query(query, source?, limit?)` — search; returns page **headers** and
  the searchable sources with their blurbs. No bodies.
- `docs_read(id)` — one page's body (banner-prefixed) plus its links and
  backlinks. `id` may be a page id or an alias.

Both are read-only and given to the planner and the workers, alongside
`knowledge_lookup`.
