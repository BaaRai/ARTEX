# MITRE CAPEC in ARTEX

MITRE CAPEC is a public catalog of adversary attack patterns, categories and hierarchical views.
ARTEX embeds the official CAPEC List so the catalog can be browsed and used offline.

## Provenance

- Framework homepage: https://capec.mitre.org/
- Archive: https://capec.mitre.org/data/archive.html
- Official XML: https://capec.mitre.org/data/xml/capec_latest.xml
- Version: `3.9`
- XML date: `2023-01-24`
- Source SHA-256: `70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d`
- Embedded file: `capec/data/capec.json`

ARTEX converts the official XML to a local JSON catalog instead of embedding the MITRE CTI STIX
bundle. The STIX bundle contains attack patterns and mitigations but omits CAPEC categories and
views; the XML preserves the complete hierarchy and taxonomy references.

Catalog statistics exposed by `GET /api/capec/catalog`:

- `615` attack patterns, of which `559` are active excluding Deprecated.
- `78` categories and `13` hierarchical views.
- `440` unique external references.
- Statuses: Draft `402`, Stable `154`, Deprecated `56`, Usable `2`, Obsolete `1`.
- Abstractions: Detailed `341`, Standard `197`, Meta `77`.
- Relationship kinds: ChildOf `533`, CanPrecede `162`, PeerOf `19`, CanFollow `10`, CanAlsoBe `3`.

Views include Mechanisms of Attack, Domains of Attack, Meta/Standard/Detailed Abstractions, WASC
Threat Classification, Deprecated Entries, Mobile Device Patterns, ATT&CK Related Patterns, OWASP
Related Patterns, Supply Chain Risks and Industrial Control System Patterns.

## Catalog features

The `capec` Go package loads embedded JSON at startup and exposes:

- patterns, categories and views with IDs, descriptions, statuses, abstraction levels, official
  URLs, mitigations, prerequisites, examples, CWE weaknesses and taxonomy entries.
- relationships between CAPEC objects, including hierarchy and attack-chain links.
- text, kind, status, abstraction, CWE, ATT&CK ID and CAPEC ID search.
- category and view browsing with member lists.
- capability descriptors derived from catalogued patterns.
- coverage reports from locally stored evidence mappings.

## Agent host tools

ARTEX registers 11 tools for worker, main agent and planner roles:

- `mitre_capec_catalog`, `mitre_capec_search`, `mitre_capec_object`
- `mitre_capec_patterns`, `mitre_capec_categories`, `mitre_capec_views`, `mitre_capec_related`
- `mitre_capec_coverage`, `mitre_capec_capabilities`
- `mitre_capec_map`, `mitre_capec_unmap`

Read-only tools cover browsing and reporting. Mapping writes require `confirm=true`.

## REST endpoints

Authenticated endpoints under `/api/capec`:

- `GET /catalog`, `GET /search`, `GET /objects/{id}`
- `GET /patterns`, `GET /categories`, `GET /views`, `GET /related`
- `GET /capabilities`
- `GET /mappings`, `POST /mappings`, `DELETE /mappings/{id}`
- `GET /coverage`

All endpoints require the normal ARTEX bearer session. Mapping writes require `confirm=true`;
unknown pattern IDs are rejected before persistence.

## Persistence

Schema changes are available in `db/migrations/0035_capec.sql` and `db/schema.sql`:

- `capec_mappings(task_id, entity_type, entity_id, pattern_id, pattern_name, weaknesses, taxonomy,
  source, confidence, evidence, status)` with a unique task/entity/pattern/source key.
- Indexes for task, entity and pattern lookups.

`db/capec.go` implements mapping CRUD. Task scoping is enforced on reads, updates and deletes.

## Task UI

The task detail page includes a `MITRE CAPEC` tab with:

- embedded catalog stats, search and object details.
- CWE, ATT&CK ID and CAPEC ID filters.
- category and view members through object details.
- capability registry with guardrail descriptions.
- evidence-to-pattern mapping and saved mappings.
- local coverage report by pattern.

Translations are included in `tr.json` and `zh-CN.json`.

## Guardrails

- All capability descriptors are catalogued-only and explicitly marked evidence mapping only.
- No automated adversarial execution is enabled.
- Mappings are defensive evidence, not turnkey offensive modules.
- Every mapping write requires explicit confirmation.
- Data remains embedded locally unless an operator deliberately downloads upstream material again.
