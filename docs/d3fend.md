# MITRE D3FEND in ARTEX

MITRE D3FEND is a local, defensive knowledge graph of countermeasures, artifacts, tactics and
their relationships to offensive techniques. ARTEX embeds the official D3FEND 1.6.0 ontology
snapshot from `https://d3fend.mitre.org/resources/ontology/` so catalog browsing, mapping and
coverage work without network access.

The embedded snapshot contains the ontology (`d3fend.json`), the technique sheet (`d3fend.csv`)
and the inferred framework mappings (`d3fend-full-mappings.csv`). It indexes 5,716 objects,
9,354 relationships and 16,249 mappings across Enterprise, ICSS, PARTA, Mobile and ATLAS.

## Catalog

The catalog exposes tactics, techniques, artifacts, offensive techniques, controls, references,
procedures and object properties. It supports free-text and alias search, relationship traversal,
descendants, D3FEND tactics, and countermeasures for ATT&CK IDs such as `T1003.005`. The
**MITRE D3FEND** tab on a task browses the catalog, opens object relationships, evaluates local
evidence, saves object profiles and records confirmed mappings.

Assessments are deterministic and local. Evidence can be supplied as an ATT&CK ID, D3FEND tactic,
artifact text, free text, explicit object IDs, or a saved profile. The report ranks candidate
countermeasures with confidence and evidence strings; it does not execute defensive or offensive
actions.

## Host tools

The agent receives the same catalog through these tools:

- `mitre_d3fend_catalog`, `mitre_d3fend_search`, `mitre_d3fend_object`, `mitre_d3fend_related`, `mitre_d3fend_descendants`, `mitre_d3fend_tactics`
- `mitre_d3fend_countermeasures`, `mitre_d3fend_assess`, `mitre_d3fend_capabilities`
- `mitre_d3fend_profile_save`, `mitre_d3fend_profiles`, `mitre_d3fend_profile_delete`
- `mitre_d3fend_map`, `mitre_d3fend_unmap`, `mitre_d3fend_coverage`

Read tools are read-only. Every write tool requires `confirm=true` and is scoped to the task from
the agent run context.

## REST endpoints

All endpoints require authentication and use the task query parameter where persistence is
involved.

- `GET /api/d3fend/catalog`
- `GET /api/d3fend/search`
- `GET /api/d3fend/objects/{id}`
- `GET /api/d3fend/related`
- `GET /api/d3fend/descendants`
- `GET /api/d3fend/tactics`
- `GET /api/d3fend/countermeasures`
- `POST /api/d3fend/assess`
- `GET /api/d3fend/capabilities`
- `GET|POST /api/d3fend/profiles`, `DELETE /api/d3fend/profiles/{id}`
- `GET|POST /api/d3fend/mappings`, `DELETE /api/d3fend/mappings/{id}`
- `GET /api/d3fend/coverage`

## Persistence

Migration `0031_d3fend.sql` adds `d3fend_profiles` and `d3fend_mappings`. Profiles store ordered
D3FEND object IDs per task, asset and name. Mappings attach a D3FEND object to a finding, fact,
goal, intent, asset, task, traffic or QRT entity with source, confidence, evidence and status.
Coverage is computed from saved mappings.

## Guardrails

Mapping and assessment are evidence-planning features only. Capabilities are descriptor-only with
status `catalogued/manual` and mode `evidence-mapping`. No turnkey offensive module is enabled by
default, and all profile or mapping writes require explicit confirmation.
