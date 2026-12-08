# Framework dataset sources

ARTEX uses the following public MITRE and MITRE-associated datasets. Dataset
files are not redistributed as application source license text unless the
upstream project explicitly provides a license file with the data.

| Framework | Distribution | Source | License or terms |
|---|---|---|---|
| MITRE ATT&CK Enterprise, Mobile, ICS | Fetched on first use and stored in `ARTEX_MITRE_DATA_DIR` (default: the OS user cache) | [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | [MITRE ATT&CK Terms of Use](https://attack.mitre.org/resources/terms-of-use/) |
| MITRE EMB3D | Fetched on first use and cached locally | [mitre/emb3d](https://github.com/mitre/emb3d), [EMB3D Threat Model](https://emb3d.mitre.org/) | MITRE EMB3D content is subject to the [MITRE Terms of Use](https://www.mitre.org/legal/terms-of-use); the upstream repository does not include a separate data-license file |
| MITRE D3FEND ontology and mappings | Fetched on first use and cached locally | [D3FEND knowledge graph](https://d3fend.mitre.org/), [mitre/d3fend](https://github.com/mitre/d3fend) | [MIT License](https://github.com/mitre/d3fend/blob/main/LICENSE) |
| MITRE ATLAS | Vendored as `atlas/data/stix-atlas.json` | [mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data), [ATLAS website](https://atlas.mitre.org/) | Apache License 2.0; `LICENSE` is distributed with the upstream data bundle |
| MITRE FiGHT | Fetched on first use and cached locally | [mitre/FiGHT](https://github.com/mitre/FiGHT), [FiGHT website](https://fight.mitre.org/) | Apache License 2.0; bundled upstream [LICENSE.txt](https://github.com/mitre/FiGHT/blob/main/LICENSE.txt) |
| MITRE Engage | Vendored JSON under `engage/data/json/` | [mitre/engage](https://github.com/mitre/engage), [Engage website](https://engage.mitre.org/) | Apache License 2.0; upstream [LICENSE.md](https://github.com/mitre/engage/blob/main/LICENSE.md) |
| MITRE CAPEC | Vendored as `capec/data/capec.json` | [CAPEC website](https://capec.mitre.org/) | MITRE CAPEC content is subject to the [MITRE Terms of Use](https://www.mitre.org/legal/terms-of-use) |

## Rationale

Large or frequently updated catalogs are fetched at runtime instead of copied
into the Git tree. ARTEX validates or loads them once and atomically caches the
download under `ARTEX_MITRE_DATA_DIR`. Set `ARTEX_MITRE_OFFLINE=1` to prevent
network access; in offline mode, tests and catalog loading continue only when
all required files are already in the cache.

The ATLAS (about 1.6 MB), CAPEC (about 2 MB), and Engage JSON files are
vendored to preserve known-good, deterministic catalogs for builds and offline
startup. These are source snapshots; upgrading a snapshot requires reviewing
the upstream license and recording the source version or SHA-256 in the catalog
metadata.

D3FEND has a compact, vendored fallback CSV at `d3fend/data/d3fend.csv`
(definitions and identifiers). It is a 38 KB fallback for catalog labels and
offline behavior; the primary D3FEND ontology and cross-mappings are fetched
and cached from `d3fend.mitre.org`, rather than committing the large JSON
ontology to Git.

Before redistribution or a new vendor snapshot, re-check the upstream terms:
MITRE frameworks may carry attribution or trademark requirements in addition
to a repository license.
