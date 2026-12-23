# ARTEX Knowledge Intelligence

ARTEX's knowledge base is part of its Go/PostgreSQL application. The knowledge worker syncs the enabled Framework corpus sources sequentially at startup and refreshes them daily. The Knowledge page also has a **Sync all sources** action that enables and queues every registered source. Large archives run one at a time so they do not compete with each other for memory, disk bandwidth or database connections.

## Storage and retrieval

The versioned knowledge tables hold canonical documents, bounded text chunks, normalized entities, entity links, structured enrichments and inert artifact provenance. A source sync writes a generation and only promotes it when complete. ARTEX does not execute stored exploit code, Nuclei templates, or PoCs.

Search combines exact IDs and PostgreSQL full-text ranking with optional reciprocal-rank fusion (RRF):

- Hilbert profile keys use 16-bit axes for CWE ID, CVSS attack vector, privilege requirement and ARTEX service class (unknown, web, remote admin, database, mail, file transfer, directory, RPC, message queue, DevOps, VPN, DNS, monitoring, industrial, other, reserved). A B-tree window is a candidate generator; every result remains a reference and requires evidence before it can become a finding.
- 8D Poincare coordinates represent known CWE parent paths. Hyperbolic distance ranks taxonomy neighbors when a CWE ID is supplied.
- Optional 384-dimensional local embeddings are stored as pgvector `halfvec` and queried with cosine distance. They are an accelerator, not a requirement. Without a configured endpoint, exact-ID, full-text, Hilbert and available taxonomy search still work.

Ollama or another OpenAI-compatible embeddings endpoint can be configured with `ARTEX_KNOWLEDGE_EMBEDDING_URL`, `ARTEX_KNOWLEDGE_EMBEDDING_MODEL`, and optional `ARTEX_KNOWLEDGE_EMBEDDING_API_KEY`. The model must emit 384 dimensions; Ollama's `all-minilm` is one fitting option. For a Compose deployment, use `http://host.docker.internal:11434/v1` when Ollama runs on the host. Imports backfill embeddings in bounded batches when configured; the no-embedding path remains fully searchable. Query embedding failure falls back to the other retrieval channels.

The Compose PostgreSQL image includes pgvector. A separate PostgreSQL installation without the extension still supports the no-model search paths; vector columns and indexes are created only when pgvector is available.

## Sources and ingestion

ARTEX registers the Framework corpus sources: OSV, CWE, CVE List V5, Nuclei templates, ExploitDB, Phrack, OWASP Cheat Sheets, WSTG, ASVS, Top 10, MASTG, CISA advisories, Intel SDM, SSLBL, Feodo C2 and ESET malware IOCs. Embedded ATT&CK/WSTG/CWE and live KEV/EPSS feeds remain available as well. Fresh installations enable and sync these sources automatically. Existing installations can use **Sync all sources** to enable and import the full catalog. The first pass can download multiple gigabytes and may take a while; progress and errors are shown per source.

Build the importer:

```powershell
go build -o artex-ingest.exe ./cmd/artex-ingest
```

Import a staged source directory or supported archive:

```powershell
./artex-ingest.exe -source cvelist -path C:/data/cvelistV5/cves
./artex-ingest.exe -source cwe-latest -path C:/data/cwec_latest.xml.zip
./artex-ingest.exe -source exploitdb -path C:/data/exploitdb-main.tar.gz
./artex-ingest.exe -source cvelist -fetch
./artex-ingest.exe -source intel-sdm -fetch
./artex-ingest.exe -source cisa-advisories -fetch
```

For a Compose database, the importer must run on the Compose network because PostgreSQL does not publish its port to the host. For a source already reachable over HTTPS, run the importer in the ARTEX container:

```sh
docker compose exec artex /app/artex-ingest -source cvelist -fetch
```

For staged files, copy the source into the container first, then pass that path:

```sh
docker compose cp ./cvelistV5 artex:/tmp/cvelistV5
docker compose exec artex /app/artex-ingest -source cvelist -path /tmp/cvelistV5
```

For a host-installed importer, set `ARTEX_PG_HOST`, `ARTEX_PG_PORT`, `ARTEX_PG_USER`, `ARTEX_PG_PASSWORD`, `ARTEX_PG_DBNAME`, and `ARTEX_PG_SSLMODE` to the PostgreSQL connection values before running it. A Compose deployment requires a deliberate host port mapping to use the host-installed command; otherwise use `docker compose exec` above.

`-fetch` downloads only the registered HTTPS URL, follows only source-specific HTTPS redirects, and enforces the catalog byte limit. The Knowledge page worker stages one downloaded corpus at a time and removes temporary data afterward. The server streams OSV JSON records from its multi-million-entry ZIP and enforces per-record and total expanded-data limits without expanding the archive onto disk. Phrack's index is followed to fetch each issue archive. CISA sync imports the RSS items and follows up to 40 advisory pages at one request per second; staged RSS imports only index the feed records.

Supported inputs include CVE JSON 5, OSV JSON, CWE XML, ExploitDB CSV and inert artifact references, Nuclei YAML, OWASP-style Markdown, Phrack text, generic text/HTML, IOC CSV, ESET MISP/IOC files, CISA RSS/HTML and Intel SDM PDF. PDF text extraction uses Poppler's `pdftotext`; the Docker image includes `poppler-utils`, and host installs need Poppler on PATH. OSV sync no longer requires the external `unzip` command. Source files are stored as provenance-bearing documents, and exploit/template artifacts are not executed.

## Agent and UI integration

`knowledge_search` is read-only and available to planners and workers. A caller can provide a CWE/CVSS/service profile for curve-neighbor search. Results carry source URLs and are explicitly research context, not proof that a discovered target is vulnerable. The Knowledge page shows source status, search results and an interactive bounded entity graph. Knowledge nodes are not written into ARTEX's per-task graph or findings.

Passive recon creates low-confidence, source-backed CVE suggestions when a recognized service/product version exactly matches an affected version indexed from CVE List or OSV records. Suggestions are attached to the asset as `extra.knowledge_suggestions` and are also available through `knowledge_search` with an `asset_id`. They remain unverified and never create findings; confirmation and dismissal controls are not exposed yet.

## Current limits

The first full corpus sync needs sufficient disk space for the selected sources, including the expanded OSV archive. Source refresh uses a new generation and only promotes it after a complete import. The importer records exploit and template provenance; it does not automatically adapt or execute those artifacts. Vector retrieval is optional and requires an OpenAI-compatible 384-dimensional local embedding endpoint; the non-vector retrieval paths work without one.
