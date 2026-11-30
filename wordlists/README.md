# ARTEX bundled ffuf wordlists

Small, curated, offline-first wordlists so `ffuf` works out of the box in every
deployment (Docker image, release zip, local checkout) without downloading
SecLists at runtime.

| File | Use | Image path | Checkout path |
|---|---|---|---|
| `common.txt` | web content discovery (`/FUZZ`) | `/opt/wordlists/common.txt` | `./wordlists/common.txt` |
| `api.txt` | API path segments (`/api/FUZZ`) | `/opt/wordlists/api.txt` | `./wordlists/api.txt` |
| `subdomains.txt` | vhost fuzz (`Host: FUZZ.target`) | `/opt/wordlists/subdomains.txt` | `./wordlists/subdomains.txt` |
| `params.txt` | parameter names (`?FUZZ=test`) | `/opt/wordlists/params.txt` | `./wordlists/params.txt` |

`WORDLISTS_DIR` / `FFUF_WORDLISTS_DIR` point at `/opt/wordlists` in the image.
When running locally (no Docker), the same files are at `./wordlists/`.

## Quick recipes

```bash
# 1. content discovery (fast default: first 200 lines for a deadline-safe pass)
head -n 200 /opt/wordlists/common.txt > /tmp/common-fast.txt
ffuf -u https://target/FUZZ -w /tmp/common-fast.txt \
  -mc 200,301,302,307,308,401,403 -fc 404 \
  -rate 50 -t 20 -of json -o ffuf.json

# 2. full curated run
ffuf -u https://target/FUZZ -w /opt/wordlists/common.txt \
  -mc 200,301,302,307,308,401,403 \
  -rate 50 -t 20 -of json -o ffuf.json

# 3. API surface
ffuf -u https://target/api/FUZZ -w /opt/wordlists/api.txt \
  -mc 200,201,301,302,401,403 -e .json \
  -rate 50 -t 20 -of json -o ffuf-api.json

# 4. vhost / subdomain
ffuf -u http://target -H "Host: FUZZ.target" -w /opt/wordlists/subdomains.txt \
  -mc 200,301,302 -rate 50 -t 20 -of json -o ffuf-vhost.json

# 5. parameter discovery
ffuf -u "https://target/page?FUZZ=test" -w /opt/wordlists/params.txt \
  -mc 200 -rate 50 -t 20 -of json -o ffuf-param.json
```

Always ingest with `ingest_scan_output` (`ffuf-json`) instead of pasting raw
output, and respect the task's noise profile (`-rate`/`-t` flags from the prompt).

## Community tiers on demand (`fetch-seclists.sh`)

The bundled files are intentionally small. For a bigger engagement, pull the
community sets — SecLists, Assetnote, Jhaddix gists, OneListForAll, n0kovo,
chrislockard/api_wordlist — merged per bucket with an order-preserving
**unique check**:

```bash
./wordlists/fetch-seclists.sh --list    # inventory with sizes, no download
./wordlists/fetch-seclists.sh --check   # HEAD-check every URL, no download
./wordlists/fetch-seclists.sh --small   # fast tier, default (<1 MB)
./wordlists/fetch-seclists.sh --medium  # standard engagement tier (~30 MB)
./wordlists/fetch-seclists.sh --full    # deep tier (GBs: best-dns, 2m-subs, OLFA short, dir-list-big)
```

| Tier | Content | API | DNS | Params |
|---|---|---|---|---|
| `--small` | seclists common + raft-small-dirs | seclists api-endpoints + api-seen-in-wild + mazen160 + apilist (objects/actions/paths/seen-in-wild) | seclists top-5k | burp-parameter-names |
| `--medium` | + raft-large-dirs/files, OLFA micro, Jhaddix content_discovery | + assetnote apiroutes (latest) | + top-20k, n0kovo-small, Jhaddix all | + assetnote parameters (latest) |
| `--full` | + dir-list-2.3-medium/big, OLFA short | — | + n0kovo medium/large/huge, best-dns 10M, 2m-subs, assetnote subdomains (latest) | — |

Outputs (scratch space, git-ignored — reproducible, never committed):

- `wordlists/.cache/<tier>/<bucket>/*.txt` — raw downloads
- `wordlists/upstream/<bucket>.txt` — merged ffuf-ready sets (`content/api/dns/params.txt`)
- `wordlists/upstream/MANIFEST.txt` — date, per-bucket in/unique/dupes-removed counts

```bash
ffuf -u https://target/FUZZ -w wordlists/upstream/content.txt -mc 200,301,302,401,403 -of json -o ffuf.json
```

### Unique + case policy (why merges stay correct for ffuf)

- **Unique, exact match, case-sensitive**: `Admin`, `ADMIN` and `admin`
  are three different entries and all are kept — targets are
  case-sensitive (`/Admin` can be a different resource than `/admin`),
  so the merge **never lowercases, never case-folds, any bucket**.
- **First occurrence wins, order preserved**: frequency-ordered sources
  (raft, assetnote, n0kovo) keep their ranking, so hits come early;
  later sources only fill the gaps (their dupes are reported, not added).
- Normalization is limited to CRLF stripping, whitespace trimming, empty
  line and `#`-comment removal. Every run prints per-bucket
  `in / unique / dupes-removed (%)` plus a MANIFEST for audit.
