#!/usr/bin/env bash
# Fetch + merge community wordlists into deduped, ffuf-ready sets.
#
# Upstreams (see --list for the full inventory with sizes):
#   SecLists / Assetnote / Jhaddix gists / OneListForAll / n0kovo / chrislockard api_wordlist
#
# Usage:
#   ./wordlists/fetch-seclists.sh --list     # inventory table, no download
#   ./wordlists/fetch-seclists.sh --check    # HEAD-check every URL, no download
#   ./wordlists/fetch-seclists.sh --small    # fast tier (default, <1 MB)
#   ./wordlists/fetch-seclists.sh --medium   # standard engagement tier (~30 MB)
#   ./wordlists/fetch-seclists.sh --full     # deep tier (GBs: best-dns, 2m-subs, OLFA short, dir-list-big)
#
# Outputs (scratch space, git-ignored — reproducible, never committed):
#   wordlists/.cache/<tier>/<bucket>/*.txt   # raw downloads
#   wordlists/upstream/<bucket>.txt          # merged UNIQUE list per bucket (order-preserving)
#   wordlists/upstream/MANIFEST.txt          # date, sources, in/unique/dupes-removed counts
#
# Dedupe rule (the "unique check"):
#   - exact-match unique, CASE-SENSITIVE: 'Admin', 'ADMIN' and 'admin' are
#     three different entries and all are kept, because ffuf targets are
#     case-sensitive (/Admin can be a different resource than /admin).
#     Never lowercased, never case-folded — any bucket, including dns.
#   - FIRST occurrence wins and input order is preserved, so frequency-ordered
#     sources (raft, assetnote, n0kovo) keep their ranking (hits come early);
#   - CRLF stripped, surrounding whitespace trimmed, empty lines dropped,
#     '#'-comment lines dropped.
set -euo pipefail
cd "$(dirname "$0")"

CACHE="./.cache"
OUT="./upstream"
UA="ARTEX-fetch-wordlists/1.0"

SECLISTS_RAW="https://raw.githubusercontent.com/danielmiessler/SecLists/master"
OLFA_RAW="https://raw.githubusercontent.com/six2dez/OneListForAll/main"
N0KOVO_RAW="https://raw.githubusercontent.com/n0kovo/n0kovo_subdomains/main"
APILIST_RAW="https://raw.githubusercontent.com/chrislockard/api_wordlist/master"
ASSETNOTE_AUTO="https://wordlists-cdn.assetnote.io/data/automated"
ASSETNOTE_MANUAL="https://wordlists-cdn.assetnote.io/data/manual"
JHADDIX_DNS="https://gist.githubusercontent.com/jhaddix/86a06c5dc309d08580a018c66354a056/raw/all.txt"
JHADDIX_CONTENT="https://gist.githubusercontent.com/jhaddix/b80ea67d85c13206125806f0828f4d10/raw/content_discovery_all.txt"

usage() { sed -n '2,20p' "$0" | sed 's/^# \?//'; }

# --- inventory (numbers from the community survey, Nov 2026) -----------------
inventory() {
  cat <<'EOF'
COMMUNITY WORDLIST INVENTORY (counts as surveyed; upstreams move, run --check to verify)
=== content discovery (dirs/files) ===
SecLists Discovery/Web-Content            ★75k   ~121+ files + CMS/tech subdirs
  common.txt                                4.7k   fast first pass
  raft-small/medium/large-directories      20k/30k/62k   frequency-ordered (hits come early)
  raft-small/medium/large-files           11k/17k/37k   pair with -e .bak,.old,.json
  directory-list-2.3-small/medium/big (exact: DirBuster-2007_directory-list-2.3-*.txt)
                                     87k/220k/1.27M classic DirBuster depth
  + graphql.txt, spring-boot.txt, well-known/*, mcp-server.txt, tech files (apache/nginx/IIS/CMS)
Assetnote automated (CDN, regenerated monthly)   dirs_1m ~690k (~20 MB) real-world paths
Jhaddix content_discovery_all.txt          ★647   mega content list (noisy: single juicy host only)
OneListForAll                              418 dicts ~930 MB (6 files >100 MB excluded from git)
  onelistforallmicro.txt                   curated micro (hand-maintained)
  onelistforallshort.txt                   ~38 MB merged deduped short
  onelistforall_big.txt                    everything combined
dirb common/big/small                      4.6k/20k/959      dirsearch dicc 9k      wfuzz megabeast 45k
fuzzdb discovery/                          ★9k    platform-sorted fault-injection + discovery
=== api ===
SecLists api/api-endpoints.txt + api-seen-in-wild.txt    short high-signal REST fragments
chrislockard/api_wordlist                  ★945   objects 21 KB, api_seen_in_wild 160 KB, actions, common_paths
Assetnote httparchive_apiroutes            ~290k (~6 MB) mined from HTTP Archive
=== dns / subdomains ===
SecLists subdomains-top1million            5k / 20k / 110k cuts
n0kovo_subdomains                          tiny 666 KB / small 2.7 MB / medium 7.3 MB / large 16.7 MB / huge 51.5 MB
Jhaddix all.txt                            ★447   every-DNS-tool mega list (lewd entries inside, warned by author)
Assetnote best-dns-wordlist                ~10M (139 MB) flagship frequency-ordered DNS bruteforce
Assetnote 2m-subdomains                    2.1M (28 MB)   httparchive_subdomains ~2.4M (~47 MB)
=== params ===
SecLists burp-parameter-names.txt          ~6k classic Arjun/x8/ffuf ?FUZZ= list
Assetnote httparchive_parameters_top_1m    ~300k (~4.6 MB) real traffic params
EOF
}

# --- helpers -----------------------------------------------------------------
warn() { printf '[!] %s\n' "$*" >&2; }
info() { printf '[*] %s\n' "$*"; }

# dl <url> <dest>: fetch one file, warn (don't die) on failure.
dl() {
  mkdir -p "$(dirname "$2")"
  if curl -fsSL -A "$UA" --retry 3 --max-time 300 -o "$2" "$1"; then
    printf '  [+] %s (%s lines)\n' "$2" "$(grep -c '' "$2" || true)"
    return 0
  fi
  warn "download failed: $1"
  rm -f "$2"
  return 1
}

# latest_assetnote <prefix>: newest dated file on the Assetnote CDN index.
latest_assetnote() {
  curl -fsSL -A "$UA" --max-time 60 "$ASSETNOTE_AUTO/" \
    | grep -o "${1}_[0-9_]*\\.txt" | sort -u | tail -1
}

# dedupe: case-sensitive order-preserving unique filter (see header).
dedupe() {
  awk '{
    line=$0; sub(/\r$/,"",line);
    gsub(/^[ \t]+|[ \t]+$/,"",line);
    if (line=="" || line~/^#/) next;
    if (!seen[line]++) print line
  }'
}

# merge_bucket <bucket> <part...>: concat parts in order, unique -> OUT.
merge_bucket() {
  local bucket="$1"; shift
  local parts=("$@") tmp="$OUT/.${bucket}.tmp" out="$OUT/${bucket}.txt"
  local before=0 f n
  : > "$tmp.raw"
  for f in "${parts[@]}"; do
    [ -f "$f" ] || { warn "missing part (skipped): $f"; continue; }
    n="$(grep -c '' "$f" || true)"; before=$((before + n))
    cat "$f" >> "$tmp.raw"
  done
  if [ ! -s "$tmp.raw" ]; then warn "bucket $bucket: no inputs, skipped"; rm -f "$tmp.raw"; return 1; fi
  dedupe < "$tmp.raw" > "$tmp"
  mv "$tmp" "$out"; rm -f "$tmp.raw"
  local after dupes pct
  after="$(grep -c '' "$out" || true)"; dupes=$((before - after))
  pct=0; [ "$before" -gt 0 ] && pct=$((dupes * 100 / before))
  printf '%-8s in=%-9s unique=%-9s dupes-removed=%-9s (%s%%)\n' "$bucket" "$before" "$after" "$dupes" "$pct"
  printf '%s in=%s unique=%s dupes=%s\n' "$bucket" "$before" "$after" "$dupes" >> "$OUT/MANIFEST.txt"
}

# --- tier definitions: "bucket|name|url" (order = merge priority) -------------
tier_small() {
  echo "content|seclists-common|$SECLISTS_RAW/Discovery/Web-Content/common.txt"
  echo "content|seclists-raft-small-dirs|$SECLISTS_RAW/Discovery/Web-Content/raft-small-directories.txt"
  echo "api|seclists-api-endpoints|$SECLISTS_RAW/Discovery/Web-Content/api/api-endpoints.txt"
  echo "api|seclists-api-seen-in-wild|$SECLISTS_RAW/Discovery/Web-Content/api/api-seen-in-wild.txt"
  echo "api|seclists-mazen160-api|$SECLISTS_RAW/Discovery/Web-Content/common-api-endpoints-mazen160.txt"
  echo "api|apilist-seen-in-wild|$APILIST_RAW/api_seen_in_wild.txt"
  echo "api|apilist-objects|$APILIST_RAW/objects.txt"
  echo "api|apilist-actions|$APILIST_RAW/actions.txt"
  echo "api|apilist-common-paths|$APILIST_RAW/common_paths.txt"
  echo "dns|seclists-subdomains-5k|$SECLISTS_RAW/Discovery/DNS/subdomains-top1million-5000.txt"
  echo "params|seclists-burp-params|$SECLISTS_RAW/Discovery/Web-Content/burp-parameter-names.txt"
}

tier_medium_extra() {
  echo "content|seclists-raft-large-dirs|$SECLISTS_RAW/Discovery/Web-Content/raft-large-directories.txt"
  echo "content|seclists-raft-large-files|$SECLISTS_RAW/Discovery/Web-Content/raft-large-files.txt"
  echo "content|olfa-micro|$OLFA_RAW/onelistforallmicro.txt"
  echo "content|jhaddix-content-discovery|$JHADDIX_CONTENT"
  echo "api|ASSETNOTE_APIROUTES|LATEST:httparchive_apiroutes"
  echo "dns|seclists-subdomains-20k|$SECLISTS_RAW/Discovery/DNS/subdomains-top1million-20000.txt"
  echo "dns|n0kovo-small|$N0KOVO_RAW/n0kovo_subdomains_small.txt"
  echo "dns|jhaddix-all|$JHADDIX_DNS"
  echo "params|ASSETNOTE_PARAMS|LATEST:httparchive_parameters_top_1m"
}

tier_full_extra() {
  echo "content|seclists-dirlist-medium|$SECLISTS_RAW/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt"
  echo "content|seclists-dirlist-big|$SECLISTS_RAW/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-big.txt"
  echo "content|olfa-short|$OLFA_RAW/onelistforallshort.txt"
  echo "dns|n0kovo-medium|$N0KOVO_RAW/n0kovo_subdomains_medium.txt"
  echo "dns|n0kovo-large|$N0KOVO_RAW/n0kovo_subdomains_large.txt"
  echo "dns|n0kovo-huge|$N0KOVO_RAW/n0kovo_subdomains_huge.txt"
  echo "dns|assetnote-best-dns|$ASSETNOTE_MANUAL/best-dns-wordlist.txt"
  echo "dns|assetnote-2m-subdomains|$ASSETNOTE_MANUAL/2m-subdomains.txt"
  echo "dns|ASSETNOTE_SUBDOMAINS|LATEST:httparchive_subdomains"
}

# --- commands ------------------------------------------------------------------
run_tier() { # <tier>
  local tier="$1"
  local spec="$CACHE/$tier.spec" bucket name url f
  mkdir -p "$CACHE/$tier" "$OUT"
  : > "$spec"
  tier_small >> "$spec"
  [ "$tier" = "small" ] || tier_medium_extra >> "$spec"
  [ "$tier" = "full" ] && tier_full_extra >> "$spec"
  info "tier=$tier, downloading $(grep -c '' "$spec") sources -> $CACHE/$tier"
  : > "$OUT/MANIFEST.txt"
  {
    echo "tier: $tier"
    echo "date: $(date -u +%FT%TZ)"
    echo "note: case-sensitive order-preserving unique merge (Admin/ADMIN/admin kept distinct)"
  } >> "$OUT/MANIFEST.txt"
  while IFS='|' read -r bucket name url; do
    [ -n "$bucket" ] || continue
    if [[ "$url" == LATEST:* ]]; then
      f="$(latest_assetnote "${url#LATEST:}" || true)"
      [ -n "$f" ] || { warn "assetnote index lookup failed for ${url#LATEST:}"; continue; }
      url="$ASSETNOTE_AUTO/$f"
      info "  assetnote latest: $f"
    fi
    # NOTE: saved under the spec name ($name.txt), so the merge below follows
    # tier priority order and the resolved dated URL is recorded in MANIFEST.
    dl "$url" "$CACHE/$tier/$bucket/$name.txt" || true
    [[ "$url" == "$ASSETNOTE_AUTO/"* ]] && echo "source $bucket/$name -> $url" >> "$OUT/MANIFEST.txt"
  done < "$spec"
  info "merging with unique check -> $OUT"
  for bucket in content api dns params; do
    parts=()
    while IFS='|' read -r b n _; do
      [ "$b" = "$bucket" ] || continue
      f="$CACHE/$tier/$bucket/$n.txt"
      [ -f "$f" ] && parts+=("$f")
    done < "$spec"
    [ "${#parts[@]}" -gt 0 ] || { warn "bucket $bucket: nothing downloaded"; continue; }
    merge_bucket "$bucket" "${parts[@]}" || true
  done
  info "done. ffuf-ready unique sets:"
  for bucket in content api dns params; do
    [ -f "$OUT/${bucket}.txt" ] && wc -l "$OUT/${bucket}.txt"
  done
  echo "Examples:"
  echo "  ffuf -u https://target/FUZZ -w $OUT/content.txt -mc 200,301,302,307,308,401,403 -of json -o ffuf.json"
  echo "  ffuf -u https://target/api/FUZZ -w $OUT/api.txt -mc 200,201,401,403 -of json -o ffuf-api.json"
}

run_check() {
  local fail=0 spec bucket name url f code
  spec="$(mktemp)"; tier_small > "$spec"; tier_medium_extra >> "$spec"; tier_full_extra >> "$spec"
  while IFS='|' read -r bucket name url; do
    [ -n "$bucket" ] || continue
    if [[ "$url" == LATEST:* ]]; then
      f="$(latest_assetnote "${url#LATEST:}" || true)"
      if [ -n "$f" ]; then code="LATEST-OK($f)"; else code="LATEST-FAIL"; fail=$((fail+1)); fi
    else
      code="$(curl -s -o /dev/null -w '%{http_code}' -A "$UA" -I --max-time 20 "$url" || echo ERR)"
      [ "$code" = "200" ] || fail=$((fail+1))
    fi
    printf '[%s] %-7s %-34s %s\n' "$code" "$bucket" "$name" "$url"
  done < "$spec"
  rm -f "$spec"
  [ "$fail" = 0 ] && info "all URLs reachable" || { warn "$fail URL(s) failed"; return 1; }
}

case "${1:---small}" in
  --list) inventory ;;
  --check) run_check ;;
  --small) run_tier small ;;
  --medium) run_tier medium ;;
  --full) run_tier full ;;
  -h|--help) usage ;;
  *) echo "unknown option: $1 (use --small, --medium, --full, --list, --check)" >&2; exit 2 ;;
esac
