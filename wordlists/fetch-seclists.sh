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
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename "$0")"
cd "$SCRIPT_DIR"

CACHE="./.cache"
OUT="./upstream"
UA="ARTEX-fetch-wordlists/1.0"

# Pinned upstream revisions (verified 2026-12-03).
# Assetnote automated feeds resolve via LATEST:<prefix> and their resolved URL +
# SHA-256 are recorded in MANIFEST.txt.
SECLISTS_REV="081acf4308a0822a92d90fbb044f8393985f00ee"
OLFA_REV="32292ee62433c246826946824471d9b878b016c8"
N0KOVO_REV="7b922cd6d6d2cb190030cfe719269170d3143692"
APILIST_REV="5cc5064654bead48d02481c11d4a863de64e9688"

SECLISTS_RAW="https://raw.githubusercontent.com/danielmiessler/SecLists/$SECLISTS_REV"
OLFA_RAW="https://raw.githubusercontent.com/six2dez/OneListForAll/$OLFA_REV"
N0KOVO_RAW="https://raw.githubusercontent.com/n0kovo/n0kovo_subdomains/$N0KOVO_REV"
APILIST_RAW="https://raw.githubusercontent.com/chrislockard/api_wordlist/$APILIST_REV"
ASSETNOTE_AUTO="https://wordlists-cdn.assetnote.io/data/automated"
ASSETNOTE_MANUAL="https://wordlists-cdn.assetnote.io/data/manual"
JHADDIX_DNS="https://gist.githubusercontent.com/jhaddix/86a06c5dc309d08580a018c66354a056/raw/all.txt"
JHADDIX_CONTENT="https://gist.githubusercontent.com/jhaddix/b80ea67d85c13206125806f0828f4d10/raw/content_discovery_all.txt"

usage() { sed -n '2,20p' "$SCRIPT_PATH" | sed 's/^# \?//'; }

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
err()  { printf '[ERROR] %s\n' "$*" >&2; }
info() { printf '[*] %s\n' "$*"; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    err "no sha256sum or shasum available to verify checksums"
    return 1
  fi
}

# dl <url> <dest> [expected_sha256]: fetch one file and verify checksum if given.
dl() {
  local url="$1" dest="$2" expected="${3:-}" actual
  mkdir -p "$(dirname "$dest")"
  if ! curl -fsSL -A "$UA" --retry 3 --max-time 300 -o "$dest" "$url"; then
    err "download failed: $url"
    rm -f "$dest"
    return 1
  fi
  actual="$(sha256_of "$dest")" || { rm -f "$dest"; return 1; }
  if [ -n "$expected" ] && [ "$actual" != "$expected" ]; then
    err "checksum mismatch for $dest: expected $expected, got $actual"
    rm -f "$dest"
    return 1
  fi
  printf '  [+] %s (%s lines, sha256=%s)\n' "$dest" "$(grep -c '' "$dest" || true)" "${actual:0:12}..."
  return 0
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

# --- tier definitions: "bucket|name|url|sha256" (order = merge priority) ------
tier_small() {
  echo "content|seclists-common|$SECLISTS_RAW/Discovery/Web-Content/common.txt|47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a"
  echo "content|seclists-raft-small-dirs|$SECLISTS_RAW/Discovery/Web-Content/raft-small-directories.txt|06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f"
  echo "api|seclists-api-endpoints|$SECLISTS_RAW/Discovery/Web-Content/api/api-endpoints.txt|7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46"
  echo "api|seclists-api-seen-in-wild|$SECLISTS_RAW/Discovery/Web-Content/api/api-seen-in-wild.txt|6a99a4ad2a774c61298deab5c158e7847da06c387ad8c2c2aaf2022ff2fcf861"
  echo "api|seclists-mazen160-api|$SECLISTS_RAW/Discovery/Web-Content/common-api-endpoints-mazen160.txt|cd774e12b54e075ac7c34b95b9f2ad908461e0ae43c57fc82976020575adb059"
  echo "api|apilist-seen-in-wild|$APILIST_RAW/api_seen_in_wild.txt|8ee7d0c1db4161433cafd4653e872ac1756d211c30a34c4679854f3998adbb8b"
  echo "api|apilist-objects|$APILIST_RAW/objects.txt|4a0c12bb3a5da90597de70549db7b76d9b6b2f6786369e5f7296f432f9f203d9"
  echo "api|apilist-actions|$APILIST_RAW/actions.txt|93339d167f7384498b80a1dd273dd5979cc7096daf454a3f4c956b82e1fc6779"
  echo "api|apilist-common-paths|$APILIST_RAW/common_paths.txt|b19b63216e13df1f29939136b7a30c7def8369a147b2430f9c1b09b174eab147"
  echo "dns|seclists-subdomains-5k|$SECLISTS_RAW/Discovery/DNS/subdomains-top1million-5000.txt|e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19"
  echo "params|seclists-burp-params|$SECLISTS_RAW/Discovery/Web-Content/burp-parameter-names.txt|91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f"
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
  local spec="$CACHE/$tier.spec" bucket name url expected f
  local dl_failures=0 merge_failures=0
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
    echo "revisions: seclists=$SECLISTS_REV olfa=$OLFA_REV n0kovo=$N0KOVO_REV apilist=$APILIST_REV"
    echo "note: case-sensitive order-preserving unique merge (Admin/ADMIN/admin kept distinct)"
  } >> "$OUT/MANIFEST.txt"
  while IFS='|' read -r bucket name url expected; do
    [ -n "$bucket" ] || continue
    if [[ "$url" == LATEST:* ]]; then
      f="$(latest_assetnote "${url#LATEST:}" || true)"
      if [ -z "$f" ]; then
        err "assetnote index lookup failed for ${url#LATEST:}"
        dl_failures=$((dl_failures + 1))
        continue
      fi
      url="$ASSETNOTE_AUTO/$f"
      info "  assetnote latest: $f"
    fi
    # NOTE: saved under the spec name ($name.txt), so the merge below follows
    # tier priority order and the resolved dated URL + sha256 are recorded in MANIFEST.
    if ! dl "$url" "$CACHE/$tier/$bucket/$name.txt" "${expected:-}"; then
      dl_failures=$((dl_failures + 1))
      continue
    fi
    echo "source $bucket/$name sha256=$(sha256_of "$CACHE/$tier/$bucket/$name.txt") url=$url" >> "$OUT/MANIFEST.txt"
  done < "$spec"
  if [ "$dl_failures" -gt 0 ]; then
    err "$dl_failures source(s) failed to download or verify for tier=$tier"
    return 1
  fi
  info "merging with unique check -> $OUT"
  for bucket in content api dns params; do
    parts=()
    while IFS='|' read -r b n _ _; do
      [ "$b" = "$bucket" ] || continue
      f="$CACHE/$tier/$bucket/$n.txt"
      [ -f "$f" ] && parts+=("$f")
    done < "$spec"
    if [ "${#parts[@]}" -eq 0 ]; then
      err "bucket $bucket: nothing downloaded"
      merge_failures=$((merge_failures + 1))
      continue
    fi
    if ! merge_bucket "$bucket" "${parts[@]}"; then
      err "bucket $bucket: merge failed"
      merge_failures=$((merge_failures + 1))
    fi
  done
  if [ "$merge_failures" -gt 0 ]; then
    err "$merge_failures bucket(s) failed to merge for tier=$tier"
    return 1
  fi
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
  while IFS='|' read -r bucket name url _; do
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
