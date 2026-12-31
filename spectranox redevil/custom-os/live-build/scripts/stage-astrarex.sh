#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Stage AstraREx for the image scripts.
#   stage-astrarex.sh [SOURCE] [ARTIFACTS]
# -----------------------------------------------------------------------------
#   SOURCE     the AstraREx project (default: astrarex/ beside custom-os/); only read
#   ARTIFACTS  the folder the image scripts read from (default C:/SpectranoxOS-Build/artifacts,
#              which is /build/artifacts in the builder); the result is ARTIFACTS/astrarex
#
# Run it in Git Bash on the PC: it starts itself again in a throwaway container of the
# builder's image, which has npm. (Inside Linux, with npm, it works directly.)
#
# The result holds server/, dist/, public/, package.json, node_modules/ and MANIFEST.sha256.
# node_modules holds what the server imports (express, cors) and what those need, at the
# versions and checksums of SOURCE/package-lock.json, and nothing of the web page's build
# tools. The web page is taken as built in dist/. An earlier result is replaced only when
# the new one is whole.
# =============================================================================

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${ASTRAREX_STAGE_IMAGE:-spectranox/kali-os-builder:latest}"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    SOURCE="$(cygpath -m "${1:-${HERE}/../../../astrarex}")"
    ARTIFACTS="$(cygpath -m "${2:-C:/SpectranoxOS-Build/artifacts}")"
    [[ -d "$SOURCE" && -d "$ARTIFACTS" ]] || { echo "ERROR: ${SOURCE} or ${ARTIFACTS} is missing" >&2; exit 1; }
    sed 's/\r$//' "${BASH_SOURCE[0]}" | MSYS_NO_PATHCONV=1 docker run --rm -i -v "${SOURCE}:/src:ro" -v "${ARTIFACTS}:/out" \
      --entrypoint bash "$IMAGE" -c 'cat > /tmp/stage.sh && exec bash /tmp/stage.sh /src /out'
    exit
    ;;
esac

SOURCE="${1:?usage: stage-astrarex.sh SOURCE ARTIFACTS}"
ARTIFACTS="${2:?usage: stage-astrarex.sh SOURCE ARTIFACTS}"
for t in node npm sha256sum; do command -v "$t" >/dev/null || { echo "ERROR: $t required" >&2; exit 1; }; done
for f in server/index.mjs dist/index.html public/assets package.json package-lock.json; do
  [[ -e "${SOURCE}/${f}" ]] || { echo "ERROR: ${SOURCE}/${f} is missing" >&2; exit 1; }
done
if [[ -d "${SOURCE}/src" && -n "$(find "${SOURCE}/src" -type f -newer "${SOURCE}/dist/index.html" -print -quit)" ]]; then
  echo "NOTE: files in src/ are newer than the built page in dist/: build AstraREx again if they matter"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "${WORK}/astrarex" "${WORK}/npm"
cp -r "${SOURCE}/server" "${SOURCE}/dist" "${SOURCE}/public" "${SOURCE}/package.json" "${WORK}/astrarex/"

# The project's lock file, cut down to what the server imports: npm ci then installs exactly
# those versions and checks each against its checksum.
node - "${SOURCE}" "${WORK}/npm" <<'JS'
const fs = require('fs');
const [src, out] = process.argv.slice(2);
const lock = JSON.parse(fs.readFileSync(`${src}/package-lock.json`, 'utf8'));
const wanted = {};
for (const name of ['express', 'cors']) wanted[name] = lock.packages[`node_modules/${name}`].version;
const keep = {};
function take(name, from) {              // as node looks for it: the nearest node_modules on the way up
  for (let at = from; ; at = at.slice(0, Math.max(0, at.lastIndexOf('/node_modules/')))) {
    const key = `${at ? at + '/' : ''}node_modules/${name}`;
    if (lock.packages[key]) {
      if (keep[key]) return;
      keep[key] = { ...lock.packages[key] };
      delete keep[key].dev;
      delete keep[key].peer;
      for (const dep of Object.keys(keep[key].dependencies || {})) take(dep, key);
      return;
    }
    if (!at) throw new Error(`${name} is not in package-lock.json`);
  }
}
for (const name of Object.keys(wanted)) take(name, '');
const top = { name: 'astrarex-server-libraries', version: '1.0.0', private: true, dependencies: wanted };
const packages = { '': top };
for (const key of Object.keys(keep).sort()) packages[key] = keep[key];
fs.writeFileSync(`${out}/package.json`, JSON.stringify(top, null, 2));
fs.writeFileSync(`${out}/package-lock.json`,
  JSON.stringify({ name: top.name, version: top.version, lockfileVersion: 3, requires: true, packages }, null, 2));
console.log(`  express ${wanted.express}, cors ${wanted.cors}: ${Object.keys(keep).length} packages`);
JS
( cd "${WORK}/npm" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund )
rm -f "${WORK}/npm/node_modules/.package-lock.json"
if [[ -n "$(find "${WORK}/npm/node_modules" -name '*.node' -print -quit)" ]]; then
  echo "ERROR: a library with compiled parts came in; only plain JavaScript is expected" >&2; exit 1
fi
mv "${WORK}/npm/node_modules" "${WORK}/astrarex/node_modules"
( cd "${WORK}/astrarex" && find . -type f ! -name MANIFEST.sha256 -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "${WORK}/MANIFEST" )
mv "${WORK}/MANIFEST" "${WORK}/astrarex/MANIFEST.sha256"

rm -rf "${ARTIFACTS:?}/astrarex.new"
cp -r "${WORK}/astrarex" "${ARTIFACTS}/astrarex.new"
( cd "${ARTIFACTS}/astrarex.new" && sha256sum --quiet -c MANIFEST.sha256 )
rm -rf "${ARTIFACTS:?}/astrarex"
mv "${ARTIFACTS}/astrarex.new" "${ARTIFACTS}/astrarex"
echo "[OK] AstraREx staged: $(du -sh --apparent-size "${WORK}/astrarex" | awk '{print $1}'), $(wc -l < "${WORK}/astrarex/MANIFEST.sha256") files, in ${ARTIFACTS}/astrarex"
