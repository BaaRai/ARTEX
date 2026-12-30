#!/bin/bash
# Dry part of test-package-settings-update.sh on the run 15 image (read-only): no apt
# download, no install, no update. An overlay under /tmp/settings-dry, thrown away.
# The helper functions are taken from the test script itself, so its own code runs.
set -uo pipefail
S=/workspace/live-build/scripts/test-package-settings-update.sh
MODULE=/workspace/live-build/scripts/package_settings.py
W=/tmp/settings-dry
WORK=$W
U=/lb-work/settings-dry          # the overlay's layers: ext4 (an overlay cannot sit on /tmp, itself one)
[[ -e "$U" ]] && { echo "ERROR: $U is there already"; exit 1; }
mkdir -p "$W/iso" "$W/lower" "$W/root" "$U/upper" "$U/work"
RESULTS="$W/results.txt"; : > "$RESULTS"; FAULTS=0
ok()    { echo "OK     $*" | tee -a "$RESULTS"; }
fault() { echo "FAULT  $*" | tee -a "$RESULTS"; FAULTS=$((FAULTS + 1)); }
ROOT="$W/root"; LOWER="$W/lower"
cleanup() {
  local m
  for m in dev/pts dev proc ""; do mountpoint -q "${ROOT}/${m}" && { umount "${ROOT}/${m}" 2>/dev/null || umount -l "${ROOT}/${m}"; }; done
  mountpoint -q "$LOWER" && umount "$LOWER"
  mountpoint -q "$W/iso" && umount "$W/iso"
  rm -rf "$W" "$U"
}
trap cleanup EXIT
mount -o loop,ro /lb-work/run15-ref/new.iso "$W/iso" || exit 1
squashfuse "$W/iso/live/filesystem.squashfs" "$LOWER" || exit 1
mount -t overlay overlay -o "lowerdir=${LOWER},upperdir=${U}/upper,workdir=${U}/work" "$ROOT" || exit 1
mount -t proc proc "${ROOT}/proc"; mount --bind /dev "${ROOT}/dev"; mount -t devpts devpts "${ROOT}/dev/pts"

# The script's own settings and helpers.
eval "$(sed -n '/^ARTWORK=(/p; /^LOG=/p; /^KEY=/p; /^KEY_UNIT=/p; /^HOLD_UNIT=/p; /^CERT_UNIT=/p' "$S")"
eval "$(sed -n '/^PKGS=(/,/)$/p' "$S")"
eval "$(sed -n "/^cat > \"\${WORK}\/along.py\" <<'PY'/,/^PY\$/p" "$S")"
for fn in in_root run_unit selection_of artwork_held units_on kept_back install_list; do
  eval "$(sed -n "/^${fn}() {/,/^}/p" "$S")"
  declare -F "$fn" >/dev/null || { echo "ERROR: ${fn} not found in the script"; exit 1; }
done
eval "$(sed -n '/^BACK=()/p' "$S")"
mapfile -t ALONG < <(python3 -I "${WORK}/along.py" "${LOWER}/var/lib/dpkg/status" "${PKGS[@]}")
declare -A VER BASE
for pkg in "${PKGS[@]}" "${ALONG[@]}"; do
  VER[$pkg]="$(dpkg-query --admindir="${LOWER}/var/lib/dpkg" -W -f='${Version}' "$pkg" 2>/dev/null)"; BASE[$pkg]="${VER[$pkg]}"
done
echo "packages of the test: ${#PKGS[@]} + ${#ALONG[@]} along"

echo "=== the image as it is"
python3 -I -B "$MODULE" --check "$ROOT" > "$W/check-before.txt"
echo "  --check names $(wc -l < "$W/check-before.txt") lines; about holds, units and the key:"
grep -E 'not on hold|\.service is missing|rsakeys' "$W/check-before.txt" | sed 's/^/    /'
mapfile -t BACK < <(kept_back)
[[ ${#BACK[@]} -eq 0 ]] && ok "dry: nothing is on hold among the test's packages in the image as it is" || fault "dry: held already: ${BACK[*]}"

echo "=== package_settings.py on the image"
start=$(date +%s)
python3 -I -B "$MODULE" "$ROOT" > "$W/settle.log" 2>&1 && ok "dry: package_settings.py settled the image in $(( $(date +%s) - start )) s" \
  || fault "dry: package_settings.py: $(tail -n 5 "$W/settle.log" | tr '\n' ' ')"
grep -E 'hold|rsakeys|\.service|nothing is left' "$W/settle.log" | sed 's/^/    /'
left="$(python3 -I -B "$MODULE" --check "$ROOT")"
[[ -z "$left" ]] && ok "dry: --check finds nothing in the settled image" || fault "dry: --check: ${left}"
artwork_held dry
[[ ! -e "${ROOT}${KEY}" ]] && ok "dry: the image carries no xrdp key any more" || fault "dry: ${KEY} still there"
units_on dry
out="$(SYSTEMD_LOG_LEVEL=notice systemd-analyze verify --root="$ROOT" "$KEY_UNIT" "$CERT_UNIT" "$HOLD_UNIT" 2>&1)"; rc=$?
(( rc == 0 )) && [[ -z "$out" ]] && ok "dry: systemd-analyze verify reads the three units in the image without a fault" || fault "dry: systemd-analyze verify: ${rc} ${out}"
mapfile -t BACK < <(kept_back)
[[ "${BACK[*]}" == "kali-desktop-base kali-themes kali-themes-common" ]] && ok "dry: kept_back: ${BACK[*]}" || fault "dry: kept_back: ${BACK[*]}"
list="$(install_list sxupd1)"
n_all=$(( ${#PKGS[@]} + ${#ALONG[@]} ))
[[ "$(grep -c . <<< "$list")" == $(( n_all - 3 )) ]] && ! grep -q -E '^kali-(desktop-base|themes|themes-common)=' <<< "$list" \
  && ok "dry: install_list leaves the three out: $(grep -c . <<< "$list") of ${n_all}" || fault "dry: install_list: $(tr '\n' ' ' <<< "$list")"

echo "=== a second run changes nothing"
touch "$W/settle-mark"; sleep 1
python3 -I -B "$MODULE" "$ROOT" > "$W/settle2.log" 2>&1 || fault "dry: second run: $(tail -n 3 "$W/settle2.log" | tr '\n' ' ')"
changed="$(cd "$U/upper" && find . -type f -newer "$W/settle-mark" ! -path ./var/lib/dpkg/lock | tr '\n' ' ')"
[[ -z "$changed" ]] && ok "dry: a second run writes no file ($(grep -c 'already' "$W/settle2.log") lines say 'already')" || fault "dry: second run wrote: ${changed}"

echo "=== the first start: the key unit's own commands"
run_unit "$KEY_UNIT" > "$W/first-start.log" 2>&1 || fault "dry: key unit: $(tail -n 3 "$W/first-start.log" | tr '\n' ' ')"
mode="$(in_root stat -c '%U:%G %a' "$KEY" 2>/dev/null)"
if [[ "$mode" == "root:xrdp 640" ]] && grep -q '^\[keys\]' "${ROOT}${KEY}" && ! cmp -s "${ROOT}${KEY}" "${LOWER}${KEY}"; then
  ok "dry: the unit's commands made this computer's own key: ${mode}, $(grep -c '=' "${ROOT}${KEY}") values, not the image's"
else
  fault "dry: key after the unit: ${mode:-none}"
fi
[[ ! -e "${ROOT}/etc/xrdp/cert.pem" && ! -e "${ROOT}/etc/ssl/certs/ssl-cert-snakeoil.pem" ]] \
  && ok "dry: the settled image has neither xrdp's certificate link nor a self-signed certificate" || fault "dry: certificate or link in the image"
run_unit "$CERT_UNIT" > "$W/first-start-cert.log" 2>&1 || fault "dry: certificate unit: $(tail -n 3 "$W/first-start-cert.log" | tr '\n' ' ')"
cert="$(readlink "${ROOT}/etc/xrdp/cert.pem")"; keyl="$(readlink "${ROOT}/etc/xrdp/key.pem")"
if [[ "$cert" == /etc/ssl/certs/ssl-cert-snakeoil.pem && "$keyl" == /etc/ssl/private/ssl-cert-snakeoil.key ]] \
   && in_root openssl x509 -noout -in /etc/xrdp/cert.pem >/dev/null 2>&1 && [[ -f "${ROOT}${keyl}" ]]; then
  ok "dry: the certificate unit's commands made this computer's own certificate ($(in_root openssl x509 -noout -subject -in /etc/xrdp/cert.pem)) and xrdp's links; key $(in_root stat -c '%U:%G %a' "$keyl")"
else
  fault "dry: after the certificate unit: cert.pem -> ${cert:-none}, key.pem -> ${keyl:-none}; $(tail -n 3 "$W/first-start-cert.log" | tr '\n' ' ')"
fi
in_root sh -c 'pg=$(ls -d /etc/postgresql/*/main 2>/dev/null | head -n 1); [ -n "$pg" ] && grep -E "^ssl_(cert|key)_file" "$pg/postgresql.conf"' | sed 's/^/    PostgreSQL in the image reads: /'
echo "    the image's key was: $(stat -c '%U:%G %a' "${LOWER}${KEY}" 2>/dev/null) (group 105 is xrdp in the image)"
left="$(python3 -I -B "$MODULE" --check "$ROOT" | grep -v "^${KEY} " || true)"
[[ -z "$left" ]] && ok "dry: --check names only the computer's own key now (filtered as look_after does)" || fault "dry: --check: ${left}"

echo "=== the hook line, as dpkg runs it"
line="$(sed -n 's/^post-invoke=//p' "${ROOT}/etc/dpkg/dpkg.cfg.d/spectranox-package-settings")"
in_root env -u DPKG_FRONTEND_LOCKED sh -c "$line" && ok "dry: dpkg's post-invoke line ran" || fault "dry: post-invoke line failed"
[[ -z "$(cat "${ROOT}${LOG}" 2>/dev/null)" ]] && ok "dry: ${LOG} is empty" || fault "dry: ${LOG}: $(cat "${ROOT}${LOG}")"
[[ ! -e "${ROOT}/usr/lib/spectranox-os/__pycache__" ]] && ok "dry: no __pycache__ in /usr/lib/spectranox-os" || fault "dry: __pycache__ made"
artwork_held dry-after-hook

echo "=== an installed system's first start"
in_root sh -c 'apt-mark showhold | while read pkg; do apt-mark unhold $pkg; done' > "$W/unhold.log" 2>&1 < /dev/null
[[ -z "$(in_root apt-mark showhold 2>/dev/null)" ]] && ok "dry: the installer's step took every hold off" || fault "dry: still held: $(in_root apt-mark showhold | tr '\n' ' ')"
run_unit "$HOLD_UNIT" > "$W/hold-start.log" 2>&1 && ok "dry: the hold unit's command: $(tail -n 1 "$W/hold-start.log")" || fault "dry: hold unit: $(tail -n 3 "$W/hold-start.log" | tr '\n' ' ')"
held="$(in_root apt-mark showhold 2>/dev/null | sort | tr '\n' ' ')"
[[ "$held" == "kali-desktop-base kali-themes kali-themes-common " ]] && ok "dry: only the three are held again; the kernel packages stay unheld" || fault "dry: held: ${held}"
stamp="$(sed -n 's/^ConditionPathExists=!//p' "${ROOT}${HOLD_UNIT}")"
[[ -s "${ROOT}${stamp}" ]] && ok "dry: the unit's note: $(cat "${ROOT}${stamp}")" || fault "dry: no note at ${stamp}"
in_root apt-mark unhold kali-themes > /dev/null 2>&1 < /dev/null
run_unit "$HOLD_UNIT" > "$W/hold-start2.log" 2>&1
[[ "$(selection_of kali-themes)" == *" install installed" ]] && ok "dry: a hold the owner lifts stays lifted: $(tail -n 1 "$W/hold-start2.log")" || fault "dry: kali-themes: $(selection_of kali-themes)"
[[ ! -e "${ROOT}/usr/lib/spectranox-os/__pycache__" ]] && ok "dry: still no __pycache__ in /usr/lib/spectranox-os" || fault "dry: __pycache__ made"
echo "upper dir: $(du -sh "$U/upper" | cut -f1)"
echo "RESULT: $(grep -c '^OK' "$RESULTS") OK, ${FAULTS} FAULT"
