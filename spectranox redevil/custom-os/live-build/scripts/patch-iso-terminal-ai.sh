#!/usr/bin/env bash
set -euo pipefail

# Fast squashfs-only surgical patcher: applies pure-black + hacker-green terminal
# defaults and the safe local "AI Tools & Frameworks" category (keeps verified
# 360-frame BIOS+UEFI initrds and zero-overlap boot menus untouched!).

BASE_ISO="${BASE_ISO:-/base/spectranox-base.iso}"
OUT_ISO="${OUT_ISO:-/build/output/spectranox-1.0-amd64.iso}"
if [[ ! -f "$BASE_ISO" && -f "$OUT_ISO" ]]; then
  BASE_ISO="$OUT_ISO"
fi
WORK="/lb-work/term-patch"
TMP_ISO="${WORK}/spectranox-patched.iso"
SQ="${WORK}/squashfs-root"

rm -rf "$WORK"
mkdir -p "$WORK"

echo "=== [1/4] Extracting filesystem.squashfs from base ISO onto native ext4 ==="
xorriso -osirrox on -indev "$BASE_ISO" \
  -extract /live/filesystem.squashfs "${WORK}/old-filesystem.squashfs" >/dev/null 2>&1

echo "=== [2/4] Unpacking squashfs ==="
unsquashfs -d "$SQ" "${WORK}/old-filesystem.squashfs" >/dev/null
rm -f "${WORK}/old-filesystem.squashfs"

echo "=== [3/4] Applying Kali-sleek hacker terminal, spectranox CLI, spectranox-rag, GPU-bridge deepseek-ctl & AI menu ==="
sed 's/\r$//' /workspace/llm/deepseek-ctl.sh > "${SQ}/usr/local/bin/deepseek-ctl"
sed 's/\r$//' /workspace/llm/spectranox-rag.py > "${SQ}/usr/local/bin/spectranox-rag"
sed 's/\r$//' /workspace/llm/spectranox-cli.py > "${SQ}/usr/local/bin/spectranox"
mkdir -p "${SQ}/usr/local/lib/spectranox" "${SQ}/etc/spectranox" "${SQ}/etc/spectranox/workflows"
sed 's/\r$//' /workspace/llm/spectranox_defaults.py > "${SQ}/usr/local/lib/spectranox/spectranox_defaults.py"
sed 's/\r$//' /workspace/llm/desktop_planner.py > "${SQ}/usr/local/lib/spectranox/desktop_planner.py"
sed 's/\r$//' /workspace/llm/spectranox_customization.py > "${SQ}/usr/local/lib/spectranox/spectranox_customization.py"
sed 's/\r$//' /workspace/llm/spectranox_owasp.py > "${SQ}/usr/local/lib/spectranox/spectranox_owasp.py"
sed 's/\r$//' /workspace/llm/spectranox_banner_art.py > "${SQ}/usr/local/lib/spectranox/spectranox_banner_art.py"
sed 's/\r$//' /workspace/llm/spectranox_os_actions.py > "${SQ}/usr/local/lib/spectranox/spectranox_os_actions.py"
sed 's/\r$//' /workspace/llm/spectranox_kali_tools.py > "${SQ}/usr/local/lib/spectranox/spectranox_kali_tools.py"
sed 's/\r$//' /workspace/llm/spectranox_teach.py > "${SQ}/usr/local/lib/spectranox/spectranox_teach.py"
sed 's/\r$//' /workspace/llm/spectranox_macros.py > "${SQ}/usr/local/lib/spectranox/spectranox_macros.py"
sed 's/\r$//' /workspace/llm/spectranox-defense.py > "${SQ}/usr/local/lib/spectranox/spectranox-defense.py"
sed 's/\r$//' /workspace/llm/spectranox_engage_state.py > "${SQ}/usr/local/lib/spectranox/spectranox_engage_state.py"
mkdir -p "${SQ}/usr/local/lib/spectranox/defense-knowledge"
sed 's/\r$//' /workspace/llm/defense-knowledge/defense-knowledge.json > "${SQ}/usr/local/lib/spectranox/defense-knowledge/defense-knowledge.json"
chmod 0755 "${SQ}/usr/local/lib/spectranox/spectranox_macros.py"
ln -sf /usr/local/lib/spectranox/spectranox_macros.py "${SQ}/usr/local/bin/spectranox-macro"
# `spectranox-defense "<attack>"` answers how to defend against it (the tool list names this command;
# until 2026-12-30 only the AI could reach it, the command itself was not there).
[[ -f "${SQ}/usr/local/lib/spectranox/spectranox-defense.py" ]] && chmod 0755 "${SQ}/usr/local/lib/spectranox/spectranox-defense.py"
ln -sf /usr/local/lib/spectranox/spectranox-defense.py "${SQ}/usr/local/bin/spectranox-defense"
sed 's/\r$//' /workspace/llm/spectranox_tor_identity.py > "${SQ}/usr/local/lib/spectranox/spectranox_tor_identity.py"
sed 's/\r$//' /workspace/llm/spectranox_opsec_switch.py > "${SQ}/usr/local/lib/spectranox/spectranox_opsec_switch.py"
sed 's/\r$//' /workspace/llm/spectranox_blackarch.py > "${SQ}/usr/local/lib/spectranox/spectranox_blackarch.py"
sed 's/\r$//' /workspace/llm/spectranox_astrarex.py > "${SQ}/usr/local/lib/spectranox/spectranox_astrarex.py"
sed 's/\r$//' /workspace/llm/blackarch-pack.json > "${SQ}/usr/local/lib/spectranox/blackarch-pack.json"
sed 's/\r$//' /workspace/llm/spectranox-studio.py > "${SQ}/usr/local/lib/spectranox/spectranox-studio.py"
sed 's/\r$//' /workspace/llm/generate-spectranox-dataset.py > "${SQ}/usr/local/lib/spectranox/generate-spectranox-dataset.py"
sed 's/\r$//' /workspace/llm/train-spectranox-security-ai.py > "${SQ}/usr/local/lib/spectranox/train-spectranox-security-ai.py"
sed 's/\r$//' /workspace/llm/build-spectranox-model.py > "${SQ}/usr/local/lib/spectranox/build-spectranox-model.py"
sed 's/\r$//' /workspace/llm/guardrails.default.json > "${SQ}/etc/spectranox/guardrails.json"
sed 's/\r$//' /workspace/llm/ethics-legal-policy.default.json > "${SQ}/etc/spectranox/ethics-legal-policy.json"
for wf in /workspace/llm/workflows-default/*.md; do
  [[ -f "$wf" ]] && sed 's/\r$//' "$wf" > "${SQ}/etc/spectranox/workflows/$(basename "$wf")"
done
chmod 0755 "${SQ}/usr/local/bin/deepseek-ctl" "${SQ}/usr/local/bin/spectranox-rag" "${SQ}/usr/local/bin/spectranox" "${SQ}/usr/local/lib/spectranox/spectranox-studio.py"
ln -sf /usr/local/lib/spectranox/spectranox-studio.py "${SQ}/usr/local/bin/spectranox-studio"
ln -sf /usr/local/bin/spectranox-studio "${SQ}/usr/bin/spectranox-studio"
ln -sf /usr/local/bin/spectranox "${SQ}/usr/bin/spectranox"
ln -sf /usr/local/bin/spectranox-rag "${SQ}/usr/bin/spectranox-rag"
ln -sf /usr/local/bin/deepseek-ctl "${SQ}/usr/bin/spectranox-ai"
ln -sf /usr/local/bin/deepseek-ctl "${SQ}/usr/bin/deepseek-ctl"
mkdir -p "${SQ}/etc/sudoers.d"
printf 'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n' > "${SQ}/etc/sudoers.d/spectranox-path"
chmod 0440 "${SQ}/etc/sudoers.d/spectranox-path"
bash /workspace/live-build/scripts/apply-hacker-terminal.sh "$SQ"
bash <(sed 's/\r$//' /workspace/live-build/scripts/install-artex.sh) "$SQ"
bash /workspace/live-build/scripts/apply-desktop-branding.sh \
  "$SQ" \
  /build/branding-compiled/desktop-branding \
  /build/branding-compiled/whiskermenu/libwhiskermenu.so \
  /build/branding-compiled/wallpapers
bash /workspace/live-build/scripts/apply-default-desktop-layout.sh "$SQ"
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-home-ui.sh) "$SQ" /workspace/live-build/home-ui
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-redevil.sh) "$SQ" "${REDEVIL_BIN:-/build/artifacts/spectranox-redevil}"
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-astrarex.sh) "$SQ" "${ASTRAREX_SRC:-/build/artifacts/astrarex}"
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-fast-start.sh) "$SQ"
# The `protocol` superuser command (lockdown / doomsday) + its boot re-enforcer,
# udev hook and root terminal. Before guard-root.sh so it is in the signed manifest.
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-doomsday.sh) "$SQ" /workspace/llm /workspace/live-build
touch "${SQ}/etc/.updated" "${SQ}/var/.updated"
# Nothing a user sees names the base system (debrand_image.py, as patch-iso-packages.sh
# step 5 and build hook 0610 run it): what this patch copied in or changed is held to that
# too (a theme it names, a menu entry, a message), and the run stops if anything is left.
python3 /workspace/live-build/scripts/debrand_image.py "$SQ" /workspace/live-build/home-ui
# Updates never stop to ask about a package settings file nor fail (package_settings.py, as
# patch-iso-packages.sh step 5c runs it); before the guard signs its units. Stops if anything is left.
python3 -B /workspace/live-build/scripts/package_settings.py "$SQ"

# Last change to the root: the guard and its signed manifest (see guard-root.sh).
bash /workspace/live-build/security/guard-root.sh "$SQ"

# shellcheck source=build-params.sh
source <(sed 's/\r$//' /workspace/live-build/scripts/build-params.sh)
echo "=== [4/4] Repacking filesystem.squashfs (${SPECTRANOX_SQUASHFS_COMP} L${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) & writing ISO ==="
spectranox_mksquashfs "$SQ" "${WORK}/new-filesystem.squashfs" >/dev/null
echo "  New squashfs size: $(du -h "${WORK}/new-filesystem.squashfs" | awk '{print $1}')"
rm -rf "$SQ"

rm -f "$TMP_ISO"
xorriso -indev "$BASE_ISO" \
  -outdev "$TMP_ISO" \
  -boot_image any replay \
  -overwrite on \
  -map "${WORK}/new-filesystem.squashfs" /live/filesystem.squashfs

# Verify staged ISO on /lb-work before replacing $OUT_ISO in-place (avoids doubling disk usage on C:\)
xorriso -indev "$TMP_ISO" -ls /live/filesystem.squashfs >/dev/null 2>&1
rm -f "${WORK}/new-filesystem.squashfs"
rm -f "$OUT_ISO"
cp "$TMP_ISO" "$OUT_ISO"
rm -rf "$WORK"
# Repairs the ISO's checksum lists, writes the .sha256/.sha512 files and signs the ISO.
bash /workspace/live-build/security/finish-iso.sh "$OUT_ISO"
echo "=== DONE! Updated ISO written to ${OUT_ISO} ==="
cat "${OUT_ISO}.sha256"
