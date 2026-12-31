#!/usr/bin/env bash
set -euo pipefail
mkdir -p /etc/spectranox /etc/spectranox/workflows /usr/local/bin /usr/local/lib/spectranox /usr/bin
sed 's/\r$//' /workspace/llm/guardrails.default.json > /etc/spectranox/guardrails.json
sed 's/\r$//' /workspace/llm/ethics-legal-policy.default.json > /etc/spectranox/ethics-legal-policy.json
if [[ -d /workspace/llm/workflows-default ]]; then
  for wf in /workspace/llm/workflows-default/*.md; do
    [[ -f "$wf" ]] && sed 's/\r$//' "$wf" > "/etc/spectranox/workflows/$(basename "$wf")"
  done
fi
sed 's/\r$//' /workspace/llm/spectranox_defaults.py > /usr/local/lib/spectranox/spectranox_defaults.py
sed 's/\r$//' /workspace/llm/desktop_planner.py > /usr/local/lib/spectranox/desktop_planner.py
sed 's/\r$//' /workspace/llm/spectranox_customization.py > /usr/local/lib/spectranox/spectranox_customization.py
sed 's/\r$//' /workspace/llm/spectranox_owasp.py > /usr/local/lib/spectranox/spectranox_owasp.py
sed 's/\r$//' /workspace/llm/spectranox_banner_art.py > /usr/local/lib/spectranox/spectranox_banner_art.py
sed 's/\r$//' /workspace/llm/spectranox_os_actions.py > /usr/local/lib/spectranox/spectranox_os_actions.py
sed 's/\r$//' /workspace/llm/spectranox_kali_tools.py > /usr/local/lib/spectranox/spectranox_kali_tools.py
sed 's/\r$//' /workspace/llm/spectranox_teach.py > /usr/local/lib/spectranox/spectranox_teach.py
sed 's/\r$//' /workspace/llm/spectranox_macros.py > /usr/local/lib/spectranox/spectranox_macros.py
sed 's/\r$//' /workspace/llm/spectranox-defense.py > /usr/local/lib/spectranox/spectranox-defense.py
sed 's/\r$//' /workspace/llm/spectranox_engage_state.py > /usr/local/lib/spectranox/spectranox_engage_state.py
sed 's/\r$//' /workspace/llm/spectranox_tor_identity.py > /usr/local/lib/spectranox/spectranox_tor_identity.py
sed 's/\r$//' /workspace/llm/spectranox_opsec_switch.py > /usr/local/lib/spectranox/spectranox_opsec_switch.py
sed 's/\r$//' /workspace/llm/spectranox_blackarch.py > /usr/local/lib/spectranox/spectranox_blackarch.py
sed 's/\r$//' /workspace/llm/spectranox_astrarex.py > /usr/local/lib/spectranox/spectranox_astrarex.py
sed 's/\r$//' /workspace/llm/blackarch-pack.json > /usr/local/lib/spectranox/blackarch-pack.json
sed 's/\r$//' /workspace/llm/spectranox-studio.py > /usr/local/lib/spectranox/spectranox-studio.py
sed 's/\r$//' /workspace/llm/generate-spectranox-dataset.py > /usr/local/lib/spectranox/generate-spectranox-dataset.py
sed 's/\r$//' /workspace/llm/train-spectranox-security-ai.py > /usr/local/lib/spectranox/train-spectranox-security-ai.py
sed 's/\r$//' /workspace/llm/build-spectranox-model.py > /usr/local/lib/spectranox/build-spectranox-model.py
sed 's/\r$//' /workspace/llm/spectranox-cli.py > /usr/local/bin/spectranox
sed 's/\r$//' /workspace/llm/spectranox-rag.py > /usr/local/bin/spectranox-rag
sed 's/\r$//' /workspace/llm/deepseek-ctl.sh > /usr/local/bin/deepseek-ctl
chmod 0755 /usr/local/bin/spectranox /usr/local/bin/spectranox-rag /usr/local/bin/deepseek-ctl /usr/local/lib/spectranox/spectranox-studio.py
ln -sf /usr/local/lib/spectranox/spectranox-studio.py /usr/local/bin/spectranox-studio
ln -sf /usr/local/bin/spectranox-studio /usr/bin/spectranox-studio
ln -sf /usr/local/bin/spectranox /usr/bin/spectranox
ln -sf /usr/local/bin/spectranox-rag /usr/bin/spectranox-rag
ln -sf /usr/local/bin/deepseek-ctl /usr/bin/spectranox-ai
ln -sf /usr/local/bin/deepseek-ctl /usr/bin/deepseek-ctl
python3 -m py_compile \
  /usr/local/bin/spectranox \
  /usr/local/bin/spectranox-rag \
  /usr/local/lib/spectranox/spectranox_defaults.py \
  /usr/local/lib/spectranox/spectranox_customization.py \
  /usr/local/lib/spectranox/spectranox_owasp.py \
  /usr/local/lib/spectranox/spectranox_banner_art.py \
  /usr/local/lib/spectranox/spectranox_os_actions.py \
  /usr/local/lib/spectranox/spectranox_kali_tools.py \
  /usr/local/lib/spectranox/spectranox_teach.py \
  /usr/local/lib/spectranox/spectranox_tor_identity.py \
  /usr/local/lib/spectranox/spectranox_opsec_switch.py \
  /usr/local/lib/spectranox/spectranox_blackarch.py \
  /usr/local/lib/spectranox/spectranox_astrarex.py \
  /usr/local/lib/spectranox/spectranox-studio.py \
  /usr/local/lib/spectranox/generate-spectranox-dataset.py
python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' /usr/local/lib/spectranox/blackarch-pack.json
echo "[OK] Synced & syntax-verified spectranox CLI, Customization Engine, Web Studio, RAG & defaults"
