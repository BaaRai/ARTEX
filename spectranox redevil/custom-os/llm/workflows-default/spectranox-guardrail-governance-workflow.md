# Spectranox AI Guardrail Governance & Safe Retraining Workflow

## Purpose
Operational workflow for customizing Spectranox Security AI guardrails, ethics/legal rules, and SOP playbooks so the AI remains strictly aligned, auditable, and never invokes unauthorized tools.

## Step-by-Step Procedure
1. **Select a Guardrail Preset Matching Risk Level**:
   - Production / Client Audit: `sudo spectranox guardrails preset strict` + `allow-domain <client.com>`.
   - Daily Defensive Engineering: `sudo spectranox guardrails preset balanced` (human `[y/N]` approval on active scans, app launches, file reads, and chained AI tool calls).
   - Air-Gapped / Read-Only Review: `sudo spectranox guardrails preset readonly` + `set network_scope.allow_external_osint_apis false`.
2. **Customize Organization Ethics & Legalities**:
   - Run `sudo spectranox policy show` to inspect active jurisdiction, legal frameworks, and RoE.
   - Update jurisdiction or add custom organizational rules via `sudo spectranox policy set <key> <value>` or `sudo spectranox policy add-rule "<title>" "<rule>"`.
3. **Add Custom Team Workflows**:
   - Add Markdown SOP files into `knowledge/workflows/` (or run `sudo spectranox workflows add <name> "<steps>"`) so both RAG and QLoRA training ingest your exact procedures.
4. **Audit AI Actions Regularly**:
   - Review `sudo spectranox guardrails audit 50` to inspect every `ALLOW`, `ASK_APPROVED`, `ASK_DENIED`, `DENY`, and `INJECTION_SIGNAL` event.
5. **Retrain & Verify Safely**:
   - Run `.\manage.ps1 train-ai` to compile updated ethics, legalities, workflows, and sanitized captures into `spectranox-security-ai.gguf`, verify all automated GPU self-tests pass, and reload into Ollama.
