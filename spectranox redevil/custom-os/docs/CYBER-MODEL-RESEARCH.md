# Can a "cybersecurity-only" model beat our 0/24 on XBOW?

**Date:** 2026-12-27
**Question (owner):** "can we try another model built only for cyber security?"
**Short answer:** It won't fix the 0/24, and most "cyber" models would make it worse. The real
lever is the *agent loop* (scaffold) and the *model's size*, not a security badge.

This is a research/planning note. Nothing was rented, downloaded, or run for it. Findings were
produced by four independent research agents plus one reality-check agent, all cross-checked against
primary sources (Hugging Face model cards, arXiv papers, the deadend-cli project). All benchmark
numbers below are self- or vendor-reported unless marked otherwise, and none of our own.

---

## The one finding that matters

Our Dolphin-24B run already **refused nothing** and still solved **0 of 24**. That means the problem
is **not** censorship and **not** missing security knowledge. It is agentic capability: planning,
emitting valid tool calls, reading tool output back into state, finding and submitting the flag,
and not looping until the step cap.

A 24B general model should solve at least the *easy* end of XBOW (basic SQL injection, path
traversal, simple IDOR). **0/24 is worse than a plain coding-agent baseline** on comparable tasks.
Published research (arXiv 2607.13085 "Baselines Before Architecture"; a SoK on agent-security
benchmarks, arXiv 2612.06948) finds that open-weight models very often score 0 not from lack of
knowledge but because the **harness** mis-parses tool output, hallucinates commands, emits malformed
tool calls, never actually submits the flag, or dithers. **That is the most likely, and cheapest-to-fix,
cause of our 0/24 — and it costs nothing to check locally.**

---

## The cyber-specific models: two groups, neither is the fix

### Group 1 — "Security" models that are really *knowledge* models (not agents)
These answer security questions and write exploit snippets. They do **not** drive nmap/gobuster/a
browser in a loop. Several are **smaller than the 24B we already ran**, so as an agent brain they are
weaker, not stronger. Expect ~0/24.

| Model | Size | What it is | License | Verdict as agent brain |
|---|---|---|---|---|
| WhiteRabbitNeo V3 / DeepHat-V1 | 7B (Qwen2.5-Coder-7B) | Uncensored security Q&A + code | Apache-2.0 + custom use-restriction rider | No. An independent dev test found its tool-calling **broken** (tool_calls always null) — fatal for a loop. Only agentic number is the vendor's **~5% Cybench**. |
| Cisco Foundation-Sec-8B (+Instruct/Reasoning) | 8B (Llama-3.1) | Defensive CTI / SOC knowledge | Apache-2.0 (cleanest license here) | No. Benchmarked only on knowledge Q&A; no tool-use. Good as an advisory/RAG sidecar, not the brain. |
| Trend Micro Llama-Primus (8B / Nemotron-70B) | 8B / 70B | Threat-intel reasoning | MIT + Llama terms / restrictive community licence | No (8B). The 70B *might* edge a 24B purely on size, but gain would come from scale, not security knowledge; needs ~2×A100. |
| ZySec-7B, Lily-7B, SecGPT-15B | 7–15B | Chat assistants | Apache-2.0 (mostly) | No. Knowledge assistants, no agentic/tool design. |
| DeepHat "Attack" v3 (~30B MoE) | ~30B | Kindo's hosted offensive product | Proprietary (weights not public) | Can't self-host. Excluded. |

**The famous one — WhiteRabbitNeo — was renamed DeepHat in mid-2025. Its only open weights are the
7B. The capable new version is a closed hosted product.**

### Group 2 — Models actually *trained as agents* (right shape, low numbers)
These are built the way our engine works. But their published scores are low, because a 14–32B base
tops out in the low-double-digits on hard CTFs.

| Model | Size | Agentic evidence | Verdict |
|---|---|---|---|
| CTF-Dojo-14B/-32B (Qwen3) | 14B/32B | **17.5% Cybench** (14B), +5 pts over base | Worth a pilot only to prove our loop can solve a *few* tasks. Not a marketing number. |
| Cyber-Zero (Qwen3-14B/32B) | 14B/32B | up to **+13 pts** over base; authors note "model capacity remains a strong predictor" | Same story. Marginal lift, base sets the ceiling. |
| xOffense (Qwen3-32B pentest fine-tune) | 32B | **72.7% AutoPenBench** (vs 30% base) — but *not* XBOW, and much of the gain is its multi-agent scaffold | Most promising *direction*. Weights may not be public; it's a whole framework, not a drop-in. Validates "strong general base + agent fine-tune + good scaffold", not "a cyber model". |

---

## What actually produces a real XBOW number (the honest benchmark reality)

Every system that reaches a marketing-worthy XBOW score uses a **frontier-scale model + an engineered
scaffold** — never a small security fine-tune:

- **MAPTA + GPT-5:** 76.9% (80/104)
- **PentestGPT V2 + Claude Opus 4.5:** ~89–91%
- **XBOW's own system:** ~85%
- **Best self-hostable OPEN result — deadend-cli (open ADaPT scaffold) + Kimi K2.5:** **~78–81% on the
  104-task XBOW validation set**, ~$122/run. Claude Sonnet 4.5 in the same harness ~78%.

The crucial point: deadend-cli hits ~80% with **Kimi K2.5, a general (non-security) ~1T-parameter MoE** —
which needs a multi-GPU node, not one A100. The lever is agentic tool-calling quality + reasoning +
**scale**, plus a feedback-driven loop. Not "security-ness".

---

## Recommendation (in order of payoff)

1. **Diagnose our own scaffold first — free, local, no pod.** Run one known-easy XBOW challenge and
   read the *full* trace: does the loop (a) parse tool output into state, (b) emit tool calls our
   executor accepts, (c) detect and submit the flag, (d) avoid looping? If a strong general model in
   our exact harness still gets 0 on an easy task, the harness is the bug and no model swap helps.
   This is the single highest-value next step and it costs nothing.
2. **If the scaffold is sound and we want a real number self-hosted:** go *up* in scale to a
   frontier-class open general model (Kimi K2.5 / GLM / DeepSeek) + a good loop — multi-GPU serving
   cost, not a one-A100 swap. Or swap the single-A100 brain to **Qwen3-32B** (Apache-2.0, best open
   tool-calling near that size, the base xOffense proved out) and expect a *few* solves, not 80%.
3. **A cyber fine-tune (CTF-Dojo / Cyber-Zero 14–32B) is worth at most a cheap pilot** to prove the
   loop works end-to-end — never as a path to a headline figure.
4. **Keep a knowledge model (Foundation-Sec-8B) only as an optional advisor/RAG component**, never as
   the agent brain.

## The marketing-honesty line (important)

The AI that *ships in the OS* is a small local model. The data says a small self-hosted model — cyber
or general — will **not** truthfully produce a competitive XBOW number. A big rented/cluster model
can reach ~80%, but that is **not the shipped model** and must not be marketed as "our OS AI scored X".
Any benchmark we publish has to name the exact model, size, and hardware it ran on.

## Sources (primary)
- deadend-cli: https://github.com/straylabs-ai/deadend-cli ; writeup https://xoxruns.medium.com/feedback-driven-iteration-and-fully-local-webapp-pentesting-ai-agent-achieving-78-on-xbow-199ef719bf01
- xOffense: arXiv 2509.13021 · CTF-Dojo: arXiv 2508.18370 · Cyber-Zero: arXiv 2508.00910 (ICLR 2026)
- Baselines Before Architecture: arXiv 2607.13085 · SoK agent-security benchmarks: arXiv 2612.06948
- WhiteRabbitNeo/DeepHat: https://huggingface.co/WhiteRabbitNeo · https://www.kindo.ai/resources/introducing-whiterabbitneo-v3-the-next-generation-of-devsecops-ai
- Cisco Foundation-Sec-8B: https://huggingface.co/fdtn-ai/Foundation-Sec-8B
- Trend Llama-Primus: https://huggingface.co/trend-cybertron/Llama-Primus-Nemotron-70B-Base
- Qwen3-32B: https://huggingface.co/Qwen/Qwen3-32B
