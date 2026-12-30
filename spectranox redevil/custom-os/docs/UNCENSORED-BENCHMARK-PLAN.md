# Benchmark with an uncensored model on a rented GPU — the plan

2026-12-27. Goal: get a real, honest benchmark number by driving Spectranox's own engine against the XBOW challenges
with a bigger model that **won't refuse** the attacker role (Claude's API does), served from a rented GPU. Plan only —
nothing rented or run.

## Read this first: what an honest number will and won't be

- **It reflects the big rented model, not what ships on a laptop.** The model that ships on a customer's computer is
  small (4B). A rented 24B–70B is a different product. Any marketing number must say the exact model, size and GPU —
  and it's only honest if customers can actually use that model (for example through a future Spectranox Cloud tier).
  Putting "our OS scores X%" in a video while customers get the 4B would be misleading.
- **Uncensored does not mean accurate.** Removing a model's safety training also measurably weakens its reasoning and
  makes it more likely to make things up (studies show big drops on maths and truthfulness tests). For a security tool
  that means **fake flags / false positives**. So we count **only flags the engine itself verifies** (our existing
  no-proof rule), never a flag the model merely claims.
- **Expect a modest score.** Open models are much weaker at this than the frontier ones in that chart; even top paid
  models only finish about a third of the steps on hard sets. And refusal was largely a Claude-specific issue — most
  models don't refuse — so we also run one **normal, licence-clean model** as a baseline to prove the uncensored one
  actually captures *more*, not just "says yes" more.
- **It is not offline.** A rented GPU means prompts and target data **leave the laptop**. That breaks the air-gapped
  promise, so this benchmark and the air-gapped claim must never be marketed as the same thing.

## The model

**Recommended: Dolphin-Mistral-24B-Venice-Edition.** Apache-2.0 (bundle/market OK), the "most uncensored" Mistral 24B,
and — importantly — its own page documents a working tool-calling setup under vLLM, which our engine's "pick the next
command" loop needs. 24B reasons far better than any 7B security model. **Unknown:** it has no published hacking
benchmark, so its real skill must be measured in our pilot, not trusted from the page.

**Backups:**
- **DeepHat-V1-7B** (the renamed WhiteRabbitNeo V3) — a security-specialist, won't refuse, good for an apples-to-apples
  "security model" data point. But it's only 7B (likely too weak for multi-step), documents no tool-calling, and its
  "Extended" licence doesn't clearly allow commercial/product use — **read its licence before any marketing**.
- **Huihui Qwen3.5-27B-abliterated** — Apache-2.0, modern, uncensored; confirm its tool-calling and context yourself.
- **Plus one normal licence-clean model** as the baseline (see above).

## The GPU and the cost

RunPod on-demand, per-second billing (prices confirmed on their pricing page 2026-12-27):

| Model size (4-bit) | Fits on | RunPod price | ~24 challenges | ~104 challenges |
|---|---|---|---|---|
| 24B (recommended) | one 48 GB card — A40 **$0.59/hr**, A6000 $0.69, L40S $1.09 | cheapest path | **~$3.50** | ~$15 |
| 70B (if we want more power) | one A100 80 GB **$2.09/hr** | | ~$17 | ~$72 |

**Cost is an estimate** (assumes ~40 model steps per challenge; real time is measured in the pilot). Even the dearest
case (70B on all 104) is under ~$75. Vast.ai is cheaper but prices move daily and are less reproducible — use RunPod for
the headline run so the number can be repeated.

## How it connects (little new code)

Our engine already has a **"Custom server"** provider (base address + model + key) that speaks the OpenAI format — so a
rented GPU serving that format plugs straight in.

1. Rent **one** GPU on RunPod. Do **not** give it a public address. Authorized XBOW targets only.
2. Serve with vLLM: `vllm serve <MODEL> --dtype auto --enable-auto-tool-choice --tool-call-parser mistral
   --max-model-len 131072 --api-key <long-random-key>` → gives `/v1/chat/completions`.
3. **Harden** (vLLM's own guidance): don't rely on `--api-key` alone (it doesn't cover every path). Put it behind a
   reverse proxy with TLS + auth + rate-limit, and firewall so **only the benchmark machine** can reach it. Never open
   to the internet. Treat the model as prompt-injectable (it reads target output) — keep it boxed to the targets.
4. In Spectranox AI Settings → Custom server: base = `https://<proxy>/v1`, model = the name, key = the vLLM key.
5. **Lowest-friction alternative:** RunPod Serverless vLLM, endpoint `https://api.runpod.ai/v2/<id>/openai/v1`.
6. **Pilot the 24 first** on the cheap 24B path, measure real per-challenge time, then recompute cost before any full run.
7. **Report only engine-verified captures** — never the model's self-claimed flags.

Before running I'll code-check that our "custom server" provider sends the key as a Bearer token and drives tool-calls
the way the chosen model expects (native vs a text protocol).

## Decisions for you

1. **Go-ahead to rent a GPU?** Whole thing is estimated under ~$75, but that's unverified until the pilot measures it.
2. **Which model for the headline run:** Dolphin-24B (recommended), the DeepHat security specialist (weaker + licence
   risk), or abliterated Qwen3.5-27B? And run the licence-clean baseline alongside?
3. **Licence:** does the chosen model's licence allow use in a **paid product** and public marketing of the numbers?
   (DeepHat "Extended" is unclear; any Llama-based model carries Meta's terms.) Only you can decide this.
4. **/24 or /104:** state the number out of the 24 that build now, or fix the 80 bit-rotted builds for the full 104?
   Mixing them is a marketing-integrity problem.
5. **Marketing framing:** will there be a Spectranox Cloud tier that actually offers this big model? If not, how is the
   claim worded so it isn't read as the shipped on-device ability?
6. **Offline:** OK to run this non-air-gapped, on an isolated authorized network?

## Still unconfirmed (measure/read before relying)

Real per-challenge time and cost; exact VRAM for the chosen model+quant; whether each model does native tool-calls; the
DeepHat/Llama commercial-use rights; and a quick code-check of our custom-provider auth. Model skill at this task is
**unmeasured** and must come from the pilot, not any model card.

Also: **rotate the Anthropic key** that was pasted in chat — it's exposed.
