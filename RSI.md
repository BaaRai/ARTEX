# Recursive self-improvement in ARTEX

Status: measurement, shadow memory and shadow harness proposals only. There is
no automatic adoption, and no self-modifying code in this repository.

This file defines the contract any future harness-optimization work must meet,
so the first experiment cannot quietly become an unguarded rewrite loop.

## The three loops

| loop | object | state |
|---|---|---|
| A. within a task | planner, worker, retester, adversarial gate | exists |
| B. across tasks | evidence-gated lessons from closed tasks | shadow mode, PR #104 |
| C. on the harness | prompts, skills, tool guidance | shadow propose/probe/compose; owner-gated adoption only |

Loop A produces task gain. Loop B is meant to produce retained gain: a lesson
must survive a closed task and change a later one. Loop C is the only loop that
can produce improver gain, and it is the only one that can silently damage the
product, which is why it goes last.

## Loop C contract

Any PR that proposes, probes, or adopts harness edits must satisfy all of:

1. **Live tasks propose, benchmarks adopt.** A successful bounty task can
   generate a candidate lesson or edit, but it can never be the evidence for
   adoption. Adoption requires held-out benchmark runs, because a live task is
   unreproducible and contaminated by its target.
2. **Owner approval per adoption.** The loop may prepare a proposal branch and
   show the diff. It may not change the active prompt. Adoption is one explicit
   owner action, like a baseline pin.
3. **Immutable surfaces.** The following are never in the search space:
   the adversarial and quality gates, scope and authorization checks,
   prompt-injection defenses, tool allowlists, and the code-owned prompt tails
   (traffic tools, artifact rules, lesson block). Only the editable prompt body,
   skill markdown, and tool descriptions can be proposed.
4. **One-step rollback.** Every adopted prompt change is a new
   `agent_prompts` version, so rollback is a pointer change. Skills are files
   under git; no adoption may bypass review.
5. **Flag off by default.** The loop runs behind a feature flag. Turning it on
   requires an owner decision, and the flag is checked per run.
6. **Bounded edit budget.** A round may propose a bounded number of edits
   (annealed over rounds). A critic proposes only edits that are expected to
   transfer; a pruner rejects edits that only fit the probe task. This follows
   RRSI (arXiv 2609.24972), implemented as the shadow round gate described in
   [the implementation note](docs/papers/2609.24972.md).
7. **Attribution.** Probe results are compared against an unchanged baseline on
   the same task and seed. Regressions are attributed to a specific module
   rather than to the loop as a whole; the modular fault-localization idea is
   from ModularRSI (arXiv 2609.14857), implemented as the shadow attribution
   gate in [the implementation note](docs/papers/2609.14857.md). A paired
   evolving/non-evolving comparison guards against misattributed safety
   regressions, following SEABench (arXiv 2609.35596), implemented as the shadow
   paired evaluation in [the implementation note](docs/papers/2609.35596.md).
8. **No self-approval and no silent state.** The loop cannot set its own status,
   edit its own acceptance criteria, or write to the lesson library as
   `adopted`. Lesson status changes stay owner actions.
 9. **Observable edits.** Each proposed edit carries a falsifiable metric
    prediction that is checked against later observations. Regressions are
    visible as verification failures, following Agentic Harness Engineering
    (arXiv 2604.25850), implemented as the shadow ledger in
    [the implementation note](docs/papers/2604.25850.md).
10. **Surviving properties.** Entry screening is not enough: a property must
    still hold after every accumulated edit and when reused in distinct
    contexts, following A Safety in Self-Evolving Agents (arXiv 2610.00093),
    implemented as the shadow survival ledger in
    [the implementation note](docs/papers/2610.00093.md).
11. **Textual gradients.** A failed security task produces a bounded textual
    gradient over instructions, skills or references; repeated gradients are
    accumulated by clustering and committed only under cross-instance consensus,
    following SelfOp (arXiv 2609.22792), implemented as the shadow consensus
    ledger in [the implementation note](docs/papers/2609.22792.md).
12. **Design archives.** Agent designs are reusable artifacts: new designs are
    mutations or combinations of archived ones, and enter the archive only when
    their gains transfer across domains and models, following Automated Design of
    Agentic Systems (arXiv 2408.08435), implemented as the shadow design search in
    [the implementation note](docs/papers/2408.08435.md).
13. **Textual backpropagation.** Critic feedback on a compound system flows back
    through its textual variables — prompts, skills, tools and schemas — so each
    component receives a reviewable gradient, following TextGrad (arXiv 2406.07496),
    implemented as the shadow propagation graph in
    [the implementation note](docs/papers/2406.07496.md).
14. **Search over reasoning and acting.** A bounded tree of reasoning, action and
    reflection nodes is ranked with UCT, environment feedback and discounted value
    backpropagation, following Language Agent Tree Search (arXiv 2310.04406),
    implemented as the shadow search report in
    [the implementation note](docs/papers/2310.04406.md).
15. **Optimization by prompting.** Scored candidate history becomes a natural-language
    optimization prompt, and improving rounds yield bounded next instructions,
    following OPRO (arXiv 2309.03409), implemented as the shadow promotion report in
    [the implementation note](docs/papers/2309.03409.md).
16. **Self-referential prompt evolution.** Task prompts and the mutation prompts that
    change them are both evolved as reviewable populations, following Promptbreeder
    (arXiv 2309.16797), implemented as the shadow breeding report in
    [the implementation note](docs/papers/2309.16797.md).
17. **Self-taught optimizer.** A scored improver program is applied to solver programs and then to
    itself, following STOP (arXiv 2310.02304), implemented as the shadow improvement report in
    [the implementation note](docs/papers/2310.02304.md).
18. **Compiled declarative LM pipelines.** Typed signatures, declarative modules and scored
    demonstrations are compiled into a reviewable text-transformation graph, following DSPy
    (arXiv 2310.03714), implemented as the shadow compilation report in
    [the implementation note](docs/papers/2310.03714.md).
19. **Evolving context playbooks.** Structured bullets accumulate and refine execution feedback
    through generation, reflection and non-destructive curation, following ACE
    (arXiv 2510.04618), implemented as the shadow evolution report in
    [the implementation note](docs/papers/2510.04618.md).
20. **Asymmetric visual memory.** Prediction-error anchors preserve screenshots only for unexpected
    GUI transitions and focus cross-trial distillation on likely failure steps, following AnchorGUI
    (arXiv 2609.15457), implemented as the shadow dual-scale report in
    [the implementation note](docs/papers/2609.15457.md).


A future Loop C PR is acceptable only with:

- a benchmark adapter and a held-out task set, independent of the tasks used to
  propose the edit;
- a baseline run and a candidate run with the same model, seed, budget, and
  judge;
- the judge independent of the subject model, with a falsification battery
  (the existing L3 runner already enforces this);
- per-gate results with denominators, not a single aggregate score;
- a written rollback path and the flag name.

## What the current layers do

- `GET /api/tasks/{id}/outcome` (PR #102) records what a task produced and what
  it cost: findings by disposition and severity, retest verdicts, tokens, tool
  calls, skill misses, wall time.
- `ARTEX_RSI_LESSONS=off|shadow|inject` (PR #104) extracts evidence-gated
  lessons from terminal tasks and, in `inject` mode, appends a code-owned
  data-not-instructions block after the planner and worker system prompts.
  Status stays `candidate`.
- `GET /api/skill-gaps` (PR #106) turns the existing miss ledger into a
  capability backlog.

None of these changes an agent's instructions on its own. Shadow mode exists to
measure whether retrieval helps before any harness edit is attempted.

## Credits

The admission rule (no lesson without cue, action, and evidence) and the
propose/probe/compose shape come from:

> Harness^2: Recursive Agent Harnessing for an Open World.
> Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming,
> Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister. arXiv:2610.14224, 2026.
> Google Research. Apache-2.0. https://github.com/google-research/harness2
>
> The shadow propose/probe/compose analogue implemented here is described in
> [the implementation note](docs/papers/2610.14224.md).

The evidence taxonomy used in the design (task gain, retained gain, improver
gain) and the implementation pointers come from:

> awesome-rsi, lobehub. https://github.com/lobehub/awesome-rsi

Specific ideas referenced above:

- RRSI: Regularized Recursive Self-Improvement of Agent Harnesses,
  arXiv:2609.24972 (annealed edit budget, critic and pruner; local analogue in
  `rrsi/` and [the implementation note](docs/papers/2609.24972.md)).
- ModularRSI: Modular and Generalizable Recursive Harness Self-Improvement,
  arXiv:2609.14857 (module-level fault localization from success/failure
  contrast; local analogue in `modrsi/` and [the implementation note](docs/papers/2609.14857.md)).
- SEABench: Benchmarking Endogenous Misalignment in Self-Evolving Agents,
  arXiv:2609.35596 (paired evolving/non-evolving attribution; local analogue in
  `seabench/` and [the implementation note](docs/papers/2609.35596.md)).
- Agentic Harness Engineering: Observability-Driven Automatic Evolution of
  Coding-Agent Harnesses,   arXiv:2604.25850 (observable edits with predictions verified later; local
  analogue in `harnessobs/` and [the implementation note](docs/papers/2604.25850.md)).
- A Safety in Self-Evolving Agents survey, arXiv:2610.00093 (why properties
  must survive accumulation and cross-context reuse, not just entry screening;
  local analogue in `safeevo/` and [the implementation note](docs/papers/2610.00093.md)).
- SelfOp: An Optimization Algorithm for Self-Improving Security Agents,
  arXiv:2609.22792 (per-instance textual gradients accumulated under cross-instance
  consensus; local analogue in `selfop/` and [the implementation note](docs/papers/2609.22792.md)).
- Automated Design of Agentic Systems, arXiv:2408.08435 (meta-agent search over an
  archive of code-defined agents; local analogue in `adas/` and [the implementation note](docs/papers/2408.08435.md)).
- TextGrad: Automatic "Differentiation" via Text, arXiv:2406.07496 (textual feedback
  backpropagated through compound-system variables; local analogue in `textgrad/` and
  [the implementation note](docs/papers/2406.07496.md)).
- Language Agent Tree Search Unifies Reasoning, Acting, and Planning in Language Models,
  arXiv:2310.04406 (UCT search over reasoning/action/reflection nodes with environment
  feedback and self-reflection; local analogue in `lats/` and
  [the implementation note](docs/papers/2310.04406.md)).
- Large Language Models as Optimizers, arXiv:2309.03409 (scored solution history fed back
  into a natural-language optimization prompt; local analogue in `opro/` and
  [the implementation note](docs/papers/2309.03409.md)).
- Promptbreeder: Self-Referential Self-Improvement Via Prompt Evolution, arXiv:2309.16797
  (task prompts and their mutation prompts evolved together; local analogue in
  `promptbreeder/` and [the implementation note](docs/papers/2309.16797.md)).
- Self-Taught Optimizer (STOP): Recursively Self-Improving Code Generation, arXiv:2310.02304
  (a seed improver improves an input program and then improves itself; local analogue in `stop/` and
  [the implementation note](docs/papers/2310.02304.md)).
- DSPy: Compiling Declarative Language Model Calls into Self-Improving Pipelines, arXiv:2310.03714
  (typed signatures and declarative modules compiled against a metric; local analogue in `dspy/` and
  [the implementation note](docs/papers/2310.03714.md)).
- Agentic Context Engineering: Evolving Contexts for Self-Improving Language Models, arXiv:2510.04618
  (contexts evolve as structured playbooks through generation, reflection and curation; local analogue
  in `ace/` and [the implementation note](docs/papers/2510.04618.md)).
- AnchorGUI: Asymmetric Memory for Dual-Scale Learning in GUI Navigation, arXiv:2609.15457
  (visual evidence is retained for mismatches while expected transitions are compressed; local analogue
  in `anchorgui/` and [the implementation note](docs/papers/2609.15457.md)).

Only ideas are borrowed. ARTEX code is independent Go and Python; no source
from harness2 or the referenced projects is copied.
