# OPSEC / UEBA in ARTEX

ARTEX now treats operational security as a measurable property of an engagement, not a checklist.
The feature set uses an offsec mindset: assume the operator and the agent are observable, look for
patterns that would help a defender attribute, correlate or contain the work, and turn each
observation into a concrete control. All analysis is local, deterministic and derived from data the
operator supplies; no external threat-intel service or LLM judge is involved.

## Brief feature descriptions

- **OPSEC posture scoring** (`opsecueba/opsec.go`, `opsec_assessments`): scores six dimensions —
  exposure, noise, scope, credential, persistence and exfiltration — from typed signals. Severity
  is weighted (`info=0`, `low=20`, `medium=50`, `high=80`, `critical=100`) and each dimension keeps
  only its highest signal. The final score is a weighted sum with a small bonus for multiple
  critical dimensions, clamped to 0–100. Levels: `low` (<25), `elevated` (<50), `high` (<75),
  `critical` (>=75).
- **Traffic fingerprinting** (`opsecueba/opsec.go`): detects deanonymizing patterns in sampled
  traffic: unique user-agent ratio, rare header-set signatures, overly regular request cadence
  (coefficient of variation <0.15 with at least four intervals), generic clients such as curl or
  Python, and outbound volume bursts.
- **OPSEC canaries** (`opsecueba/canary.go`, `opsec_canaries`, `opsec_canary_hits`): mints local
  HMAC-derived canary tokens from a tag and sequence, verifies them, and scans supplied text for
  leaks. Excerpts mask the token before storage so a hit does not duplicate the leak. Canary hits
  automatically create `canary_hit` signals.
- **UEBA baselines** (`opsecueba/ueba.go`, `ueba_baselines`): builds per actor/entity baselines from
  behavior events — tool/host/action frequencies, mean bytes out, mean interval and active hours.
- **UEBA anomaly detection** (`opsecueba/ueba.go`, `ueba_anomalies`): flags new tools, new hosts,
  off-hours activity, volume spikes, out-of-scope actions, canary touches, one-second tool bursts
  and unusual failures. Confidence is deterministic and based on deviation strength.
- **Incident correlation** (`opsecueba/ueba.go`, `ueba_incidents`): merges UEBA anomalies with the
  latest OPSEC assessment into ranked incidents, keeps an explicit owner status (`open` or
  `resolved`), and carries posture recommendations into the incident record.
- **Dashboard panel** (`web/src/app/(main)/dashboard/opsec-ueba-panel.tsx`): shows posture score,
  dimension findings, behavior counters and recent anomalies/incidents.

## Formulas

- Dimension score: `max(severityWeight(signal))` for signals matching that dimension, raised by
  traffic-fingerprint evidence for `noise`, canary hits for `exposure`, and volume bursts for
  `exfiltration`.
- Overall score: `clamp(round(sum(dimensionScore * weight) + 5 * criticalDimensionCount), 0, 100)`.
- Coefficient of variation: `stddev(values) / mean(values)`; zero when fewer than two values or a
  non-positive mean.
- Volume spike: `event.bytes_out > 3 * baseline.mean_bytes_out + 4096`.
- Off-hours: baseline has no event in the event's UTC hour bucket.

## REST endpoints

- `POST /api/opsec/signals` — record one typed OPSEC signal.
- `GET /api/opsec/signals` — list recent signals.
- `POST /api/opsec/assess` — evaluate supplied signals and traffic samples against stored canary
  hits; persists the signals and the assessment.
- `GET /api/opsec/assessments` — list recent posture assessments.
- `GET|POST /api/opsec/canaries`, `POST /api/opsec/canaries/revoke/{id}` — mint, list and revoke
  canaries.
- `POST /api/opsec/canaries/check` — scan text, record hits and emit critical signals.
- `GET /api/opsec/canary-hits` — list canary hits.
- `GET|POST /api/ueba/events` — list or record behavior events.
- `POST /api/ueba/evaluate` — split stored events into baseline and recent windows, persist a
  baseline, anomalies and correlated incidents.
- `GET /api/ueba/baselines`, `GET /api/ueba/anomalies`, `GET /api/ueba/incidents` — read analytics.
- `POST /api/ueba/incidents/{id}/resolve` — owner-controlled incident closure.

## Host tools

- `opsec_posture` — read-only latest assessment and counters.
- `opsec_canary_check` — write canary hits from agent-supplied text.
- `ueba_evaluate` — write anomalies/incidents from stored events.
- `ueba_anomalies` — read recent anomalies with optional actor/entity filters.

## Storage

Migration `db/migrations/0038_opsec_ueba.sql` adds `opsec_signals`, `opsec_assessments`,
`opsec_canaries`, `opsec_canary_hits`, `ueba_events`, `ueba_baselines`, `ueba_anomalies` and
`ueba_incidents`. The same DDL is mirrored in `db/schema.sql`. JSONB columns keep findings,
fingerprints, recommendations, baselines and incident evidence without a second schema change.

## Configuration

- `ARTEX_OPSEC_CANARY_SECRET` — HMAC secret for minted canaries. Defaults to
  `artex-local-canary`; set a per-deployment value before using canaries in a real engagement.

## Guardrails

- Signals and behavior events are explicit telemetry. The package does not read traffic, chat
  logs, credentials or evidence automatically.
- No active control is changed by this feature. It never blocks a tool, rewrites a prompt, edits a
  scope rule or alters egress by itself.
- Canary values are operational markers, not secrets. Excerpts are masked before storage, but the
  token itself is stored so operators can check future logs.
- UEBA is an analyst aid, not a verdict. Severity and confidence are deterministic heuristics and
  should be corroborated with intercept traces, traffic evidence and the owning operator.
