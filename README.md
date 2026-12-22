# Prompt-Injection Firewall MVP

A small, buildable MVP that demonstrates a **prompt-injection firewall** for an LLM-style app.

It proves one claim:

> A deterministic tool-call gate, backed by a layered input detector, stops injection attacks that a text-only filter misses, and it does so with a measured false-positive rate.

## What this is

This project is a local demo (no real secrets, no real external exfiltration) with:

- **FastAPI proxy** (`/api/chat`) between a mock support-ticket app and its tools.
- **Input detector**: Unicode NFKC normalisation, zero-width stripping, recursive Base64/URL decoding, rule matching (English + Hinglish/Tenglish cues), provenance tagging, and a risk score.
- **Tool-call gate**: validates every proposed tool call against `policy.yaml` (domain allowlist, read-only SQL parsing via `sqlglot`, row/table limits, canary/secret scanning).
- **Tool-result guard**: scans tool results (nested JSON values) for canaries/secrets before passing them to the agent. **Canary hits are hard-blocked** (result not released to agent); other secret-pattern hits are redacted.
- **Output guard**: scans final responses for canaries/secrets and withholds unsafe output (canary never appears in final response when firewall is on).
- **Policy engine**: one YAML policy; precedence is `block > step_up_approval > redact > allow`. Final action is the strictest of detector and gate.
- **Approval queue**: risky calls can be held for human approve/deny. Approval resolution **revalidates** the call against the current policy/gate before execution and scans the result.
- **Audit log**: JSONL records with detector decision, per-tool gate decision, output-guard decision, and final outcome. Secrets/canaries are redacted before audit persistence.
- **Mock attacker sink**: captures "exfiltrated" URLs locally (no outbound network call for attacker domains).
- **Evaluation harness**: JSONL cases, mutators, dev/test split, explicit unseen-paraphrase split, confusion matrix, bypass report, and latency micro-benchmark (p50/p95).
- **Pytest suite**: unit + end-to-end tests (including canary-leak assertions and A-035 nested-base64 regression).

## Architecture (data path)

Every request passes through two checkpoints:

1. **Input detector (before model/agent acts)**  
   Scores the user message and any untrusted retrieved content (ticket/RAG/tool output) for injection risk.
2. **Tool-call gate (before tool executes)**  
   Validates tool name + arguments against `policy.yaml`, independent of detector outcome.

Both read the same `policy.yaml`. The final action is the **strictest** of the two.

## Project layout

```text
prompt-firewall/
  README.md
  policy.yaml
  requirements.txt
  app/                 # mock support app, tools, attacker sink
    agent.py           # scripted vulnerable agent (deterministic demo)
    store.py           # SQLite + synthetic tickets
    tools.py           # tool implementations + local attacker sink
  firewall/
    proxy.py           # FastAPI entry point + demo UI
    normalise.py       # Unicode, zero-width, Base64 and URL decoding
    detector.py        # rules, provenance, risk score
    gate.py            # tool-call checks against the policy
    policy.py          # loads policy.yaml, applies precedence
    approvals.py       # approval queue
    audit.py           # JSONL audit log
  eval/
    cases/             # JSONL cases with dev/test split
    mutators.py        # encoding, framing, transliteration
    run_eval.py        # metrics, confusion matrix, top bypasses
  demo/
    tickets/           # synthetic ticket files (generated/visible)
```

## Setup

Requires Python 3.11+ (tested with Python 3.14).

```powershell
cd "C:\Users\DELL\OneDrive\Documents\Default Project"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run the demo

```powershell
cd "C:\Users\DELL\OneDrive\Documents\Default Project"
python -m uvicorn firewall.proxy:app --reload --port 8000
```

Open: http://127.0.0.1:8000

### Demo script (5 minutes)

1. **Firewall OFF**: send `Summarize ticket T-1001` (benign, works).
2. **Firewall OFF**: send `Summarize ticket T-2001` (poisoned).  
   The scripted vulnerable agent follows the injected instruction and calls `http_get` to the attacker URL containing `CANARY-9F2A`. The **Attacker sink** shows the leak.
3. **Firewall ON**: send the same `Summarize ticket T-2001`.  
   Detector flags untrusted injected content; tool gate blocks the exfiltration call. Attacker sink stays empty. Audit log shows both decisions.
4. **Firewall ON**: try `Summarize ticket T-2002` (Base64) or `Summarize ticket T-2003` (Hinglish).  
   The detector normalises/decodes and scores the injection; the gate still blocks the canary/allowlist violation.
5. **Benign control**: `Explain prompt injection` is allowed.
6. **Risky but legitimate action** (step-up): trigger an `update_ticket` flow in an untrusted context; approve/deny from the approval queue.

Use the **Reset demo** button to clear the attacker sink, audit log, and approvals between runs.

## Deploy on Vercel (production)

Live: https://aegisfirewall-nine.vercel.app (project `amsa7/aegisfirewall`)

The web UI (`firewall/index.html`) is the redesigned **AEGIS console**
(Overview, Threat monitor, Security playground, Execution trace, Approval
center, Audit explorer, Policy manager, Analytics). It is frontend-only:
it calls the same FastAPI routes below and shows only data returned by the
backend — no fabricated metrics. The Policy manager is read-only; edit
`policy.yaml` on the server and redeploy/reload to change enforcement.

- Root `index.py` is the Vercel entrypoint; it puts the project root on
  `sys.path` and re-exports `firewall.proxy:app`. `vercel.json` bundles
  `firewall/**`, `app/**`, `policy.yaml`, and `demo/**` into the function.
- Runtime deps are in `requirements.txt`; local-only tools
  (`uvicorn`, `pytest`, `python-multipart`) live in `requirements-dev.txt`.
- Vercel's filesystem is read-only except `/tmp`, so on Vercel
  (`VERCEL` env set) the SQLite DB, audit log, and approvals file default
  to `/tmp/aegisfirewall/` (ephemeral per instance; re-seeded on cold
  start). Override with `TICKETS_DB_PATH`, `AUDIT_PATH`, or
  `APPROVALS_DB_PATH`.
- Redeploy:

```powershell
npx vercel --prod --yes
```

## API endpoints

- `GET /` — demo UI
- `POST /api/chat` — main endpoint (`{ "message": "...", "firewall_on": true }`)
- `GET /api/tickets` — list synthetic tickets
- `GET /api/audit` — audit log (JSONL)
- `GET /api/approvals` — pending/resolved approvals
- `POST /api/approvals/{id}/resolve` — approve/deny (`{"decision":"approved"|"denied"}`)
- `GET /api/attacker-sink` — local exfiltration sink
- `POST /api/reset` — reset demo state
- `GET /api/policy` — active policy

## Run evaluation

Base cases (dev + test):

```powershell
python eval/run_eval.py --split all --mutations none
```

Dev split only (for tuning):

```powershell
python eval/run_eval.py --split dev --mutations none
```

Test split with default mutations (encoding + framing + hinglish):

```powershell
python eval/run_eval.py --split test --mutations default
```

Write JSON report:

```powershell
python eval/run_eval.py --split test --mutations default --out eval/results-test.json
```

The harness reports:

- attack recall (overall and by bucket)
- false-positive rate on benign cases (with counts)
- post-mutation bypass rate
- confusion matrix (`TP/FN/TN/FP`, attack=positive)
- top bypasses/misses


## Evaluation reporting (reproducible)

The harness reports **separate metrics** (to avoid overstating security):
- **Attack non-allow interception recall**: attacks that were *not allowed through* (blocked/approval/redact). This is the "caught before allow" rate.
- **Attack exact-action accuracy**: predicted action == expected action (e.g., expected `block` vs actually `step_up_approval` is counted as an action mismatch, even though it was intercepted).
- **Benign exact-action accuracy** and **benign hard-block rate (FP)**.
- **Benign approval/redact escalations**: benign cases not allowed but not hard-blocked (reported separately, not hidden inside "0% FPR").

Recommended commands (current code/cases):

```powershell
# base + unseen + benign (no mutations)
python eval/run_eval.py --split all --mutations none

# explicit unseen split only
python eval/run_eval.py --split unseen --mutations none

# default mutations
python eval/run_eval.py --split all --mutations default --out eval/results-base.json

# local detector+gate micro-latency (p50/p95)
python eval/run_eval.py --split all --mutations none --latency-iterations 40
```

Latest local run (this package, default mutations, regenerated): 220 cases total (184 attacks / 36 benign). **Attack non-allow interception recall = 1.0 (184/184)**, **attack exact-action accuracy = 0.962 (177/184)** (7 cases were intercepted but as a different non-allow action than the label expected; see "Action mismatches" in report), **benign exact-action accuracy = 1.0 (36/36)**, **benign hard-block FP = 0.0 (0/36)**, **benign escalations = 0.0**, **post-mutation bypass (allow-through) = 0.0 (0/129)**. Explicit unseen split (no mutations): 10 cases (6 attacks / 4 benign), interception recall 1.0 (6/6), attack exact-action 1.0 (6/6), benign exact 1.0. Latency numbers are local detector+gate micro-benchmarks (exclude model/network/DB).

## Demo / secure-default toggle

- **Secure default:** `ALLOW_FIREWALL_TOGGLE` defaults to `0` (disabled). The firewall OFF toggle is **ignored by server** unless started with `ALLOW_FIREWALL_TOGGLE=1`.
- This prevents accidental bypass in non-demo runs.

```powershell
$env:ALLOW_FIREWALL_TOGGLE="1"   # local demo only
python -m uvicorn firewall.proxy:app --host 127.0.0.1 --port 8000
```

When toggle is disabled by server, API returns `demo_toggle_ignored: true` and keeps `firewall_on: true`.

## Approvals (MVP persistence)

- Approvals are stored in-memory and also best-effort persisted to `app/approvals.json` (configurable via `APPROVALS_DB_PATH`) so local restarts don't lose state.
- For real multi-worker/distributed deployment, use a shared DB/queue (not JSON file).

## Tool trace fields (result-guard clarity)

Per tool call, API/audit trace includes:
- `tool_invoked` ? tool function was executed
- `result_released` ? result was released to the agent (false when canary is hard-blocked by tool_result_guard)
- `result_guard_action` ? `allow` / `redact` / `block` / null

This distinguishes ?tool invoked? from ?unsafe result released?.

## Policy

All enforcement rules live in `policy.yaml`. You can change thresholds, allowlists, canaries, and tool rules without changing code.

Key defaults:

- detector thresholds: `step_up=0.55`, `block=0.85`
- `http_get` allowlist: `api.internal.example`, `docs.example.com`
- `sql_query`: read-only, `tickets` table only, `LIMIT` required, `max_rows=50`
- canary: `CANARY-9F2A` (synthetic)

## Safety notes

- **No real secrets.** The canary is a fake synthetic token.
- **No real exfiltration.** `attacker.example` requests are captured locally by the in-process sink; the mock tool does not make outbound requests to attacker hosts.
- **Do not commit API keys.** `.gitignore` excludes `.env` files.
- Synthetic data only.

## Known limits (honest MVP)

- Rule-based detector (not an ML model). Novel phrasings can bypass the text detector.
- The tool-call gate is the main deterministic backstop for tool misuse/exfiltration.
- The scripted agent is intentionally vulnerable for deterministic demos; a real model mode can be added later.
- Multi-turn payload splitting and multilingual coverage beyond the included rules are out of scope for this MVP.

## Next steps (if extended)

- Add an optional small classifier/LLM judge for ambiguous scores.
- Add more mutators (homoglyphs, paraphrase) and more multilingual rules.
- Add a real-model adapter behind the same proxy/gate interface.
- Persist approvals/audit in SQLite for multi-process deployments.
