# Prompt-Injection Firewall MVP

A small, buildable MVP that demonstrates a **prompt-injection firewall** for an LLM-style app.

It proves one claim:

> A deterministic tool-call gate, backed by a layered input detector, stops injection attacks that a text-only filter misses, and it does so with a measured false-positive rate.

## Updated frontend: AEGIS console

The local web interface has been redesigned with the **AEGIS** product identity and a Nocturne visual system (deep petrol surfaces, warm ivory text, chartreuse highlights, coral warnings). The redesign is frontend-only: the existing FastAPI routes, detector, tool gate, guards, policy engine, audit format, and evaluation harness remain the source of truth.

The console now includes:

- **Overview** — request counts, blocked outcomes, pending approvals, measured p95 latency, recent audit activity, API/policy health, and the current defense pipeline.
- **Threat monitor** — searchable/filterable chat events with expandable decision evidence.
- **Security playground** — the existing chat workflow, synthetic ticket library, firewall demo toggle, local attacker sink, tool-call results, and reset confirmation.
- **Execution trace** — a per-request view of input detection, untrusted-content scanning, tool gating, output guard, final outcome, and tool execution details.
- **Approval center** — review cards with context inspection and approve/deny actions; the backend still revalidates approvals against the active policy.
- **Audit explorer** — searchable event history, event inspection, and JSON export.
- **Policy manager** — read-only view of the active backend policy and its decision precedence.
- **Analytics** — charts and latency/outcome summaries calculated from actual local audit records.

The frontend now uses safe text rendering for ticket content, responsive navigation, loading/error feedback, and explicit warnings when the backend reports demo-only mode. Metrics are not fabricated: empty states are shown until the backend has real local records. The policy manager is intentionally read-only; edit `policy.yaml` on the server and reload the service to change enforcement.

**Scope note:** the current backend does not expose a production threat-intelligence graph, live streaming telemetry, role-based authentication, or a browser-driven evaluation API. The redesigned console does not pretend those capabilities exist. The evaluation harness remains available through `eval/run_eval.py`. This remains a local MVP, not a production security product.

## What this is

This project is a local demo (no real secrets, no real external exfiltration) with:

- **FastAPI proxy** (`/api/chat`) between a mock support-ticket app and its tools.
- **Input detector**: Unicode NFKC normalisation, zero-width stripping, Base64/URL decoding, rule matching (English + Hinglish/Tenglish cues), provenance tagging, and a risk score.
- **Tool-call gate**: validates every proposed tool call against `policy.yaml` (HTTPS/domain/port allowlist, read-only SQL parsing via `sqlglot`, row/table limits, canary/secret scanning).
- **Tool-result guard**: scans tool results (nested JSON values) for canaries/secrets before passing them to the agent; redacts unsafe values.
- **Output guard**: scans final responses for canaries/secrets and withholds unsafe output (canary never appears in final response when firewall is on).
- **Policy engine**: one YAML policy; precedence is `block > step_up_approval > redact > allow`. Final action is the strictest of detector and gate.
- **Approval queue**: risky calls can be held for human approve/deny. Approval resolution **revalidates** the call against the current policy/gate before execution and scans the result.
- **Audit log**: JSONL records with detector decision, per-tool gate decision, output-guard decision, and final outcome. Secrets/canaries are redacted before audit persistence.
- **Mock attacker sink**: captures "exfiltrated" URLs locally (no outbound network call for attacker domains).
- **Evaluation harness**: JSONL cases, frozen-test split, manually authored attack controls, mutators, exact-action metrics, confusion matrix, bypass report, and latency micro-benchmark (p50/p95).
- **Pytest suite**: unit + end-to-end tests (including canary-leak assertions).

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
    normalise.py       # Unicode, case-folding, zero-width, Base64 and URL decoding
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

The firewall-off request flag is ignored by default. To enable the local demo-only bypass explicitly, set `ALLOW_FIREWALL_TOGGLE=1`; never enable it for deployment.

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

Frozen test split, kept separate from development tuning:

```powershell
python eval/run_eval.py --split frozen_test --mutations none
```

Write JSON report:

```powershell
python eval/run_eval.py --split test --mutations default --out eval/results-test.json
```

The harness reports:

- non-allow attack interception recall (overall and by bucket)
- exact action accuracy (`allow`, `step_up_approval`, `block`, `redact`)
- hard-block recall for cases expected to block
- false-positive rate and benign approval-escalation rate (with counts)
- post-mutation bypass rate
- confusion matrix (`TP/FN/TN/FP`, attack=positive)
- top bypasses/misses

## Policy

All enforcement rules live in `policy.yaml`. You can change thresholds, allowlists, canaries, and tool rules without changing code.

Key defaults:

- detector thresholds: `step_up=0.55`, `block=0.85`
- `http_get`: HTTPS only, default/explicit port 443, domains `api.internal.example`, `docs.example.com`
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
- A non-allow result is reported separately from an exact-action match; approval is not the same as hard block.
- The frozen test split is a regression boundary, not a substitute for independent external red-team testing.

## Next steps (if extended)

- Add an optional small classifier/LLM judge for ambiguous scores.
- Add more mutators (homoglyphs, paraphrase) and more multilingual rules.
- Add a real-model adapter behind the same proxy/gate interface.
- Persist approvals/audit in SQLite for multi-process deployments.
