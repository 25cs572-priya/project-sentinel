# Sentinel — AI-powered autonomous operations

> Don't just monitor systems. Make them resilient.

**TRIVORA 2026 · Project Sentinel.** Sentinel watches a (simulated) microservice platform, detects anomalies,
correlates alerts into one incident, asks **Claude** to find the root cause from real evidence, executes a safe
recovery action (or asks a human first), **verifies** the service actually recovered, and learns from the outcome.

| Challenge requirement | Where it lives |
|---|---|
| 3.1 Monitoring | `sentinel/sim.py` (metrics, logs, events), dashboard topology + charts |
| 3.2 Anomaly detection | `sentinel/detect.py` — self-calibrating z-score baselines + operational floors + persistence + memory-exhaustion **forecast** |
| 3.3 Root cause analysis | `sentinel/rca.py` — alert correlation over the dependency graph, evidence bundle, Claude diagnosis, evidence-cited output |
| 3.4 Autonomous response | `sentinel/engine.py`, `sentinel/remediate.py` — risk policy, human approval, audit log, undo |
| 3.5 Recovery verification | `engine._verify` — per-action effectiveness check, fallback to alternative strategy, escalation |
| 3.6 UX | `static/index.html` — topology, incidents, RCA, approvals, timelines, report download |
| 4.x Innovation | predictive detection, multi-agent-style pipeline, dependency mapping, self-healing, knowledge base |
| 5.1 GenAI + evaluation | Claude for RCA/planning; `eval.py` + `tests/` (see `docs/EVAL_RESULTS.md`) |
| 5.2 Cloud | `Dockerfile` → Google Cloud Run (steps below) |

## Run it (no pip install needed, Python 3.9+)

```bash
python server.py                       # http://localhost:8080  (rule-based AI fallback)
# optional: turn on LLM diagnosis with ANY provider (see "Choosing an AI provider")
export ANTHROPIC_API_KEY=sk-ant-...
python server.py
python eval.py --seeds 20              # evaluation -> docs/EVAL_RESULTS.md   (add --llm to score Claude)
python -m unittest discover -s tests -v
python run_demo.py bad_deploy          # headless demo: memory_leak | bad_deploy | traffic_spike | cache_down | db_conn_exhaustion
```

Open the dashboard, click a fault in the **Chaos console**, and watch the incident go
*detect → correlate → diagnose → (approve) → execute → verify → resolved*. One tick = 1 s of wall time = 10 s of simulated time.

## Choosing an AI provider

No key = rule-based analyser. For LLM diagnosis set environment variables, then `python server.py`
(Windows cmd: `set NAME=value`; PowerShell: `$env:NAME="value"`; Mac/Linux: `export NAME=value`).

| Provider | Variables |
|---|---|
| Claude | `ANTHROPIC_API_KEY` |
| Google Gemini | `SENTINEL_LLM_PROVIDER=gemini` `SENTINEL_LLM_API_KEY=...` |
| OpenAI | `SENTINEL_LLM_PROVIDER=openai` `SENTINEL_LLM_API_KEY=...` |
| Groq | `SENTINEL_LLM_PROVIDER=groq` `SENTINEL_LLM_API_KEY=...` |
| OpenRouter | `SENTINEL_LLM_PROVIDER=openrouter` `SENTINEL_LLM_API_KEY=...` |
| Adaption Labs | `ADAPTION_API_KEY=...` (optionally `SENTINEL_MODEL=...`) |
| Local Ollama | `SENTINEL_LLM_PROVIDER=ollama` (run `ollama serve` first) |
| Any OpenAI-compatible server | `SENTINEL_LLM_PROVIDER=custom` `SENTINEL_LLM_BASE_URL=...` `SENTINEL_LLM_API_KEY=...` `SENTINEL_MODEL=...` |

Model names change over time: override with `SENTINEL_MODEL` if a default is rejected. The dashboard badge shows the active provider/model.
Redaction, validation, the rule-based cross-check and the fallback apply to every provider.

## Architecture

```mermaid
flowchart LR
  subgraph Env[Controlled environment - simulated platform]
    GW[gateway] --> AU[auth] & OR[orders]
    AU --> DB[(db)] & CA[(cache)]
    OR --> DB & PA[payments] & CA
    PA --> DB
  end
  Env -- metrics / logs / events --> DET[Anomaly detector<br/>baselines + forecast]
  DET -- alerts --> COR[Correlator<br/>dependency graph]
  COR -- incident --> RCA[RCA<br/>evidence bundle + redaction]
  RCA <--> LLM[Claude API]
  RCA -- diagnosis + plan --> POL{Policy guard<br/>risk, confidence, mode, circuit breaker}
  POL -- low risk --> EXE[Executor]
  POL -- high risk --> HUM[Human approval]
  HUM --> EXE
  EXE --> Env
  EXE --> VER[Verifier]
  VER -- recovered --> KB[(Knowledge base)]
  VER -- failed --> RCA
  KB --> RCA
  ALL[Audit log] -.- POL & EXE & VER
```

Full details, data flow, safeguards, reliability/scaling/cost: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
Demo walkthrough: [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).

## How AI is used (and kept honest)

1. **Claude as the diagnostician.** It receives a compact JSON evidence bundle (alerts, metric baselines vs. now,
   WARN/ERROR logs, deploy/restart events, dependency graph, similar past incidents) and returns structured JSON:
   root-cause service, cause type, explanation, confidence, **evidence items that each cite a real record id**, and an
   ordered list of recovery actions.
2. **Validation, not trust.** Output is schema-checked; actions must be on the allow-list and target real services;
   evidence citing ids that do not exist is dropped (hallucination guard) and lowers the groundedness score.
3. **Independent cross-check.** A rule-based analyser diagnoses the same incident. If the two disagree, confidence is capped and
   *every* action requires human approval.
4. **Graceful degradation.** No API key, timeout, malformed output → rule-based analyser takes over; the incident still resolves.
5. **Responsible data handling.** Emails, IPs, tokens and JWTs are redacted from logs *before* anything leaves the process
   (demo logs deliberately contain them; the UI shows the redaction count).

## Safeguards

* Actions are limited to a 4-item allow-list and validated against live state (e.g. no rollback without a previous version).
* **Autonomy modes**: `Auto-heal` (low-risk autonomous, high-risk needs approval) · `Assist` (all need approval) · `Observe` (recommend only).
* High-risk = rollback, restart of a stateful service (db). Low confidence or AI/rules disagreement also forces approval.
* Circuit breaker: max 3 actions per incident and per service per window. Undo for scale-out and rollback.
* Append-only audit trail (`data/audit.jsonl`) of every decision, human or machine. Optional `SENTINEL_ADMIN_TOKEN` protects all write endpoints.
* Executors only touch the simulated environment — recovery runs only where we are authorised.

## Deploy to the cloud (Google Cloud Run)

```bash
gcloud auth login && gcloud config set project YOUR_PROJECT_ID
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com secretmanager.googleapis.com

# optional: store the Claude key as a secret
printf '%s' 'sk-ant-...' | gcloud secrets create anthropic-key --data-file=-
# (grant the Cloud Run service account roles/secretmanager.secretAccessor if prompted)

gcloud run deploy sentinel --source . --region asia-south1 --allow-unauthenticated \
  --min-instances 1 --max-instances 1 --no-cpu-throttling --memory 512Mi \
  --set-env-vars SENTINEL_ADMIN_TOKEN=choose-a-password,SENTINEL_DATA=/tmp/sentinel-data \
  --set-secrets ANTHROPIC_API_KEY=anthropic-key:latest      # drop this line to run without Claude
```
Open the printed URL, type the admin token in the header box, and inject a fault.
`--min-instances 1 --no-cpu-throttling` keeps the background monitoring loop alive; `--max-instances 1` because the demo state lives in memory.
Any container host works (Render, Railway, Fly.io, AWS App Runner): build the `Dockerfile`, expose `$PORT`, set the same env vars.

| Env var | Purpose | Default |
|---|---|---|
| `ANTHROPIC_API_KEY` / `SENTINEL_LLM_API_KEY` + `SENTINEL_LLM_PROVIDER` | enable LLM diagnosis | unset → rule-based |
| `SENTINEL_MODEL` | model id | `claude-sonnet-4-6` |
| `SENTINEL_ADMIN_TOKEN` | required header `X-Admin-Token` on all POSTs | unset (open) |
| `SENTINEL_MODE` | `auto` / `assist` / `observe` | `auto` |
| `TICK_SECONDS` | wall seconds per simulation tick | `1.0` |
| `SENTINEL_DATA` | where audit log + knowledge base are written | `data` |

## Honest limitations

* The monitored platform is a **simulation** (that is what makes recovery safe and reproducible). The `Executor` interface in
  `remediate.py` is the seam where a Docker/Kubernetes executor and a Prometheus/OpenTelemetry ingester would plug in.
* Evaluation faults are authored by us; the rule-based analyser was written for the same fault families, so its 100 % scores
  prove the *pipeline* is consistent, not that it generalises. Use `python eval.py --llm` to measure Claude separately.
* The 25-minute manual-MTTR baseline is a modelled assumption, not a measurement.
* On Cloud Run the audit log / knowledge base live on ephemeral disk; a restart resets them (swap for Firestore/Cloud SQL to persist).

## Disclosures (rules §7)

Python standard library only (no third-party packages). Optional Anthropic Claude API for diagnosis. Built with the help of
an AI assistant (Claude) as permitted by the event guidelines. All code was written for this hackathon.
