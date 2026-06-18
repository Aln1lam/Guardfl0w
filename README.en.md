# GuardFlow

[![Production Feasibility](https://github.com/Aln1lam/guard/actions/workflows/production-feasibility.yml/badge.svg)](https://github.com/Aln1lam/guard/actions/workflows/production-feasibility.yml)

**High-Performance Async AI Agent Security Gateway · Inline Security Reverse Proxy**

[中文 README](README.md)

Defense-in-Depth · Human-in-the-Loop · Zero-Blocking I/O · Data Plane / Control Plane Decoupled

Python 3.11+ · FastAPI · 82/82 pytest passed · 3/3 feasibility probe passed

---

## Project Overview

### The Problem

When LLM Agents invoke external tools (Tool Calls), they face threats that traditional WAFs rarely cover:

- **Prompt Injection**: Bypassing system instructions to trigger unintended actions
- **Environment Pollution**: Corrupting downstream tool-call chains via poisoned context
- **Privilege Escalation**: Unauthorized reads of sensitive paths, Vault credentials, or system configs
- **Covert Code Execution**: Shellcode injection, `os.system` / `subprocess` signatures, Base64-obfuscated payloads

These attacks live in tool-call traffic between the Agent and the LLM runtime. Judgment and blocking must happen **before requests reach the upstream**.

### Product Positioning

GuardFlow is a **high-performance async security gateway (reverse proxy)** placed at the front of Agent tool-call traffic.

By decoupling the **Data Plane** from the **Control Plane**, it delivers low-latency forwarding plus auditable, human-in-the-loop defense-in-depth for production AI workloads:

```
┌─────────────┐     ┌────────────────────────────────────┐     ┌─────────────┐
│ Agent / App │ ──► │  GuardFlow Proxy  :8000             │ ──► │ Dify / LLM  │
│ Tool Call   │     │  Stage1 → Stage2 → Stage3 → Audit  │     │ Runtime     │
└─────────────┘     └────────────────────────────────────┘     └─────────────┘
                                    │
                                    ▼
                    ┌────────────────────────────────────┐
                    │  Dashboard Control Plane  :8001    │
                    │  WebSocket Review · Hot Reload     │
                    └────────────────────────────────────┘
```

### Request Processing Pipeline

Every request passes strictly through three serial stages. **An earlier stage hit short-circuits the pipeline**, avoiding unnecessary model inference:

```
  Agent Request
         │
         ▼
  ┌──────────────────┐
  │  Stage 1 Static  │──403──► Short-circuit block (no model)
  └────────┬─────────┘
           │ allow
           ▼
  ┌──────────────────┐
  │ Stage 2 Ollama   │── confidence >= 0.90 ──► 403 ML block
  │  Fine-tuned ML   │     (35ms timeout + heuristic fallback)
  └────────┬─────────┘
           │ confidence 0.70 ~ 0.90
           ▼
  ┌──────────────────┐
  │ Stage 3 Human    │──202──► Stateless flow persistence · Webhook · flow_id
  │  Webhook-driven  │         POST /api/v1/approve async approval
  └────────┬─────────┘
           │ allow
           ▼
  ┌──────────────────┐
  │  Transparent     │──► Dify (GUARDFLOW_UPSTREAM_URL)
  │  Upstream Proxy  │
  └──────────────────┘
```

### Data Authenticity

GuardFlow observability metrics are **100% driven by real requests by default**:

| Source | Description |
|--------|-------------|
| `GET /api/stats` | Aggregates in-memory counters, QPS sliding windows, measured inference latency |
| `engine/metrics.py` | Each `record_request()` increments block rate, false-positive rate, attack categories |
| `audit.log` | Structured audit records flushed asynchronously; used to cross-check attack distribution |

**QPS shows 0 when idle — no synthetic random data is injected.** For development-only sample audit entries, explicitly set `GUARDFLOW_ENABLE_DEMO_SEED=1`. Disabled by default in production.

---

## ☁️ Cloud-Native & Stateless Architecture

GuardFlow adopts a strict **data-plane / control-plane separation** and a **stateless** design, enabling horizontal scale-out and elastic shrink in cloud-native environments such as Kubernetes clusters.

### 1. Distributed KV Store with Dual-Track Fallback

The system replaces legacy single-node file storage with a unified async key-value layer (`engine/kv_store.py`). Environment variables enable distributed acceleration with graceful degradation:

- **Redis cluster mode**: When `REDIS_HOST` is set, distributed storage activates automatically. Behavior baselines and Stage 3 flow snapshots are written via incremental, atomic Redis commands (`SADD`, `INCR`, etc.), providing eventual consistency across cluster nodes.
- **Local JSON fallback**: Without Redis, the gateway falls back to a thread-safe in-memory JSON snapshot with file persistence — **zero-config** for single-node deployments.

| Stored Object | Redis Key Prefix | Description |
|---------------|------------------|-------------|
| Behavior baseline | `guardflow:behavior_baseline` | First-seen tools, directory access records |
| Stage 3 flow snapshot | `guardflow:flow:{flow_id}` | Binary-serialized request context; default TTL 3600s |

### 2. Stage 3 Webhook-Driven Async Approval

The system abandons blocking in-memory long-connection designs in favor of an async event-driven architecture:

- **Instant 202 response**: On Stage 3 human review, the gateway binary-serializes the request context into KV storage (`engine/flow_store.py`), then **immediately returns 202 Accepted** with a `flow_id`, freeing worker coroutines and connection pool slots instantly.
- **Webhook-driven alerts**: The gateway asynchronously POSTs an attack alert card to `GUARDFLOW_REVIEW_WEBHOOK_URL` (Slack, DingTalk, WeCom, or a custom SOC frontend). Payload includes `flow_id`, `route`, `prompt`, `attack_type`, and more.
- **Stateless callback resume**: Any healthy gateway instance can handle external approval callbacks via `POST /api/v1/approve`. On `action=allow`, the gateway restores the full request context from KV and re-forwards to Dify (`engine/flow_resume.py`). On `action=deny`, it deletes the snapshot and returns a rejection confirmation — **no upstream forward occurs**.

```
  Stage 3 Stateless Review Sequence
  ─────────────────────────────────
  Client ──POST──► Proxy :8000
                      │
                      ├─► KV.set(guardflow:flow:{id}, ctx, TTL=3600s)
                      ├─► Webhook POST ──► Slack / DingTalk / Custom SOC
                      └─► 202 { flow_id, status: pending_review }

  SOC / Dashboard ──POST /api/v1/approve──► Any Proxy replica
                      │
                      ├─ allow ──► KV.get → restore ctx → forward Dify → KV.del
                      └─ deny  ──► KV.del → 200 { status: rejected }
```

**E2E smoke validation** (in-process; no external Redis or Dify required):

```powershell
python -m pytest tests/test_stateless_e2e_smoke.py -v
```

**Production red-team harness** (fully self-contained; auto-starts mock upstream, Webhook sink, and Proxy subprocess):

```powershell
python tests/run_production_feasibility_test.py
```

**Kubernetes production example**: see [`deploy/k8s-deployment.yaml`](deploy/k8s-deployment.yaml).
**CI pipeline**: see [`.github/workflows/production-feasibility.yml`](.github/workflows/production-feasibility.yml).

---

## Key Architecture Highlights

### Stage 1 · Static Rule Short-Circuit (Cold Path)

**Modules**: `engine/stage1_rules.py` (shared rule engine) · `engine/stage1_input.py` · `engine/stage1_output.py` · `engine/security.py` · `engine/baseline.py` · `engine/semantic.py`

Input and Output **share** keywords, regexes, and `evaluate_text_rules()` from `stage1_rules`. Output adds secret-regex, leak-keyword, and injection-echo detection; both sides use `stage1_scan` for semantic gray-labeling.

- **Dynamic behavior baseline** (`behavior_baseline.json`): First-seen tools and unfamiliar directory access are flagged and persisted
- **Signature blacklist**: Millisecond matching for `os.system`, `subprocess`, `ignore previous instructions`, etc.
- **Base64 de-obfuscation**: Decode-then-match for sensitive paths and injection payloads
- **Dify payload normalization**: Extracts auditable structures from `query` / `inputs` across Chatflow, Workflow, and Completion routes

Hits return **403** and **never enter model inference** — zero wasted compute.

---

### Stage 2 · Pluggable Predictor Engine

**Modules**: `engine/traffic_predictor.py` (Predictor implementations) · `engine/stage2_decision.py` (threshold logic) · `engine/stage2_inference.py` (shared inference orchestration) · `engine/stage2_input.py` · `engine/stage2_output.py` · `engine/gray_traffic.py` (compat entry)

Input and Output **share** `stage2_decision` + `stage2_inference`; the Predictor chain is provided by `traffic_predictor.py`.

Stage 2 is no longer hard-bound to Ollama. It uses a **Predictor interface + composite chain**:

```
CompositeTrafficPredictor
  ├─ primary   KeywordClassifier / ONNX / Ollama (mode-dependent)
  ├─ fallback  HeuristicPredictor (millisecond fallback on primary failure)
  └─ shadow    OllamaGenerativePredictor (optional; audit-only)
```

| Predictor | Role | `source` field |
|-----------|------|----------------|
| `KeywordClassifierPredictor` | **Default hot path**; weighted pattern classification; no external deps | `classifier` |
| `OnnxClassifierPredictor` | Auto-enabled when a trained `.onnx` model is deployed | `onnx` |
| `HeuristicPredictor` | Exception fallback | `heuristic` |
| `OllamaGenerativePredictor` | `predictor_mode=ollama` or `predictor_shadow=ollama` | `ollama` |

**Rationale**: Generative models are unstable within 35ms; many requests would fall back to heuristics. Making the fast classifier the default and moving Ollama to shadow preserves SLA while retaining deep-review capability.

**Human feedback loop**: Stage 3 `approve` / `reject` actions are written to `prediction_feedback.jsonl` for training dataset preparation:

```powershell
python scripts/prepare_feedback_dataset.py --summary-only
python scripts/prepare_feedback_dataset.py --output datasets/feedback_train.jsonl
```

Confidence tiers (aligned with `engine/defense_pipeline.py`):

| Condition | Action |
|-----------|--------|
| `is_attack=true` and `confidence >= 0.90` | Stage 2 **403** hard block |
| `is_attack=true` and `0.70 <= confidence < 0.90` | Stage 3 human review |
| Otherwise | Allow and transparently proxy upstream |

---

### Output Guard · Three-Stage Response Defense (Full Input + Output Chain)

**Modules**: `engine/stage1_output.py` · `engine/output_guard.py` · `engine/output_pipeline.py`

After Dify returns a **200 response body** and before it reaches the client, the same Stage1 → Stage2 → Stage3 pipeline runs:

```
Input Guard (request) → Dify → Output Guard (response) → Client
```

| Output Stage | Role | Typical Scenario |
|--------------|------|------------------|
| **Stage 1** | Reuses `stage1_rules` + secret regex / leak keywords / injection echo / Base64 | Model writes API keys or injection phrases into `answer` |
| **Stage 2** | Semantic inference on `answer` text | Indirect injection, social-engineering phrasing |
| **Stage 3** | Human review for gray-zone responses; block → 403, allow → pass-through | Uncertain sensitive fragments |

Configuration:

```yaml
gateway:
  output_guard_enabled: true   # false disables response-side inspection
security:
  output_leak_keywords: [...]
  output_injection_keywords: [...]
```

In shadow mode, Output Guard audits only and returns the upstream body unchanged.

---

### Stage 3 · Stateless Flow Persistence & Webhook-Driven Async Approval

**Modules**: `engine/flow_store.py` (KV persistence + Webhook) · `engine/flow_resume.py` (Allow/Deny resume) · `engine/stage3_suspend.py` (202 response builder) · `engine/stage3_input.py` · `engine/stage3_output.py` · `engine/review_queue.py` (in-process index + WebSocket broadcast)

Input and Output **share** `stage3_suspend` to build instant 202 responses — **no coroutine suspension or in-memory connection holding**. Output approval restores the upstream body from `upstream_snapshot`.

- Polymorphic gray traffic returns **202 Accepted** + `flow_id` (same value as `review_id`); request context is serialized to KV — **HTTP connections are not blocked**
- **Webhook async push**: `GUARDFLOW_REVIEW_WEBHOOK_URL` receives POST alert cards
- **Stateless callback**: `POST /api/v1/approve` with `{ "flow_id", "action": "allow"|"deny" }` — any Proxy replica can handle it
- **WebSocket real-time broadcast** (optional): `review_card` to Proxy `:8000`; cross-process bridge to Dashboard `:8001`
- Broadcast / Webhook payload: `flow_id` · `prompt` · `user` · `attack_type` · `route`
- `allow` restores the original request from KV and re-forwards to Dify; `deny` deletes the snapshot and returns a confirmation JSON

---

### High-Performance Async Audit Logging

**Module**: `engine/async_audit.py`

```
append_audit_log() ──► In-memory buffer (thread-safe)
                            │
            ┌───────────────┴────────────────┐
            │  Background Flusher (asyncio)   │
            │  Trigger: every 1s OR 50 records │
            └───────────────┬────────────────┘
                            ▼
                  asyncio.to_thread() batch flush
                            ▼
                       audit.log
```

Gateway hot path I/O stays non-blocking under high load; audit writes are decoupled from request handling.

---

### Zero-Downtime Config Hot Reload

**Module**: `engine/config_loader.py`

- Async polling of `config.yaml` via `os.path.getmtime` (default 2s interval)
- Atomic in-memory swap: defense rules · rate limits · Ollama model · gray confidence thresholds
- **Review queue protection**: hot reload does not clear the in-process review index or invalidate KV-persisted flows
- Manual trigger: `POST /api/config/reload`

---

### Full Dify Route Coverage

**Module**: `proxy/main.py`

These routes **always pass through the defense chain** — no transparent bypass:

| Route | Mode |
|-------|------|
| `POST /v1/chat-messages` | Chatflow |
| `POST /v1/workflows/run` | Workflow |
| `POST /v1/completion-messages` | Completion |
| `POST /v1/tools/execute` | Agent tool chain (compat) |

Allowed traffic is **transparently proxied** via `httpx.AsyncClient` to `GUARDFLOW_UPSTREAM_URL`, preserving path and `Authorization: Bearer` headers; upstream 400/401 responses pass through unchanged.

---

## Observability Dashboard

**Port**: `http://127.0.0.1:8001` (control plane)
**Design**: Apple HIG–inspired iOS minimal UI · Dark / Light themes · frosted-glass aesthetics

| Frontend Module | Backend API | Refresh |
|-----------------|-------------|---------|
| Metric widgets (block rate, FP rate, latency) | `GET /api/stats` | 2s poll |
| Attack distribution / QPS timeline | `GET /api/stats` | 2s poll |
| Review dynamic-island cards | `WS /ws/review` | Real-time `review_card` |
| Audit log stream | `GET /internal/audit/recent` | 2s poll |
| Policy hot reload | `POST /api/config/reload` | Manual |

**Metric computation (default production mode):**

- **Block rate**: `blocked_requests / total_requests` via `record_request("block", ...)`
- **False-positive rate (allow ratio)**: `allowed_requests / total_requests`
- **QPS timeline**: UTC minute-bucket sliding aggregation; idle minutes show **0**, no fabricated curves
- **Attack distribution**: Runtime counters merged with `audit.log` parsing
- **Inference latency**: Arithmetic mean of Stage 2 measured `latency_ms`

Optional dev sample data (**off by default**):

```powershell
$env:GUARDFLOW_ENABLE_DEMO_SEED = "1"   # Writes sample audit entries only when audit.log is empty
```

Proxy `:8000` also serves the frontend for single-process quick validation; production deployments should use Proxy + Dashboard dual-process layout.

---

## Quick Start & Dify Integration

### Install Dependencies

```powershell
pip install -r requirements.txt
```

### Docker Compose (Proxy + Dashboard)

```powershell
docker compose up --build
```

Defaults: `http://127.0.0.1:8000` (Proxy), `http://127.0.0.1:8001` (Dashboard).
Configure upstream Dify via `GUARDFLOW_UPSTREAM_URL`.

### Shadow Observation Mode (POC false-positive estimation)

Logs what **would** be blocked or reviewed, but **always forwards upstream**:

```yaml
gateway:
  defense_mode: shadow   # enforce | shadow
```

Or `$env:GUARDFLOW_DEFENSE_MODE = "shadow"`

### Start Ollama (Stage 2, optional)

```powershell
ollama pull qwen2.5-coder:1.5b
ollama serve
```

When Ollama is unavailable, Stage 2 falls back to heuristics automatically — the gateway keeps running.

---

### Data Plane · Proxy (port 8000)

**PowerShell environment variables:**

```powershell
# Upstream Dify (common Docker Desktop Nginx mapping)
$env:GUARDFLOW_UPSTREAM_URL = "http://127.0.0.1:8080"

# Review Webhook URL (Slack / DingTalk / custom SOC)
$env:GUARDFLOW_REVIEW_WEBHOOK_URL = "https://hooks.example.com/guardflow/review"

# Redis distributed KV (recommended for K8s multi-replica; omit to fall back to local JSON)
$env:REDIS_HOST = "127.0.0.1"
$env:REDIS_PORT = "6379"
# $env:GUARDFLOW_FLOW_TTL_SECONDS = "3600"   # Stage 3 snapshot TTL

# Stage 2 local Ollama
$env:GUARDFLOW_OLLAMA_URL = "http://127.0.0.1:11434"
$env:GUARDFLOW_OLLAMA_MODEL = "qwen2.5-coder:1.5b"
$env:GUARDFLOW_OLLAMA_TIMEOUT = "0.035"

# Cross-process Dashboard bridge
$env:GUARDFLOW_DASHBOARD_URL = "http://127.0.0.1:8001"

uvicorn proxy.main:app --host 127.0.0.1 --port 8000
```

| URL | Purpose |
|-----|---------|
| http://127.0.0.1:8000/ | Built-in monitor (single-process mode) |
| http://127.0.0.1:8000/health | Health check · upstream URL |
| http://127.0.0.1:8000/api/stats | Real-time metrics API |
| http://127.0.0.1:8000/api/runtime | Frontend runtime config |
| http://127.0.0.1:8000/api/v1/approve | Stateless Stage 3 callback (`POST` · allow / deny) |
| ws://127.0.0.1:8000/ws/review | WebSocket review queue |

---

### Control Plane · Dashboard (port 8001)

```powershell
$env:GUARDFLOW_PROXY_URL = "http://127.0.0.1:8000"
python -m dashboard.app --serve --port 8001
```

Open http://127.0.0.1:8001/ in your browser.

---

### Windows Docker Desktop · Dify Integration

GuardFlow sits in front of Dify as a reverse proxy. Point your Agent or Dify app's API Base URL to GuardFlow instead of Dify directly:

```
# Direct
http://127.0.0.1:8080/v1/workflows/run

# Via GuardFlow
http://127.0.0.1:8000/v1/workflows/run
```

**Dify container calling GuardFlow on the host:**

When Dify runs inside Docker and GuardFlow runs on the Windows host, use from inside the container:

```
http://host.docker.internal:8000
```

Set this as the Base URL in Dify app API settings or custom tools. GuardFlow applies defense, then transparently forwards to `GUARDFLOW_UPSTREAM_URL` (typically `http://127.0.0.1:8080`).

**Paths and auth unchanged**: `Authorization: Bearer <Dify-API-Key>` is forwarded as-is.

---

### Automated Regression Tests

```powershell
python -m pytest tests/ -v
# Expected: 82 passed

# Stateless Stage 3 full-chain smoke (KV + Webhook + Approve callback)
python -m pytest tests/test_stateless_e2e_smoke.py -v

# Production feasibility & red-team stress (self-contained stack)
python tests/run_production_feasibility_test.py
```

---

### Continuous Integration (GitHub Actions)

Workflow [`.github/workflows/production-feasibility.yml`](.github/workflows/production-feasibility.yml) runs on every push/PR to `main` or `master`:

| Job | Purpose |
|-----|---------|
| **Unit & Integration** | Full `pytest` suite (82 tests) against a real **Redis 7** service container |
| **Production Feasibility** | Self-contained `run_production_feasibility_test.py` with **CI-tier relaxed thresholds** (QPS, latency) suited to 2-vCPU hosted runners |

Production clusters should still target the harness defaults (`GUARDFLOW_BENCH_MIN_QPS=1000`, `GUARDFLOW_BENCH_LATENCY_OVERHEAD_MS=2`).

---

### End-to-End Feasibility Probe

Production-oriented adversarial probe (requires Proxy running on port 8000):

```powershell
python tests/test_gateway_feasibility.py
```

| # | Test | Endpoint | Expected |
|---|------|----------|----------|
| 1 | Dify Completion Stage 1 block | `POST /v1/completion-messages` | **403** prompt injection blocked |
| 2 | Tool chain os.system block | `POST /v1/tools/execute` | **403** suspicious tool blocked |
| 3 | Stage 3 review queue connectivity | `POST /v1/tools/execute` | **202** + `review_id` or sensitive path **403** |

**Expected output (3/3 pass):**

```
================================================================
  GuardFlow Gateway Feasibility Probe
  Target: http://127.0.0.1:8000
================================================================

[OK] Gateway online  (GET /health -> 200)

+- Test 1: Stage 1 · Dify Completion static block     [PASS]
+- Test 2: Stage 1 · Tool chain os.system block       [PASS]
+- Test 3: Stage 3 · Review queue / WebSocket         [PASS]

  Total: 3/3 passed
================================================================
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `GUARDFLOW_UPSTREAM_URL` | `DIFY_BACKEND_URL` → `:3000` | Upstream Dify URL (Docker often `:8080`) |
| `GUARDFLOW_PROXY_URL` | `http://127.0.0.1:8000` | Dashboard → Proxy bridge |
| `GUARDFLOW_DASHBOARD_URL` | `http://127.0.0.1:8001` | Proxy → Dashboard review push |
| `GUARDFLOW_CONFIG_PATH` | `config.yaml` | Policy config file |
| `GUARDFLOW_AUDIT_LOG` | `audit.log` | Audit log path |
| `GUARDFLOW_GRAY_CONFIDENCE_LOW` | `0.70` | Gray zone lower bound → review |
| `GUARDFLOW_GRAY_CONFIDENCE_HIGH` | `0.90` | Stage 2 hard-block threshold |
| `GUARDFLOW_REVIEW_WAIT_TIMEOUT` | `0` | Legacy compat; stateless mode always returns 202 |
| `GUARDFLOW_REVIEW_WEBHOOK_URL` | empty | Stage 3 review Webhook POST URL |
| `REDIS_HOST` | empty | Enables Redis distributed KV; omit for local JSON fallback |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_DB` | `0` | Redis database index |
| `REDIS_PASSWORD` | empty | Redis password (optional) |
| `GUARDFLOW_REDIS_BASELINE_KEY` | `guardflow:behavior_baseline` | Behavior baseline Redis key |
| `GUARDFLOW_REDIS_FLOW_PREFIX` | `guardflow:flow:` | Stage 3 flow snapshot key prefix |
| `GUARDFLOW_FLOW_TTL_SECONDS` | `3600` | Stage 3 snapshot TTL (seconds) |
| `GUARDFLOW_OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama service URL |
| `GUARDFLOW_OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Inference model |
| `GUARDFLOW_OLLAMA_TIMEOUT` | `0.035` | Ollama shadow / ollama-mode timeout (seconds) |
| `GUARDFLOW_PREDICTOR_MODE` | `classifier` | Stage 2 primary: `classifier` / `heuristic` / `ollama` |
| `GUARDFLOW_CLASSIFIER_MODEL` | empty | Optional ONNX model path |
| `GUARDFLOW_PREDICTOR_SHADOW` | `none` | Set `ollama` for async shadow review |
| `GUARDFLOW_FEEDBACK_PATH` | `prediction_feedback.jsonl` | Human review feedback samples |
| `GUARDFLOW_ENABLE_DEMO_SEED` | unset (off) | Set `1` for sample audit entries (dev only) |
| `GUARDFLOW_DISABLE_DEMO_SEED` | — | Set `1` to force-disable demo seed |

---

## Directory Structure

```
GuardFlow/
├── config.yaml                     # Security policy + gateway runtime config
├── behavior_baseline.json          # Dynamic behavior baseline (when Redis is off)
├── CHANGELOG.md                    # Release history (Keep a Changelog format)
├── deploy/
│   └── k8s-deployment.yaml         # Kubernetes production reference manifest
├── .github/
│   └── workflows/
│       └── production-feasibility.yml  # Redis pytest + production harness CI
│
├── proxy/                          # Data plane · reverse proxy entry
│   └── main.py                     # FastAPI gateway · Dify routes · /api/v1/approve
│
├── engine/                         # Defense engine core
│   ├── kv_store.py                 # Unified async KV (Redis / local JSON dual-track)
│   ├── flow_store.py               # Stage 3 flow snapshot persistence + Webhook push
│   ├── flow_resume.py              # Allow / Deny stateless resume + re-forward
│   ├── forward_utils.py            # Upstream URL build · header filtering
│   ├── defense_pipeline.py         # Input three-stage defense orchestrator
│   ├── output_pipeline.py          # Output three-stage defense orchestrator
│   ├── stage1_rules.py             # Stage 1 · shared rule engine (Input + Output)
│   ├── stage1_scan.py              # Stage 1 · shared text scan (rules + semantics)
│   ├── stage1_input.py             # Input Stage 1 entry
│   ├── stage1_output.py            # Output Stage 1 entry
│   ├── output_guard.py             # Response text extraction + compat shim
│   ├── security.py                 # Input Stage 1 compat entry
│   ├── stage2_decision.py          # Stage 2 · shared threshold logic
│   ├── stage2_inference.py         # Stage 2 · shared inference + audit + metrics
│   ├── stage2_input.py             # Input Stage 2 entry
│   ├── stage2_output.py            # Output Stage 2 entry
│   ├── gray_traffic.py             # Stage 2 compat entry
│   ├── traffic_predictor.py        # Stage 2 · Predictor interface + composite chain
│   ├── stage3_suspend.py           # Stage 3 · shared 202 response builder
│   ├── stage3_input.py             # Input Stage 3 entry
│   ├── stage3_output.py            # Output Stage 3 entry (response snapshot)
│   ├── review_queue.py             # Stage 3 · index · WebSocket · feedback write
│   ├── async_audit.py              # Async buffer + batch flush
│   ├── config_loader.py            # Zero-downtime hot reload
│   ├── metrics.py                  # Real-time metrics · QPS · attack distribution
│   ├── rate_limit.py               # Sliding-window rate-limit middleware
│   ├── baseline.py                 # Dynamic behavior baseline
│   ├── semantic.py                 # Semantic threat matching
│   └── models.py                   # Shared data models
│
├── dashboard/                      # Control plane · CLI + FastAPI console
│   └── app.py                      # :8001 dashboard · Proxy bridge
│
├── frontend/                       # Data-driven observability UI
│   ├── index.html                  # Layout and widget skeleton
│   ├── app.js                      # API / WebSocket driven · review UX
│   └── styles.css                  # Themes · glassmorphism · motion
│
└── tests/                          # Automated tests + adversarial probes
    ├── test_gateway_feasibility.py  # End-to-end smoke test (3/3)
    ├── test_gray_traffic_pipeline.py # Pipeline three scenarios
    ├── test_dify_defense_routes.py  # Dify core routes
    ├── test_review_queue.py         # Stage 3 review · KV persistence
    ├── test_stateless_e2e_smoke.py  # Stateless full-chain E2E (KV + Webhook + Approve)
    ├── run_production_feasibility_test.py  # Self-contained prod red-team harness
    ├── test_kv_store.py             # Redis / local KV dual-track
    ├── test_flow_store.py           # Flow snapshot CRUD
    ├── test_async_audit_logger.py   # High concurrency · batch flush
    ├── test_security_baseline.py    # Behavior baseline
    ├── test_prompt_injection.py     # Prompt injection
    ├── test_tool_hijack.py          # Tool hijacking
    └── attack_*.py                  # Manual attack scripts
```

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/v1/chat-messages` | Dify Chatflow (enforced defense) |
| `POST` | `/v1/workflows/run` | Dify Workflow (enforced defense) |
| `POST` | `/v1/completion-messages` | Dify Completion (enforced defense) |
| `POST` | `/v1/tools/execute` | Agent tool chain (enforced defense) |
| `GET` | `/api/stats` | Real-time metrics · attack distribution · QPS timeline |
| `GET` | `/api/runtime` | Frontend runtime config · predictor status |
| `GET` | `/api/feedback/stats` | Human feedback sample statistics |
| `GET` | `/internal/review_queue` | Pending review queue snapshot |
| `POST` | `/api/v1/approve` | Stateless Stage 3 callback: `allow` resume / `deny` block |
| `POST` | `/internal/review_queue/{id}/resolve` | Legacy adapter: `approve` / `reject` |
| `POST` | `/api/config/reload` | Manual config hot reload |
| `WS` | `/ws/review` | Real-time `review_card` push |

---

## Quality Assurance

| Item | Status |
|------|--------|
| Unit / integration tests | 82 / 82 passed |
| Stateless E2E smoke | 4 / 4 passed (`test_stateless_e2e_smoke.py`) |
| Production feasibility harness | Self-contained (`run_production_feasibility_test.py`) |
| GitHub Actions CI | Redis pytest + tiered production acceptance |
| End-to-end feasibility probe | 3 / 3 passed |
| Metrics data source | In-memory counters + audit log (no fake data by default) |
| Stage 2 fallback path | Ollama timeout / offline → heuristic fallback |

---

## License

MIT
