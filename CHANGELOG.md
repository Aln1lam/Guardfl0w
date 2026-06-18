# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-06-18

### Cloud-Native Complete Form

GuardFlow v1.1.0 completes the transition from a single-node, connection-holding Stage 3 design to a **fully stateless, cloud-native architecture** ready for horizontal scale in Kubernetes and other distributed environments.

### Added

- **Unified KV storage layer** (`engine/kv_store.py`): async abstraction with `RedisStore` and `LocalFileStore`; automatic backend selection via `REDIS_HOST`.
- **Distributed Redis support**: atomic baseline operations (`SADD`, `INCR`) and TTL-backed flow snapshots (`guardflow:flow:{flow_id}`) for cross-replica consistency.
- **Stateless flow persistence** (`engine/flow_store.py` / `engine/flow_resume.py`): binary-safe request context serialization, flow CRUD, Allow/Deny resume, and configurable TTL (`GUARDFLOW_FLOW_TTL_SECONDS`, default 3600s).
- **Webhook async alert cards**: `notify_review_webhook` POSTs to `GUARDFLOW_REVIEW_WEBHOOK_URL` with `flow_id`, `route`, `prompt`, `attack_type`, and related metadata.
- **Unified approval callback API**: `POST /api/v1/approve` with `action=allow|deny` — any healthy gateway replica can process external approvals.
- **Stateless E2E smoke tests** (`tests/test_stateless_e2e_smoke.py`): in-process validation of 202 suspend → KV → Webhook → Allow/Deny → cleanup (4 scenarios).
- **Production self-contained stress harness** (`tests/run_production_feasibility_test.py`): external red-team benchmark (throughput, 403 block rate, Stage 3 burst recovery, full `flow_resume` E2E) with auto-started mock upstream and Webhook sink.
- **GitHub Actions CI pipeline** (`.github/workflows/production-feasibility.yml`): Redis-backed full pytest (82 tests) plus tiered production-feasibility acceptance for hosted runners.
- **Kubernetes reference manifest** (`deploy/k8s-deployment.yaml`): 3-replica Deployment, `/health` probes, ClusterIP Service, and production env examples for Redis and Webhook.

### Changed

- **Stage 3 human review** refactored from stateful **in-memory connection suspension** to **instant 202 Accepted** with KV-backed **stateless flow persistence** and **Webhook-driven async approval** — worker coroutines and HTTP connections are released immediately after suspend.
- **Behavior baseline storage** migrated from monolithic JSON file overwrite to incremental KV operations when Redis is enabled.
- **Review queue** (`engine/review_queue.py`) registers flows in KV; in-process index remains for WebSocket/Dashboard compatibility.
- **Documentation** (`README.md`, `README.en.md`): Cloud-Native & Stateless section, updated sequence diagrams, Redis/Webhook/TTL env vars, `/api/v1/approve`, and quality metrics (82/82 + 4/4).

### Removed

- **In-memory `asyncio.Event` long-connection suspension** for Stage 3 HTTP request holding — replaced by stateless KV snapshots and callback-based resume via `/api/v1/approve`.
- **Stateful full-file JSON overwrite** as the sole distributed persistence path — superseded by Redis-backed incremental storage with local JSON fallback for single-node deployments.

---

## [1.0.0] - Initial Release

- Three-stage defense pipeline (Stage 1 static rules · Stage 2 ML inference · Stage 3 human review).
- Dify full-route coverage (`/v1/chat-messages`, `/v1/workflows/run`, `/v1/completion-messages`, `/v1/tools/execute`).
- Output Guard for response-side inspection.
- Observability Dashboard with WebSocket review cards.
- Async audit logging and zero-downtime config hot reload.
