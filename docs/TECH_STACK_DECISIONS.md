# PRISM — Technology Stack Decisions

Each decision uses the same format: **Proposal · Why · Alternatives considered · Disadvantages · Risks · Status**.
**Status: all decisions APPROVED as written on 2026-12-07.** Items marked ⚠ were approved with the recommendation in `DEVELOPMENT_ROADMAP.md §7`; anything still open (a number, a licence check) is tracked in `DEVELOPMENT_ROADMAP.md §8`.

---

## Summary table

| ID | Area | Proposal |
|---|---|---|
| D-01 | Overall shape | Modular monolith: one Python package, two processes (API, worker) |
| D-02 | Backend framework | FastAPI + Pydantic v2 |
| D-03 | Orchestration | Explicit Python orchestration (no LangGraph) |
| D-04 | GitHub integration | GitHub App, read-only by default; write permission only for optional review publishing |
| D-05 | Database | PostgreSQL 16 + SQLAlchemy 2 + Alembic |
| D-06 | Job queue | PostgreSQL-backed queue (`SELECT … FOR UPDATE SKIP LOCKED`) |
| D-07 | Scanner isolation | One Docker image containing all scanners, run per audit with strict limits |
| D-08 | Pattern scanner | **Opengrep** (decided 2026-12-07) with licence-checked or PRISM-owned rules; no Semgrep registry rules |
| D-09 | Dependency scanner | OSV-Scanner with offline database snapshot |
| D-10 | Python scanner | Bandit |
| D-11 | Secrets scanner | Gitleaks |
| D-12 | LLM access | Anthropic SDK behind a thin `LLMClient` interface |
| D-13 | Models | Claude Opus 5.5 default if O3 is approved; tiering only after measurement |
| D-14 | Frontend | **Streamlit thin client** over the FastAPI API (changed 2026-12-07; was React + Vite) |
| D-15 | Live progress | UI polls the API (`st.fragment(run_every=…)`); SSE endpoint optional (changed 2026-12-07) |
| D-16 | Context retrieval | Deterministic (diff + Python `ast` + symbol search). No vector DB. |
| D-17 | Python tooling | `uv`, `ruff`, `pytest`, `mypy` (lenient) |
| D-18 | Deployment | Single Linux VM with Docker Compose + managed Postgres |

---

## D-01 — Modular monolith, two processes

- **Proposal:** One repository, one Python package `prism`. It runs as two processes: `prism-api` (FastAPI, handles HTTP/SSE) and `prism-worker` (pulls audit jobs, runs scanners and agents). Plus the frontend (static build) and Postgres.
- **Why:** Audits take minutes; they cannot run inside an HTTP request. A separate worker process is the minimum needed. Sharing one package means shared models, one test suite, one deployment.
- **Alternatives:** (a) Single process with background tasks (`asyncio` tasks in FastAPI) — simpler, but a deploy/restart kills running audits and long CPU work blocks the API. (b) Microservices per agent — high operational cost, network contracts between services, no benefit at this scale.
- **Disadvantages:** Two processes to start locally (mitigated by Docker Compose / a `make`-style script).
- **Risks:** Module boundaries can rot inside a monolith. Mitigation: package layout in `SYSTEM_ARCHITECTURE.md §4` with a rule that `agents/` never imports `api/`.

## D-02 — FastAPI + Pydantic v2

- **Proposal:** FastAPI for HTTP, Pydantic v2 for every data contract (API bodies, agent I/O, finding schema).
- **Why:** Pydantic gives one source of truth for JSON Schemas, which we also hand to the LLM as the structured-output schema. FastAPI generates OpenAPI docs automatically, which helps the frontend and a learning developer.
- **Alternatives:** Django (+DRF) — batteries included (admin, ORM, auth) but heavier and its ORM is sync-first; Flask — needs more assembly.
- **Disadvantages:** FastAPI does not include auth, admin, or migrations; we assemble them (Authlib-free: GitHub OAuth is two HTTP calls; Alembic for migrations).
- **Risks:** Async + sync mixing mistakes. Rule: API is async; worker is mostly sync code run inside a small asyncio loop only for concurrent LLM calls.

## D-03 — Explicit Python orchestration, not LangGraph

- **Proposal:** The audit pipeline is a hand-written, explicit state machine (`AuditPipeline` with named stages). Each stage is a plain Python function with typed input/output, persisted to Postgres after completion. Agent tool loops are a small hand-written loop (~100 lines) around the provider SDK.
- **Why:**
  - PRISM's control flow is **mostly a fixed DAG**: fetch → scan → build context → investigate (parallel) → validate evidence → dedupe → verify → report. It is not an open-ended conversation graph. LangGraph's value (cyclic graphs, checkpointing, human-in-the-loop interrupts) is mostly unused.
  - Security: we need exact control over what each agent sees (no shared mutable "state" dict that every node can read — that is precisely the cross-agent injection channel we want to close).
  - Reproducibility: we persist stage outputs in our own schema; a framework checkpointer would be a second, opaque persistence layer.
  - Learning curve: debugging plain functions is easier than debugging framework internals.
- **Alternatives:** LangGraph (good if the flow becomes dynamic — e.g. verifier requesting re-investigation loops); CrewAI/AutoGen (role-play multi-agent chat — the opposite of what we want: agents must not chat with each other); Managed agent platforms (hosted loop + sandbox — attractive later for dynamic verification, but adds a beta dependency and sends whole repos to a hosted container).
- **Disadvantages:** We write our own retry, budget and tool-loop code. We don't get a graph visualiser for free.
- **Risks:** Hand-rolled loop bugs (e.g. unbounded tool loops). Mitigation: hard caps on iterations, tokens, and wall-clock in one place (`agents/runtime.py`), unit-tested.
- **Revisit when:** verification needs multi-round back-and-forth with investigators, or we add dynamic sandbox execution with branching.

## D-04 — GitHub App, read-only by default ⚠ needs approval

- **Proposal:** Register a GitHub App (not an OAuth App, not a PAT). Permissions:
  - **Required (MVP):** `Metadata: read`, `Contents: read`, `Pull requests: read`.
  - **Optional, separate approval (publishing):** `Pull requests: write` — used *only* to create a review with event `COMMENT`.
  - **Never:** `Contents: write`, `Administration`, `Workflows`, `Checks: write` (until SARIF/checks is a deliberate feature).
  - User sign-in via the App's user-to-server OAuth flow.
- **Why:** GitHub Apps give per-installation, per-repository scoping and short-lived (1-hour) installation tokens. OAuth Apps act as the user with broad scopes; PATs are long-lived secrets.
- **Note on write permission:** GitHub App permissions are per App, not per feature. Two options: (1) one App that requests `Pull requests: write` from the start (simpler, but the App can technically write PR comments even if publishing is off); (2) two Apps — "PRISM Reader" and "PRISM Publisher" — so read-only installs are truly read-only. **Recommendation:** MVP ships read-only only; publishing (V1) uses option (1) with the write capability isolated in one code path that requires a server-side user confirmation record. Your call.
- **Alternatives:** OAuth App with `repo` scope (too broad: full write to all private repos); fine-grained PAT (manual, per user, long-lived).
- **Disadvantages:** GitHub App setup (private key, webhook secret, callback URL) is more steps than a PAT.
- **Risks:** App private key compromise = ability to mint tokens for all installations. Mitigation: key stored only in the server's secret store/env, never in repo; rotation procedure documented.

## D-05 — PostgreSQL 16 + SQLAlchemy 2 + Alembic

- **Proposal:** Postgres for all state (users, audits, findings, ledger, job queue). JSONB for raw scanner/LLM payloads. SQLAlchemy 2.0 ORM, Alembic migrations.
- **Why:** Relational data (audits → findings → evidence → verifications) with strong constraints; JSONB for semi-structured raw artifacts; one database is easier to operate and back up.
- **Alternatives:** SQLite (fine for dev but weak concurrency for API + worker, no `SKIP LOCKED`); MongoDB (loses relational integrity we need for provenance).
- **Disadvantages:** Need Postgres running locally (Docker) — acceptable.
- **Risks:** Storing large LLM payloads bloats the DB. Mitigation: retention purge job; payloads compressed; optionally move to object storage later.

## D-06 — Postgres-backed job queue (no Redis/Celery)

- **Proposal:** A `jobs` table; workers claim jobs with `SELECT … FOR UPDATE SKIP LOCKED`, hold a lease (`lease_expires_at`), heartbeat every 15 s. Expired lease ⇒ job considered dead.
- **Why:** One less piece of infrastructure. **Celery does not officially support Windows**, which matters because development happens on Windows. Audit volume is low (tens/hundreds per day), far below where a Postgres queue struggles.
- **Alternatives:** Celery + Redis (Windows unsupported); RQ (uses `fork`, not available on Windows); Dramatiq + Redis (works but adds Redis); a library such as `procrastinate` (Postgres-based queue library — reasonable alternative to hand-rolling; evaluate in Phase 0).
- **Disadvantages:** We implement leasing/retry ourselves (~150 lines) or adopt a library.
- **Risks:** Subtle concurrency bugs in leasing. Mitigation: integration tests with two concurrent workers.

## D-07 — Scanners in one isolated Docker container

- **Proposal:** Build one image `prism-scanners` (Linux) with pinned versions of Bandit, Opengrep, Gitleaks, OSV-Scanner and the OSV offline DB snapshot. The worker runs it per audit with:
  `--network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001 --memory 2g --cpus 2 --pids-limit 256`, the repo snapshot mounted **read-only**, a tmpfs for scratch, and a wall-clock timeout. Output is JSON on stdout / a mounted output dir.
- **Why:** (1) Isolation: scanners parse untrusted files; parser bugs or zip-bombs are contained. (2) **Windows:** native Windows support in the Semgrep engine family (which includes Opengrep) has historically been limited; running Linux scanners in Docker gives identical behaviour on your laptop and in production. (3) Version pinning for reproducibility.
- **Alternatives:** pip/binary installs on the host (fast but un-isolated, and Windows-inconsistent); gVisor/Firecracker (stronger isolation, Linux-only, too much for MVP).
- **Disadvantages:** Requires Docker Desktop with WSL2 on Windows (⚠ needs approval). Container start adds ~1–3 s.
- **Risks:** Docker socket access by the worker is itself powerful (root-equivalent on the host). Mitigation: worker uses a fixed, allow-listed `docker run` argument set built in code (never from user input); in production, consider rootless Docker or a dedicated scanner VM.

## D-08 — Pattern scanner: Opengrep (decided)

- **DECIDED 2026-12-07: Opengrep engine.** Rules come only from sources whose licence has been checked and permits PRISM being offered to others. If no such Python rule set is good enough, PRISM writes its own small rule pack. **Semgrep registry rules are not used**, because it is undecided whether PRISM will be offered to others, and their licence forbids that. Research: [P0_LICENCE_AND_TERMS.md](P0_LICENCE_AND_TERMS.md). All design documents now name Opengrep. "Semgrep" appears only in licence history and in the original proposal below.
- **Original proposal:** Use the Semgrep CE engine (LGPL) **or** Opengrep (an open-source fork of the Semgrep engine), with a pinned rule set for Python security.
- **Why:** Pattern + dataflow rules catch injection, unsafe deserialization, weak crypto, Flask/Django misconfigurations — broader and more framework-aware than Bandit.
- **Licence caveat (resolved):** the engine licence and the **rule** licence are different. The Phase 0 check confirmed that the Semgrep registry rules are licensed for internal use only and may not be offered to others as a service, which is why the decision above excludes them.
- **Alternatives:** Bandit only (Python-only, AST-pattern, no taint tracking); CodeQL (excellent dataflow, but its licence restricts use on non-open-source code without GitHub Advanced Security, and database builds are heavy).
- **Disadvantages:** Rule tuning needed to keep noise low.
- **Risks:** too few permissively licensed Python rules (mitigation: our own rule pack); rule drift between versions (mitigated by pinning); every rule source's licence must be recorded in the scanner image manifest.

## D-09 — OSV-Scanner with offline database

- **Proposal:** OSV-Scanner on changed manifests/lockfiles at base and head; report advisories present at head but not base. Use its **offline mode** with a database snapshot baked into/attached to the scanner image and refreshed on a schedule (e.g. daily), recording the snapshot date in each audit.
- **Why:** Keeps the scanner container at `--network none` and makes results reproducible (same snapshot ⇒ same result).
- **Alternatives:** Online mode (fresher data, but needs network egress from the sandbox); `pip-audit` (Python-only, PyPI advisory DB — a reasonable cross-check later).
- **Disadvantages:** Snapshot can be up to 24 h stale.
- **Risks:** Unpinned requirements (`requests>=2`) can't be resolved without installing — we must **not** run a resolver that executes `setup.py`. MVP reports "unresolvable version range" as `UNCERTAIN` rather than guessing.

## D-10 — Bandit

- **Proposal:** Bandit with a pinned version and default plugin set; output JSON; severity and confidence mapped to PRISM's scales.
- **Why:** Purpose-built for Python, fast, well known, gives a second deterministic signal next to Opengrep.
- **Disadvantages:** High false-positive rate on some checks (e.g. `assert`, `subprocess` import). This is exactly where verification should add value — and something the evaluation can measure.

## D-11 — Gitleaks

- **Proposal:** Gitleaks on changed files and on the added lines of the diff. Pinned version, default rules plus entropy.
- **Why:** Secrets in PRs are high-impact and well-suited to deterministic detection. Also needed **before** any LLM call so we can redact secrets from prompts.
- **Risks:** False positives on test fixtures — verification can downgrade, but per FR-FND-4 high-severity secrets are never silently dropped.

## D-12 — LLM access: Anthropic SDK behind a thin interface

- **Proposal:** Define one small Python `Protocol`:
  ```python
  class LLMClient(Protocol):
      def run_structured(self, *, model: str, system: str, messages: list, tools: list,
                         output_schema: type[BaseModel], budget: CallBudget) -> LLMResult: ...
  ```
  with **one** implementation in the MVP using the official `anthropic` Python SDK. A fake implementation for tests replays recorded responses.
- **Why:** "Provider abstraction" is in the brief, but a large multi-provider layer (LiteLLM-style) adds surface area and hides provider-specific features we rely on (structured outputs, prompt caching, token counting, refusal stop reasons). One interface + one implementation keeps the door open without the cost.
- **Alternatives:** LiteLLM (many providers, lowest-common-denominator features); LangChain (large dependency for little gain here).
- **Risks:** A second provider later needs real work. Accepted.
- **Provider-specific facts that shape the design** (from current Anthropic API documentation):
  - Structured outputs (`output_config.format`) validate the response against our JSON Schema → every agent output is schema-valid or the call is treated as failed.
  - On current models forced `tool_choice` (`any`/`tool`) is rejected; we use `auto` + `strict: true` tools, and structured outputs for final answers.
  - Sampling parameters (`temperature`, etc.) are not accepted on current models → we **cannot** get deterministic sampling; reproducibility must come from recording, not from re-running (see SYSTEM_ARCHITECTURE Q9).
  - Responses can end with `stop_reason: "refusal"` from safety classifiers. **Security-analysis prompts may occasionally trigger the `cyber` category.** The runtime must treat a refusal as an agent-level outcome (`REFUSED` → affected findings become `NEEDS_HUMAN_REVIEW`), and the server-side fallback option should be enabled. This is a real product risk to measure.
  - Prompt caching lets the shared context pack (system prompt + repo context) be reused across agents at reduced input cost.
  - `count_tokens` endpoint lets us check a request against the budget **before** sending it.

## D-13 — Model selection ⚠ needs approval

- **Proposal:** Default every agent to **Claude Opus 5.5** (`claude-opus-5-5`; listed at $4 / $20 per million input/output tokens as of this writing), with `effort` set per agent (e.g. `medium` for investigators, `high` for the verifier). Opus 5.5 always uses adaptive thinking (it cannot be disabled; `effort` is the control, default `medium`).
- **Cost-tiering option (an open decision):** cheaper models such as Claude Sonnet 5.5 ($2 / $10) or Claude Haiku 5.5 ($0.10 / $0.50) for narrow tasks (e.g. dependency reachability summary, PR-description triage). Tiering should be justified by the evaluation (measure the quality drop), not assumed.
- **Why one strong default:** Verification quality is the core value proposition; under-powering it would undermine the whole evaluation. Also: one model ⇒ one prompt-cache namespace.
- **Independence note:** Using the *same* model for investigator and verifier does not give statistical independence. PRISM's independence comes from **information separation and adversarial framing** (the verifier sees fresh code evidence, not the investigator's reasoning, and is instructed to refute) plus **deterministic checks**. A cross-model verifier is an evaluation ablation (V1), not an MVP requirement.
- **Risks:** Prices and model line-ups change; all costs in reports are computed from the ledger's recorded token counts × the price table version stored with each audit.

## D-14 — Frontend: Streamlit thin client (changed 2026-12-07)

- **Decision:** Option B of [PROPOSAL_STREAMLIT_UI.md](PROPOSAL_STREAMLIT_UI.md), approved 2026-12-07. The UI is a Streamlit app in its own package, `prism_ui/`, run as a third process beside `prism-api` and `prism-worker`.
- **Boundary:** `prism_ui` talks to the engine only through the FastAPI API over HTTP, using a small typed client and the API's Pydantic response models. It never imports `prism.db`, `prism.github`, `prism.scanners`, `prism.agents` or `prism.llm`; a test enforces this. Business logic stays out of page files.
- **Sign-in:** FastAPI keeps GitHub sign-in, sessions and CSRF. Same origin in production (Caddy: `/api` → FastAPI, `/` → Streamlit). The browser holds the HttpOnly session cookie; the Streamlit server reads it with `st.context.cookies` and forwards it to the API.
- **Hosting:** the real product is self-hosted (D-18). Streamlit Community Cloud runs only a clearly labelled demo (demo data or public repositories), because it cannot run the scanner sandbox, the worker or Postgres.
- **Why:** owner preference for Streamlit; keeps the engine framework-independent.
- **Disadvantages:** less control over motion and interaction than React; every interaction reruns the page script; one extra process.
- **Risks:** XSS via `unsafe_allow_html`. Rule: only PRISM's own static CSS/markup may use it; repository-derived or LLM text is rendered with escaping elements (`st.code`, `st.text`, `st.markdown` without HTML).
- **ZIP upload** (from the new UI brief) is not part of this decision. It stays deferred; see PROPOSAL §5.

### Superseded: React + TypeScript + Vite (approved 2026-12-07, replaced the same day)

- **Proposal:** SPA built with Vite, React, TypeScript, TanStack Query for server state, React Router, a small component library (e.g. shadcn/ui or Mantine — pick one in Phase 0), `react-markdown` with `rehype-sanitize` and **no raw HTML** for any repo-derived text, a diff viewer component for evidence display.
- **Why:** Matches the brief, large ecosystem, static build served by any web server.
- **Alternatives:** Next.js (SSR not needed; adds a Node server); server-rendered Jinja + HTMX (less JS, but a weaker fit for a live, interactive audit view).
- **Risks:** XSS via repository-derived strings (file names, code, LLM explanations). Mitigation: never `dangerouslySetInnerHTML`; strict CSP.

## D-15 — Server-Sent Events for progress

> **Changed 2026-12-07 (D-14):** the Streamlit UI polls the API for progress every 1–2 s with `st.fragment(run_every=…)`. The SSE endpoint below is optional and may be built later for other clients.


- **Proposal:** `GET /api/audits/{id}/events` streams `audit_events` rows as SSE; client falls back to polling.
- **Why:** One-directional server→client updates; simpler than WebSockets; works through most proxies.
- **Risks:** Long-lived connections on small hosts; fine at MVP scale.

## D-16 — Deterministic context retrieval, no vector database

- **Proposal:** Retrieve context with diff parsing, Python's `ast` module (parse only — never import or execute), import resolution within the repo, and symbol search (ripgrep-style). Details in `SYSTEM_ARCHITECTURE.md` Q1.
- **Why:** For PR review, relevance is structural (what does this changed function call, who calls it, where does this input come from) — not semantic similarity. Deterministic retrieval is explainable, reproducible and free.
- **Alternatives:** Embeddings + vector DB (adds a service, an embedding provider, non-determinism, and sends the whole repo to an embedding API).
- **Risks:** Dynamic Python (decorators, `getattr`, DI frameworks) defeats static resolution. Mitigation: agents also get a bounded `search_code` tool; unresolved edges are recorded as coverage gaps.

## D-17 — Python tooling

- `uv` for environments and lockfile (fast, works on Windows), `ruff` (lint + format), `pytest`, `mypy` in non-strict mode initially, `pre-commit`. Python 3.14 (changed from 3.12 in Phase 0 because 3.14 was already installed and all dependencies support it. Scanner versions are unaffected because they run in their own container.)

## D-18 — Deployment ⚠ needs approval

> **Addition 2026-12-07 (D-14):** the Compose stack gains a `ui` (Streamlit) service behind Caddy on the same origin as the API. Streamlit Community Cloud may host a labelled demo only.


- **Proposal:** One Linux VM (2 vCPU / 4–8 GB RAM) running Docker Compose: `api`, `worker`, `caddy` (TLS + static frontend), plus a managed Postgres (or Postgres container with backups). Secrets via environment/secret files with restricted permissions.
- **Why:** The worker must launch scanner containers — most PaaS platforms do not allow Docker-in-Docker, so a VM is the simplest honest option.
- **Alternatives:** PaaS for API + separate VM for worker; Kubernetes (excessive).
- **Risks:** Single point of failure — acceptable for MVP; daily DB backups.
