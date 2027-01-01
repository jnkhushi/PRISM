# PRISM — Development Roadmap

Each phase ends with something that runs end-to-end and is testable. The build order matches the evaluation baselines: each phase adds one layer that the evaluation can measure (A → B → C → D).

Effort estimates assume **one developer working part-time (~15–20 h/week)**. They are rough planning ranges, not commitments.

---

## 1. Phase overview

```mermaid
gantt
    title PRISM phases (relative, part-time estimates)
    dateFormat  X
    axisFormat  %s
    section Foundation
    P0 Scaffolding & decisions          :p0, 0, 2
    P1 GitHub App + PR browsing         :p1, after p0, 3
    section Deterministic core
    P2 Scanner pipeline (Baseline A)    :p2, after p1, 3
    P3 DiffMap, findings model, report  :p3, after p2, 3
    section LLM layer
    P4 LLM runtime + single reviewer (B):p4, after p3, 3
    P5 Specialised agents + dedupe (C)  :p5, after p4, 3
    P6 Verification (D)                 :p6, after p5, 3
    section Proof & release
    P7 Evaluation harness + dataset     :p7, after p6, 4
    P8 Hardening + deploy               :p8, after p7, 2
    P9 Publishing to GitHub (V1)        :p9, after p8, 2
```
*(Units are weeks.)*

## 2. Phases

### P0 — Scaffolding & decision closure (1–2 weeks)
- Resolve the open items in §8 that close in P0 (pattern-scanner licence, LLM provider data terms, budget caps).
- Repo layout (`SYSTEM_ARCHITECTURE §4`), `uv` project, ruff/pytest/mypy, pre-commit, Docker Compose (Postgres), Alembic baseline, FastAPI hello-world, Vite React app.
- Config system (pydantic-settings), structured logging with secret-scrubbing filter (+ tests).
- **Exit:** `docker compose up` + `uv run prism-api` + `npm run dev` works on Windows.
- **Gate:** Phase 1 does not start until every P0 prerequisite below is verified.

#### P0 status (updated 2026-12-07)

| Item | Status | Notes |
|---|---|---|
| `uv` project, Python 3.14, dependencies locked | ✅ Done | `uv.lock` committed once Git exists |
| ruff / pytest / mypy configured | ✅ Done | All pass |
| Settings via `PRISM_*` env / `.env` (`core/config.py`) | ✅ Done | Secrets as `SecretStr` |
| Secret-scrubbing logging (`core/logging.py`) + tests | ✅ Done | Covers tracebacks and uvicorn logs |
| FastAPI app, `/api/health`, `prism-api` entry point | ✅ Done | Verified by starting the server |
| Alembic setup + empty baseline migration | ✅ Done | Applied to Postgres: revision `0330dfd49785 (head)` |
| `docker-compose.yml` for Postgres (127.0.0.1 only) | ✅ Done | Postgres 16, healthy; data in a bind-mounted folder outside the image |
| Hard budget guard (`core/budget.py`) + tests | ✅ Done | Provisional caps; wired to the ledger in P4 |
| `PRISM_LLM_ENABLED` switch (default off) | ✅ Done | Enforced by the LLM client in P4 |
| O2: pattern scanner | ✅ Closed | Opengrep; licence-checked or own rules |
| O3: AI provider data terms | ⏳ Open decision | [P0_LICENCE_AND_TERMS.md](P0_LICENCE_AND_TERMS.md) §O3 |
| O1: budget caps | ⏳ Provisional | $0.10 / audit, $0.50 / user / day |
| Dev tools (Git 2.56.1, Node 26.14.0 LTS, Docker Desktop 4.101.0 with WSL 2) | ✅ Done | Verified from a fresh shell; Docker ran `hello-world` |
| Git repository + first commit | ✅ Done | Branch `main` |
| pre-commit hooks | ✅ Done | pre-commit-hooks v6.0.0 + local ruff/mypy hooks |
| Vite + React + TypeScript frontend | ✅ Done | create-vite 9.4.0 starter; one status page that calls `/api/health` through the Vite proxy. No product UI yet (Phase 1). |
| Exit check on Windows (compose + API + `npm run dev`) | ✅ Done | Browser showed "API reachable (version 0.1.0)" through the proxy |
| Component library choice (D-14) | Superseded | D-14 changed to Streamlit on 2026-12-07 |

**Phase 0 environment and scaffolding are complete.** Still pending: O3 (data terms) and the final O1 values. Neither blocks Phase 1. Both block Phase 4.

### P1 — GitHub App, auth, PR browsing (2–3 weeks)
- Register GitHub App (read-only permissions). App JWT → installation token minting.
- User login (OAuth web flow, `state`), server-side sessions, CSRF.
- `repo_access` authorization + negative tests.
- UI (Streamlit, D-14): login → installations → repos → open PRs → PR detail (changed files).
- **Exit:** a user sees only their accessible repos/PRs; authz tests pass.

#### P1 status (updated 2026-12-28)

| Item | Status | Notes |
|---|---|---|
| App JWT + installation token minting (`prism/github/app_auth.py`) | ✅ Done (tested against a mocked GitHub) | Tokens scoped to repo IDs, read-only, fail closed on other permissions. Real GitHub issued read-only tokens for one repository on 2026-12-27. Refusing wrong permissions is tested only against a simulation. |
| Log scrubber: stateless `ghs_<APP_ID>_<JWT>` tokens and bare JWTs | ✅ Done | Format introduced by GitHub in April 2026 |
| Identity tables + migration `f76533b05407` | ✅ Done | users, installations, repositories, repo_access. Applied to the dev database. |
| `repo_access` authorization + negative tests (`prism/api/authz.py`) | ✅ Done | 26 Postgres-backed tests |
| Register the GitHub App | 🟡 Development App registered; production App not registered | Read-only permissions (D-04) |
| User sign-in (OAuth + PKCE), sessions, CSRF, `/api/me`, sign-out | ✅ Done (tested against a simulated GitHub) | Migration `8d432233f12c`: sessions, github_user_tokens (AES-256-GCM), oauth_login_states, audit_log. Live API checked: `/api/me` 401, login 503 until sign-in is configured. Never run against real GitHub. |
| GitHub user-token refresh (8 h expiry) | ✅ Done (simulated GitHub) | Row locked during refresh because GitHub refresh tokens are single use; any failure → `401 reauth-required` |
| GitHub read client (`prism/github/rest.py`) | ✅ Done (simulated GitHub) | Pagination limited to the API host; strict repo-name and SHA validation; rate limits mapped |
| Access sync + `/api/installations`, `/api/repositories`, `/api/repositories/{id}/pulls[/{number}]` | ✅ Done (simulated GitHub) | Revoked repos removed on sync; stale cache re-checked; every denial is 404; PR scope assessment (NFR-PERF-3, FR-PR-3) |
| UI pages (Streamlit: sign-in → installations → repos → PRs → PR detail) | ✅ Done (fake API in tests; simulated GitHub in a browser check) | `src/prism_ui/`, "Violet Refraction" theme (redesigned 2026-12-25). 29 AppTest view tests, 19 API-client tests, static boundary rules (NFR-SEC-9) and WCAG AA contrast computed from the CSS. Not yet used with a real GitHub sign-in. See `docs/UI_NOTES.md`. |
| Concurrent access syncs | ✅ Fixed | Found during the UI check: two first-time syncs at once hit a unique violation (HTTP 500). Sync now uses Postgres upserts; regression test runs two real transactions. |
| Remove React scaffold | ✅ Done | Recoverable from commit `e74619f` (`frontend/`); removed in `969bdc4` |
| Product polish: landing flow, later-phase pages (honest unavailable states), verdict display mapping, labelled demo mode, production URL guard, `/api/health/ready` | ✅ Done (tested) | Pulled forward from the 2026-12-07 completion directive. Pages only; no Phase 2+ backend was built. |
| Community Cloud demo deployment | Done: running on Streamlit Community Cloud | Files ready; steps in `docs/DEPLOYMENT.md` |

### P2 — Scanner pipeline = Baseline A (2–3 weeks)
- Job queue (Postgres, leases, reaper), worker process, audit state machine, SSE events.
- Safe tarball fetch + extractor (path traversal tests), workspace lifecycle.
- `prism-scanners` Docker image (pinned versions) + runner with all isolation flags.
- Adapters: Bandit, Opengrep (licence-checked or PRISM-owned rules only), Gitleaks, OSV (offline DB); base-vs-head "introduced" classification.
- **Exit:** start audit in UI → watch progress → see normalised scanner findings. This is Baseline A.

#### P2 status (updated 2026-12-11): partial, working for fixtures

Built as the deterministic review slice (decisions D1–D4). Details: `docs/CURRENT_STATUS.md`.

| Item | Status | Notes |
|---|---|---|
| Job queue, leases, worker (`prism-worker`), audit state | ✅ Done (Postgres-backed tests) | `FOR UPDATE SKIP LOCKED`; lease renewed per stage; 2 attempts, then FAILED. Migration `ad195da9e759`. |
| Progress events | ✅ Done, polled | `audit_events` table; the UI polls every 2 s. No SSE: Streamlit cannot consume it without a custom component. |
| `prism-scanners` image + isolated runner | ✅ Done | Pinned base digest, hash-pinned Bandit, checksummed Opengrep and Gitleaks; all isolation flags; a test runs the real image |
| Adapters: Bandit, Opengrep (PRISM-owned rules), Gitleaks | ✅ Done | Schema-validated; failures make the review partial |
| OSV-Scanner | ⏳ Deferred (D2) | |
| Safe fetch from GitHub | 🟡 Built 2026-12-14; read one small pull request through the development App. No complete review yet | Changed files by object ID instead of a tarball |
| Base-vs-head "introduced" | 🟡 Partial | Uses added lines; the base is not scanned separately |

### P3 — DiffMap, findings model, report (2–3 weeks)
- Unified-diff parser + DiffMap (golden tests incl. renames, CRLF, missing patch fallback).
- Findings schema, evidence anchors, evidence validator, fingerprinting, dedupe (scanner-only for now).
- Report page + Markdown/JSON export; coverage section.
- Triage decisions.
- **Exit:** complete, useful scanners-only product. Could ship as `SCANNERS_ONLY` mode.

#### P3 status (updated 2026-12-11): partial

Working: unified-diff manifest with added lines, findings model, evidence validator, fingerprinting, scanner-only dedupe, JSON/Markdown export with a coverage section, report and findings pages. Not built: full DiffMap (renames, missing-patch fallback against GitHub), AST context, triage decisions.

### P4 — LLM runtime + single reviewer = Baseline B (2–3 weeks)
- `LLMClient` with Anthropic SDK: structured outputs, tool loop, budgets, ledger, refusal handling, prompt caching, recorded-response fake for tests.
- Context builder (ast index, imports, callers, entry points, budgeting) + secret redaction + path exclusions.
- Read-only agent tools with sandboxing tests (path escape, caps, regex limits).
- Per-repo LLM opt-in.
- Single generic reviewer agent.
- **Exit:** Baseline B runs end-to-end; cost per audit visible in UI.

### P5 — Specialised agents + dedupe = Baseline C (2–3 weeks)
- Security, Bug, Dependency (deterministic + reachability), Test-coverage (static) agents with prompts v1.
- Cross-source dedupe/clustering with provenance.
- Per-agent status in UI; agent trace view.
- **Exit:** Baseline C.

### P6 — Independent verification = Configuration D (2–3 weeks)
- Orchestrator-built fresh evidence packs, verifier agent, checklist schema, deterministic verdict rules (heavily unit-tested), conflict rules, category shortcuts.
- UI: verification evidence, rule trace, status filters.
- **Exit:** full PRISM pipeline.

#### P6 status (updated 2026-12-11): partial

Working: the deterministic evidence gate, verdict rules (D3) with a rule trace, status filters and rule traces in the UI. Not built: evidence packs, the verifier agent and conflict rules (agents wait on O3).

### P7 — Evaluation (3–4 weeks; dataset work is the long pole)
- Dataset collection scripts (advisories → fix commits → reverse-fix PRs in eval repos), labelling tool (simple), splits, injection fixtures.
- Harness running A/B/B-matched/C/D × 3 reps; metrics; statistics; report generator.
- Tune on dev split only; freeze; run test split.
- **Exit:** evaluation report with real numbers (whatever they are).

### P8 — Hardening & deployment (1–2 weeks)
- Retention purge job, audit log, CSP, rate limits, `/ready` checks, backups.
- Deploy to VM with Docker Compose + Caddy; secrets handling; GitHub App production config.
- Dogfood PRISM on PRISM's own PRs.

### P9 — Publish review to GitHub (V1, 1–2 weeks)
- Add `Pull requests: write` (after approval), preview/confirm flow with `preview_token`, inline vs body mapping, head-moved checks, mention/HTML stripping.

**Total rough range: ~20–28 part-time weeks to P8.** The largest uncertainty is P7 (dataset quality) and P4 (first time building an LLM tool loop).

## 3. Implementation complexity by component

| Component | Complexity | Why |
|---|---|---|
| GitHub App auth + sessions | Medium | Several flows, security-sensitive, but well documented |
| Job queue with leases | Medium | Concurrency correctness |
| Scanner sandbox | Medium | Docker on Windows, flags, output parsing |
| DiffMap / line mapping | Medium–High | Many edge cases; must be exact |
| Context builder (ast/imports/callers) | High | Python import resolution is messy |
| LLM runtime (tool loop, budgets, ledger) | Medium | Small code, many failure modes |
| Specialised agent prompts | Medium | Iterative tuning against dev set |
| Verifier + verdict rules | High | Core logic; needs exhaustive tests |
| Dedupe | Medium | Heuristics + tests |
| Frontend (Streamlit) | Medium | Several pages, polling, evidence display, custom styling |
| Evaluation dataset | High | Manual labelling, data cleaning |
| Evaluation statistics | Medium | Standard methods, careful implementation |

## 4. Recommended development sequence (why this order)

1. **Deterministic first** (P1–P3): produces a working product without any LLM, gives Baseline A, and builds the evidence/diff infrastructure every later layer depends on.
2. **One LLM agent before many** (P4): debug the runtime, budgets and context builder once.
3. **Specialise** (P5), then **verify** (P6): verification needs a stream of real candidates to be developed against.
4. **Evaluate before polishing** (P7 before P8/P9): if verification doesn't help, find out before investing in publishing.
5. **Write access last** (P9): the riskiest permission comes after everything else is proven.

## 5. Excluded from the MVP (and why)

| Excluded | Reason |
|---|---|
| Auto-merge / approve | Prohibited by design, not just deferred |
| Webhook-triggered automatic audits | Cost control and consent; manual start is enough to prove value. Built later (2026-12-28), off by default |
| Non-Python LLM analysis | Context builder is language-specific; Python first |
| Running tests / dynamic exploit verification | Requires executing untrusted code — needs a separate sandbox design |
| Architecture Impact Agent | Lower value per effort; V1 |
| Vector DB / embeddings | Structural retrieval is better suited and deterministic |
| Multiple LLM providers | One interface, one implementation is enough |
| Cross-model or multi-verifier voting | Agreement ≠ evidence; V1 ablation only |
| Org RBAC / multi-tenant admin | GitHub access is the authorization source for MVP |
| SARIF upload / GitHub Checks | Needs additional write permissions |
| GitHub Enterprise Server | Different hosting/auth concerns |
| Incremental re-audits | Optimisation; full re-audit at new SHA is correct |
| Fine-tuned / local models | No GPU; API strategy |
| Typosquatting detection | Needs curated package popularity data |

## 6. Major technical risks

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R1 | Verification does not measurably improve precision, or harms recall too much | Medium | High (core claim) | Evaluate early on dev split (end of P6); report honestly; tune checklist/rules; keep scanners as floor |
| R2 | LLM safety refusals on security-analysis prompts (e.g. `cyber` classifier) | Medium | Medium | Refusal is a handled status; fallback option enabled; measure refusal rate in eval; neutral, defensive task framing |
| R3 | Context builder misses cross-file flows in dynamic Python | High | Medium | On-demand tools; honest `UNCERTAIN`; coverage notes |
| R4 | Evaluation dataset too small/noisy for significance | Medium | High | Start collection early (can run in parallel from P3); CIs; disclose |
| R5 | Cost per PR too high | Medium | Medium | Budgets, caching, candidate caps, effort tuning; measure first, then tier models if the evaluation justifies it |
| R6 | Not enough permissively licensed Python rules for Opengrep | Medium | Medium | Write a PRISM-owned rule pack for the MVP focus classes; Bandit covers Python meanwhile (registry-rule licence risk removed by D-08) |
| R7 | Docker Desktop/WSL2 friction on Windows | Medium | Low–Medium | Document setup; scanners-only container keeps host simple |
| R8 | Prompt injection suppresses MEDIUM/LOW LLM-only findings | Medium | Medium | Measured in eval; scanner floor; injection signal |
| R9 | Scope creep (it's a big system) | High | High | Phase exits; exclusions list; scanners-only product is a valid fallback deliverable |
| R10 | GitHub API limits (missing patches, file-list caps, rate limits) | Medium | Low | Computed-diff fallback; PR size limits; backoff |

## 7. Architecture decisions

| # | Decision | Recommendation |
|---|---|---|
| 1 | Docker Desktop (WSL2) as a hard dev requirement (scanner sandbox, Postgres) | Approve |
| 2 | Explicit Python orchestration instead of LangGraph (D-03) | Approve |
| 3 | Postgres-backed job queue, no Redis/Celery (D-06) | Approve |
| 4 | LLM provider = Anthropic; model = Claude Opus 5.5 for all agents initially; whether to try cheaper models (Sonnet/Haiku 5.5) for narrow agents after measurement (D-13) | No tiering until measured |
| 5 | Default per-audit budget cap (USD) and per-user daily cap | See O1 |
| 6 | Policy for sending customer source code to an external LLM provider (per-repo opt-in as designed) | Approve |
| 7 | Publishing to GitHub: V1 (recommended) or MVP; single App with `Pull requests: write` vs separate Reader/Publisher Apps (D-04) | V1, single App |
| 8 | Pattern-scanner engine and rule sources (D-08) | **Decided: Opengrep**, licence-checked or own rules |
| 9 | Deployment target: single Linux VM + Docker Compose (D-18) | Approve; provider is O4 |
| 10 | Retention defaults: snapshots deleted immediately, LLM payloads 30 days, audit log 1 year | Approve or adjust |
| 11 | Evaluation dataset sources and who labels (one labeller ⇒ disclosed limitation) | See O5 |
| 12 | UI framework: React SPA → Streamlit thin client over the API (D-14) | **Approved 2026-12-07 (Option B)**; ZIP upload deferred |
| 12 | Python-only scope for MVP LLM analysis | Approve |

**Approval record (2026-12-07):** the architecture was approved as written. Where the table above gives a recommendation, that recommendation is the decision. Concretely: Docker Desktop/WSL2 required; explicit orchestration; Postgres queue; Anthropic with Claude Opus 5.5 for every agent (no model tiering unless the evaluation later justifies it and it is re-approved); per-repo LLM opt-in; publishing deferred to V1 using a single GitHub App; single Linux VM deployment; retention defaults as listed; Python-only MVP.

## 8. Open items (not blocking approval, must close during P0 unless noted)

| # | Item | Owner | Closes in |
|---|---|---|---|
| O1 | Per-audit USD budget cap and per-user daily cap (#5). **PROVISIONAL: $0.10 per audit, $0.50 per user per day.** These are hard limits and are never raised without an explicit decision. Final values are due before real audits. | Maintainer | Before P4 |
| O2 | Pattern-scanner engine and rules (#8). **CLOSED 2026-12-07: Opengrep** with licence-checked or PRISM-owned rules; no Semgrep registry rules (see D-08) | Maintainer | Closed |
| O3 | Anthropic API data terms for sending repository code (#6). **PENDING APPROVAL.** Documented with official sources, checked 2026-12-07 ([P0_LICENCE_AND_TERMS.md](P0_LICENCE_AND_TERMS.md) §O3). Until approved, no real private-repository code goes to any LLM API, and **P4 cannot start**. | Maintainer | Before P4 |
| O4 | VM hosting provider (#9) | Maintainer | P8 |
| O5 | Evaluation dataset sources and labeller(s) (#11) | Maintainer | P7 (start collection from P3) |
