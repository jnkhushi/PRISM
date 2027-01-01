# PRISM — API Design

> **Implementation note (2026-12-14).** Added endpoints: `POST /api/audits` accepts
> `{"repository_id", "pr_number"}`; `GET /api/audits?repository_id=`; `POST /api/audits/{id}/cancel`;
> `DELETE /api/audits/{id}`; `PUT /api/audits/{id}/findings/{public_id}/feedback`;
> `GET /api/workspaces`; `GET /api/repositories/{id}/export.json`;
> `DELETE /api/repositories/{id}/reviews` (repository administrators); `POST /api/me/disconnect`;
> `DELETE /api/me`; `GET /api/health/worker`; `GET /api/health/github` (`healthy`, `degraded` with 503, or `unknown`).
> Every change needs the CSRF header.

REST over HTTPS, JSON, prefix `/api`. FastAPI generates the OpenAPI spec at `/api/openapi.json`. Live progress via Server-Sent Events.

> **Implementation note (2026-12-11).** The review tables and endpoints built so far, and how they differ from this design (JSONB payloads instead of some tables; polling instead of SSE; fixture sources), are listed in [CURRENT_STATUS.md](CURRENT_STATUS.md#deviations-from-the-approved-design).

## 1. Conventions

- **Auth:** session cookie (`prism_session`, HttpOnly, Secure, SameSite=Lax). State-changing requests also require header `X-CSRF-Token` (value from `GET /api/me`).
- **Authorization:** every resource under a repository is checked with `can_view(user, repo)`; failure returns **404** (not 403) to avoid revealing existence.
- **IDs:** UUIDs in paths; GitHub numbers (PR number) only inside a repo scope.
- **Errors:** RFC 9457 problem details:
  ```json
  { "type": "https://prism.dev/errors/budget-exceeded", "title": "Audit budget exceeded",
    "status": 409, "detail": "…", "instance": "/api/audits/…" }
  ```
- **Pagination:** cursor-based: `?cursor=…&limit=50` → `{ "items": [...], "next_cursor": "…" | null }`.
- **Rate limits:** audit creation limited per user (e.g. 20/day, configurable) → 429 with `Retry-After`.
- **Untrusted strings** (PR titles, file paths, code, LLM text) are returned as plain strings; the client must render them escaped.

## 2. Endpoints

### 2.1 Auth

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/auth/github/login` | Starts GitHub user authorization; sets pre-login `state` cookie; 302 to GitHub |
| GET | `/api/auth/github/callback?code&state` | Validates `state`, exchanges code, upserts user, creates session, 302 to the UI (fixed URL from settings, never from the request) |
| POST | `/api/auth/logout` | Revokes session. The last one also ends the GitHub token |
| GET | `/api/me` | `{ user, csrf_token }` |

### 2.2 Repositories & PRs

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/installations?refresh=` | Installations accessible to user (+ link to install the App). Access is re-synced from GitHub when the cache is older than 10 min or `refresh=true` |
| GET | `/api/repositories?installation_id=&refresh=` | Accessible repos with permission and `llm_opt_in` flag (suspended installations excluded) |
| POST | `/api/repositories/{repo_id}/llm-opt-in` | Record acknowledgement that code will be sent to the named LLM provider. Body: `{ "acknowledge_provider": "anthropic" }` (requires write-level GitHub access) |
| GET | `/api/repositories/{repo_id}/pulls?state=open` | PR list (proxied from GitHub, short cache) |
| GET | `/api/repositories/{repo_id}/pulls/{number}` | PR detail: head/base SHA, changed files (names and stats only, no patch text), scope assessment (`python_files_changed`, `non_python_files_changed`, `changed_lines`, `too_large` + reasons, `files_complete`, `files_without_patch`, `mode_hint`) |

### 2.3 Audits

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/audits` | Create audit |
| GET | `/api/audits?repo_id=&pr_number=` | List audits |
| GET | `/api/audits/{id}` | Audit status, stages, per-agent/scanner status, budget, coverage |
| GET | `/api/audits/{id}/events` | **SSE** stream |
| POST | `/api/audits/{id}/cancel` | Request cancellation |
| DELETE | `/api/audits/{id}` | Delete audit and all derived data |

`POST /api/audits` request:
```json
{ "repository_id": "uuid", "pr_number": 42, "head_sha": "40-hex", "mode": "FULL" }
```
- `head_sha` required: the client confirms which commit it means. If it no longer equals the PR's current head → `409 head-moved` with the current SHA.
- Repo must be LLM-opted-in for `FULL`; otherwise `409 llm-opt-in-required` (or use `SCANNERS_ONLY`).
- Existing active audit for same (repo, PR, SHA) → `200` with that audit (idempotent); new → `202` + `Location`.

`GET /api/audits/{id}` response (abridged):
```json
{
  "id": "…", "status": "VERIFYING", "is_partial": false,
  "pr": { "number": 42, "title": "…", "base_sha": "…", "head_sha": "…" },
  "stages": [ { "name": "SCANNING", "status": "DONE", "started_at": "…", "finished_at": "…" } ],
  "scanners": [ { "tool": "bandit", "version": "…", "status": "SUCCEEDED", "findings": 3 } ],
  "agents": [ { "agent": "SECURITY", "status": "SUCCEEDED", "candidates": 2, "tool_calls": 9 } ],
  "budget": { "limit_usd": 0.0, "spent_usd": 0.0, "input_tokens": 0, "output_tokens": 0 },
  "counts": { "VERIFIED": 0, "REJECTED": 0, "UNCERTAIN": 0, "NEEDS_HUMAN_REVIEW": 0 }
}
```
*(Numbers are placeholders showing shape.)*

SSE event format (optional since D-14 changed; the Streamlit UI polls `GET /api/audits/{id}` and the events list instead):
```
id: 1834
event: agent_status
data: {"agent":"VERIFIER","status":"RUNNING","target":"PRISM-7F3A-012"}
```
Event types: `stage`, `scanner_status`, `agent_status`, `finding_verdict`, `budget`, `warning`, `done`. Supports `Last-Event-ID` for resume; server sends a heartbeat comment every 15 s.

### 2.4 Findings & triage

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/audits/{id}/findings?status=&severity=&category=&include_preexisting=false` | Findings list (contract in DATA_MODEL §3) |
| GET | `/api/findings/{finding_id}` | Full detail incl. sources, verification checklist, rule trace |
| GET | `/api/findings/{finding_id}/agent-trace` | Investigating/verifying agent runs: tool calls (names + args + truncated results), validated outputs, ledger rows. Not the raw provider payload. |
| POST | `/api/findings/{finding_id}/triage` | `{ "decision": "FALSE_POSITIVE", "comment": "…" }` — append-only |

### 2.5 Reports

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/audits/{id}/report` | Report JSON (summary, findings by status, coverage, "not checked", cost, latency, toolchain) |
| GET | `/api/audits/{id}/report.md` | Markdown export |
| GET | `/api/audits/{id}/report.json` | Full machine-readable export |

### 2.6 Publishing (V1, or MVP if approved)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/audits/{id}/publications/preview` | Body `{ "finding_ids": [...] }` → returns exact review body + inline comments that would be posted, which findings go inline vs body, and the head-SHA check |
| POST | `/api/audits/{id}/publications` | Body `{ "preview_token": "…", "confirm": true }` — posts exactly the previewed content. Review event is always `COMMENT`. Requires user to have write/triage permission on GitHub. |
| GET | `/api/audits/{id}/publications` | History |

Rules: only `VERIFIED` and `NEEDS_HUMAN_REVIEW` (the latter explicitly labelled) findings are selectable by default; `REJECTED` cannot be published. `preview_token` is an HMAC of the preview content + head SHA, valid 15 min, so the confirmed content can't be swapped.

### 2.7 Webhooks (V1)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/webhooks/github` | HMAC-verified, each delivery handled once. Installation, repository and authorization events take access away. `pull_request` (opened, synchronize, reopened, ready_for_review) asks the worker to look at that pull request; closed and converted_to_draft do so when an automatic review of it still waits |
| GET | `/api/repositories/{repo_id}/automatic-reviews` | `{ "enabled": bool, "can_change": bool, "skipped": [{ "pr_number", "reason", "at" }] }`: pull requests whose latest change was not reviewed. Anyone who can read the repository |
| PUT | `/api/repositories/{repo_id}/automatic-reviews` | Body `{ "enabled": bool }`. Workspace owners and admins. Recorded in the activity log |

Reasons: `draft`, `closed`, `too-large`, `switched-off`, `review-limit`, `plan-limit`, `payment-overdue`, `not-readable` (GitHub refuses access), `github-error` (gave up after several tries).

### 2.8 Ops

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness |
| GET | `/api/ready` | DB reachable, worker heartbeat recent, scanner image present |

## 3. Internal (non-HTTP) contracts

| Contract | Location | Definition |
|---|---|---|
| Agent I/O | `prism/agents/*` | `AgentInput`, `AgentOutput`, `CandidateFinding`, `VerificationResult` (AGENT_ARCHITECTURE §2, §8) |
| Scanner adapter | `prism/scanners/base.py` | `run(workspace, targets) -> ScannerRunResult`, `normalize(raw) -> list[NormalizedScannerFinding]` |
| LLM client | `prism/llm/client.py` | `LLMClient.run_structured(...)` (TECH_STACK D-12) |
| Diff map | `prism/github/diffmap.py` | `DiffMap.is_commentable(path, start, end)`, `added_lines(path)` |
