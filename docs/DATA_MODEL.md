# PRISM — Data Model

PostgreSQL 16. All primary keys are UUIDv7 (time-ordered, non-guessable enough for URLs when combined with authz checks). All timestamps `timestamptz` UTC. Large raw payloads in `jsonb` (compressed by TOAST) with retention purges.

---

> **Implementation note (2026-12-14).** Added: `workspaces`, `finding_feedback`, `worker_heartbeats`, `llm_calls` (ledger only, unused), and workspace, repository and pull request columns on `audits`. See `src/prism/db/models.py`.
>
> **2026-12-30.** Added `github_app_status`: one row that says whether GitHub accepted the App's key the last time the worker used it.

> **Implementation note (2026-12-11).** The review tables and endpoints built so far, and how they differ from this design (JSONB payloads instead of some tables; polling instead of SSE; fixture sources), are listed in [CURRENT_STATUS.md](CURRENT_STATUS.md#deviations-from-the-approved-design).

## 1. Entity-relationship overview

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : has
    USERS ||--o{ REPO_ACCESS : "cached access"
    INSTALLATIONS ||--o{ REPOSITORIES : contains
    REPOSITORIES ||--o{ REPO_ACCESS : ""
    REPOSITORIES ||--o{ AUDITS : ""
    USERS ||--o{ AUDITS : "requested"
    AUDITS ||--|| JOBS : "queued as"
    AUDITS ||--o{ AUDIT_EVENTS : "progress"
    AUDITS ||--o{ CHANGED_FILES : ""
    AUDITS ||--o{ SCANNER_RUNS : ""
    SCANNER_RUNS ||--o{ SCANNER_FINDINGS : ""
    AUDITS ||--o{ AGENT_RUNS : ""
    AGENT_RUNS ||--o{ LLM_CALLS : ""
    AGENT_RUNS ||--o{ CANDIDATE_FINDINGS : ""
    AUDITS ||--o{ FINDINGS : ""
    FINDINGS ||--o{ FINDING_SOURCES : "provenance"
    FINDING_SOURCES }o--|| CANDIDATE_FINDINGS : "agent source"
    FINDING_SOURCES }o--|| SCANNER_FINDINGS : "scanner source"
    FINDINGS ||--o{ EVIDENCE_ANCHORS : ""
    FINDINGS ||--o| VERIFICATIONS : ""
    VERIFICATIONS ||--o{ EVIDENCE_ANCHORS : "verification evidence"
    FINDINGS ||--o{ TRIAGE_DECISIONS : ""
    AUDITS ||--o| REPORTS : ""
    AUDITS ||--o{ PUBLICATIONS : ""
    USERS ||--o{ AUDIT_LOG : "actor"
```

## 2. Tables

### Identity & access

**users** — `id`, `github_user_id` (bigint, unique), `login`, `name`, `avatar_url`, `created_at`, `last_login_at`.

**github_user_tokens** — `user_id` (PK/FK), `access_token_enc` (bytea, AES-GCM), `refresh_token_enc`, `access_expires_at`, `refresh_expires_at`, `key_version`. Never returned by any API.

**sessions** — `id` (random 256-bit, stored as SHA-256 hash), `user_id`, `created_at`, `last_seen_at`, `expires_at`, `revoked_at`. The CSRF token is not stored: it is derived as HMAC-SHA256(`PRISM_SESSION_SECRET`, session ID), so it needs no column (changed 2026-12-07 from `csrf_token_hash`).

**oauth_login_states** — `state_hash` (SHA-256 of the random `state`, PK), `code_verifier` (PKCE), `created_at`, `expires_at` (10 min). Single use: deleted when the callback consumes it. The raw `state` is also held in a short-lived HttpOnly cookie, binding the login to the browser that started it.

**installations** — `id`, `github_installation_id` (unique), `account_login`, `account_type` (User/Organization), `permissions` (jsonb snapshot), `suspended_at`, `created_at`.

**repositories** — `id`, `installation_id`, `github_repo_id` (unique), `full_name`, `private` (bool), `default_branch`, `llm_opt_in_at`, `llm_opt_in_by` (user), `llm_provider_acknowledged` (text), `auto_review_workspace_id` (the workspace that switched automatic reviews on; they are off for any other), `created_at`.

**pull_updates** — (`repository_id`, `pr_number`) PK, `workspace_id`, `waiting_since`, `due_at` (null once handled), `reviewed_sha` (the last commit reviewed automatically), `attempts`, `outcome`, `updated_at`. A changed pull request the worker should look at. The event's content is not stored. Deleted after 30 days. `audits.automatic` marks the reviews that came from here.

**repo_access** — `(user_id, repository_id)` PK, `permission` (read/triage/write/maintain/admin from GitHub), `checked_at`. TTL 10 min enforced in code.

### Audits & jobs

**audits**
| Column | Type | Notes |
|---|---|---|
| id | uuid | |
| repository_id | uuid FK | |
| requested_by | uuid FK users | |
| pr_number | int | |
| pr_title | text | untrusted; display escaped |
| base_ref / head_ref | text | |
| base_sha / head_sha / merge_base_sha | char(40) | pinned |
| status | enum | QUEUED, FETCHING, SCANNING, CONTEXT_BUILDING, INVESTIGATING, VALIDATING, VERIFYING, REPORTING, COMPLETED, PARTIAL, FAILED, CANCELLED |
| is_partial | bool | |
| failure_reason | text | |
| mode | enum | FULL, SCANNERS_ONLY, EVAL_BASELINE_A/B/C/D |
| config_snapshot | jsonb | budgets, enabled agents, limits, price table version |
| toolchain | jsonb | scanner image digest, tool versions, rule pack hash, OSV DB date |
| budget_usd_limit / budget_usd_spent | numeric(10,4) | |
| cancel_requested | bool | |
| created_at / started_at / finished_at | timestamptz | |

Unique partial index: `(repository_id, pr_number, head_sha) WHERE status NOT IN (terminal states)` → enforces FR-AUD-6.

**jobs** — `id`, `audit_id`, `state` (READY/RUNNING/DONE/DEAD), `attempts`, `max_attempts` (2), `lease_owner`, `lease_expires_at`, `last_stage_completed`, `created_at`. Index on `(state, created_at)`.

**audit_events** — `id` (bigserial for ordering), `audit_id`, `ts`, `kind` (STAGE_STARTED, STAGE_DONE, AGENT_STATUS, SCANNER_STATUS, BUDGET, WARNING, ERROR), `payload` (jsonb, no code/secrets). Feeds SSE (`Last-Event-ID` = id).

**changed_files** — `audit_id`, `path`, `previous_path`, `status` (added/modified/removed/renamed), `additions`, `deletions`, `language`, `diff_source` (github/computed), `added_lines` (int4range[] or int[]), `commentable_lines` (int[]), `head_blob_sha`, `content_sha256`, `excluded_reason` (e.g. SECRET_PATTERN, TOO_LARGE, BINARY).

### Scanners

**scanner_runs** — `id`, `audit_id`, `tool` (bandit/opengrep/gitleaks/osv), `version`, `target` (HEAD/BASE), `status`, `exit_code`, `duration_ms`, `raw_output` (jsonb, retention 30 d), `truncated` (bool).

**scanner_findings** — `id`, `scanner_run_id`, `rule_id`, `tool_severity`, `tool_confidence`, `cwe`, `path`, `start_line`, `end_line`, `message`, `fingerprint`, `introduced` (bool; false ⇒ pre-existing), `extra` (jsonb, e.g. OSV advisory id, package, version, fixed_version). Secret values from Gitleaks are **never stored** — only a hash and the location.

### Agents & LLM ledger

**agent_runs** — `id`, `audit_id`, `agent` (SECURITY, BUG, DEPENDENCY, TEST_COVERAGE, ARCHITECTURE, VERIFIER), `target_finding_id` (for verifier runs), `status` (SUCCEEDED/FAILED/REFUSED/BUDGET_EXHAUSTED/TIMED_OUT/CANCELLED/SKIPPED), `prompt_version`, `prompt_sha256`, `model`, `effort`, `context_pack_sha256`, `tool_calls_count`, `output` (jsonb, validated output), `coverage_notes` (jsonb), `error`, `started_at`, `finished_at`.

**llm_calls** — `id`, `agent_run_id`, `seq`, `provider`, `model`, `request` (jsonb, retention 30 d), `response` (jsonb, retention 30 d), `stop_reason`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `latency_ms`, `cost_usd`, `price_table_version`, `request_id` (provider's), `created_at`.

**candidate_findings** — `id`, `agent_run_id`, `local_id`, `payload` (jsonb, the validated `CandidateFinding`), `evidence_valid` (bool), `evidence_errors` (jsonb), `fingerprint`.

### Findings (the product)

**findings** — see §3 for the contract. Columns: `id`, `audit_id`, `public_id` (human-readable, e.g. `PRISM-7F3A-012`), `category`, `cwe`, `title`, `severity`, `confidence`, `path`, `start_line`, `end_line`, `code_evidence` (text, ≤ 40 lines, secrets redacted), `explanation`, `impact`, `remediation`, `verification_status` (VERIFIED/REJECTED/UNCERTAIN/NEEDS_HUMAN_REVIEW), `status_reason` (enum: EVIDENCE_MISMATCH, REFUTED_WITH_EVIDENCE, BUDGET_EXHAUSTED, VERIFIER_REFUSED, SCANNER_HIGH_OVERRIDE, REACHABILITY_UNKNOWN, …), `resolution_notes` (jsonb list of rule applications), `introduced` (bool), `in_diff` (bool), `fingerprint`, `created_at`.

**finding_sources** — `finding_id`, `source_type` (SCANNER/AGENT), `scanner_finding_id` | `candidate_finding_id`, `original_severity`.

**evidence_anchors** — `id`, `finding_id` | `verification_id`, `path`, `start_line`, `end_line`, `quoted_code`, `role`, `valid` (bool), `validation_error`.

**verifications** — `id`, `finding_id`, `agent_run_id` (nullable for deterministic-only), `method` (DETERMINISTIC / LLM_REFUTATION / BOTH), `claim_holds`, `checklist` (jsonb), `corrected_severity`, `refutation_summary`, `rule_trace` (jsonb: which verdict rule fired and why).

**triage_decisions** — `id`, `finding_id`, `user_id`, `decision` (CONFIRMED / FALSE_POSITIVE / ACCEPTED_RISK / WONT_FIX), `comment`, `created_at`. Append-only; latest wins for display.

### Reports & publishing

**reports** — `audit_id` (PK), `summary` (jsonb: counts by status/severity, coverage, cost, latency), `markdown` (text), `json` (jsonb), `generated_at`, `generator_version`.

**publications** — `id`, `audit_id`, `requested_by`, `head_sha_at_publish`, `finding_ids` (uuid[]), `review_body_preview` (text — exactly what was shown and confirmed), `confirmed_at`, `github_review_id`, `status`, `error`.

**audit_log** — `id` bigserial, `ts`, `actor_user_id`, `action`, `target_type`, `target_id`, `ip_prefix`, `outcome`, `metadata` jsonb, `prev_hash`, `hash` (V1 chain). App DB role has INSERT/SELECT only.

## 3. The Finding contract (API/report view)

```json
{
  "finding_id": "PRISM-7F3A-012",
  "category": "INJECTION_SQL",
  "cwe": "CWE-89",
  "title": "User-controlled 'order_by' concatenated into SQL query",
  "severity": "HIGH",
  "confidence": "MEDIUM",
  "location": { "path": "app/reports/views.py", "start_line": 88, "end_line": 91, "in_diff": true },
  "code_evidence": "…exact lines 88-91 at head_sha…",
  "explanation": "…",
  "impact": "…",
  "verification": {
    "status": "VERIFIED",
    "reason": null,
    "method": "BOTH",
    "evidence": [
      { "role": "entry_point", "path": "app/reports/routes.py", "start_line": 12, "end_line": 13, "quoted_code": "…" },
      { "role": "source", "path": "app/reports/views.py", "start_line": 80, "end_line": 80, "quoted_code": "…" }
    ],
    "checklist": [ { "question": "SANITIZED", "answer": "NO", "evidence": [ ] } ],
    "rule_trace": ["evidence_gate:pass", "verdict:VERIFIED(path_exists,not_sanitized,reachable,introduced)"]
  },
  "sources": ["opengrep:<rule-id>", "agent:SECURITY"],
  "remediation": "…",
  "introduced_by_pr": true,
  "human_triage": null
}
```

*(Field values above illustrate shape only; they are not real findings.)*

### Enumerations

- **Severity:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`. Mapping table per scanner kept in code (e.g. Bandit HIGH/HIGH-confidence → HIGH; Opengrep `ERROR` → HIGH, `WARNING` → MEDIUM; OSV uses CVSS where available).
- **Confidence:** `HIGH`, `MEDIUM`, `LOW` — *how sure the reporter is*; separate from verification status.
- **Category (MVP):** `INJECTION_SQL`, `INJECTION_COMMAND`, `INJECTION_CODE`, `INJECTION_TEMPLATE`, `PATH_TRAVERSAL`, `SSRF`, `OPEN_REDIRECT`, `UNSAFE_DESERIALIZATION`, `AUTHN_AUTHZ`, `CRYPTO_WEAKNESS`, `INSECURE_CONFIG`, `SECRET_EXPOSURE`, `VULNERABLE_DEPENDENCY`, `SUSPICIOUS_DEPENDENCY`, `BUG_CRASH`, `BUG_LOGIC`, `BUG_RESOURCE`, `CONTRACT_BREAK`, `TEST_GAP`, `TEST_WEAKENED`, `PROMPT_INJECTION_ATTEMPT`, `OTHER_SECURITY`.

## 4. Indexing & retention notes

- Indexes: `findings(audit_id, verification_status, severity)`, `scanner_findings(scanner_run_id)`, `llm_calls(agent_run_id)`, `audit_events(audit_id, id)`, `audit_log(ts)`.
- Retention purge nulls `llm_calls.request/response` and `scanner_runs.raw_output` after 30 days but keeps token counts and costs (needed for evaluation statistics).
