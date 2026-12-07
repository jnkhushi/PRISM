# PRISM — Requirements

Each requirement has an ID, a priority, and a phase:

- **MVP** — required for the first deployable version.
- **V1** — after MVP is stable and evaluated.
- **FUTURE** — explicitly deferred; architecture should not block it, but we do not build for it now.

"MUST/SHOULD/MAY" follow RFC 2119 meaning.

---

## 1. Functional requirements

### 1.1 Authentication & GitHub connection

| ID | Requirement | Phase |
|---|---|---|
| FR-AUTH-1 | Users MUST sign in with GitHub via the PRISM GitHub App's user authorization (OAuth web flow). PRISM stores no passwords. | MVP |
| FR-AUTH-2 | PRISM MUST show only repositories that are (a) in an installation of the PRISM GitHub App and (b) accessible to the signed-in user, as reported by GitHub's `GET /user/installations` and `GET /user/installations/{id}/repositories`. | MVP |
| FR-AUTH-3 | Repository access MUST be re-checked against GitHub when an audit is started, not only at login (access can be revoked). | MVP |
| FR-AUTH-4 | Users MUST be able to sign out; sign-out invalidates the server-side session. | MVP |
| FR-AUTH-5 | Organisation/team roles inside PRISM (admin, viewer) | FUTURE |

### 1.2 Repository and PR browsing

| ID | Requirement | Phase |
|---|---|---|
| FR-PR-1 | List open PRs for a selected repository (title, number, author, base/head branch, head SHA, changed-file count). | MVP |
| FR-PR-2 | Show a PR's changed files and diff stats before starting an audit. | MVP |
| FR-PR-3 | Indicate whether the repository is in scope for the MVP (Python files present in the diff). Non-Python changes are scanned by language-agnostic tools only (Gitleaks, OSV) and the UI says so. | MVP |
| FR-PR-4 | Closed/merged PR auditing (useful for evaluation) | V1 |

### 1.3 Audit lifecycle

| ID | Requirement | Phase |
|---|---|---|
| FR-AUD-1 | A user MUST explicitly start an audit for a specific PR **at a specific head SHA**. The audit is pinned to that SHA; later pushes do not change it. | MVP |
| FR-AUD-2 | Audits run asynchronously in a worker; the API returns immediately with an audit ID. | MVP |
| FR-AUD-3 | The UI MUST show live progress: stage, per-agent status, scanner status, budget consumed. (Server-Sent Events.) | MVP |
| FR-AUD-4 | A user MUST be able to cancel a running audit. | MVP |
| FR-AUD-5 | An audit that exceeds its budget or a stage timeout ends in `PARTIAL`, with the report clearly stating what did not run. | MVP |
| FR-AUD-6 | Only one active audit per (repository, PR, head SHA) at a time; duplicate requests return the existing audit. | MVP |
| FR-AUD-7 | Automatic audits triggered by PR webhooks | V1 |
| FR-AUD-8 | Incremental re-audit of only commits added since the last audited SHA | FUTURE |

### 1.4 Deterministic scanning

| ID | Requirement | Phase |
|---|---|---|
| FR-SCAN-1 | Run **Bandit** on changed Python files at head SHA. | MVP |
| FR-SCAN-2 | Run **Opengrep** (TECH_STACK_DECISIONS D-08) with a pinned, versioned, licence-checked Python security rule set on changed Python files. | MVP |
| FR-SCAN-3 | Run **Gitleaks** on the PR's added lines (diff content), and on changed files. | MVP |
| FR-SCAN-4 | Run **OSV-Scanner** on dependency manifests/lockfiles changed by the PR (`requirements*.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile.lock`, `uv.lock`), comparing base vs head to report **newly introduced** vulnerable dependencies. | MVP |
| FR-SCAN-5 | For Bandit and Opengrep, findings MUST be classified as *introduced* (present at head, absent at base on the same code) or *pre-existing*. Pre-existing findings are reported separately and are not counted as PR findings. | MVP |
| FR-SCAN-6 | Raw scanner output (JSON/SARIF) MUST be stored for reproducibility. | MVP |
| FR-SCAN-7 | Additional languages (JS/TS, Go, Java) | FUTURE |

### 1.5 Agent investigation

| ID | Requirement | Phase |
|---|---|---|
| FR-AGT-1 | Security Investigation Agent | MVP |
| FR-AGT-2 | Bug Investigation Agent | MVP |
| FR-AGT-3 | Dependency Audit Agent (deterministic-first; LLM only for reachability explanation) | MVP |
| FR-AGT-4 | Test Coverage & Regression Agent (static analysis only; no test execution) | MVP (static), FUTURE (execution) |
| FR-AGT-5 | Architecture Impact Agent (advisory output only) | V1 |
| FR-AGT-6 | Independent Verification Agent | MVP |
| FR-AGT-7 | Every agent MUST emit schema-validated structured output. Free-form output is rejected. | MVP |
| FR-AGT-8 | Every candidate finding MUST include evidence anchors (path, start line, end line, quoted code) that PRISM validates against the head-SHA file content. Mismatch ⇒ automatic `REJECTED` with reason `EVIDENCE_MISMATCH`. | MVP |

### 1.6 Findings & verification

| ID | Requirement | Phase |
|---|---|---|
| FR-FND-1 | Every finding MUST carry the fields defined in `DATA_MODEL.md §3` (ID, category, severity, confidence, path, line range, code evidence, explanation, impact, verification status, verification evidence, remediation). | MVP |
| FR-FND-2 | Verification statuses: `VERIFIED`, `REJECTED`, `UNCERTAIN`, `NEEDS_HUMAN_REVIEW`. No finding is displayed as confirmed unless `VERIFIED`. | MVP |
| FR-FND-3 | Duplicates across scanners and agents MUST be merged into one finding with full provenance (which sources reported it). | MVP |
| FR-FND-4 | A deterministic scanner finding of severity HIGH or above MUST NOT be silently dropped by an LLM; if the verifier rejects it, it becomes `NEEDS_HUMAN_REVIEW`. | MVP |
| FR-FND-5 | Users can record a human triage decision (confirm / false positive / won't fix) with a comment. This never overwrites the machine verdict; it is stored alongside it. | MVP |

### 1.7 Reporting & publishing

| ID | Requirement | Phase |
|---|---|---|
| FR-REP-1 | Final report page: summary, findings grouped by status and severity, per-finding evidence, scanner coverage, agent coverage, budget/cost/latency, and a "what was not checked" section. | MVP |
| FR-REP-2 | Report export as Markdown and JSON. | MVP |
| FR-REP-3 | Publish a GitHub PR review (event `COMMENT` only — never `APPROVE` or `REQUEST_CHANGES` in MVP) containing user-selected findings, after a preview and explicit confirmation. Requires the optional write permission (see D-04). | V1 (MVP if approved — see open decisions) |
| FR-REP-4 | Inline comments only for findings whose lines are inside the PR diff; others go in the review body. | V1 |
| FR-REP-5 | SARIF export / GitHub code scanning upload | FUTURE |

### 1.8 Hard prohibitions

| ID | Requirement |
|---|---|
| FR-NEVER-1 | PRISM MUST NOT merge PRs, push commits, create branches, modify PR state, or approve PRs. The GitHub App will not be granted `contents: write`. |
| FR-NEVER-2 | PRISM MUST NOT execute repository code (including `setup.py`, build hooks, tests, or package installs) on the backend host. |
| FR-NEVER-3 | No LLM agent may have a tool with external side effects (network, writes, GitHub API). |

---

## 2. Non-functional requirements

### 2.1 Security (summary; full model in `SECURITY_THREAT_MODEL.md`)

| ID | Requirement | Phase |
|---|---|---|
| NFR-SEC-1 | GitHub installation tokens are minted per audit, held in memory only, never logged, never stored at rest, never sent to an LLM or into the scanner container. | MVP |
| NFR-SEC-2 | Detected secrets are redacted from any content before it is sent to an LLM provider. | MVP |
| NFR-SEC-3 | Path-based exclusion list (e.g. `.env*`, `*.pem`, `*.key`, `id_rsa*`) — such files are never sent to an LLM. | MVP |
| NFR-SEC-4 | Scanners run inside a container with no network (except OSV — see D-09), read-only filesystem mount, CPU/memory/time limits, non-root user. | MVP |
| NFR-SEC-5 | All user-facing rendering of repository-derived text is escaped/sanitized (no raw HTML from Markdown). | MVP |
| NFR-SEC-6 | Append-only audit log of security-relevant actions (login, audit start, publish, triage, settings change). | MVP |
| NFR-SEC-7 | Per-repository opt-in acknowledgement before code is sent to an external LLM provider. | MVP |
| NFR-SEC-9 | Streamlit UI: HTML rendering (`unsafe_allow_html`, `st.html`) is used only for PRISM's own static markup, never for repository- or LLM-derived text. Demo deployments are persistently labelled and never process private repositories. (Added 2026-12-07 with D-14.) | MVP |
| NFR-SEC-8 | LLM calls are disabled unless `PRISM_LLM_ENABLED=true` (default `false`). Until the provider data terms (O3) are approved, no real private-repository code may be sent to any LLM API, in development, tests or evaluation. Tests use recorded/fake responses. | MVP (switch exists in config from Phase 0; enforced by the LLM client in Phase 4) |

### 2.2 Reliability

| ID | Requirement | Phase |
|---|---|---|
| NFR-REL-1 | A worker crash MUST NOT leave an audit stuck forever: jobs have leases; an expired lease marks the audit `FAILED` (or re-queues once). | MVP |
| NFR-REL-2 | Every external call (GitHub, LLM, scanner) has a timeout and bounded retries with backoff. | MVP |
| NFR-REL-3 | Failure of one agent does not fail the audit; the report records the agent as `FAILED` and lists the coverage gap. | MVP |

### 2.3 Performance & cost (targets, to be measured)

| ID | Requirement | Phase |
|---|---|---|
| NFR-PERF-1 | Target: an audit of a PR with ≤ 20 changed Python files and ≤ 1,000 changed lines completes in ≤ 10 minutes. | MVP (target) |
| NFR-PERF-2 | **Hard** LLM spending limits: per audit and per user per day. Before every model call, the call's worst-case cost is reserved against every applicable limit. If any limit could be exceeded, the call is not made and no further model calls happen for that audit (or that user that day). Limits are never raised automatically. **Provisional values (O1): $0.10 per audit, $0.50 per user per day.** These are not final, and raising them needs explicit owner approval. | MVP (logic in `prism/core/budget.py` since Phase 0; wired to the ledger in Phase 4) |
| NFR-PERF-3 | PRs larger than a configurable limit (default: 50 changed files or 3,000 changed lines) are refused with an explanation, or audited in "scanners-only" mode. | MVP |

### 2.4 Reproducibility & auditability

| ID | Requirement | Phase |
|---|---|---|
| NFR-REP-1 | Each audit records: repo, PR, base SHA, head SHA, merge-base SHA, scanner versions, rule-pack versions, prompt template versions (hash), model IDs and request parameters, context-pack hashes, all LLM request/response payloads. | MVP |
| NFR-REP-2 | An audit can be **replayed** from stored artifacts (re-run verification and report generation from stored agent outputs without new LLM calls). | V1 |

### 2.5 Maintainability & environment

| ID | Requirement | Phase |
|---|---|---|
| NFR-MNT-1 | Single Python backend codebase (API + worker as two processes from one package). No microservices. | MVP |
| NFR-MNT-2 | Development works on Windows 11 with Docker Desktop (WSL2 backend). No CUDA/GPU. | MVP |
| NFR-MNT-3 | Typed code (Pydantic models, type hints), automated tests for diff mapping, evidence validation, dedup, and verification rules. | MVP |
| NFR-MNT-4 | Deployable to one small Linux VM (or PaaS) + managed PostgreSQL. | MVP |

### 2.6 Data retention (defaults pending approval)

| Data | Default retention |
|---|---|
| Repository snapshot on disk (working copy) | Deleted at end of audit (success or failure). |
| Findings, evidence snippets (≤ 40 lines each), reports | Until user deletes the audit. |
| Raw LLM request/response payloads | 30 days, then purged (they contain source code). |
| Raw scanner output | 30 days. |
| Audit log | 1 year. |

---

## 3. Explicit MVP exclusions

See `DEVELOPMENT_ROADMAP.md §5` for the full list and reasons. Headline exclusions: auto-triggered audits, non-Python languages for LLM agents, test execution / dynamic exploit verification, Architecture Impact Agent, multi-tenant org RBAC, SARIF upload, fine-tuned models, vector database / embeddings, GitHub Enterprise Server.
