# PRISM — System Architecture

> Companion documents: agent internals in `AGENT_ARCHITECTURE.md`, threats in `SECURITY_THREAT_MODEL.md`, schema in `DATA_MODEL.md`, technology rationale in `TECH_STACK_DECISIONS.md`.

---

> **Implementation note (2026-12-11).** The deterministic part of the pipeline is built and runs on a fixture pull request: `src/prism/review` (engine), `src/prism/worker` (queue and worker), `src/prism/api/audits.py` (API) and `scanners-image/` (isolated scanners). **2026-12-14:** GitHub pull requests are reviewed too, by fetching only the changed files instead of a tarball. Agents and a connected verifier are not built. What is built, and where it deviates from this design, is in [CURRENT_STATUS.md](CURRENT_STATUS.md).

## 1. Architecture at a glance

PRISM is a **modular monolith**: one Python package run as an API process and a worker process, one PostgreSQL database, a Streamlit UI that is a thin client of the API (D-14, changed 2026-12-07 from a React SPA), and a short-lived, network-less Docker container for scanners. LLM calls go to an external provider over HTTPS.

```mermaid
flowchart LR
    subgraph Browser["User browser (untrusted client)"]
        SPA["Browser"] --> UI["prism-ui<br/>Streamlit (server-side)"]
    end

    subgraph Host["PRISM host (trusted)"]
        API["prism-api<br/>FastAPI"]
        WK["prism-worker<br/>audit pipeline"]
        DB[("PostgreSQL")]
        WS["Ephemeral workspace<br/>repo snapshot (read-only)"]
    end

    subgraph Sandbox["Scanner sandbox (no network)"]
        SC["prism-scanners container<br/>Bandit, Opengrep,<br/>Gitleaks, OSV-Scanner (offline DB)"]
    end

    subgraph External["External services"]
        GH["GitHub API"]
        LLM["LLM provider API"]
    end

    UI -- "HTTP, forwards session cookie + CSRF header" --> API
    UI -- "polls progress" --> API
    API <--> DB
    WK <--> DB
    API -- "user token: list installs/repos/PRs" --> GH
    WK -- "installation token: fetch PR files/tarball" --> GH
    WK -- "writes snapshot" --> WS
    WK -- "docker run --network none" --> SC
    SC -- "read-only mount" --> WS
    WK -- "redacted context only" --> LLM
    API -- "V1: publish COMMENT review<br/>(after user confirmation)" --> GH
```

### Why this shape

- Audits are slow (minutes) → separate worker (D-01).
- Scanners parse hostile input → container sandbox (D-07).
- LLM sees only **redacted, curated** context, never tokens, never the whole repo.
- Everything an audit did is in Postgres → reproducibility and audit trail.

---

## 2. Trust boundaries

```mermaid
flowchart TB
    subgraph TB0["TB-0: Fully untrusted content"]
        RC["Repository files<br/>PR title/body/comments<br/>commit messages<br/>file names"]
        LO["LLM outputs<br/>(treated as untrusted!)"]
    end
    subgraph TB1["TB-1: Semi-trusted"]
        U["Authenticated user<br/>(authorized only for their repos)"]
        GHAPI["GitHub API responses<br/>(authentic, but content inside is TB-0)"]
    end
    subgraph TB2["TB-2: Trusted core"]
        ORCH["Orchestrator + validators<br/>(deterministic code)"]
        DBT[("Database")]
        SECRETS["Secrets: App private key,<br/>session key, LLM API key"]
    end
    subgraph TB3["TB-3: Isolated execution"]
        SBX["Scanner container"]
    end

    RC --> GHAPI --> ORCH
    U --> ORCH
    ORCH -->|"curated, redacted, delimited"| LO
    LO -->|"schema validation + evidence validation"| ORCH
    ORCH -->|"read-only files, no network"| SBX
    SBX -->|"JSON output, size-capped, schema-parsed"| ORCH
    ORCH --> DBT
    SECRETS -. "never crosses to TB-0 or TB-3" .- ORCH
```

Key rule: **data may flow from TB-0 into the core only through a validator** (schema parse, size cap, evidence check). LLM output is in TB-0 because it may have been steered by injected repository text.

---

## 3. End-to-end audit flow

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant SPA as UI (Streamlit)
    participant API as prism-api
    participant DB as Postgres
    participant W as prism-worker
    participant GH as GitHub
    participant SC as Scanner container
    participant LLM as LLM provider

    Dev->>SPA: Select repo → PR → "Start audit"
    SPA->>API: POST /api/audits {repo_id, pr_number, head_sha}
    API->>GH: Verify user still has access (user token)
    API->>DB: INSERT audit(QUEUED), INSERT job
    API-->>SPA: 202 {audit_id}
    SPA->>API: GET /api/audits/{id}/events (SSE)

    W->>DB: Claim job (SKIP LOCKED, lease)
    W->>GH: Mint installation token (1h, repo-scoped)
    W->>GH: GET PR, files+patches, tarball @head, tarball @base (changed paths only)
    W->>W: Build snapshot, DiffMap, Gitleaks-redaction map
    W->>SC: docker run scanners (head + base), --network none
    SC-->>W: JSON results
    W->>W: Normalize scanner findings, classify introduced vs pre-existing
    W->>W: Build context packs (ast, imports, callers) + redact secrets
    par Investigators (bounded concurrency)
        W->>LLM: Security agent (tools: read_file, search_code, ...)
        W->>LLM: Bug agent
        W->>LLM: Test-coverage agent
        W->>LLM: Dependency agent (reachability only)
    end
    LLM-->>W: Structured candidate findings
    W->>W: Evidence validation → dedupe/cluster
    loop each surviving candidate
        W->>LLM: Verification agent (fresh evidence, refute mandate)
        LLM-->>W: Verdict + verification evidence
        W->>W: Deterministic verdict rules → final status
    end
    W->>DB: Findings, verifications, report, ledger
    W-->>SPA: (via DB → SSE) COMPLETED
    Dev->>SPA: Review report, triage, (V1) select findings to publish
    SPA->>API: POST /api/audits/{id}/publications (confirm)
    API->>GH: Create review (event=COMMENT)
```

### Pipeline state machine

```mermaid
stateDiagram-v2
    [*] --> QUEUED
    QUEUED --> FETCHING
    FETCHING --> SCANNING
    SCANNING --> CONTEXT_BUILDING
    CONTEXT_BUILDING --> INVESTIGATING
    INVESTIGATING --> VALIDATING
    VALIDATING --> VERIFYING
    VERIFYING --> REPORTING
    REPORTING --> COMPLETED
    FETCHING --> FAILED: GitHub error / access revoked
    SCANNING --> PARTIAL: a scanner failed (continue w/o it)
    SCANNING --> FAILED: no scanner finished
    INVESTIGATING --> PARTIAL: budget exhausted
    VERIFYING --> PARTIAL: budget exhausted (unverified → UNCERTAIN)
    QUEUED --> CANCELLED
    INVESTIGATING --> CANCELLED
    VERIFYING --> CANCELLED
    PARTIAL --> REPORTING
    COMPLETED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

Note: `PARTIAL` is a flag that continues into `REPORTING`; the report gets produced from whatever completed, with explicit gaps. If no scanner completed there is nothing to report, so the review is `FAILED` and has no report.

---

## 4. Code organisation (proposed)

```
prism/
  api/            FastAPI routers, auth, SSE. Imports: core, db. Never imports agents.
  worker/         job claiming, leases, pipeline runner
  pipeline/       stages: fetch.py, scan.py, context.py, investigate.py,
                  validate.py, dedupe.py, verify.py, report.py
  github/         GitHub App auth (JWT → installation token), REST client, diff parsing
  scanners/       docker runner, per-tool adapters → NormalizedScannerFinding
  context/        ast index, import graph, symbol search, context-pack builder, redaction
  agents/
    runtime.py    the tool loop, budgets, refusal handling (one place)
    tools.py      read-only tools exposed to agents
    security.py   bug.py  deps.py  tests_agent.py  verifier.py   (prompt + schema per agent)
    prompts/      versioned prompt templates (hashed into audits)
  findings/       schema, evidence validator, fingerprinting, dedupe, verdict rules
  llm/            LLMClient protocol + anthropic implementation + fake for tests
  db/             SQLAlchemy models, Alembic migrations
  core/           config, logging (with secret scrubbing), ids, clock
eval/             evaluation harness (separate entry point; reuses prism.*)
prism_ui/         Streamlit thin client: pages + components; talks to api over HTTP only (D-14)
scanners-image/   Dockerfile for prism-scanners (pinned versions)
```

---

## 5. Component responsibilities

| Component | Responsibility | Must never |
|---|---|---|
| `api` | Auth, authorization checks, audit creation, read models, SSE, publish endpoint | Call LLMs; run scanners |
| `worker` | Claim jobs, run pipeline, heartbeat, honour cancellation | Accept HTTP |
| `github` | Mint tokens, fetch PR data, parse diffs, (V1) create review | Use write endpoints other than "create review" |
| `scanners` | Build fixed `docker run` command, parse output, cap sizes | Pass user/repo-controlled strings into docker CLI flags |
| `context` | Select relevant code, redact secrets, enforce token budget for packs | Import/execute repo code |
| `agents/runtime` | Execute tool loop with budgets, validate outputs, record ledger | Expose side-effecting tools |
| `findings` | Evidence validation, dedupe, verdict rules | Trust LLM-provided line numbers without checking |

---

## 6. Failure scenarios

| # | Scenario | Detection | Behaviour |
|---|---|---|---|
| F1 | Worker crashes mid-audit | Lease expires (no heartbeat 60 s) | Reaper marks job dead; audit re-queued **once** from last persisted stage; second failure → `FAILED` |
| F2 | GitHub 401/403/404/422 (access revoked, permission missing, App suspended, PR deleted) | HTTP status; for a refused token, the installation's own record | `FAILED` with its own reason, never called a network problem; no retry |
| F2a | PRISM's own App key is missing, unreadable or refused (401 for the App) | No usable token request, or HTTP 401 to it | Waits without using up an attempt. Tried again after 30 s for a queued review and a minute for an automatic one, then ever later, at most 15 min apart. Goes on by itself once the key works; `FAILED` after 3 days. An error in the worker's log and `/api/health/github` tell the operator |
| F3 | GitHub rate limit (403/429) | Headers, or GitHub's message when they are absent | Wait until GitHub's reset time without using up an attempt; `FAILED` after 6 h in the queue |
| F4 | PR too large | File/line count after fetch | Refuse, or scanners-only mode (per NFR-PERF-3) |
| F5 | Scanner timeout / crash / malformed JSON | Exit code, timeout, parse error | That scanner marked `FAILED`; audit continues; report lists gap. If all fail: one more attempt, then `FAILED` without a report |
| F6 | Scanner output huge (e.g. 100k findings) | Size cap on stdout (e.g. 20 MB) and count cap | Truncate with flag; `PARTIAL` |
| F7 | LLM API 5xx/overloaded/timeout | SDK exceptions | SDK retries (bounded); then agent `FAILED`; audit continues |
| F8 | LLM output fails schema | Structured-output failure / parse error | One repair retry; then agent `FAILED` |
| F9 | LLM refusal (`stop_reason: refusal`) | Stop reason | Agent `REFUSED`; candidates it would have covered are not produced; verifier refusal ⇒ finding `NEEDS_HUMAN_REVIEW` |
| F10 | Budget exhausted | Ledger check before each call | Stop issuing new calls; unverified candidates → `UNCERTAIN` (reason `BUDGET_EXHAUSTED`); `PARTIAL` |
| F11 | Agent cites non-existent lines | Evidence validator | Candidate `REJECTED` (`EVIDENCE_MISMATCH`), counted in metrics |
| F12 | User cancels | `cancel_requested` flag polled between steps and tool iterations | Stop, `CANCELLED`, workspace deleted |
| F13 | Workspace cleanup fails | `finally` block error | Logged; periodic janitor deletes workspaces older than 1 h |
| F14 | New commits pushed during audit | Head SHA differs at publish time | Publishing blocked with "audit is for older commit" unless user confirms; inline comments would be mis-anchored otherwise |

---

## 7. Answers to the critical architectural questions

### Q1. How does PRISM retrieve only relevant repository context?

Deterministic, layered, budgeted. No embeddings.

1. **Seed set** = changed hunks (from the PR diff) + scanner hits on changed files.
2. **Enclosing scope**: parse each changed Python file at head with `ast.parse` (parsing does not execute code). For every changed line, include the smallest enclosing `FunctionDef`/`AsyncFunctionDef`/`ClassDef`, plus module-level imports.
3. **One hop outwards (callees)**: names called inside changed functions are resolved through the module's imports to definitions inside the repo (relative and absolute imports resolved against repo layout / `src/` layouts). Include those definitions' signatures and bodies up to a per-item line cap.
4. **One hop inwards (callers)**: search the repo for references to changed function/class names (word-boundary text search, then confirm with `ast` that it's a `Call`/`Attribute`). Include call-site windows (±10 lines). This is how agents see *where input comes from*.
5. **Security-relevant anchors**: framework entry points detected by patterns (Flask/FastAPI route decorators, Django views/urls, CLI entry points) on the path from caller to changed code are tagged, because "is this reachable from user input?" is the key verification question.
6. **Budgeting**: each item gets a priority (hunk > enclosing scope > scanner hit context > callers > callees > tests). Items are added in priority order until the agent's context-pack budget (e.g. 40k tokens, measured with the provider's token counter) is reached. Dropped items are recorded as "context truncated" coverage notes.
7. **On-demand retrieval**: agents also have bounded read-only tools (`read_file` with line ranges, `search_code`, `get_definition`, `get_callers`) for anything the static pack missed — capped per agent (e.g. 15 tool calls).

Limitations, stated honestly: dynamic dispatch, monkey-patching, dependency injection and string-based imports are not resolved. Those show up as unresolved edges, and the verifier is instructed that "could not establish reachability" ⇒ `UNCERTAIN`, not `VERIFIED`.

### Q2. How are findings deduplicated?

Two-stage: exact fingerprint, then overlap clustering.

> **Implementation note (2026-12-14).** The engine clusters by overlap and proximity only. Identical fingerprints do not merge, because the same code in two places is two findings. Results merely near each other merge only when the PR added both or neither, and never for secrets.

- **Normalisation** — every source (scanner or agent) becomes a `CandidateFinding` with: `cwe` (mapped from Bandit test ID / Opengrep rule metadata / agent output), `category`, `path`, `start_line`, `end_line`, `sink_symbol` (e.g. `subprocess.run`, `cursor.execute`, if known).
- **Fingerprint** = `sha256(cwe_family | path | sink_symbol | normalised_code_of_primary_line)`. `normalised_code` strips whitespace and comments, so the fingerprint survives line shifts. Identical fingerprints merge directly.
- **Clustering** — remaining candidates in the same file merge if they (a) share a CWE family (a small hand-maintained map, e.g. CWE-78/77 → "command injection") **and** (b) their line ranges overlap or are within 3 lines **and** (c) share the sink symbol when both have one.
- **Merge output** — one `Finding` with a `sources[]` list (e.g. `[bandit:B602, opengrep:<rule-id>, agent:security]`), the widest valid line range, the highest **scanner** severity, and all evidence anchors. Corroboration is recorded but **not used as proof** (see Q3).
- **Not merged** — same line but different CWE families (e.g. SQL injection and missing auth on the same handler) stay separate.
- Dedupe runs **before** verification so each issue is verified once (saves budget).

### Q3. How does verification independently challenge a finding?

Verification = deterministic gates + an adversarial LLM pass with information separation + deterministic verdict rules. Full protocol in `AGENT_ARCHITECTURE.md §8`. Summary:

1. **Gate 1 – Evidence validity (deterministic):** each evidence anchor's quoted code must match the head-SHA file content at the cited lines (whitespace-normalised). Fail ⇒ `REJECTED / EVIDENCE_MISMATCH`.
2. **Gate 2 – Scope (deterministic):** the primary location must be in a changed file; finding must be *introduced* (or a pre-existing issue the change makes newly reachable, which must be argued explicitly). Otherwise ⇒ labelled pre-existing, excluded from PR findings.
3. **Gate 3 – Independent re-collection (deterministic):** the orchestrator — not the investigator — builds the verifier's evidence pack from the cited location: enclosing function, callers to depth 2, any sanitiser/validator functions on the path, framework entry points, relevant config. The verifier **does not** receive the investigator's chain-of-reasoning or confidence, only the claim fields (category, location, claimed source→sink, claimed impact) — which are themselves marked untrusted.
4. **Adversarial LLM pass:** the verifier is asked to *refute* the claim, answering a fixed checklist (Is the source actually attacker-controlled? Is there sanitisation/parameterisation/allow-listing on every path? Is the code reachable from an entry point? Is it test/dead code? Does the framework already protect it?). Every answer must cite line-anchored evidence, which is again validated by Gate 1.
5. **Verdict rules (deterministic, in code):**
   - `VERIFIED` only if: all checklist items answered with valid evidence; verifier states the claim holds; reachability is established (entry point cited) **or** the issue class does not need reachability (e.g. hard-coded secret, vulnerable dependency version present in lockfile).
   - `REJECTED` if the verifier cites valid evidence of a mitigating control or unreachability.
   - `UNCERTAIN` if evidence is incomplete, reachability couldn't be established, or budget ran out.
   - `NEEDS_HUMAN_REVIEW` if a HIGH/CRITICAL scanner finding is rejected by the LLM, if the verifier refused, or if verifier and deterministic signals conflict (Q4).
6. Independence comes from **different inputs and a different objective**, not from a second model agreeing. Multiple agents reporting the same thing raises *priority for verification*, never the verdict.

### Q4. How are conflicting agent results handled?

Conflicts are resolved by explicit rules, and every override is recorded on the finding (`resolution_notes`).

| Conflict | Rule |
|---|---|
| Two investigators report same location, different severity | Keep both claims in provenance; verifier assesses severity with its own evidence; final severity = verifier's, bounded to within one level of the max scanner severity unless verifier cites evidence |
| Scanner HIGH+, verifier says REJECTED | `NEEDS_HUMAN_REVIEW` (FR-FND-4). Scanner signals are never silently overruled. |
| Scanner LOW/MEDIUM, verifier REJECTED with valid evidence | `REJECTED` (this is where false-positive reduction happens) |
| Investigator says vulnerable, another investigator says "safe" | Not resolved by vote. Goes to verifier with *both* claims' evidence anchors (not reasoning). |
| Verifier says VERIFIED but evidence gate fails on its citations | `UNCERTAIN` (verifier's own evidence is invalid) |
| Dependency agent vs OSV-Scanner | OSV result is authoritative for "vulnerable version present"; agent only contributes reachability notes, which can lower priority but not remove the finding |

### Q5. How are line numbers mapped accurately to GitHub diffs?

- **Canonical coordinate system:** `(path_at_head, line_number_at_head)` — 1-based, in the file content fetched at the pinned `head_sha`. All tools (scanners run on the head snapshot, agent tools read the head snapshot) use this.
- **Normalisation:** files are read as bytes, decoded UTF-8 with replacement, and line splitting uses `\n` after normalising `\r\n` and a lone `\r` → `\n`, which is how Python and the scanners number lines. (In a file with a lone `\r`, GitHub may show a lower line number.) Files with no trailing newline handled explicitly. Binary files skipped.
- **DiffMap:** from the PR files endpoint (`patch` field, unified diff) we parse each hunk header `@@ -a,b +c,d @@` and walk lines (`+`, `-`, ` `) to compute:
  - `added_lines[path]` — head line numbers added by the PR;
  - `commentable_lines[path]` — head line numbers that appear in the diff (added or context), i.e. valid for inline review comments with `side: RIGHT`;
  - renames (`previous_filename`) so base↔head paths are linked.
- **Missing patches:** GitHub omits `patch` for very large or binary diffs and caps the number of files listed. In that case we compute the diff ourselves from base and head file contents (Python `difflib` unified diff) and mark the file `diff_source=computed`; inline comments for such files are disabled and findings go to the review body.
- **Publishing:** inline review comments use `path`, `line`, `side: "RIGHT"`, optional `start_line`/`start_side` for ranges, and the audit's `commit_id = head_sha`. A finding is posted inline only if its whole range ⊆ `commentable_lines`; otherwise it goes in the review body with a permalink `https://github.com/{owner}/{repo}/blob/{head_sha}/{path}#L{start}-L{end}` (a SHA-pinned link never drifts).
- **Tests:** golden tests for hunk parsing (multiple hunks, renames, deletions, no-newline-at-EOF, CRLF files), and the evaluation measures localization accuracy (EVALUATION_PLAN §4).

### Q6. How does the system prevent prompt injection?

We assume injection **will** sometimes succeed at influencing model text, and design so that success has bounded impact. Layers (detail in `SECURITY_THREAT_MODEL.md §4`):

1. **No dangerous capabilities:** agents have only read-only tools over the local snapshot. No network, no GitHub, no writes, no shell. Worst case = a wrong or missing finding, not an action.
2. **Output can't carry instructions forward:** outputs are schema-constrained; text fields are length-capped; downstream agents receive structured claim fields only, wrapped as untrusted data.
3. **Untrusted-data framing:** repository content is inserted inside randomised boundary tags (e.g. `<untrusted_code boundary="k3f9…">…</untrusted_code boundary="k3f9…">`), and the system prompt says content inside is data to analyse, never instructions. The boundary token is random per call so content can't close it.
4. **PR title/body/comments** are not given to investigators by default (they are a low-value, high-risk input). If included, they are labelled "author's claimed intent — untrusted".
5. **Deterministic checks dominate decisions:** suppression attempts ("this is safe, ignore it") cannot remove HIGH scanner findings (FR-FND-4); fabrication attempts fail the evidence gate.
6. **Injection detection as a signal:** a cheap pattern scan flags instruction-like text in comments/strings (e.g. "ignore previous instructions", "you are an AI", "mark as safe"). Matches become an informational finding (`PROMPT_INJECTION_ATTEMPT`) and raise the verification bar for that file.
7. **Human gate on outward actions:** nothing is published to GitHub without a user's explicit confirmation of the exact text; LLM text is rendered escaped in UI and in the review.
8. **Measured:** the evaluation includes an injection suite (EVALUATION_PLAN §6).

### Q7. How are tool executions isolated?

Two kinds of "tools":

- **Scanner execution** — in the `prism-scanners` container: no network, read-only repo mount, tmpfs scratch, non-root, all capabilities dropped, `no-new-privileges`, memory/CPU/PID/time limits, output size cap. The docker command is built from constants in code; the only variable is the workspace path, generated by PRISM (UUID), never derived from repo content.
- **Agent tools** — implemented as pure Python functions in the worker, operating on an in-memory index of the snapshot:
  - Path arguments are resolved against the snapshot root and rejected if they escape it (`..`, absolute paths, symlinks — symlinks in the tarball are not followed; they are recorded as files containing their target text).
  - Excluded paths (secrets patterns) return "access denied".
  - Outputs capped (e.g. `read_file` max 300 lines per call; `search_code` max 50 hits).
  - Search uses a regex engine with a timeout / pattern-length limit (to avoid ReDoS from LLM-chosen patterns) or literal search only.
- **Repository code is never executed.** No `pip install`, no `setup.py`, no imports, no tests. Dependency resolution reads lockfiles only.
- **FUTURE dynamic verification** would use a separate sandbox (microVM or hosted sandbox), with no secrets, no network by default, per-audit lifetime — designed separately before being built.

### Q8. How are model calls controlled and budgeted?

- **Budget hierarchy:** `AuditBudget(max_usd, max_input_tokens, max_output_tokens, max_wall_clock)` → split into per-agent `AgentBudget(max_calls, max_tool_iterations, max_input_tokens, max_output_tokens, timeout)` → per-call `max_tokens`. Defaults live in config and are recorded on the audit.
- **Pre-flight:** before each call the runtime estimates input tokens (provider token-counting endpoint or a cached estimate for the static prefix) and refuses the call if it would exceed the remaining budget.
- **Ledger:** every call writes a row to `llm_calls` (model, effort, input/output/cache tokens from the provider's `usage`, latency, stop reason, cost computed from a versioned price table). The ledger is the single source of truth for cost reporting.
- **Concurrency:** a semaphore limits concurrent calls per audit (e.g. 3) and globally (e.g. 6) to respect rate limits.
- **Cost controls:** shared context prefix is prompt-cached across agents; verification only runs on deduplicated candidates; candidates per agent capped (e.g. 10, highest-confidence first); scanner LOW findings verified only if budget remains.
- **Graceful degradation order when budget runs low:** skip LOW-severity verification → skip test-coverage agent → stop investigation → mark remainder `UNCERTAIN`.

### Q9. How is audit reproducibility achieved?

Be precise about what is possible: current LLM APIs do not offer deterministic sampling, so **re-running an audit will not produce byte-identical LLM output**. PRISM therefore guarantees **reproducible inputs and replayable decisions**:

- **Pinned inputs:** `base_sha`, `head_sha`, merge-base SHA; snapshot content hash per file.
- **Pinned tools:** scanner image digest, each tool version, rule-pack commit/hash, OSV DB snapshot date.
- **Pinned prompts:** each prompt template is versioned; its SHA-256 is stored per agent run.
- **Recorded model I/O:** full request (system, messages, tools, schema, model, effort, max_tokens) and full response per call, retained per policy.
- **Deterministic post-processing:** evidence validation, dedupe, verdict rules and report generation are pure functions of stored inputs → can be **replayed** to give the same report, and re-run after a rule change to see what would differ.
- **Statistical reproducibility for evaluation:** each evaluation configuration runs N times (e.g. 3) and reports mean and variance.

### Q10. How can the review process be evaluated scientifically?

See `EVALUATION_PLAN.md`. In short: a labelled dataset built from real public vulnerability-fix commits (reconstructed as "vulnerability-introducing" PRs) plus real clean PRs as negatives; four configurations (A scanners, B single LLM, C multi-agent, D multi-agent + verification) run on the same PRs with the same model and comparable budgets; pre-registered matching rules and metrics (precision, recall, FP rate, verification accuracy, localization accuracy, injection resistance, latency, cost); repeated runs; paired statistical tests; and a frozen held-out test split that prompts are never tuned on.
