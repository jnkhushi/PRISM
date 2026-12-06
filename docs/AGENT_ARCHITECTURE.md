# PRISM — Agent Architecture

> Design rule: **an agent exists only if it has a distinct responsibility, distinct inputs, or distinct tools.** Agents never talk to each other directly. The orchestrator (deterministic code) is the only thing that moves data between them, and it moves only schema-validated, structured fields.

---

## 1. Agent topology

```mermaid
flowchart TB
    subgraph Deterministic["Deterministic layer (no LLM)"]
        FETCH["Fetch + DiffMap"]
        SCAN["Scanners<br/>Bandit · Opengrep · Gitleaks · OSV"]
        CTX["Context builder<br/>ast · imports · callers · redaction"]
        EV["Evidence validator"]
        DD["Deduplicator"]
        VR["Verdict rules"]
        REP["Report builder"]
    end

    subgraph Investigators["Investigation agents (parallel, isolated)"]
        SEC["Security Investigation"]
        BUG["Bug Investigation"]
        DEP["Dependency Audit"]
        TST["Test Coverage & Regression"]
        ARC["Architecture Impact (V1)"]
    end

    VER["Independent Verification Agent"]

    FETCH --> SCAN --> CTX
    CTX -->|"context pack + scanner hits"| SEC
    CTX -->|"context pack"| BUG
    SCAN -->|"OSV diff"| DEP
    CTX -->|"changed symbols + test index"| TST
    CTX -.-> ARC
    SEC & BUG & DEP & TST & ARC -->|"CandidateFinding[] (schema)"| EV
    SCAN -->|"normalized scanner findings"| EV
    EV --> DD
    DD -->|"one claim at a time<br/>claim fields only"| VER
    CTX -->|"fresh evidence pack<br/>built by orchestrator"| VER
    VER -->|"VerificationResult (schema)"| EV2["Evidence validator (again)"]
    EV2 --> VR --> REP
```

No arrows between investigators. No arrow from investigator *reasoning* to the verifier.

---

## 2. Common agent contract

All agents are run by one runtime (`agents/runtime.py`) and share this envelope.

### 2.1 Input envelope (built by the orchestrator)

```python
class AgentInput(BaseModel):
    audit_id: UUID
    agent: AgentName                       # enum
    repo: RepoRef                          # owner/name, head_sha, base_sha
    changed_files: list[ChangedFileSummary]  # path, status, added/removed line ranges
    context_pack: ContextPack              # ordered items, each with path + line range + redacted text
    scanner_findings: list[NormalizedScannerFinding]  # only those relevant to this agent
    budget: AgentBudget
    prompt_version: str                    # e.g. "security@3" (hash stored)
```

### 2.2 Output envelope (enforced via structured outputs + Pydantic)

```python
class EvidenceAnchor(BaseModel):
    path: str
    start_line: int        # 1-based, head SHA
    end_line: int          # inclusive, end - start <= 40
    quoted_code: str       # must match file content at those lines (whitespace-normalized)
    role: Literal["source", "sink", "sanitizer", "entry_point", "config", "test", "other"]

class CandidateFinding(BaseModel):
    local_id: str                          # agent-local, e.g. "SEC-1"
    category: FindingCategory              # enum, see DATA_MODEL
    cwe: str | None                        # e.g. "CWE-89"
    title: str                             # <= 120 chars
    severity: Severity                     # CRITICAL/HIGH/MEDIUM/LOW/INFO
    confidence: Confidence                 # HIGH/MEDIUM/LOW (agent's self-report; advisory only)
    primary: EvidenceAnchor
    evidence: list[EvidenceAnchor]         # 1..8
    explanation: str                       # <= 1500 chars
    impact: str                            # <= 800 chars
    preconditions: list[str]               # what must be true for exploitation
    remediation: str                       # <= 1500 chars
    related_scanner_ids: list[str]         # scanner findings this triages/extends

class AgentOutput(BaseModel):
    findings: list[CandidateFinding]       # max N per agent
    coverage_notes: list[str]              # what it could not check and why (<= 10 items)
```

Rules enforced in code, not in prompts:
- Unknown fields rejected (`additionalProperties: false`).
- Lengths capped; over-long output fails validation.
- More than `max_findings` → keep top-N by severity × confidence, record truncation.
- `confidence` is **never** used to set verification status.

### 2.3 Runtime loop (identical for all agents)

```
messages = [system(prompt_template), user(render(AgentInput) with untrusted delimiters)]
for i in range(budget.max_tool_iterations):
    check cancellation; check budget (pre-flight token estimate)
    response = llm.create(messages, tools=agent.tools, output_schema=AgentOutput)
    ledger.record(response.usage, stop_reason, latency)
    if stop_reason == "refusal":   return AgentResult(status=REFUSED)
    if stop_reason == "max_tokens": one retry with larger max_tokens, else FAILED
    if tool calls: execute each read-only tool (sandboxed, capped) → append results → continue
    else: parse final structured output → validate → return SUCCEEDED
return AgentResult(status=BUDGET_EXHAUSTED, partial=last_valid_output or None)
```

### 2.4 Read-only tool set (the only tools that exist)

| Tool | Input | Output cap | Notes |
|---|---|---|---|
| `read_file` | path, start_line, end_line | 300 lines | Snapshot only; excluded paths denied; secrets redacted |
| `search_code` | literal or limited regex, optional path glob | 50 hits × 3 lines | Regex length ≤ 200, timeout 2 s |
| `get_definition` | symbol name, from_path | 3 matches | Uses ast index |
| `get_callers` | symbol name | 30 call sites | ast-confirmed calls |
| `list_entry_points` | – | 100 | Detected framework routes/CLI |
| `get_scanner_findings` | path? | 50 | Normalized scanner output |
| `get_test_references` | symbol name | 30 | Test files referencing a symbol |

Each agent gets a **subset** (table per agent below). No tool has side effects. No tool touches network, GitHub, DB, or the OS beyond reading the in-memory snapshot index.

### 2.5 Failure statuses (per agent run)

`SUCCEEDED` · `FAILED` (error/schema) · `REFUSED` (provider safety refusal) · `BUDGET_EXHAUSTED` · `TIMED_OUT` · `CANCELLED` · `SKIPPED` (not applicable, e.g. no Python files).
Every non-success status appears in the report's coverage section.

---

## 3. Security Investigation Agent (MVP)

| Aspect | Definition |
|---|---|
| **Responsibility** | Find security vulnerabilities *introduced or made reachable* by the PR in Python code; triage scanner hits with context (is the flagged input really attacker-controlled? is there sanitization?). |
| **Focus classes** | Injection (SQL, command, template, LDAP), path traversal, SSRF, unsafe deserialization (`pickle`, `yaml.load`), authn/authz gaps on new endpoints, insecure crypto/randomness, XXE, open redirect, mass assignment, sensitive data exposure, insecure defaults (debug mode, CORS `*`). |
| **Not responsible for** | Secrets (Gitleaks owns detection), dependency CVEs (Dependency agent), general bugs. |
| **Inputs** | Context pack (hunks, enclosing scopes, callers, entry points), Bandit + Opengrep findings on changed files. |
| **Tools** | `read_file`, `search_code`, `get_definition`, `get_callers`, `list_entry_points`, `get_scanner_findings` |
| **Evidence requirements** | Every finding must cite at least a **sink** anchor; injection-class findings must also cite a **source** anchor or state "source not established" (which caps the eventual verdict at `UNCERTAIN`). |
| **Budget (default, tunable)** | 15 tool iterations, 60k input tokens, 8k output tokens, 4 min, max 10 findings |
| **Failure handling** | On failure, scanner findings still flow to dedupe/verification unchanged. |

## 4. Bug Investigation Agent (MVP)

| Aspect | Definition |
|---|---|
| **Responsibility** | Correctness defects introduced by the change that can cause crashes, data corruption, or security-relevant misbehaviour: unhandled `None`, wrong exception handling (bare `except` swallowing auth failures), resource leaks, off-by-one, inverted conditions, race conditions in shared state, changed function contracts not reflected at call sites. |
| **Not responsible for** | Style, naming, performance micro-optimisations. |
| **Distinct from Security agent because** | Different question ("does this behave as the author intended, and do callers still work?") and different key evidence: **call sites of changed functions** (contract breakage). |
| **Tools** | `read_file`, `search_code`, `get_definition`, `get_callers` |
| **Evidence** | Defect line + at least one anchor showing the triggering condition (e.g. caller passing `None`, or contract change). |
| **Budget** | 12 iterations, 50k input, 6k output, 3 min, max 8 findings |

## 5. Dependency Audit Agent (MVP — deterministic-first)

| Aspect | Definition |
|---|---|
| **Responsibility** | Report vulnerable or suspicious dependencies **introduced** by the PR. |
| **Deterministic part (authoritative)** | OSV-Scanner on manifests/lockfiles at base and head → set difference = newly introduced advisories (package, version, advisory ID, severity, fixed version). Also flags: new dependency added, unpinned spec, VCS/URL dependencies (`git+https://…`), new package index URLs (`--extra-index-url` — dependency-confusion risk). |
| **LLM part (advisory)** | For each introduced advisory, determine **reachability**: does changed code import/use the affected module/function named in the advisory? Output lowers/raises *priority* and adds explanation, never removes an OSV result. |
| **Why an LLM at all** | Advisory text describes affected functions in prose; mapping that to import/usage sites is a judgment task. If the evaluation shows no value, this LLM step is dropped — the agent remains as deterministic code. |
| **Tools** | `search_code`, `read_file` |
| **Evidence** | Manifest/lockfile line anchor (always); usage-site anchors for reachability claims. |
| **Budget** | 6 iterations, 20k input, 3k output, max 10 advisories analysed (highest severity first) |
| **Future** | Typosquatting heuristics (edit distance vs. popular-package list), package-age/maintainer signals. |

## 6. Test Coverage & Regression Agent (MVP — static only)

| Aspect | Definition |
|---|---|
| **Responsibility** | Identify changed behaviour **without** corresponding tests, focusing on security-relevant code (auth, validation, parsing), and removed/weakened tests (deleted assertions, `@skip` added, `assert True`). |
| **Deterministic part** | Changed symbols × test index (`get_test_references`); test files modified/deleted in the PR; diff of assertions count in changed test files. |
| **LLM part** | Judge whether existing tests exercise the *changed* branch (e.g. new error path), and describe the missing test case concretely. |
| **Output category** | `TEST_GAP` / `TEST_WEAKENED` — reported as **advisory**, never as a vulnerability. Verified only via Gate 1 + deterministic check (e.g. "no test references symbol X" is mechanically checkable). |
| **Tools** | `read_file`, `get_test_references`, `search_code` |
| **Budget** | 8 iterations, 30k input, 4k output, max 6 findings |
| **Not in MVP** | Running tests, measuring coverage — requires executing repo code (FR-NEVER-2). FUTURE in sandbox. |

## 7. Architecture Impact Agent (V1)

| Aspect | Definition |
|---|---|
| **Responsibility** | Detect security-relevant structural change: new network-facing endpoints, new outbound network calls, new file-system/subprocess usage in modules that previously had none, changes to auth middleware/decorators, public API signature changes, layering violations against a repo-provided rules file (`.prism.yml`). |
| **Why V1, not MVP** | Mostly deterministic (import graph diff + pattern detection); the LLM adds summarisation. Lower value-per-effort than the other agents; ship after evaluation shows the core works. |
| **Output** | `ARCHITECTURE_NOTE` items (advisory), plus "attack-surface delta" section in the report. |
| **Tools** | `list_entry_points`, `get_callers`, `search_code`, `read_file` |

## 8. Independent Verification Agent (MVP) — the core

### 8.1 Mandate

Given **one** deduplicated claim, try to **disprove** it. Produce a verdict and line-anchored verification evidence. The verifier is allowed — and expected — to reject.

### 8.2 What the verifier receives

| Receives | Does **not** receive |
|---|---|
| Claim fields: category, CWE, title, primary location, claimed source/sink anchors, claimed preconditions, claimed impact — all wrapped as *untrusted claim* | The investigator's free-text explanation and reasoning (anchoring risk; injection carrier) |
| A **fresh evidence pack built by the orchestrator** from the cited location: enclosing function, callers to depth 2, sanitizer/validator definitions on the path, entry points, framework config | The investigator's confidence |
| Scanner metadata if a scanner was a source (rule ID, rule description) | Which or how many agents reported it (no "majority" bias) |
| Read-only tools (same set as Security agent) with its own budget | Other claims in the same audit |

### 8.3 Fixed refutation checklist (structured output)

```python
class CheckItem(BaseModel):
    question: CheckQuestion   # enum below
    answer: Literal["YES", "NO", "UNKNOWN", "NOT_APPLICABLE"]
    evidence: list[EvidenceAnchor]  # required unless UNKNOWN/NOT_APPLICABLE
    note: str  # <= 400 chars

class VerificationResult(BaseModel):
    claim_holds: Literal["HOLDS", "REFUTED", "UNDETERMINED"]
    checklist: list[CheckItem]
    corrected_severity: Severity | None
    corrected_location: EvidenceAnchor | None
    refutation_summary: str   # <= 800 chars
```

Checklist questions (category-specific subsets):
1. `SOURCE_ATTACKER_CONTROLLED` — Is the claimed source actually influenced by an external party?
2. `PATH_EXISTS` — Is there a data/control path from source to sink in the code shown?
3. `SANITIZED` — Is there validation, escaping, parameterisation or allow-listing on every path?
4. `REACHABLE` — Is the code reachable from an entry point (route, CLI, task)?
5. `FRAMEWORK_PROTECTED` — Does the framework/config already mitigate it (e.g. ORM parameterisation, auto-escaping)?
6. `TEST_OR_DEAD_CODE` — Is this only in tests, examples, or unreachable code?
7. `INTRODUCED_BY_PR` — Is the vulnerable behaviour new in this PR (vs base)?
8. `IMPACT_PLAUSIBLE` — Is the claimed impact consistent with what the sink can do?

### 8.4 Deterministic verdict rules (code, unit-tested)

```
validate all checklist evidence via Gate 1; invalid anchors → treat that answer as UNKNOWN

if verifier REFUSED or FAILED:
    status = NEEDS_HUMAN_REVIEW if source includes scanner HIGH+ else UNCERTAIN
elif claim_holds == "REFUTED" and (SANITIZED=YES or REACHABLE=NO or TEST_OR_DEAD_CODE=YES
                                     or FRAMEWORK_PROTECTED=YES or SOURCE_ATTACKER_CONTROLLED=NO) with valid evidence:
    status = NEEDS_HUMAN_REVIEW if scanner severity >= HIGH else REJECTED
elif claim_holds == "HOLDS" and PATH_EXISTS=YES and SANITIZED=NO and INTRODUCED_BY_PR=YES
         and (REACHABLE=YES or category in NO_REACHABILITY_NEEDED):
    status = VERIFIED
else:
    status = UNCERTAIN
```

`NO_REACHABILITY_NEEDED` = {hard-coded secret, vulnerable dependency present in lockfile, weakened test}.

### 8.5 Category-specific verification shortcuts (deterministic)

| Category | Verification |
|---|---|
| Hard-coded secret (Gitleaks) | Deterministic: secret matched at added line; LLM verifier only judges "test fixture / placeholder?" → can downgrade to `NEEDS_HUMAN_REVIEW`, never to `REJECTED` |
| Vulnerable dependency (OSV) | Deterministic: version in head lockfile within advisory's affected range ⇒ `VERIFIED` (presence); reachability added as annotation |
| TEST_GAP | Deterministic check that no test references the symbol/branch; otherwise `UNCERTAIN` |

### 8.6 Budget

Per claim: 10 tool iterations, 40k input, 5k output, 3 min, effort `high`. Claims verified in priority order (severity, then number of independent sources). When budget is exhausted, remaining claims → `UNCERTAIN (BUDGET_EXHAUSTED)`.

---

## 9. Communication contracts and boundaries

| From → To | Allowed payload | Forbidden |
|---|---|---|
| Orchestrator → Investigator | `AgentInput` | Other agents' outputs |
| Investigator → Orchestrator | `AgentOutput` (validated) | Anything unvalidated |
| Orchestrator → Verifier | One `ClaimForVerification` + fresh evidence pack | Investigator explanation, confidence, source count |
| Verifier → Orchestrator | `VerificationResult` (validated) | — |
| Any agent → external world | Nothing | All side effects |

All text fields crossing a boundary are length-capped and, when re-inserted into a prompt, wrapped as untrusted.

---

## 10. Prompt management

- Templates live in `prism/agents/prompts/<agent>/v<N>.md`; changing a prompt requires a new version file.
- The rendered system prompt prefix (role, rules, schema description) is stable to enable prompt caching; volatile content (context pack) comes after.
- Each agent run stores `prompt_version` and `sha256(template)`.
- Prompts are tuned only on the **dev split** of the evaluation dataset; the **test split** is frozen (EVALUATION_PLAN §3.4).

## 11. Why not more agents?

Rejected candidates: separate "Severity Scorer" (that's a field, verified by the verifier), "Remediation Agent" (investigators already propose a fix; a separate call doubles cost for little gain), "Debate agents" / multiple verifiers voting (agreement ≠ evidence; costs scale linearly; considered as a V1 evaluation ablation only).
