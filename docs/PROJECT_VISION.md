# PRISM — Project Vision

**PRISM** = **P**ull **R**equest **I**ntelligence, **S**ecurity and Verification **M**ulti-Agent System.

> Status: DRAFT for architecture review. No code exists yet. Nothing in this document is a measured result.

---

## 1. Problem statement

Code changes — human-written and increasingly AI-generated — introduce security vulnerabilities and regressions. Teams today rely on two families of tooling, and both have structural gaps:

| Tool family | Strength | Structural gap |
|---|---|---|
| Deterministic scanners (Opengrep, Bandit, Gitleaks, OSV-Scanner) | Reproducible, cheap, well-understood rules | No cross-file context. Cannot tell if input is already sanitized upstream, if a sink is reachable, or if a flagged pattern is a test fixture. Produce noise that reviewers learn to ignore. |
| LLM code reviewers | Read context, reason about intent, explain | Assert things confidently without proof. Hallucinate line numbers and APIs. Can be manipulated by text inside the code they read (prompt injection). "Two models agreeing" is not evidence. |

The engineering problem PRISM addresses: **produce PR security findings that a reviewer can trust, because every finding carries checkable evidence and has survived an independent attempt to disprove it — and say "uncertain" when it has not.**

## 2. What PRISM is

An auditing system for GitHub Pull Requests that:

1. Runs established deterministic scanners on the PR's changed code.
2. Runs specialized, narrowly-scoped LLM agents that investigate the change with read-only tools and must cite exact code evidence.
3. Mechanically validates every cited piece of evidence against the actual file content at the PR's head commit.
4. Sends every surviving candidate finding to an **independent Verification Agent** whose job is to *refute* it, working from fresh evidence rather than the investigator's reasoning.
5. Produces a report where each finding is labelled `VERIFIED`, `REJECTED`, `UNCERTAIN` or `NEEDS_HUMAN_REVIEW`, with the evidence for that label.
6. Lets a human approve and optionally publish a review to GitHub.

## 3. What PRISM is not

- **Not an auto-merger.** PRISM never merges, approves-to-merge, pushes commits, or changes branch protection. This is a hard architectural constraint, enforced by GitHub App permissions, not just by code.
- **Not a replacement for scanners.** Scanners are the floor. LLMs add context on top.
- **Not an exploit-proof engine (in the MVP).** `VERIFIED` in the MVP means *"verified by static evidence: the source→sink path, the absence of sanitization, and the exact lines were independently confirmed"*. It does **not** mean a working exploit was executed. Dynamic verification in a sandbox is a future capability (see roadmap).
- **Not a general code-quality linter.** Style comments are out of scope.

## 4. Target users

| User | Need |
|---|---|
| Developer opening a PR | Know, before merge, whether the change introduced a real security problem, with the exact lines and a fix. |
| Reviewer / tech lead | Triage fewer, better findings; see why each one is believed. |
| Security engineer | Audit trail: what was scanned, which model saw what, why a finding was rejected. |

## 5. Guiding principles (in priority order)

1. **Correctness over coverage.** A short list of trustworthy findings beats a long noisy list. Every metric we report will include precision and false-positive rate, not just "issues found".
2. **Evidence or it didn't happen.** No finding is shown as confirmed unless its evidence anchors (file, line range, quoted code) match the real file at the audited commit.
3. **Untrusted input everywhere.** Repository content, PR titles, descriptions, comments, and even other agents' output are treated as untrusted data.
4. **Least privilege.** Read-only GitHub permissions by default; LLM agents get no tools that can change anything.
5. **Honest uncertainty.** `UNCERTAIN` and `NEEDS_HUMAN_REVIEW` are first-class outcomes, not failures.
6. **Measurable value.** Every architectural layer (scanners → single LLM → multi-agent → verification) must be justified by an experiment we can actually run (see `EVALUATION_PLAN.md`).
7. **Buildable by a small team on Windows.** Monolith, one database, no GPU, API-based models, no microservices.

## 6. MVP scope (one sentence)

> A signed-in developer can pick a PR in a **Python** repository they have installed the PRISM GitHub App on, run an audit, watch its progress, and read a report of evidence-anchored, independently verified findings — with publishing to GitHub as an explicit, human-approved final step.

Details and the MVP/future split are in `REQUIREMENTS.md` and `DEVELOPMENT_ROADMAP.md`.

## 7. Success criteria for the project

These are **targets to be measured**, not claims:

- The evaluation harness can run baselines A–D (`EVALUATION_PLAN.md`) on a labelled dataset built from real, public vulnerability-fix history.
- Configuration D (multi-agent + verification) shows a measurable precision improvement over C without an unacceptable recall loss — or, if it does not, we report that honestly and investigate.
- Zero cases in the prompt-injection test suite where repository content causes a side effect (none should be possible by construction) and a measured rate of findings suppressed or fabricated by injected text.
- Per-PR cost and latency are measured and reported from the system's own ledger.

## 8. Document map

| Document | Purpose |
|---|---|
| `REQUIREMENTS.md` | Functional and non-functional requirements, MVP vs future |
| `SYSTEM_ARCHITECTURE.md` | Components, data flows, trust boundaries, failure handling, answers to the 10 critical questions |
| `AGENT_ARCHITECTURE.md` | Each agent's contract, tools, budgets, verification protocol |
| `SECURITY_THREAT_MODEL.md` | STRIDE-style threat model and controls |
| `DATA_MODEL.md` | Database schema and the Finding contract |
| `API_DESIGN.md` | REST + SSE API |
| `EVALUATION_PLAN.md` | Scientific evaluation design |
| `DEVELOPMENT_ROADMAP.md` | Phased plan, complexity estimates |
| `TECH_STACK_DECISIONS.md` | Decision records for each technology choice |
