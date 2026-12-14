# Execution log

Facts only: what was done, the evidence, what blocks progress and what is next. Newest first.

## 2026-12-14: from demo to pilot-ready code

**Goal:** acquire and serve the first paying customer. **Result:** the product code for a pilot is
built and tested locally. PRISM has **no customer, no real GitHub connection, no server and no AI
model**. Nothing has been contacted, bought, registered, committed or deployed.

### Completed

| Milestone | What changed | Main files |
|---|---|---|
| Reviews of GitHub pull requests | Pinned commits, correct merge base, changed files fetched by object ID, one-repository read-only token, rate-limit and access-loss handling | `github/fetch.py`, `github/rest.py`, `api/audits.py`, `worker/main.py` |
| Customer separation | Workspaces, activation, daily limits, request rates, fair queue, cancel, delete, export, disconnect, retention | `db/models.py`, `api/account.py`, `api/ratelimit.py`, `worker/maintenance.py`, one migration |
| Honest results | Findings on added lines first; `assert` notes in test files dropped and counted | `review/pipeline.py`, `review/report.py` |
| Verifier rules without a provider | Evidence pack, answers count only if they quote real lines, spending ledger, consent | `review/verification.py`, `llm/` |
| Operations | Operator command, JSON logs, clean shutdown, containers, HTTPS proxy, backup, restore, CI definition | `admin.py`, `deploy/`, `.github/workflows/ci.yml` |
| Product screens | Start, cancel and delete reviews, rate findings, Settings page, true review state in lists | `prism_ui/` |
| Customer material | Security overview and runbook. Business planning documents are kept outside the repository. | `docs/` |

Paths are under `src/prism/` unless they start with another folder.

### Defects found by running it, and fixed

| Defect | Found by |
|---|---|
| The progress page failed on every refresh of a live review | Browser check |
| The worker ignored a stop request, so updates took 6 minutes | Container rehearsal |
| Another container could take the proxy's address and stop it starting | Container rehearsal |
| A real pull request produced about 300 notes, mostly `assert` in tests | Review of a real public pull request |
| Reviews created at the same instant could be listed in the wrong order | Test suite |
| Scans depended on the server's default file permissions | Code reading; fix shown in a Linux container |

### Evidence

| Check | Result |
|---|---|
| Full test suite, with Postgres and the real scanner image | 761 passed, 1 skipped (a Linux-only check; the same behaviour was confirmed in a container) |
| Lint, format, types | Clean |
| Database drift (`alembic check`) | None |
| Known vulnerabilities in runtime dependencies (`pip-audit`) | None known on this date |
| Deliberately breaking 9 key protections | The tests caught all 9 |
| Real public pull request (pallets/flask 2739) | Same files as GitHub; all three scanners ran; one line count differed by 1. **No sign-in or App involved.** A repeat later that day was refused by GitHub's anonymous rate limit. |
| Whole production stack on the maintainer's computer | Started, reviewed the sample pull request, backed up and restored. Done before the last screen changes. |
| Screens, in a browser | Sign-in, repositories, pull request, live progress, findings, rating, settings and disconnect against a simulated GitHub; phone width for Settings; the public demo path |

Not checked in a browser: cancel, delete and export (covered by tests only). Not run: CI, a real
server, rootless Docker, load tests, an outside security review.

### Blockers: these need the owner

| # | Decision or action | Recommendation |
|---|---|---|
| B1 | Commit and push this work | Yes. Pushing also updates the public demo and runs CI for the first time. |
| B2 | Register a development GitHub App | Yes, read-only, installable only on your own account. Free. Settings are in [RUNBOOK.md](RUNBOOK.md) §1. |
| B3 | Server and domain | Wait until B2 works and an interview shows interest. Costs are in [DEPLOYMENT.md](DEPLOYMENT.md). |
| B4 | O3: sending code to an AI provider | Not yet. First public code only, to measure whether a verifier helps. |
| B5 | Model and budget (O1) | One full-size check with Claude Opus 5.5 is estimated at $0.26, above the $0.10 limit. Haiku 5.5 is about $0.0065. Measure quality before choosing. |
| B6 | Two deviations: fetching changed files instead of an archive, and 90-day retention | Confirm both |
| B7 | Pilot price and terms | Test in interviews. Have the agreement checked professionally. |

### Next actions

1. Owner: start customer conversations.
2. B1, then fix whatever CI reports.
3. B2, then sign in and review one real private pull request of your own. Test removing the App too.
4. Review 20 public Python pull requests and record noise and failures.
5. Server rehearsal with rootless Docker, off-site backups, monitoring, and pinned image digests.
6. Database row-level security before a second company shares the server.

### Remaining risks

- Code that has met only a simulated GitHub will probably need fixes when it meets the real one.
- The worker's access to Docker equals control of the server until rootless Docker is proven.
- Customer separation is enforced in application code only.
- The audit log can be changed by anyone with the database password.
- Secrets in formats no scanner knows can be stored in the lines around a finding.
- Most findings end as NEEDS_REVIEW or INCONCLUSIVE. It is unknown whether anyone will pay for that.
- One person runs everything.

### Local state

The development database still needs `uv run alembic upgrade head` before the API is started.
