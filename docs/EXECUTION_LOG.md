# Execution log

Facts only: what was done, the evidence, what blocks progress and what is next. Newest first.

## 2027-01-01: engine 0.7.0, lost purchases, sign-out at GitHub

**Result, reviews (engine 0.7.0):**

- A Bandit note about an import (B403 to B409) becomes a source of the finding whose line uses that
  import. It stays listed when nothing uses it, when one is new and the other old, or when PRISM
  cannot tell. The sample pull request goes from 8 findings to 6.
- A Python file that Bandit or Opengrep skipped without an error now makes the review partial.
- A missing or empty Gitleaks report counted as "nothing found". It is a scanner failure now.
- Opengrep rules that did not run are reported.

**Result, payments:** the hourly check also looks for purchases PRISM never heard of. Before, a
customer whose first webhooks were all lost had paid and got nothing. A second subscription is
written to the activity list once a day instead of every hour. `prism-billing-check` also asks for the
`past_due`, `expired` and `dispute.accepted` events.

**Result, sign-in:** signing out of the last browser ends the GitHub token at GitHub too. Signing in
again ends the same browser's earlier session. A short GitHub outage while a token is renewed no
longer asks people to sign in again.

**Result, set-up:** production refuses keys it could not decode, and billing refuses a webhook secret
it could not use. Both showed up only when the first person signed in or paid.

**Evidence:** whole suite on Windows with a separate, temporary PostgreSQL 16.16: 1,495 passed, 0
failed, 20 skipped (19 need the scanner container, 1 Linux), 7 that need real GitHub not selected.
`alembic check` found no difference between models and migrations. Type and style checks passed.
The engine was compared with 0.6.0 by replay: [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md).

**Not done:** the real scanners were not run. Nothing was sent to GitHub or Dodo. The screenshots of
the sample review still show 8 findings.

## 2027-01-01: import and call grouping fixed

**Result:** engine 0.6.0 had begun to list an XML, FTP or Telnet import separately from a call of the
same module within three lines. They are one finding again, as in 0.5.0. Different modules that
share a CWE stay separate.

**What was tested:** commit `da49b84` plus three changes that were not committed at the time:
`src/prism/review/dedupe.py`, `tests/test_review_accuracy.py` and `docs/CURRENT_STATUS.md`. The
result is not for `da49b84` alone.

**Evidence:** whole suite on Windows: 1,008 passed, 0 failed, 436 skipped (416 need PostgreSQL, 19 the
scanner container, 1 Linux). Type and style checks passed. Of the 30 new test cases, 9 fail on
`da49b84` and all pass with the fix.

**Not done:** the real scanners and the PostgreSQL tests were not run.

## 2027-01-01: review engine 0.6.0

**Result:** five ways a review could mislead its reader were found by reading the engine against
Bandit 1.9.4's published rules, and fixed. No scanner rule, verdict rule or screen changed.

- A lone carriage return shifted line numbers, so real medium findings below it were rejected.
- A declared encoding that can hide code did not make the review partial.
- Invisible and text-reordering characters were shown as they are in the evidence.
- Different problems that share a CWE were merged when close together, and some titles said more
  than the rule had found.
- A report did not say which changed files only the secret scan covers.

**Evidence:** `tests/test_review_accuracy.py`: 21 of its 30 tests fail on engine 0.5.0 and all pass
now. Whole suite on Windows: 978 passed, 0 failed, 436 skipped (416 need PostgreSQL, 19 the scanner
image, 1 Linux). Before and after: [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md).

**Not done:** the three real scanners and the PostgreSQL tests were not run on this engine.
**Next:** run the 73 evaluation cases with the real scanner image.

## 2026-12-14: from demo to pilot-ready code

**Result:** the code for reviewing GitHub pull requests is built and tested locally. PRISM has **no
customer, no real GitHub connection, no server and no AI model**. When this was written, none of it
had been deployed.

### Completed

| Milestone | What changed | Main files |
|---|---|---|
| Reviews of GitHub pull requests | Pinned commits, correct merge base, changed files fetched by object ID, one-repository read-only token, rate-limit and access-loss handling | `github/fetch.py`, `github/rest.py`, `api/audits.py`, `worker/main.py` |
| Customer separation | Workspaces, activation, daily limits, request rates, fair queue, cancel, delete, export, disconnect, retention | `db/models.py`, `api/account.py`, `api/ratelimit.py`, `worker/maintenance.py`, one migration |
| Honest results | Findings on added lines first; `assert` notes in test files dropped and counted | `review/pipeline.py`, `review/report.py` |
| Verifier rules without a provider | Evidence pack, answers count only if they quote real lines, spending ledger, consent | `review/verification.py`, `llm/` |
| Operations | Operator command, JSON logs, clean shutdown, containers, HTTPS proxy, backup, restore, CI definition | `admin.py`, `deploy/`, `.github/workflows/ci.yml` |
| Product screens | Start, cancel and delete reviews, rate findings, Settings page, true review state in lists | `prism_ui/` |
| Customer material | Security overview and runbook | `docs/` |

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

### Blockers: these need an account or a decision

| # | Decision or action | Recommendation |
|---|---|---|
| B1 | Commit and push this work | Yes. Pushing also updates the public demo and runs CI for the first time. |
| B2 | Register a development GitHub App | Yes, read-only, installable only on the maintainer's account. Free. Settings are in [RUNBOOK.md](RUNBOOK.md) §1. |
| B3 | Server and domain | Wait until B2 works. Costs are in [DEPLOYMENT.md](DEPLOYMENT.md). |
| B4 | O3: sending code to an AI provider | Not yet. First public code only, to measure whether a verifier helps. |
| B5 | Model and budget (O1) | One full-size check with Claude Opus 5.5 is estimated at $0.26, above the $0.10 limit. Haiku 5.5 is about $0.0065. Measure quality before choosing. |
| B6 | Two deviations: fetching changed files instead of an archive, and 90-day retention | Confirm both |

### Next actions

1. B1, then fix whatever CI reports.
2. B2, then sign in and review one real private pull request of the maintainer's. Test removing the App too.
3. Review 20 public Python pull requests and record noise and failures.
4. Server rehearsal with rootless Docker, off-site backups, monitoring, and pinned image digests.
5. Database row-level security before a second company shares the server.

### Remaining risks

- Code that has met only a simulated GitHub will probably need fixes when it meets the real one.
- The worker's access to Docker equals control of the server until rootless Docker is proven.
- Customer separation is enforced in application code only.
- The audit log can be changed by anyone with the database password.
- Secrets in formats no scanner knows can be stored in the lines around a finding.
- Most findings end as NEEDS_REVIEW or INCONCLUSIVE. A person has to decide those.
- One person runs everything.

### Local state

The development database still needs `uv run alembic upgrade head` before the API is started.
