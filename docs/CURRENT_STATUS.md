# Current status

Updated 2027-01-01. This page records what is built, what is partial, and where the code
deliberately differs from the approved design documents. The design documents themselves
stay as approved on 2026-12-07.

## Towards the first customer (2026-12-29)

| Area | Built | Not proven |
|---|---|---|
| Automatic reviews | A switch on each repository's page, and a list of changes that were not reviewed | Real GitHub |
| Plans | Solo, for one developer, next to Team and Growth. No prices are set | Whether anyone wants to pay |
| Payments | Refunds and disputes are shown; test and live subscriptions are kept apart; `prism-billing-check` compares prices, products and the webhook with the provider | Any real call to Dodo |
| Live payments | Refused until they are approved and the terms, privacy and refund pages and a support address are set | – |
| Production containers | Base images pinned by digest | These exact images have not been built or started |

**PRISM is not in production.** There is no server, domain, production GitHub App, payment account or
customer.

## Automatic reviews (2026-12-28)

An owner or admin can switch them on for one repository. A `pull_request`
webhook leaves a note; the worker asks GitHub about the pull request about two minutes after the
last push and queues a review of that commit, within the same limits as a manual one. A newer push
replaces an automatic review that has not begun, unless a limit refuses the newer one. A commit
whose review a person cancelled is not reviewed automatically again; a newer commit is.

When a pull request is closed or becomes a draft, the worker asks GitHub, cancels its automatic
review if that has not begun, and gives it back to the plan. A review that a person started stays.
A renamed repository is still read: PRISM follows GitHub's redirect, on GitHub's own address only,
and compares the repository's ID.

While GitHub gives no answer about a pull request, the worker keeps asking. The tries start one
minute apart and back off to 15 minutes, and it gives up after three days. This delays other
customers only when three in a row get no answer, which counts as GitHub being away.

A GitHub App key that is missing, unreadable or refused is treated the same way, also for reviews
that are already queued: they wait up to three days and go on by themselves once the key works. A
queued review that has waited more than six hours still fails if GitHub then has another problem.

`/api/health/github` and `prism-admin check` show whether GitHub accepts the App's key: `healthy`,
`degraded` or `unknown`. The worker keeps this in one database row; customers do not see it.

GitHub does not repeat a webhook that failed. While at least one repository has automatic reviews
on, the worker asks GitHub every hour for failed `pull_request` webhooks of the last three days and
has them sent again, at most 50 an hour and those tried least often first. It uses the App's own
key and needs no further permission.

**Known gap:** a pull request that is moved to another base branch without a push is not reviewed
again by itself. Someone has to push or start the review.

Tested only with generated events and a simulated GitHub. The development App receives no webhooks,
so nothing starts by itself there.

## Milestone: teams, plans, webhooks and measurement (2026-12-15)

The right-hand column says what has not been proven.

| Area | Built | Not proven |
|---|---|---|
| Teams | Owner, admin and member roles; removal; activity history | – |
| GitHub webhooks | Signed; repeats and late ones are harmless; an hourly check as backup | Real GitHub |
| Plans and billing | Monthly limits, invoices by hand, online payments through Dodo Payments | Any real call to Dodo |
| Screens | First steps, Team, Plan and billing, account security, Help | Real customers |
| Scanner rules | 8 new PRISM rules, 5 of them follow request data inside a function | Real pull requests |
| Evaluation | 73 labelled examples and recorded runs: [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md) | Real repositories |
| Database | API and worker have limited logins; customers are separated by row-level security | – |
| Monitoring | Request IDs, stuck-queue alarm, `prism-admin check` | An outside alert service |

## Milestone: reviews of GitHub pull requests (2026-12-14)

Work log with evidence: [EXECUTION_LOG.md](EXECUTION_LOG.md). On 2026-12-27 a
development GitHub App was registered and installed on the maintainer's account, and one check read a
small pull request in a private test repository. That check was run by hand, not by CI. On
2026-12-31 two parts of the validation against real GitHub passed, also by hand: steps 1–4 (App
configuration, authentication, installation token, reading a pull request's files), and step 5a, the
sign-in check of `prism-github-check`. Both are **REAL VERIFIED**; step 5a passed 17 checks with no
warning or failure. On 2027-01-01 step 5b, signing in and out on PRISM's own page with a separate
database, was **REAL VERIFIED** too. **Steps 6–12 (webhooks, automatic and stored reviews, retries and
the rest) are unverified, so the GitHub integration as a whole is not verified. There is no production
App.** Evidence and limits:
[GITHUB_VALIDATION.md](GITHUB_VALIDATION.md).

| Area | Built | Proven by |
|---|---|---|
| Review of a GitHub pull request | Request, access check, pinned commit, short-lived token for one repository, changed files fetched by object ID, same engine | Tests against a simulated GitHub. The fetch code and scanners also ran once on a real public pull request, without sign-in. On 2026-12-27 the fetch code also read one small pull request in a private test repository through the development App. |
| Workspaces | One per GitHub account; GitHub repository access is membership; new ones wait for activation | Isolation tests on every review endpoint |
| Limits | Daily reviews per workspace, request rates, one running review per commit, fair queue | Tests with Postgres |
| Data control | Cancel, delete, export, disconnect, delete account, retention clean-up | Tests and a browser check |
| Operations | `prism-admin`, JSON logs, worker health, production containers, backup and restore | Tests and one local rehearsal |
| Verifier rules | The provider-independent half: evidence pack, answer checks, spending ledger, consent | Tests with fake answers. **No model is connected and the worker cannot call one.** |

Deviations from the approved design, still to be confirmed:

| Document | Design | Implemented | Why |
|---|---|---|---|
| SYSTEM_ARCHITECTURE §3 | Download a tarball of the repository | Fetch only the files the pull request changes, by Git object ID | Less customer code is copied, and there is no archive to attack. Cost: scanners do not see unchanged files. |
| REQUIREMENTS §2.6 | Findings kept until the user deletes them | 90 days by default, set per workspace | Holding less customer data is safer |
| DATA_MODEL | No tenant concept | `workspaces` table; reviews belong to it | Needed for limits, deletion and offboarding |
| Roadmap proposal 3.4 | Database row-level security | Built on 2026-12-15, per workspace. Repository access inside a workspace is still checked by code | – |

## Milestone: deterministic review slice (approved decisions D1–D4, 2026-12-11)

A complete review runs end to end on a controlled **fixture** pull request. No LLM is
involved anywhere (O3 is still pending).

| Decision | What was approved |
|---|---|
| D1 Cloud demo | Community Cloud runs the real engine in the visitor's session. Only the scanner step is replayed, from a run recorded with the real scanner image on the same fixture. The replay refuses if the fixture content differs. The UI and reports say so. |
| D2 Scanners | Bandit, Opengrep with PRISM-owned rules, and Gitleaks, in one pinned Docker image. OSV-Scanner is deferred. Build-time downloads are pinned and checksummed. |
| D3 Verdicts | Evidence fails → REJECTED, except HIGH+ → NEEDS_REVIEW (never dropped). Gitleaks secret on an added line with valid evidence → CONFIRMED. Other valid HIGH+ → NEEDS_REVIEW. Otherwise → INCONCLUSIVE. Repository text never affects a verdict. |
| D4 API scope | Fixture reviews were approved for any signed-in user. Since 2026-12-28, starting one needs membership of an activated workspace. They are readable only by the requester. They carry `source = FIXTURE` everywhere. GitHub PR reviews were added on 2026-12-14 (see above). |

### What runs

| Stage | Code | Status |
|---|---|---|
| Intake | `prism/review/source.py` | Working for fixtures. The "head SHA" is a content hash of the tree (sha256 over sorted path and file hashes, first 40 hex), not a Git SHA. Symlinks, files outside the tree, binary files and files over 512 KB are skipped with a reason. |
| Manifest | `prism/review/manifest.py` | Working: unified diffs, added-line numbers, size limits (50 files / 3,000 changed lines), exclusions |
| Scanners | `prism/review/scanners.py`, `scanners-image/` | Working: one container per review, isolation flags below. A recorded-run replayer for the public demo. |
| Output validation | `prism/review/scanners.py` | Working: Pydantic schemas per tool, size and count caps, path containment, redaction check |
| Evidence check | `prism/review/evidence.py` | Working: file exists at head, range valid, scanner's quoted line matches. Secret lines are redacted in evidence. Invisible and text-reordering characters are spelled out, for example `<U+202E>`. |
| Deduplication | `prism/review/dedupe.py` | Working: same problem family, same file, within 3 lines. Results PRISM has no category for merge only with the same rule, or with a rule about the same module (the import and its calls, for XML, FTP and Telnet). A note about an import (B403 to B409) becomes a source of the finding whose line uses that import, at any distance in the same file, if both are new or both are old. Without such a finding it stays listed. Failed-evidence results are never merged into valid ones. |
| Verdicts | `prism/review/verdicts.py` | Working: D3 rules with a rule trace |
| Reports | `prism/review/report.py` | Working: JSON and Markdown. Markdown escapes repository text into code spans and fences longer than any backtick run. |
| Queue and worker | `prism/worker/main.py` | Working: Postgres queue, `FOR UPDATE SKIP LOCKED`, leases renewed per stage, 2 attempts, then FAILED |
| API | `prism/api/audits.py` | Working: see below |
| UI | `prism_ui/review_views.py` | Working: sample PR, progress, findings, export, dashboard |
| Public demo | `prism/review/demo_backend.py`, `prism_ui/demo.py` | Working: in-process API with the same response shapes |

### Scanner isolation (`docker run` flags)

`--network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001
--memory 1g --memory-swap 1g --cpus 1 --pids-limit 128 --tmpfs /tmp:rw,nosuid,nodev,size=256m`,
with the workspace mounted at `/scan/src:ro` (one level below Gitleaks' target, because Gitleaks
always obeys a `.gitleaksignore` in the folder it scans). The worker kills the container on timeout and deletes
the workspace afterwards. Each tool also has a 60-second timeout inside the container.

Image `prism-scanners:0.3.0`:

| Component | Version | Pinning |
|---|---|---|
| Base | `python:3.14-slim` | by digest |
| Bandit | 1.9.4 | `pip install --require-hashes` |
| Opengrep | 2.1.0 | `ADD --checksum=sha256:…` (the release publishes no checksum file; the hash was computed when the binary was first downloaded) |
| Gitleaks | 8.30.1 | `ADD --checksum=sha256:…` from the release's checksum list |
| Rules | `scanners-image/rules/` | PRISM-owned, MIT. No Semgrep registry rules. |

### API (decision D4)

| Endpoint | Notes |
|---|---|
| `GET /api/fixtures`, `GET /api/fixtures/{id}` | The fixture with its diff |
| `POST /api/audits` `{"fixture_id": ...}` | CSRF required; unknown fields rejected; 202 for a new review, 200 with the existing one while it is still running; 403 `workspace-not-active` unless GitHub confirmed the person in an activated workspace within the last 10 minutes (PRISM asks GitHub again when needed); written to the audit log |
| `GET /api/audits`, `GET /api/audits/{id}` | Own reviews only; status, stages (from events), scanners, counts, coverage |
| `GET /api/audits/{id}/findings` | Findings with evidence, sources, reason, rule trace |
| `GET /api/audits/{id}/report.json`, `.../report.md` | Downloads; 409 before the review finishes |

Anyone else's review returns 404, the same as a review that does not exist.

### Deviations from the approved design

| Document | Design | Implemented now | Why |
|---|---|---|---|
| DATA_MODEL §2 | Normalised tables for changed files, scanner results, evidence, verification history | `findings.payload`, `scanner_runs.payload` and `reports.manifest` hold the engine's JSON; a few columns are kept for filtering | The engine's models are the contract; this avoids a second schema while the shape settles. Revisit in Phase 3. |
| DATA_MODEL `audits` | Audit belongs to a repository and PR | `source` (`FIXTURE` or `GITHUB`) and `fixture_id`; repository and PR stored as text | Fixture reviews have no GitHub repository row |
| API_DESIGN §2.3 | SSE progress stream | The UI polls `GET /api/audits/{id}` every 2 seconds | Streamlit cannot consume SSE without a custom component, which the UI rules forbid |
| API_DESIGN §2.4 | Triage endpoints | Not built | Phase 3 |
| AGENT_ARCHITECTURE §8.4 | Verdict rules include the verifier's result | Verifier recorded as `verifier:not_run` in every trace | Agents wait on O3 |

### Tests

The suite covers scanner parsing and validation, malformed and truncated output, unredacted
secrets, unsafe paths, timeouts and failures (partial reviews), evidence errors (missing file,
out-of-range and wrong lines, quote mismatch), deduplication, high-severity preservation,
verdict rules and their determinism, prompt-injection text having no effect on verdicts,
replay refusal, report escaping, API authorisation (401, CSRF, 404 for other users,
idempotency), worker leases and retries, and the UI over both the API and the demo backend.
`tests/test_scanner_suppression.py` runs the real Docker image on hostile repositories: every
known way to silence a scanner, folders the tools skip by default, and planted secrets that must
reach no output. Another test checks the image agrees with the recording. These are skipped where
the image is not built, so **run them after any scanner version change**.

Measured results on synthetic examples, with their limits, are in
[EVALUATION_RESULTS.md](EVALUATION_RESULTS.md). Accuracy on real pull requests has not been measured.

## Still blocked or not built

- **Proof against real GitHub.** The development App's read-only connection (steps 1–4) and
  sign-in, also on PRISM's own page (step 5), are verified. Webhooks, automatic reviews and a complete
  stored review (steps 6–12) are not, and no production App exists
  ([GITHUB_VALIDATION.md](GITHUB_VALIDATION.md), [GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md)).
- **O3** (sending code to an LLM provider). It blocks Phases 4–6 agents.
- **Self-hosted deployment** (no VM yet). The containers and runbook are ready and were rehearsed locally.
- OSV-Scanner, base-commit scanning, full DiffMap and AST context, triage, a connected AI verifier and evaluation on real pull requests.
