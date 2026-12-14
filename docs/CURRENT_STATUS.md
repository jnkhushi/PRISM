# Current status

Updated 2026-12-11. This page records what is built, what is partial, and where the code
deliberately differs from the approved design documents. The design documents themselves
stay as approved on 2026-12-07.

## Milestone: deterministic review slice (approved decisions D1–D4, 2026-12-11)

A complete review runs end to end on a controlled **fixture** pull request. No LLM is
involved anywhere (O3 is still pending).

| Decision | What was approved |
|---|---|
| D1 Cloud demo | Community Cloud runs the real engine in the visitor's session. Only the scanner step is replayed, from a run recorded with the real scanner image on the same fixture. The replay refuses if the fixture content differs. The UI and reports say so. |
| D2 Scanners | Bandit, Opengrep with PRISM-owned rules, and Gitleaks, in one pinned Docker image. OSV-Scanner is deferred. Build-time downloads are pinned and checksummed. |
| D3 Verdicts | Evidence fails → REJECTED, except HIGH+ → NEEDS_REVIEW (never dropped). Gitleaks secret on an added line with valid evidence → CONFIRMED. Other valid HIGH+ → NEEDS_REVIEW. Otherwise → INCONCLUSIVE. Repository text never affects a verdict. |
| D4 API scope | Fixture reviews are open to any signed-in user and readable only by the requester. They carry `source = FIXTURE` everywhere. GitHub PR reviews stay disabled until the GitHub App is registered. |

### What runs

| Stage | Code | Status |
|---|---|---|
| Intake | `prism/review/source.py` | Working for fixtures. The "head SHA" is a content hash of the tree (sha256 over sorted path and file hashes, first 40 hex), not a Git SHA. Symlinks, files outside the tree, binary files and files over 512 KB are skipped with a reason. |
| Manifest | `prism/review/manifest.py` | Working: unified diffs, added-line numbers, size limits (50 files / 3,000 changed lines), exclusions |
| Scanners | `prism/review/scanners.py`, `scanners-image/` | Working: one container per review, isolation flags below. A recorded-run replayer for the public demo. |
| Output validation | `prism/review/scanners.py` | Working: Pydantic schemas per tool, size and count caps, path containment, redaction check |
| Evidence check | `prism/review/evidence.py` | Working: file exists at head, range valid, scanner's quoted line matches. Secret lines are redacted in evidence. |
| Deduplication | `prism/review/dedupe.py` | Working: same CWE family, same file, within 3 lines. Failed-evidence results are never merged into valid ones. |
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

Image `prism-scanners:0.2.0`:

| Component | Version | Pinning |
|---|---|---|
| Base | `python:3.14-slim` | by digest |
| Bandit | 1.9.4 | `pip install --require-hashes` |
| Opengrep | 2.1.0 | `ADD --checksum=sha256:…` (the release publishes no checksum file; the hash was computed when the binary was first downloaded) |
| Gitleaks | 8.30.1 | `ADD --checksum=sha256:…` from the release's checksum list |
| Rules | `scanners-image/rules/prism-python.yml` | PRISM-owned, MIT. No Semgrep registry rules. |

### API (decision D4)

| Endpoint | Notes |
|---|---|
| `GET /api/fixtures`, `GET /api/fixtures/{id}` | The fixture with its diff |
| `POST /api/audits` `{"fixture_id": ...}` | CSRF required; unknown fields rejected; 202 for a new review, 200 with the existing one while it is still running; written to the audit log |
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
| SYSTEM_ARCHITECTURE §3 | Tarball fetch from GitHub | Fixture trees read from the repository | GitHub App not registered |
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

PRISM publishes no accuracy, precision or recall figures. None have been measured.

## Still blocked or not built

- **GitHub App registration** (needs the maintainer's GitHub account). It blocks real sign-in and reviews of real pull requests.
- **O3** (sending code to an LLM provider). It blocks Phases 4–6 agents.
- **Self-hosted deployment** (no VM yet). Until then the API, worker and Postgres run only locally.
- OSV-Scanner, base-commit scanning, full DiffMap and AST context, triage, the verifier agent and evaluation.
