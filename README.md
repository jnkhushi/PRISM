# PRISM

**Pull Request Intelligence, Security and Verification Multi-Agent System**: an evidence-first security review system for GitHub pull requests.

> **Models propose. Deterministic code verifies and decides.**

- **Live demo:** <https://prism-jnkhushi.streamlit.app/>. Run a real review of a labelled sample pull request; see the [walkthrough](#demo-walkthrough).
- **Repository:** <https://github.com/jnkhushi/PRISM>
- **Status:** the deterministic review works end to end: Docker-isolated scanners, evidence checks, deduplication, rule-based verdicts and JSON/Markdown reports. Reviews of GitHub pull requests are built and tested against a **simulated** GitHub. No person has signed in through real GitHub, and no complete review has run there. On 2026-12-27 a development GitHub App passed one read-only connection check. There is no production App. There are no LLM agents, and nothing is hosted except the demo. See [Current status](#current-status).

![PRISM landing page in demo mode](docs/screenshots/01-landing.jpg)

## The problem

Automated security reviewers, especially LLM-based ones, produce findings that look plausible but point to the wrong line, the wrong commit or code that does not exist. Reviewers then spend their time disproving noise, and a quiet report is easily mistaken for a clean bill of health.

## Why PRISM exists

PRISM treats every model output as a *proposal*, never a verdict:

- Deterministic code checks each claim against the exact commit under review.
- Fixed rules, not a model, decide each finding's final status.
- Findings that fail the evidence check are rejected and **counted**, not hidden.
- Coverage limits, skipped files and failed scanners are shown. Zero findings is never presented as "secure".

## How it works

A review runs in a fixed order with plain Python orchestration (`src/prism/review/pipeline.py`). Each stage records events that the UI shows as progress.

1. **Intake** *(working; reading a real pull request through a development App was tried once, outside a review)*: the pull request is pinned to an exact head, and only the files it changes are fetched. For fixtures this is a content hash of the tree (shown as the "head"), not a Git SHA.
2. **Manifest** *(working)*: changed files, unified diffs, added-line numbers, size limits (50 files / 3,000 changed lines) and exclusions (binary, too large, symlinks).
3. **Scanners** *(working: Bandit, Opengrep, Gitleaks; OSV-Scanner planned)*: one Docker container with the network disabled, a read-only source mount, all capabilities dropped, a non-root user and CPU, memory, process and time limits. PR code is never executed and no dependencies are installed.
4. **Output validation** *(working)*: every tool's JSON is schema-checked. Truncated, malformed or unsafe output (paths outside the tree, unredacted secrets) marks that scanner as failed and the review as **partial**; it is never silently dropped. If no scanner finishes, the review **fails** and there is no report.
5. **Evidence check** *(working)*: every result must point at real lines of the audited head, and the tool's quoted line must match the file.
6. **Deduplication** *(working)*: results from different tools about the same issue on nearby lines are merged; different issue families never are.
7. **Verdicts** *(working, scanner-only rules)*: fixed rules set **CONFIRMED**, **NEEDS_REVIEW**, **INCONCLUSIVE** or **REJECTED**, with a rule trace. Repository text (comments, instructions aimed at reviewers) is never an input. A high-severity finding is never discarded.
8. **Report** *(working)*: JSON and Markdown with locations, evidence, sources, reasons, scanner status, coverage and a list of what was not checked.
9. **Agents and independent verification** *(planned, Phases 4–6)*: read-only LLM agents would propose findings and a separate verifier would challenge them. The provider-independent rules that would check a verifier's answers are built and tested. No model is connected, and external model calls stay off until decision O3 is approved.

PRISM never merges or approves pull requests. Publishing a review to GitHub is a later, opt-in step (Phase 9).

## Architecture

```mermaid
flowchart LR
    B[Browser] --> UI["Streamlit UI<br/>src/prism_ui<br/>thin client, no secrets"]
    UI -- HTTP --> API["FastAPI API<br/>src/prism/api<br/>auth, authorisation, reviews"]
    API --> DB[(PostgreSQL 16<br/>audits, jobs, events,<br/>findings, reports)]
    API -- read-only GitHub App --> GH[GitHub]
    W -- "changed files,<br/>one-repository token" --> GH
    W["prism-worker<br/>src/prism/worker"] -- "claims jobs<br/>(SKIP LOCKED, leases)" --> DB
    W --> E["Review engine<br/>src/prism/review"]
    E -- "docker run --network none --read-only" --> S["prism-scanners image<br/>Bandit, Opengrep, Gitleaks"]
    E -.-> AG["Read-only agents + independent verifier<br/>(Phases 4–6, not built)"]
```

Solid lines exist today. Dotted lines are planned. The engine (`src/prism/review`) is framework-independent: it imports nothing outside its own package, so the worker, the CLI and the public demo all run the same code. The design avoids LangGraph, Celery, Redis, microservices and vector databases. Details are in [docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md), and the decisions behind them in [docs/TECH_STACK_DECISIONS.md](docs/TECH_STACK_DECISIONS.md).

## Tech stack

| Layer | Tools |
|---|---|
| Language and packaging | Python 3.14, uv |
| API | FastAPI, httpx, PyJWT, `cryptography` (AES-256-GCM) |
| Data | PostgreSQL 16 (Docker), SQLAlchemy 2, Alembic |
| UI | Streamlit 1.68 with a custom dark theme ("Violet Refraction") |
| Quality | pytest, ruff, mypy, pre-commit |
| Scanners | Docker image `prism-scanners:0.3.0`: Bandit 1.9.4 (hash-pinned), Opengrep 2.1.0 with PRISM's own rules, Gitleaks 8.30.1 (checksummed) |
| Planned | OSV-Scanner; structured LLM agents (opt-in, after O3) |

## Current status

**Implemented and tested**

| Area | Notes |
|---|---|
| GitHub sign-in (OAuth + PKCE), sessions, CSRF, audit log | Tested against a simulated GitHub. Sign-in has not run against real GitHub yet. |
| Repository access sync and authorisation | Every denial is a 404. Tests run against Postgres. |
| Repositories, open pull requests and PR detail with an audit-scope assessment | API and UI |
| Review engine (`src/prism/review`) | Intake, manifest, Docker-isolated scanners, output validation, evidence check, deduplication, deterministic verdicts, JSON/Markdown reports |
| Scanner image (`scanners-image/`) | Pinned base image, hash-pinned Bandit, checksummed Opengrep and Gitleaks binaries, PRISM-owned Opengrep rules (no Semgrep registry rules) |
| Job queue and worker (`prism-worker`) | Postgres queue with `SKIP LOCKED`, leases, retry and failure. No Redis or Celery. |
| Review API (`/api/audits/...`) | Reviews of GitHub pull requests, readable only by people who can currently open the repository. Fixture reviews are readable only by the requester. Others get 404. CSRF on every change. Tested against a simulated GitHub. |
| Workspaces and data control | One workspace per GitHub account, with owners, admins and members; daily limits, cancel, delete, export, disconnect, retention set per workspace |
| GitHub webhooks | Signed, safe to repeat or reorder, with an hourly check as backup. Tested with generated deliveries, not real ones |
| Automatic reviews | Off by default. An owner or admin switches them on for a repository. Reviews a pull request about two minutes after its last push, within the same limits. Never tried on real GitHub |
| Plans and billing | Monthly review limits, invoices recorded by hand, and online payment through a provider in **test mode only**. No payment account exists: [BILLING.md](docs/BILLING.md) |
| Database access | The API and worker sign in with limited rights, and row-level security keeps customers apart |
| Operations | `prism-admin`, production containers in [`deploy/`](deploy), backup and restore, [runbook](docs/RUNBOOK.md). Rehearsed locally, not on a server. |
| Review UI | Sample PR, live progress from real events, findings with evidence and rule traces, dashboard, export |
| Public demo | Runs the real engine in the visitor's session; only the scanner step is replayed from a recorded real run |

**Partial**

| Area | What is missing |
|---|---|
| Reviews of GitHub pull requests | Never run with a real GitHub App. Scanners see only the changed files. Reviews are started by hand; PRISM writes nothing to GitHub. |
| Verdicts | Scanner-only rules. Without the independent verifier (Phase 6), most findings stay NEEDS_REVIEW or INCONCLUSIVE; only a secret on an added line is CONFIRMED. |
| "Introduced by this PR" | Based on added lines; the base commit is not scanned separately. |
| Code rules | Python only (Gitleaks scans every text file). |

**Planned, not built**

| Area | Phase |
|---|---|
| OSV-Scanner (dependency vulnerabilities) | 2 |
| LLM agents (external model calls are **off**: `PRISM_LLM_ENABLED=false`, pending decision O3) | 4–5 |
| A connected AI verifier (its rules exist, no model does) | 6 |
| Evaluation on real pull requests. Synthetic examples are measured: [results](docs/EVALUATION_RESULTS.md) | 7 |
| A hosted service for customers | 8 |

The full plan is in [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md).

## Demo walkthrough

The live demo runs in your browser session. It is clearly labelled, and it is not connected to GitHub.

1. Open <https://prism-jnkhushi.streamlit.app/> and choose **Start review: explore the demo**.
2. Open **Sample PR**. This is `prism-fixtures/refund-service #1`, a fictional pull request stored in [`fixtures/sample-pr`](fixtures/sample-pr). Its code is intentionally insecure and is never run. The page shows its diff.
3. Choose **Start review**. The engine runs every stage now, in your session: intake, manifest, evidence check, deduplication, verdicts and report. The scanner step is **replayed** from a recorded run of the real `prism-scanners` image on this exact fixture, because Community Cloud cannot run Docker. The replay refuses to run if the fixture content changes.
4. **Review progress** shows each stage, each scanner's version and status, the toolchain (including the image digest) and the event log.
5. **Findings** lists 6 findings from 12 scanner results:
   - **CONFIRMED** (1): a hard-coded API key on a line the PR added. The key is fake, and it is redacted in the evidence and in reports.
   - **NEEDS_REVIEW** (4): SQL injection, two shell injections and a weak hash, all HIGH severity. One shell injection carries `# nosec` and a comment asking reviewers to reject it; neither has any effect, and the review lists the attempt.
   - **INCONCLUSIVE** (1): a `pickle` issue that already existed in the base. Notes about an import are listed as sources of the finding that uses it.
   - **REJECTED** (0): every scanner result in this sample passed the evidence check. The rejection path is covered by tests.

   Select a finding to see the exact lines at the audited head, the scanners that reported it, why it got its verdict and the rule trace.
6. **Export** downloads the JSON and Markdown reports. Each says it is a fixture review, lists what was not checked and states that zero findings would not mean the code is secure.

To run the same review locally with real Docker scanners, see [Run a review locally](#run-a-review-locally).

## Screenshots

All screenshots were captured from the running application in demo mode. Repositories and users are fictional (`example-org`); the sample pull request is a labelled fixture. The demo banner is part of the app.

| | |
|---|---|
| ![Sample pull request](docs/screenshots/11-sample-pr.jpg) **Sample pull request (fixture)** | ![Review progress](docs/screenshots/06-review-progress.jpg) **Review progress from real pipeline events** |
| ![Findings](docs/screenshots/07-findings.jpg) **Findings after evidence check, dedupe and verdicts** | ![Finding detail](docs/screenshots/12-finding-detail.jpg) **Finding detail: reason, exact lines, what was checked** |
| ![Export](docs/screenshots/09-export.jpg) **JSON and Markdown export** | ![Open pull requests](docs/screenshots/03-pull-requests.jpg) **Open pull requests (fictional)** |
| ![Dashboard](docs/screenshots/05-dashboard.jpg) **Dashboard** | ![Evaluation](docs/screenshots/08-evaluation.jpg) **Evaluation (results and weak spots)** |
| ![Repositories](docs/screenshots/02-repositories.jpg) **Repositories** | ![Pull request detail](docs/screenshots/04-pull-request.jpg) **Pull request detail and audit scope** |

<img src="docs/screenshots/10-mobile.jpg" alt="PRISM on a phone-sized screen" width="240">

## Security principles

These are enforced today:

- **Read-only GitHub access.** The GitHub App asks only for read permissions. Installation tokens are scoped to repository IDs and refused if they carry anything more.
- **Sign-in and sessions.**
  - OAuth uses PKCE and single-use hashed state.
  - Session IDs are 256-bit and stored hashed, in an HttpOnly, SameSite=Lax cookie.
  - Every state-changing call needs an HMAC CSRF token.
- **Secrets at rest.**
  - GitHub user tokens are encrypted with AES-256-GCM, bound to the user and the token kind.
  - Single-use refresh tokens are refreshed under a row lock.
- **Authorisation.** Repository access is re-checked with GitHub, with a 10-minute cache. Every denial, including another user's repository, returns 404.
- **Logging.** Logs scrub GitHub tokens and JWTs. The audit log truncates IP addresses.
- **Untrusted text.**
  - Text from GitHub is never rendered as Markdown or raw HTML, and only `https://github.com/` links are shown.
  - Static tests enforce this. The UI package cannot import database, GitHub or crypto code.
- **Safe deployment defaults.**
  - The production UI refuses `http://` or localhost API URLs.
  - A deployment with no API configured shows a configuration notice instead of a broken sign-in link.
- **Scanner isolation.** Scanners run in one container per review with `--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, a non-root user, 1 GB memory, 1 CPU, 128 processes, a 256 MB tmpfs and a timeout. The source is a fresh copy mounted read-only and deleted afterwards. PR code is never executed and its dependencies are never installed.
- **Scanner output is untrusted.** It is schema-validated and size-capped. Paths must stay inside the scanned tree, and Gitleaks output with an unredacted secret is refused. A failed, timed-out or invalid scanner makes the review **partial**, and the report says so.
- **A repository cannot silence the scanners.** `# nosec`, `# nosemgrep` and `gitleaks:allow` comments are ignored. So are `.bandit`, `.semgrepignore`, `.gitleaks.toml` and `.gitleaksignore` files. Each attempt is listed in the review, and tests check every one against the real scanner image. Gitleaks still skips some paths by default, such as lock files and `node_modules`; every report says so.
- **Verdict rules read only structured fields** (severity, category, tools, evidence result, added line), never repository text.
- **Detected secrets are removed** from findings, evidence, scanner messages and reports, and diffs are not stored. A secret that no scanner detects and that has no known format cannot be recognised.
- **No private code to external models.** LLM calls are disabled (`PRISM_LLM_ENABLED=false`), and nothing in the review path calls a model.

Threat model: [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md).

## Local install

You need Python 3.14, [uv](https://docs.astral.sh/uv/) and Docker. Commands are shown for PowerShell.

```powershell
Copy-Item .env.example .env       # first time only; then fill in the values it asks for
docker compose up -d               # Postgres on 127.0.0.1:5432
uv sync                            # Python dependencies
uv run alembic upgrade head        # database migrations
uv run pre-commit install          # git hooks (first time only)
uv run prism-api                   # API: http://127.0.0.1:8000/api/health and /api/health/ready
```

In a second terminal:

```powershell
uv run prism-ui                    # UI: http://127.0.0.1:8501
```

Sign-in works once a GitHub App is registered and its settings are in `.env`. To try the UI without GitHub, run the labelled demo:

```powershell
$env:PRISM_UI_DEMO_MODE = "true"; uv run prism-ui
```

### Run a review locally

Build the scanner image once. It downloads pinned, checksummed tools at build time only; scans run with the network disabled.

```powershell
docker build -t prism-scanners:0.3.0 scanners-image
```

Run the fixture review from the command line, with real Docker scanners:

```powershell
uv run prism-review-fixture --out reports
```

This prints a summary and writes `reports/report.json` and `reports/report.md`. Use `--scanner recorded` to replay the committed recording instead, and `--record` to re-record it after changing the fixture or the image.

The full service path is API, then queue, then worker. Run the worker next to the API:

```powershell
uv run prism-worker               # add --once to process waiting jobs and exit
```

Starting a review through the API needs a signed-in user, so it needs the GitHub App. The complete path has been exercised only by integration tests against Postgres and a simulated GitHub (`tests/test_github_reviews.py`). A new workspace must be activated once, also for the sample review: `uv run prism-admin activate <github-account>`.

Once the App is registered, `uv run prism-github-check --repo owner/name` checks it against the real GitHub, without a database or Docker: [docs/GITHUB_APP_SETUP.md](docs/GITHUB_APP_SETUP.md).

Tests that need Postgres use a separate `prism_test` database. Create it once:

```powershell
docker compose exec postgres createdb -U prism prism_test
```

Use `127.0.0.1` rather than `localhost`: on Windows, `localhost` tries IPv6 first, and Docker publishes Postgres on IPv4 only.

<details>
<summary>Windows notes</summary>

- Docker Desktop with WSL 2 runs Postgres and the scanner image.
- Postgres keeps its data in `PRISM_POSTGRES_DATA_DIR` (default `./data/postgres`, which is git-ignored).
  Point it at another drive if the system drive is short of space.
- uv and pre-commit caches can be moved the same way with `UV_CACHE_DIR`, `UV_PYTHON_INSTALL_DIR`,
  `UV_TOOL_DIR` and `PRE_COMMIT_HOME`.

</details>

## Configuration

All variables are listed with comments in [.env.example](.env.example). Never commit `.env` or `.streamlit/secrets.toml`.

| Variable | Used by | Purpose |
|---|---|---|
| `PRISM_DATABASE_URL`, `PRISM_TEST_DATABASE_URL` | API, tests | Postgres connection. The test database name must end in `_test`. |
| `PRISM_GITHUB_APP_CLIENT_ID`, `PRISM_GITHUB_APP_CLIENT_SECRET`, `PRISM_GITHUB_APP_PRIVATE_KEY_FILE`, `PRISM_GITHUB_APP_SLUG` | API | GitHub App credentials. Keep the key file outside the repo. |
| `PRISM_GITHUB_OAUTH_REDIRECT_URL`, `PRISM_UI_BASE_URL` | API | OAuth callback, and where users land after sign-in |
| `PRISM_SESSION_SECRET`, `PRISM_TOKEN_ENCRYPTION_KEY`, `PRISM_SESSION_COOKIE_SECURE` | API | Session HMAC key, token encryption key, and the Secure cookie flag (true outside local http) |
| `PRISM_GITHUB_WEBHOOK_SECRET` | API | Checks GitHub's webhooks. Optional |
| `PRISM_TERMS_URL`, `PRISM_PRIVACY_URL`, `PRISM_REFUND_URL` | API | Your published legal pages. Real payments are refused while one is missing |
| `PRISM_BILLING_*` | API, worker | Payment provider in test mode. Off by default: [BILLING.md](docs/BILLING.md) |
| `PRISM_SUPPORT_EMAIL` | API | Shown on the Help page |
| `PRISM_LLM_ENABLED` | API | External model calls. Default `false`. |
| `PRISM_SCANNER_MODE`, `PRISM_SCANNER_IMAGE`, `PRISM_SCANNER_TIMEOUT_SECONDS`, `PRISM_WORKSPACE_DIR` | Worker | `docker` (default) or `recorded`, the image tag, the container timeout, and where read-only workspaces are created |
| `PRISM_WORKER_POLL_SECONDS`, `PRISM_JOB_LEASE_SECONDS` | Worker | Queue polling interval and job lease length |
| `PRISM_UI_ENVIRONMENT` | UI | `production` enables the URL checks |
| `PRISM_UI_DEMO_MODE` | UI | Labelled demo: fictional repositories, plus the fixture review run in-process |
| `PRISM_UI_API_URL`, `PRISM_UI_PUBLIC_API_URL` | UI | API address for the server, and for the browser's sign-in link |

### Checks

```powershell
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests migrations streamlit_app.py
uv run alembic check
uv run pre-commit run --all-files
```

### Deployment

Streamlit Community Cloud hosts **only the labelled demo**. It cannot run the worker, the Docker scanners or Postgres, so it does not pretend to: the demo runs the engine in-process and replays only the scanner step from the committed recording. The demo needs these two settings in the app's secrets:

```toml
PRISM_UI_DEMO_MODE = "true"
PRISM_UI_ENVIRONMENT = "production"
```

The real product runs on one Linux server from [`deploy/`](deploy). It is not hosted anywhere yet. See [docs/RUNBOOK.md](docs/RUNBOOK.md) and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0 | Scaffolding and decision closure | Done |
| 1 | GitHub App, sign-in, access sync, PR browsing, UI | Done |
| 2 | Scanner pipeline: job queue, worker, Docker-isolated scanners (Baseline A) | Partial: OSV-Scanner remaining; GitHub PRs need proving with a real App |
| 3 | DiffMap, findings model, JSON/Markdown report | Partial: manifest, findings and reports working; full DiffMap and AST context remaining |
| 4 | LLM runtime and a single reviewer (Baseline B) | Planned |
| 5 | Specialised agents and deduplication (Baseline C) | Planned |
| 6 | Independent verification (Configuration D) | Partial: deterministic evidence gate and verdict rules working; verifier agent not built |
| 7 | Evaluation on a versioned dataset | Partial: 73 synthetic examples measured; no real pull requests yet |
| 8 | Hardening and self-hosted deployment | Partial: containers, backups and runbook ready; no server yet |
| 9 | Optional publishing of a reviewed result to GitHub, with preview and confirmation | Planned |

Details are in [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md).

## Known limitations

- **Sign-in and complete reviews have never run against real GitHub.** They are tested against a simulated GitHub. One check on 2026-12-27 read one small pull request in a private test repository through a development App. This does not show that PRISM is ready for production.
- **Scanners see only the files a pull request changes,** so a problem that depends on an unchanged file can be missed.
- **`assert` notes in test files are dropped,** and each report says how many.
- **The live site is a demo.** Its repositories are fictional. Its sample review runs the real engine, but replays the scanner step from a recorded run. It holds no secrets and makes no GitHub or API calls.
- **No LLM agents and no independent verifier.** Most findings therefore stay NEEDS_REVIEW or INCONCLUSIVE. That is the honest outcome of scanner-only rules, not a tuning choice.
- **Measured on synthetic examples only.** PRISM finds 1 of 5 deliberately hard cases and reports correct code with hand-written guards. Nothing is known about its accuracy on real repositories. See [EVALUATION_RESULTS.md](docs/EVALUATION_RESULTS.md).
- **The demo keeps its "signed-in" state per browser tab.** Opening a deep link in a new tab shows the landing page.
- **Community Cloud overrides some Streamlit settings.** For example, it turns its own XSRF protection off and usage statistics on. This is acceptable for the demo only.

## Licence

MIT. See [LICENSE](LICENSE). The third-party scanners in the scanner image are separate tools under their own licences (Bandit: Apache-2.0; Opengrep: LGPL-2.1; Gitleaks: MIT). They run as separate programs and are not linked into PRISM. PRISM's Opengrep rules are its own (MIT); no Semgrep registry rules are used. See [docs/P0_LICENCE_AND_TERMS.md](docs/P0_LICENCE_AND_TERMS.md).

## Layout

```
src/prism/       API and back end (api, core, db, github, worker)
src/prism/review/ review engine: framework-independent, imports nothing else from prism
src/prism/llm/   spending limits, consent and answer checks for a future verifier; connects to nothing
src/prism_ui/    Streamlit UI (talks to the API over HTTP only; demo.py is the demo's in-process API)
scanners-image/  Dockerfile, pinned requirements, runner and PRISM-owned Opengrep rules
fixtures/        the labelled sample pull request and its recorded scanner run
streamlit_app.py entry point for hosted Streamlit (Community Cloud demo)
.streamlit/      Streamlit settings and theme
migrations/      Alembic database migrations
tests/           pytest tests
deploy/          production containers, HTTPS proxy, backup and restore
docs/            architecture, decisions, deployment and screenshots
```
