# PRISM

**Pull Request Intelligence, Security and Verification Multi-Agent System**: an evidence-first security review system for GitHub pull requests.

> **Models propose. Deterministic code verifies and decides.**

- **Live demo:** <https://prism-jnkhushi.streamlit.app/> (labelled demo with fictional data; not connected to GitHub)
- **Repository:** <https://github.com/jnkhushi/PRISM>
- **Status:** Phases 0 and 1 are complete; Phase 2 is next. **PRISM cannot review a pull request yet.** See [Current status](#current-status).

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

The planned review pipeline runs in a fixed order with plain Python orchestration:

1. **Intake:** an authorised user picks a repository and pull request. PRISM pins the head commit.
2. **Manifest:** changed files, diff and Python AST context. Size limits (50 files / 3,000 lines) and exclusions are recorded. *The size assessment exists today.*
3. **Scanners:** deterministic tools (Bandit, Opengrep, Gitleaks, OSV-Scanner) run in network-disabled Docker containers on a read-only copy.
4. **Agents:** specialised, read-only agents with structured outputs propose findings. Private code is sent to an external model only after explicit opt-in.
5. **Evidence check and independent verification:** every finding must match real lines at the audited commit, and a separate verifier challenges it.
6. **Verdict:** deterministic rules set **CONFIRMED**, **NEEDS_REVIEW**, **INCONCLUSIVE** or **REJECTED**. A model never sets a final status, and a model cannot discard a high-severity scanner finding.
7. **Report:** JSON and Markdown with locations, severity, confidence, remediation and verification history. PRISM never merges or approves pull requests. Publishing a review to GitHub is a later, opt-in step (Phase 9) that needs the user's confirmation.

## Architecture

```mermaid
flowchart LR
    B[Browser] --> UI["Streamlit UI<br/>src/prism_ui<br/>thin client, no secrets"]
    UI -- HTTP --> API["FastAPI API<br/>src/prism/api<br/>auth, authorisation, GitHub client"]
    API --> DB[(PostgreSQL 16)]
    API -- read-only GitHub App --> GH[GitHub]
    API -.-> W["Worker + Docker-isolated scanners<br/>(Phase 2, not built)"]
    W -.-> AG["Read-only agents + independent verifier<br/>(Phases 4–6, not built)"]
```

Solid lines exist today. Dotted lines are planned. The design avoids LangGraph, Celery, Redis, microservices and vector databases. Details are in [docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md), and the decisions behind them in [docs/TECH_STACK_DECISIONS.md](docs/TECH_STACK_DECISIONS.md).

## Tech stack

| Layer | Tools |
|---|---|
| Language and packaging | Python 3.14, uv |
| API | FastAPI, httpx, PyJWT, `cryptography` (AES-256-GCM) |
| Data | PostgreSQL 16 (Docker), SQLAlchemy 2, Alembic |
| UI | Streamlit 1.68 with a custom dark theme ("Precision Noir") |
| Quality | pytest, ruff, mypy, pre-commit |
| Planned | Docker-isolated Bandit, Opengrep, Gitleaks and OSV-Scanner; structured LLM agents (opt-in) |

## Current status

**Implemented and tested**

| Area | Notes |
|---|---|
| GitHub sign-in (OAuth + PKCE), sessions, CSRF, audit log | Tested against a simulated GitHub. It has not run against real GitHub yet because the GitHub App is not registered. |
| Repository access sync and authorisation | Every denial is a 404. Tests run against Postgres. |
| Repositories, open pull requests and PR detail with an audit-scope assessment | API and UI |
| Streamlit UI and labelled demo mode | The demo is deployed on Streamlit Community Cloud. |

**Planned, not built**

| Area | Phase |
|---|---|
| Background worker and job queue | 2 |
| Docker-isolated scanners | 2 |
| Findings, DiffMap, reports, JSON/Markdown export | 3 |
| LLM agents (external model calls are **off** by default: `PRISM_LLM_ENABLED=false`) | 4–5 |
| Independent verification and verdict rules | 6 |
| Evaluation (precision, recall, false-positive rate) | 7 |

The Dashboard, Review progress, Findings, Evaluation and Export pages exist in the UI, but they show plainly that nothing has run. They contain no invented findings or metrics. The full plan is in [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md).

## Screenshots

All screenshots were captured from the running application in demo mode. The repositories, pull requests and users are fictional (`example-org`), and the demo banner is part of the app.

| | |
|---|---|
| ![Repositories](docs/screenshots/02-repositories.jpg) **Repositories** | ![Open pull requests](docs/screenshots/03-pull-requests.jpg) **Open pull requests** |
| ![Pull request detail](docs/screenshots/04-pull-request.jpg) **Pull request detail and audit scope** | ![Dashboard](docs/screenshots/05-dashboard.jpg) **Dashboard (no reviews have run)** |
| ![Review progress](docs/screenshots/06-review-progress.jpg) **Review progress (pipeline not built)** | ![Findings](docs/screenshots/07-findings.jpg) **Findings and verdict legend** |
| ![Evaluation](docs/screenshots/08-evaluation.jpg) **Evaluation (no runs)** | ![Export](docs/screenshots/09-export.jpg) **Export (nothing to export)** |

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
- **No private code to external models** without explicit opt-in. LLM calls are disabled by default.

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

Tests that need Postgres use a separate `prism_test` database. Create it once:

```powershell
docker compose exec postgres createdb -U prism prism_test
```

Use `127.0.0.1` rather than `localhost`: on Windows, `localhost` tries IPv6 first, and Docker publishes Postgres on IPv4 only.

<details>
<summary>Maintainer's Windows setup (everything on D:)</summary>

The maintainer's C: drive is nearly full, so every tool, cache and data folder lives on D:.

| Tool | Version | Location |
|---|---|---|
| Git for Windows (portable) | 2.56.1 | `D:\Development\Git` |
| Docker Desktop (per-user, WSL 2) | 4.101.0, Engine 29.10.1 | program `D:\Development\Docker`, data `D:\DockerData` |
| Python + uv | 3.14.6 / 0.11.28 | Python on C: (pre-existing), caches on D: |
| PostgreSQL 16 (container) | 16 | data `D:\PRISM\data\postgres` |

These user environment variables point under `D:\Development`:

- `UV_CACHE_DIR`, `UV_PYTHON_INSTALL_DIR`, `UV_TOOL_DIR`
- `PRE_COMMIT_HOME`
- `npm_config_cache`, `npm_config_prefix`
- `TEMP`, `TMP`

</details>

## Configuration

All variables are listed with comments in [.env.example](.env.example). Never commit `.env` or `.streamlit/secrets.toml`.

| Variable | Used by | Purpose |
|---|---|---|
| `PRISM_DATABASE_URL`, `PRISM_TEST_DATABASE_URL` | API, tests | Postgres connection. The test database name must end in `_test`. |
| `PRISM_GITHUB_APP_CLIENT_ID`, `PRISM_GITHUB_APP_CLIENT_SECRET`, `PRISM_GITHUB_APP_PRIVATE_KEY_FILE`, `PRISM_GITHUB_APP_SLUG` | API | GitHub App credentials. Keep the key file outside the repo. |
| `PRISM_GITHUB_OAUTH_REDIRECT_URL`, `PRISM_UI_BASE_URL` | API | OAuth callback, and where users land after sign-in |
| `PRISM_SESSION_SECRET`, `PRISM_TOKEN_ENCRYPTION_KEY`, `PRISM_SESSION_COOKIE_SECURE` | API | Session HMAC key, token encryption key, and the Secure cookie flag (true outside local http) |
| `PRISM_LLM_ENABLED` | API | External model calls. Default `false`. |
| `PRISM_UI_ENVIRONMENT` | UI | `production` enables the URL checks |
| `PRISM_UI_DEMO_MODE` | UI | Labelled demo with fictional data and no API |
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

Streamlit Community Cloud hosts **only the labelled demo**. It cannot run the worker, the Docker scanners or Postgres. The demo needs these two secrets in the app's settings:

```toml
PRISM_UI_DEMO_MODE = "true"
PRISM_UI_ENVIRONMENT = "production"
```

The real product is planned to run on a self-hosted VM, with the API, worker and Postgres on a private network. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0 | Scaffolding and decision closure | Done |
| 1 | GitHub App, sign-in, access sync, PR browsing, UI | Done |
| 2 | Scanner pipeline: job queue, worker, Docker-isolated scanners (Baseline A) | Next |
| 3 | DiffMap, findings model, JSON/Markdown report | Planned |
| 4 | LLM runtime and a single reviewer (Baseline B) | Planned |
| 5 | Specialised agents and deduplication (Baseline C) | Planned |
| 6 | Independent verification (Configuration D) | Planned |
| 7 | Evaluation on a versioned dataset | Planned |
| 8 | Hardening and self-hosted deployment | Planned |
| 9 | Optional publishing of a reviewed result to GitHub, with preview and confirmation | Planned |

Details are in [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md).

## Known limitations

- **No pull request can be reviewed yet.** The worker, scanners, agents, verification, reports and evaluation are not built.
- **Sign-in has never run against real GitHub,** because the GitHub App is not registered.
- **The live site is a demo only,** with fictional data. It holds no secrets and makes no GitHub or API calls.
- **The demo keeps its "signed-in" state per browser tab.** Opening a deep link in a new tab shows the landing page.
- **Community Cloud overrides some Streamlit settings.** For example, it turns its own XSRF protection off and usage statistics on. This is acceptable for the demo only.

## Licence

MIT. See [LICENSE](LICENSE). The third-party scanners PRISM will run are separate tools under their own licences; see [docs/P0_LICENCE_AND_TERMS.md](docs/P0_LICENCE_AND_TERMS.md).

## Layout

```
src/prism/       engine and API package (api, core, db, github; more modules arrive in later phases)
src/prism_ui/    Streamlit UI (talks to the API over HTTP only; demo.py holds the demo data)
streamlit_app.py entry point for hosted Streamlit (Community Cloud demo)
.streamlit/      Streamlit settings and theme
migrations/      Alembic database migrations
tests/           pytest tests
docs/            architecture, decisions, deployment and screenshots
```
