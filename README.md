# PRISM

**P**ull **R**equest **I**ntelligence, **S**ecurity and Verification **M**ulti-Agent System: an evidence-first security review system for GitHub pull requests.

> **Models propose. Deterministic code verifies and decides.**

## Current status (2026-12-07)

**Phase 1 of 9 (GitHub App, sign-in, PR browsing).** The full roadmap is in [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md).

| Area | Status |
|---|---|
| GitHub sign-in (OAuth + PKCE), sessions, CSRF, audit log | Implemented and tested against a simulated GitHub. Not yet run against real GitHub: the GitHub App is not registered. |
| Repository access sync and authorisation (every denial is 404) | Implemented and tested (Postgres-backed tests) |
| Repositories, open pull requests, PR detail with audit-scope assessment | Implemented and tested (API and UI) |
| Streamlit UI ("Precision Noir"), labelled demo mode | Implemented and tested |
| Background worker, job queue | Not implemented (Phase 2) |
| Docker-isolated scanners (Bandit, Opengrep, Gitleaks, OSV-Scanner) | Not implemented (Phase 2) |
| Findings, DiffMap, reports, JSON/Markdown export | Not implemented (Phase 3) |
| LLM agents | Not implemented (Phases 4–5). External model calls are **off** (`PRISM_LLM_ENABLED=false`); decision O3 is pending. |
| Independent verification, verdict rules | Not implemented (Phase 6) |
| Evaluation | Not implemented (Phase 7) |
| Deployment | Not deployed. Community Cloud demo files are ready; see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). |

**PRISM cannot review a pull request yet.** The UI's Dashboard, Review progress, Findings, Evaluation and Export pages say so and show no invented numbers.

## Why it exists

Automated reviewers, LLM ones in particular, produce plausible findings that point to the wrong line, the wrong commit or nothing at all. PRISM treats every model output as a *proposal*. Deterministic code checks each claim against the exact commit under review, and fixed rules decide its status. Unsupported findings are rejected and counted, not shown. Zero findings is never presented as "secure".

## How the review pipeline will work

Fixed order, plain Python orchestration (no LangGraph, Celery or Redis):

1. **Intake:** an authorised user picks a repository and PR; the head commit is pinned.
2. **Manifest:** changed files, diff and Python AST context; size limits (50 files / 3,000 lines) and exclusions recorded. *The size assessment exists today.*
3. **Scanners:** deterministic tools in network-disabled Docker containers on a read-only copy.
4. **Agents:** specialised, read-only agents with structured outputs propose findings (only after O3 approval for private code).
5. **Evidence check and independent verification:** every finding must match real lines at the audited commit; a separate verifier challenges it.
6. **Verdict:** deterministic rules set CONFIRMED / NEEDS_REVIEW / INCONCLUSIVE / REJECTED (engine names VERIFIED / NEEDS_HUMAN_REVIEW / UNCERTAIN / REJECTED). A model never sets a final status, and a high-severity scanner finding cannot be discarded by a model.
7. **Report:** JSON and Markdown with locations, severity, confidence, remediation and verification history. No automatic merge or review publishing.

## Architecture

```
Browser ──► Streamlit UI (src/prism_ui)  ──HTTP──►  FastAPI API (src/prism/api) ──► PostgreSQL 16
            thin client, no secrets                 auth, authz, GitHub client
                                                    (worker + Docker scanners: Phase 2)
```

Details: [docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md), decisions in [docs/TECH_STACK_DECISIONS.md](docs/TECH_STACK_DECISIONS.md).

**Stack:** Python 3.14, uv, FastAPI, SQLAlchemy 2 + Alembic, PostgreSQL 16 (Docker), httpx, PyJWT, `cryptography` (AES-256-GCM), Streamlit 1.68; ruff, mypy, pytest, pre-commit.

## Security model (what is enforced today)

- The GitHub App asks for **read-only** permissions; installation tokens are scoped to repository IDs and refused if they carry anything else.
- Sign-in uses OAuth with PKCE and single-use hashed state. Sessions are 256-bit IDs stored hashed, in an HttpOnly, SameSite=Lax cookie. Every state-changing call needs an HMAC CSRF token.
- GitHub user tokens are encrypted at rest (AES-256-GCM, bound to user and token kind). Single-use refresh tokens are refreshed under a row lock.
- Repository access is re-checked with GitHub (10-minute cache). Every denial, including another user's repository, is a 404.
- Logs scrub GitHub tokens (including the 2026 `ghs_<app>_<JWT>` format) and JWTs. The audit log truncates IP addresses.
- UI: text from GitHub is never rendered as Markdown or raw HTML; only `https://github.com/` links are shown. Static tests enforce this, and the UI cannot import database, GitHub or crypto code.
- Production UI refuses `http://` or localhost API URLs. `/api/health/ready` reports database reachability without details.
- Threat model: [docs/SECURITY_THREAT_MODEL.md](docs/SECURITY_THREAT_MODEL.md).

## Development environment (Windows 11, D: drive)

The C: drive is nearly full, so every tool, cache and data folder lives on D:.

| Tool | Version | Location |
|---|---|---|
| Git for Windows (portable) | 2.56.1 | `D:\Development\Git` |
| Docker Desktop (per-user, WSL 2) | 4.101.0, Engine 29.10.1 | program `D:\Development\Docker`, data `D:\DockerData` |
| Python + uv | 3.14.6 / 0.11.28 | Python on C: (pre-existing), caches on D: |
| PostgreSQL 16 (container) | 16 | data `D:\PRISM\data\postgres` |

User environment variables (set once): `UV_CACHE_DIR`, `UV_PYTHON_INSTALL_DIR`, `UV_TOOL_DIR`, `PRE_COMMIT_HOME`, `npm_config_cache`, `npm_config_prefix`, `TEMP`, `TMP`. All point under `D:\Development`. Programs started before they were set (for example an editor left open) still use C: until restarted.

## Install and run locally

```powershell
Copy-Item .env.example .env       # first time only; then fill in the values it asks for
docker compose up -d               # Postgres on 127.0.0.1:5432, data in D:\PRISM\data\postgres
uv sync                            # Python dependencies
uv run alembic upgrade head        # database migrations
uv run pre-commit install          # git hooks (first time only)
uv run prism-api                   # API: http://127.0.0.1:8000/api/health and /api/health/ready
```

In a second terminal:

```powershell
uv run prism-ui                    # UI: http://127.0.0.1:8501
```

Sign-in works once the GitHub App is registered and its settings are in `.env`; until then the landing page says sign-in is not configured. To try the UI without GitHub, run the labelled demo:

```powershell
$env:PRISM_UI_DEMO_MODE = "true"; uv run prism-ui
```

Tests that need Postgres use a separate `prism_test` database. Create it once:

```powershell
docker compose exec postgres createdb -U prism prism_test
```

Use `127.0.0.1` rather than `localhost`: on Windows, `localhost` tries IPv6 first, and Docker publishes Postgres on IPv4 only.

## Environment variables

All are listed with comments in [.env.example](.env.example). Never commit `.env`.

| Variable | Used by | Purpose |
|---|---|---|
| `PRISM_DATABASE_URL`, `PRISM_TEST_DATABASE_URL` | API, tests | Postgres connection (test DB name must end in `_test`) |
| `PRISM_GITHUB_APP_CLIENT_ID`, `PRISM_GITHUB_APP_CLIENT_SECRET`, `PRISM_GITHUB_APP_PRIVATE_KEY_FILE`, `PRISM_GITHUB_APP_SLUG` | API | GitHub App credentials (key file kept outside the repo) |
| `PRISM_GITHUB_OAUTH_REDIRECT_URL`, `PRISM_UI_BASE_URL` | API | OAuth callback and where users land after sign-in |
| `PRISM_SESSION_SECRET`, `PRISM_TOKEN_ENCRYPTION_KEY`, `PRISM_SESSION_COOKIE_SECURE` | API | Session HMAC key, token encryption key, Secure cookie flag (true outside local http) |
| `PRISM_LLM_ENABLED` | API | External model calls; default `false` (O3 pending) |
| `PRISM_UI_ENVIRONMENT` | UI | `production` enables the URL checks |
| `PRISM_UI_DEMO_MODE` | UI | Labelled demo with fictional data, no API |
| `PRISM_UI_API_URL`, `PRISM_UI_PUBLIC_API_URL` | UI | API address for the server and for the browser's sign-in link |

## Checks

```powershell
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests migrations streamlit_app.py
uv run alembic check
uv run pre-commit run --all-files
```

## Deployment

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). In short: Streamlit Community Cloud can host **only the labelled demo** (it cannot run the worker, Docker scanners or Postgres). The real product runs on a self-hosted VM (TECH_STACK D-18) with the API, worker and Postgres on a private network.

## Known limitations

- No PR can be reviewed yet: worker, scanners, agents, verification, reports and evaluation are not built.
- Sign-in has never run against real GitHub (App not registered).
- The demo keeps its "signed-in" state per browser tab; opening a deep link in a new tab shows the landing page.
- Community Cloud overrides some Streamlit settings (for example it turns its own XSRF protection off and usage statistics on); acceptable for the demo only, which holds no secrets or real data.

## Licence

MIT. See [LICENSE](LICENSE). Third-party scanners PRISM will run are separate tools under their own licences; see [docs/P0_LICENCE_AND_TERMS.md](docs/P0_LICENCE_AND_TERMS.md).

## Layout

```
src/prism/       engine and API package (api, core, db, github; more modules arrive in later phases)
src/prism_ui/    Streamlit UI (talks to the API over HTTP only; demo.py holds the demo data)
streamlit_app.py entry point for hosted Streamlit (Community Cloud demo)
.streamlit/      Streamlit settings and theme
migrations/      Alembic database migrations
tests/           pytest tests
docs/            architecture, decisions and deployment
```
