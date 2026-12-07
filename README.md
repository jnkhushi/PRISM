# PRISM

**P**ull **R**equest **I**ntelligence, **S**ecurity and Verification **M**ulti-Agent System: an evidence-verified security auditing system for GitHub Pull Requests.

Status: **Phase 0 complete (environment and scaffolding).** The architecture is in [docs/](docs/README.md).

## Development environment (Windows 11, D: drive)

The C: drive is nearly full, so every tool, cache and data folder lives on D:.

| Tool | Version | Location |
|---|---|---|
| Git for Windows (portable) | 2.56.1 | `D:\Development\Git` |
| Node.js LTS + npm | 26.14.0 / 11.21.3 | `D:\Development\NodeJS` |
| Docker Desktop (per-user, WSL 2) | 4.101.0, Engine 29.10.1 | program `D:\Development\Docker`, data `D:\DockerData` |
| Python + uv | 3.14.6 / 0.11.28 | Python on C: (pre-existing), caches on D: |
| PostgreSQL 16 (container) | 16 | data `D:\PRISM\data\postgres` |

User environment variables (set once): `UV_CACHE_DIR`, `UV_PYTHON_INSTALL_DIR`, `UV_TOOL_DIR`, `PRE_COMMIT_HOME`, `npm_config_cache`, `npm_config_prefix`, `TEMP`, `TMP`. All point under `D:\Development`.

## Quick start

```powershell
Copy-Item .env.example .env       # first time only; then set a password in .env
docker compose up -d               # Postgres on 127.0.0.1:5432, data in D:\PRISM\data\postgres
uv sync                            # Python dependencies
uv run alembic upgrade head        # database migrations
uv run pre-commit install          # git hooks (first time only)
uv run prism-api                   # API on http://127.0.0.1:8000/api/health
```

Then start the UI in a second terminal:

```powershell
uv run prism-ui                    # Streamlit UI on http://127.0.0.1:8501
```

The UI is a Streamlit thin client of the API (TECH_STACK D-14): it holds no secrets and makes no access decisions. Sign-in works once the GitHub App is registered and its settings are in `.env`; until then the landing page says sign-in is not configured. Design and security rules: `docs/UI_NOTES.md`.

Tests that need Postgres use a separate `prism_test` database (`PRISM_TEST_DATABASE_URL`). Create it once:

```powershell
docker compose exec postgres createdb -U prism prism_test
```

Use `127.0.0.1` rather than `localhost`: on Windows, `localhost` tries IPv6 first, and Docker publishes Postgres on IPv4 only, so connections stall.

## Checks

```powershell
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests migrations
uv run pre-commit run --all-files
```

## Layout

```
src/prism/      engine and API package (api, core, db, github; more modules arrive in later phases)
src/prism_ui/   Streamlit UI (talks to the API over HTTP only)
.streamlit/     Streamlit server and theme settings
migrations/     Alembic database migrations
tests/          pytest tests
docs/           architecture and decision documents
```
