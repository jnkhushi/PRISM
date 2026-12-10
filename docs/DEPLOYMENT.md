# Deployment

Status (2026-12-11): the **labelled demo is live** on Community Cloud at
https://prism-jnkhushi.streamlit.app/. The API, worker, scanners and Postgres are not
deployed anywhere yet. Decisions: TECH_STACK D-14 (Streamlit, Option B), D-18 (self-hosted
VM) and D1 (demo replay, 2026-12-11).

## Targets

| Component | Where | Why |
|---|---|---|
| Labelled demo UI | Streamlit Community Cloud | Approved in D-14 Option B. Fictional repositories, the fixture review run in-process (D1), no API, no secrets. |
| Real UI + API + worker + Postgres | One self-hosted VM (D-18) behind a reverse proxy on one HTTPS origin | Community Cloud cannot run Docker (scanner sandbox), a worker process or Postgres. Not done: no VM or account is available yet. |

Do not run the worker or Postgres on Community Cloud.

## 1. Community Cloud demo (ready to deploy; needs your account)

Prepared in the repository:

- Entry point: `streamlit_app.py` at the repository root. It works whether or not the host
  installs the package.
- Dependencies: Community Cloud uses the first dependency file it finds, so it will use
  `uv.lock`.
- Theme and settings: `.streamlit/config.toml`. It sets no bind address or port, so the host
  can bind as it needs.
- Python: **3.14** (the code uses 3.14 syntax). Choose it under *Advanced settings → Python
  version*. If 3.14 is not offered, the demo cannot be deployed there yet.

Your steps:

1. Push `main` to the GitHub repository (https://github.com/jnkhushi/PRISM, public by
   choice). `.env` and `.streamlit/secrets.toml` are git-ignored; check `git status` shows
   no secrets before pushing.
2. Sign in at https://share.streamlit.io with GitHub. Create an app from the repository,
   branch `main`, main file path `streamlit_app.py`.
3. Under *Advanced settings*, choose Python 3.14 and paste these secrets:

   ```toml
   PRISM_UI_DEMO_MODE = "true"
   PRISM_UI_ENVIRONMENT = "production"
   ```

   No other secret is needed: the demo never contacts an API or GitHub.
4. Deploy. Then check that every page shows the **DEMO DATA** banner and that the
   repositories are `example-org/...`.

If the app was deployed without these secrets, add them later under the app's
*Settings → Secrets* and save; the app restarts with them. Until then the landing page shows
"PRISM is not configured for this deployment" instead of a sign-in link: a UI served from a
non-local address refuses an API URL that points at localhost.

What the demo shows: the landing page; fictional repositories, pull requests and PR detail
(scope, coverage, size limits); and a real review of the labelled sample pull request
(`fixtures/sample-pr`). That review runs the engine in the visitor's session
(`prism/review/demo_backend.py`). Every stage runs live except the scanner step, which is
replayed from `fixtures/sample-pr/recorded/scanners.json`: a run of the real
`prism-scanners` image, with the network disabled, on the same fixture. The replay refuses
to run if the fixture's content hash differs, and the UI and reports label the scanner mode
`RECORDED`. Reviews live only in the visitor's session (at most 20) and are never shared.
There are no evaluation metrics, because none exist.

To refresh the recording after changing the fixture or the scanner image, build the image
and run `uv run prism-review-fixture --record` locally, then commit the new recording.
Community Cloud needs nothing else: no Docker, worker or database is used there.

Community Cloud overrides some settings regardless of `config.toml` (its docs list
`enableXsrfProtection = false`, `gatherUsageStats = true`, `showErrorDetails = false`). That
is acceptable only because the demo has no secrets, no sign-in and no real data. Do not point
a Community Cloud app at a real PRISM API.

## 2. Real deployment (later; blocked on infrastructure)

Needed before it can start: a VM (D-18), a domain with HTTPS, a registered GitHub App with
its private key, and generated session and encryption keys. Outline:

1. Postgres on the VM's private network only (no public port), with persistent storage and
   backups.
2. API: `uv run alembic upgrade head`, then `prism-api` behind the reverse proxy.
   `PRISM_SESSION_COOKIE_SECURE=true`. Liveness: `/api/health`; readiness: `/api/health/ready`.
3. UI: `streamlit run streamlit_app.py` with `PRISM_UI_ENVIRONMENT=production`,
   `PRISM_UI_API_URL` (internal) and `PRISM_UI_PUBLIC_API_URL` (public https), served on the
   **same origin** as the API so the session cookie reaches both. The UI refuses to start
   pages with http or localhost API URLs in production.
4. Worker and Docker scanners: Phase 2.
