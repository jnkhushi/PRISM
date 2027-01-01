# One image for the API, worker, migrations and UI; docker-compose.yml picks the command.
# Build from the repository root:  docker build -f deploy/Dockerfile -t prism-app .
# The base images are pinned by digest; docs/RUNBOOK.md says how to renew them.
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli

FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
COPY --from=ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa /uv /usr/local/bin/uv
# Only the worker uses this, and only the worker is given the Docker socket.
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/app/.venv/bin:$PATH
WORKDIR /app

# Dependencies first, exactly as locked, so a code change does not reinstall them.
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project --no-cache

COPY src ./src
COPY migrations ./migrations
COPY fixtures ./fixtures
COPY .streamlit/config.toml ./.streamlit/config.toml
COPY alembic.ini streamlit_app.py ./
RUN uv sync --locked --no-dev --no-cache

# Code stays owned by root: a compromised process cannot rewrite it.
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin prism
USER prism
CMD ["prism-api"]
