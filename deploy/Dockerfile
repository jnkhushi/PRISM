# One image for the API, worker, migrations and UI; docker-compose.yml picks the command.
# Build from the repository root:  docker build -f deploy/Dockerfile -t prism-app .
# Before production, pin the three FROM/COPY images to digests (see docs/RUNBOOK.md).
FROM docker:29-cli AS docker-cli

FROM python:3.14-slim
COPY --from=ghcr.io/astral-sh/uv:0.11.28 /uv /usr/local/bin/uv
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
