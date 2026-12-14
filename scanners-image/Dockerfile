# syntax=docker/dockerfile:1.7
# prism-scanners: pinned static analysers for PRISM (TECH_STACK D-07 to D-11).
# Everything is fetched at build time and verified by hash; the container runs with the
# network disabled. Build:  docker build -t prism-scanners:0.2.0 scanners-image
FROM python:3.14-slim@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1

# Bandit 1.9.4 (Apache-2.0) and its dependencies, every wheel pinned by hash.
COPY requirements.txt /opt/prism/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /opt/prism/requirements.txt

# Opengrep 2.1.0 (LGPL-2.1). The release has no checksum file; this hash was computed from
# the release asset (161,695,104 bytes) when the version was pinned.
ADD --checksum=sha256:d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 \
    https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86 \
    /usr/local/bin/opengrep

# Gitleaks 8.30.1 (MIT). Hash from the release's gitleaks_8.30.1_checksums.txt.
ADD --checksum=sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
    https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
    /tmp/gitleaks.tar.gz
RUN tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tar.gz \
    && chmod 0555 /usr/local/bin/opengrep /usr/local/bin/gitleaks

# PRISM-owned rules (MIT), tool configuration and the in-container runner.
COPY rules/ /opt/prism/rules/
COPY config/ /opt/prism/config/
COPY run_scanners.py /opt/prism/run_scanners.py

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin scanner
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["python", "/opt/prism/run_scanners.py"]
