"""Runs PRISM's pinned scanners on /scan/src and prints one JSON envelope on stdout.

This file runs inside the prism-scanners container only (network disabled, read-only root,
source mounted read-only, non-root user). It never imports or executes that source: every
tool here is a static analyser. Raw tool output is passed through unparsed; the worker
validates it (prism.review.scanners) before anything uses it.

Nothing inside the reviewed repository may turn a scanner off. Inline comments, ignore files
and tool configuration found there are all disabled below; ``prism.review.suppression``
reports them instead. ``tests/test_scanner_suppression.py`` checks each one against the real
image, so run it whenever a tool version changes.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

# Gitleaks always loads a .gitleaksignore from the folder it scans, whatever flags it is given.
# The source therefore sits one level below Gitleaks' target, where that file has no effect.
SCAN_ROOT = "/scan"
SRC = f"{SCAN_ROOT}/src"
RULES = "/opt/prism/rules"
CONFIG = "/opt/prism/config"
SCRATCH = Path("/tmp")  # noqa: S108 - a private tmpfs, the only writable place
PER_TOOL_TIMEOUT_SECONDS = 60
MAX_CAPTURE_BYTES = 4 * 1024 * 1024

COMMANDS: dict[str, list[str]] = {
    # --ignore-nosec: ignore "# nosec". --ini: do not load the repository's .bandit file.
    # --exclude: replace the default list, which skips folders such as .eggs and .tox.
    "bandit": [
        "bandit",
        "-r",
        SRC,
        "-f",
        "json",
        "--ignore-nosec",
        "--ini",
        f"{CONFIG}/bandit.ini",
        "--exclude",
        "/prism-excludes-nothing",
        "-q",
    ],
    "opengrep": [
        "opengrep",
        "scan",
        "--config",
        RULES,
        "--json",
        "--no-git-ignore",
        # Ignore "nosem", "nosemgrep" and "noopengrep" comments.
        "--disable-nosem",
        # Ignore .semgrepignore files and the defaults that skip tests/ and vendor/. An
        # internal option, safe to use only because the Opengrep version is pinned.
        "--x-ignore-semgrepignore-files",
        SRC,
    ],
    # --redact: secret values never leave the container.
    "gitleaks": [
        "gitleaks",
        "dir",
        SCAN_ROOT,
        # PRISM's config, not the repository's .gitleaks.toml.
        "--config",
        f"{CONFIG}/gitleaks.toml",
        "--gitleaks-ignore-path",
        CONFIG,
        "--ignore-gitleaks-allow",
        "--report-format",
        "json",
        "--report-path",
        str(SCRATCH / "gitleaks.json"),
        "--redact",
        "--no-banner",
        "--exit-code",
        "0",
    ],
}

VERSION_COMMANDS: dict[str, list[str]] = {
    "bandit": ["bandit", "--version"],
    "opengrep": ["opengrep", "--version"],
    "gitleaks": ["gitleaks", "version"],
}


def _version(tool: str) -> str:
    try:
        out = subprocess.run(  # noqa: S603 - fixed argument lists, no shell
            VERSION_COMMANDS[tool], capture_output=True, text=True, timeout=20, check=False
        )
    except OSError, subprocess.TimeoutExpired:
        return "unknown"
    lines = (out.stdout or out.stderr).strip().splitlines()
    return lines[0][:80] if lines else "unknown"


def _run(tool: str) -> dict[str, object]:
    started = time.monotonic()
    result: dict[str, object] = {"version": _version(tool), "timed_out": False}
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argument lists, no shell
            COMMANDS[tool],
            capture_output=True,
            timeout=PER_TOOL_TIMEOUT_SECONDS,
            check=False,
            env={"HOME": str(SCRATCH), "PATH": "/usr/local/bin:/usr/bin:/bin"},
        )
        stdout = proc.stdout
        if tool == "gitleaks":
            report = SCRATCH / "gitleaks.json"
            stdout = report.read_bytes() if report.exists() else b""
        result["exit_code"] = proc.returncode
        result["stdout"] = stdout[:MAX_CAPTURE_BYTES].decode("utf-8", "replace")
        result["stdout_truncated"] = len(stdout) > MAX_CAPTURE_BYTES
        result["stderr"] = proc.stderr[-4000:].decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        result.update(exit_code=None, stdout="", stdout_truncated=False, timed_out=True)
        result["stderr"] = f"timed out after {PER_TOOL_TIMEOUT_SECONDS}s"
    except OSError as exc:
        result.update(exit_code=None, stdout="", stdout_truncated=False, stderr=str(exc))
    result["duration_ms"] = int((time.monotonic() - started) * 1000)
    return result


def main() -> None:
    tools = sys.argv[1:] or list(COMMANDS)
    unknown = [t for t in tools if t not in COMMANDS]
    if unknown:
        sys.exit(f"unknown tool(s): {unknown}")
    envelope = {"envelope_version": 1, "tools": {tool: _run(tool) for tool in tools}}
    json.dump(envelope, sys.stdout)


if __name__ == "__main__":
    main()
