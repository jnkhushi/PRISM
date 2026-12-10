"""Runs PRISM's pinned scanners on /src and prints one JSON envelope on stdout.

This file runs inside the prism-scanners container only (network disabled, read-only root,
/src mounted read-only, non-root user). It never imports or executes code from /src: every
tool here is a static analyser. Raw tool output is passed through unparsed; the worker
validates it (prism.review.scanners) before anything uses it.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

SRC = "/src"
RULES = "/opt/prism/rules"
SCRATCH = Path("/tmp")  # noqa: S108 - a private tmpfs, the only writable place
PER_TOOL_TIMEOUT_SECONDS = 60
MAX_CAPTURE_BYTES = 4 * 1024 * 1024

COMMANDS: dict[str, list[str]] = {
    # --ignore-nosec: repository comments must never suppress a finding.
    "bandit": ["bandit", "-r", SRC, "-f", "json", "--ignore-nosec", "-q"],
    "opengrep": [
        "opengrep",
        "scan",
        "--config",
        RULES,
        "--json",
        "--no-git-ignore",
        SRC,
    ],
    # --redact: secret values never leave the container.
    "gitleaks": [
        "gitleaks",
        "dir",
        SRC,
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
