# prism-scanners image

The static analysers PRISM runs on a pull request, in one container with the network
disabled (TECH_STACK D-07 to D-11, decision D2).

```powershell
docker build -t prism-scanners:0.3.0 scanners-image
```

Downloads happen only at build time, and each one is verified:

| Component | Version | Licence | Source and verification |
|---|---|---|---|
| Base image | `python:3.14-slim` | PSF and Debian licences | Pinned by digest in the `FROM` line |
| Bandit + dependencies | 1.9.4 | Apache-2.0 (Bandit) | PyPI wheels, `pip install --require-hashes` from `requirements.txt` (generated with `uv pip compile --generate-hashes`) |
| Opengrep | 2.1.0 | LGPL-2.1 | GitHub release binary, `ADD --checksum`. The release publishes no checksum file; the hash was computed from the asset when the version was pinned. |
| Gitleaks | 8.30.1 | MIT | GitHub release archive, `ADD --checksum` with the hash from the release's checksum file |

The tools run as separate programs; none is linked into PRISM.

## Rules

`rules/` holds the only Opengrep rules in the image. All eleven were written for PRISM and are MIT-licensed with the rest of the repository. **No Semgrep registry rules
and no third-party rule packs are included** (decision O2).

| Rule ID | Checks | CWE |
|---|---|---|
| `prism.python.command-injection.shell-true-dynamic` | `subprocess` with `shell=True` and a non-constant command | CWE-78 |
| `prism.python.sql-injection.formatted-query` | SQL built with `%`, `+` or f-strings, then executed | CWE-89 |
| `prism.python.deserialization.pickle-loads` | `pickle.loads` / `pickle.load` | CWE-502 |
| `prism.python.deserialization.yaml-unsafe-load` | YAML loaders that can create objects | CWE-502 |
| `prism.python.command-injection.async-shell-dynamic` | `asyncio` shell with a non-constant command | CWE-78 |
| `prism.python.jwt.signature-not-verified` | `jwt.decode` without checking the signature | CWE-347 |
| `prism.python.path-traversal.request-data` | Request data in a file path | CWE-22 |
| `prism.python.ssrf.request-data` | Request data as the address of an outgoing request | CWE-918 |
| `prism.python.open-redirect.request-data` | Request data as a redirect target | CWE-601 |
| `prism.python.template-injection.request-data` | Request data in a template's source | CWE-1336 |
| `prism.python.code-injection.request-data` | Request data in `eval` or `exec` | CWE-94 |

The `request-data` rules know Flask, Django and FastAPI. They follow a value inside one function
only. What they find and miss is measured in
[docs/EVALUATION_RESULTS.md](../docs/EVALUATION_RESULTS.md). After changing a rule, run
`uv run prism-evaluate --split dev`, and the full set once at the end.

## Runtime contract

Nothing in the reviewed repository can switch a scanner off: opt-out comments, ignore files and
tool configuration found there are all disabled, and `config/` supplies PRISM's own. After any
tool upgrade, run `tests/test_scanner_suppression.py`.

`run_scanners.py` (standard library only) runs Bandit, Opengrep and Gitleaks (`--redact`) on
`/scan/src`, each with a
60-second timeout and a 4 MB output cap. It prints one JSON envelope:

```json
{"envelope_version": 1, "tools": {"bandit": {"version": "...", "exit_code": 1, "timed_out": false,
 "duration_ms": 812, "stdout": "...", "stdout_truncated": false, "stderr": "..."}}}
```

PRISM treats the envelope as untrusted and validates it in `src/prism/review/scanners.py`.
The container must be started with the flags in `DOCKER_FLAGS` there (network off, read-only,
no capabilities, non-root, resource limits) and the source mounted read-only at `/scan/src`.
