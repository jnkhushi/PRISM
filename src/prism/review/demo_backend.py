"""Audit routes for the public demo (decision D1), served in-process without Postgres or Docker.

Streamlit Community Cloud cannot run the worker's Docker scanners or Postgres. Here the real
engine runs in the visitor's session (intake, manifest, output validation, evidence gate,
deduplication, verdicts, reports); only the scanner step is replayed from a run recorded with
the real ``prism-scanners`` image on the same fixture, and the replay refuses if the fixture
changed. Responses have the API's exact shapes (``prism.review.present``).

``store`` is per visitor (the caller keeps it in Streamlit session state), so one visitor never
sees another's reviews.
"""

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx

from prism.review import report
from prism.review.pipeline import ScannersFailedError, run_review
from prism.review.present import finding_payload, fixture_payload, status_counts
from prism.review.scanners import RecordedScannerRunner
from prism.review.source import SourceError, load_fixture

FIXTURE_IDS = ("sample-pr-1",)
_AUDIT = re.compile(r"^/api/audits/([0-9a-f-]{36})(/findings|/report\.json|/report\.md)?$")
MAX_STORED_REVIEWS = 20


def _problem(status: int, slug: str, title: str) -> httpx.Response:
    return httpx.Response(
        status,
        json={"type": f"https://prism.dev/errors/{slug}", "title": title, "status": status},
        headers={"Content-Type": "application/problem+json"},
    )


def _audit(audit_id: str, entry: dict[str, Any], *, detail: bool) -> dict[str, Any]:
    result = entry["result"]
    out: dict[str, Any] = {
        "id": audit_id,
        "source": result.pr.source,
        "fixture_id": result.pr.fixture_id,
        "repository": result.pr.repository,
        "pr_number": result.pr.number,
        "pr_title": result.pr.title,
        "base_sha": result.pr.base_sha,
        "head_sha": result.pr.head_sha,
        "status": "PARTIAL" if result.is_partial else "COMPLETED",
        "current_stage": None,
        "is_partial": result.is_partial,
        "failure_reason": None,
        "scanner_mode": result.toolchain.scanner_mode,
        "toolchain": result.toolchain.model_dump(mode="json"),
        "created_at": entry["created_at"],
        "finished_at": entry["finished_at"],
        "counts": status_counts([f.status.value for f in result.findings]),
    }
    if detail:
        out["events"] = [
            {"seq": e.seq, "at": e.at, "stage": e.stage.value, "state": e.state, "detail": e.detail}
            for e in result.events
        ]
        out["scanners"] = [r.model_dump(mode="json") for r in result.scanner_runs]
        out["partial_reasons"] = list(result.partial_reasons)
        out["not_checked"] = list(result.not_checked)
        # A demo session can outlive a hot reload and hold a result from the older class.
        out["ignored_suppressions"] = list(getattr(result, "ignored_suppressions", ()))
    return out


def handle(request: httpx.Request, store: dict[str, dict[str, Any]]) -> httpx.Response | None:
    """Serve fixture and audit routes, or None if the path is not one of them."""
    path, method = request.url.path, request.method
    if path == "/api/fixtures" and method == "GET":
        return httpx.Response(200, json={"items": [fixture_payload(f) for f in FIXTURE_IDS]})
    if path.startswith("/api/fixtures/") and method == "GET":
        fixture_id = path.rsplit("/", 1)[-1]
        if fixture_id not in FIXTURE_IDS:
            return _problem(404, "not-found", "Not found")
        return httpx.Response(200, json=fixture_payload(fixture_id))
    if path == "/api/audits" and method == "GET":
        items = sorted(store.items(), key=lambda kv: kv[1]["created_at"], reverse=True)
        return httpx.Response(200, json={"items": [_audit(k, v, detail=False) for k, v in items]})
    if path == "/api/audits" and method == "POST":
        try:
            fixture_id = str(json.loads(request.content)["fixture_id"])
        except ValueError, KeyError, TypeError:
            return _problem(422, "invalid-request", "fixture_id is required")
        if fixture_id not in FIXTURE_IDS:
            return _problem(404, "not-found", "Not found")
        try:
            source = load_fixture(fixture_id)
        except SourceError:
            return _problem(404, "not-found", "Not found")
        created = datetime.now(UTC).isoformat()
        try:
            result = run_review(source, RecordedScannerRunner())
        except ScannersFailedError:
            return _problem(503, "scanners-failed", "No scanner finished, so nothing was checked")
        audit_id = str(uuid.uuid4())
        while len(store) >= MAX_STORED_REVIEWS:
            store.pop(min(store, key=lambda k: store[k]["created_at"]))
        store[audit_id] = {
            "result": result,
            "created_at": created,
            "finished_at": datetime.now(UTC).isoformat(),
        }
        return httpx.Response(202, json=_audit(audit_id, store[audit_id], detail=False))
    match = _AUDIT.match(path)
    if match is None or method != "GET":
        return None
    entry = store.get(match.group(1))
    if entry is None:
        return _problem(404, "not-found", "Not found")
    result = entry["result"]
    suffix = match.group(2)
    if suffix is None:
        return httpx.Response(200, json=_audit(match.group(1), entry, detail=True))
    if suffix == "/findings":
        return httpx.Response(200, json={"items": [finding_payload(f) for f in result.findings]})
    if suffix == "/report.json":
        return httpx.Response(200, json=report.to_json(result))
    return httpx.Response(
        200,
        text=report.to_markdown(result),
        headers={"Content-Type": "text/markdown; charset=utf-8"},
    )
