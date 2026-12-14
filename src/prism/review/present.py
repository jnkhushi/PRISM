"""JSON payloads for the audit API, built from engine objects.

The API (from Postgres rows holding engine JSON) and the public demo backend (from an
in-memory ReviewResult) both use these functions, so the UI sees identical shapes.
"""

from collections import Counter
from typing import Any

from prism.review.manifest import build_manifest
from prism.review.models import Finding, VerificationStatus
from prism.review.report import explain
from prism.review.source import fixture_metadata, load_fixture


def fixture_payload(fixture_id: str) -> dict[str, Any]:
    source = load_fixture(fixture_id)
    meta = fixture_metadata(fixture_id)
    manifest = build_manifest(source.base, source.head)
    return {
        **meta,
        "base_sha": source.pr.base_sha,
        "head_sha": source.pr.head_sha,
        "files": [
            {
                "path": f.path,
                "status": f.status,
                "additions": f.additions,
                "deletions": f.deletions,
                "is_python": f.is_python,
                "diff": f.diff,
            }
            for f in manifest.files
        ],
    }


def finding_payload(finding: dict[str, Any] | Finding) -> dict[str, Any]:
    # Test for the dict, not for Finding: a demo session can outlive a hot reload (Community
    # Cloud reloads on every push), and its stored findings then belong to the old class.
    data = dict(finding) if isinstance(finding, dict) else finding.model_dump(mode="json")
    data["status_explanation"] = explain(
        VerificationStatus(data["status"]), str(data["status_reason"])
    )
    return data


def status_counts(statuses: list[str]) -> dict[str, int]:
    counted = Counter(statuses)
    return {status.value: counted.get(status.value, 0) for status in VerificationStatus}
