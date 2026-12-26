"""The landing page shows one real result. This keeps it equal to what the engine reports."""

import time
import uuid

from prism_ui import components as ui
from prism_ui import demo
from prism_ui.api_client import PrismApi


def test_landing_sample_is_the_engine_result() -> None:
    client = PrismApi(demo.DEMO_API_URL, demo.DEMO_SESSION, transport=demo.transport({}))
    with client:
        me = client.me()
        assert me is not None
        audit = client.create_audit("sample-pr-1", me.csrf_token)
        for _ in range(100):
            audit = client.audit(uuid.UUID(audit.id))
            if audit.status not in ("QUEUED", "RUNNING"):
                break
            time.sleep(0.05)
        items = client.findings(uuid.UUID(audit.id)).items

    assert audit.status == "COMPLETED"
    assert audit.pr_title == "Add refund export, archiving and API settings"
    real = {(f.title, f"{f.path}:{f.start_line}", f.severity, f.status) for f in items}
    assert set(ui.SHOWCASE) == real
    assert len(ui.SHOWCASE) == len(items)

    title, place, _, _ = ui.SHOWCASE[ui.SHOWCASE_OPEN]
    shown = next(f for f in items if (f.title, f"{f.path}:{f.start_line}") == (title, place))
    lines = dict(shown.evidence.lines)
    for number, text, hit in ui.SHOWCASE_CODE:
        assert lines[number] == text
        assert hit == (shown.start_line <= number <= shown.end_line)
    assert shown.introduced
    assert "verifier:not_run" in shown.rule_trace
