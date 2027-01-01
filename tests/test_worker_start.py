"""The worker checks the GitHub App's key before it takes any review. No database needed."""

import logging
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from prism.core.config import Settings
from prism.worker import main as worker


def _start(
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
    key_file: Path | None,
    *,
    key_is_bad: bool = False,
) -> tuple[int, bool]:
    """The worker's exit code, and whether it got as far as looking for work."""
    looked = False

    def connect(*_: object, **__: object) -> None:
        raise ConnectionError

    def look(*_: object, **__: object) -> None:
        nonlocal looked
        looked = True
        raise ConnectionError

    changed = settings.model_copy(
        update={"github_app_client_id": "Iv23liTest", "github_app_private_key_file": key_file}
    )
    monkeypatch.setattr(worker, "get_settings", lambda: changed)
    monkeypatch.setattr(worker, "configure_logging", lambda *_: None)
    # A note about an unusable key is tried, too, and its failure must not matter.
    monkeypatch.setattr(worker, "make_engine", connect if key_is_bad else lambda *_, **__: None)
    monkeypatch.setattr(worker, "Housekeeping", look)
    try:
        return worker.main(["--once"]), looked
    except ConnectionError:
        return 0, looked


@pytest.mark.parametrize("content", [None, "not a key: MARKER_KEY_TEXT"])
def test_worker_stops_at_once_when_it_cannot_use_the_key(
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    content: str | None,
) -> None:
    key_file = tmp_path / "app.pem"
    if content is not None:
        key_file.write_text(content, encoding="ascii")
    with caplog.at_level(logging.ERROR):
        assert _start(monkeypatch, settings, key_file, key_is_bad=True) == (1, False)
    assert "private key" in caplog.text and "MARKER_KEY_TEXT" not in caplog.text


def test_worker_with_a_usable_key_starts(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, tmp_path: Path
) -> None:
    key_file = tmp_path / "app.pem"
    key_file.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    assert _start(monkeypatch, settings, key_file) == (0, True)


def test_worker_without_an_app_still_starts(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    """Development without a GitHub App: sample reviews still work."""
    assert _start(monkeypatch, settings, None) == (0, True)
