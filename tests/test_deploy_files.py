"""The production files in ``deploy/``, read and run as they are. No Docker, no database."""

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from prism.core.config import Settings

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
FILLED = {"PRISM_SESSION_SECRET": "a" * 43, "PRISM_TOKEN_ENCRYPTION_KEY": "b" * 43}


# --- What each container is told ----------------------------------------------------------------


@pytest.fixture(scope="module")
def services() -> dict[str, Any]:
    text = (DEPLOY / "docker-compose.yml").read_text(encoding="utf-8")
    found: dict[str, Any] = yaml.safe_load(text)["services"]
    return found


def _filled_in(value: object, given: dict[str, str]) -> str:
    """Replace ``${NAME:?}`` and ``${NAME:-default}`` the way Docker Compose does."""

    def one(match: re.Match[str]) -> str:
        name, kind, default = match.groups()
        return given.get(name, default if kind == ":-" else "filled-in")

    return re.sub(r"\$\{(\w+)(:-|:\?)?([^}]*)\}", one, str(value))


def production_settings(
    services: dict[str, Any], service: str, monkeypatch: pytest.MonkeyPatch, **given: str
) -> Settings:
    for name in list(os.environ):
        if name.startswith("PRISM_"):
            monkeypatch.delenv(name)
    for name, value in services[service]["environment"].items():
        if name.startswith("PRISM_"):
            monkeypatch.setenv(name, _filled_in(value, FILLED | given))
    return Settings(_env_file=None)  # type: ignore[call-arg]


def test_production_can_review_github_pull_requests(
    services: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert production_settings(services, "api", monkeypatch).github_reviews_possible
    assert production_settings(services, "worker", monkeypatch).github_app_ready


def test_production_without_an_app_does_not_promise_reviews(
    services: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    api = production_settings(services, "api", monkeypatch, PRISM_GITHUB_APP_CLIENT_ID="")
    assert not api.github_reviews_possible


def test_only_the_worker_holds_the_private_key(services: dict[str, Any]) -> None:
    for name, service in services.items():
        holds = (
            "PRISM_GITHUB_APP_PRIVATE_KEY_FILE" in service.get("environment", {})
            or "github_app_key" in str(service.get("secrets", ""))
            or "KEY_PATH" in str(service.get("volumes", ""))
        )
        assert holds == (name == "worker"), name


def test_every_image_from_elsewhere_is_pinned(services: dict[str, Any]) -> None:
    dockerfile = (DEPLOY / "Dockerfile").read_text(encoding="utf-8")
    used = re.findall(r"(?:^FROM |--from=)(\S+)", dockerfile, re.MULTILINE)
    used += [s["image"] for s in services.values() if "build" not in s]
    outside = [name for name in used if name != "docker-cli"]
    assert outside and all(re.search(r"@sha256:[0-9a-f]{64}$", name) for name in outside)


def test_no_container_can_use_up_the_servers_memory(services: dict[str, Any]) -> None:
    unlimited = {name for name, service in services.items() if "mem_limit" not in service}
    assert unlimited <= {"migrate"}  # runs once and ends


def test_every_billing_setting_reaches_the_server(services: dict[str, Any]) -> None:
    given = services["api"]["environment"]
    names = {f"PRISM_{n.upper()}" for n in Settings.model_fields if n.startswith("billing_")}
    names |= {"PRISM_TERMS_URL", "PRISM_PRIVACY_URL", "PRISM_REFUND_URL"}
    assert names <= set(given)


def test_postgres_keeps_rejected_rows_out_of_its_own_log(services: dict[str, Any]) -> None:
    # "terse" leaves out DETAIL, which is where Postgres quotes the whole row.
    assert services["postgres"]["command"] == ["postgres", "-c", "log_error_verbosity=terse"]


# --- Backups ------------------------------------------------------------------------------------


def _bash() -> str:
    """Bash; on Windows the one that comes with Git, never the Linux subsystem's."""
    git = shutil.which("git")
    if os.name == "nt" and git:
        for folder in Path(git).parents:
            if (folder / "bin" / "bash.exe").is_file():
                return str(folder / "bin" / "bash.exe")
    found = shutil.which("bash") if os.name != "nt" else None
    if found is None:
        pytest.skip("Bash is not installed")
    return found


class Backups:
    """Runs the real script with stand-ins for the database tools and for ``sleep``."""

    def __init__(self, root: Path) -> None:
        self.tools, self.folder = root / "tools", root / "backups"
        self.tools.mkdir()
        self.folder.mkdir()
        script = (DEPLOY / "backup.sh").read_text(encoding="utf-8")
        self.script = root / "backup.sh"
        self.script.write_text(
            script.replace("/backups", self.folder.as_posix()), encoding="utf-8", newline="\n"
        )
        # The daily loop never ends by itself; the first pause ends it and notes how long it was.
        self.tool("sleep", 'echo "$1" >> pauses; kill "$PPID"')
        self.keep("prism-expired.dump", days=8)
        self.keep("prism-recent.dump", days=2)

    def tool(self, name: str, body: str) -> None:
        path = self.tools / name
        path.write_text(f"#!/bin/bash\n{body}\n", encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def database_tools(self, *, dump_ok: bool, check_ok: bool) -> None:
        write = 'for a in "$@"; do case $a in --file=*) echo data > "${a#--file=}";; esac; done'
        self.tool("pg_dump", f"{write}\nexit {0 if dump_ok else 1}")
        self.tool("pg_restore", f"exit {0 if check_ok else 1}")

    def keep(self, name: str, *, days: int) -> None:
        path = self.folder / name
        path.write_text("good", encoding="utf-8")
        then = time.time() - days * 86400
        os.utime(path, (then, then))

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        # $PWD, because a Windows path cannot be part of Bash's PATH.
        start = 'export PATH="$PWD:$PATH"; exec bash "$@"'
        return subprocess.run(  # noqa: S603  # our own script and stand-ins
            [_bash(), "-c", start, "bash", self.script.as_posix(), *args],
            cwd=self.tools,
            env={**os.environ, "BACKUP_KEEP_DAYS": "7"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    @property
    def files(self) -> set[str]:
        return {path.name for path in self.folder.iterdir()}

    @property
    def pauses(self) -> list[str]:
        return (self.tools / "pauses").read_text(encoding="utf-8").split()


@pytest.fixture
def backups(tmp_path: Path) -> Backups:
    return Backups(tmp_path)


@pytest.mark.parametrize(("dump_ok", "check_ok"), [(False, True), (True, False), (False, False)])
def test_a_failed_daily_backup_deletes_nothing_and_says_so(
    backups: Backups, dump_ok: bool, check_ok: bool
) -> None:
    backups.database_tools(dump_ok=dump_ok, check_ok=check_ok)
    result = backups.run()
    assert backups.files == {"prism-expired.dump", "prism-recent.dump"}
    assert "BACKUP FAILED" in result.stderr and "backup written" not in result.stdout
    assert backups.pauses == ["3600"]  # tries again in an hour, not tomorrow


def test_a_good_daily_backup_replaces_only_expired_ones(backups: Backups) -> None:
    backups.database_tools(dump_ok=True, check_ok=True)
    result = backups.run()
    (new,) = backups.files - {"prism-recent.dump"}
    assert re.fullmatch(r"prism-\d{8}T\d{6}Z\.dump", new)
    assert f"backup written: {new}" in result.stdout and "FAILED" not in result.stderr
    assert backups.pauses == ["900"]  # waits until this one is a day old


@pytest.mark.parametrize("dump_ok", [True, False])
def test_a_backup_by_hand_reports_its_result(backups: Backups, dump_ok: bool) -> None:
    backups.database_tools(dump_ok=dump_ok, check_ok=True)
    result = backups.run("--once")
    assert (result.returncode == 0) == dump_ok
    assert ("prism-expired.dump" in backups.files) == (not dump_ok)
    assert not [name for name in backups.files if name.startswith(".partial")]


def test_backups_that_overlap_do_not_mix(backups: Backups) -> None:
    # While the first dump is half written, a second backup runs from start to finish.
    backups.tool(
        "pg_dump",
        'for a in "$@"; do case $a in --file=*) file="${a#--file=}";; esac; done\n'
        'exec 3> "$file"; echo "${WHO:-first} starts" >&3\n'
        f'[ -n "${{WHO:-}}" ] || WHO=second bash "{backups.script.as_posix()}" --once\n'
        'echo "${WHO:-first} ends" >&3',
    )
    backups.tool("pg_restore", "exit 0")
    assert backups.run("--once").returncode == 0
    made = [p.read_text("utf-8") for p in backups.folder.glob("prism-2*.dump")]
    assert made and set(made) <= {"first starts\nfirst ends\n", "second starts\nsecond ends\n"}


def test_leftovers_of_an_interrupted_backup_are_removed(backups: Backups) -> None:
    backups.keep(".partial.killed", days=2)
    backups.keep(".partial.running", days=0)
    backups.database_tools(dump_ok=True, check_ok=True)
    assert backups.run("--once").returncode == 0
    assert ".partial.killed" not in backups.files and ".partial.running" in backups.files
