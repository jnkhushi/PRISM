from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine

from prism import __version__
from prism.api.main import create_app
from prism.core.config import Settings


def test_health_returns_ok(settings: Settings) -> None:
    client = TestClient(create_app(settings))

    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_openapi_is_served_under_api_prefix(settings: Settings) -> None:
    client = TestClient(create_app(settings))

    assert client.get("/api/openapi.json").status_code == 200
    assert client.get("/openapi.json").status_code == 404


def test_ready_reports_unreachable_database_without_details(settings: Settings) -> None:
    unreachable = settings.model_copy(
        update={
            "database_url": SecretStr(
                "postgresql+psycopg://prism:secret-pw@127.0.0.1:1/prism?connect_timeout=2"
            )
        }
    )
    response = TestClient(create_app(unreachable)).get("/api/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable", "database": "unreachable"}
    assert "secret-pw" not in response.text


def test_ready_ok_with_test_database(db_engine: Engine, settings: Settings) -> None:
    live = settings.model_copy(
        update={"database_url": SecretStr(str(db_engine.url.render_as_string(hide_password=False)))}
    )
    response = TestClient(create_app(live)).get("/api/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}
