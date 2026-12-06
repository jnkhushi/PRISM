from fastapi.testclient import TestClient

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
