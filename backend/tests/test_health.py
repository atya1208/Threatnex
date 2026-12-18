from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.main import create_app


class _StubDatabaseManager(DatabaseManager):
    def __init__(self, settings: Settings, probe_result: DatabaseHealthResult) -> None:
        super().__init__(settings)
        self._probe_result = probe_result

    def initialize(self) -> None:
        return None

    def check_connection(self) -> DatabaseHealthResult:
        return self._probe_result

    def dispose(self) -> None:
        return None


def _make_client(db_manager: DatabaseManager | None = None) -> TestClient:
    settings = Settings(_env_file=None, env="test")
    app = create_app(settings=settings, db_manager=db_manager)
    return TestClient(app)


def test_health_live_returns_expected_contract_without_database() -> None:
    client = _make_client()
    response = client.get("/api/v1/health/live", headers={"X-Request-ID": "req-m02-live"})

    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == "req-m02-live"
    body = response.json()
    assert body["app"] == "THREATNEX"
    assert body["version"] == "0.2.2"
    assert body["environment"] == "test"
    assert body["status"] == "ok"
    assert body["request_id"] == "req-m02-live"
    assert body["timestamp_utc"].endswith("Z")


def test_health_ready_when_database_not_configured() -> None:
    client = _make_client()
    response = client.get("/api/v1/health/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"]["config"] == "ok"
    assert body["checks"]["database"] == "not_configured"
    assert body["database"]["configured"] is False
    assert body["database"]["status"] == "not_configured"
    assert body["request_id"] == response.headers["X-Request-ID"]


def test_health_ready_when_database_connected() -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url="postgresql+psycopg://app:pass@127.0.0.1:5432/threatnex_test",
    )
    stub = _StubDatabaseManager(
        settings,
        DatabaseHealthResult(
            configured=True,
            status="connected",
            latency_ms=1.42,
            detail="PostgreSQL connection verified.",
        ),
    )
    client = _make_client(db_manager=stub)
    response = client.get("/api/v1/health/ready", headers={"X-Request-ID": "req-db-ok"})

    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == "req-db-ok"
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"]["database"] == "connected"
    assert body["database"]["configured"] is True
    assert body["database"]["latency_ms"] == 1.42


def test_health_ready_returns_503_when_configured_database_unavailable() -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url="postgresql+psycopg://app:pass@127.0.0.1:5432/threatnex_test",
    )
    stub = _StubDatabaseManager(
        settings,
        DatabaseHealthResult(
            configured=True,
            status="unavailable",
            latency_ms=12.0,
            detail="Unable to connect to the configured PostgreSQL database.",
        ),
    )
    client = _make_client(db_manager=stub)

    # Live endpoint MUST continue returning 200 even when DB is down
    live_response = client.get("/api/v1/health/live")
    assert live_response.status_code == 200

    ready_response = client.get("/api/v1/health/ready", headers={"X-Request-ID": "req-db-down"})
    assert ready_response.status_code == 503
    assert ready_response.headers["X-Request-ID"] == "req-db-down"
    body = ready_response.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["database"] == "unavailable"
    assert body["database"]["configured"] is True
    assert body["database"]["status"] == "unavailable"


def test_unknown_route_returns_normalized_error_envelope() -> None:
    client = _make_client()
    response = client.get("/api/v1/nonexistent")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "NOT_FOUND"
    assert body["error"]["message"] == "The requested resource was not found."
    assert body["error"]["request_id"] == response.headers["X-Request-ID"]


def test_health_ready_never_exposes_database_credentials_on_failure() -> None:
    settings = Settings(
        _env_file=None,
        env="test",
        database_url="postgresql+psycopg://apiuser:apisecret@127.0.0.1:5432/threatnex_test",
    )
    stub = _StubDatabaseManager(
        settings,
        DatabaseHealthResult(
            configured=True,
            status="unavailable",
            latency_ms=5.0,
            detail="Unable to connect to the configured PostgreSQL database.",
        ),
    )
    client = _make_client(db_manager=stub)
    response = client.get("/api/v1/health/ready")

    assert response.status_code == 503
    assert "apiuser" not in response.text
    assert "apisecret" not in response.text
    assert "postgresql+psycopg://" not in response.text
