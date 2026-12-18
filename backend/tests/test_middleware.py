from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.logging import request_id_ctx
from app.main import create_app


def test_invalid_request_id_is_replaced_with_generated_uuid() -> None:
    app = create_app(Settings(_env_file=None, env="test"))
    client = TestClient(app)

    response = client.get(
        "/api/v1/health/live",
        headers={"X-Request-ID": "bad id with spaces/and;chars"},
    )

    assert response.status_code == 200
    returned_id = response.headers["X-Request-ID"]
    assert returned_id != "bad id with spaces/and;chars"
    assert returned_id == response.json()["request_id"]
    assert request_id_ctx.get() == "-"


def test_unhandled_exception_preserves_request_id_and_resets_context() -> None:
    app = create_app(Settings(_env_file=None, env="test"))

    @app.get("/api/v1/_test-unhandled")
    async def trigger_error() -> None:
        raise RuntimeError("simulated secret internal failure")

    client = TestClient(app, raise_server_exceptions=False)
    response = client.get(
        "/api/v1/_test-unhandled",
        headers={"X-Request-ID": "req-err-500"},
    )

    assert response.status_code == 500
    assert response.headers["X-Request-ID"] == "req-err-500"
    body = response.json()
    assert body["error"]["code"] == "INTERNAL_ERROR"
    assert body["error"]["message"] == "An unexpected internal error occurred."
    assert body["error"]["request_id"] == "req-err-500"
    assert "simulated secret" not in response.text
    assert request_id_ctx.get() == "-"
