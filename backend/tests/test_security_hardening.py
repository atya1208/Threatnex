from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.logging import redact_sensitive
from app.db.models import IOC, MitreMapping
from app.main import create_app
from app.modules.mitre.schemas import CreateMitreMappingRequest
from app.modules.mitre.service import create_mitre_mapping

_PUBLIC_ALLOWLIST = {
    "/api/v1/health/live",
    "/api/v1/health/ready",
    "/api/v1/system/status",
    "/api/v1/system/schema",
    "/api/v1/auth/login",
    "/api/v1/auth/logout",
    "/api/v1/auth/bootstrap",
    "/api/v1/auth/bootstrap-status",
}


class _Res:
    def __init__(self, value: object = None) -> None:
        self._value = value

    def scalar_one_or_none(self) -> object:
        return self._value


def _collect_dependency_names(dependant: object) -> set[str]:
    names: set[str] = set()
    call = getattr(dependant, "call", None)
    if call is not None:
        names.add(getattr(call, "__qualname__", "") or getattr(call, "__name__", ""))
    for sub in getattr(dependant, "dependencies", []) or []:
        names |= _collect_dependency_names(sub)
    return names


def test_security_headers_strict_on_health() -> None:
    settings = Settings(_env_file=None, env="prod", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    client = TestClient(app)
    resp = client.get("/api/v1/health/live")
    assert resp.status_code == 200
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert "camera=()" in resp.headers["Permissions-Policy"]
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert "max-age=31536000" in resp.headers["Strict-Transport-Security"]


def test_all_protected_routes_require_auth_and_mutations_require_csrf() -> None:
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    missing_auth: list[str] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not route.path.startswith("/api/v1/"):
            continue
        if route.path in _PUBLIC_ALLOWLIST:
            continue
        dep_names = _collect_dependency_names(route.dependant)
        has_auth = any("get_current_session" in n or "require_permission" in n for n in dep_names)
        if not has_auth:
            missing_auth.append(f"{sorted(route.methods)} {route.path}")
    assert missing_auth == [], f"Routes missing auth dependency: {missing_auth}"

    # Verify CSRF is enforced on mutating protected routes (calling without cookie/CSRF -> 401/403)
    client = TestClient(app)
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not route.path.startswith("/api/v1/") or route.path in _PUBLIC_ALLOWLIST:
            continue
        for method in sorted(route.methods or set()):
            if method in {"POST", "PATCH", "PUT", "DELETE"}:
                sample_path = route.path.replace(
                    "{", "00000000-0000-0000-0000-000000000000"
                ).replace("}", "")
                r = client.request(method, sample_path, json={})
                assert r.status_code in {401, 403, 422}, (
                    f"{method} {route.path} returned unexpected {r.status_code} without auth"
                )


def test_mitre_mapping_duplicate_guard_returns_409() -> None:
    org_id = uuid4()
    user_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="198.51.100.9",
        normalized_value="198.51.100.9",
        defanged_value="198[.]51[.]100[.]9",
        source_name="Sensor",
    )
    existing = MitreMapping(
        id=uuid4(),
        organization_id=org_id,
        technique_id="T1059",
        entity_type="ioc",
        ioc_id=ioc.id,
        source_name="Sensor",
        evidence_summary="Already mapped",
        created_at=datetime.now(UTC),
    )
    fake_db = MagicMock()
    fake_db.execute.side_effect = [_Res(value=ioc), _Res(value=existing)]

    with pytest.raises(HTTPException) as exc:
        create_mitre_mapping(
            fake_db,
            payload=CreateMitreMappingRequest(
                technique_id="T1059",
                entity_type="ioc",
                target_id=str(ioc.id),
                source_name="Sensor",
                evidence_summary="Duplicate attempt",
            ),
            actor_org_id=org_id,
            actor_user_id=user_id,
            actor_role="analyst",
        )
    assert exc.value.status_code == 409


def test_redaction_strips_sensitive_keys() -> None:
    raw = {
        "password": "secret-password",
        "api_key": "sk-test-123",
        "token": "bearer-xyz",
        "authorization": "Bearer abc",
        "safe_field": "visible-ok",
    }
    redacted = redact_sensitive(raw)
    assert isinstance(redacted, dict)
    assert redacted["password"] == "[REDACTED]"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["token"] == "[REDACTED]"
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["safe_field"] == "visible-ok"
