from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    AIAssistantRun,
    AIModelRegistry,
    AIProviderConfig,
    AuditLog,
    MitreTechnique,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.ai_assistant import router as ai_router
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.providers import check_local_runtime_health
from app.modules.ai_assistant.schemas import AIProviderUpdateRequest, AIRunRequest
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256


class _ScalarResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecResult:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarResult:
        return _ScalarResult(self._rows)

    def all(self) -> list[Any]:
        return list(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class _InMemoryFoundationDB:
    """Minimal in-memory DB session supporting v1.2.1 AIModelRegistry + telemetry tests."""

    def __init__(self) -> None:
        self.providers: list[AIProviderConfig] = []
        self.models: list[AIModelRegistry] = []
        self.runs: list[AIAssistantRun] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, AIProviderConfig):
            self.providers.append(obj)
        elif isinstance(obj, AIModelRegistry):
            self.models.append(obj)
        elif isinstance(obj, AIAssistantRun):
            if obj.is_ai_generated is None:
                obj.is_ai_generated = True
            if obj.epistemic_label is None:
                obj.epistemic_label = "hypothesis"
            if obj.review_status is None:
                obj.review_status = "draft_unreviewed"
            if obj.duration_ms is None:
                obj.duration_ms = 0
            self.runs.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def delete(self, obj: Any) -> None:
        if obj in self.models:
            self.models.remove(obj)

    def flush(self) -> None:
        now = datetime.now(UTC)
        for col in (self.providers, self.models, self.runs):
            for row in col:
                if getattr(row, "updated_at", None) is None:
                    row.updated_at = now

    def commit(self) -> None:
        self.flush()

    def rollback(self) -> None:
        pass

    def execute(self, stmt: Any, params: Any = None) -> _ExecResult:
        if params is not None and not hasattr(stmt, "column_descriptions"):
            return _ExecResult([])
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        compiled = stmt.compile()
        params = compiled.params
        uuids = [v for v in params.values() if isinstance(v, UUID)]
        strs = [v for v in params.values() if isinstance(v, str)]

        if entity is MitreTechnique:
            return _ExecResult([])
        if entity is AIProviderConfig:
            rows = [p for p in self.providers if not uuids or p.organization_id in uuids]
            return _ExecResult(rows)
        if entity is AIModelRegistry:
            rows = list(self.models)
            if "organization_id" in " ".join(params.keys()):
                org_vals = [v for k, v in params.items() if "organization_id" in k]
                if org_vals:
                    rows = [m for m in rows if m.organization_id == org_vals[0]]
            if "id" in " ".join(params.keys()):
                id_vals = [
                    v
                    for k, v in params.items()
                    if isinstance(v, UUID) and "organization_id" not in k
                ]
                if id_vals:
                    rows = [m for m in rows if m.id == id_vals[0]]
            if "provider_type" in " ".join(params.keys()):
                pt_vals = [v for k, v in params.items() if "provider_type" in k]
                if pt_vals:
                    rows = [m for m in rows if m.provider_type == pt_vals[0]]
            if "model_name" in " ".join(params.keys()):
                mn_vals = [v for k, v in params.items() if "model_name" in k]
                if mn_vals:
                    rows = [m for m in rows if m.model_name == mn_vals[0]]
            elif len(uuids) >= 2:
                rows = [m for m in rows if m.id in uuids and m.organization_id in uuids]
            elif len(uuids) == 1:
                rows = [m for m in rows if m.organization_id == uuids[0] or m.id == uuids[0]]
            if "provider_type" in " ".join(params.keys()) and len(strs) >= 2:
                pass
            return _ExecResult(rows)
        return _ExecResult([])


def _build_client(
    db: _InMemoryFoundationDB,
    *,
    role: str = "admin",
    org_id: UUID | None = None,
    csrf_plain: str = "valid-csrf",
) -> tuple[TestClient, UUID, UUID]:
    oid = org_id or uuid4()
    uid = uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        password_hash="not-used",
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash="sess-hash",
        csrf_token_hash=hash_token_sha256(csrf_plain),
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app), oid, uid


def test_local_runtime_health_checks_and_fallbacks() -> None:
    offline = check_local_runtime_health(provider="offline_deterministic")
    assert offline["reachable"] is True
    assert offline["fallback_ready"] is True
    assert offline["available_models"] == ["offline_deterministic"]

    def _ollama_ok(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/api/tags"
        return httpx.Response(200, json={"models": [{"name": "llama3.2:3b"}]})

    ollama_res = check_local_runtime_health(
        provider="ollama_local",
        base_url="http://127.0.0.1:11434",
        timeout_seconds=10.0,  # clamped to <= 3s
        transport=httpx.MockTransport(_ollama_ok),
    )
    assert ollama_res["reachable"] is True
    assert ollama_res["available_models"] == ["llama3.2:3b"]
    assert ollama_res["fallback_ready"] is True

    def _llamacpp_ok(req: httpx.Request) -> httpx.Response:
        assert req.url.path == "/v1/models"
        return httpx.Response(200, json={"data": [{"id": "qwen2.5-7b-q4"}]})

    llamacpp_res = check_local_runtime_health(
        provider="llamacpp_local",
        base_url="http://127.0.0.1:8080",
        transport=httpx.MockTransport(_llamacpp_ok),
    )
    assert llamacpp_res["reachable"] is True
    assert llamacpp_res["available_models"] == ["qwen2.5-7b-q4"]

    def _down(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    down_res = check_local_runtime_health(
        provider="llamacpp_local",
        base_url="http://127.0.0.1:8080",
        transport=httpx.MockTransport(_down),
    )
    assert down_res["reachable"] is False
    assert down_res["fallback_ready"] is True
    assert down_res["error"] is not None

    bad_host = check_local_runtime_health(
        provider="ollama_local",
        base_url="https://remote.example.com:11434",
    )
    assert bad_host["reachable"] is False
    assert bad_host["fallback_ready"] is True


def test_run_telemetry_and_fallback_reason_persisted() -> None:
    db = _InMemoryFoundationDB()
    org_id, user_id = uuid4(), uuid4()

    run_ok = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(task_type="summarize_intel", input_text="CVE-2026-9999 observed."),
    )
    assert run_ok.prompt_version == "v1.2.6"
    assert run_ok.latency_ms is not None and run_ok.latency_ms >= 0
    assert run_ok.fallback_reason is None

    # Enable ollama_local and simulate unreachable with fallback_to_offline=True
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        provider_key="ollama_local",
        payload=AIProviderUpdateRequest(is_enabled=True, base_url="http://127.0.0.1:11434"),
    )

    def _fail(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    run_fb = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="ollama_local",
            input_text="Fallback test indicator 198.51.100.10",
            fallback_to_offline=True,
        ),
        transport=httpx.MockTransport(_fail),
    )
    assert run_fb.status == "fallback_offline"
    assert run_fb.prompt_version == "v1.2.6"
    assert run_fb.fallback_reason is not None and "unreachable" in run_fb.fallback_reason.lower()
    assert run_fb.latency_ms is not None


def test_model_registry_crud_rbac_and_cross_org_isolation(monkeypatch: Any) -> None:
    db = _InMemoryFoundationDB()
    monkeypatch.setattr(ai_router, "_bind_context", lambda _db, _user: None)
    monkeypatch.setattr(
        ai_router,
        "check_local_runtime_health",
        lambda *, provider, base_url=None, timeout_seconds=3.0: {
            "provider": provider,
            "reachable": provider == "offline_deterministic",
            "available_models": ["offline_deterministic"]
            if provider == "offline_deterministic"
            else [],
            "latency_ms": 1,
            "fallback_ready": True,
            "error": None if provider == "offline_deterministic" else "offline",
        },
    )

    admin_client, org_a, _ = _build_client(db, role="admin", csrf_plain="csrf-a")
    headers = {CSRF_HEADER_NAME: "csrf-a"}

    # Health endpoint returns all 4 local/offline runtimes
    health_resp = admin_client.get("/api/v1/ai-assistant/health")
    assert health_resp.status_code == 200
    health_items = health_resp.json()
    assert [item["provider"] for item in health_items] == [
        "offline_deterministic",
        "ollama_local",
        "llamacpp_local",
        "openai_compatible_local",
    ]

    # Create model
    create_resp = admin_client.post(
        "/api/v1/ai-assistant/models",
        headers=headers,
        json={
            "provider_type": "ollama_local",
            "model_name": "llama3.2:3b",
            "model_version": "3.2",
            "license_name": "Llama-3.2",
            "quantization": "Q4_K_M",
            "is_local": True,
        },
    )
    assert create_resp.status_code == 201
    model_id = create_resp.json()["id"]

    # Duplicate blocked (409)
    dup_resp = admin_client.post(
        "/api/v1/ai-assistant/models",
        headers=headers,
        json={"provider_type": "ollama_local", "model_name": "llama3.2:3b"},
    )
    assert dup_resp.status_code == 409

    # List returns created model
    list_resp = admin_client.get("/api/v1/ai-assistant/models")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    # Update enabled -> False
    patch_resp = admin_client.patch(
        f"/api/v1/ai-assistant/models/{model_id}",
        headers=headers,
        json={"enabled": False},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["enabled"] is False

    # Viewer RBAC: cannot create/update/delete
    viewer_client, _, _ = _build_client(db, role="viewer", org_id=org_a, csrf_plain="csrf-v")
    assert viewer_client.get("/api/v1/ai-assistant/models").status_code == 200
    assert (
        viewer_client.post(
            "/api/v1/ai-assistant/models",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={"provider_type": "llamacpp_local", "model_name": "phi-3"},
        ).status_code
        == 403
    )

    # Cross-org isolation: Org B gets 404 on Org A model update/delete
    org_b_client, _, _ = _build_client(db, role="admin", org_id=uuid4(), csrf_plain="csrf-b")
    assert org_b_client.get("/api/v1/ai-assistant/models").json() == []
    assert (
        org_b_client.patch(
            f"/api/v1/ai-assistant/models/{model_id}",
            headers={CSRF_HEADER_NAME: "csrf-b"},
            json={"enabled": True},
        ).status_code
        == 404
    )
    assert (
        org_b_client.delete(
            f"/api/v1/ai-assistant/models/{model_id}",
            headers={CSRF_HEADER_NAME: "csrf-b"},
        ).status_code
        == 404
    )

    # Admin Org A can delete
    del_resp = admin_client.delete(f"/api/v1/ai-assistant/models/{model_id}", headers=headers)
    assert del_resp.status_code == 204
    assert admin_client.get("/api/v1/ai-assistant/models").json() == []
