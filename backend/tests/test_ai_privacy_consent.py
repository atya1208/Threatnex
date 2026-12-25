from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    AIAssistantRun,
    AIPrivacyPolicy,
    AIProviderConfig,
    AuditLog,
    MitreTechnique,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.ai_assistant import router as ai_router
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.redaction import redact_sensitive_text
from app.modules.ai_assistant.schemas import (
    AIPrivacyPolicyUpdateRequest,
    AIProviderUpdateRequest,
    AIRunRequest,
)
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


class _InMemoryPrivacyDB:
    def __init__(self) -> None:
        self.providers: list[AIProviderConfig] = []
        self.policies: list[AIPrivacyPolicy] = []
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
        elif isinstance(obj, AIPrivacyPolicy):
            self.policies.append(obj)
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

    def flush(self) -> None:
        now = datetime.now(UTC)
        for col in (self.providers, self.policies, self.runs):
            for row in col:
                if getattr(row, "updated_at", None) is None:
                    row.updated_at = now

    def commit(self) -> None:
        self.flush()

    def execute(self, stmt: Any, params: Any = None) -> _ExecResult:
        if params is not None and not hasattr(stmt, "column_descriptions"):
            return _ExecResult([])
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        uuids = [v for v in stmt.compile().params.values() if isinstance(v, UUID)]
        if entity is MitreTechnique:
            return _ExecResult([])
        if entity is AIProviderConfig:
            return _ExecResult(
                [p for p in self.providers if not uuids or p.organization_id in uuids]
            )
        if entity is AIPrivacyPolicy:
            return _ExecResult(
                [p for p in self.policies if not uuids or p.organization_id in uuids]
            )
        return _ExecResult([])


def _setup_external_provider(
    db: _InMemoryPrivacyDB,
    org_id: UUID,
    user_id: UUID,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("THREATNEX_TEST_EXT_KEY", "dummy-test-key-never-logged")
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        provider_key="external_openai_compatible",
        payload=AIProviderUpdateRequest(
            is_enabled=True,
            base_url="https://api.example.com",
            auth_mode="bearer_env",
            secret_env_var_name="THREATNEX_TEST_EXT_KEY",
            default_model="gpt-4o-mini",
        ),
    )


def _build_client(
    db: _InMemoryPrivacyDB,
    *,
    role: str,
    org_id: UUID | None = None,
    csrf_plain: str = "valid-csrf",
) -> tuple[TestClient, UUID]:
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
    return TestClient(app), oid


def test_tlp_red_hard_blocked_even_with_consent(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _InMemoryPrivacyDB()
    org_id, user_id = uuid4(), uuid4()
    _setup_external_provider(db, org_id, user_id, monkeypatch)

    with pytest.raises(HTTPException) as exc:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Sensitive incident indicator",
                input_classification="tlp_red",
                confirm_external_data=True,
                external_consent=True,
            ),
        )
    assert exc.value.status_code == 403
    assert exc.value.detail["code"] == "TLP_RED_EXTERNAL_BLOCKED"  # type: ignore[index]
    assert any(a.action == "ai.external_tlp_blocked" for a in db.audits)


def test_missing_tlp_fail_closed_on_external(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _InMemoryPrivacyDB()
    org_id, user_id = uuid4(), uuid4()
    _setup_external_provider(db, org_id, user_id, monkeypatch)

    with pytest.raises(HTTPException) as exc:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Unlabeled context",
                input_classification=None,
                external_consent=True,
            ),
        )
    assert exc.value.status_code == 403
    assert exc.value.detail["code"] == "TLP_REQUIRED_FOR_EXTERNAL"  # type: ignore[index]


def test_tlp_amber_blocked_by_default_and_allowed_with_policy_and_consent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryPrivacyDB()
    org_id, user_id = uuid4(), uuid4()
    _setup_external_provider(db, org_id, user_id, monkeypatch)

    # Blocked by default even with consent=True because org policy disallows TLP:AMBER external
    with pytest.raises(HTTPException) as exc:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Amber intel item",
                input_classification="tlp_amber",
                external_consent=True,
            ),
        )
    assert exc.value.status_code == 403
    assert exc.value.detail["code"] == "TLP_AMBER_POLICY_BLOCKED"  # type: ignore[index]

    # Enable org policy allow_amber_external
    ai_service.update_privacy_policy(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIPrivacyPolicyUpdateRequest(allow_amber_external=True),
    )

    # Still requires explicit per-request consent (409)
    with pytest.raises(HTTPException) as exc2:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Amber intel item",
                input_classification="tlp_amber",
                external_consent=False,
            ),
        )
    assert exc2.value.status_code == 409
    assert exc2.value.detail["code"] == "EXTERNAL_AI_CONSENT_REQUIRED"  # type: ignore[index]

    # Now succeeds with policy=True AND consent=True
    def _ok(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "gpt-4o-mini",
                "choices": [{"message": {"content": "Summary hypothesis."}}],
            },
        )

    run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="external_openai_compatible",
            input_text="Amber intel item",
            input_classification="tlp_amber",
            external_consent=True,
        ),
        transport=httpx.MockTransport(_ok),
    )
    assert run.status == "completed"


def test_local_only_mode_blocks_external_egress(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _InMemoryPrivacyDB()
    org_id, user_id = uuid4(), uuid4()
    _setup_external_provider(db, org_id, user_id, monkeypatch)

    ai_service.update_privacy_policy(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIPrivacyPolicyUpdateRequest(local_only_mode=True),
    )

    with pytest.raises(HTTPException) as exc:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Public TLP:CLEAR note",
                input_classification="tlp_clear",
                external_consent=True,
            ),
        )
    assert exc.value.status_code == 403
    assert exc.value.detail["code"] == "LOCAL_ONLY_MODE_ACTIVE"  # type: ignore[index]
    assert any(a.action == "ai.local_only_blocked" for a in db.audits)

    # Disable org flag, test env override THREATNEX_AI_LOCAL_ONLY_MODE
    ai_service.update_privacy_policy(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIPrivacyPolicyUpdateRequest(local_only_mode=False),
    )
    monkeypatch.setenv("THREATNEX_AI_LOCAL_ONLY_MODE", "true")
    with pytest.raises(HTTPException) as exc2:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Public TLP:CLEAR note",
                input_classification="tlp_clear",
                external_consent=True,
            ),
        )
    assert exc2.value.status_code == 403
    assert exc2.value.detail["code"] == "LOCAL_ONLY_MODE_ACTIVE"  # type: ignore[index]


def test_prompt_and_audit_redaction_strips_all_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload"
    secret_key = "sk-1234567890abcdefghijklmnop"
    secret_pw = "SuperSecretP@ssw0rd!"
    raw = (
        f"Authorization: Bearer {secret_bearer}\n"
        f"API key: {secret_key}\n"
        f"password={secret_pw}\n"
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ\n-----END PRIVATE KEY-----\n"
        "Internal host 10.20.30.40 contacted analyst@corp.example"
    )
    red = redact_sensitive_text(raw, redact_internal_ips=True, redact_emails=True)
    assert secret_bearer not in red.redacted_text
    assert secret_key not in red.redacted_text
    assert secret_pw not in red.redacted_text
    assert "MIIEvQIBADANBgkqhkiG9w0BAQ" not in red.redacted_text
    assert "10.20.30.40" not in red.redacted_text
    assert "analyst@corp.example" not in red.redacted_text
    assert red.total_redactions >= 5

    db = _InMemoryPrivacyDB()
    org_id, user_id = uuid4(), uuid4()
    _setup_external_provider(db, org_id, user_id, monkeypatch)
    sent_payloads: list[str] = []

    def _capture(req: httpx.Request) -> httpx.Response:
        sent_payloads.append(req.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"model": "gpt-4o-mini", "choices": [{"message": {"content": "Redacted OK."}}]},
        )

    run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="external_openai_compatible",
            input_text=raw,
            input_classification="tlp_clear",
            external_consent=True,
        ),
        transport=httpx.MockTransport(_capture),
    )
    assert sent_payloads
    outbound = sent_payloads[0]
    assert secret_bearer not in outbound
    assert secret_key not in outbound
    assert secret_pw not in outbound
    assert secret_bearer not in (run.input_preview or "")
    assert secret_key not in (run.input_preview or "")
    audit_dump = str([a.details for a in db.audits])
    assert secret_bearer not in audit_dump
    assert secret_key not in audit_dump
    assert secret_pw not in audit_dump
    assert run.structured_output["redaction_summary"]["total_redactions"] >= 5  # type: ignore[index]


def test_viewer_rbac_denied_on_policy_and_consent_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryPrivacyDB()
    monkeypatch.setattr(ai_router, "_bind_context", lambda _db, _user: None)
    viewer_client, org_id = _build_client(db, role="viewer", csrf_plain="csrf-v")
    assert viewer_client.get("/api/v1/ai-assistant/privacy-policy").status_code == 200
    assert (
        viewer_client.patch(
            "/api/v1/ai-assistant/privacy-policy",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={"local_only_mode": True},
        ).status_code
        == 403
    )
    assert (
        viewer_client.post(
            "/api/v1/ai-assistant/run",
            headers={CSRF_HEADER_NAME: "csrf-v"},
            json={
                "task_type": "summarize_intel",
                "provider_key": "external_openai_compatible",
                "input_text": "test",
                "input_classification": "tlp_clear",
                "external_consent": True,
            },
        ).status_code
        == 403
    )

    admin_client, _ = _build_client(db, role="admin", org_id=org_id, csrf_plain="csrf-a")
    resp = admin_client.patch(
        "/api/v1/ai-assistant/privacy-policy",
        headers={CSRF_HEADER_NAME: "csrf-a"},
        json={"local_only_mode": True, "allow_amber_external": False},
    )
    assert resp.status_code == 200
    assert resp.json()["effective_local_only"] is True
