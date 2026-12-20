from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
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
    AIProviderConfig,
    AuditLog,
    MitreTechnique,
    ThreatReport,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.ai_assistant import router as ai_router
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.providers import (
    OllamaLocalAdapter,
    OpenAICompatibleAdapter,
    validate_loopback_base_url,
)
from app.modules.ai_assistant.schemas import (
    AIProviderUpdateRequest,
    AIRunRequest,
    AIRunReviewRequest,
    SendToReportRequest,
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


class _InMemoryAIDB:
    """Lightweight in-memory session covering M38-M39 ORM queries without SQLite JSONB limits."""

    def __init__(self) -> None:
        self.providers: list[AIProviderConfig] = []
        self.runs: list[AIAssistantRun] = []
        self.reports: list[ThreatReport] = []
        self.audits: list[AuditLog] = []
        self.mitre_rows: list[Any] = [
            SimpleNamespace(technique_id="T1699", name="Direct Prompt Injection"),
            SimpleNamespace(technique_id="T1059", name="Command and Scripting Interpreter"),
        ]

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
        elif isinstance(obj, ThreatReport):
            self.reports.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        now = datetime.now(UTC)
        for col in (self.providers, self.runs, self.reports):
            for row in col:
                if getattr(row, "updated_at", None) is None:
                    row.updated_at = now

    def commit(self) -> None:
        self.flush()

    def execute(self, stmt: Any) -> _ExecResult:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        compiled = stmt.compile()
        params = list(compiled.params.values())
        uuids = [v for v in params if isinstance(v, UUID)]
        strs = [v for v in params if isinstance(v, str)]

        if entity is MitreTechnique:
            return _ExecResult(self.mitre_rows)
        if entity is AIProviderConfig:
            rows = [p for p in self.providers if not uuids or p.organization_id in uuids]
            return _ExecResult(rows)
        if entity is AIAssistantRun:
            rows = list(self.runs)
            if len(uuids) >= 2:
                rows = [r for r in rows if r.id in uuids and r.organization_id in uuids]
            elif len(uuids) == 1:
                rows = [r for r in rows if r.organization_id == uuids[0] or r.id == uuids[0]]
            for status_filter in ("draft_unreviewed", "accepted_as_assessment", "rejected"):
                if status_filter in strs:
                    rows = [r for r in rows if r.review_status == status_filter]
            return _ExecResult(rows)
        if entity is ThreatReport:
            rows = list(self.reports)
            if len(uuids) >= 2:
                rows = [r for r in rows if r.id in uuids and r.organization_id in uuids]
            elif len(uuids) == 1:
                rows = [r for r in rows if r.id == uuids[0] or r.organization_id == uuids[0]]
            return _ExecResult(rows)
        return _ExecResult([])


def _build_client(
    db: _InMemoryAIDB,
    *,
    role: str = "admin",
    org_id: UUID | None = None,
    csrf_plain: str = "valid-csrf-token",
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


def test_offline_deterministic_tasks_and_mitre_grounding() -> None:
    db = _InMemoryAIDB()
    org_id, user_id = uuid4(), uuid4()
    sample = (
        "Observed C2 beacon to https://evil.example.org/payload and 198.51.100.42 "
        "exploiting CVE-2026-12345 via T1699 and T1059."
    )
    for task in (
        "explain_context",
        "summarize_intel",
        "extract_iocs",
        "draft_attack_mapping",
        "draft_report_section",
    ):
        run = ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(task_type=task, input_text=sample),
        )
        assert run.status == "completed"
        assert run.provider_key == "offline_deterministic"
        assert run.is_ai_generated is True
        assert run.epistemic_label == "hypothesis"
        assert run.review_status == "draft_unreviewed"
        assert run.output_text is not None and "offline_deterministic" in str(run.structured_output)

    extract_run = next(r for r in db.runs if r.task_type == "extract_iocs")
    defanged = extract_run.structured_output.get("extracted_iocs_defanged", {})
    assert isinstance(defanged, dict)
    flat_iocs = [v for vals in defanged.values() if isinstance(vals, list) for v in vals]
    assert any("198[.]51[.]100[.]42" in item for item in flat_iocs)
    assert all("https://" not in item for item in flat_iocs)

    attack_run = next(r for r in db.runs if r.task_type == "draft_attack_mapping")
    candidates = attack_run.structured_output.get("draft_attack_candidates", [])
    assert isinstance(candidates, list)
    t1699 = next((c for c in candidates if c.get("technique_id") == "T1699"), None)
    assert t1699 is not None and t1699["in_local_catalog"] is True


def test_ollama_and_openai_local_mocks_and_loopback_guard() -> None:
    for bad_url in (
        "http://192.168.1.50:11434",
        "http://169.254.169.254:80",
        "http://user:pass@localhost:11434",
        "https://api.openai.com",
        "http://localhost",
    ):
        with pytest.raises(ValueError):
            validate_loopback_base_url(bad_url)

    assert validate_loopback_base_url("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert validate_loopback_base_url("http://localhost:11434") == "http://localhost:11434"

    def ollama_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3.2:3b"}]})
        if request.url.path == "/api/chat":
            body = request.read().decode("utf-8")
            assert '"stream":false' in body or '"stream": false' in body
            return httpx.Response(
                200,
                json={
                    "model": "llama3.2:3b",
                    "message": {
                        "role": "assistant",
                        "content": "Hypothesis summary with 203.0.113.9.",
                    },
                },
            )
        return httpx.Response(404)

    ollama_transport = httpx.MockTransport(ollama_handler)
    ollama = OllamaLocalAdapter()
    hs, msg, models = ollama.check_health(
        base_url="http://localhost:11434",
        timeout_seconds=10,
        auth_mode="none",
        secret_env_var_name=None,
        transport=ollama_transport,
    )
    assert hs == "healthy" and "llama3.2:3b" in models and "reachable" in msg.lower()
    res = ollama.run_task(
        task_type="summarize_intel",
        text="Suspicious beacon observed.",
        citations=[],
        mitre_catalog_labels={},
        base_url="http://localhost:11434",
        model="llama3.2:3b",
        timeout_seconds=10,
        max_output_tokens=256,
        auth_mode="none",
        secret_env_var_name=None,
        input_truncated=False,
        transport=ollama_transport,
    )
    assert "Hypothesis summary" in res.output_text
    assert res.model_used == "llama3.2:3b"

    def oai_local_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={
                    "model": "local-qwen",
                    "choices": [{"message": {"content": "Draft local OpenAI-compat response."}}],
                },
            )
        return httpx.Response(200, json={"data": [{"id": "local-qwen"}]})

    oai_local = OpenAICompatibleAdapter("openai_compatible_local", is_external=False)
    oai_res = oai_local.run_task(
        task_type="explain_context",
        text="Explain DLL sideloading.",
        citations=[],
        mitre_catalog_labels={},
        base_url="http://127.0.0.1:8080",
        model="local-qwen",
        timeout_seconds=10,
        max_output_tokens=256,
        auth_mode="none",
        secret_env_var_name=None,
        input_truncated=False,
        transport=httpx.MockTransport(oai_local_handler),
    )
    assert "Draft local OpenAI-compat response." in oai_res.output_text


def test_external_ai_consent_gate_tlp_block_and_secret_hygiene(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad_secret in ("sk-live-1234567890abcdef", "AIzaSyTestSecretKey123", "lowercase_var"):
        with pytest.raises(ValueError):
            AIProviderUpdateRequest(secret_env_var_name=bad_secret)

    db = _InMemoryAIDB()
    org_id, user_id = uuid4(), uuid4()
    ai_service.ensure_starter_providers(db, org_id)  # type: ignore[arg-type]

    monkeypatch.setattr(
        "app.modules.ai_assistant.providers.validate_external_base_url",
        lambda url, **_kw: url.rstrip("/"),
    )
    monkeypatch.setattr(
        "app.modules.ai_assistant.service.validate_external_base_url",
        lambda url, **_kw: url.rstrip("/"),
    )
    ext_cfg = next(p for p in db.providers if p.provider_key == "external_openai_compatible")
    env_var = ext_cfg.secret_env_var_name or "THREATNEX_EXTERNAL_AI_API_KEY"
    monkeypatch.delenv(env_var, raising=False)
    with pytest.raises(HTTPException) as exc_no_url:
        ai_service.update_provider_config(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            provider_key="external_openai_compatible",
            payload=AIProviderUpdateRequest(is_enabled=True),
        )
    assert exc_no_url.value.status_code == 422

    with pytest.raises(HTTPException) as exc_missing:
        ai_service.update_provider_config(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            provider_key="external_openai_compatible",
            payload=AIProviderUpdateRequest(is_enabled=True, base_url="https://api.example.com"),
        )
    assert exc_missing.value.status_code == 409

    fake_secret = "super-secret-bearer-token-value-999"
    monkeypatch.setenv(env_var, fake_secret)

    updated = ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        provider_key="external_openai_compatible",
        payload=AIProviderUpdateRequest(
            is_enabled=True,
            base_url="https://api.example.com",
            default_model="gpt-4o-mini",
            secret_env_var_name=env_var,
        ),
    )
    assert updated.is_enabled is True

    with pytest.raises(HTTPException) as exc_consent:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Advisory summary text.",
                input_classification="tlp_green",
                confirm_external_data=False,
            ),
        )
    assert exc_consent.value.status_code == 409
    assert exc_consent.value.detail["code"] == "EXTERNAL_AI_CONSENT_REQUIRED"
    assert any(a.action == "ai.external_consent_blocked" for a in db.audits)

    with pytest.raises(HTTPException) as exc_tlp:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Restricted internal briefing.",
                input_classification="tlp_red",
                confirm_external_data=True,
            ),
        )
    assert exc_tlp.value.status_code == 409
    assert exc_tlp.value.detail["code"] == "CONFIDENTIAL_TLP_BLOCKED"
    assert any(a.action == "ai.confidential_tlp_blocked" for a in db.audits)

    def ext_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == f"Bearer {fake_secret}"
        return httpx.Response(
            200,
            json={"model": "gpt-4o-mini", "choices": [{"message": {"content": "External draft."}}]},
        )

    ok_run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="external_openai_compatible",
            input_text="Public TLP:CLEAR advisory.",
            input_classification="tlp_clear",
            confirm_external_data=True,
        ),
        transport=httpx.MockTransport(ext_handler),
    )
    assert ok_run.status == "completed"
    assert ok_run.external_data_confirmed is True
    for audit in db.audits:
        assert fake_secret not in str(audit.details)
    assert fake_secret not in str(ok_run.output_text)


def test_full_disable_independence_and_ollama_fallback_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryAIDB()
    client, org_id, user_id = _build_client(db, role="admin")
    monkeypatch.setattr(ai_router, "set_tenant_context", lambda *_a, **_kw: None)
    ai_service.ensure_starter_providers(db, org_id)  # type: ignore[arg-type]

    # Disable all providers (including offline_deterministic)
    for prov in db.providers:
        prov.is_enabled = False

    ai_resp = client.post(
        "/api/v1/ai-assistant/run",
        headers={CSRF_HEADER_NAME: "valid-csrf-token"},
        json={"task_type": "summarize_intel", "input_text": "Test while disabled."},
    )
    assert ai_resp.status_code == 503
    assert ai_resp.json()["error"]["code"] == "HTTP_503"
    with pytest.raises(HTTPException) as exc_disabled:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(task_type="summarize_intel", input_text="Test while disabled."),
        )
    assert exc_disabled.value.status_code == 503
    assert "core THREATNEX workflows remain unaffected" in str(exc_disabled.value.detail)

    # Core app health remains unaffected
    health_resp = client.get("/api/v1/health/live")
    assert health_resp.status_code == 200

    # Enable ollama_local and simulate unreachable local server with fallback_to_offline=True
    ollama_cfg = next(p for p in db.providers if p.provider_key == "ollama_local")
    ollama_cfg.is_enabled = True

    def fail_transport(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused")

    fb_run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="ollama_local",
            input_text="Observed CVE-2026-9999 activity.",
            fallback_to_offline=True,
        ),
        transport=httpx.MockTransport(fail_transport),
    )
    assert fb_run.status == "fallback_offline"
    assert ollama_cfg.last_health_status == "unavailable"
    assert fb_run.output_text is not None and "Fallback Notice" in fb_run.output_text


def test_human_review_draft_only_send_to_report_and_rbac_csrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryAIDB()
    org_id, user_id = uuid4(), uuid4()
    run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(task_type="draft_report_section", input_text="Campaign notes."),
    )
    assert run.epistemic_label == "hypothesis"

    reviewed = ai_service.review_ai_run(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        run_id=run.id,
        payload=AIRunReviewRequest(
            review_status="accepted_as_assessment",
            review_notes="Verified against internal telemetry.",
        ),
    )
    assert reviewed.review_status == "accepted_as_assessment"
    assert reviewed.epistemic_label == "analyst_assessment"

    draft_rpt = ThreatReport(
        id=uuid4(),
        organization_id=org_id,
        report_number="TNX-RPT-2026-0100",
        template_key="apt_assessment",
        title="Draft Report",
        workflow_status="draft",
        sections=[],
    )
    approved_rpt = ThreatReport(
        id=uuid4(),
        organization_id=org_id,
        report_number="TNX-RPT-2026-0101",
        template_key="apt_assessment",
        title="Approved Report",
        workflow_status="approved",
        sections=[],
    )
    db.reports.extend([draft_rpt, approved_rpt])

    rpt_id, sec_id, heading = ai_service.send_run_to_draft_report(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        run_id=run.id,
        payload=SendToReportRequest(report_id=draft_rpt.id),
    )
    assert rpt_id == draft_rpt.id and sec_id.startswith("ai-")
    assert "AI-Draft (Reviewed)" in heading
    assert len(draft_rpt.sections) == 1

    with pytest.raises(HTTPException) as exc_approved:
        ai_service.send_run_to_draft_report(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            run_id=run.id,
            payload=SendToReportRequest(report_id=approved_rpt.id),
        )
    assert exc_approved.value.status_code == 409

    # HTTP RBAC, CSRF & cross-org checks
    monkeypatch.setattr(ai_router, "set_tenant_context", lambda *_a, **_kw: None)
    viewer_client, _, _ = _build_client(db, role="viewer", org_id=org_id)
    assert (
        viewer_client.post(
            "/api/v1/ai-assistant/run",
            headers={CSRF_HEADER_NAME: "valid-csrf-token"},
            json={"task_type": "summarize_intel", "input_text": "Viewer attempt"},
        ).status_code
        == 403
    )

    analyst_client, _, _ = _build_client(db, role="analyst", org_id=org_id)
    assert (
        analyst_client.patch(
            "/api/v1/ai-assistant/providers/ollama_local",
            headers={CSRF_HEADER_NAME: "valid-csrf-token"},
            json={"is_enabled": True},
        ).status_code
        == 403
    )
    assert (
        analyst_client.post(
            "/api/v1/ai-assistant/run",
            json={"task_type": "summarize_intel", "input_text": "Missing CSRF"},
        ).status_code
        == 403
    )

    other_org_client, _, _ = _build_client(db, role="admin", org_id=uuid4())
    assert other_org_client.get(f"/api/v1/ai-assistant/runs/{run.id}").status_code == 404
    assert isinstance(SimpleNamespace(ok=True), SimpleNamespace)
