from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

import app.main  # noqa: F401
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    AIConversation,
    AIMessage,
    AuditLog,
    EntityCorrelation,
    HuntCase,
    User,
    UserSession,
)
from app.main import create_app
from app.modules.ai_assistant import chat_router as chat_mod
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256


class _ScalarRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def all(self) -> list[Any]:
        return list(self._rows)


class _ExecRes:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> _ScalarRes:
        return _ScalarRes(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class _ChatMemoryDB:
    def __init__(self) -> None:
        self.convs: list[AIConversation] = []
        self.msgs: list[AIMessage] = []
        self.iocs: list[IOC] = []
        self.corrs: list[EntityCorrelation] = []
        self.cases: list[HuntCase] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, AIConversation):
            self.convs.append(obj)
        elif isinstance(obj, AIMessage):
            self.msgs.append(obj)
        elif isinstance(obj, IOC):
            self.iocs.append(obj)
        elif isinstance(obj, EntityCorrelation):
            self.corrs.append(obj)
        elif isinstance(obj, HuntCase):
            self.cases.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        return None

    def commit(self) -> None:
        return None

    def refresh(self, _obj: Any) -> None:
        return None

    def delete(self, obj: Any) -> None:
        if isinstance(obj, AIConversation) and obj in self.convs:
            self.convs.remove(obj)

    def execute(self, stmt: Any) -> _ExecRes:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        params = list(stmt.compile().params.values())
        uuids = [v for v in params if isinstance(v, UUID)]
        if entity is AIConversation:
            if len(uuids) >= 2:
                return _ExecRes(
                    [c for c in self.convs if c.id in uuids and c.organization_id in uuids]
                )
            return _ExecRes([c for c in self.convs if not uuids or c.organization_id in uuids])
        if entity is AIMessage:
            return _ExecRes(
                [
                    m
                    for m in self.msgs
                    if not uuids or m.conversation_id in uuids or m.organization_id in uuids
                ]
            )
        if entity is IOC:
            return _ExecRes([i for i in self.iocs if not uuids or i.organization_id in uuids])
        if entity is EntityCorrelation:
            return _ExecRes(list(self.corrs))
        return _ExecRes([])


def _client(
    db: _ChatMemoryDB, *, org_id: UUID, user_id: UUID | None = None, role: str = "analyst"
) -> tuple[TestClient, UUID]:
    uid = user_id or uuid4()
    user = User(
        id=uid,
        organization_id=org_id,
        email=f"{str(uid)[:6]}@threatnex.example",
        password_hash="x",
        display_name=role.title(),
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=org_id,
        token_hash=hash_token_sha256(f"tok-{uid}"),
        csrf_token_hash=hash_token_sha256("csrf-chat"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(
        app_env="testing",
        database_url="postgresql+psycopg://user:pass@localhost:5432/threatnex",
    )
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    return TestClient(app), uid


def test_four_modes_tlp_gates_isolation_and_actions(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _ChatMemoryDB()
    org_id = uuid4()
    hdrs = {CSRF_HEADER_NAME: "csrf-chat"}
    now = datetime.now(UTC)

    monkeypatch.setattr(chat_mod, "set_tenant_context", lambda *_a, **_kw: None)
    analyst_a, _uid_a = _client(db, org_id=org_id, role="analyst")
    analyst_b, _uid_b = _client(db, org_id=org_id, role="analyst")

    green_ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="198.51.100.42",
        normalized_value="198.51.100.42",
        defanged_value="198[.]51[.]100[.]42",
        source_name="Internal Watchlist",
        classification="tlp_green",
        epistemic_label="observed_fact",
        created_at=now,
        updated_at=now,
    )
    red_ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="198.51.100.99",
        normalized_value="198.51.100.99",
        defanged_value="198[.]51[.]100[.]99",
        source_name="Restricted",
        classification="tlp_red",
        epistemic_label="source_claim",
        created_at=now,
        updated_at=now,
    )
    db.iocs.extend([green_ioc, red_ioc])
    db.corrs.append(
        EntityCorrelation(
            id=uuid4(),
            organization_id=org_id,
            left_entity_type="ioc",
            left_entity_id=green_ioc.id,
            right_entity_type="campaign",
            right_entity_id=uuid4(),
            relation_type="shared_ioc",
            correlation_score=0.75,
            epistemic_label="hypothesis",
        )
    )

    # 1. TLP:RED explicit request hard-blocked (403).
    assert (
        analyst_a.post(
            "/api/v1/ai-assistant/chat/query",
            json={"query": "198.51.100.99", "mode": "intel_search", "include_red": True},
            headers=hdrs,
        ).status_code
        == 403
    )

    # 2. intel_search: zero LLM call, TLP:RED excluded, green IOC returned.
    r_fts = analyst_a.post(
        "/api/v1/ai-assistant/chat/query",
        json={"query": "198.51.100.42", "mode": "intel_search"},
        headers=hdrs,
    )
    assert r_fts.status_code == 200
    body_fts = r_fts.json()
    assert body_fts["provider_used"] == "neon_fts_only"
    assert body_fts["is_offline_fallback"] is False
    assert body_fts["excluded_tlp_count"] == 1
    assert any(c["label"] == "198[.]51[.]100[.]42" for c in body_fts["citations"])
    conv_id = body_fts["conversation_id"]

    # 3. Private conversation isolation: second user in same org cannot read/mutate it.
    assert analyst_b.get(f"/api/v1/ai-assistant/chat/conversations/{conv_id}").status_code == 404
    assert analyst_b.get("/api/v1/ai-assistant/chat/conversations").json() == []

    # 4. ioc_investigation: Observed vs Inferred strictly separated.
    r_ioc = analyst_a.post(
        "/api/v1/ai-assistant/chat/query",
        json={"query": "198.51.100.42", "mode": "ioc_investigation", "conversation_id": conv_id},
        headers=hdrs,
    )
    assert r_ioc.status_code == 200
    ovi = r_ioc.json()["observed_vs_inferred"]
    assert len(ovi["observed_data"]) >= 1
    assert len(ovi["inferred_relationships"]) >= 1
    assert r_ioc.json()["pivot_suggestions"]

    # 5. ai_research: offline deterministic fallback clearly flagged when Ollama not configured.
    r_res = analyst_a.post(
        "/api/v1/ai-assistant/chat/query",
        json={
            "query": "India phishing 198.51.100.42",
            "mode": "ai_research",
            "conversation_id": conv_id,
        },
        headers=hdrs,
    )
    assert r_res.status_code == 200
    assert r_res.json()["is_offline_fallback"] is True
    assert r_res.json()["provider_used"] == "offline_deterministic"

    # 6. general_knowledge: explicitly badged as model_knowledge_only=True.
    r_gen = analyst_a.post(
        "/api/v1/ai-assistant/chat/query",
        json={"query": "Explain spearphishing defense", "mode": "general_knowledge"},
        headers=hdrs,
    )
    assert r_gen.status_code == 200
    assert r_gen.json()["model_knowledge_only"] is True
    assert r_gen.json()["citations"] == []

    # 7. Analyst actions: save-to-research & convert-to-investigation.
    assert (
        analyst_a.post(
            f"/api/v1/ai-assistant/chat/conversations/{conv_id}/save-to-research",
            headers=hdrs,
        ).json()["is_saved_research"]
        is True
    )
    conv_resp = analyst_a.post(
        f"/api/v1/ai-assistant/chat/conversations/{conv_id}/convert-to-investigation",
        json={"priority": "high"},
        headers=hdrs,
    )
    assert conv_resp.status_code == 200
    assert conv_resp.json()["reused"] is False
    assert any(a.action == "ai.chat_query" for a in db.audits)


def test_viewer_blocked_from_mutating_chat_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _ChatMemoryDB()
    org_id = uuid4()
    hdrs = {CSRF_HEADER_NAME: "csrf-chat"}
    monkeypatch.setattr(chat_mod, "set_tenant_context", lambda *_a, **_kw: None)

    viewer, _uid_v = _client(db, org_id=org_id, role="viewer")
    fake_id = uuid4()

    # Read routes remain accessible to viewer
    assert viewer.get("/api/v1/ai-assistant/chat/conversations").status_code == 200

    # All mutating chat routes must return 403 for viewer
    assert (
        viewer.post(
            "/api/v1/ai-assistant/chat/query",
            json={"query": "test", "mode": "intel_search"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.post(
            "/api/v1/ai-assistant/chat/conversations",
            json={"title": "Blocked thread"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.patch(
            f"/api/v1/ai-assistant/chat/conversations/{fake_id}",
            json={"title": "Renamed"},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.delete(
            f"/api/v1/ai-assistant/chat/conversations/{fake_id}",
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.post(
            f"/api/v1/ai-assistant/chat/conversations/{fake_id}/save-to-research",
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.post(
            f"/api/v1/ai-assistant/chat/conversations/{fake_id}/send-iocs-to-manager",
            json={},
            headers=hdrs,
        ).status_code
        == 403
    )
    assert (
        viewer.post(
            f"/api/v1/ai-assistant/chat/conversations/{fake_id}/convert-to-investigation",
            json={"priority": "medium"},
            headers=hdrs,
        ).status_code
        == 403
    )


def test_try_local_llm_recognizes_openai_compatible_local() -> None:
    import httpx

    from app.db.models import AIProviderConfig
    from app.modules.ai_assistant.chat_search import _try_local_llm

    org_id = uuid4()
    cfg = AIProviderConfig(
        id=uuid4(),
        organization_id=org_id,
        provider_key="openai_compatible_local",
        display_name="Local OpenAI-Compatible",
        execution_mode="local_loopback",
        base_url="http://127.0.0.1:8080",
        default_model="local-test-model",
        auth_mode="none",
        is_enabled=True,
        is_default=False,
        timeout_seconds=10,
        max_input_chars=4000,
        max_output_tokens=256,
        allow_confidential_tlp=False,
        last_health_status="healthy",
    )

    class _ProviderDB:
        def execute(self, stmt: Any) -> _ExecRes:
            stmt_str = str(stmt.compile(compile_kwargs={"literal_binds": True}))
            assert "openai_compatible_local" in stmt_str
            return _ExecRes([cfg])

    def _handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "http://127.0.0.1:8080/v1/chat/completions"
        return httpx.Response(
            200,
            json={
                "model": "local-test-model",
                "choices": [{"message": {"content": "Local synthesis ok"}}],
            },
        )

    text_out, provider_used, is_fallback = _try_local_llm(
        _ProviderDB(),  # type: ignore[arg-type]
        org_id=org_id,
        prompt="Summarize indicator context",
        citations=[],
        task_type="summarize",
        transport=httpx.MockTransport(_handler),
    )
    assert provider_used == "openai_compatible_local"
    assert is_fallback is False
    assert "Local synthesis ok" in text_out
