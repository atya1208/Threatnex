from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import HTTPException

import app.main  # noqa: F401
from app.db.models import (
    AIAssistantRun,
    AIPrivacyPolicy,
    AIProviderConfig,
    AuditLog,
    HuntCase,
    MitreTechnique,
    User,
)
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.hunting_builder import (
    AI_DRAFT_BANNER,
    RULE_TYPES,
    VALIDATION_WARNING,
    link_run_to_hunt_case,
)
from app.modules.ai_assistant.schemas import AIProviderUpdateRequest, AIRunRequest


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

    def scalar_one(self) -> Any:
        return self._rows[0] if self._rows else 0


class _InMemoryHuntBuilderDB:
    def __init__(self) -> None:
        self.providers: list[AIProviderConfig] = []
        self.policies: list[AIPrivacyPolicy] = []
        self.runs: list[AIAssistantRun] = []
        self.hunt_cases: list[HuntCase] = []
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
            self.runs.append(obj)
        elif isinstance(obj, HuntCase):
            self.hunt_cases.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def execute(self, stmt: Any, params: Any = None) -> _ExecResult:
        if params is not None and not hasattr(stmt, "column_descriptions"):
            return _ExecResult([])
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        pdict = stmt.compile().params
        uuids = [v for v in pdict.values() if isinstance(v, UUID)]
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
        if "count(" in str(stmt).lower():
            return _ExecResult([len(self.hunt_cases)])
        if entity is HuntCase:
            rows = list(self.hunt_cases)
            for k, v in pdict.items():
                if "organization_id" in k:
                    rows = [r for r in rows if r.organization_id == v]
                elif k.startswith("id_") or k == "id":
                    rows = [r for r in rows if r.id == v]
            return _ExecResult(rows)
        return _ExecResult([])


def test_hunting_hypotheses_drafts_link_isolation_and_tlp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryHuntBuilderDB()
    org_a, org_b = uuid4(), uuid4()
    analyst = User(
        id=uuid4(),
        organization_id=org_a,
        email="analyst@orga.local",
        role="analyst",
        is_active=True,
    )
    viewer = User(
        id=uuid4(),
        organization_id=org_a,
        email="viewer@orga.local",
        role="viewer",
        is_active=True,
    )
    outsider = User(
        id=uuid4(),
        organization_id=org_b,
        email="out@orgb.local",
        role="admin",
        is_active=True,
    )

    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_a,
        actor_user_id=analyst.id,
        provider_key="ollama_local",
        payload=AIProviderUpdateRequest(is_enabled=True, base_url="http://127.0.0.1:11434"),
    )

    def _down(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_a,
        actor_user_id=analyst.id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="ollama_local",
            input_text="Observed suspicious T1059 execution contacting 198.51.100.77.",
            fallback_to_offline=True,
        ),
        transport=httpx.MockTransport(_down),
    )
    assert run.prompt_version == "v1.2.6"
    h_out = run.structured_output.get("hunting_output")
    assert isinstance(h_out, dict)
    assert h_out["banner"] == AI_DRAFT_BANNER
    assert h_out["validation_warning"] == VALIDATION_WARNING
    assert len(h_out["hypotheses"]) >= 1  # type: ignore[arg-type]
    assert len(h_out["intelligence_gaps"]) >= 1  # type: ignore[arg-type]

    drafts = h_out["detection_drafts"]
    assert isinstance(drafts, list)
    assert {d["rule_type"] for d in drafts} == set(RULE_TYPES)
    assert all(d["status"] == "draft_untested" for d in drafts)

    # Viewer denied (403)
    with pytest.raises(HTTPException) as exc_vw:
        link_run_to_hunt_case(
            db,  # type: ignore[arg-type]
            org_id=org_a,
            actor_user=viewer,
            run=run,
            hunt_case_id=None,
        )
    assert exc_vw.value.status_code == 403

    # Authorized analyst creates draft HuntCase + redacted audit log
    case, created, hyp_cnt, draft_cnt = link_run_to_hunt_case(
        db,  # type: ignore[arg-type]
        org_id=org_a,
        actor_user=analyst,
        run=run,
        hunt_case_id=None,
        title="AI Hypothesis Case",
    )
    assert created is True and case.status == "open"
    assert hyp_cnt >= 1 and draft_cnt == 5
    assert any(a.action == "ai.hunting_linked_to_case" for a in db.audits)

    # Cross-org outsider gets 404 on Org A hunt_case
    with pytest.raises(HTTPException) as exc_xorg:
        link_run_to_hunt_case(
            db,  # type: ignore[arg-type]
            org_id=org_b,
            actor_user=outsider,
            run=run,
            hunt_case_id=case.id,
        )
    assert exc_xorg.value.status_code == 404

    # v1.2.2 TLP:RED hard block still enforced
    monkeypatch.setenv("THREATNEX_TEST_V126_KEY", "dummy-key")
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_a,
        actor_user_id=analyst.id,
        provider_key="external_openai_compatible",
        payload=AIProviderUpdateRequest(
            is_enabled=True,
            base_url="https://api.example.com",
            auth_mode="bearer_env",
            secret_env_var_name="THREATNEX_TEST_V126_KEY",
        ),
    )
    with pytest.raises(HTTPException) as exc_tlp:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_a,
            actor_user_id=analyst.id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Secret hunt",
                input_classification="tlp_red",
                external_consent=True,
            ),
        )
    assert exc_tlp.value.status_code == 403
