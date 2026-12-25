from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.db.models import (
    AIAssistantRun,
    AIPrivacyPolicy,
    AIProviderConfig,
    AuditLog,
    MitreTechnique,
)
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.assessment import (
    AI_DRAFT_BANNER,
    ATTRIBUTION_CAVEAT,
    NOT_ESTABLISHED_JUDGEMENT,
    build_cti_assessment,
)
from app.modules.ai_assistant.evidence import build_evidence_grounded_output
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


class _InMemoryAssessmentDB:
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
            self.runs.append(obj)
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


def test_geo_tiers_and_attribution_guardrail() -> None:
    # 1. Global threat -> P3_GLOBAL, NOT confirmed India targeting
    g_ev = build_evidence_grounded_output(
        output_text="Global ransomware CVE-2026-10001 observed.",
        citations=[{"label": "Global Report", "source_name": "Vendor"}],
        cve_ids=["CVE-2026-10001"],
        raw_input_text="Global ransomware CVE-2026-10001",
    )
    g_assess = build_cti_assessment(
        text="Global ransomware targeting European manufacturing CVE-2026-10001.",
        evidence_grounded=g_ev,
        citations=[{"label": "Global Report", "source_name": "Vendor"}],
    )
    g_rel = g_assess["india_relevance"]
    assert g_rel["geo_tier"] == "P3_GLOBAL"  # type: ignore[index]
    assert g_rel["relevance_status"] == "general_global_relevance"  # type: ignore[index]
    assert g_rel["attribution_caveat"] == ATTRIBUTION_CAVEAT  # type: ignore[index]

    # 2. P2 Neighbours -> P2_NEIGHBOURS observed_regional_activity
    n_assess = build_cti_assessment(
        text="Phishing campaign observed in Bangladesh and Nepal telecom networks.",
        evidence_grounded=g_ev,
        citations=[{"label": "Regional Feed", "source_name": "OSINT"}],
    )
    n_rel = n_assess["india_relevance"]
    assert n_rel["geo_tier"] == "P2_NEIGHBOURS"  # type: ignore[index]
    assert n_rel["relevance_status"] == "observed_regional_activity"  # type: ignore[index]
    assert "Bangladesh" in n_rel["other_affected_countries"]  # type: ignore[index]
    assert "telecom/IT" in n_rel["affected_sectors"]  # type: ignore[index]

    # 3. IP geolocation alone MUST NOT yield confirmed_targeting
    geo_only = build_cti_assessment(
        text="Server hosted in India according to IP geolocation lookup.",
        evidence_grounded=g_ev,
        citations=[
            {"label": "Source 1", "source_name": "A"},
            {"label": "Source 2", "source_name": "B"},
        ],
    )
    assert geo_only["india_relevance"]["relevance_status"] == "unknown_insufficient_evidence"  # type: ignore[index]

    # 4. Explicit confirmed targeting WITH 2 grounded citations -> P1_INDIA confirmed_targeting
    p1_conf = build_cti_assessment(
        text="Confirmed targeting of India BFSI banks referenced in CIVN-2026-0102.",
        evidence_grounded=g_ev,
        citations=[
            {"label": "CERT-In Alert", "source_name": "CERT-In"},
            {"label": "Corroborating Report", "source_name": "Partner"},
        ],
    )
    p1_rel = p1_conf["india_relevance"]
    assert p1_rel["geo_tier"] == "P1_INDIA"  # type: ignore[index]
    assert p1_rel["relevance_status"] == "confirmed_targeting"  # type: ignore[index]
    assert "BFSI" in p1_rel["affected_sectors"]  # type: ignore[index]
    assert "CIVN-2026-0102" in p1_rel["cert_in_or_advisory_refs"]  # type: ignore[index]


def test_missing_evidence_produces_not_established_and_gaps() -> None:
    empty_ev = build_evidence_grounded_output(output_text="", citations=[])
    assess = build_cti_assessment(text="", evidence_grounded=empty_ev, citations=[])
    assert assess["banner"] == AI_DRAFT_BANNER
    assert assess["key_judgement"] == NOT_ESTABLISHED_JUDGEMENT
    assert assess["confidence"]["level"] == "low"  # type: ignore[index]
    assert len(assess["intelligence_gaps"]) >= 1  # type: ignore[arg-type]


def test_offline_fallback_and_v122_tlp_red_with_audit_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryAssessmentDB()
    org_id, user_id = uuid4(), uuid4()
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        provider_key="ollama_local",
        payload=AIProviderUpdateRequest(is_enabled=True, base_url="http://127.0.0.1:11434"),
    )

    def _down(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="ollama_local",
            input_text="Reportedly targeted Indian energy grid using CVE-2026-55555.",
            fallback_to_offline=True,
        ),
        transport=httpx.MockTransport(_down),
    )
    assert run.prompt_version == "v1.2.5"
    cti = run.structured_output.get("cti_assessment")
    assert isinstance(cti, dict)
    assert cti["banner"] == AI_DRAFT_BANNER
    assert cti["india_relevance"]["geo_tier"] == "P1_INDIA"  # type: ignore[index]
    run_audit = next(a for a in db.audits if a.action == "ai.run_completed")
    assert run_audit.details["geo_tier"] == "P1_INDIA"
    assert run_audit.details["confidence_level"] in ("low", "medium", "high")

    # v1.2.2 TLP:RED hard block still enforced
    monkeypatch.setenv("THREATNEX_TEST_V124_KEY", "dummy-key")
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        provider_key="external_openai_compatible",
        payload=AIProviderUpdateRequest(
            is_enabled=True,
            base_url="https://api.example.com",
            auth_mode="bearer_env",
            secret_env_var_name="THREATNEX_TEST_V124_KEY",
        ),
    )
    with pytest.raises(HTTPException) as exc:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="India secret brief",
                input_classification="tlp_red",
                external_consent=True,
            ),
        )
    assert exc.value.status_code == 403
