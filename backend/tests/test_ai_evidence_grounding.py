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
    HuntCase,
    MitreTechnique,
    User,
)
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.evidence import (
    AI_DRAFT_BANNER,
    NOT_ESTABLISHED_LABEL,
    build_evidence_grounded_output,
    find_unsupported_claims,
)
from app.modules.ai_assistant.grounding import build_evidence_bundle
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


class _InMemoryGroundingDB:
    def __init__(self) -> None:
        self.providers: list[AIProviderConfig] = []
        self.policies: list[AIPrivacyPolicy] = []
        self.runs: list[AIAssistantRun] = []
        self.audits: list[AuditLog] = []
        self.hunt_cases: list[HuntCase] = []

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
        elif isinstance(obj, HuntCase):
            self.hunt_cases.append(obj)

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
        if entity is HuntCase:
            rows = list(self.hunt_cases)
            for k, v in pdict.items():
                if "organization_id" in k:
                    rows = [r for r in rows if r.organization_id == v]
                elif k.startswith("id_") or k == "id":
                    rows = [r for r in rows if r.id == v]
            return _ExecResult(rows)
        return _ExecResult([])


def test_evidence_bundle_respects_org_and_private_visibility() -> None:
    db = _InMemoryGroundingDB()
    org_a, org_b = uuid4(), uuid4()
    owner = User(
        id=uuid4(),
        organization_id=org_a,
        email="owner@orga.local",
        role="analyst",
        is_active=True,
    )
    other = User(
        id=uuid4(),
        organization_id=org_a,
        email="other@orga.local",
        role="analyst",
        is_active=True,
    )
    outsider = User(
        id=uuid4(),
        organization_id=org_b,
        email="out@orgb.local",
        role="admin",
        is_active=True,
    )
    case = HuntCase(
        id=uuid4(),
        organization_id=org_a,
        case_code="HUNT-PRIV-1",
        title="Private Operation",
        owner_user_id=owner.id,
        visibility="private",
        created_at=datetime.now(UTC),
    )
    db.add(case)

    # Owner can access private case
    text, cites, _tlp, uid = build_evidence_bundle(
        db,  # type: ignore[arg-type]
        org_id=org_a,
        user=owner,
        source_entity_type="hunt_case",
        source_entity_id=str(case.id),
    )
    assert uid == case.id and len(cites) == 1 and "HUNT-PRIV-1" in text

    # Other user in same org blocked (404, no existence leak)
    with pytest.raises(HTTPException) as exc1:
        build_evidence_bundle(
            db,  # type: ignore[arg-type]
            org_id=org_a,
            user=other,
            source_entity_type="hunt_case",
            source_entity_id=str(case.id),
        )
    assert exc1.value.status_code == 404

    # Cross-org user blocked (404)
    with pytest.raises(HTTPException) as exc2:
        build_evidence_bundle(
            db,  # type: ignore[arg-type]
            org_id=org_b,
            user=outsider,
            source_entity_type="hunt_case",
            source_entity_id=str(case.id),
        )
    assert exc2.value.status_code == 404


def test_evidence_separation_missing_gaps_and_unsupported_claims() -> None:
    # Missing evidence -> Not Established / Not Available + low confidence
    empty_out = build_evidence_grounded_output(
        output_text="No concrete evidence available.",
        citations=[],
    )
    assert empty_out["banner"] == AI_DRAFT_BANNER
    assert empty_out["not_established"] is True
    assert empty_out["confidence"]["level"] == "low"  # type: ignore[index]
    assert any(NOT_ESTABLISHED_LABEL in g for g in empty_out["intelligence_gaps"])  # type: ignore[union-attr]

    # Source claims separated from verified facts
    feed_out = build_evidence_grounded_output(
        output_text="Summary referencing [S1] and fabricated [S9] plus CVE-2026-88888.",
        citations=[
            {
                "label": "Advisory A",
                "source_name": "CERT-In",
                "observed_at": "2026-12-25T10:00:00Z",
            }
        ],
        extracted_iocs_defanged={"ipv4": ["198[.]51[.]100[.]9"]},
        cve_ids=["CVE-2026-11111"],
        source_entity_type="certin_advisory",
        raw_input_text="CVE-2026-11111 seen at 198.51.100.9",
    )
    assert len(feed_out["source_reported_claims"]) == 1  # type: ignore[arg-type]
    assert len(feed_out["verified_facts"]) >= 2  # type: ignore[arg-type]
    assert len(feed_out["assessments"]) == 1  # type: ignore[arg-type]
    assert len(feed_out["hypotheses"]) == 1  # type: ignore[arg-type]
    unsupported = feed_out["unsupported_claims"]
    assert isinstance(unsupported, list) and len(unsupported) == 2
    assert any("[S9]" in u["statement"] for u in unsupported)
    assert any("CVE-2026-88888" in u["statement"] for u in unsupported)
    assert feed_out["confidence"]["level"] == "low"  # type: ignore[index]

    assert find_unsupported_claims(output_text="Clean text", citations=[], known_cves=[]) == []


def test_offline_fallback_and_v122_tlp_red_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _InMemoryGroundingDB()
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
            input_text="Observed beacon 203.0.113.5 exploiting CVE-2026-44444.",
            fallback_to_offline=True,
        ),
        transport=httpx.MockTransport(_down),
    )
    assert run.status == "fallback_offline"
    assert run.prompt_version == "v1.2.6"
    grounded = run.structured_output.get("evidence_grounded")
    assert isinstance(grounded, dict)
    assert grounded["banner"] == AI_DRAFT_BANNER
    assert any(a.details.get("grounded_source_count") == 0 for a in db.audits)

    # Confirm v1.2.2 TLP:RED hard block remains enforced on external provider
    monkeypatch.setenv("THREATNEX_TEST_V123_KEY", "dummy-key")
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        provider_key="external_openai_compatible",
        payload=AIProviderUpdateRequest(
            is_enabled=True,
            base_url="https://api.example.com",
            auth_mode="bearer_env",
            secret_env_var_name="THREATNEX_TEST_V123_KEY",
        ),
    )
    with pytest.raises(HTTPException) as exc_tlp:
        ai_service.run_ai_assistant_task(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user_id=user_id,
            payload=AIRunRequest(
                task_type="summarize_intel",
                provider_key="external_openai_compatible",
                input_text="Restricted briefing",
                input_classification="tlp_red",
                external_consent=True,
            ),
        )
    assert exc_tlp.value.status_code == 403
    assert exc_tlp.value.detail["code"] == "TLP_RED_EXTERNAL_BLOCKED"  # type: ignore[index]

    # Confirm redaction still strips bearer token in offline mode
    secret_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload"
    red_run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=user_id,
        payload=AIRunRequest(
            task_type="summarize_intel",
            provider_key="offline_deterministic",
            input_text=f"Authorization: Bearer {secret_tok}",
            input_classification="tlp_red",
        ),
    )
    assert secret_tok not in (red_run.input_preview or "")
