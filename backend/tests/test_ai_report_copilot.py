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
    MitreTechnique,
    ReportEvidenceLink,
    ReportVersion,
    ThreatReport,
    User,
)
from app.modules.ai_assistant import service as ai_service
from app.modules.ai_assistant.copilot import (
    AI_DRAFT_BANNER,
    COPILOT_MODES,
    apply_copilot_to_report,
    build_copilot_output,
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


class _InMemoryCopilotDB:
    def __init__(self) -> None:
        self.providers: list[AIProviderConfig] = []
        self.policies: list[AIPrivacyPolicy] = []
        self.runs: list[AIAssistantRun] = []
        self.reports: list[ThreatReport] = []
        self.versions: list[ReportVersion] = []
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
        elif isinstance(obj, ThreatReport):
            self.reports.append(obj)
        elif isinstance(obj, ReportVersion):
            self.versions.append(obj)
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
        stmt_str = str(stmt).lower()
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
        if entity is ReportEvidenceLink:
            return _ExecResult([])
        if entity is ReportVersion:
            return _ExecResult(list(self.versions))
        if "count(" in stmt_str:
            return _ExecResult([len(self.reports)])
        if "max(" in stmt_str:
            return _ExecResult([max((r.version_number for r in self.reports), default=1)])
        if entity is ThreatReport:
            rows = list(self.reports)
            for k, v in pdict.items():
                if "organization_id" in k:
                    rows = [r for r in rows if r.organization_id == v]
                elif k.startswith("id_") or k == "id":
                    rows = [r for r in rows if r.id == v]
            return _ExecResult(rows)
        return _ExecResult([])


def test_all_5_copilot_modes_and_mitre_labels() -> None:
    for mode in COPILOT_MODES:
        out = build_copilot_output(
            mode=mode,
            cti_assessment={
                "key_judgement": "P1_INDIA reported_targeting",
                "india_relevance": {
                    "geo_tier": "P1_INDIA",
                    "relevance_status": "reported_targeting",
                },
                "confidence": {"level": "medium", "rationale": "Single source."},
                "intelligence_gaps": ["Victimology pending."],
            },
            evidence_grounded={
                "verified_facts": [{"statement": "Defanged IOC 198[.]51[.]100[.]2"}],
                "source_reported_claims": [{"statement": "CERT-In advisory claim"}],
            },
            citations=[{"label": "CERT-In Alert", "observed_at": "2026-12-25T10:00:00Z"}],
            extracted_iocs_defanged={"ipv4": ["198[.]51[.]100[.]2"]},
            draft_attack_candidates=[{"technique_id": "T1059", "name": "Command Interpreter"}],
        )
        assert out["banner"] == AI_DRAFT_BANNER
        assert out["mode"] == mode
        assert len(out["report_sections"]) == 7  # type: ignore[arg-type]
        mitre = out["mitre_suggestions"]
        assert isinstance(mitre, list) and mitre[0]["review_label"] == AI_DRAFT_BANNER
        assert mitre[0]["source_refs"] == ["S1"]


def test_apply_to_mutable_draft_approved_409_and_fork_v2() -> None:
    db = _InMemoryCopilotDB()
    org_id = uuid4()
    analyst = User(
        id=uuid4(),
        organization_id=org_id,
        email="analyst@threatnex.local",
        role="analyst",
        is_active=True,
    )
    viewer = User(
        id=uuid4(),
        organization_id=org_id,
        email="viewer@threatnex.local",
        role="viewer",
        is_active=True,
    )

    # Generate copilot run via offline fallback
    ai_service.update_provider_config(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=analyst.id,
        provider_key="ollama_local",
        payload=AIProviderUpdateRequest(is_enabled=True, base_url="http://127.0.0.1:11434"),
    )

    def _down(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    run = ai_service.run_ai_assistant_task(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user_id=analyst.id,
        payload=AIRunRequest(
            task_type="draft_report_section",
            provider_key="ollama_local",
            input_text="Indian telecom advisory T1059 CVE-2026-77777.",
            copilot_mode="mitre_attack_suggestions",
            fallback_to_offline=True,
        ),
        transport=httpx.MockTransport(_down),
    )
    assert run.prompt_version == "v1.2.6"
    assert isinstance(run.structured_output.get("copilot_output"), dict)

    # Viewer denied (403)
    with pytest.raises(HTTPException) as exc_vw:
        apply_copilot_to_report(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user=viewer,
            run=run,
            report_id=None,
            fork_new_version=False,
        )
    assert exc_vw.value.status_code == 403

    # Create new draft report
    draft, forked, added = apply_copilot_to_report(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user=analyst,
        run=run,
        report_id=None,
        fork_new_version=False,
        title="Copilot Draft Brief",
    )
    assert forked is False and added == 7
    assert draft.workflow_status == "draft" and draft.version_number == 1

    # Approve report -> direct apply MUST fail with 409 Conflict without mutating content
    draft.workflow_status = "approved"
    orig_len = len(draft.sections or [])
    with pytest.raises(HTTPException) as exc_409:
        apply_copilot_to_report(
            db,  # type: ignore[arg-type]
            org_id=org_id,
            actor_user=analyst,
            run=run,
            report_id=draft.id,
            fork_new_version=False,
        )
    assert exc_409.value.status_code == 409
    assert len(draft.sections or []) == orig_len

    # Explicit fork_new_version=True creates v2 cleanly
    forked_rpt, was_forked, added2 = apply_copilot_to_report(
        db,  # type: ignore[arg-type]
        org_id=org_id,
        actor_user=analyst,
        run=run,
        report_id=draft.id,
        fork_new_version=True,
    )
    assert was_forked is True and added2 == 7
    assert forked_rpt.version_number == 2
    assert forked_rpt.workflow_status == "draft"
    assert any(a.action == "ai.copilot_applied_to_report" for a in db.audits)
