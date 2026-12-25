from __future__ import annotations

import hashlib
import os
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AIAssistantRun, AIPrivacyPolicy, AIProviderConfig, ThreatReport
from app.modules.ai_assistant.assessment import build_cti_assessment
from app.modules.ai_assistant.copilot import build_copilot_output
from app.modules.ai_assistant.evidence import build_evidence_grounded_output
from app.modules.ai_assistant.grounding import build_evidence_bundle, load_mitre_labels
from app.modules.ai_assistant.hunting_builder import build_hunting_hypotheses
from app.modules.ai_assistant.providers import (
    ADAPTER_REGISTRY,
    AIProviderError,
    validate_external_base_url,
    validate_loopback_base_url,
)
from app.modules.ai_assistant.redaction import redact_sensitive_text
from app.modules.ai_assistant.schemas import (
    AIPrivacyPolicyUpdateRequest,
    AIProviderUpdateRequest,
    AIRunRequest,
    AIRunReviewRequest,
    SendToReportRequest,
)
from app.modules.enrichment.adapter_base import is_secret_configured
from app.modules.users.audit import record_audit_event

PROMPT_VERSION = "v1.2.6"
_EXPORTABLE_TLP_VALUES = frozenset(
    {"tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red"}
)


def is_env_local_only_enabled() -> bool:
    """Global env override: THREATNEX_AI_LOCAL_ONLY_MODE=true disables all external AI egress."""
    return os.getenv("THREATNEX_AI_LOCAL_ONLY_MODE", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def get_or_create_privacy_policy(db: Session, org_id: UUID) -> AIPrivacyPolicy:
    policy = db.execute(
        select(AIPrivacyPolicy).where(AIPrivacyPolicy.organization_id == org_id)
    ).scalar_one_or_none()
    if policy is None:
        policy = AIPrivacyPolicy(
            id=uuid4(),
            organization_id=org_id,
            local_only_mode=False,
            allow_amber_external=False,
        )
        db.add(policy)
        db.flush()
    return policy


def update_privacy_policy(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: AIPrivacyPolicyUpdateRequest,
) -> AIPrivacyPolicy:
    policy = get_or_create_privacy_policy(db, org_id)
    if payload.local_only_mode is not None:
        policy.local_only_mode = payload.local_only_mode
    if payload.allow_amber_external is not None:
        policy.allow_amber_external = payload.allow_amber_external
    policy.updated_by_user_id = actor_user_id
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="ai.privacy_policy_updated",
        target_type="ai_privacy_policy",
        target_id=str(policy.id),
        details={
            "local_only_mode": policy.local_only_mode,
            "allow_amber_external": policy.allow_amber_external,
        },
    )
    db.commit()
    return policy

_STARTER_PROVIDERS: tuple[dict[str, Any], ...] = (
    {
        "provider_key": "offline_deterministic",
        "display_name": "Offline Deterministic Engine",
        "execution_mode": "offline_local",
        "base_url": None,
        "default_model": "offline_deterministic",
        "auth_mode": "none",
        "is_enabled": True,
        "is_default": True,
        "timeout_seconds": 10,
        "max_input_chars": 16000,
        "max_output_tokens": 512,
        "allow_confidential_tlp": True,
        "privacy_notice": (
            "Runs 100% locally in-process using deterministic M16 extraction rules. "
            "No LLM, GPU, or outbound network traffic is used."
        ),
        "last_health_status": "healthy",
    },
    {
        "provider_key": "ollama_local",
        "display_name": "Ollama (Local Loopback)",
        "execution_mode": "local_loopback",
        "base_url": "http://localhost:11434",
        "default_model": "llama3.2:3b",
        "auth_mode": "none",
        "is_enabled": False,
        "is_default": False,
        "timeout_seconds": 25,
        "max_input_chars": 8000,
        "max_output_tokens": 512,
        "allow_confidential_tlp": False,
        "privacy_notice": (
            "Connects strictly to local loopback (localhost/127.0.0.1/::1). "
            "No data leaves this host."
        ),
        "last_health_status": "disabled",
    },
    {
        "provider_key": "openai_compatible_local",
        "display_name": "OpenAI-Compatible Local Server",
        "execution_mode": "local_loopback",
        "base_url": "http://127.0.0.1:8080",
        "default_model": "local-model",
        "auth_mode": "none",
        "is_enabled": False,
        "is_default": False,
        "timeout_seconds": 25,
        "max_input_chars": 8000,
        "max_output_tokens": 512,
        "allow_confidential_tlp": False,
        "privacy_notice": (
            "Connects strictly to local loopback OpenAI-compatible runtime "
            "(e.g., llama.cpp, vLLM, LM Studio). No data leaves this host."
        ),
        "last_health_status": "disabled",
    },
    {
        "provider_key": "external_openai_compatible",
        "display_name": "External HTTPS OpenAI-Compatible API",
        "execution_mode": "external_api",
        "base_url": None,
        "default_model": "gpt-4o-mini",
        "auth_mode": "bearer_env",
        "is_enabled": False,
        "is_default": False,
        "timeout_seconds": 25,
        "max_input_chars": 8000,
        "max_output_tokens": 512,
        "allow_confidential_tlp": False,
        "privacy_notice": (
            "WARNING: Prompts and grounded context leave this host over HTTPS. "
            "Explicit per-request analyst consent is mandatory."
        ),
        "last_health_status": "disabled",
    },
)


def ensure_starter_providers(db: Session, org_id: UUID) -> list[AIProviderConfig]:
    """Idempotently ensure the org has all 4 starter AI provider configuration rows."""
    existing = list(
        db.execute(select(AIProviderConfig).where(AIProviderConfig.organization_id == org_id))
        .scalars()
        .all()
    )
    existing_keys = {row.provider_key for row in existing}
    created_any = False
    for spec in _STARTER_PROVIDERS:
        if spec["provider_key"] in existing_keys:
            continue
        row = AIProviderConfig(
            id=uuid4(),
            organization_id=org_id,
            provider_key=spec["provider_key"],
            display_name=spec["display_name"],
            execution_mode=spec["execution_mode"],
            base_url=spec["base_url"],
            default_model=spec["default_model"],
            auth_mode=spec["auth_mode"],
            secret_env_var_name=None,
            is_enabled=spec["is_enabled"],
            is_default=spec["is_default"],
            timeout_seconds=spec["timeout_seconds"],
            max_input_chars=spec["max_input_chars"],
            max_output_tokens=spec["max_output_tokens"],
            allow_confidential_tlp=spec["allow_confidential_tlp"],
            privacy_notice=spec["privacy_notice"],
            last_health_status=spec["last_health_status"],
        )
        db.add(row)
        existing.append(row)
        created_any = True
    if created_any:
        db.flush()
    order = {spec["provider_key"]: idx for idx, spec in enumerate(_STARTER_PROVIDERS)}
    return sorted(existing, key=lambda r: order.get(r.provider_key, 99))


def update_provider_config(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    provider_key: str,
    payload: AIProviderUpdateRequest,
) -> AIProviderConfig:
    rows = ensure_starter_providers(db, org_id)
    target = next((r for r in rows if r.provider_key == provider_key), None)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Unknown AI provider '{provider_key}'.")

    # Validate URL rule against execution_mode
    new_base_url = target.base_url if payload.base_url is None else payload.base_url.strip() or None
    if new_base_url is not None:
        try:
            if target.execution_mode == "offline_local":
                raise ValueError("offline_deterministic must not configure a base_url.")
            if target.execution_mode == "local_loopback":
                new_base_url = validate_loopback_base_url(new_base_url)
            else:
                new_base_url = validate_external_base_url(new_base_url)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None

    new_auth_mode = payload.auth_mode if payload.auth_mode is not None else target.auth_mode
    new_env_var = (
        target.secret_env_var_name
        if payload.secret_env_var_name is None
        else payload.secret_env_var_name
    )
    new_enabled = target.is_enabled if payload.is_enabled is None else payload.is_enabled

    if target.execution_mode == "external_api" and new_enabled:
        if not new_base_url:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="External AI provider requires an HTTPS base_url before enabling.",
            )
        if not is_secret_configured(new_auth_mode, new_env_var):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Cannot enable external_api provider while required secret env var is not set."
                ),
            )

    if payload.display_name is not None:
        target.display_name = payload.display_name
    if payload.base_url is not None:
        target.base_url = new_base_url
    if payload.default_model is not None:
        target.default_model = payload.default_model.strip() or None
    if payload.auth_mode is not None:
        target.auth_mode = new_auth_mode
    if payload.secret_env_var_name is not None:
        target.secret_env_var_name = new_env_var
    if payload.timeout_seconds is not None:
        target.timeout_seconds = payload.timeout_seconds
    if payload.max_input_chars is not None:
        target.max_input_chars = payload.max_input_chars
    if payload.max_output_tokens is not None:
        target.max_output_tokens = payload.max_output_tokens
    if payload.allow_confidential_tlp is not None:
        target.allow_confidential_tlp = payload.allow_confidential_tlp
    if payload.privacy_notice is not None:
        target.privacy_notice = payload.privacy_notice.strip() or None
    target.is_enabled = new_enabled
    if not new_enabled:
        target.last_health_status = "disabled"
        target.is_default = False
    elif target.last_health_status == "disabled":
        target.last_health_status = "unknown"

    if payload.is_default is True:
        if not target.is_enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot set a disabled provider as default.",
            )
        for other in rows:
            other.is_default = other.provider_key == target.provider_key
    elif payload.is_default is False:
        target.is_default = False

    target.updated_by_user_id = actor_user_id
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="ai.provider_config_updated",
        target_type="ai_provider_config",
        target_id=target.provider_key,
        details={
            "provider_key": target.provider_key,
            "is_enabled": target.is_enabled,
            "is_default": target.is_default,
            "auth_mode": target.auth_mode,
            "secret_env_var_name": target.secret_env_var_name,
            "timeout_seconds": target.timeout_seconds,
            "max_input_chars": target.max_input_chars,
            "max_output_tokens": target.max_output_tokens,
            "allow_confidential_tlp": target.allow_confidential_tlp,
        },
    )
    db.commit()
    return target


def check_provider_health(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    provider_key: str,
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, str, list[str], datetime]:
    rows = ensure_starter_providers(db, org_id)
    target = next((r for r in rows if r.provider_key == provider_key), None)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Unknown AI provider '{provider_key}'.")

    checked_at = datetime.now(UTC)
    if not target.is_enabled and target.provider_key != "offline_deterministic":
        health_status, message, models = (
            "disabled",
            f"Provider '{provider_key}' is currently disabled.",
            [],
        )
    else:
        adapter = ADAPTER_REGISTRY[target.provider_key]
        health_status, message, models = adapter.check_health(
            base_url=target.base_url,
            timeout_seconds=target.timeout_seconds,
            auth_mode=target.auth_mode,
            secret_env_var_name=target.secret_env_var_name,
            transport=transport,
        )

    target.last_health_status = health_status
    target.last_health_checked_at = checked_at
    target.last_error_summary = None if health_status == "healthy" else message[:240]
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="ai.health_checked",
        target_type="ai_provider_config",
        target_id=target.provider_key,
        details={"provider_key": target.provider_key, "health_status": health_status},
    )
    db.commit()
    return health_status, message, models, checked_at


def _select_provider(
    providers: list[AIProviderConfig],
    requested_key: str | None,
) -> AIProviderConfig:
    if requested_key:
        chosen = next((p for p in providers if p.provider_key == requested_key), None)
        if chosen is None:
            raise HTTPException(status_code=404, detail=f"Unknown AI provider '{requested_key}'.")
        if not chosen.is_enabled:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"AI provider '{requested_key}' is disabled. "
                    "Core THREATNEX workflows remain unaffected."
                ),
            )
        return chosen

    enabled = [p for p in providers if p.is_enabled]
    if not enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "AI is disabled — core THREATNEX workflows remain unaffected. "
                "Enable a provider in AI Research Assistant settings to generate drafts."
            ),
        )
    default_row = next((p for p in enabled if p.is_default), None)
    return default_row or enabled[0]


def run_ai_assistant_task(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: AIRunRequest,
    actor_user: Any | None = None,
    transport: httpx.BaseTransport | None = None,
) -> AIAssistantRun:
    providers = ensure_starter_providers(db, org_id)
    provider = _select_provider(providers, payload.provider_key)

    grounded_text, citations, derived_tlp, entity_uuid = build_evidence_bundle(
        db,
        org_id=org_id,
        user=actor_user,
        source_entity_type=payload.source_entity_type,
        source_entity_id=payload.source_entity_id,
    )
    raw_tlp: str | None = payload.input_classification or derived_tlp
    effective_tlp = raw_tlp or "tlp_amber"
    consent_given = bool(payload.confirm_external_data or payload.external_consent)
    combined_raw = "\n\n".join(p for p in (grounded_text.strip(), payload.input_text.strip()) if p)
    if not combined_raw:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Provide input_text or attach a grounded source entity.",
        )

    is_external = provider.execution_mode == "external_api"
    redaction = redact_sensitive_text(
        combined_raw,
        redact_internal_ips=is_external,
        redact_emails=is_external,
    )
    redaction_summary = redaction.to_summary_dict()
    safe_text = redaction.redacted_text if is_external else redaction.redacted_text

    input_sha256 = hashlib.sha256(combined_raw.encode("utf-8")).hexdigest()
    input_preview = redaction.redacted_text[:500]
    input_char_count = len(safe_text)
    truncated = input_char_count > provider.max_input_chars
    bounded_text = safe_text[: provider.max_input_chars]

    def _record_blocked(
        *,
        action: str,
        http_status: int,
        code: str,
        message: str,
        extra_details: dict[str, object] | None = None,
    ) -> None:
        blocked_run = AIAssistantRun(
            id=uuid4(),
            organization_id=org_id,
            requested_by_user_id=actor_user_id,
            task_type=payload.task_type,
            provider_key=provider.provider_key,
            execution_mode=provider.execution_mode,
            model_used=provider.default_model,
            source_entity_type=payload.source_entity_type,
            source_entity_id=entity_uuid,
            source_citations=citations,
            input_classification=effective_tlp,
            input_sha256=input_sha256,
            input_preview=input_preview,
            input_char_count=input_char_count,
            external_data_confirmed=False,
            status="privacy_blocked",
            structured_output={"redaction_summary": redaction_summary},
            epistemic_label="hypothesis",
            is_ai_generated=True,
            review_status="draft_unreviewed",
            prompt_version=PROMPT_VERSION,
            latency_ms=0,
            error_message=message[:240],
        )
        db.add(blocked_run)
        db.flush()
        audit_details: dict[str, object] = {
            "provider_key": provider.provider_key,
            "input_classification": raw_tlp or "missing",
            "redaction_count": redaction.total_redactions,
            "policy_code": code,
        }
        if extra_details:
            audit_details.update(extra_details)
        record_audit_event(
            db,
            organization_id=org_id,
            actor_user_id=actor_user_id,
            action=action,
            target_type="ai_assistant_run",
            target_id=str(blocked_run.id),
            details=audit_details,
        )
        db.commit()
        detail_payload: dict[str, object] = {
            "code": code,
            "message": message,
            "provider_key": provider.provider_key,
            "input_classification": raw_tlp or "missing",
        }
        if extra_details:
            detail_payload.update(extra_details)
        raise HTTPException(status_code=http_status, detail=detail_payload)

    # Strict External AI Privacy, TLP, Local-Only & Consent Enforcement (v1.2.2)
    if is_external:
        policy = get_or_create_privacy_policy(db, org_id)
        if is_env_local_only_enabled() or policy.local_only_mode:
            _record_blocked(
                action="ai.local_only_blocked",
                http_status=status.HTTP_403_FORBIDDEN,
                code="LOCAL_ONLY_MODE_ACTIVE",
                message="Local-Only Mode Active — external AI egress is disabled.",
            )
        if raw_tlp is None or raw_tlp not in _EXPORTABLE_TLP_VALUES:
            _record_blocked(
                action="ai.external_tlp_blocked",
                http_status=status.HTTP_403_FORBIDDEN,
                code="TLP_REQUIRED_FOR_EXTERNAL",
                message=(
                    "TLP classification is missing or unknown. Fail-closed policy blocks "
                    "external AI processing — select an explicit TLP or use a local provider."
                ),
            )
        if raw_tlp == "tlp_red":
            _record_blocked(
                action="ai.external_tlp_blocked",
                http_status=status.HTTP_403_FORBIDDEN,
                code="TLP_RED_EXTERNAL_BLOCKED",
                message=(
                    "TLP:RED data is unconditionally blocked from all external AI providers, "
                    "even when consent is checked. Use local or offline deterministic mode."
                ),
            )
        if raw_tlp == "tlp_amber_strict" and not provider.allow_confidential_tlp:
            _record_blocked(
                action="ai.external_tlp_blocked",
                http_status=status.HTTP_403_FORBIDDEN,
                code="CONFIDENTIAL_TLP_BLOCKED",
                message=(
                    f"Provider '{provider.provider_key}' does not allow {raw_tlp} inputs."
                ),
            )
        if raw_tlp == "tlp_amber" and not policy.allow_amber_external:
            _record_blocked(
                action="ai.external_tlp_blocked",
                http_status=status.HTTP_403_FORBIDDEN,
                code="TLP_AMBER_POLICY_BLOCKED",
                message=(
                    "TLP:AMBER is blocked from external AI providers by default. "
                    "An admin must allow TLP:AMBER egress in AI privacy policy AND "
                    "explicit per-request consent is required."
                ),
            )
        if not consent_given:
            dest_host = urlparse(provider.base_url or "").hostname or "unconfigured"
            _record_blocked(
                action="ai.external_consent_blocked",
                http_status=status.HTTP_409_CONFLICT,
                code="EXTERNAL_AI_CONSENT_REQUIRED",
                message=(
                    f"Data classified as {effective_tlp} would leave this host to {dest_host}. "
                    "Explicit analyst consent is required."
                ),
                extra_details={"destination_host": dest_host},
            )

    # Confidential TLP Gate for non-offline local loopback providers
    if (
        not is_external
        and effective_tlp in ("tlp_amber_strict", "tlp_red")
        and not provider.allow_confidential_tlp
        and provider.execution_mode != "offline_local"
    ):
        _record_blocked(
            action="ai.confidential_tlp_blocked",
            http_status=status.HTTP_409_CONFLICT,
            code="CONFIDENTIAL_TLP_BLOCKED",
            message=(
                f"Provider '{provider.provider_key}' does not allow {effective_tlp} inputs."
            ),
        )

    mitre_labels = load_mitre_labels(db, org_id)
    adapter = ADAPTER_REGISTRY[provider.provider_key]
    t0 = time.monotonic()
    run_status = "completed"
    model_used = provider.default_model
    output_text: str | None = None
    structured_output: dict[str, object] = {}
    error_message: str | None = None
    fallback_reason: str | None = None
    token_usage_json: dict[str, object] | None = None

    try:
        res = adapter.run_task(
            task_type=payload.task_type,
            text=bounded_text,
            citations=citations,
            mitre_catalog_labels=mitre_labels,
            base_url=provider.base_url,
            model=provider.default_model,
            timeout_seconds=provider.timeout_seconds,
            max_output_tokens=provider.max_output_tokens,
            auth_mode=provider.auth_mode,
            secret_env_var_name=provider.secret_env_var_name,
            input_truncated=truncated,
            transport=transport,
        )
        output_text = res.output_text
        model_used = res.model_used
        structured_output = {
            **res.structured_output,
            "redaction_summary": redaction_summary,
        }
        raw_usage = res.structured_output.get("token_usage")
        if isinstance(raw_usage, dict):
            token_usage_json = raw_usage
        duration_ms = res.duration_ms
    except AIProviderError as exc:
        err_text = str(exc)[:240]
        if (
            exc.status_kind == "unavailable"
            and payload.fallback_to_offline
            and provider.provider_key != "offline_deterministic"
        ):
            offline = ADAPTER_REGISTRY["offline_deterministic"]
            fb = offline.run_task(
                task_type=payload.task_type,
                text=bounded_text,
                citations=citations,
                mitre_catalog_labels=mitre_labels,
                base_url=None,
                model=None,
                timeout_seconds=10,
                max_output_tokens=512,
                auth_mode="none",
                secret_env_var_name=None,
                input_truncated=truncated,
            )
            run_status = "fallback_offline"
            model_used = fb.model_used
            output_text = (
                f"[Fallback Notice: '{provider.provider_key}' unavailable ({err_text}); "
                "offline deterministic engine ran instead — no LLM invoked.]\n\n"
                f"{fb.output_text}"
            )
            structured_output = {
                **fb.structured_output,
                "fallback_from_provider": provider.provider_key,
                "fallback_reason": err_text,
            }
            fallback_reason = err_text
            error_message = err_text
            duration_ms = int((time.monotonic() - t0) * 1000)
        else:
            run_status = "unavailable" if exc.status_kind == "unavailable" else "error"
            error_message = err_text
            duration_ms = int((time.monotonic() - t0) * 1000)
        provider.last_health_status = (
            "misconfigured" if exc.status_kind == "misconfigured" else "unavailable"
        )
        provider.last_error_summary = err_text
        provider.last_health_checked_at = datetime.now(UTC)

    if run_status in ("completed", "fallback_offline"):
        evidence_grounded = build_evidence_grounded_output(
            output_text=output_text,
            citations=citations,
            extracted_iocs_defanged=(
                structured_output.get("extracted_iocs_defanged")  # type: ignore[arg-type]
                if isinstance(structured_output.get("extracted_iocs_defanged"), dict)
                else {}
            ),
            cve_ids=(
                structured_output.get("cve_ids")  # type: ignore[arg-type]
                if isinstance(structured_output.get("cve_ids"), list)
                else []
            ),
            draft_attack_candidates=(
                structured_output.get("draft_attack_candidates")  # type: ignore[arg-type]
                if isinstance(structured_output.get("draft_attack_candidates"), list)
                else []
            ),
            source_entity_type=payload.source_entity_type,
            raw_input_text=bounded_text,
        )
        cti_assessment = build_cti_assessment(
            text=bounded_text,
            evidence_grounded=evidence_grounded,
            citations=citations,
            source_entity_type=payload.source_entity_type,
        )
        copilot_output = build_copilot_output(
            mode=payload.copilot_mode,
            cti_assessment=cti_assessment,
            evidence_grounded=evidence_grounded,
            citations=citations,
            extracted_iocs_defanged=(
                structured_output.get("extracted_iocs_defanged")  # type: ignore[arg-type]
                if isinstance(structured_output.get("extracted_iocs_defanged"), dict)
                else {}
            ),
            draft_attack_candidates=(
                structured_output.get("draft_attack_candidates")  # type: ignore[arg-type]
                if isinstance(structured_output.get("draft_attack_candidates"), list)
                else []
            ),
        )
        hunting_output = build_hunting_hypotheses(
            text=bounded_text,
            evidence_grounded=evidence_grounded,
            cti_assessment=cti_assessment,
            citations=citations,
            extracted_iocs_defanged=(
                structured_output.get("extracted_iocs_defanged")  # type: ignore[arg-type]
                if isinstance(structured_output.get("extracted_iocs_defanged"), dict)
                else {}
            ),
            draft_attack_candidates=(
                structured_output.get("draft_attack_candidates")  # type: ignore[arg-type]
                if isinstance(structured_output.get("draft_attack_candidates"), list)
                else []
            ),
        )
        structured_output = {
            **structured_output,
            "redaction_summary": redaction_summary,
            "evidence_grounded": evidence_grounded,
            "cti_assessment": cti_assessment,
            "copilot_output": copilot_output,
            "hunting_output": hunting_output,
        }
        unsupported_count = len(
            evidence_grounded.get("unsupported_claims", [])  # type: ignore[arg-type]
        )
        india_rel = cti_assessment.get("india_relevance", {})
        conf_obj = cti_assessment.get("confidence", {})
        audit_geo_tier = str(india_rel.get("geo_tier")) if isinstance(india_rel, dict) else None
        audit_rel_status = (
            str(india_rel.get("relevance_status")) if isinstance(india_rel, dict) else None
        )
        audit_conf_level = str(conf_obj.get("level")) if isinstance(conf_obj, dict) else None
    else:
        unsupported_count = 0
        audit_geo_tier = None
        audit_rel_status = None
        audit_conf_level = None

    run = AIAssistantRun(
        id=uuid4(),
        organization_id=org_id,
        requested_by_user_id=actor_user_id,
        task_type=payload.task_type,
        provider_key=provider.provider_key,
        execution_mode=provider.execution_mode,
        model_used=model_used,
        source_entity_type=payload.source_entity_type,
        source_entity_id=entity_uuid,
        source_citations=citations,
        input_classification=effective_tlp,
        input_sha256=input_sha256,
        input_preview=input_preview,
        input_char_count=input_char_count,
        external_data_confirmed=consent_given,
        status=run_status,
        output_text=output_text,
        structured_output=structured_output,
        epistemic_label="hypothesis",
        is_ai_generated=True,
        review_status="draft_unreviewed",
        duration_ms=duration_ms,
        prompt_version=PROMPT_VERSION,
        latency_ms=duration_ms,
        token_usage_json=token_usage_json,
        fallback_reason=fallback_reason,
        error_message=error_message,
    )
    db.add(run)
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="ai.run_completed",
        target_type="ai_assistant_run",
        target_id=str(run.id),
        details={
            "task_type": run.task_type,
            "provider_key": run.provider_key,
            "execution_mode": run.execution_mode,
            "status": run.status,
            "input_classification": run.input_classification,
            "external_data_confirmed": run.external_data_confirmed,
            "duration_ms": run.duration_ms,
            "prompt_version": run.prompt_version,
            "latency_ms": run.latency_ms,
            "fallback_reason": run.fallback_reason,
            "redaction_count": redaction.total_redactions,
            "redaction_categories": dict(redaction.counts_by_category),
            "grounded_source_count": len(citations),
            "unsupported_claim_count": unsupported_count,
            "geo_tier": audit_geo_tier,
            "relevance_status": audit_rel_status,
            "confidence_level": audit_conf_level,
        },
    )
    db.commit()
    return run


def review_ai_run(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    run_id: UUID,
    payload: AIRunReviewRequest,
) -> AIAssistantRun:
    run = db.execute(
        select(AIAssistantRun)
        .where(AIAssistantRun.id == run_id)
        .where(AIAssistantRun.organization_id == org_id)
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="AI assistant run not found.")

    run.review_status = payload.review_status
    run.review_notes = payload.review_notes.strip() if payload.review_notes else None
    run.reviewed_by_user_id = actor_user_id
    run.reviewed_at = datetime.now(UTC)
    if payload.review_status == "accepted_as_assessment":
        run.epistemic_label = "analyst_assessment"
    else:
        run.epistemic_label = "hypothesis"

    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="ai.run_reviewed",
        target_type="ai_assistant_run",
        target_id=str(run.id),
        details={
            "review_status": run.review_status,
            "epistemic_label": run.epistemic_label,
        },
    )
    db.commit()
    return run


def send_run_to_draft_report(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    run_id: UUID,
    payload: SendToReportRequest,
) -> tuple[UUID, str, str]:
    run = db.execute(
        select(AIAssistantRun)
        .where(AIAssistantRun.id == run_id)
        .where(AIAssistantRun.organization_id == org_id)
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="AI assistant run not found.")
    if not run.output_text:
        raise HTTPException(status_code=409, detail="AI run has no output text to attach.")

    report = db.execute(
        select(ThreatReport)
        .where(ThreatReport.id == payload.report_id)
        .where(ThreatReport.organization_id == org_id)
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Target report not found.")
    if report.workflow_status != "draft":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Cannot append AI draft to a '{report.workflow_status}' report. "
                "Only 'draft' reports may receive AI draft sections."
            ),
        )

    prefix = (
        "AI-Draft (Reviewed)"
        if run.review_status == "accepted_as_assessment"
        else "AI-Generated Hypothesis"
    )
    heading = (
        payload.section_heading.strip()
        if payload.section_heading and payload.section_heading.strip()
        else f"{prefix}: {run.task_type.replace('_', ' ').title()}"
    )[:180]
    cite_lines = [
        f"- [S{idx + 1}] {c.get('label') or c.get('source_name')}"
        + (f" ({c.get('reference_url')})" if c.get("reference_url") else "")
        for idx, c in enumerate(run.source_citations or [])
    ]
    body_parts = [run.output_text.strip()]
    if cite_lines:
        body_parts.append("Citations:\n" + "\n".join(cite_lines))
    body = "\n\n".join(body_parts)[:20000]

    sections = list(report.sections or [])
    section_id = f"ai-{str(run.id)[:8]}-{len(sections) + 1}"
    sections.append(
        {
            "id": section_id,
            "key": f"ai_draft_{run.task_type}",
            "heading": heading,
            "body": body,
            "epistemic_label": run.epistemic_label,
            "enabled": True,
            "order": len(sections),
        }
    )
    report.sections = sections
    db.flush()
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="ai.sent_to_report",
        target_type="threat_report",
        target_id=str(report.id),
        details={"run_id": str(run.id), "section_id": section_id, "heading": heading},
    )
    db.commit()
    return report.id, section_id, heading
