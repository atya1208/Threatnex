from __future__ import annotations

from app.modules.notifications.schemas import NotificationRuleResponse
from app.modules.reports.templates import (
    REPORT_TEMPLATES,
    build_default_sections,
    get_template,
)
from app.modules.stix_taxii.schemas import TaxiiConnectionResponse

_PHASE5_TEMPLATE_KEYS = (
    "daily_threat_brief",
    "incident_support_report",
    "india_advisory_digest",
    "vulnerability_impact_report",
)


def test_phase5_report_templates_registered_and_structured() -> None:
    assert len(REPORT_TEMPLATES) == 21
    for key in _PHASE5_TEMPLATE_KEYS:
        tpl = get_template(key)
        assert tpl is not None, f"Missing template: {key}"
        sections = build_default_sections(tpl)
        assert len(sections) >= 4
        for sec in sections:
            assert sec["id"]
            assert sec["key"]
            assert sec["heading"]
            assert sec["body"]


def test_stix_and_webhook_schemas_expose_no_raw_secrets() -> None:
    stix_fields = set(TaxiiConnectionResponse.model_fields.keys())
    assert "secret_configured" in stix_fields
    assert "secret_env_var_name" in stix_fields
    assert "secret" not in stix_fields
    assert "api_key" not in stix_fields
    assert "token" not in stix_fields

    notif_fields = set(NotificationRuleResponse.model_fields.keys())
    assert "secret_configured" in notif_fields
    assert "secret_env_var_name" in notif_fields
    assert "secret" not in notif_fields
    assert "api_key" not in notif_fields
    assert "hmac_secret" not in notif_fields
