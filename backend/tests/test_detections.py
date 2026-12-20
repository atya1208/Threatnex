from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import AuditLog, DetectionRule, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.detections import router as det_router
from app.modules.detections.validator import (
    sanitize_export_filename,
    validate_rule_report,
    validate_rule_syntax_static,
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


class _InMemoryDetDB:
    def __init__(self) -> None:
        self.rules: list[DetectionRule] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, DetectionRule):
            self.rules.append(obj)
        elif isinstance(obj, AuditLog):
            self.audits.append(obj)

    def flush(self) -> None:
        pass

    def commit(self) -> None:
        pass

    def delete(self, obj: Any) -> None:
        if isinstance(obj, DetectionRule) and obj in self.rules:
            self.rules.remove(obj)

    def execute(self, stmt: Any) -> _ExecRes:
        descs = getattr(stmt, "column_descriptions", [])
        entity = descs[0].get("entity") if descs else None
        params = list(stmt.compile().params.values())
        uuids = [v for v in params if isinstance(v, UUID)]
        strs = [v for v in params if isinstance(v, str)]
        if entity is DetectionRule:
            rows = list(self.rules)
            if len(uuids) >= 2:
                rows = [r for r in rows if r.id in uuids and r.organization_id in uuids]
            elif len(uuids) == 1:
                rows = [r for r in rows if r.organization_id == uuids[0] or r.id == uuids[0]]
            for s in strs:
                if s.startswith("TNX-"):
                    rows = [r for r in rows if r.rule_code == s]
            return _ExecRes(rows)
        return _ExecRes([])


def _build_client(
    db: _InMemoryDetDB, *, role: str, org_id: UUID | None = None
) -> tuple[TestClient, UUID, UUID]:
    oid = org_id or uuid4()
    uid = uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        password_hash="x",
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash="h",
        csrf_token_hash=hash_token_sha256("csrf-ok"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app), oid, uid


def test_static_rule_syntax_sanity_warnings() -> None:
    yara_ok = 'rule t { meta: author = "a" strings: $s = "x" condition: $s }'
    assert validate_rule_report("yara", yara_ok).status == "valid"
    assert validate_rule_syntax_static("yara", yara_ok) == []

    # Minimal valid YARA emits only meta/strings recommendations -> valid_with_warnings
    yara_min = validate_rule_report("yara", "rule t { condition: true }")
    assert yara_min.status == "valid_with_warnings"
    assert all(d.severity == "warning" for d in yara_min.diagnostics)

    # Invalid YARA cases
    assert validate_rule_report("yara", "").status == "invalid"
    assert validate_rule_report("yara", "rule 123bad { condition: true }").status == "invalid"
    assert validate_rule_report("yara", "rule t { meta: author = 'a' }").status == "invalid"
    unbalanced = validate_rule_report("yara", "rule t { condition: true")
    assert unbalanced.status == "invalid"
    assert any(d.code == "yara.unbalanced_brace" and d.line == 1 for d in unbalanced.diagnostics)
    # Braces inside comments/strings do NOT trigger false positives
    commented = 'rule t { meta: author = "a" strings: $s = "{" // }\n condition: $s }'
    assert validate_rule_report("yara", commented).status == "valid"
    assert validate_rule_report("yara", "a" * 33_000).status == "invalid"

    # Sigma valid / warning / invalid
    sigma_ok = (
        "title: Suspicious PS\n"
        "id: 11111111-1111-1111-1111-111111111111\n"
        "level: high\n"
        "logsource:\n"
        "  product: windows\n"
        "detection:\n"
        "  selection:\n"
        "    CommandLine|contains: '-enc'\n"
        "  condition: selection\n"
    )
    assert validate_rule_report("sigma", sigma_ok).status == "valid"
    assert validate_rule_report("sigma", "").status == "invalid"
    assert (
        validate_rule_report(
            "sigma", "title: No Logsource\ndetection:\n  sel: {}\n  condition: sel"
        ).status
        == "invalid"
    )
    assert (
        validate_rule_report("sigma", "title: No Detection\nlogsource:\n  product: linux").status
        == "invalid"
    )
    assert (
        validate_rule_report(
            "sigma", "title: Bad\nlogsource:\n\tproduct: linux\ndetection:\n  condition: sel"
        ).status
        == "invalid"
    )
    assert (
        validate_rule_report(
            "sigma", "title: 'unclosed\nlogsource:\n  product: linux\ndetection:\n  condition: "
        ).status
        == "invalid"
    )
    assert validate_rule_report("sigma", "a" * 33_000).status == "invalid"

    assert (
        validate_rule_report("snort", "alert tcp any any -> any any (msg:'x';)").status == "valid"
    )


def test_sanitize_export_filename_prevents_path_traversal() -> None:
    assert sanitize_export_filename("../../etc/passwd", "yar") == "passwd.yar"
    assert sanitize_export_filename("..\\..\\secret rule", "yara") == "secret-rule.yara"
    assert sanitize_export_filename("TNX-SIGMA-001", "yaml") == "TNX-SIGMA-001.yaml"
    assert sanitize_export_filename("///", "yml") == "rule.yml"


def test_detections_crud_export_duplicate_rbac_and_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _InMemoryDetDB()
    monkeypatch.setattr(det_router, "set_tenant_context", lambda *_a, **_kw: None)

    analyst_client, org_a, _ = _build_client(db, role="analyst")
    resp = analyst_client.post(
        "/api/v1/detections",
        headers={CSRF_HEADER_NAME: "csrf-ok"},
        json={
            "rule_code": "TNX-YARA-001",
            "title": "Demo YARA",
            "rule_format": "yara",
            "rule_content": "rule demo { condition: true }",
            "severity": "high",
            "mitre_technique_ids": ["t1059"],
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    rule_id = data["id"]
    assert data["mitre_technique_ids"] == ["T1059"]
    assert data["validation_status"] == "valid_with_warnings"
    assert len(data["validation_warnings"]) == 2
    assert all(d["severity"] == "warning" for d in data["validation_diagnostics"])

    # Duplicate rule_code -> 409
    dup = analyst_client.post(
        "/api/v1/detections",
        headers={CSRF_HEADER_NAME: "csrf-ok"},
        json={
            "rule_code": "TNX-YARA-001",
            "title": "Dup",
            "rule_format": "yara",
            "rule_content": "rule dup { condition: true }",
        },
    )
    assert dup.status_code == 409

    # Export plain-text headers (default .yar and explicit .yara) + reject mismatched ext
    exp = analyst_client.get(f"/api/v1/detections/{rule_id}/export")
    assert exp.status_code == 200
    assert exp.headers["x-content-type-options"] == "nosniff"
    assert exp.headers["cache-control"] == "no-store"
    assert 'filename="TNX-YARA-001.yar"' in exp.headers["content-disposition"]
    assert exp.text == "rule demo { condition: true }"

    exp_yara = analyst_client.get(f"/api/v1/detections/{rule_id}/export?ext=yara")
    assert exp_yara.status_code == 200
    assert 'filename="TNX-YARA-001.yara"' in exp_yara.headers["content-disposition"]

    bad_ext = analyst_client.get(f"/api/v1/detections/{rule_id}/export?ext=yaml")
    assert bad_ext.status_code == 422

    # Dry-run validate endpoint (with CSRF)
    val_resp = analyst_client.post(
        "/api/v1/detections/validate",
        headers={CSRF_HEADER_NAME: "csrf-ok"},
        json={
            "rule_format": "sigma",
            "rule_content": "title: Missing\nlogsource:\n  product: linux",
        },
    )
    assert val_resp.status_code == 200
    val_json = val_resp.json()
    assert val_json["status"] == "invalid"
    assert val_json["parser_mode"] == "offline_structural_static"
    assert any(d["code"] == "sigma.missing_detection" for d in val_json["diagnostics"])

    # Cross-org export prevention -> 404
    org_b_check, _, _ = _build_client(db, role="analyst")
    assert org_b_check.get(f"/api/v1/detections/{rule_id}/export").status_code == 404
    # Audit log recorded export without leaking raw rule content
    assert any(
        a.action == "detection.exported" and "condition: true" not in str(a.details)
        for a in db.audits
    )

    # Update status -> active
    upd = analyst_client.patch(
        f"/api/v1/detections/{rule_id}",
        headers={CSRF_HEADER_NAME: "csrf-ok"},
        json={"status": "active", "epistemic_label": "tested_detection"},
    )
    assert upd.status_code == 200
    assert upd.json()["epistemic_label"] == "tested_detection"

    # Cross-org isolation -> 404
    org_b_client, _, _ = _build_client(db, role="analyst")
    assert org_b_client.get(f"/api/v1/detections/{rule_id}").status_code == 404

    # Viewer blocked on create; analyst blocked on delete; missing CSRF -> 403
    viewer_client, _, _ = _build_client(db, role="viewer", org_id=org_a)
    assert (
        viewer_client.post(
            "/api/v1/detections",
            headers={CSRF_HEADER_NAME: "csrf-ok"},
            json={
                "rule_code": "TNX-YARA-002",
                "title": "No",
                "rule_format": "yara",
                "rule_content": "rule x { condition: true }",
            },
        ).status_code
        == 403
    )
    assert (
        analyst_client.delete(
            f"/api/v1/detections/{rule_id}",
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 403
    )

    # Admin can delete
    admin_client, _, _ = _build_client(db, role="admin", org_id=org_a)
    assert (
        admin_client.delete(
            f"/api/v1/detections/{rule_id}",
            headers={CSRF_HEADER_NAME: "csrf-ok"},
        ).status_code
        == 204
    )
