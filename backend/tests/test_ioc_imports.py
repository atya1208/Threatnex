from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IOC, IOCImportItem, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.ioc_imports.parser import (
    MAX_BATCH_ROWS,
    BatchParseError,
    infer_ioc_type,
    parse_bulk_payload,
)
from app.modules.ioc_imports.schemas import BulkImportRequest
from app.modules.ioc_imports.service import (
    execute_bulk_import,
    render_batch_items_csv,
)
from app.modules.security.crypto import hash_token_sha256

ioc_imports_router = importlib.import_module("app.modules.ioc_imports.router")
ioc_imports_service = importlib.import_module("app.modules.ioc_imports.service")


def _build_client(role: str) -> tuple[TestClient, User, UserSession]:
    org_id = uuid4()
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        role=role,
        is_active=True,
        created_at=datetime.now(UTC),
    )
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("valid-csrf"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    fake_db = MagicMock()
    manager = MagicMock(spec=DatabaseManager)
    manager.is_configured = True
    manager.create_session.return_value = fake_db
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def test_infer_ioc_type_handles_all_8_types_including_defanged() -> None:
    assert infer_ioc_type("hxxps[:]//evil[.]example[.]org/x") == "url"
    assert infer_ioc_type("actor[@]evil[.]example[.]org") == "email"
    assert infer_ioc_type("198[.]51[.]100[.]12") == "ipv4"
    assert infer_ioc_type("2001:db8::1") == "ipv6"
    assert infer_ioc_type("a" * 64) == "sha256"
    assert infer_ioc_type("b" * 40) == "sha1"
    assert infer_ioc_type("c" * 32) == "md5"
    assert infer_ioc_type("bad[.]example[.]net") == "domain"


def test_parse_bulk_txt_csv_and_500_row_boundary() -> None:
    txt = "# comment\n\n198[.]51[.]100[.]1\ndomain,evil[.]example[.]org\n"
    txt_rows = parse_bulk_payload("txt", txt)
    assert len(txt_rows) == 2
    assert txt_rows[0].raw_value == "198[.]51[.]100[.]1"
    assert txt_rows[1].explicit_ioc_type == "domain"

    csv_body = (
        "value,ioc_type,severity,confidence,tags\n"
        "198[.]51[.]100[.]2,ipv4,high,85,c2;botnet\n"
        "dropper.exe,domain,low,20,bad\n"
    )
    csv_rows = parse_bulk_payload("csv", csv_body)
    assert len(csv_rows) == 2
    assert csv_rows[0].confidence == 85
    assert csv_rows[0].tags == ("c2", "botnet")

    # 500 rows passes
    exact_500 = "\n".join(f"198.51.100.{i % 250}" for i in range(MAX_BATCH_ROWS))
    assert len(parse_bulk_payload("txt", exact_500)) == MAX_BATCH_ROWS

    # 501 rows fails cleanly
    over_501 = "\n".join(f"198.51.100.{i % 250}" for i in range(MAX_BATCH_ROWS + 1))
    with pytest.raises(BatchParseError, match="500"):
        parse_bulk_payload("txt", over_501)


def test_execute_bulk_import_skip_vs_merge_and_invalid_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        ioc_imports_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )
    org_id = uuid4()
    actor_id = uuid4()
    orig_seen = datetime.now(UTC) - timedelta(days=3)

    existing = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="198.51.100.5",
        normalized_value="198.51.100.5",
        defanged_value="198[.]51[.]100[.]5",
        source_name="Existing SOC",
        status="active",
        severity="high",
        confidence=80,
        classification="tlp_amber",
        epistemic_label="observed_fact",
        tags=["old"],
        first_seen_at=orig_seen,
        last_seen_at=orig_seen,
        sighting_count=1,
    )

    # Skip mode: existing + intra-batch dup + invalid pseudo-domain + 1 valid new URL
    payload = BulkImportRequest(
        input_format="txt",
        content=(
            "198[.]51[.]100[.]5\n"
            "hxxps://new[.]example[.]org/a\n"
            "hxxps://new[.]example[.]org/a\n"
            "dropper.exe\n"
        ),
        source_name="Bulk Test",
        on_duplicate="skip",
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = [existing]

    batch, items = execute_bulk_import(
        fake_db,
        payload=payload,
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert batch.status == "completed_with_errors"
    assert batch.total_rows == 4
    assert batch.created_count == 1
    assert batch.duplicate_count == 2
    assert batch.invalid_count == 1
    assert batch.merged_count == 0
    assert batch.pending_count == 0
    assert len(items) == 4
    assert existing.sighting_count == 1
    assert audit_calls[-1]["action"] == "ioc_import.batch_completed"

    # Merge mode increments sighting_count & preserves original source_name & first_seen_at
    payload_merge = BulkImportRequest(
        input_format="txt",
        content="198[.]51[.]100[.]5\n",
        source_name="Ignored Override",
        on_duplicate="merge_sighting",
        default_tags=["bulk"],
    )
    fake_db2 = MagicMock()
    fake_db2.execute.return_value.scalars.return_value.all.return_value = [existing]
    batch2, _ = execute_bulk_import(
        fake_db2,
        payload=payload_merge,
        actor_org_id=org_id,
        actor_user_id=actor_id,
    )
    assert batch2.status == "completed"
    assert batch2.merged_count == 1
    assert existing.sighting_count == 2
    assert existing.source_name == "Existing SOC"
    assert existing.first_seen_at == orig_seen
    assert "bulk" in existing.tags


def test_batch_csv_export_defangs_and_neutralizes_formulas() -> None:
    item = IOCImportItem(
        id=uuid4(),
        organization_id=uuid4(),
        batch_id=uuid4(),
        row_number=1,
        raw_value="=BAD_FORMULA()",
        detected_ioc_type=None,
        normalized_value=None,
        defanged_value=None,
        item_status="invalid",
        error_message="+injected",
        ioc_id=None,
    )
    out = render_batch_items_csv([item])
    assert "'=BAD_FORMULA()" in out
    assert "'+injected" in out


def test_ioc_import_endpoints_rbac_csrf_and_ssrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ioc_imports_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, viewer, viewer_sess = _build_client("viewer")
    viewer_client.app.dependency_overrides[require_csrf] = lambda: (viewer_sess, viewer)  # type: ignore[attr-defined]
    assert (
        viewer_client.post(
            "/api/v1/ioc-imports/batches",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={
                "input_format": "txt",
                "content": "198.51.100.1",
                "source_name": "SOC",
            },
        ).status_code
        == 403
    )

    analyst_client, analyst, analyst_sess = _build_client("analyst")
    assert (
        analyst_client.post(
            "/api/v1/ioc-imports/preview",
            json={
                "input_format": "txt",
                "content": "198.51.100.1",
                "source_name": "SOC",
            },
        ).status_code
        == 403
    )

    analyst_client.app.dependency_overrides[require_csrf] = lambda: (analyst_sess, analyst)  # type: ignore[attr-defined]
    # SSRF source_reference_url rejected
    assert (
        analyst_client.post(
            "/api/v1/ioc-imports/preview",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={
                "input_format": "txt",
                "content": "198.51.100.1",
                "source_name": "SOC",
                "source_reference_url": "http://169.254.169.254/latest/meta-data/",
            },
        ).status_code
        == 422
    )
