from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import StixExchangeRun, TaxiiConnection, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.enrichment.adapter_base import is_secret_configured
from app.modules.stix_taxii.schemas import (
    StixExchangeRunResponse,
    StixExportRequest,
    StixImportRequest,
    StixImportSummaryResponse,
    TaxiiConnectionCreateRequest,
    TaxiiConnectionResponse,
    TaxiiConnectionUpdateRequest,
)
from app.modules.stix_taxii.service import (
    create_taxii_connection,
    export_stix_bundle,
    import_stix_bundle,
    poll_connection_and_import,
    update_taxii_connection,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/stix-taxii", tags=["STIX 2.1 & TAXII 2.1"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _conn_to_resp(row: TaxiiConnection) -> TaxiiConnectionResponse:
    return TaxiiConnectionResponse(
        id=row.id,
        name=row.name,
        api_root_url=row.api_root_url,
        collection_id=row.collection_id,
        auth_mode=row.auth_mode,  # type: ignore[arg-type]
        secret_env_var_name=row.secret_env_var_name,
        secret_configured=is_secret_configured(row.auth_mode, row.secret_env_var_name),
        is_enabled=row.is_enabled,
        poll_interval_minutes=row.poll_interval_minutes,
        last_added_after=row.last_added_after,
        last_status=row.last_status,
        last_polled_at=row.last_polled_at,
        last_error_summary=row.last_error_summary,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _run_to_resp(row: StixExchangeRun) -> StixExchangeRunResponse:
    return StixExchangeRunResponse(
        id=row.id,
        direction=row.direction,
        connection_id=row.connection_id,
        status=row.status,
        objects_total=row.objects_total,
        objects_imported=row.objects_imported,
        objects_skipped=row.objects_skipped,
        objects_exported=row.objects_exported,
        bundle_id=row.bundle_id,
        error_summary=row.error_summary,
        created_at=row.created_at,
    )


@router.post("/export")
def post_stix_export(
    payload: StixExportRequest,
    response: Response,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    bundle, _run, excluded_tlp, excluded_visibility = export_stix_bundle(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        payload=payload,
        user=user,
    )
    response.headers["X-Threatnex-Excluded-TLP"] = str(excluded_tlp)
    response.headers["X-Threatnex-Excluded-Visibility"] = str(excluded_visibility)
    return bundle


@router.post("/import", response_model=StixImportSummaryResponse)
def post_stix_import(
    payload: StixImportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> StixImportSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run, imp_by, skip_by = import_stix_bundle(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        bundle=payload.bundle,
        source_name=payload.source_name,
    )
    return StixImportSummaryResponse(
        run_id=run.id,
        bundle_id=run.bundle_id,
        status=run.status,
        objects_total=run.objects_total,
        objects_imported=run.objects_imported,
        objects_skipped=run.objects_skipped,
        by_type_imported=imp_by,
        by_type_skipped=skip_by,
    )


@router.get("/connections", response_model=list[TaxiiConnectionResponse])
def list_taxii_connections(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[TaxiiConnectionResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = list(
        db.execute(
            select(TaxiiConnection)
            .where(TaxiiConnection.organization_id == user.organization_id)
            .order_by(TaxiiConnection.name.asc())
        )
        .scalars()
        .all()
    )
    return [_conn_to_resp(r) for r in rows]


@router.post(
    "/connections",
    response_model=TaxiiConnectionResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_taxii_connection(
    payload: TaxiiConnectionCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TaxiiConnectionResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    conn = create_taxii_connection(
        db, org_id=user.organization_id, actor_user_id=user.id, payload=payload
    )
    return _conn_to_resp(conn)


@router.patch("/connections/{connection_id}", response_model=TaxiiConnectionResponse)
def patch_taxii_connection(
    connection_id: UUID,
    payload: TaxiiConnectionUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> TaxiiConnectionResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    conn = update_taxii_connection(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        connection_id=connection_id,
        payload=payload,
    )
    return _conn_to_resp(conn)


@router.delete("/connections/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_taxii_connection(
    connection_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.USERS_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    conn = db.execute(
        select(TaxiiConnection)
        .where(TaxiiConnection.id == connection_id)
        .where(TaxiiConnection.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if conn is None:
        raise HTTPException(status_code=404, detail="TAXII connection not found.")
    db.delete(conn)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="taxii.connection_deleted",
        target_type="taxii_connection",
        target_id=str(connection_id),
        details={"name": conn.name},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/connections/{connection_id}/poll", response_model=StixImportSummaryResponse)
def post_poll_taxii_connection(
    connection_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> StixImportSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run, imp_by, skip_by = poll_connection_and_import(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        connection_id=connection_id,
    )
    return StixImportSummaryResponse(
        run_id=run.id,
        bundle_id=run.bundle_id,
        status=run.status,
        objects_total=run.objects_total,
        objects_imported=run.objects_imported,
        objects_skipped=run.objects_skipped,
        by_type_imported=imp_by,
        by_type_skipped=skip_by,
    )


@router.get("/runs", response_model=list[StixExchangeRunResponse])
def list_stix_runs(
    limit: int = Query(default=25, ge=1, le=100),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[StixExchangeRunResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = list(
        db.execute(
            select(StixExchangeRun)
            .where(StixExchangeRun.organization_id == user.organization_id)
            .order_by(StixExchangeRun.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return [_run_to_resp(r) for r in rows]
