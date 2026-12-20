from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IOC, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.ioc_classification.engine import CLASSIFIER_VERSION, classify_ioc
from app.modules.ioc_classification.schemas import (
    ClassificationEntryResponse,
    ClassificationInspectRequest,
    ClassificationInspectResponse,
    ClassificationSummaryResponse,
    InspectSummaryCounts,
    ReclassifyRequest,
    ReclassifyResponse,
    WarningItem,
)
from app.modules.ioc_classification.service import (
    compute_classification_summary,
    reclassify_org_iocs,
)
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/ioc-classification", tags=["IOC Validation & Classification"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


@router.post("/inspect", response_model=ClassificationInspectResponse)
def inspect_indicators(
    payload: ClassificationInspectRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
) -> ClassificationInspectResponse:
    """Stateless offline validator & classifier for 1–100 indicators (zero DB writes)."""
    results: list[ClassificationEntryResponse] = []
    valid = 0
    warning = 0
    invalid = 0
    by_type: Counter[str] = Counter()
    by_subtype: Counter[str] = Counter()

    for entry in payload.entries:
        res = classify_ioc(entry.value, explicit_type=entry.ioc_type)
        if res.validation_status == "valid":
            valid += 1
        elif res.validation_status == "warning":
            warning += 1
        else:
            invalid += 1
        if res.detected_ioc_type:
            by_type[res.detected_ioc_type] += 1
        if res.ioc_subtype:
            by_subtype[res.ioc_subtype] += 1
        results.append(
            ClassificationEntryResponse(
                raw_value=res.raw_value,
                validation_status=res.validation_status,
                detected_ioc_type=res.detected_ioc_type,
                normalized_value=res.normalized_value,
                defanged_value=res.defanged_value,
                ioc_subtype=res.ioc_subtype,
                network_scope=res.network_scope,
                is_routable=res.is_routable,
                warnings=[WarningItem(**w) for w in res.warnings],
                metadata=res.metadata,
                error_message=res.error_message,
            )
        )

    return ClassificationInspectResponse(
        classifier_version=CLASSIFIER_VERSION,
        summary=InspectSummaryCounts(
            total=len(results),
            valid=valid,
            warning=warning,
            invalid=invalid,
            by_type=dict(sorted(by_type.items())),
            by_subtype=dict(sorted(by_subtype.items())),
        ),
        results=results,
    )


@router.post("/reclassify", response_model=ReclassifyResponse)
def reclassify_iocs(
    payload: ReclassifyRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReclassifyResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    stats = reclassify_org_iocs(
        db,
        actor_org_id=user.organization_id,
        actor_user_id=user.id,
        reclassify_all=payload.reclassify_all,
    )
    return ReclassifyResponse(**stats)


@router.get("/summary", response_model=ClassificationSummaryResponse)
def get_classification_summary(
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ClassificationSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = list(
        db.execute(select(IOC).where(IOC.organization_id == user.organization_id)).scalars().all()
    )
    return ClassificationSummaryResponse(**compute_classification_summary(rows))  # type: ignore[arg-type]
