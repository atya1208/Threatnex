from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    CustomRole,
    RecordShare,
    RolePermission,
    TeamMember,
    User,
    UserPermissionOverride,
)

MODULES: tuple[str, ...] = (
    "collection",
    "analysis",
    "hunting",
    "reporting",
    "ai_assistant",
    "system",
)

ACTIONS: tuple[str, ...] = (
    "view",
    "create",
    "edit",
    "delete",
    "approve",
    "export",
    "share",
    "manage_users",
    "manage_settings",
)

_ALL_CORE = frozenset({"view", "create", "edit", "delete", "approve", "export", "share"})
_STD_ANALYST = frozenset({"view", "create", "edit", "export", "share"})
_SENIOR_LIMITED = frozenset({"view", "create", "edit", "export", "share"})
_JUNIOR_BASIC = frozenset({"view", "create"})
_VIEW_ONLY = frozenset({"view"})

STARTER_ROLE_SPECS: tuple[tuple[str, str, int, dict[str, frozenset[str]]], ...] = (
    (
        "super_admin",
        "Super Admin",
        100,
        {
            "collection": _ALL_CORE,
            "analysis": _ALL_CORE,
            "hunting": _ALL_CORE,
            "reporting": _ALL_CORE,
            "ai_assistant": _ALL_CORE,
            "system": _ALL_CORE | frozenset({"manage_users", "manage_settings"}),
        },
    ),
    (
        "admin",
        "Admin",
        80,
        {
            "collection": _ALL_CORE,
            "analysis": _ALL_CORE,
            "hunting": _ALL_CORE,
            "reporting": _ALL_CORE,
            "ai_assistant": _ALL_CORE,
            "system": frozenset({"view", "export", "manage_users", "manage_settings"}),
        },
    ),
    (
        "senior_analyst",
        "Senior Analyst / Reviewer",
        60,
        {
            "collection": _SENIOR_LIMITED,
            "analysis": _ALL_CORE,
            "hunting": _ALL_CORE,
            "reporting": frozenset({"view", "create", "edit", "approve", "export", "share"}),
            "ai_assistant": _ALL_CORE,
            "system": _VIEW_ONLY,
        },
    ),
    (
        "cti_analyst",
        "CTI Analyst",
        40,
        {
            "collection": _STD_ANALYST,
            "analysis": _STD_ANALYST,
            "hunting": _STD_ANALYST,
            "reporting": _STD_ANALYST,
            "ai_assistant": frozenset({"view", "create", "edit", "export"}),
            "system": frozenset(),
        },
    ),
    (
        "junior_analyst",
        "Junior Analyst / Researcher",
        20,
        {
            "collection": _JUNIOR_BASIC,
            "analysis": frozenset({"view", "create", "edit"}),
            "hunting": _JUNIOR_BASIC,
            "reporting": _JUNIOR_BASIC,
            "ai_assistant": _JUNIOR_BASIC,
            "system": frozenset(),
        },
    ),
    (
        "viewer",
        "Read-Only / Viewer",
        10,
        {
            "collection": _VIEW_ONLY,
            "analysis": _VIEW_ONLY,
            "hunting": _VIEW_ONLY,
            "reporting": _VIEW_ONLY,
            "ai_assistant": _VIEW_ONLY,
            "system": frozenset(),
        },
    ),
)

# Maps legacy users.role values to starter role_key for safe fallback.
LEGACY_ROLE_TO_STARTER: dict[str, str] = {
    "admin": "admin",
    "analyst": "cti_analyst",
    "viewer": "viewer",
}

_STARTER_BY_KEY: dict[str, dict[str, frozenset[str]]] = {
    key: matrix for key, _label, _rank, matrix in STARTER_ROLE_SPECS
}


def ensure_starter_roles(db: Session, org_id: UUID) -> list[CustomRole]:
    """Idempotently seed the 6 configurable starter roles + permission cells for an org."""
    existing_roles = list(
        db.execute(select(CustomRole).where(CustomRole.organization_id == org_id)).scalars().all()
    )
    by_key = {r.role_key: r for r in existing_roles}
    created_any = False

    for role_key, display_name, rank, matrix in STARTER_ROLE_SPECS:
        role_row = by_key.get(role_key)
        if role_row is None:
            role_row = CustomRole(
                id=uuid4(),
                organization_id=org_id,
                role_key=role_key,
                display_name=display_name,
                rank=rank,
                is_system_starter=True,
                is_active=True,
            )
            db.add(role_row)
            existing_roles.append(role_row)
            by_key[role_key] = role_row
            created_any = True
            for mod in MODULES:
                allowed_actions = matrix.get(mod, frozenset())
                for act in ACTIONS:
                    db.add(
                        RolePermission(
                            id=uuid4(),
                            organization_id=org_id,
                            custom_role_id=role_row.id,
                            module_key=mod,
                            action_key=act,
                            allowed=act in allowed_actions,
                        )
                    )
    if created_any:
        db.flush()
    return sorted(existing_roles, key=lambda r: (-r.rank, r.role_key))


def _all_org_permissions() -> dict[str, set[str]]:
    return {mod: set(ACTIONS) for mod in MODULES}


def resolve_effective_permissions(
    db: Session,
    user: User,
    *,
    now: datetime | None = None,
) -> dict[str, set[str]]:
    """Central Section 17 resolver: active -> super_admin -> DB role -> overrides (revoke wins)."""
    if not user.is_active or user.organization_id is None:
        return {mod: set() for mod in MODULES}

    if getattr(user, "is_super_admin", False):
        # Full org-scoped permissions (still subject to tenant RLS & TLP:RED privacy rules).
        return _all_org_permissions()

    effective: dict[str, set[str]] = {mod: set() for mod in MODULES}
    custom_role_id = getattr(user, "custom_role_id", None)

    if custom_role_id is not None:
        perms = list(
            db.execute(
                select(RolePermission)
                .where(RolePermission.organization_id == user.organization_id)
                .where(RolePermission.custom_role_id == custom_role_id)
            )
            .scalars()
            .all()
        )
        for p in perms:
            if p.allowed and p.module_key in effective and p.action_key in ACTIONS:
                effective[p.module_key].add(p.action_key)
    else:
        # Backward-compatible fallback to legacy users.role starter matrix.
        starter_key = LEGACY_ROLE_TO_STARTER.get((user.role or "").strip().lower())
        if starter_key and starter_key in _STARTER_BY_KEY:
            for mod, acts in _STARTER_BY_KEY[starter_key].items():
                effective[mod].update(acts)

    # Apply active non-expired per-user overrides (grant first, revoke strictly wins).
    ref_time = now or datetime.now(UTC)
    overrides = list(
        db.execute(
            select(UserPermissionOverride)
            .where(UserPermissionOverride.organization_id == user.organization_id)
            .where(UserPermissionOverride.user_id == user.id)
        )
        .scalars()
        .all()
    )
    active_overrides = [
        o for o in overrides if o.expires_at is None or o.expires_at > ref_time
    ]
    for o in active_overrides:
        if o.module_key in effective and o.action_key in ACTIONS and o.effect == "grant":
            effective[o.module_key].add(o.action_key)
    for o in active_overrides:
        if o.module_key in effective and o.action_key in ACTIONS and o.effect == "revoke":
            effective[o.module_key].discard(o.action_key)

    return effective


def has_module_action(
    db: Session,
    user: User,
    module_key: str,
    action_key: str,
) -> bool:
    """Default-deny module × action check."""
    if module_key not in MODULES or action_key not in ACTIONS:
        return False
    effective = resolve_effective_permissions(db, user)
    return action_key in effective.get(module_key, set())


def can_access_record(
    db: Session,
    user: User,
    *,
    organization_id: UUID,
    entity_type: str,
    entity_id: UUID,
    owner_user_id: UUID | None,
    visibility: str,
    require_edit: bool = False,
) -> bool:
    """Record-level visibility check preserving tenant boundary (private/shared/org_wide)."""
    if not user.is_active or user.organization_id != organization_id:
        return False
    if getattr(user, "is_super_admin", False):
        return True
    if owner_user_id is not None and owner_user_id == user.id:
        return True
    if visibility == "org_wide":
        return not require_edit or has_module_action(
            db,
            user,
            "hunting" if entity_type == "hunt_case" else "reporting",
            "edit",
        )
    if visibility == "private":
        return False

    shares = list(
        db.execute(
            select(RecordShare)
            .where(RecordShare.organization_id == organization_id)
            .where(RecordShare.entity_type == entity_type)
            .where(RecordShare.entity_id == entity_id)
        )
        .scalars()
        .all()
    )
    allowed_levels = {"edit"} if require_edit else {"view", "edit"}

    for s in shares:
        if s.access_level not in allowed_levels:
            continue
        if s.shared_with_user_id == user.id:
            return True

    team_ids = {
        s.shared_with_team_id
        for s in shares
        if s.shared_with_team_id is not None and s.access_level in allowed_levels
    }
    if team_ids:
        memberships = list(
            db.execute(
                select(TeamMember)
                .where(TeamMember.organization_id == organization_id)
                .where(TeamMember.user_id == user.id)
            )
            .scalars()
            .all()
        )
        if any(m.team_id in team_ids for m in memberships):
            return True
    return False
