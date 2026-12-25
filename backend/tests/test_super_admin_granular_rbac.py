from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    AuditLog,
    CustomRole,
    HuntCase,
    RecordShare,
    RolePermission,
    Team,
    TeamMember,
    ThreatReport,
    User,
    UserPermissionOverride,
    UserSession,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256
from app.modules.users import service as users_service
from app.modules.users.granular_rbac import (
    can_access_record,
    ensure_starter_roles,
    has_module_action,
    resolve_effective_permissions,
)

users_router = importlib.import_module("app.modules.users.router")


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


class _InMemoryRbacDB:
    def __init__(self) -> None:
        self.users: list[User] = []
        self.sessions: list[UserSession] = []
        self.roles: list[CustomRole] = []
        self.role_perms: list[RolePermission] = []
        self.overrides: list[UserPermissionOverride] = []
        self.teams: list[Team] = []
        self.team_members: list[TeamMember] = []
        self.shares: list[RecordShare] = []
        self.hunt_cases: list[HuntCase] = []
        self.reports: list[ThreatReport] = []
        self.audits: list[AuditLog] = []

    def add(self, obj: Any) -> None:
        now = datetime.now(UTC)
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        if hasattr(obj, "created_at") and obj.created_at is None:
            obj.created_at = now
        if hasattr(obj, "updated_at") and obj.updated_at is None:
            obj.updated_at = now
        if isinstance(obj, User):
            self.users.append(obj)
        elif isinstance(obj, UserSession):
            self.sessions.append(obj)
        elif isinstance(obj, CustomRole):
            self.roles.append(obj)
        elif isinstance(obj, RolePermission):
            self.role_perms.append(obj)
        elif isinstance(obj, UserPermissionOverride):
            self.overrides.append(obj)
        elif isinstance(obj, Team):
            self.teams.append(obj)
        elif isinstance(obj, TeamMember):
            self.team_members.append(obj)
        elif isinstance(obj, RecordShare):
            self.shares.append(obj)
        elif isinstance(obj, HuntCase):
            self.hunt_cases.append(obj)
        elif isinstance(obj, ThreatReport):
            self.reports.append(obj)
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
        pdict = stmt.compile().params

        def _filter(rows: list[Any]) -> list[Any]:
            out = list(rows)
            for k, v in pdict.items():
                if "organization_id" in k:
                    out = [r for r in out if getattr(r, "organization_id", None) == v]
                elif k.startswith("id_") or k == "id":
                    out = [r for r in out if getattr(r, "id", None) == v]
                elif "role_key" in k:
                    out = [r for r in out if getattr(r, "role_key", None) == v]
                elif "custom_role_id" in k:
                    out = [r for r in out if getattr(r, "custom_role_id", None) == v]
                elif "user_id" in k:
                    out = [r for r in out if getattr(r, "user_id", None) == v]
                elif "module_key" in k:
                    out = [r for r in out if getattr(r, "module_key", None) == v]
                elif "action_key" in k:
                    out = [r for r in out if getattr(r, "action_key", None) == v]
                elif "entity_type" in k:
                    out = [r for r in out if getattr(r, "entity_type", None) == v]
                elif "entity_id" in k:
                    out = [r for r in out if getattr(r, "entity_id", None) == v]
                elif "team_id" in k:
                    out = [r for r in out if getattr(r, "team_id", None) == v]
            return out

        if entity is CustomRole:
            return _ExecResult(_filter(self.roles))
        if entity is RolePermission:
            return _ExecResult(_filter(self.role_perms))
        if entity is UserPermissionOverride:
            return _ExecResult(_filter(self.overrides))
        if entity is Team:
            return _ExecResult(_filter(self.teams))
        if entity is TeamMember:
            return _ExecResult(_filter(self.team_members))
        if entity is RecordShare:
            return _ExecResult(_filter(self.shares))
        if entity is HuntCase:
            return _ExecResult(_filter(self.hunt_cases))
        if entity is ThreatReport:
            return _ExecResult(_filter(self.reports))
        if entity is User:
            return _ExecResult(_filter(self.users))
        if entity is UserSession:
            return _ExecResult(_filter(self.sessions))
        # Handle select(User.id) in _lock_active_admin_ids
        if descs and descs[0].get("name") == "id":
            return _ExecResult([u.id for u in _filter(self.users) if u.role == "admin"])
        return _ExecResult([])


def _make_user(
    db: _InMemoryRbacDB,
    *,
    org_id: UUID,
    role: str,
    is_super_admin: bool = False,
    email: str | None = None,
) -> User:
    u = User(
        id=uuid4(),
        organization_id=org_id,
        email=email or f"{role}-{str(uuid4())[:6]}@threatnex.local",
        display_name=role.title(),
        password_hash="not-used",
        role=role,
        is_active=True,
        is_super_admin=is_super_admin,
    )
    db.add(u)
    return u


def _make_client(
    db: _InMemoryRbacDB,
    user: User,
    csrf_plain: str = "csrf-ok",
) -> TestClient:
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash="sess-hash",
        csrf_token_hash=hash_token_sha256(csrf_plain),
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app)


def test_section17_all_8_security_scenarios(monkeypatch: Any) -> None:
    db = _InMemoryRbacDB()
    monkeypatch.setattr(users_router, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(users_service, "set_tenant_context", lambda *_a, **_kw: None)
    revoked_calls: list[UUID] = []
    monkeypatch.setattr(
        users_router,
        "revoke_all_user_sessions",
        lambda _db, uid, **_kw: (revoked_calls.append(uid) or 1),
    )
    monkeypatch.setattr(
        users_service,
        "revoke_all_user_sessions",
        lambda _db, uid, **_kw: (revoked_calls.append(uid) or 1),
    )

    org_a, org_b = uuid4(), uuid4()
    sa = _make_user(db, org_id=org_a, role="admin", is_super_admin=True, email="sa@orga.local")
    adm = _make_user(db, org_id=org_a, role="admin", email="admin@orga.local")
    analyst = _make_user(db, org_id=org_a, role="analyst", email="analyst@orga.local")
    viewer = _make_user(db, org_id=org_a, role="viewer", email="viewer@orga.local")
    org_b_admin = _make_user(
        db, org_id=org_b, role="admin", is_super_admin=True, email="sa@orgb.local"
    )

    sa_client = _make_client(db, sa, "csrf-sa")
    adm_client = _make_client(db, adm, "csrf-adm")
    analyst_client = _make_client(db, analyst, "csrf-an")
    viewer_client = _make_client(db, viewer, "csrf-vw")
    org_b_client = _make_client(db, org_b_admin, "csrf-b")

    # 1. Super Admin manages starter roles, custom roles, overrides, teams
    roles_resp = sa_client.get("/api/v1/users/roles")
    assert roles_resp.status_code == 200
    assert len(roles_resp.json()) == 6
    custom_role_resp = sa_client.post(
        "/api/v1/users/roles",
        headers={CSRF_HEADER_NAME: "csrf-sa"},
        json={"role_key": "tier2_hunter", "display_name": "Tier 2 Hunter", "rank": 45},
    )
    assert custom_role_resp.status_code == 201
    custom_role_id = custom_role_resp.json()["id"]

    perm_resp = sa_client.patch(
        f"/api/v1/users/roles/{custom_role_id}/permissions",
        headers={CSRF_HEADER_NAME: "csrf-sa"},
        json={"permissions": [{"module_key": "hunting", "action_key": "approve", "allowed": True}]},
    )
    assert perm_resp.status_code == 200

    team_resp = sa_client.post(
        "/api/v1/users/teams",
        headers={CSRF_HEADER_NAME: "csrf-sa"},
        json={"name": "Red Team Watch", "description": "CTI core"},
    )
    assert team_resp.status_code == 201
    team_id = UUID(team_resp.json()["id"])
    assert (
        sa_client.post(
            f"/api/v1/users/teams/{team_id}/members",
            headers={CSRF_HEADER_NAME: "csrf-sa"},
            json={"user_id": str(analyst.id), "team_role": "member"},
        ).status_code
        == 201
    )

    # 2. Analyst blocked from unauthorized module (system:manage_users & role edits)
    assert has_module_action(db, analyst, "system", "manage_users") is False  # type: ignore[arg-type]
    assert (
        analyst_client.post(
            "/api/v1/users/roles",
            headers={CSRF_HEADER_NAME: "csrf-an"},
            json={"role_key": "evil_role", "display_name": "Evil"},
        ).status_code
        == 403
    )

    # 3. Viewer blocked from create/edit/delete/approve
    for act in ("create", "edit", "delete", "approve"):
        assert has_module_action(db, viewer, "reporting", act) is False  # type: ignore[arg-type]
    assert (
        viewer_client.post(
            f"/api/v1/users/{analyst.id}/permissions",
            headers={CSRF_HEADER_NAME: "csrf-vw"},
            json={"module_key": "reporting", "action_key": "approve", "effect": "grant"},
        ).status_code
        == 403
    )

    # 4. Admin blocked from Super Admin-only actions
    assert (
        adm_client.patch(
            f"/api/v1/users/{sa.id}/role",
            headers={CSRF_HEADER_NAME: "csrf-adm"},
            json={"role": "viewer"},
        ).status_code
        == 403
    )
    assert (
        adm_client.patch(
            f"/api/v1/users/{sa.id}/status",
            headers={CSRF_HEADER_NAME: "csrf-adm"},
            json={"is_active": False},
        ).status_code
        == 403
    )
    assert (
        adm_client.post(
            f"/api/v1/users/{adm.id}/transfer-super-admin",
            headers={CSRF_HEADER_NAME: "csrf-adm"},
        ).status_code
        == 403
    )
    assert (
        adm_client.post(
            f"/api/v1/users/{sa.id}/permissions",
            headers={CSRF_HEADER_NAME: "csrf-adm"},
            json={"module_key": "reporting", "action_key": "export", "effect": "revoke"},
        ).status_code
        == 403
    )

    # 5. Revoked permission immediately blocks further access & revokes sessions
    assert has_module_action(db, analyst, "reporting", "export") is True  # type: ignore[arg-type]
    ovr_resp = sa_client.post(
        f"/api/v1/users/{analyst.id}/permissions",
        headers={CSRF_HEADER_NAME: "csrf-sa"},
        json={
            "module_key": "reporting",
            "action_key": "export",
            "effect": "revoke",
            "reason": "Need-to-know review",
        },
    )
    assert ovr_resp.status_code == 201
    assert analyst.id in revoked_calls
    assert has_module_action(db, analyst, "reporting", "export") is False  # type: ignore[arg-type]
    eff = resolve_effective_permissions(db, analyst)  # type: ignore[arg-type]
    assert "export" not in eff["reporting"]

    # 6. Cross-org restricted data isolation & private/team visibility
    case_a = HuntCase(
        id=uuid4(),
        organization_id=org_a,
        case_code="HUNT-001",
        title="Private Case",
        owner_user_id=sa.id,
        visibility="private",
    )
    db.add(case_a)
    assert (
        can_access_record(
            db,  # type: ignore[arg-type]
            sa,
            organization_id=org_a,
            entity_type="hunt_case",
            entity_id=case_a.id,
            owner_user_id=sa.id,
            visibility="private",
        )
        is True
    )
    assert (
        can_access_record(
            db,  # type: ignore[arg-type]
            analyst,
            organization_id=org_a,
            entity_type="hunt_case",
            entity_id=case_a.id,
            owner_user_id=sa.id,
            visibility="private",
        )
        is False
    )
    assert (
        can_access_record(
            db,  # type: ignore[arg-type]
            org_b_admin,
            organization_id=org_a,
            entity_type="hunt_case",
            entity_id=case_a.id,
            owner_user_id=sa.id,
            visibility="org_wide",
        )
        is False
    )
    # Share with Red Team Watch -> analyst gains access
    assert (
        sa_client.post(
            "/api/v1/users/visibility",
            headers={CSRF_HEADER_NAME: "csrf-sa"},
            json={
                "entity_type": "hunt_case",
                "entity_id": str(case_a.id),
                "visibility": "shared_team",
                "shared_with_team_id": str(team_id),
                "access_level": "view",
            },
        ).status_code
        == 200
    )
    assert (
        can_access_record(
            db,  # type: ignore[arg-type]
            analyst,
            organization_id=org_a,
            entity_type="hunt_case",
            entity_id=case_a.id,
            owner_user_id=sa.id,
            visibility="shared_team",
        )
        is True
    )
    # Org B cannot modify Org A role matrix
    assert (
        org_b_client.patch(
            f"/api/v1/users/roles/{custom_role_id}/permissions",
            headers={CSRF_HEADER_NAME: "csrf-b"},
            json={
                "permissions": [{"module_key": "system", "action_key": "delete", "allowed": True}]
            },
        ).status_code
        == 404
    )

    # 7. Direct API calls cannot bypass UI restrictions (self-elevation & missing CSRF)
    assert (
        adm_client.post(
            f"/api/v1/users/{adm.id}/permissions",
            headers={CSRF_HEADER_NAME: "csrf-adm"},
            json={"module_key": "system", "action_key": "manage_settings", "effect": "grant"},
        ).status_code
        == 403
    )
    assert (
        sa_client.post(
            "/api/v1/users/teams",
            json={"name": "No CSRF Team"},
        ).status_code
        == 403
    )

    # Atomic Super Admin transfer succeeds only for current SA
    xfer = sa_client.post(
        f"/api/v1/users/{adm.id}/transfer-super-admin",
        headers={CSRF_HEADER_NAME: "csrf-sa"},
    )
    assert xfer.status_code == 200
    assert sa.is_super_admin is False
    assert adm.is_super_admin is True

    # 8. All permission/role/transfer changes emit redacted audit_logs records
    actions = {a.action for a in db.audits}
    assert {
        "role.created",
        "role.permissions_updated",
        "team.created",
        "team.member_added",
        "user.permission_override_set",
        "record.visibility_updated",
        "user.super_admin_transferred",
    }.issubset(actions)
    assert "not-used" not in str([a.details for a in db.audits])
    assert len(ensure_starter_roles(db, org_a)) == 7  # 6 starters + 1 custom (idempotent)  # type: ignore[arg-type]
