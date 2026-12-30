import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { AuthUser } from "../auth/types";
import type { CustomRoleItem, OrgUser, TeamItem, UserRole } from "./types";
import {
  UsersApiError,
  createOrgTeam,
  fetchOrgRoles,
  fetchOrgTeams,
  fetchOrgUsers,
  inviteOrgUser,
  setUserPermissionOverride,
  updateOrgUserRole,
  updateOrgUserStatus,
  updateRolePermissions,
} from "./usersApi";

interface UsersManagementViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
}

type PendingAction =
  | { kind: "role"; user: OrgUser; nextRole: UserRole }
  | { kind: "status"; user: OrgUser; nextActive: boolean };

export function UsersManagementView({ currentUser, csrfToken }: UsersManagementViewProps) {
  const isMountedRef = useRef(true);
  const [members, setMembers] = useState<OrgUser[]>([]);
  const [roles, setRoles] = useState<CustomRoleItem[]>([]);
  const [teams, setTeams] = useState<TeamItem[]>([]);
  const [selectedRoleId, setSelectedRoleId] = useState<string>("");
  const [ovrUserId, setOvrUserId] = useState<string>("");
  const [ovrModule, setOvrModule] = useState<string>("reporting");
  const [ovrAction, setOvrAction] = useState<string>("approve");
  const [ovrEffect, setOvrEffect] = useState<"grant" | "revoke">("revoke");
  const [ovrReason, setOvrReason] = useState<string>("");
  const [newTeamName, setNewTeamName] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);
  const [mutating, setMutating] = useState(false);

  // Invite form fields (in memory only — never stored in localStorage)
  const [inviteName, setInviteName] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<UserRole>("analyst");
  const [invitePassword, setInvitePassword] = useState("");

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const canRead = currentUser?.role === "admin" || currentUser?.role === "analyst";
  const isAdmin = currentUser?.role === "admin";
  const isSuperAdmin = Boolean(
    members.find((m) => m.id === currentUser?.id)?.is_super_admin
  );

  const loadMembers = useCallback(async () => {
    if (!currentUser || !canRead) {
      setMembers([]);
      setRoles([]);
      setTeams([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    try {
      const [list, roleList, teamList] = await Promise.all([
        fetchOrgUsers(),
        fetchOrgRoles().catch(() => [] as CustomRoleItem[]),
        fetchOrgTeams().catch(() => [] as TeamItem[]),
      ]);
      if (!isMountedRef.current) return;
      setMembers(Array.isArray(list) ? list : []);
      const safeRoles = Array.isArray(roleList) ? roleList : [];
      setRoles(safeRoles);
      if (safeRoles.length > 0 && !selectedRoleId) {
        setSelectedRoleId(safeRoles[0].id);
      }
      setTeams(Array.isArray(teamList) ? teamList : []);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof UsersApiError ? err.message : "Failed to load members.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, canRead, selectedRoleId]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  const handleInvite = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to invite members.");
      return;
    }
    setMutating(true);
    setErrorMessage(null);
    setNoticeMessage(null);
    try {
      const created = await inviteOrgUser(
        {
          display_name: inviteName,
          email: inviteEmail,
          role: inviteRole,
          initial_password: invitePassword,
        },
        csrfToken
      );
      if (!isMountedRef.current) return;
      setInviteName("");
      setInviteEmail("");
      setInvitePassword("");
      setMembers((prev) => [...prev, created]);
      setNoticeMessage(`Invited ${created.email} as ${created.role}.`);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof UsersApiError ? err.message : "Invite failed.");
    } finally {
      if (isMountedRef.current) setMutating(false);
    }
  };

  const confirmPendingAction = async () => {
    if (!pendingAction || !csrfToken) {
      setPendingAction(null);
      setErrorMessage("Missing CSRF token. Refresh session and retry.");
      return;
    }
    setMutating(true);
    setErrorMessage(null);
    setNoticeMessage(null);
    try {
      if (pendingAction.kind === "role") {
        const res = await updateOrgUserRole(pendingAction.user.id, pendingAction.nextRole, csrfToken);
        if (!isMountedRef.current) return;
        setMembers((prev) => prev.map((m) => (m.id === res.user.id ? res.user : m)));
        setNoticeMessage(
          `Updated ${res.user.email} role to ${res.user.role}. Sessions revoked: ${res.sessions_revoked}.`
        );
      } else {
        const res = await updateOrgUserStatus(
          pendingAction.user.id,
          pendingAction.nextActive,
          csrfToken
        );
        if (!isMountedRef.current) return;
        setMembers((prev) => prev.map((m) => (m.id === res.user.id ? res.user : m)));
        setNoticeMessage(
          `${res.user.email} is now ${res.user.is_active ? "active" : "deactivated"}. Sessions revoked: ${res.sessions_revoked}.`
        );
      }
      setPendingAction(null);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof UsersApiError ? err.message : "Update failed.");
      setPendingAction(null);
    } finally {
      if (isMountedRef.current) setMutating(false);
    }
  };

  return (
    <section className="status-card" aria-labelledby="users-mgmt-heading">
      <div className="status-header">
        <div>
          <h2 id="users-mgmt-heading" className="panel-title">
            User &amp; Role Management
          </h2>
          <p className="panel-subtitle">
            Organization-scoped RBAC (admin / analyst / viewer), fail-closed PostgreSQL RLS,
            last-admin lock, and instant session revocation.
          </p>
        </div>

        {currentUser && canRead && (
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={() => void loadMembers()}
            disabled={loading}
          >
            {loading ? "Loading..." : "Refresh Members"}
          </button>
        )}
      </div>

      {!currentUser && (
        <p className="muted-line">
          Sign in above to view organization members and manage roles.
        </p>
      )}

      {currentUser && !canRead && (
        <div className="warn-box" role="alert">
          <strong>Read-Only Viewer Role:</strong> Your current role (<code>{currentUser.role}</code>)
          cannot view or manage organization member records.
        </div>
      )}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Member Update Error:</strong> {errorMessage}
        </div>
      )}

      {noticeMessage && (
        <div className="ok-box" role="status">
          {noticeMessage}
        </div>
      )}

      {currentUser && canRead && (
        <>
          <div className="table-scroll">
            <table className="schema-table">
              <thead>
                <tr>
                  <th scope="col">Member</th>
                  <th scope="col">Role</th>
                  <th scope="col">Status</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {members.length === 0 ? (
                  <tr>
                    <td colSpan={4}>{loading ? "Loading members..." : "No members found."}</td>
                  </tr>
                ) : (
                  members.map((member) => (
                    <tr key={member.id}>
                      <td>
                        <div className="mono-strong">
                          {member.display_name ?? member.email}{" "}
                          {member.is_super_admin && (
                            <span
                              className="tiny-pill"
                              style={{ border: "1px solid #14b8a6", marginLeft: "0.35rem" }}
                            >
                              Super Admin
                            </span>
                          )}
                        </div>
                        <div className="muted-line">{member.email}</div>
                      </td>
                      <td>
                        <span className="tiny-pill">{member.role}</span>
                      </td>
                      <td>
                        <span
                          className={`status-badge ${
                            member.is_active ? "status-connected" : "status-unreachable"
                          }`}
                        >
                          {member.is_active ? "Active" : "Deactivated"}
                        </span>
                      </td>
                      <td>
                        {isAdmin ? (
                          <div className="action-row">
                            <label className="sr-only" htmlFor={`role-select-${member.id}`}>
                              Role for {member.email}
                            </label>
                            <select
                              id={`role-select-${member.id}`}
                              className="filter-input compact-select"
                              value={member.role}
                              disabled={mutating}
                              onChange={(e) => {
                                const nextRole = e.target.value as UserRole;
                                if (nextRole !== member.role) {
                                  setPendingAction({ kind: "role", user: member, nextRole });
                                }
                              }}
                            >
                              <option value="admin">admin</option>
                              <option value="analyst">analyst</option>
                              <option value="viewer">viewer</option>
                            </select>
                            <button
                              type="button"
                              className="action-btn action-btn-secondary"
                              disabled={mutating}
                              onClick={() =>
                                setPendingAction({
                                  kind: "status",
                                  user: member,
                                  nextActive: !member.is_active,
                                })
                              }
                            >
                              {member.is_active ? "Deactivate" : "Activate"}
                            </button>
                          </div>
                        ) : (
                          <span className="muted-line">Admin required</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {roles.length > 0 && (
            <div className="sub-card" style={{ marginTop: "1rem" }}>
              <div className="sub-card-header">
                <h3 className="sub-card-title">Roles &amp; Permission Matrix (Section 17)</h3>
                <select
                  aria-label="Inspect role permissions"
                  className="filter-input compact-select"
                  value={selectedRoleId}
                  onChange={(e) => setSelectedRoleId(e.target.value)}
                >
                  {roles.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.display_name} ({r.role_key})
                    </option>
                  ))}
                </select>
              </div>
              {(() => {
                const activeRole = roles.find((r) => r.id === selectedRoleId) ?? roles[0];
                if (!activeRole) return null;

                const MODULE_META: Record<string, { label: string; order: number }> = {
                  collection: { label: "Collection & Feeds", order: 1 },
                  analysis: { label: "Analysis & Intel", order: 2 },
                  hunting: { label: "Hunting Room", order: 3 },
                  reporting: { label: "Report Studio", order: 4 },
                  ai_assistant: { label: "AI Assistant", order: 5 },
                  system: { label: "System & Admin", order: 6 },
                };

                const formatAction = (action: string) =>
                  action
                    .split("_")
                    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
                    .join(" ");

                const grouped = new Map<string, typeof activeRole.permissions>();
                for (const cell of activeRole.permissions) {
                  const list = grouped.get(cell.module_key) ?? [];
                  list.push(cell);
                  grouped.set(cell.module_key, list);
                }

                const orderedModules = Array.from(grouped.entries()).sort(([a], [b]) => {
                  const oa = MODULE_META[a]?.order ?? 99;
                  const ob = MODULE_META[b]?.order ?? 99;
                  return oa - ob || a.localeCompare(b);
                });

                const applyCells = (
                  updates: typeof activeRole.permissions,
                  successText: string
                ) => {
                  if (!isSuperAdmin || !csrfToken) return;
                  setMutating(true);
                  void updateRolePermissions(activeRole.id, updates, csrfToken)
                    .then((updated) => {
                      setRoles((prev) =>
                        prev.map((r) => (r.id === updated.id ? updated : r))
                      );
                      setNoticeMessage(successText);
                    })
                    .catch((err: unknown) => {
                      setErrorMessage(
                        err instanceof UsersApiError
                          ? err.message
                          : "Permission update failed."
                      );
                    })
                    .finally(() => setMutating(false));
                };

                return (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
                      gap: "0.75rem",
                      marginTop: "0.5rem",
                    }}
                  >
                    {orderedModules.map(([moduleKey, cells]) => {
                      const label = MODULE_META[moduleKey]?.label ?? formatAction(moduleKey);
                      const allowedCount = cells.filter((c) => c.allowed).length;
                      const allAllowed = allowedCount === cells.length;

                      return (
                        <div
                          key={moduleKey}
                          style={{
                            border: "1px solid var(--border-subtle, rgba(148,163,184,0.22))",
                            borderRadius: "0.55rem",
                            padding: "0.65rem 0.75rem",
                            background: "var(--surface-elevated, rgba(15,23,42,0.35))",
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: "0.5rem",
                              marginBottom: "0.5rem",
                            }}
                          >
                            <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
                              <strong style={{ fontSize: "0.86rem" }}>{label}</strong>
                              <span className="tiny-pill tiny-pill-muted">
                                {allowedCount}/{cells.length}
                              </span>
                            </div>
                            {isSuperAdmin && (
                              <button
                                type="button"
                                disabled={mutating || !csrfToken}
                                className="tiny-pill tiny-pill-muted"
                                style={{ cursor: "pointer", fontSize: "0.72rem" }}
                                onClick={() => {
                                  const nextAllowed = !allAllowed;
                                  applyCells(
                                    cells.map((c) => ({ ...c, allowed: nextAllowed })),
                                    `${nextAllowed ? "Enabled" : "Cleared"} all ${label} permissions on ${activeRole.display_name}.`
                                  );
                                }}
                              >
                                {allAllowed ? "Clear" : "Enable All"}
                              </button>
                            )}
                          </div>
                          <div className="action-row" style={{ flexWrap: "wrap", gap: "0.35rem" }}>
                            {cells.map((cell) => (
                              <button
                                key={`${cell.module_key}:${cell.action_key}`}
                                type="button"
                                disabled={!isSuperAdmin || mutating || !csrfToken}
                                className={cell.allowed ? "tiny-pill" : "tiny-pill tiny-pill-muted"}
                                style={{
                                  cursor: isSuperAdmin ? "pointer" : "default",
                                  opacity: cell.allowed ? 1 : 0.55,
                                }}
                                onClick={() =>
                                  applyCells(
                                    [{ ...cell, allowed: !cell.allowed }],
                                    `Updated ${label} (${formatAction(cell.action_key)}) on ${activeRole.display_name}.`
                                  )
                                }
                              >
                                {formatAction(cell.action_key)} {cell.allowed ? "✓" : "✕"}
                              </button>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                );
              })()}
              {!isSuperAdmin && (
                <p className="muted-line" style={{ marginTop: "0.4rem" }}>
                  Read-only: only the designated Super Admin can modify role permission matrices.
                </p>
              )}
            </div>
          )}

          {isAdmin && (
            <div className="sub-card" style={{ marginTop: "1rem" }}>
              {(() => {
                const MODULE_LABELS: Record<string, string> = {
                  collection: "Collection & Feeds",
                  analysis: "Analysis & Intel",
                  hunting: "Hunting Room",
                  reporting: "Report Studio",
                  ai_assistant: "AI Assistant",
                  system: "System & Admin",
                };
                const formatAction = (act: string) =>
                  act
                    .split("_")
                    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
                    .join(" ");
                const targetMember = members.find((m) => m.id === ovrUserId);

                return (
                  <>
                    <div className="sub-card-header" style={{ marginBottom: "0.55rem" }}>
                      <h3 className="sub-card-title">Per-User Grant / Revoke Override</h3>
                      <div style={{ display: "inline-flex", gap: "0.35rem" }} role="group" aria-label="Override effect">
                        <button
                          type="button"
                          className={ovrEffect === "grant" ? "tiny-pill" : "tiny-pill tiny-pill-muted"}
                          style={{ cursor: "pointer", opacity: ovrEffect === "grant" ? 1 : 0.6 }}
                          onClick={() => setOvrEffect("grant")}
                        >
                          Grant ✓
                        </button>
                        <button
                          type="button"
                          className={ovrEffect === "revoke" ? "tiny-pill" : "tiny-pill tiny-pill-muted"}
                          style={{ cursor: "pointer", opacity: ovrEffect === "revoke" ? 1 : 0.6 }}
                          onClick={() => setOvrEffect("revoke")}
                        >
                          Revoke ✕
                        </button>
                      </div>
                    </div>

                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))",
                        gap: "0.5rem",
                        alignItems: "end",
                      }}
                    >
                      <label style={{ display: "flex", flexDirection: "column", gap: "0.2rem", fontSize: "0.76rem" }}>
                        <span className="muted-line">Target User</span>
                        <select
                          aria-label="Override target user"
                          className="filter-input compact-select"
                          value={ovrUserId}
                          onChange={(e) => setOvrUserId(e.target.value)}
                        >
                          <option value="">Select user...</option>
                          {members.map((m) => (
                            <option key={m.id} value={m.id}>
                              {m.email}
                            </option>
                          ))}
                        </select>
                      </label>

                      <label style={{ display: "flex", flexDirection: "column", gap: "0.2rem", fontSize: "0.76rem" }}>
                        <span className="muted-line">Module</span>
                        <select
                          aria-label="Override module"
                          className="filter-input compact-select"
                          value={ovrModule}
                          onChange={(e) => setOvrModule(e.target.value)}
                        >
                          {Object.entries(MODULE_LABELS).map(([mod, label]) => (
                            <option key={mod} value={mod}>
                              {label}
                            </option>
                          ))}
                        </select>
                      </label>

                      <label style={{ display: "flex", flexDirection: "column", gap: "0.2rem", fontSize: "0.76rem" }}>
                        <span className="muted-line">Action</span>
                        <select
                          aria-label="Override action"
                          className="filter-input compact-select"
                          value={ovrAction}
                          onChange={(e) => setOvrAction(e.target.value)}
                        >
                          {[
                            "view",
                            "create",
                            "edit",
                            "delete",
                            "approve",
                            "export",
                            "share",
                            "manage_users",
                            "manage_settings",
                          ].map((act) => (
                            <option key={act} value={act}>
                              {formatAction(act)}
                            </option>
                          ))}
                        </select>
                      </label>

                      <label style={{ display: "flex", flexDirection: "column", gap: "0.2rem", fontSize: "0.76rem" }}>
                        <span className="muted-line">Reason (optional)</span>
                        <input
                          type="text"
                          className="filter-input"
                          placeholder="e.g., Temporary audit access"
                          value={ovrReason}
                          onChange={(e) => setOvrReason(e.target.value)}
                        />
                      </label>

                      <button
                        type="button"
                        className="action-btn action-btn-secondary"
                        disabled={mutating || !ovrUserId || !csrfToken}
                        onClick={() => {
                          if (!ovrUserId || !csrfToken) return;
                          setMutating(true);
                          void setUserPermissionOverride(
                            ovrUserId,
                            {
                              module_key: ovrModule,
                              action_key: ovrAction,
                              effect: ovrEffect,
                              reason: ovrReason.trim() || null,
                            },
                            csrfToken
                          )
                            .then(() => {
                              setNoticeMessage(
                                `Applied ${ovrEffect.toUpperCase()} override (${MODULE_LABELS[ovrModule] ?? ovrModule} · ${formatAction(ovrAction)}) for ${targetMember?.email ?? "user"}.`
                              );
                              setOvrReason("");
                            })
                            .catch((err: unknown) => {
                              setErrorMessage(
                                err instanceof UsersApiError ? err.message : "Override failed."
                              );
                            })
                            .finally(() => setMutating(false));
                        }}
                      >
                        Apply {ovrEffect === "grant" ? "Grant" : "Revoke"}
                      </button>
                    </div>

                    {targetMember && (
                      <p className="muted-line" style={{ marginTop: "0.45rem", fontSize: "0.78rem" }}>
                        Preview: <strong>{ovrEffect.toUpperCase()}</strong>{" "}
                        <strong>{MODULE_LABELS[ovrModule] ?? ovrModule}</strong> ·{" "}
                        <strong>{formatAction(ovrAction)}</strong> for {targetMember.email}
                      </p>
                    )}
                  </>
                );
              })()}
            </div>
          )}

          {(teams.length > 0 || isAdmin) && (
            <div className="sub-card" style={{ marginTop: "1rem" }}>
              <h3 className="sub-card-title">Teams ({teams.length})</h3>
              {isAdmin && (
                <div className="action-row" style={{ marginBottom: "0.5rem" }}>
                  <input
                    type="text"
                    className="filter-input"
                    placeholder="New team name"
                    value={newTeamName}
                    onChange={(e) => setNewTeamName(e.target.value)}
                  />
                  <button
                    type="button"
                    className="action-btn action-btn-secondary"
                    disabled={mutating || !newTeamName.trim() || !csrfToken}
                    onClick={() => {
                      if (!newTeamName.trim() || !csrfToken) return;
                      setMutating(true);
                      void createOrgTeam(newTeamName.trim(), null, csrfToken)
                        .then((created) => {
                          setTeams((prev) => [...prev, created]);
                          setNewTeamName("");
                          setNoticeMessage(`Created team "${created.name}".`);
                        })
                        .catch((err: unknown) => {
                          setErrorMessage(
                            err instanceof UsersApiError ? err.message : "Create team failed."
                          );
                        })
                        .finally(() => setMutating(false));
                    }}
                  >
                    Create Team
                  </button>
                </div>
              )}
              {teams.length > 0 && (
                <div className="action-row" style={{ flexWrap: "wrap", gap: "0.35rem" }}>
                  {teams.map((t) => (
                    <span key={t.id} className="tiny-pill tiny-pill-muted">
                      {t.name} ({t.members.length})
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {isAdmin && (
            <form className="auth-form invite-block" onSubmit={(e) => void handleInvite(e)}>
              <h3 className="sub-card-title">Invite Organization Member</h3>
              <div className="form-grid">
                <label className="form-field">
                  <span>Display Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    value={inviteName}
                    onChange={(e) => setInviteName(e.target.value)}
                    required
                    minLength={2}
                  />
                </label>
                <label className="form-field">
                  <span>Email</span>
                  <input
                    type="email"
                    className="filter-input"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    required
                  />
                </label>
                <label className="form-field">
                  <span>Role</span>
                  <select
                    className="filter-input"
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value as UserRole)}
                  >
                    <option value="analyst">analyst</option>
                    <option value="viewer">viewer</option>
                    <option value="admin">admin</option>
                  </select>
                </label>
                <label className="form-field">
                  <span>Initial Password (min 12 chars)</span>
                  <input
                    type="password"
                    className="filter-input"
                    autoComplete="new-password"
                    value={invitePassword}
                    onChange={(e) => setInvitePassword(e.target.value)}
                    required
                    minLength={12}
                  />
                </label>
              </div>
              <div className="action-row">
                <button type="submit" className="action-btn" disabled={mutating}>
                  {mutating ? "Adding..." : "Invite Member"}
                </button>
              </div>
            </form>
          )}
        </>
      )}

      {pendingAction && (
        <div className="modal-backdrop" role="presentation">
          <div
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="confirm-dialog-title"
          >
            <h3 id="confirm-dialog-title" className="panel-title">
              Confirm Member Change
            </h3>
            <p className="panel-subtitle">
              {pendingAction.kind === "role"
                ? `Change role for ${pendingAction.user.email} from ${pendingAction.user.role} to ${pendingAction.nextRole}? Demoting revokes all active sessions immediately.`
                : pendingAction.nextActive
                  ? `Re-activate account ${pendingAction.user.email}?`
                  : `Deactivate account ${pendingAction.user.email}? All active sessions will be revoked immediately.`}
            </p>
            <div className="action-row">
              <button
                type="button"
                className="action-btn"
                onClick={() => void confirmPendingAction()}
                disabled={mutating}
              >
                {mutating ? "Applying..." : "Confirm Change"}
              </button>
              <button
                type="button"
                className="action-btn action-btn-secondary"
                onClick={() => setPendingAction(null)}
                disabled={mutating}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
