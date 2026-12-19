import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { AuthUser } from "../auth/types";
import type { OrgUser, UserRole } from "./types";
import {
  UsersApiError,
  fetchOrgUsers,
  inviteOrgUser,
  updateOrgUserRole,
  updateOrgUserStatus,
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

  const loadMembers = useCallback(async () => {
    if (!currentUser || !canRead) {
      setMembers([]);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    try {
      const list = await fetchOrgUsers();
      if (!isMountedRef.current) return;
      setMembers(list);
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof UsersApiError ? err.message : "Failed to load members.");
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser, canRead]);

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
            User &amp; Role Management (M04)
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
                        <div className="mono-strong">{member.display_name ?? member.email}</div>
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
