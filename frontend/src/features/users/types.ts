export type UserRole = "admin" | "analyst" | "viewer";

export interface OrgUser {
  id: string;
  email: string;
  display_name: string | null;
  role: UserRole;
  organization_id: string | null;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface InviteUserPayload {
  display_name: string;
  email: string;
  role: UserRole;
  initial_password: string;
}

export interface UserMutationResponse {
  user: OrgUser;
  sessions_revoked: number;
}
