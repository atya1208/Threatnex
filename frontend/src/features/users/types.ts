export type UserRole = "admin" | "analyst" | "viewer";

export interface OrgUser {
  id: string;
  email: string;
  display_name: string | null;
  role: UserRole;
  organization_id: string | null;
  is_active: boolean;
  is_super_admin?: boolean;
  custom_role_id?: string | null;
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

export interface RolePermissionCell {
  module_key: string;
  action_key: string;
  allowed: boolean;
}

export interface CustomRoleItem {
  id: string;
  role_key: string;
  display_name: string;
  rank: number;
  is_system_starter: boolean;
  is_active: boolean;
  permissions: RolePermissionCell[];
}

export interface PermissionOverridePayload {
  module_key: string;
  action_key: string;
  effect: "grant" | "revoke";
  reason?: string | null;
  expires_at?: string | null;
}

export interface TeamItem {
  id: string;
  name: string;
  description: string | null;
  members: Array<{ id: string; team_id: string; user_id: string; team_role: "lead" | "member" }>;
}
