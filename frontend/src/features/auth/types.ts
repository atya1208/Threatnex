export interface AuthUser {
  id: string;
  email: string;
  display_name: string | null;
  role?: "admin" | "analyst" | "viewer";
  organization_id: string | null;
  is_active: boolean;
  last_login_at: string | null;
}

export interface AuthStatusResponse {
  configured: boolean;
  bootstrapped: boolean;
  authenticated: boolean;
  user: AuthUser | null;
  csrf_token: string | null;
}

export interface AuthSessionResponse {
  authenticated: boolean;
  user: AuthUser;
  csrf_token: string;
}

export interface LoginPayload {
  email: string;
  password: string;
}

export interface BootstrapPayload {
  organization_name: string;
  organization_slug: string;
  display_name: string;
  email: string;
  password: string;
}
