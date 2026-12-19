import { getFrontendEnv } from "../../lib/env";
import type { InviteUserPayload, OrgUser, UserMutationResponse, UserRole } from "./types";

export class UsersApiError extends Error {
  public readonly statusCode?: number;
  public readonly code?: string;

  constructor(message: string, statusCode?: number, code?: string) {
    super(message);
    this.name = "UsersApiError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

async function usersFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

  try {
    const headers = new Headers(options.headers);
    headers.set("Accept", "application/json");
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const response = await globalThis.fetch(`${apiBaseUrl}${path}`, {
      ...options,
      headers,
      credentials: "include",
      signal: controller.signal,
    });

    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }

    if (!response.ok) {
      const errObj = body as { error?: { code?: string; message?: string }; detail?: string } | null;
      const msg =
        errObj?.error?.message ??
        (typeof errObj?.detail === "string" ? errObj.detail : `Request failed (HTTP ${response.status}).`);
      throw new UsersApiError(msg, response.status, errObj?.error?.code);
    }

    return body as T;
  } catch (err: unknown) {
    if (err instanceof UsersApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new UsersApiError("User management request timed out.");
    }
    throw new UsersApiError("Unable to reach the THREATNEX user management endpoint.");
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}

export function fetchOrgUsers(): Promise<OrgUser[]> {
  return usersFetch<OrgUser[]>("/users", { method: "GET" });
}

export function inviteOrgUser(payload: InviteUserPayload, csrfToken: string): Promise<OrgUser> {
  return usersFetch<OrgUser>("/users", {
    method: "POST",
    headers: { "X-CSRF-Token": csrfToken },
    body: JSON.stringify(payload),
  });
}

export function updateOrgUserRole(
  userId: string,
  role: UserRole,
  csrfToken: string
): Promise<UserMutationResponse> {
  return usersFetch<UserMutationResponse>(`/users/${encodeURIComponent(userId)}/role`, {
    method: "PATCH",
    headers: { "X-CSRF-Token": csrfToken },
    body: JSON.stringify({ role }),
  });
}

export function updateOrgUserStatus(
  userId: string,
  isActive: boolean,
  csrfToken: string
): Promise<UserMutationResponse> {
  return usersFetch<UserMutationResponse>(`/users/${encodeURIComponent(userId)}/status`, {
    method: "PATCH",
    headers: { "X-CSRF-Token": csrfToken },
    body: JSON.stringify({ is_active: isActive }),
  });
}
