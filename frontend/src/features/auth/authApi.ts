import { getFrontendEnv } from "../../lib/env";
import type {
  AuthSessionResponse,
  AuthStatusResponse,
  BootstrapPayload,
  LoginPayload,
} from "./types";

export class AuthApiError extends Error {
  public readonly statusCode?: number;
  public readonly code?: string;

  constructor(message: string, statusCode?: number, code?: string) {
    super(message);
    this.name = "AuthApiError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

async function authFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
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
      const message =
        errObj?.error?.message ??
        (typeof errObj?.detail === "string" ? errObj.detail : `Request failed (HTTP ${response.status}).`);
      throw new AuthApiError(message, response.status, errObj?.error?.code);
    }

    return body as T;
  } catch (err: unknown) {
    if (err instanceof AuthApiError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new AuthApiError("Authentication request timed out.");
    }
    throw new AuthApiError("Unable to reach the THREATNEX authentication endpoint.");
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}

export function fetchAuthStatus(): Promise<AuthStatusResponse> {
  return authFetch<AuthStatusResponse>("/auth/status", { method: "GET" });
}

export function submitBootstrap(payload: BootstrapPayload): Promise<AuthSessionResponse> {
  return authFetch<AuthSessionResponse>("/auth/bootstrap", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function submitLogin(payload: LoginPayload): Promise<AuthSessionResponse> {
  return authFetch<AuthSessionResponse>("/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function submitLogout(csrfToken: string): Promise<{ authenticated: boolean; logged_out: boolean }> {
  return authFetch<{ authenticated: boolean; logged_out: boolean }>("/auth/logout", {
    method: "POST",
    headers: { "X-CSRF-Token": csrfToken },
  });
}
