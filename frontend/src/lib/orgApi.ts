import { getFrontendEnv } from "./env";
import { ApiClientError } from "./apiClient";

export interface OrgRequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  body?: unknown;
  csrfToken?: string | null;
}

export async function orgApiRequest<T>(
  path: string,
  options: OrgRequestOptions = {}
): Promise<T> {
  const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

  const method = options.method ?? "GET";
  const headers = new Headers({ Accept: "application/json" });
  if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && options.csrfToken) {
    headers.set("X-CSRF-Token", options.csrfToken);
  }

  try {
    const response = await globalThis.fetch(`${apiBaseUrl}${normalizedPath}`, {
      method,
      headers,
      credentials: "include",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
    });

    if (response.status === 204) {
      return undefined as T;
    }

    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      throw new ApiClientError("Backend returned invalid JSON.", "parse", response.status);
    }

    if (!response.ok) {
      const errObj = parsed as { detail?: string; error?: { message?: string } } | null;
      const msg =
        errObj?.error?.message ??
        (typeof errObj?.detail === "string" ? errObj.detail : `Request failed (HTTP ${response.status})`);
      throw new ApiClientError(msg, "http", response.status, parsed);
    }

    return parsed as T;
  } catch (err: unknown) {
    if (err instanceof ApiClientError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Request timed out.", "timeout");
    }
    throw new ApiClientError("Unable to reach backend API.", "network");
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}
