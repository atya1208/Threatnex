import { getFrontendEnv } from "./env";

export class ApiClientError extends Error {
  public readonly kind: "network" | "timeout" | "http" | "parse";
  public readonly statusCode?: number;
  public readonly body?: unknown;

  constructor(
    message: string,
    kind: "network" | "timeout" | "http" | "parse",
    statusCode?: number,
    body?: unknown
  ) {
    super(message);
    this.name = "ApiClientError";
    this.kind = kind;
    this.statusCode = statusCode;
    this.body = body;
  }
}

export interface ApiJsonResponse<T> {
  statusCode: number;
  ok: boolean;
  data: T;
}

export async function fetchApiResponse<T>(path: string): Promise<ApiJsonResponse<T>> {
  const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const url = `${apiBaseUrl}${normalizedPath}`;

  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);

  try {
    const response = await globalThis.fetch(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });

    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new ApiClientError("Backend returned invalid JSON.", "parse", response.status);
    }

    return {
      statusCode: response.status,
      ok: response.ok,
      data: parsed as T,
    };
  } catch (error: unknown) {
    if (error instanceof ApiClientError) {
      throw error;
    }
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new ApiClientError("Backend request timed out.", "timeout");
    }
    throw new ApiClientError("Unable to reach backend service.", "network");
  } finally {
    globalThis.clearTimeout(timeoutId);
  }
}

export async function fetchApiJson<T>(path: string): Promise<T> {
  const result = await fetchApiResponse<T>(path);
  if (!result.ok) {
    throw new ApiClientError(
      `Backend returned HTTP ${result.statusCode}`,
      "http",
      result.statusCode,
      result.data
    );
  }
  return result.data;
}
