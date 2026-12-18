export interface FrontendEnv {
  apiBaseUrl: string;
  apiTimeoutMs: number;
}

export function getFrontendEnv(): FrontendEnv {
  const rawBase = import.meta.env.VITE_API_BASE_URL;
  const apiBaseUrl =
    typeof rawBase === "string" && rawBase.trim().length > 0
      ? rawBase.trim().replace(/\/+$/, "")
      : "/api/v1";

  const parsedTimeout = Number(import.meta.env.VITE_API_TIMEOUT_MS);
  const apiTimeoutMs =
    Number.isFinite(parsedTimeout) && parsedTimeout >= 500 ? parsedTimeout : 5000;

  return { apiBaseUrl, apiTimeoutMs };
}
