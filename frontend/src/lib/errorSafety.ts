const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const TRACEBACK_RE = /traceback|sqlalchemy|psycopg|operationalerror|integrityerror|syntax error/i;

/**
 * Scrub internal UUIDs, stack traces, and raw ORM/DB payloads from user-facing error messages.
 */
export function sanitizeUserError(raw: unknown, fallback = "The request could not be completed."): string {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  if (TRACEBACK_RE.test(trimmed)) return fallback;
  const cleaned = trimmed.replace(UUID_RE, "").replace(/\s{2,}/g, " ").trim();
  return cleaned || fallback;
}

export function extractSafeApiError(body: unknown, status: number, fallbackPrefix = "Request"): string {
  const fallback = `${fallbackPrefix} failed (HTTP ${status}).`;
  if (body && typeof body === "object") {
    if (
      "error" in body &&
      body.error &&
      typeof body.error === "object" &&
      "message" in body.error &&
      typeof body.error.message === "string"
    ) {
      return sanitizeUserError(body.error.message, fallback);
    }
    if ("detail" in body) {
      if (typeof body.detail === "string") {
        return sanitizeUserError(body.detail, fallback);
      }
      if (Array.isArray(body.detail) && body.detail.length > 0) {
        const first = body.detail[0] as { msg?: string };
        if (typeof first?.msg === "string") {
          return sanitizeUserError(first.msg, fallback);
        }
      }
    }
  }
  return fallback;
}
