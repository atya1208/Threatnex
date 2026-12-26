export type DisplayTimezone = "IST" | "UTC";

const IST_FORMATTER = new Intl.DateTimeFormat("en-IN", {
  timeZone: "Asia/Kolkata",
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

const IST_COMPACT_FORMATTER = new Intl.DateTimeFormat("en-IN", {
  timeZone: "Asia/Kolkata",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

const UTC_FORMATTER = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

const UTC_COMPACT_FORMATTER = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

/** Format an ISO timestamp in IST (`Asia/Kolkata`) or UTC with null/invalid guards. */
export function formatTimestamp(
  raw: string | null | undefined,
  tz: DisplayTimezone = "IST",
  options?: { compact?: boolean; fallback?: string }
): string {
  const fallback = options?.fallback ?? "Not provided";
  if (!raw || typeof raw !== "string") return fallback;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return fallback;
  const compact = Boolean(options?.compact);
  if (tz === "IST") {
    return `${compact ? IST_COMPACT_FORMATTER.format(parsed) : IST_FORMATTER.format(parsed)} IST`;
  }
  return `${compact ? UTC_COMPACT_FORMATTER.format(parsed) : UTC_FORMATTER.format(parsed)} UTC`;
}

/** Return true if timestamp's YYYY-MM-DD (in local/ISO UTC date) falls within `[fromDate, toDate]`. */
export function isTimestampInDateRange(
  raw: string | null | undefined,
  fromDate: string,
  toDate: string
): boolean {
  if (!fromDate && !toDate) return true;
  if (!raw) return false;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return false;
  const day = parsed.toISOString().slice(0, 10);
  if (fromDate && day < fromDate) return false;
  if (toDate && day > toDate) return false;
  return true;
}
