export type AnalystTimezone = "IST" | "UTC";

const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

const EVENT_LABELS: Record<string, string> = {
  case_cloned: "Case Cloned",
  case_created: "Case Created",
  case_updated: "Case Updated",
  case_closed: "Case Closed",
  case_reopened: "Case Reopened",
  status_changed: "Status Changed",
  custom_artifact: "Custom Artifact",
  analyst_note: "Analyst Note",
  analyst_hypothesis: "Analyst Hypothesis",
  pivot_executed: "Pivot Executed",
  node_added: "Node Added",
  evidence_added: "Evidence Added",
  preservation_updated: "Preservation Updated",
  report_created: "Report Created",
  manual_pivot: "Manual Pivot",
};

/**
 * Format an ISO timestamp into readable `"DD MMM YYYY · HH:mm IST/UTC"`.
 * Never returns raw ISO strings; returns `"—"` for null/undefined/invalid values.
 */
export function formatAnalystTimestamp(
  iso: string | null | undefined,
  zone: AnalystTimezone = "IST"
): string {
  if (!iso || typeof iso !== "string") return "—";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return "—";

  const tz = zone === "UTC" ? "UTC" : "Asia/Kolkata";
  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: tz,
    day: "2-digit",
    month: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).formatToParts(parsed);

  const pick = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((p) => p.type === type)?.value ?? "";
  const day = pick("day");
  const monthIdx = Math.max(0, Math.min(11, Number(pick("month")) - 1));
  const month = MONTHS[monthIdx];
  const year = pick("year");
  const hour = pick("hour") === "24" ? "00" : pick("hour");
  const minute = pick("minute");

  return `${day} ${month} ${year} · ${hour}:${minute} ${zone}`;
}

/** Convert backend snake_case audit/hunt enum codes into human-readable analyst labels. */
export function formatEventLabel(raw: string | null | undefined): string {
  if (!raw || typeof raw !== "string") return "—";
  const key = raw.trim().toLowerCase();
  if (!key) return "—";
  if (key in EVENT_LABELS) return EVENT_LABELS[key];
  return key
    .split(/[_\s-]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}
