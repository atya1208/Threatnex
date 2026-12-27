import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  readPrefersReducedMotion,
  type BackgroundEffect,
  type ReducedMotionOverride,
} from "../../components/ui/SnowCanvas";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

export interface UserPreferences {
  theme: "dark" | "light";
  timezone: string;
  density: "default" | "compact";
  auto_defang_iocs: boolean;
  ai_assistant_enabled: boolean;
  background_effect: BackgroundEffect;
  reduced_motion_override: ReducedMotionOverride;
  preferred_sectors?: string[];
  preferred_regions?: string[];
}

const QUICK_INTEREST_SECTORS = [
  "defence",
  "government",
  "bfsi",
  "telecom",
  "energy",
  "healthcare",
  "education",
  "manufacturing",
];
const QUICK_INTEREST_REGIONS = ["india", "south_asia", "apac", "global"];

function parseSlugList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const slug = part.trim().toLowerCase();
    if (slug && !seen.has(slug) && out.length < 20) {
      seen.add(slug);
      out.push(slug);
    }
  }
  return out;
}

export interface BrandConfig {
  showLogo: boolean;
  brandName: string;
  customLogoUrl: string;
}

interface SettingsViewProps {
  currentUser: AuthUser | null;
  csrfToken: string | null;
  onPreferencesApplied?: (prefs: UserPreferences) => void;
  brandConfig?: BrandConfig;
  onBrandConfigChange?: (next: BrandConfig) => void;
}

const COMMON_TIMEZONES = [
  "UTC",
  "Asia/Kolkata",
  "America/New_York",
  "America/Los_Angeles",
  "Europe/London",
  "Europe/Berlin",
  "Asia/Singapore",
  "Asia/Tokyo",
];

export function SettingsView({
  currentUser,
  csrfToken,
  onPreferencesApplied,
  brandConfig,
  onBrandConfigChange,
}: SettingsViewProps) {
  const isMountedRef = useRef(true);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [timezone, setTimezone] = useState("UTC");
  const [density, setDensity] = useState<"default" | "compact">("default");
  const [autoDefang, setAutoDefang] = useState(true);
  const [aiEnabled, setAiEnabled] = useState(false);
  const [backgroundEffect, setBackgroundEffect] = useState<BackgroundEffect>("none");
  const [motionOverride, setMotionOverride] = useState<ReducedMotionOverride>("system");
  const [preferredSectorsText, setPreferredSectorsText] = useState("");
  const [preferredRegionsText, setPreferredRegionsText] = useState("");
  const osReduced = readPrefersReducedMotion();

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [licenseInfo, setLicenseInfo] = useState<{
    valid: boolean;
    mode: string;
    client_name: string;
    plan: string;
    max_users: number;
    expires_at: string | null;
  } | null>(null);
  const [licenseTokenInput, setLicenseTokenInput] = useState("");
  const [activatingLicense, setActivatingLicense] = useState(false);

  useEffect(() => {
    if (!currentUser) return;
    const { apiBaseUrl } = getFrontendEnv();
    void globalThis
      .fetch(`${apiBaseUrl}/license/status`, { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (
          isMountedRef.current &&
          data &&
          typeof data === "object" &&
          typeof (data as { plan?: unknown }).plan === "string"
        ) {
          setLicenseInfo(data);
        }
      })
      .catch(() => {});
  }, [currentUser]);

  const handleActivateLicense = async () => {
    if (!csrfToken || !licenseTokenInput.trim()) return;
    setActivatingLicense(true);
    setErrorMessage(null);
    setSavedNotice(null);
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/license/activate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({ license_token: licenseTokenInput.trim() }),
      });
      const body = await resp.json().catch(() => null);
      if (!resp.ok) {
        const msg =
          body && typeof body === "object" && "detail" in body
            ? String((body as { detail: unknown }).detail)
            : `License activation failed (HTTP ${resp.status}).`;
        throw new Error(msg);
      }
      if (!isMountedRef.current) return;
      setLicenseInfo(body);
      setLicenseTokenInput("");
      setSavedNotice("Offline Ed25519 license activated.");
    } catch (err: unknown) {
      if (isMountedRef.current) {
        setErrorMessage(err instanceof Error ? err.message : "License activation failed.");
      }
    } finally {
      if (isMountedRef.current) setActivatingLicense(false);
    }
  };

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const loadSettings = useCallback(async () => {
    if (!currentUser) return;
    setLoading(true);
    setErrorMessage(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/settings/me`, {
        method: "GET",
        headers: { Accept: "application/json" },
        credentials: "include",
        signal: controller.signal,
      });
      if (!resp.ok) throw new Error(`Failed to load settings (HTTP ${resp.status}).`);
      const data = (await resp.json()) as UserPreferences;
      if (!isMountedRef.current) return;
      setTheme(data.theme);
      setTimezone(data.timezone);
      setDensity(data.density);
      setAutoDefang(data.auto_defang_iocs);
      setAiEnabled(data.ai_assistant_enabled);
      setBackgroundEffect(data.background_effect ?? "none");
      setMotionOverride(data.reduced_motion_override ?? "system");
      setPreferredSectorsText((data.preferred_sectors ?? []).join(", "));
      setPreferredRegionsText((data.preferred_regions ?? []).join(", "));
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Unable to load preferences.");
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setLoading(false);
    }
  }, [currentUser]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (!csrfToken) {
      setErrorMessage("Missing CSRF token. Sign in again to save settings.");
      return;
    }
    setSaving(true);
    setErrorMessage(null);
    setSavedNotice(null);
    const { apiBaseUrl, apiTimeoutMs } = getFrontendEnv();
    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort(), apiTimeoutMs);
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/settings/me`, {
        method: "PATCH",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          theme,
          timezone,
          density,
          auto_defang_iocs: autoDefang,
          ai_assistant_enabled: aiEnabled,
          background_effect: backgroundEffect,
          reduced_motion_override: motionOverride,
          preferred_sectors: parseSlugList(preferredSectorsText),
          preferred_regions: parseSlugList(preferredRegionsText),
        }),
        signal: controller.signal,
      });
      const body = (await resp.json().catch(() => null)) as
        | UserPreferences
        | { detail?: unknown; error?: { message?: string } }
        | null;
      if (!resp.ok) {
        const msg =
          (body && "error" in body && body.error?.message) ||
          (body && "detail" in body && typeof body.detail === "string" ? body.detail : null) ||
          `Unable to save settings (HTTP ${resp.status}).`;
        throw new Error(msg);
      }
      const saved = body as UserPreferences;
      if (!isMountedRef.current) return;
      setTheme(saved.theme);
      setTimezone(saved.timezone);
      setDensity(saved.density);
      setAutoDefang(saved.auto_defang_iocs);
      setAiEnabled(saved.ai_assistant_enabled);
      setBackgroundEffect(saved.background_effect ?? "none");
      setMotionOverride(saved.reduced_motion_override ?? "system");
      setPreferredSectorsText((saved.preferred_sectors ?? []).join(", "));
      setPreferredRegionsText((saved.preferred_regions ?? []).join(", "));
      onPreferencesApplied?.(saved);
      setSavedNotice("Preferences saved.");
    } catch (err: unknown) {
      if (!isMountedRef.current) return;
      setErrorMessage(err instanceof Error ? err.message : "Failed to save settings.");
    } finally {
      globalThis.clearTimeout(timeoutId);
      if (isMountedRef.current) setSaving(false);
    }
  };

  const snowSuppressedByOs =
    backgroundEffect === "snow" && motionOverride === "system" && osReduced;

  return (
    <section
      className="status-card"
      aria-labelledby="settings-heading"
      style={{ maxWidth: "1200px", margin: "0 auto", width: "100%" }}
    >
      <div className="status-header">
        <div>
          <h2 id="settings-heading" className="panel-title">
            User Settings
          </h2>
          <p className="panel-subtitle">
            Persisted analyst preferences (theme, IANA timezone, density, ambient motion, IOC
            defanging, optional AI off by default). Zero secrets or tokens stored in browser storage.
          </p>
        </div>
      </div>

      {!currentUser && <p className="muted-line">Sign in to manage personal preferences.</p>}

      {errorMessage && (
        <div className="error-box" role="alert">
          <strong>Settings Error:</strong> {errorMessage}
        </div>
      )}

      {savedNotice && (
        <div className="ok-box" role="status">
          {savedNotice}
        </div>
      )}

      {currentUser && (
        <form className="auth-form" onSubmit={(e) => void handleSave(e)}>
          <div className="form-grid">
            <label className="form-field">
              <span>Theme</span>
              <select
                className="filter-input"
                value={theme}
                disabled={loading || saving}
                onChange={(e) => setTheme(e.target.value as "dark" | "light")}
              >
                <option value="dark">dark</option>
                <option value="light">light</option>
              </select>
            </label>

            <label className="form-field">
              <span>Density</span>
              <select
                className="filter-input"
                value={density}
                disabled={loading || saving}
                onChange={(e) => setDensity(e.target.value as "default" | "compact")}
              >
                <option value="default">default</option>
                <option value="compact">compact</option>
              </select>
            </label>

            <label className="form-field form-field-wide">
              <span>Timezone (IANA)</span>
              <input
                type="text"
                list="threatnex-timezones"
                className="filter-input"
                value={timezone}
                disabled={loading || saving}
                onChange={(e) => setTimezone(e.target.value)}
                required
              />
              <datalist id="threatnex-timezones">
                {COMMON_TIMEZONES.map((tz) => (
                  <option key={tz} value={tz} />
                ))}
              </datalist>
            </label>
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Motion &amp; Ambient Background</h3>
            <div className="form-grid">
              <label className="form-field">
                <span>Background Effect</span>
                <select
                  className="filter-input"
                  value={backgroundEffect}
                  disabled={loading || saving}
                  onChange={(e) => setBackgroundEffect(e.target.value as BackgroundEffect)}
                >
                  <option value="none">Off</option>
                  <option value="snow">Subtle Snow</option>
                </select>
              </label>

              <label className="form-field">
                <span>Motion Preference</span>
                <select
                  className="filter-input"
                  value={motionOverride}
                  disabled={loading || saving}
                  onChange={(e) => setMotionOverride(e.target.value as ReducedMotionOverride)}
                >
                  <option value="system">Follow System</option>
                  <option value="reduce">Reduce Motion</option>
                  <option value="allow">Allow Motion</option>
                </select>
              </label>
            </div>

            {snowSuppressedByOs ? (
              <p className="info-box" role="note">
                Your OS reports <code>prefers-reduced-motion: reduce</code>, so the subtle snow
                effect is automatically suppressed while Motion Preference is set to Follow System.
              </p>
            ) : (
              <p className="muted-line">
                Low-resource ambient canvas (&lt;= 32 slow particles, pauses when tab is hidden,
                disabled by default).
              </p>
            )}
          </div>

          <div className="sub-card">
            <h3 className="sub-card-title">Analyst Intelligence Interests (P4)</h3>
            <div className="form-grid">
              <label className="form-field form-field-wide">
                <span>Preferred Sectors (comma-separated, max 20)</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="defence, government, bfsi"
                  value={preferredSectorsText}
                  disabled={loading || saving}
                  onChange={(e) => setPreferredSectorsText(e.target.value)}
                />
              </label>
              <label className="form-field form-field-wide">
                <span>Preferred Regions (comma-separated, max 20)</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="india, south_asia, global"
                  value={preferredRegionsText}
                  disabled={loading || saving}
                  onChange={(e) => setPreferredRegionsText(e.target.value)}
                />
              </label>
            </div>
            <div className="flag-row">
              {QUICK_INTEREST_SECTORS.map((sec) => {
                const active = parseSlugList(preferredSectorsText).includes(sec);
                return (
                  <button
                    key={sec}
                    type="button"
                    className={`tab-btn ${active ? "tab-btn-active" : ""}`}
                    onClick={() => {
                      const current = parseSlugList(preferredSectorsText);
                      const next = active
                        ? current.filter((x) => x !== sec)
                        : [...current, sec].slice(0, 20);
                      setPreferredSectorsText(next.join(", "));
                    }}
                  >
                    {sec}
                  </button>
                );
              })}
              {QUICK_INTEREST_REGIONS.map((reg) => {
                const active = parseSlugList(preferredRegionsText).includes(reg);
                return (
                  <button
                    key={reg}
                    type="button"
                    className={`tab-btn ${active ? "tab-btn-active" : ""}`}
                    onClick={() => {
                      const current = parseSlugList(preferredRegionsText);
                      const next = active
                        ? current.filter((x) => x !== reg)
                        : [...current, reg].slice(0, 20);
                      setPreferredRegionsText(next.join(", "));
                    }}
                  >
                    {reg}
                  </button>
                );
              })}
            </div>
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={autoDefang}
              disabled={loading || saving}
              onChange={(e) => setAutoDefang(e.target.checked)}
            />
            <span>Auto-defang IOCs when displaying indicators</span>
          </label>

          <div className="sub-card">
            <h3 className="sub-card-title">Analyst Intelligence Interests (P4)</h3>
            <div className="form-grid">
              <label className="form-field form-field-wide">
                <span>Preferred Sectors (comma-separated, max 20)</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="defence, government, bfsi"
                  value={preferredSectorsText}
                  disabled={loading || saving}
                  onChange={(e) => setPreferredSectorsText(e.target.value)}
                />
              </label>
              <label className="form-field form-field-wide">
                <span>Preferred Regions (comma-separated, max 20)</span>
                <input
                  type="text"
                  className="filter-input"
                  placeholder="india, south_asia, global"
                  value={preferredRegionsText}
                  disabled={loading || saving}
                  onChange={(e) => setPreferredRegionsText(e.target.value)}
                />
              </label>
            </div>
            <div className="flag-row">
              {QUICK_INTEREST_SECTORS.map((sec) => {
                const active = parseSlugList(preferredSectorsText).includes(sec);
                return (
                  <button
                    key={sec}
                    type="button"
                    className={`tab-btn ${active ? "tab-btn-active" : ""}`}
                    onClick={() => {
                      const current = parseSlugList(preferredSectorsText);
                      const next = active
                        ? current.filter((x) => x !== sec)
                        : [...current, sec].slice(0, 20);
                      setPreferredSectorsText(next.join(", "));
                    }}
                  >
                    {sec}
                  </button>
                );
              })}
              {QUICK_INTEREST_REGIONS.map((reg) => {
                const active = parseSlugList(preferredRegionsText).includes(reg);
                return (
                  <button
                    key={reg}
                    type="button"
                    className={`tab-btn ${active ? "tab-btn-active" : ""}`}
                    onClick={() => {
                      const current = parseSlugList(preferredRegionsText);
                      const next = active
                        ? current.filter((x) => x !== reg)
                        : [...current, reg].slice(0, 20);
                      setPreferredRegionsText(next.join(", "));
                    }}
                  >
                    {reg}
                  </button>
                );
              })}
            </div>
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={aiEnabled}
              disabled={loading || saving}
              onChange={(e) => setAiEnabled(e.target.checked)}
            />
            <span>Enable optional AI assistant (off by default; core workflows never require AI)</span>
          </label>

          {brandConfig && onBrandConfigChange && (
            <div className="sub-card" aria-label="White-label branding">
              <h3 className="sub-card-title">White-Label Branding</h3>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={brandConfig.showLogo}
                  onChange={(e) =>
                    onBrandConfigChange({ ...brandConfig, showLogo: e.target.checked })
                  }
                />
                <span>Show Brand Logo in Sidebar &amp; Watermark</span>
              </label>
              <div className="form-grid">
                <label className="form-field">
                  <span>Custom Brand Name</span>
                  <input
                    type="text"
                    className="filter-input"
                    placeholder="THREATNEX"
                    maxLength={48}
                    value={brandConfig.brandName}
                    onChange={(e) =>
                      onBrandConfigChange({ ...brandConfig, brandName: e.target.value })
                    }
                  />
                </label>
                <label className="form-field">
                  <span>Custom Logo URL (optional)</span>
                  <input
                    type="url"
                    className="filter-input"
                    placeholder="https://example.org/logo.svg"
                    value={brandConfig.customLogoUrl}
                    onChange={(e) =>
                      onBrandConfigChange({ ...brandConfig, customLogoUrl: e.target.value })
                    }
                  />
                </label>
              </div>
            </div>
          )}

          <div className="action-row">
            <button type="submit" className="action-btn" disabled={loading || saving}>
              {saving ? "Saving..." : "Save Preferences"}
            </button>
          </div>

          {licenseInfo && (
            <div className="sub-card" aria-label="License and activation" style={{ marginTop: "0.75rem" }}>
              <h3 className="sub-card-title">License &amp; Activation (Offline Ed25519)</h3>
              <div className="meta-grid">
                <div className="meta-item"><dt>Client</dt><dd>{licenseInfo.client_name}</dd></div>
                <div className="meta-item"><dt>Plan</dt><dd>{(licenseInfo.plan ?? "").toUpperCase()}</dd></div>
                <div className="meta-item"><dt>Mode</dt><dd>{licenseInfo.mode}</dd></div>
                <div className="meta-item"><dt>Max Users</dt><dd>{licenseInfo.max_users}</dd></div>
              </div>
              {currentUser.role === "admin" && (
                <div className="form-grid" style={{ marginTop: "0.5rem" }}>
                  <label className="form-field form-field-wide">
                    <span>Offline License Token</span>
                    <input
                      type="text"
                      className="filter-input"
                      placeholder="Paste signed Ed25519 license token..."
                      value={licenseTokenInput}
                      onChange={(e) => setLicenseTokenInput(e.target.value)}
                    />
                  </label>
                  <div className="action-row">
                    <button
                      type="button"
                      className="action-btn action-btn-secondary"
                      disabled={activatingLicense || !licenseTokenInput.trim()}
                      onClick={() => void handleActivateLicense()}
                    >
                      {activatingLicense ? "Activating..." : "Activate License"}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </form>
      )}
    </section>
  );
}
