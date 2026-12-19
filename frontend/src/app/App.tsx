import { useEffect, useState } from "react";
import { AuthPanel } from "../features/auth/AuthPanel";
import { SchemaInspectorPanel } from "../features/schema-inspector/SchemaInspectorPanel";
import { SystemStatusPanel } from "../features/system-status/SystemStatusPanel";

type ThemeMode = "dark" | "light";

const THEME_STORAGE_KEY = "threatnex-theme";

function getInitialTheme(): ThemeMode {
  try {
    const stored = globalThis.localStorage?.getItem(THEME_STORAGE_KEY);
    if (stored === "dark" || stored === "light") {
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted browser contexts.
  }
  if (
    typeof globalThis.matchMedia === "function" &&
    globalThis.matchMedia("(prefers-color-scheme: light)").matches
  ) {
    return "light";
  }
  return "dark";
}

export function App() {
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      globalThis.localStorage?.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors.
    }
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  };

  return (
    <div className="page-shell">
      <header className="header-block">
        <div className="header-top-row">
          <div>
            <h1 className="brand-title">THREATNEX</h1>
            <p className="brand-tagline">Investigate. Correlate. Hunt. Understand.</p>
          </div>
          <button
            type="button"
            className="action-btn action-btn-secondary"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
          >
            {theme === "dark" ? "Light Mode" : "Dark Mode"}
          </button>
        </div>
        <span className="module-pill">M03 — Authentication &amp; M09 Security Foundation (v0.2.2)</span>
      </header>

      <main className="main-stack">
        <AuthPanel />
        <SystemStatusPanel />
        <SchemaInspectorPanel />
      </main>

      <footer className="footer-note">
        M02 database foundation, M09 security baseline, and M03 authentication active. RBAC &amp;
        RLS (M04), operations shell (M05), audit log (M08), and cross-platform PWA validation (M45)
        arrive in later modules.
      </footer>
    </div>
  );
}
