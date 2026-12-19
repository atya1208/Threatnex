import { useEffect, useState } from "react";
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
        <span className="module-pill">M02 — Database &amp; Migration System (v0.2.2)</span>
      </header>

      <main className="main-stack">
        <SystemStatusPanel />
        <SchemaInspectorPanel />
      </main>

      <footer className="footer-note">
        M02 database foundation active. Security baseline &amp; RLS (M09), authentication (M03),
        RBAC (M04), operations shell (M05), and cross-platform PWA validation (M45) arrive in later
        modules.
      </footer>
    </div>
  );
}
