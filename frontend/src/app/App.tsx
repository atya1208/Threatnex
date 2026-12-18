import { SystemStatusPanel } from "../features/system-status/SystemStatusPanel";

export function App() {
  return (
    <div className="page-shell">
      <header className="header-block">
        <h1 className="brand-title">THREATNEX</h1>
        <p className="brand-tagline">Investigate. Correlate. Hunt. Understand.</p>
        <span className="module-pill">M02 — Database &amp; Migration System (v0.2.2)</span>
      </header>

      <main>
        <SystemStatusPanel />
      </main>

      <footer className="footer-note">
        M02 database foundation active. Security baseline &amp; RLS (M09), authentication (M03),
        RBAC (M04), operations shell (M05), and cross-platform PWA validation (M45) arrive in later
        modules.
      </footer>
    </div>
  );
}
