import { FOOTER_CONFIG } from "../config/footerConfig";

export function AppFooter() {
  return (
    <footer className="tnx-footer" aria-label="THREATNEX Footer">
      <div className="tnx-footer-tagline">
        <span>{FOOTER_CONFIG.taglineLeft}</span>
        <span>{FOOTER_CONFIG.taglineRight}</span>
      </div>

      <div className="tnx-footer-grid">
        <div>
          <h4 className="tnx-footer-heading">PLATFORM</h4>
          <ul className="tnx-footer-list">
            {FOOTER_CONFIG.platformLinks.map((link) => (
              <li key={link.href}>
                <a href={link.href} className="tnx-footer-link">
                  {link.label}
                </a>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h4 className="tnx-footer-heading">ARCHITECTURE</h4>
          <ul className="tnx-footer-list">
            {FOOTER_CONFIG.architectureItems.map((item) => (
              <li key={item} className="tnx-footer-text">
                {item}
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h4 className="tnx-footer-heading">ABOUT THREATNEX</h4>
          <p className="tnx-footer-text">{FOOTER_CONFIG.aboutText}</p>
          <span className="tnx-footer-version">Version {FOOTER_CONFIG.version}</span>
        </div>

        <div>
          <h4 className="tnx-footer-heading">CONTACT &amp; CREATOR</h4>
          <div className="tnx-footer-brand-row">
            <div style={{ display: "flex", flexDirection: "column", gap: "0.25rem" }}>
              <span className="tnx-footer-creator">{FOOTER_CONFIG.creator.name}</span>
              <span className="tnx-footer-text">{FOOTER_CONFIG.creator.role}</span>
              <a href={`mailto:${FOOTER_CONFIG.creator.email}`} className="tnx-footer-link">
                {FOOTER_CONFIG.creator.email}
              </a>
              <div style={{ display: "flex", gap: "0.65rem", marginTop: "0.25rem" }}>
                <a
                  href={FOOTER_CONFIG.creator.github}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="tnx-footer-link"
                >
                  GitHub
                </a>
                <a
                  href={FOOTER_CONFIG.creator.linkedin}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="tnx-footer-link"
                >
                  LinkedIn
                </a>
              </div>
            </div>
            <div className="tnx-footer-wordmark" aria-hidden="true">
              {FOOTER_CONFIG.brandName}
            </div>
          </div>
        </div>
      </div>

      <div className="tnx-footer-bottom">
        <span>{FOOTER_CONFIG.copyright}</span>
        <div className="tnx-footer-bottom-links">
          {FOOTER_CONFIG.bottomLinks.map((link) => (
            <a key={link.label} href={link.href} className="tnx-footer-link">
              {link.label}
            </a>
          ))}
        </div>
      </div>
    </footer>
  );
}
