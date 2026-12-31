export function AuthOpsPanel() {
  return (
    <div
      style={{
        position: "relative",
        width: "100%",
        height: "100%",
        minHeight: "100%",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: "3rem 2.5rem",
        overflow: "hidden",
        backgroundColor: "#090e17",
        backgroundImage:
          "linear-gradient(rgba(148, 163, 184, 0.055) 1px, transparent 1px), linear-gradient(90deg, rgba(148, 163, 184, 0.055) 1px, transparent 1px)",
        backgroundSize: "40px 40px",
        borderLeft: "1px solid rgba(148, 163, 184, 0.12)",
      }}
    >
      {/* Subtle architectural watermark */}
      <img
        src="/threatnex-crest.svg"
        alt=""
        aria-hidden="true"
        style={{
          position: "absolute",
          width: "420px",
          height: "420px",
          opacity: 0.055,
          pointerEvents: "none",
          userSelect: "none",
          filter: "grayscale(30%)",
        }}
      />

      <div
        style={{
          position: "relative",
          zIndex: 1,
          width: "100%",
          maxWidth: "540px",
          display: "flex",
          flexDirection: "column",
          gap: "1rem",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: "0.75rem",
            marginBottom: "0.25rem",
          }}
        >
          <span
            style={{
              fontSize: "0.82rem",
              fontWeight: 700,
              letterSpacing: "0.12em",
              color: "#F1F5F9",
              textTransform: "uppercase",
            }}
          >
            THREATNEX CTI OPERATIONS OVERVIEW
          </span>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: "0.45rem",
              padding: "0.28rem 0.7rem",
              borderRadius: "999px",
              fontSize: "0.72rem",
              fontWeight: 600,
              letterSpacing: "0.06em",
              color: "#34D399",
              background: "rgba(16, 185, 129, 0.12)",
              border: "1px solid rgba(16, 185, 129, 0.3)",
            }}
          >
            <span
              style={{
                width: "7px",
                height: "7px",
                borderRadius: "50%",
                background: "#10B981",
                display: "inline-block",
              }}
            />
            SYSTEM STATUS: OPERATIONAL
          </span>
        </div>

        {/* Card 1 */}
        <div
          style={{
            background: "rgba(15, 23, 42, 0.88)",
            border: "1px solid rgba(148, 163, 184, 0.18)",
            borderRadius: "12px",
            padding: "1.15rem 1.3rem",
          }}
        >
          <div
            style={{
              fontSize: "0.88rem",
              fontWeight: 700,
              letterSpacing: "0.05em",
              color: "#F8FAFC",
              marginBottom: "0.45rem",
            }}
          >
            TIERS 1–6 INTELLIGENCE FEEDS
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
            <span
              style={{
                fontSize: "0.76rem",
                color: "#34D399",
                background: "rgba(16, 185, 129, 0.1)",
                border: "1px solid rgba(16, 185, 129, 0.25)",
                padding: "0.2rem 0.55rem",
                borderRadius: "6px",
                fontWeight: 600,
              }}
            >
              153 Sources Online
            </span>
            <span
              style={{
                fontSize: "0.76rem",
                color: "#CBD5E1",
                background: "rgba(30, 41, 59, 0.9)",
                border: "1px solid rgba(148, 163, 184, 0.2)",
                padding: "0.2rem 0.55rem",
                borderRadius: "6px",
              }}
            >
              Global &amp; India Threat Feeds · 15-Min Auto-Sync
            </span>
          </div>
        </div>

        {/* Card 2 */}
        <div
          style={{
            background: "rgba(15, 23, 42, 0.88)",
            border: "1px solid rgba(148, 163, 184, 0.18)",
            borderRadius: "12px",
            padding: "1.15rem 1.3rem",
          }}
        >
          <div
            style={{
              fontSize: "0.88rem",
              fontWeight: 700,
              letterSpacing: "0.05em",
              color: "#F8FAFC",
              marginBottom: "0.35rem",
            }}
          >
            6-STAGE THREAT HUNTING
          </div>
          <div style={{ fontSize: "0.82rem", color: "#94A3B8", lineHeight: 1.5 }}>
            Continuous Hypothesis-Driven Analytical Workbench, Interactive Pivot Graph &amp; AI-Assisted Analyst Notebook
          </div>
        </div>

        {/* Card 3 */}
        <div
          style={{
            background: "rgba(15, 23, 42, 0.88)",
            border: "1px solid rgba(148, 163, 184, 0.18)",
            borderRadius: "12px",
            padding: "1.15rem 1.3rem",
          }}
        >
          <div
            style={{
              fontSize: "0.88rem",
              fontWeight: 700,
              letterSpacing: "0.05em",
              color: "#F8FAFC",
              marginBottom: "0.35rem",
            }}
          >
            CERT-In ADVISORIES &amp; COMPLIANCE
          </div>
          <div style={{ fontSize: "0.82rem", color: "#94A3B8", lineHeight: 1.5 }}>
            STIX/TAXII v2.1 Ready · 72-Hour Automated Feed Retention · Protected Evidence &amp; Bookmarks
          </div>
        </div>

        {/* Bottom metadata bar */}
        <div
          style={{
            marginTop: "0.25rem",
            padding: "0.6rem 0.9rem",
            borderRadius: "8px",
            background: "rgba(15, 23, 42, 0.65)",
            border: "1px solid rgba(148, 163, 184, 0.14)",
            fontSize: "0.7rem",
            letterSpacing: "0.08em",
            color: "#64748B",
            textAlign: "center",
            textTransform: "uppercase",
          }}
        >
          Enterprise CTI Workspace · Tenant Isolation Active · Build v2.0.1
        </div>
      </div>
    </div>
  );
}
