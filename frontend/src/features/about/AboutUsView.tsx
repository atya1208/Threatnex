import { useEffect, useRef, useState } from "react";
import { IconGlobe, IconShield } from "../../components/ui/Icons";

type AboutTab = "overview" | "media";
type MediaCategory = "all" | "press_release" | "podcast" | "video" | "blog";
type PopoverKey = "environments" | "disclaimer" | null;

interface LifecycleStage {
  id: string;
  num: string;
  emoji: string;
  title: string;
  modules: string;
  color: string;
  rgb: string;
  angleDeg: number;
  summary: string;
}

interface MediaItem {
  id: string;
  category: Exclude<MediaCategory, "all">;
  categoryLabel: string;
  dateLabel: string;
  title: string;
  summary: string;
  source: string;
  url: string;
}

const CX = 440;
const CY = 310;
const RING_R = 212;
const NODE_R = 68;
const CENTER_R = 112;

const LIFECYCLE_STAGES: LifecycleStage[] = [
  {
    id: "tasking",
    num: "1",
    emoji: "🎯",
    title: "Tasking",
    modules: "PIR / RFI",
    color: "#22d3ee",
    rgb: "34, 211, 238",
    angleDeg: -90,
    summary: "Set PIRs, RFIs, org assets, and India/Global watchlists to drive collection.",
  },
  {
    id: "collect",
    num: "2",
    emoji: "📡",
    title: "Collect",
    modules: "M11–M17",
    color: "#34d399",
    rgb: "52, 211, 153",
    angleDeg: -18,
    summary: "Ingest threat feeds and CERT-In advisories with SSRF guards and deduplication.",
  },
  {
    id: "analyze",
    num: "3",
    emoji: "🧬",
    title: "Analyze",
    modules: "M19–M29",
    color: "#a78bfa",
    rgb: "167, 139, 250",
    angleDeg: 54,
    summary: "Defang IOCs, score risk, map MITRE ATT&CK, and correlate actors, malware & CVEs.",
  },
  {
    id: "hunt-share",
    num: "4",
    emoji: "🛡️",
    title: "Hunt & Share",
    modules: "M30–M40",
    color: "#fb7185",
    rgb: "251, 113, 133",
    angleDeg: 126,
    summary: "Investigate hunts, export TLP-marked DOCX/PDF reports, and share STIX 2.1 bundles.",
  },
  {
    id: "ai-feedback",
    num: "5",
    emoji: "🤖",
    title: "AI Feedback",
    modules: "M38–M39",
    color: "#fbbf24",
    rgb: "251, 191, 36",
    angleDeg: 198,
    summary: "Search PostgreSQL FTS with local Ollama synthesis, capture gaps, and retask.",
  },
];

function polar(deg: number, radius: number) {
  const rad = (deg * Math.PI) / 180;
  return {
    x: CX + radius * Math.cos(rad),
    y: CY + radius * Math.sin(rad),
  };
}

function buildArcPath(startDeg: number, endDeg: number, radius: number) {
  const start = polar(startDeg, radius);
  const end = polar(endDeg, radius);
  return `M ${start.x.toFixed(1)} ${start.y.toFixed(1)} A ${radius} ${radius} 0 0 1 ${end.x.toFixed(1)} ${end.y.toFixed(1)}`;
}

const PLATFORM_MATRIX = [
  {
    env: "Linux / Ubuntu",
    support: "Primary Target",
    details: "Chrome, Chromium, and Firefox. Self-hosted PostgreSQL + systemd timer friendly.",
  },
  {
    env: "Windows 10 / 11",
    support: "Supported",
    details: "Edge, Chrome, and Firefox with responsive HiDPI scaling and Ctrl+K command palette.",
  },
  {
    env: "macOS",
    support: "Supported",
    details: "Safari, Chrome, and Firefox with Cmd+K command palette and adaptive theme/motion.",
  },
  {
    env: "Mobile / iOS & Android",
    support: "Responsive Web",
    details: "Drawer navigation, touch-friendly controls, scrollable tables, and safe viewport sizing.",
  },
];

const DISCLAIMER_POINTS = [
  {
    label: "Epistemic Separation",
    text: "Distinguishes observed facts, source claims, analyst assessments, and hypotheses. Verify primary links and timestamps before acting.",
  },
  {
    label: "Non-Attribution Guardrail",
    text: "IP geolocation, infrastructure overlap, or regional mentions alone never confirm threat actor attribution, nationality, or intent.",
  },
  {
    label: "FIRST TLP Policy",
    text: "Enforces TLP:RED, TLP:AMBER+STRICT, TLP:AMBER, TLP:GREEN, and TLP:CLEAR markings. External AI and exports fail closed when restricted.",
  },
  {
    label: "Human-in-the-Loop",
    text: "AI summaries, hunting hypotheses, and YARA/Sigma/Snort drafts always require analyst review and lab validation before production use.",
  },
  {
    label: "Defanged IOCs",
    text: "Indicators are displayed defanged and non-clickable by default to prevent accidental browsing or click-through exposure.",
  },
];

const MEDIA_TABS: { id: MediaCategory; label: string }[] = [
  { id: "all", label: "All" },
  { id: "press_release", label: "Press Releases" },
  { id: "podcast", label: "Podcasts" },
  { id: "video", label: "Videos" },
  { id: "blog", label: "Blogs" },
];

const MEDIA_ITEMS: MediaItem[] = [
  {
    id: "certin-advisories",
    category: "press_release",
    categoryLabel: "Press Release",
    dateLabel: "Ongoing",
    title: "CERT-In Advisories & Vulnerability Notes",
    summary:
      "Official Indian Computer Emergency Response Team security advisories, vulnerability notes, and national cyber incident alerts.",
    source: "CERT-In (India)",
    url: "https://www.cert-in.org.in/",
  },
  {
    id: "cisa-alerts",
    category: "press_release",
    categoryLabel: "Press Release",
    dateLabel: "Ongoing",
    title: "CISA Cybersecurity Advisories & KEV Catalog",
    summary:
      "Publicly tracked advisories, Known Exploited Vulnerabilities (KEV) updates, and joint international threat bulletins.",
    source: "CISA",
    url: "https://www.cisa.gov/news-events/cybersecurity-advisories",
  },
  {
    id: "first-tlp",
    category: "press_release",
    categoryLabel: "Press Release",
    dateLabel: "TLP v2.0",
    title: "FIRST Traffic Light Protocol (TLP) Standard",
    summary:
      "Authoritative sharing rules governing TLP:RED, TLP:AMBER+STRICT, TLP:AMBER, TLP:GREEN, and TLP:CLEAR handling.",
    source: "FIRST.org",
    url: "https://www.first.org/tlp/",
  },
  {
    id: "sans-stormcast",
    category: "podcast",
    categoryLabel: "Podcast",
    dateLabel: "Daily Briefing",
    title: "SANS Internet Storm Center Daily Stormcast",
    summary:
      "Concise daily audio briefings covering active exploitation, malware campaigns, and defensive observations.",
    source: "SANS ISC",
    url: "https://isc.sans.edu/podcast.html",
  },
  {
    id: "darknet-diaries",
    category: "podcast",
    categoryLabel: "Podcast",
    dateLabel: "Series",
    title: "Darknet Diaries — Incident Case Studies",
    summary:
      "In-depth interviews and narrative post-mortems exploring intrusions, threat tradecraft, and defensive lessons.",
    source: "Darknet Diaries",
    url: "https://darknetdiaries.com/",
  },
  {
    id: "mitre-attack-videos",
    category: "video",
    categoryLabel: "Video",
    dateLabel: "Reference Library",
    title: "MITRE ATT&CK Training & Conference Talks",
    summary:
      "Recorded talks on adversary behavior mapping, detection engineering, and structured threat intelligence workflows.",
    source: "MITRE ATT&CK",
    url: "https://www.youtube.com/@MITREATTACK",
  },
  {
    id: "cisa-youtube",
    category: "video",
    categoryLabel: "Video",
    dateLabel: "Channel",
    title: "CISA Security Briefings & Walkthroughs",
    summary:
      "Video briefings on critical infrastructure defense, vulnerability prioritization, and incident readiness.",
    source: "CISA Video",
    url: "https://www.youtube.com/@CISAgov",
  },
  {
    id: "mitre-blog",
    category: "blog",
    categoryLabel: "Blog",
    dateLabel: "Technical Articles",
    title: "MITRE ATT&CK Medium & Research Notes",
    summary:
      "Updates on ATT&CK Enterprise matrices, STIX 2.1 modeling, sub-techniques, and detection methodology.",
    source: "MITRE ATT&CK Blog",
    url: "https://medium.com/mitre-attack",
  },
  {
    id: "krebs-blog",
    category: "blog",
    categoryLabel: "Blog",
    dateLabel: "Investigative",
    title: "Krebs on Security",
    summary:
      "Independent investigative reporting on cybercrime ecosystems, breaches, and emerging threat infrastructure.",
    source: "KrebsOnSecurity",
    url: "https://krebsonsecurity.com/",
  },
];

export function AboutUsView() {
  const [activeTab, setActiveTab] = useState<AboutTab>("overview");
  const [mediaCategory, setMediaCategory] = useState<MediaCategory>("all");
  const [hoveredStageId, setHoveredStageId] = useState<string | null>(null);
  const [selectedStageId, setSelectedStageId] = useState<string | null>(null);
  const [hoveredPopover, setHoveredPopover] = useState<PopoverKey>(null);
  const [pinnedPopover, setPinnedPopover] = useState<PopoverKey>(null);
  const popoverAreaRef = useRef<HTMLDivElement | null>(null);

  const openPopover: PopoverKey = pinnedPopover ?? hoveredPopover;
  const displayStageId = hoveredStageId ?? selectedStageId;
  const activeStage = displayStageId
    ? (LIFECYCLE_STAGES.find((stage) => stage.id === displayStageId) ?? null)
    : null;
  const isPinnedActive = Boolean(activeStage && selectedStageId === activeStage.id);

  const filteredMedia =
    mediaCategory === "all"
      ? MEDIA_ITEMS
      : MEDIA_ITEMS.filter((item) => item.category === mediaCategory);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setPinnedPopover(null);
        setHoveredPopover(null);
        setSelectedStageId(null);
        setHoveredStageId(null);
      }
    };
    const onPointerDown = (event: MouseEvent) => {
      if (
        popoverAreaRef.current &&
        !popoverAreaRef.current.contains(event.target as Node)
      ) {
        setPinnedPopover(null);
        setHoveredPopover(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  const togglePinnedPopover = (key: Exclude<PopoverKey, null>) => {
    setPinnedPopover((current) => (current === key ? null : key));
    setHoveredPopover(null);
  };

  return (
    <section className="about-page" aria-label="About THREATNEX and News and Media Hub">
      <div className="status-card about-hero-card">
        <div className="about-hero-row">
          <div>
            <div className="about-eyebrow">THREATNEX · CTI Analyst Workbench</div>
            <h1 className="about-heading">Investigate. Correlate. Hunt. Understand.</h1>
            <p className="panel-subtitle">
              Self-hosted Cyber Threat Intelligence platform with RLS tenant isolation,
              evidence-grounded analysis, and human-reviewed reporting.
            </p>
          </div>
          <div className="about-tabs" role="tablist" aria-label="About Us sections">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "overview"}
              className={`about-tab-btn ${activeTab === "overview" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("overview")}
            >
              About THREATNEX
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "media"}
              className={`about-tab-btn ${activeTab === "media" ? "about-tab-btn-active" : ""}`}
              onClick={() => setActiveTab("media")}
            >
              News &amp; Media
            </button>
          </div>
        </div>
      </div>

      {activeTab === "overview" && (
        <div className="about-stack">
          <div className="status-card lifecycle-card">
            <div className="status-header">
              <div>
                <h2 className="panel-title">Threat Intelligence Lifecycle</h2>
                <p className="panel-subtitle">
                  Hover to preview or click any stage to lock its details (Escape clears).
                </p>
              </div>
              <span className="tiny-pill">5-Stage Loop</span>
            </div>

            <div className="lifecycle-wrap">
              <svg
                className="lifecycle-svg"
                viewBox="0 0 880 620"
                role="img"
                aria-label="THREATNEX 5-stage circular Threat Intelligence Lifecycle diagram"
              >
                <defs>
                  {LIFECYCLE_STAGES.map((stage) => (
                    <marker
                      key={`arrow-${stage.id}`}
                      id={`lifecycle-arrow-${stage.id}`}
                      markerWidth="10"
                      markerHeight="10"
                      refX="7.5"
                      refY="5"
                      orient="auto"
                    >
                      <path d="M1,1 L9,5 L1,9 Z" fill={stage.color} />
                    </marker>
                  ))}
                  {LIFECYCLE_STAGES.map((stage) => (
                    <radialGradient
                      key={`grad-${stage.id}`}
                      id={`lifecycle-node-grad-${stage.id}`}
                      cx="50%"
                      cy="35%"
                      r="70%"
                    >
                      <stop offset="0%" stopColor={stage.color} stopOpacity="0.28" />
                      <stop offset="100%" stopColor={stage.color} stopOpacity="0.08" />
                    </radialGradient>
                  ))}
                  <radialGradient id="lifecycle-center-grad" cx="50%" cy="40%" r="72%">
                    <stop
                      offset="0%"
                      stopColor={activeStage ? activeStage.color : "#22d3ee"}
                      stopOpacity={activeStage ? "0.22" : "0.14"}
                    />
                    <stop offset="100%" stopColor="#0f172a" stopOpacity="0.24" />
                  </radialGradient>
                </defs>

                {/* Subtle dashed orbit ring */}
                <circle
                  cx={CX}
                  cy={CY}
                  r={RING_R}
                  fill="none"
                  stroke="rgba(148, 163, 184, 0.2)"
                  strokeWidth="1.4"
                  strokeDasharray="5 7"
                />

                {/* Clockwise curved directional neon arrows between nodes */}
                {LIFECYCLE_STAGES.map((stage, idx) => {
                  const next = LIFECYCLE_STAGES[(idx + 1) % LIFECYCLE_STAGES.length];
                  const startAngle = stage.angleDeg + 21;
                  const endAngle =
                    next.angleDeg < stage.angleDeg
                      ? next.angleDeg + 360 - 21
                      : next.angleDeg - 21;
                  const isHighlighted = activeStage?.id === stage.id;
                  return (
                    <path
                      key={`arc-${stage.id}`}
                      d={buildArcPath(startAngle, endAngle, RING_R)}
                      fill="none"
                      stroke={stage.color}
                      strokeWidth={isHighlighted ? "3.2" : "2.2"}
                      strokeOpacity={isHighlighted ? "1" : "0.72"}
                      markerEnd={`url(#lifecycle-arrow-${stage.id})`}
                      className="lifecycle-arc"
                    />
                  );
                })}

                {/* Translucent glass center disc with dynamic wrapped readout */}
                <g className="lifecycle-center">
                  <circle
                    cx={CX}
                    cy={CY}
                    r={CENTER_R}
                    fill="url(#lifecycle-center-grad)"
                    className="lifecycle-center-disc"
                    stroke={activeStage ? activeStage.color : "rgba(34, 211, 238, 0.45)"}
                    strokeWidth={activeStage ? "2.4" : "1.8"}
                  />
                  <foreignObject
                    x={CX - 90}
                    y={CY - 82}
                    width="180"
                    height="164"
                  >
                    <div className="lifecycle-center-fo">
                      {!activeStage ? (
                        <>
                          <span className="lifecycle-center-emoji" aria-hidden="true">
                            🔄
                          </span>
                          <span className="lifecycle-center-title">CTI Loop</span>
                          <span className="lifecycle-center-hint">
                            Hover or Click Stage 1–5
                          </span>
                        </>
                      ) : (
                        <>
                          <span className="lifecycle-center-emoji" aria-hidden="true">
                            {activeStage.emoji}
                          </span>
                          <span
                            className="lifecycle-center-kicker"
                            style={{ color: activeStage.color }}
                          >
                            Stage {activeStage.num} · {activeStage.modules}
                            {isPinnedActive ? " · Pinned" : ""}
                          </span>
                          <span className="lifecycle-center-title-sm">
                            {activeStage.title}
                          </span>
                          <span className="lifecycle-center-desc">
                            {activeStage.summary}
                          </span>
                        </>
                      )}
                    </div>
                  </foreignObject>
                </g>

                {/* 5 interactive colorful translucent glass circular nodes */}
                {LIFECYCLE_STAGES.map((stage) => {
                  const pos = polar(stage.angleDeg, RING_R);
                  const isSelected = selectedStageId === stage.id;
                  const isActive = activeStage?.id === stage.id;
                  return (
                    <g
                      key={stage.id}
                      transform={`translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})`}
                      className={`lifecycle-node ${isActive ? "lifecycle-node-active" : ""} ${
                        isSelected ? "lifecycle-node-pinned" : ""
                      }`}
                      role="button"
                      tabIndex={0}
                      aria-label={`Stage ${stage.num} ${stage.title} (${stage.modules})`}
                      aria-pressed={isSelected}
                      onMouseEnter={() => setHoveredStageId(stage.id)}
                      onMouseLeave={() => setHoveredStageId(null)}
                      onFocus={() => setHoveredStageId(stage.id)}
                      onBlur={() => setHoveredStageId(null)}
                      onClick={() =>
                        setSelectedStageId((cur) => (cur === stage.id ? null : stage.id))
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelectedStageId((cur) => (cur === stage.id ? null : stage.id));
                        }
                      }}
                    >
                      <circle
                        r={NODE_R + 8}
                        fill={stage.color}
                        opacity={isSelected ? 0.24 : isActive ? 0.16 : 0}
                        className="lifecycle-node-halo"
                      />
                      <circle
                        r={NODE_R}
                        fill={`url(#lifecycle-node-grad-${stage.id})`}
                        stroke={stage.color}
                        strokeWidth={isSelected ? "3.4" : isActive ? "2.8" : "2.1"}
                        className="lifecycle-node-circle"
                      />
                      <foreignObject
                        x={-56}
                        y={-52}
                        width="112"
                        height="104"
                      >
                        <div className="lifecycle-node-fo">
                          <span className="lifecycle-node-top">
                            <span
                              className="lifecycle-node-num"
                              style={{
                                backgroundColor: `rgba(${stage.rgb}, 0.22)`,
                                borderColor: stage.color,
                                color: stage.color,
                              }}
                            >
                              {stage.num}
                            </span>
                            <span className="lifecycle-node-emoji" aria-hidden="true">
                              {stage.emoji}
                            </span>
                          </span>
                          <span className="lifecycle-node-label">{stage.title}</span>
                          <span className="lifecycle-node-mod">{stage.modules}</span>
                        </div>
                      </foreignObject>
                    </g>
                  );
                })}
              </svg>

              <div
                className="lifecycle-caption-bar"
                style={{
                  borderLeftColor: activeStage ? activeStage.color : "var(--neon-cyan)",
                }}
                role="status"
                aria-live="polite"
              >
                {activeStage ? (
                  <>
                    <span
                      className="lifecycle-caption-tag"
                      style={{ color: activeStage.color }}
                    >
                      {activeStage.emoji} Stage {activeStage.num} · {activeStage.title} (
                      {activeStage.modules})
                      {isPinnedActive ? " · Pinned" : ""}
                    </span>
                    <span className="lifecycle-caption-text">{activeStage.summary}</span>
                  </>
                ) : (
                  <>
                    <span className="lifecycle-caption-tag">🔄 CTI Loop</span>
                    <span className="lifecycle-caption-text">
                      Hover a node to preview, or click a stage (1–5) to lock its readout until
                      you click again or press Escape.
                    </span>
                  </>
                )}
              </div>
            </div>
          </div>

          <div
            className="about-popover-area"
            ref={popoverAreaRef}
            onMouseLeave={() => {
              if (!pinnedPopover) setHoveredPopover(null);
            }}
          >
            <div className="about-popover-bar">
              <button
                type="button"
                className={`about-popover-trigger about-trigger-cyan ${
                  openPopover === "environments" ? "about-popover-trigger-active" : ""
                }`}
                aria-expanded={openPopover === "environments"}
                aria-controls="about-popover-environments"
                onMouseEnter={() => {
                  if (!pinnedPopover) setHoveredPopover("environments");
                }}
                onFocus={() => {
                  if (!pinnedPopover) setHoveredPopover("environments");
                }}
                onClick={() => togglePinnedPopover("environments")}
              >
                <IconGlobe size={15} />
                <span>Supported Environments</span>
                <span className="tiny-pill tiny-pill-muted">4 Platforms</span>
              </button>

              <button
                type="button"
                className={`about-popover-trigger about-trigger-amber ${
                  openPopover === "disclaimer" ? "about-popover-trigger-active" : ""
                }`}
                aria-expanded={openPopover === "disclaimer"}
                aria-controls="about-popover-disclaimer"
                onMouseEnter={() => {
                  if (!pinnedPopover) setHoveredPopover("disclaimer");
                }}
                onFocus={() => {
                  if (!pinnedPopover) setHoveredPopover("disclaimer");
                }}
                onClick={() => togglePinnedPopover("disclaimer")}
              >
                <IconShield size={15} />
                <span>Intelligence, Provenance &amp; TLP Disclaimer</span>
                <span className="cti-badge tlp-amber">Policy</span>
              </button>
            </div>

            {openPopover === "environments" && (
              <div
                id="about-popover-environments"
                className="status-card about-popover-panel"
                role="region"
                aria-label="Supported Environments"
              >
                <div className="about-popover-head">
                  <span className="sub-card-title">Supported Environments</span>
                  <span className="muted-line">Press Escape or click outside to close</span>
                </div>
                <div className="about-platform-grid">
                  {PLATFORM_MATRIX.map((row) => (
                    <div key={row.env} className="sub-card">
                      <div className="sub-card-header">
                        <h3 className="sub-card-title">{row.env}</h3>
                        <span className="tiny-pill">{row.support}</span>
                      </div>
                      <p className="muted-line">{row.details}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {openPopover === "disclaimer" && (
              <div
                id="about-popover-disclaimer"
                className="status-card about-popover-panel"
                role="region"
                aria-label="Intelligence, Provenance and TLP Disclaimer"
              >
                <div className="about-popover-head">
                  <span className="sub-card-title">Intelligence, Provenance &amp; TLP Disclaimer</span>
                  <span className="muted-line">Press Escape or click outside to close</span>
                </div>
                <ul className="about-disclaimer-list">
                  {DISCLAIMER_POINTS.map((point) => (
                    <li key={point.label}>
                      <strong>{point.label}:</strong> {point.text}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <section
            className="sub-card"
            aria-label="About THREATNEX Platform Overview"
            style={{ marginTop: "1rem", display: "grid", gap: "0.75rem" }}
          >
            <h3 className="sub-card-title" style={{ margin: 0 }}>
              About THREATNEX
            </h3>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                gap: "0.65rem",
              }}
            >
              <div className="sub-card">
                <strong>1. What THREATNEX Is</strong>
                <p className="muted-line">
                  An analyst-first India &amp; Global Cyber Threat Intelligence workbench.
                </p>
              </div>
              <div className="sub-card">
                <strong>2. Core Capabilities</strong>
                <p className="muted-line">
                  Feed intake, CERT-In advisories, IOC enrichment, hunting graphs, and reporting.
                </p>
              </div>
              <div className="sub-card">
                <strong>3. Ingestion-to-Report Workflow</strong>
                <p className="muted-line">
                  Collect, normalize, defang, correlate, hunt, and export TLP-marked briefings.
                </p>
              </div>
              <div className="sub-card">
                <strong>4. More Than a Feed Reader</strong>
                <p className="muted-line">
                  Preserves evidence, separates facts from hypotheses, and tracks gaps.
                </p>
              </div>
              <div className="sub-card">
                <strong>5. Security, RBAC &amp; Private AI</strong>
                <p className="muted-line">
                  PostgreSQL FORCE RLS, redacted audit logs, CSRF protection, and local/BYO AI.
                </p>
              </div>
            </div>
          </section>
        </div>
      )}

      {activeTab === "media" && (
        <div className="status-card">
          <div className="status-header">
            <div>
              <h2 className="panel-title">News &amp; Media Hub</h2>
              <p className="panel-subtitle">
                Curated authoritative cybersecurity press releases, podcasts, videos, and blogs.
                External links open in a new tab with safe noreferrer attributes.
              </p>
            </div>
            <span className="tiny-pill tiny-pill-muted">
              {filteredMedia.length} {filteredMedia.length === 1 ? "item" : "items"}
            </span>
          </div>

          <div className="media-filter-bar" role="tablist" aria-label="Filter News and Media">
            {MEDIA_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={mediaCategory === tab.id}
                className={`media-filter-btn ${
                  mediaCategory === tab.id ? "media-filter-btn-active" : ""
                }`}
                onClick={() => setMediaCategory(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="media-grid">
            {filteredMedia.map((item) => (
              <article key={item.id} className="sub-card media-card">
                <div className="media-card-top">
                  <span className={`media-cat-pill media-cat-${item.category}`}>
                    {item.categoryLabel}
                  </span>
                  <span className="muted-line media-date">{item.dateLabel}</span>
                </div>
                <h3 className="sub-card-title">{item.title}</h3>
                <p className="muted-line media-summary">{item.summary}</p>
                <div className="media-card-footer">
                  <span className="media-source">{item.source}</span>
                  <a
                    href={item.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="media-ext-link"
                  >
                    Open source ↗
                  </a>
                </div>
              </article>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
