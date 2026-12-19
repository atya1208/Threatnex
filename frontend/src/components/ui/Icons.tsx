interface IconProps {
  size?: number;
  className?: string;
}

function SvgBase({
  size = 16,
  className,
  children,
}: IconProps & { children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

/** Custom geometric shield + nexus node brand mark for THREATNEX. */
export function ThreatNexLogo({ size = 26, className }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M16 2.5 27 7v8.2c0 6.8-4.5 11.9-11 14.3C9.5 27.1 5 22 5 15.2V7l11-4.5Z"
        stroke="currentColor"
        strokeWidth="2"
        fill="rgba(20, 184, 166, 0.14)"
      />
      <path
        d="M11 13.5 16 10l5 3.5M11 13.5l5 7.5 5-7.5M16 10v11"
        stroke="currentColor"
        strokeWidth="1.65"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="10" r="1.6" fill="currentColor" />
      <circle cx="11" cy="13.5" r="1.5" fill="currentColor" />
      <circle cx="21" cy="13.5" r="1.5" fill="currentColor" />
      <circle cx="16" cy="21" r="1.6" fill="currentColor" />
    </svg>
  );
}

export function IconActivity(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M22 12h-4l-3 8L9 4l-3 8H2" />
    </SvgBase>
  );
}

export function IconDashboard(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="3" y="3" width="7" height="7" rx="1" />
      <rect x="14" y="3" width="7" height="7" rx="1" />
      <rect x="14" y="14" width="7" height="7" rx="1" />
      <rect x="3" y="14" width="7" height="7" rx="1" />
    </SvgBase>
  );
}

export function IconWorkspace(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M7 9h10M7 13h6M7 17h4" />
    </SvgBase>
  );
}

export function IconRss(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M4 11a9 9 0 0 1 9 9" />
      <path d="M4 4a16 16 0 0 1 16 16" />
      <circle cx="5" cy="19" r="1" />
    </SvgBase>
  );
}

export function IconGlobe(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
    </SvgBase>
  );
}

export function IconShield(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 3 20 6v6c0 5-3.4 8.2-8 9-4.6-.8-8-4-8-9V6l8-3Z" />
      <path d="m9 12 2 2 4-4" />
    </SvgBase>
  );
}

export function IconSearch(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </SvgBase>
  );
}

export function IconLayers(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" />
      <path d="m3 12.5 9 4.5 9-4.5M3 17l9 4.5 9-4.5" />
    </SvgBase>
  );
}

export function IconBookmark(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M6 4h12v17l-6-4-6 4V4Z" />
    </SvgBase>
  );
}

export function IconCrosshair(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="12" cy="12" r="8" />
      <path d="M12 2v4M12 18v4M2 12h4M18 12h4" />
    </SvgBase>
  );
}

export function IconUpload(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 15V4M7 9l5-5 5 5M4 20h16" />
    </SvgBase>
  );
}

export function IconBug(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="8" y="6" width="8" height="12" rx="4" />
      <path d="M4 11h4M16 11h4M5 17l3-2M19 17l-3-2M5 7l3 2M19 7l-3 2" />
    </SvgBase>
  );
}

export function IconUsers(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="9" cy="8" r="3" />
      <path d="M3 19a6 6 0 0 1 12 0M16 5.5a3 3 0 0 1 0 5.5M18 19a5 5 0 0 0-2-4" />
    </SvgBase>
  );
}

export function IconAlertTriangle(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 3 2.5 20h19L12 3Z" />
      <path d="M12 9v5M12 17h.01" />
    </SvgBase>
  );
}

export function IconDatabase(props: IconProps) {
  return (
    <SvgBase {...props}>
      <ellipse cx="12" cy="6" rx="8" ry="3" />
      <path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6" />
    </SvgBase>
  );
}

export function IconLock(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </SvgBase>
  );
}

export function IconSettings(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="12" cy="12" r="3" />
      <path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1 7 17M17 7l2.1-2.1" />
    </SvgBase>
  );
}

export function IconSun(props: IconProps) {
  return (
    <SvgBase {...props}>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </SvgBase>
  );
}

export function IconMoon(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a6.5 6.5 0 0 0 11 11Z" />
    </SvgBase>
  );
}

export function IconSnow(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M12 2v20M2 12h20M4.9 4.9l14.2 14.2M19.1 4.9 4.9 19.1" />
    </SvgBase>
  );
}

export function IconChevron(props: IconProps & { open?: boolean }) {
  return (
    <svg
      width={props.size ?? 14}
      height={props.size ?? 14}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ transform: props.open ? "rotate(90deg)" : "rotate(0deg)", transition: "120ms ease" }}
      aria-hidden="true"
    >
      <path d="m9 6 6 6-6 6" />
    </svg>
  );
}

export function IconSidebarToggle(props: IconProps) {
  return (
    <SvgBase {...props}>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M9 4v16" />
    </SvgBase>
  );
}

export function IconMenu(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M3 6h18M3 12h18M3 18h18" />
    </SvgBase>
  );
}

export function IconClose(props: IconProps) {
  return (
    <SvgBase {...props}>
      <path d="M6 6l12 12M18 6 6 18" />
    </SvgBase>
  );
}
