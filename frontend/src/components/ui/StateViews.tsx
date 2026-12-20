interface EmptyStateProps {
  title: string;
  description?: string;
  action?: React.ReactNode;
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className="empty-state" role="status">
      <strong>{title}</strong>
      {description && <p className="muted-line">{description}</p>}
      {action}
    </div>
  );
}

export function ErrorBanner({
  title = "Error",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="error-box" role="alert">
      <strong>{title}:</strong> {message}
      {onRetry && (
        <div className="action-row" style={{ marginTop: "0.55rem" }}>
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={onRetry}
          >
            Retry
          </button>
        </div>
      )}
    </div>
  );
}

export function LoadingSkeleton({
  rows = 3,
  label = "Loading module view...",
}: {
  rows?: number;
  label?: string;
}) {
  return (
    <section className="status-card" aria-busy="true" aria-label={label}>
      <span className="sr-only">{label}</span>
      <div className="skeleton-stack">
        <div className="skeleton-bar skeleton-bar-lg" style={{ width: "42%" }} />
        {Array.from({ length: rows }).map((_, idx) => (
          <div
            key={idx}
            className="skeleton-bar"
            style={{ width: `${Math.max(45, 92 - idx * 14)}%` }}
          />
        ))}
      </div>
    </section>
  );
}
