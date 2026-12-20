import { useEffect, useRef } from "react";
import { IconClose } from "./Icons";

interface SlideOverDrawerProps {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
}

export function SlideOverDrawer({
  open,
  title,
  subtitle,
  onClose,
  children,
}: SlideOverDrawerProps) {
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement as HTMLElement | null;
    closeBtnRef.current?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onClose();
      }
    };
    globalThis.addEventListener("keydown", onKeyDown);
    return () => {
      globalThis.removeEventListener("keydown", onKeyDown);
      previousFocusRef.current?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="slide-drawer-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside
        className="slide-drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div className="status-header">
          <div>
            <h3 className="panel-title">{title}</h3>
            {subtitle && <p className="panel-subtitle">{subtitle}</p>}
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            onClick={onClose}
            aria-label="Close inspector drawer"
          >
            <IconClose size={14} />
            Close
          </button>
        </div>
        <div>{children}</div>
      </aside>
    </div>
  );
}
