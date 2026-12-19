import { useEffect, useMemo, useRef, useState } from "react";
import { IconSearch } from "./Icons";

export interface PaletteCommand {
  id: string;
  label: string;
  subtitle?: string;
  group: string;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  commands: PaletteCommand[];
  onClose: () => void;
}

export function CommandPalette({ open, commands, onClose }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter((cmd) => {
      const hay = `${cmd.label} ${cmd.subtitle ?? ""} ${cmd.group}`.toLowerCase();
      return hay.includes(q);
    });
  }, [commands, query]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setActiveIndex(0);
      return;
    }
    const id = globalThis.setTimeout(() => inputRef.current?.focus(), 0);
    return () => globalThis.clearTimeout(id);
  }, [open]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!open) return null;

  const handleKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((prev) => (filtered.length === 0 ? 0 : (prev + 1) % filtered.length));
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((prev) =>
        filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length
      );
      return;
    }
    if (event.key === "Enter" && filtered[activeIndex]) {
      event.preventDefault();
      filtered[activeIndex].onSelect();
      onClose();
    }
  };

  return (
    <div
      className="cmd-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="cmd-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
        onKeyDown={handleKeyDown}
      >
        <div className="cmd-input-row">
          <IconSearch size={16} />
          <input
            ref={inputRef}
            type="text"
            className="cmd-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to module or action (e.g. Vulnerabilities, Theme, Snow)..."
            aria-label="Search commands"
          />
          <span className="cmd-kbd">Esc</span>
        </div>

        <ul className="cmd-list" role="listbox" aria-label="Available commands">
          {filtered.length === 0 ? (
            <li className="muted-line" style={{ padding: "0.75rem" }}>
              No matching commands.
            </li>
          ) : (
            filtered.map((cmd, idx) => (
              <li key={cmd.id} role="option" aria-selected={idx === activeIndex}>
                <button
                  type="button"
                  className={`cmd-item ${idx === activeIndex ? "cmd-item-active" : ""}`}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    cmd.onSelect();
                    onClose();
                  }}
                >
                  <div>
                    <div style={{ fontWeight: 600 }}>{cmd.label}</div>
                    {cmd.subtitle && <div className="revision-meta">{cmd.subtitle}</div>}
                  </div>
                  <span className="tiny-pill tiny-pill-muted">{cmd.group}</span>
                </button>
              </li>
            ))
          )}
        </ul>
      </div>
    </div>
  );
}
