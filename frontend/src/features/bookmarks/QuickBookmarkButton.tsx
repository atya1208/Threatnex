import { useState } from "react";
import { getFrontendEnv } from "../../lib/env";

interface QuickBookmarkButtonProps {
  recordType: "intel_item" | "certin_advisory";
  recordId: string;
  csrfToken: string | null;
  canManage: boolean;
}

export function QuickBookmarkButton({
  recordType,
  recordId,
  csrfToken,
  canManage,
}: QuickBookmarkButtonProps) {
  const [state, setState] = useState<"idle" | "saving" | "saved" | "exists" | "error">("idle");

  if (!canManage) {
    return null;
  }

  const handleClick = async () => {
    if (!csrfToken) {
      setState("error");
      return;
    }
    setState("saving");
    const { apiBaseUrl } = getFrontendEnv();
    try {
      const resp = await globalThis.fetch(`${apiBaseUrl}/bookmarks`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        credentials: "include",
        body: JSON.stringify({
          record_type: recordType,
          record_id: recordId,
        }),
      });
      if (resp.status === 201) {
        setState("saved");
      } else if (resp.status === 409) {
        setState("exists");
      } else {
        setState("error");
      }
    } catch {
      setState("error");
    }
  };

  const label =
    state === "saving"
      ? "Saving..."
      : state === "saved"
        ? "Bookmarked"
        : state === "exists"
          ? "Already bookmarked"
          : state === "error"
            ? "Bookmark failed"
            : "Bookmark";

  return (
    <button
      type="button"
      className="action-btn action-btn-secondary"
      disabled={state === "saving" || state === "saved" || state === "exists"}
      onClick={() => void handleClick()}
    >
      {label}
    </button>
  );
}
