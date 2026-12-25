import { useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { getFrontendEnv } from "../../lib/env";
import type { AuthUser } from "../auth/types";

export interface LocalRuntimeHealthItem {
  provider: string;
  reachable: boolean;
  available_models: string[];
  latency_ms: number;
  fallback_ready: boolean;
  error: string | null;
}

export interface AIModelRegistryItem {
  id: string;
  provider_type:
    | "offline_deterministic"
    | "ollama_local"
    | "llamacpp_local"
    | "openai_compatible_local"
    | "external";
  model_name: string;
  model_version: string | null;
  license_name: string | null;
  quantization: string | null;
  is_local: boolean;
  enabled: boolean;
  notes: string | null;
  created_at: string;
  updated_at: string;
}

interface RuntimeHealthRegistryPanelProps {
  currentUser: AuthUser;
  csrfToken: string | null;
}

const PROVIDER_LABELS: Record<string, string> = {
  offline_deterministic: "Offline Deterministic",
  ollama_local: "Ollama Local",
  llamacpp_local: "llama.cpp Local",
  openai_compatible_local: "OpenAI-Compatible Local",
  external: "External HTTPS",
};

const MODEL_PROVIDER_OPTIONS: Array<AIModelRegistryItem["provider_type"]> = [
  "ollama_local",
  "llamacpp_local",
  "openai_compatible_local",
  "offline_deterministic",
  "external",
];

export function RuntimeHealthRegistryPanel({
  currentUser,
  csrfToken,
}: RuntimeHealthRegistryPanelProps) {
  const apiBase = useMemo(() => getFrontendEnv().apiBaseUrl, []);
  const canMutate = currentUser.role === "analyst" || currentUser.role === "admin";

  const [healthItems, setHealthItems] = useState<LocalRuntimeHealthItem[]>([]);
  const [models, setModels] = useState<AIModelRegistryItem[]>([]);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [loadingModels, setLoadingModels] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Add model form state (zero API keys/passwords)
  const [showAddForm, setShowAddForm] = useState(false);
  const [providerType, setProviderType] =
    useState<AIModelRegistryItem["provider_type"]>("ollama_local");
  const [modelName, setModelName] = useState("");
  const [modelVersion, setModelVersion] = useState("");
  const [licenseName, setLicenseName] = useState("");
  const [quantization, setQuantization] = useState("");
  const [isLocal, setIsLocal] = useState(true);

  const loadHealth = useCallback(async () => {
    setCheckingHealth(true);
    setError(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/ai-assistant/health`, {
        credentials: "include",
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Health probe failed (HTTP ${res.status}).`);
      }
      const data: unknown = await res.json();
      setHealthItems(Array.isArray(data) ? (data as LocalRuntimeHealthItem[]) : []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to check runtime health.");
    } finally {
      setCheckingHealth(false);
    }
  }, [apiBase]);

  const loadModels = useCallback(async () => {
    setLoadingModels(true);
    try {
      const res = await fetch(`${apiBase}/api/v1/ai-assistant/models`, {
        credentials: "include",
      });
      if (!res.ok) {
        return;
      }
      const data: unknown = await res.json();
      setModels(Array.isArray(data) ? (data as AIModelRegistryItem[]) : []);
    } finally {
      setLoadingModels(false);
    }
  }, [apiBase]);

  useEffect(() => {
    void loadHealth();
    void loadModels();
  }, [loadHealth, loadModels]);

  const handleAddModel = async (event: FormEvent) => {
    event.preventDefault();
    if (!modelName.trim()) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/ai-assistant/models`, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({
          provider_type: providerType,
          model_name: modelName.trim(),
          model_version: modelVersion.trim() || null,
          license_name: licenseName.trim() || null,
          quantization: quantization.trim() || null,
          is_local: isLocal,
          enabled: true,
        }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Register model failed (HTTP ${res.status}).`);
      }
      setModelName("");
      setModelVersion("");
      setLicenseName("");
      setQuantization("");
      setShowAddForm(false);
      setNotice("Model registered in local AI registry.");
      await loadModels();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register model.");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleModel = async (item: AIModelRegistryItem) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`${apiBase}/api/v1/ai-assistant/models/${item.id}`, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}),
        },
        body: JSON.stringify({ enabled: !item.enabled }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { detail?: string } | null;
        throw new Error(body?.detail ?? `Update model failed (HTTP ${res.status}).`);
      }
      setNotice(`${item.model_name} ${item.enabled ? "disabled" : "enabled"}.`);
      await loadModels();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update model.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="sub-card" aria-label="Runtime Health and Model Registry">
      <div className="sub-card-header">
        <div>
          <h3 className="sub-card-title">Runtime Health &amp; Model Registry (v1.2.1)</h3>
          <p className="muted-line">
            Bounded loopback probes (≤3s) with offline deterministic fallback always ready.
          </p>
        </div>
        <div className="action-row">
          <button
            type="button"
            className="action-btn action-btn-secondary action-btn-compact"
            disabled={checkingHealth}
            onClick={() => void loadHealth()}
          >
            {checkingHealth ? "Checking..." : "Check Health"}
          </button>
          {canMutate && (
            <button
              type="button"
              className="action-btn action-btn-compact"
              onClick={() => setShowAddForm((prev) => !prev)}
            >
              {showAddForm ? "Close Form" : "Register Model"}
            </button>
          )}
        </div>
      </div>

      {error && (
        <p className="revision-meta" role="alert">
          {error}
        </p>
      )}
      {notice && (
        <p className="revision-meta" role="status">
          {notice}
        </p>
      )}

      <div className="action-row" style={{ flexWrap: "wrap", gap: "0.5rem", marginTop: "0.5rem" }}>
        {healthItems.map((h) => (
          <div
            key={h.provider}
            className="status-card"
            style={{ minWidth: "200px", padding: "0.55rem 0.75rem", flex: "1 1 200px" }}
          >
            <div className="action-row" style={{ justifyContent: "space-between" }}>
              <strong>{PROVIDER_LABELS[h.provider] ?? h.provider}</strong>
              <span
                className={h.reachable ? "tiny-pill" : "tiny-pill tiny-pill-muted"}
                style={{
                  border: h.reachable ? "1px solid #14b8a6" : "1px dashed #94a3b8",
                }}
              >
                {h.reachable ? "reachable" : "offline"}
              </span>
            </div>
            <p className="revision-meta" style={{ marginTop: "0.25rem" }}>
              Latency: {h.latency_ms} ms · Fallback: {h.fallback_ready ? "ready" : "off"}
              {h.available_models.length > 0 ? ` · Models: ${h.available_models.length}` : ""}
            </p>
            {h.error && <p className="revision-meta">{h.error}</p>}
          </div>
        ))}
      </div>

      {canMutate && showAddForm && (
        <form
          className="sub-card"
          style={{ marginTop: "0.75rem" }}
          onSubmit={(e) => void handleAddModel(e)}
        >
          <h4 className="sub-card-title">Register Local / External Model Metadata</h4>
          <div className="meta-grid">
            <label>
              Provider Type
              <select
                value={providerType}
                onChange={(e) => {
                  const next = e.target.value as AIModelRegistryItem["provider_type"];
                  setProviderType(next);
                  setIsLocal(next !== "external");
                }}
              >
                {MODEL_PROVIDER_OPTIONS.map((p) => (
                  <option key={p} value={p}>
                    {PROVIDER_LABELS[p] ?? p}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Model Name
              <input
                type="text"
                required
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                placeholder="e.g. llama3.2:3b or qwen2.5-7b-instruct"
              />
            </label>
            <label>
              Version
              <input
                type="text"
                value={modelVersion}
                onChange={(e) => setModelVersion(e.target.value)}
                placeholder="e.g. 3.2"
              />
            </label>
            <label>
              License
              <input
                type="text"
                value={licenseName}
                onChange={(e) => setLicenseName(e.target.value)}
                placeholder="e.g. Apache-2.0"
              />
            </label>
            <label>
              Quantization
              <input
                type="text"
                value={quantization}
                onChange={(e) => setQuantization(e.target.value)}
                placeholder="e.g. Q4_K_M"
              />
            </label>
            <label>
              <input
                type="checkbox"
                checked={isLocal}
                onChange={(e) => setIsLocal(e.target.checked)}
              />{" "}
              Local runtime (data stays on host)
            </label>
          </div>
          <div className="action-row" style={{ marginTop: "0.5rem" }}>
            <button type="submit" className="action-btn action-btn-compact" disabled={busy}>
              Save Model
            </button>
          </div>
        </form>
      )}

      <div style={{ marginTop: "0.75rem", overflowX: "auto" }}>
        {loadingModels ? (
          <p className="muted-line">Loading registered models...</p>
        ) : models.length === 0 ? (
          <p className="muted-line">
            No models registered yet. Analysts and admins can register local model metadata here
            without storing API keys.
          </p>
        ) : (
          <table className="data-table" style={{ width: "100%" }}>
            <thead>
              <tr>
                <th>Model</th>
                <th>Provider</th>
                <th>Version</th>
                <th>License</th>
                <th>Quant</th>
                <th>Scope</th>
                <th>Status</th>
                {canMutate && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {models.map((m) => (
                <tr key={m.id}>
                  <td>
                    <strong>{m.model_name}</strong>
                  </td>
                  <td>{PROVIDER_LABELS[m.provider_type] ?? m.provider_type}</td>
                  <td>{m.model_version ?? "—"}</td>
                  <td>{m.license_name ?? "—"}</td>
                  <td>{m.quantization ?? "—"}</td>
                  <td>
                    <span className={m.is_local ? "tiny-pill" : "tiny-pill tiny-pill-muted"}>
                      {m.is_local ? "local" : "external"}
                    </span>
                  </td>
                  <td>
                    <span className={m.enabled ? "tiny-pill" : "tiny-pill tiny-pill-muted"}>
                      {m.enabled ? "enabled" : "disabled"}
                    </span>
                  </td>
                  {canMutate && (
                    <td>
                      <button
                        type="button"
                        className="action-btn action-btn-secondary action-btn-compact"
                        disabled={busy}
                        onClick={() => void handleToggleModel(m)}
                      >
                        {m.enabled ? "Disable" : "Enable"}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
