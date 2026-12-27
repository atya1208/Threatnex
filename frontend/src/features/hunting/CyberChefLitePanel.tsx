import { useState } from "react";

type Recipe =
  | "base64_encode"
  | "base64_decode"
  | "hex_encode"
  | "hex_decode"
  | "url_encode"
  | "url_decode"
  | "defang"
  | "refang"
  | "sha256";

function toHex(input: string): string {
  return Array.from(new TextEncoder().encode(input))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
}

function fromHex(input: string): string {
  const cleaned = input.replace(/[^0-9a-fA-F]/g, "");
  if (cleaned.length % 2 !== 0) throw new Error("Hex input must have an even number of digits.");
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
  }
  return new TextDecoder().decode(bytes);
}

function defangText(input: string): string {
  return input
    .replaceAll("https://", "hxxps://")
    .replaceAll("http://", "hxxp://")
    .replaceAll(".", "[.]")
    .replaceAll("@", "[@]");
}

function refangText(input: string): string {
  return input
    .replaceAll("hxxps://", "https://")
    .replaceAll("hxxp://", "http://")
    .replaceAll("[.]", ".")
    .replaceAll("(.)", ".")
    .replaceAll("[@]", "@");
}

export function CyberChefLitePanel() {
  const [input, setInput] = useState("");
  const [output, setOutput] = useState("");
  const [recipe, setRecipe] = useState<Recipe>("defang");
  const [error, setError] = useState<string | null>(null);

  const runRecipe = async () => {
    setError(null);
    try {
      if (recipe === "base64_encode") setOutput(btoa(unescape(encodeURIComponent(input))));
      else if (recipe === "base64_decode") setOutput(decodeURIComponent(escape(atob(input.trim()))));
      else if (recipe === "hex_encode") setOutput(toHex(input));
      else if (recipe === "hex_decode") setOutput(fromHex(input));
      else if (recipe === "url_encode") setOutput(encodeURIComponent(input));
      else if (recipe === "url_decode") setOutput(decodeURIComponent(input));
      else if (recipe === "defang") setOutput(defangText(input));
      else if (recipe === "refang") setOutput(refangText(input));
      else if (recipe === "sha256") {
        if (!globalThis.crypto?.subtle) {
          throw new Error("Web Crypto API unavailable in this context.");
        }
        const buf = await globalThis.crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(input)
        );
        const hex = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        setOutput(hex);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Conversion failed.");
      setOutput("");
    }
  };

  return (
    <div className="sub-card" aria-label="CyberChef-Lite offline utilities">
      <div className="sub-card-header">
        <div>
          <h3 className="sub-card-title">CyberChef-Lite (100% Offline)</h3>
          <p className="revision-meta">Zero network calls. Runs entirely inside your browser.</p>
        </div>
        <div className="action-row">
          <select
            className="filter-input"
            aria-label="CyberChef-Lite operation"
            value={recipe}
            onChange={(e) => setRecipe(e.target.value as Recipe)}
          >
            <option value="defang">Defang IOC</option>
            <option value="refang">Refang IOC</option>
            <option value="base64_encode">Base64 Encode</option>
            <option value="base64_decode">Base64 Decode</option>
            <option value="hex_encode">Hex Encode</option>
            <option value="hex_decode">Hex Decode</option>
            <option value="url_encode">URL Encode</option>
            <option value="url_decode">URL Decode</option>
            <option value="sha256">SHA-256 Hash</option>
          </select>
          <button
            type="button"
            className="action-btn action-btn-compact"
            onClick={() => void runRecipe()}
          >
            Run
          </button>
        </div>
      </div>
      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}
      <div className="form-grid">
        <label className="form-field">
          <span>Input</span>
          <textarea
            className="filter-input"
            rows={3}
            placeholder="Paste IOC, Base64, hex, URL, or text..."
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
        </label>
        <label className="form-field">
          <span>Output</span>
          <textarea
            className="filter-input"
            rows={3}
            readOnly
            placeholder="Result appears here..."
            value={output}
          />
        </label>
      </div>
    </div>
  );
}
