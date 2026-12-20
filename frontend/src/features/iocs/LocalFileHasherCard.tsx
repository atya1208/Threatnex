import { useRef, useState } from "react";
import type { ChangeEvent } from "react";

export const MAX_LOCAL_HASH_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB browser memory guard

export interface ComputedFileHashes {
  fileName: string;
  fileSize: number;
  sha256: string;
  sha1: string;
}

interface LocalFileHasherCardProps {
  onUseHash: (iocType: "sha256" | "sha1", digest: string, fileName: string) => void;
}

function bufferToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function computeLocalFileHashes(
  file: Pick<File, "name" | "size" | "arrayBuffer">
): Promise<ComputedFileHashes> {
  if (file.size > MAX_LOCAL_HASH_FILE_BYTES) {
    throw new Error(
      `File exceeds the 50 MiB local browser hashing limit (${(
        file.size /
        (1024 * 1024)
      ).toFixed(1)} MiB).`
    );
  }
  if (!globalThis.crypto?.subtle?.digest) {
    throw new Error(
      "Web Crypto API is unavailable in this browser context (HTTPS or localhost required)."
    );
  }
  const buffer = await file.arrayBuffer();
  const [sha256Buf, sha1Buf] = await Promise.all([
    globalThis.crypto.subtle.digest("SHA-256", buffer),
    globalThis.crypto.subtle.digest("SHA-1", buffer),
  ]);
  return {
    fileName: file.name,
    fileSize: file.size,
    sha256: bufferToHex(sha256Buf),
    sha1: bufferToHex(sha1Buf),
  };
}

export function LocalFileHasherCard({ onUseHash }: LocalFileHasherCardProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [hashing, setHashing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ComputedFileHashes | null>(null);
  const [copiedAlgo, setCopiedAlgo] = useState<string | null>(null);

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setError(null);
    setResult(null);
    setCopiedAlgo(null);
    setHashing(true);
    try {
      const computed = await computeLocalFileHashes(file);
      setResult(computed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to hash file locally.");
    } finally {
      setHashing(false);
    }
  };

  const handleCopy = async (label: string, value: string) => {
    try {
      if (globalThis.navigator?.clipboard?.writeText) {
        await globalThis.navigator.clipboard.writeText(value);
      }
      setCopiedAlgo(label);
    } catch {
      setCopiedAlgo(null);
    }
  };

  const handleClear = () => {
    setResult(null);
    setError(null);
    setCopiedAlgo(null);
    if (inputRef.current) inputRef.current.value = "";
  };

  return (
    <section className="sub-card" aria-label="Local File Hash Calculator">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "8px",
        }}
      >
        <h3 className="sub-card-title" style={{ margin: 0 }}>
          Local File Hash Calculator
        </h3>
        <span className="tiny-pill tiny-pill-muted">
          Zero upload — computed strictly in browser memory
        </span>
      </div>
      <p className="muted" style={{ fontSize: "0.86rem", marginTop: "6px" }}>
        Select a suspicious sample file (max 50 MiB) to compute SHA-256 and SHA-1 locally without
        sending any file bytes to the THREATNEX server.
      </p>
      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
        <input
          ref={inputRef}
          type="file"
          aria-label="Select local file to hash"
          className="filter-input"
          disabled={hashing}
          onChange={(e) => void handleFileChange(e)}
        />
        {(result || error) && (
          <button type="button" className="btn btn-secondary btn-sm" onClick={handleClear}>
            Clear
          </button>
        )}
      </div>

      {hashing && (
        <p className="muted" role="status" style={{ marginTop: "8px" }}>
          Computing SHA-256 and SHA-1 locally...
        </p>
      )}
      {error && (
        <p className="alert alert-error" role="alert" style={{ marginTop: "8px" }}>
          {error}
        </p>
      )}
      {result && (
        <div style={{ marginTop: "10px", display: "grid", gap: "8px" }}>
          <div className="muted" style={{ fontSize: "0.84rem" }}>
            File: <strong>{result.fileName}</strong> ({result.fileSize} bytes)
          </div>
          {(["sha256", "sha1"] as const).map((algo) => {
            const digest = result[algo];
            return (
              <div
                key={algo}
                style={{
                  display: "flex",
                  gap: "8px",
                  flexWrap: "wrap",
                  alignItems: "center",
                  fontSize: "0.84rem",
                }}
              >
                <strong style={{ minWidth: "56px" }}>{algo.toUpperCase()}</strong>
                <code style={{ wordBreak: "break-all", flex: "1 1 260px" }}>{digest}</code>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void handleCopy(algo, digest)}
                >
                  {copiedAlgo === algo ? "Copied" : "Copy"}
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => onUseHash(algo, digest, result.fileName)}
                >
                  Use {algo.toUpperCase()} in IOC Form
                </button>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
