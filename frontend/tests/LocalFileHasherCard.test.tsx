import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  computeLocalFileHashes,
  LocalFileHasherCard,
  MAX_LOCAL_HASH_FILE_BYTES,
} from "../src/features/iocs/LocalFileHasherCard";

// Known NIST test vectors for ASCII "abc"
const ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ABC_SHA1 = "a9993e364706816aba3e25717850c26c9cd0d89d";

describe("M19 GAP-06 LocalFileHasherCard", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("computes exact NIST SHA-256 and SHA-1 digests locally without uploading", async () => {
    const file = {
      name: "sample.bin",
      size: 3,
      arrayBuffer: async () => new TextEncoder().encode("abc").buffer,
    };
    const res = await computeLocalFileHashes(file);
    expect(res.fileName).toBe("sample.bin");
    expect(res.fileSize).toBe(3);
    expect(res.sha256).toBe(ABC_SHA256);
    expect(res.sha1).toBe(ABC_SHA1);
  });

  it("rejects files larger than the 50 MiB browser memory guard", async () => {
    const huge = {
      name: "huge.bin",
      size: MAX_LOCAL_HASH_FILE_BYTES + 1,
      arrayBuffer: async () => new ArrayBuffer(0),
    };
    await expect(computeLocalFileHashes(huge)).rejects.toThrow("50 MiB");
  });

  it("renders computed digests and prefills the Create-IOC form on click", async () => {
    const onUseHash = vi.fn();
    render(<LocalFileHasherCard onUseHash={onUseHash} />);

    expect(screen.getByText(/Zero upload/i)).toBeInTheDocument();
    const input = screen.getByLabelText("Select local file to hash");
    const file = new File(["abc"], "suspect.exe", { type: "application/octet-stream" });
    Object.defineProperty(file, "arrayBuffer", {
      value: async () => new TextEncoder().encode("abc").buffer,
    });

    fireEvent.change(input, { target: { files: [file] } });

    await waitFor(() => expect(screen.getByText(ABC_SHA256)).toBeInTheDocument());
    expect(screen.getByText(ABC_SHA1)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Use SHA256 in IOC Form" }));
    expect(onUseHash).toHaveBeenCalledWith("sha256", ABC_SHA256, "suspect.exe");
  });
});
