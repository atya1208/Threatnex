import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  computeParticleCount,
  shouldRenderSnow,
  SnowCanvas,
} from "../src/components/ui/SnowCanvas";

function mockMatchMedia(prefersReduced: boolean) {
  Object.defineProperty(globalThis, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: query.includes("prefers-reduced-motion") ? prefersReduced : false,
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

describe("P1 SnowCanvas", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("evaluates motion suppression matrix accurately", () => {
    expect(shouldRenderSnow("none", "system", false)).toBe(false);
    expect(shouldRenderSnow("none", "allow", false)).toBe(false);
    expect(shouldRenderSnow("snow", "reduce", false)).toBe(false);
    expect(shouldRenderSnow("snow", "system", true)).toBe(false);
    expect(shouldRenderSnow("snow", "system", false)).toBe(true);
    expect(shouldRenderSnow("snow", "allow", true)).toBe(true);
  });

  it("does not mount canvas when disabled or suppressed by OS reduced motion", () => {
    mockMatchMedia(true);
    const { rerender } = render(
      <SnowCanvas backgroundEffect="none" reducedMotionOverride="system" />
    );
    expect(screen.queryByTestId("snow-canvas")).not.toBeInTheDocument();

    rerender(<SnowCanvas backgroundEffect="snow" reducedMotionOverride="system" />);
    expect(screen.queryByTestId("snow-canvas")).not.toBeInTheDocument();

    rerender(<SnowCanvas backgroundEffect="snow" reducedMotionOverride="reduce" />);
    expect(screen.queryByTestId("snow-canvas")).not.toBeInTheDocument();
  });

  it("scales particle density responsively within safe performance bounds", () => {
    expect(computeParticleCount(390, 844)).toBe(48);
    expect(computeParticleCount(1280, 720)).toBeGreaterThanOrEqual(70);
    expect(computeParticleCount(3840, 2160)).toBe(112);
  });

  it("mounts canvas and cancels requestAnimationFrame cleanly on unmount when allowed", () => {
    mockMatchMedia(true);
    const fakeCtx = {
      clearRect: vi.fn(),
      beginPath: vi.fn(),
      arc: vi.fn(),
      fill: vi.fn(),
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
      fillStyle: "",
      strokeStyle: "",
      lineWidth: 1,
    };
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(
      fakeCtx as unknown as CanvasRenderingContext2D
    );
    const rafSpy = vi.spyOn(globalThis, "requestAnimationFrame").mockReturnValue(77);
    const cancelSpy = vi.spyOn(globalThis, "cancelAnimationFrame").mockImplementation(() => {});

    const { unmount } = render(
      <SnowCanvas backgroundEffect="snow" reducedMotionOverride="allow" theme="dark" />
    );
    expect(screen.getByTestId("snow-canvas")).toBeInTheDocument();
    expect(rafSpy).toHaveBeenCalled();

    unmount();
    expect(cancelSpy).toHaveBeenCalledWith(77);
  });
});
