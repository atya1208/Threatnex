import { useEffect, useRef, useState } from "react";

export type BackgroundEffect = "none" | "snow";
export type ReducedMotionOverride = "system" | "reduce" | "allow";

interface SnowCanvasProps {
  backgroundEffect: BackgroundEffect;
  reducedMotionOverride: ReducedMotionOverride;
  theme?: "dark" | "light";
}

interface Snowflake {
  x: number;
  y: number;
  r: number;
  speedY: number;
  driftX: number;
  opacity: number;
}

const MAX_PARTICLES = 32;

export function readPrefersReducedMotion(): boolean {
  if (typeof globalThis.matchMedia !== "function") {
    return false;
  }
  try {
    return globalThis.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

export function shouldRenderSnow(
  backgroundEffect: BackgroundEffect,
  reducedMotionOverride: ReducedMotionOverride,
  osPrefersReducedMotion: boolean
): boolean {
  if (backgroundEffect !== "snow") return false;
  if (reducedMotionOverride === "reduce") return false;
  if (reducedMotionOverride === "system" && osPrefersReducedMotion) return false;
  return true;
}

export function SnowCanvas({
  backgroundEffect,
  reducedMotionOverride,
  theme = "dark",
}: SnowCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [osReduced, setOsReduced] = useState<boolean>(readPrefersReducedMotion);

  useEffect(() => {
    if (typeof globalThis.matchMedia !== "function") return;
    let mql: MediaQueryList | null = null;
    try {
      mql = globalThis.matchMedia("(prefers-reduced-motion: reduce)");
    } catch {
      return;
    }
    const onChange = (event: MediaQueryListEvent) => setOsReduced(event.matches);
    setOsReduced(mql.matches);
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", onChange);
      return () => mql?.removeEventListener("change", onChange);
    }
    return undefined;
  }, []);

  const active = shouldRenderSnow(backgroundEffect, reducedMotionOverride, osReduced);

  useEffect(() => {
    if (!active) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId: number | null = null;
    let stopped = false;

    const resize = () => {
      canvas.width = globalThis.innerWidth || 1280;
      canvas.height = globalThis.innerHeight || 720;
    };
    resize();

    const particles: Snowflake[] = Array.from({ length: MAX_PARTICLES }, (_, i) => ({
      x: ((i * 73) % 100) * 0.01 * canvas.width,
      y: ((i * 41) % 100) * 0.01 * canvas.height,
      r: 0.9 + (i % 3) * 0.55,
      speedY: 0.18 + (i % 5) * 0.07,
      driftX: ((i % 2 === 0 ? 1 : -1) * (0.04 + (i % 3) * 0.025)),
      opacity: theme === "light" ? 0.18 + (i % 4) * 0.05 : 0.12 + (i % 4) * 0.045,
    }));

    const fillBase = theme === "light" ? "100, 116, 139" : "226, 232, 240";

    const drawFrame = () => {
      if (stopped || document.hidden) {
        rafId = null;
        return;
      }
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      for (const p of particles) {
        p.y += p.speedY;
        p.x += p.driftX;
        if (p.y > canvas.height + 4) {
          p.y = -4;
          p.x = (p.x + canvas.width) % canvas.width;
        }
        if (p.x < -4) p.x = canvas.width + 4;
        if (p.x > canvas.width + 4) p.x = -4;

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${fillBase}, ${p.opacity})`;
        ctx.fill();
      }
      rafId = globalThis.requestAnimationFrame(drawFrame);
    };

    const startLoop = () => {
      if (!stopped && !document.hidden && rafId === null) {
        rafId = globalThis.requestAnimationFrame(drawFrame);
      }
    };

    const onVisibility = () => {
      if (document.hidden && rafId !== null) {
        globalThis.cancelAnimationFrame(rafId);
        rafId = null;
      } else {
        startLoop();
      }
    };

    globalThis.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", onVisibility);
    startLoop();

    return () => {
      stopped = true;
      if (rafId !== null) {
        globalThis.cancelAnimationFrame(rafId);
        rafId = null;
      }
      globalThis.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [active, theme]);

  if (!active) return null;

  return (
    <canvas
      ref={canvasRef}
      className="snow-canvas"
      aria-hidden="true"
      data-testid="snow-canvas"
    />
  );
}
