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
  layer: 0 | 1 | 2;
  speedY: number;
  driftBase: number;
  swayAmp: number;
  swayFreq: number;
  swayPhase: number;
  opacity: number;
  angle: number;
  spin: number;
  crystalline: boolean;
}

const MIN_PARTICLES = 48;
const MAX_PARTICLES = 112;

export function computeParticleCount(width: number, height: number): number {
  const area = Math.max(1, width * height);
  const scaled = Math.round(area / 12500);
  return Math.max(MIN_PARTICLES, Math.min(MAX_PARTICLES, scaled));
}

function createSeededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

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

function buildParticles(width: number, height: number, theme: "dark" | "light"): Snowflake[] {
  const count = computeParticleCount(width, height);
  const rand = createSeededRandom(0x544e58); // Deterministic natural scatter ("TNX")
  return Array.from({ length: count }, (_, idx) => {
    const roll = idx % 10;
    const layer: 0 | 1 | 2 = roll < 5 ? 0 : roll < 8 ? 1 : 2;
    const isLight = theme === "light";

    if (layer === 0) {
      // Distant background dust: tiny, slow, subtle
      return {
        x: rand() * width,
        y: rand() * height,
        r: 0.75 + rand() * 0.75,
        layer,
        speedY: 0.16 + rand() * 0.18,
        driftBase: (rand() - 0.5) * 0.08,
        swayAmp: 0.08 + rand() * 0.12,
        swayFreq: 0.008 + rand() * 0.008,
        swayPhase: rand() * Math.PI * 2,
        opacity: isLight ? 0.14 + rand() * 0.12 : 0.11 + rand() * 0.11,
        angle: rand() * Math.PI * 2,
        spin: 0,
        crystalline: false,
      };
    }

    if (layer === 1) {
      // Mid-ground flakes: gentle sway & visible parallax
      return {
        x: rand() * width,
        y: rand() * height,
        r: 1.5 + rand() * 1.25,
        layer,
        speedY: 0.34 + rand() * 0.28,
        driftBase: (rand() - 0.5) * 0.14,
        swayAmp: 0.18 + rand() * 0.2,
        swayFreq: 0.012 + rand() * 0.01,
        swayPhase: rand() * Math.PI * 2,
        opacity: isLight ? 0.24 + rand() * 0.18 : 0.2 + rand() * 0.18,
        angle: rand() * Math.PI * 2,
        spin: (rand() - 0.5) * 0.012,
        crystalline: false,
      };
    }

    // Foreground flakes: larger, softly rotating crystalline accents
    return {
      x: rand() * width,
      y: rand() * height,
      r: 2.6 + rand() * 1.8,
      layer,
      speedY: 0.58 + rand() * 0.42,
      driftBase: (rand() - 0.5) * 0.2,
      swayAmp: 0.26 + rand() * 0.26,
      swayFreq: 0.015 + rand() * 0.012,
      swayPhase: rand() * Math.PI * 2,
      opacity: isLight ? 0.3 + rand() * 0.2 : 0.28 + rand() * 0.24,
      angle: rand() * Math.PI * 2,
      spin: (rand() - 0.5) * 0.02,
      crystalline: idx % 2 === 0,
    };
  });
}

function drawCrystal(
  ctx: CanvasRenderingContext2D,
  p: Snowflake,
  strokeBase: string
): void {
  if (typeof ctx.save !== "function" || typeof ctx.moveTo !== "function") {
    ctx.beginPath();
    ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
    ctx.fillStyle = `rgba(${strokeBase}, ${p.opacity})`;
    ctx.fill();
    return;
  }
  ctx.save();
  ctx.translate(p.x, p.y);
  ctx.rotate(p.angle);
  ctx.strokeStyle = `rgba(${strokeBase}, ${p.opacity})`;
  ctx.lineWidth = 0.85;
  ctx.beginPath();
  for (let arm = 0; arm < 3; arm++) {
    const a = (arm * Math.PI) / 3;
    const dx = Math.cos(a) * p.r;
    const dy = Math.sin(a) * p.r;
    ctx.moveTo(-dx, -dy);
    ctx.lineTo(dx, dy);
  }
  ctx.stroke();
  ctx.restore();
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
    let tick = 0;

    let particles: Snowflake[] = [];
    const resize = () => {
      canvas.width = globalThis.innerWidth || 1280;
      canvas.height = globalThis.innerHeight || 720;
      particles = buildParticles(canvas.width, canvas.height, theme);
    };
    resize();

    const fillBase = theme === "light" ? "71, 85, 105" : "226, 232, 240";
    const glowBase = theme === "light" ? "100, 116, 139" : "186, 230, 253";

    const drawFrame = () => {
      if (stopped || document.hidden) {
        rafId = null;
        return;
      }
      tick += 1;
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      for (const p of particles) {
        p.y += p.speedY;
        p.x += p.driftBase + Math.sin(tick * p.swayFreq + p.swayPhase) * p.swayAmp;
        p.angle += p.spin;

        if (p.y > canvas.height + 8) {
          p.y = -8;
          p.x = ((p.x + canvas.width * 1.13) % canvas.width);
        }
        if (p.x < -8) p.x = canvas.width + 8;
        if (p.x > canvas.width + 8) p.x = -8;

        if (p.crystalline) {
          drawCrystal(ctx, p, glowBase);
        } else {
          ctx.beginPath();
          ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(${p.layer === 2 ? glowBase : fillBase}, ${p.opacity})`;
          ctx.fill();
        }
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
