import { useEffect, useRef, useState } from "react";

export type BackgroundEffect = "none" | "snow" | "spiral";
export type ReducedMotionOverride = "system" | "reduce" | "allow";

interface SnowCanvasProps {
  backgroundEffect: BackgroundEffect;
  reducedMotionOverride: ReducedMotionOverride;
  theme?: "dark" | "light";
  showWatermark?: boolean;
  brandLabel?: string;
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
  if (backgroundEffect === "none") return false;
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
  theme = "light",
  showWatermark = true,
  brandLabel = "THREATNEX",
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

    if (backgroundEffect === "spiral") {
      let frameId = 0;
      let t = 0;
      const rand = createSeededRandom(0x2026a155);

      const resizeSpiral = () => {
        canvas.width = globalThis.innerWidth || 1280;
        canvas.height = globalThis.innerHeight || 720;
      };
      resizeSpiral();
      globalThis.addEventListener("resize", resizeSpiral);

      // Smooth volumetric light ribbons (not harsh 1px spiderweb lines)
      const ribbons = Array.from({ length: 48 }, (_, i) => ({
        angle: (i / 48) * Math.PI * 2,
        spread: 0.45 + rand() * 0.45,
        radiusFrac: 0.65 + rand() * 0.35,
        phase: rand() * Math.PI * 2,
        speed: 0.25 + rand() * 0.35,
        hue: i % 3 === 0 ? "56, 189, 248" : i % 3 === 1 ? "167, 139, 250" : "232, 121, 249",
      }));

      // Soft bokeh ring particles
      const dust = Array.from({ length: 110 }, () => ({
        angle: rand() * Math.PI * 2,
        radiusFrac: 0.52 + rand() * 0.5,
        speed: 0.0007 + rand() * 0.0014,
        size: 0.9 + rand() * 2.2,
        alpha: 0.14 + rand() * 0.38,
        hue: rand() > 0.5 ? "56, 189, 248" : "192, 132, 252",
      }));

      const renderSpiral = () => {
        const w = canvas.width;
        const h = canvas.height;
        ctx.clearRect(0, 0, w, h);

        const isLight = theme === "light";
        // Positioned subtly in the right ambient space so it frames content without colliding with text
        const cx = w * 0.80;
        const cy = h * 0.64;
        const maxR = Math.min(w, h) * 0.44;
        const tiltY = 0.78;
        const hasGrad = typeof ctx.createRadialGradient === "function";
        const prevComp = ctx.globalCompositeOperation;
        ctx.globalCompositeOperation = isLight ? "source-over" : "screen";

        // 1. Soft multi-layered volumetric nebula bloom
        if (hasGrad) {
          const outerBloom = ctx.createRadialGradient(cx, cy, maxR * 0.08, cx, cy, maxR * 1.35);
          outerBloom.addColorStop(0, isLight ? "rgba(14, 165, 233, 0.12)" : "rgba(56, 189, 248, 0.20)");
          outerBloom.addColorStop(0.32, isLight ? "rgba(139, 92, 246, 0.09)" : "rgba(124, 58, 237, 0.18)");
          outerBloom.addColorStop(0.65, isLight ? "rgba(217, 70, 239, 0.04)" : "rgba(192, 38, 211, 0.08)");
          outerBloom.addColorStop(1, "rgba(5, 8, 25, 0)");
          ctx.fillStyle = outerBloom;
          ctx.beginPath();
          ctx.arc(cx, cy, maxR * 1.35, 0, Math.PI * 2);
          ctx.fill();
        }

        // 2. Feathered plasma light-waves (thick soft glow pass + fine highlight pass)
        const innerR = maxR * 0.2;
        for (const r of ribbons) {
          const a0 = r.angle + t * 0.14;
          const sway = Math.sin(t * r.speed + r.phase) * 0.18;
          const aMid = a0 + r.spread * 0.55 + sway;
          const aEnd = a0 + r.spread + sway;
          const rEnd = maxR * r.radiusFrac;
          const rMid = innerR + (rEnd - innerR) * 0.55;

          const x0 = cx + Math.cos(a0) * innerR;
          const y0 = cy + Math.sin(a0) * innerR * tiltY;
          const xm = cx + Math.cos(aMid) * rMid;
          const ym = cy + Math.sin(aMid) * rMid * tiltY;
          const x1 = cx + Math.cos(aEnd) * rEnd;
          const y1 = cy + Math.sin(aEnd) * rEnd * tiltY;

          // Soft wide glow ribbon
          ctx.beginPath();
          ctx.moveTo(x0, y0);
          if (typeof ctx.quadraticCurveTo === "function") {
            ctx.quadraticCurveTo(xm, ym, x1, y1);
          } else {
            ctx.lineTo(x1, y1);
          }
          ctx.strokeStyle = `rgba(${r.hue}, ${isLight ? "0.05" : "0.09"})`;
          ctx.lineWidth = 6.5;
          ctx.stroke();

          // Subtle luminous filament core
          ctx.strokeStyle = `rgba(${r.hue}, ${isLight ? "0.10" : "0.18"})`;
          ctx.lineWidth = 1.1;
          ctx.stroke();
        }

        // 3. Soft Glowing Iris Rings
        for (const scale of [0.38, 0.72, 0.96]) {
          ctx.beginPath();
          if (typeof ctx.ellipse === "function") {
            ctx.ellipse(cx, cy, maxR * scale, maxR * scale * tiltY, -0.22, 0, Math.PI * 2);
          } else {
            ctx.arc(cx, cy, maxR * scale, 0, Math.PI * 2);
          }
          ctx.strokeStyle = isLight ? "rgba(99, 102, 241, 0.10)" : "rgba(125, 211, 252, 0.14)";
          ctx.lineWidth = scale === 0.72 ? 1.8 : 1.0;
          ctx.stroke();
        }

        // 4. Orbiting Soft Bokeh Dust
        for (const p of dust) {
          p.angle += p.speed;
          const px = cx + Math.cos(p.angle) * (maxR * p.radiusFrac);
          const py = cy + Math.sin(p.angle) * (maxR * p.radiusFrac) * tiltY;
          ctx.beginPath();
          ctx.arc(px, py, p.size, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(${p.hue}, ${(p.alpha * (isLight ? 0.45 : 0.75)).toFixed(3)})`;
          ctx.fill();
        }

        // 5. Smooth Glowing Core (No harsh wireframe mesh)
        if (hasGrad) {
          const core = ctx.createRadialGradient(cx, cy, 2, cx, cy, innerR * 1.15);
          core.addColorStop(0, isLight ? "rgba(56, 189, 248, 0.35)" : "rgba(186, 230, 253, 0.62)");
          core.addColorStop(0.35, isLight ? "rgba(59, 130, 246, 0.20)" : "rgba(56, 189, 248, 0.34)");
          core.addColorStop(0.75, isLight ? "rgba(139, 92, 246, 0.08)" : "rgba(139, 92, 246, 0.16)");
          core.addColorStop(1, "rgba(5, 8, 25, 0)");
          ctx.fillStyle = core;
          ctx.beginPath();
          ctx.arc(cx, cy, innerR * 1.15, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.globalCompositeOperation = prevComp;
        t += 0.008;
        frameId = globalThis.requestAnimationFrame(renderSpiral);
      };

      frameId = globalThis.requestAnimationFrame(renderSpiral);
      return () => {
        globalThis.cancelAnimationFrame(frameId);
        globalThis.removeEventListener("resize", resizeSpiral);
      };
    }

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
  }, [active, backgroundEffect, theme]);

  if (!active) return null;

  return (
    <>
      <canvas
        ref={canvasRef}
        className="snow-canvas"
        aria-hidden="true"
        data-testid="snow-canvas"
      />
      {showWatermark && (
        <div className="snow-watermark" aria-hidden="true" data-testid="snow-watermark">
          {brandLabel || "THREATNEX"}
        </div>
      )}
    </>
  );
}
