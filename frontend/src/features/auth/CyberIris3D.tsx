import { useEffect, useRef } from "react";
import * as THREE from "three";

function createGlowTexture(): THREE.CanvasTexture | null {
  const size = 64;
  const c = document.createElement("canvas");
  c.width = size;
  c.height = size;
  const ctx = c.getContext("2d");
  if (!ctx) return null;
  const grad = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  grad.addColorStop(0, "rgba(255, 255, 255, 1)");
  grad.addColorStop(0.25, "rgba(220, 240, 255, 0.85)");
  grad.addColorStop(0.6, "rgba(139, 92, 246, 0.28)");
  grad.addColorStop(1, "rgba(0, 0, 0, 0)");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  const tex = new THREE.CanvasTexture(c);
  tex.needsUpdate = true;
  return tex;
}

export function CyberIris3D({ centered = false }: { centered?: boolean } = {}) {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
    } catch {
      return;
    }

    const width = container.clientWidth || 1200;
    const height = container.clientHeight || 680;
    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(globalThis.devicePixelRatio || 1, 2));
    renderer.domElement.style.width = "100%";
    renderer.domElement.style.height = "100%";
    renderer.domElement.style.display = "block";
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 100);
    camera.position.z = 10.4;

    const glowTex = createGlowTexture();
    const irisGroup = new THREE.Group();
    irisGroup.position.x = centered ? 0 : width > 900 ? 2.35 : 0;
    irisGroup.rotation.x = 0.36;
    irisGroup.rotation.y = -0.18;
    scene.add(irisGroup);

    // 1. Central 3D Rotating Geodesic Core
    const coreGeo = new THREE.IcosahedronGeometry(1.08, 2);
    const coreMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      wireframe: true,
      transparent: true,
      opacity: 0.72,
    });
    const coreWire = new THREE.Mesh(coreGeo, coreMat);
    irisGroup.add(coreWire);

    const innerGeo = new THREE.SphereGeometry(0.96, 32, 32);
    const innerMat = new THREE.MeshBasicMaterial({
      color: 0x1d4ed8,
      transparent: true,
      opacity: 0.55,
    });
    const innerSphere = new THREE.Mesh(innerGeo, innerMat);
    irisGroup.add(innerSphere);

    let coreSprite: THREE.Sprite | null = null;
    if (glowTex) {
      const spriteMat = new THREE.SpriteMaterial({
        map: glowTex,
        color: 0x7dd3fc,
        transparent: true,
        opacity: 0.95,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      });
      coreSprite = new THREE.Sprite(spriteMat);
      coreSprite.scale.set(3.4, 3.4, 1);
      irisGroup.add(coreSprite);
    }

    // 2. 12,000 Swirling 3D Cyber-Iris Plasma Filaments
    const filamentCount = 12000;
    const fPos = new Float32Array(filamentCount * 3);
    const fCol = new Float32Array(filamentCount * 3);
    const arms = 64;

    const cInner = new THREE.Color("#e0f2fe");
    const cCyan = new THREE.Color("#38bdf8");
    const cViolet = new THREE.Color("#a855f7");
    const cMagenta = new THREE.Color("#ec4899");
    const tmpColor = new THREE.Color();

    for (let i = 0; i < filamentCount; i++) {
      const arm = i % arms;
      const frac = Math.pow(Math.random(), 0.78); // denser near core
      const radius = 1.12 + frac * 2.75;
      const baseAngle = (arm / arms) * Math.PI * 2;
      const swirl = frac * 1.45 + Math.sin(frac * 9 + arm) * 0.14;
      const jitter = (Math.random() - 0.5) * (0.03 + frac * 0.11);
      const angle = baseAngle + swirl + jitter;

      // Subtle 3D funnel depth
      const zDepth = (Math.random() - 0.5) * 0.35 + Math.sin(frac * Math.PI) * 0.32;

      fPos[i * 3] = Math.cos(angle) * radius;
      fPos[i * 3 + 1] = Math.sin(angle) * radius;
      fPos[i * 3 + 2] = zDepth;

      if (frac < 0.22) {
        tmpColor.lerpColors(cInner, cCyan, frac / 0.22);
      } else if (frac < 0.62) {
        tmpColor.lerpColors(cCyan, cViolet, (frac - 0.22) / 0.4);
      } else {
        tmpColor.lerpColors(cViolet, i % 4 === 0 ? cCyan : cMagenta, (frac - 0.62) / 0.38);
      }
      fCol[i * 3] = tmpColor.r;
      fCol[i * 3 + 1] = tmpColor.g;
      fCol[i * 3 + 2] = tmpColor.b;
    }

    const filamentGeo = new THREE.BufferGeometry();
    filamentGeo.setAttribute("position", new THREE.BufferAttribute(fPos, 3));
    filamentGeo.setAttribute("color", new THREE.BufferAttribute(fCol, 3));

    const filamentMat = new THREE.PointsMaterial({
      size: 0.12,
      map: glowTex ?? undefined,
      vertexColors: true,
      transparent: true,
      opacity: 0.92,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    });
    const filamentPoints = new THREE.Points(filamentGeo, filamentMat);
    irisGroup.add(filamentPoints);

    // 3. 2,800 Outer Orbiting Bokeh Halo Ring Particles
    const haloCount = 2800;
    const hPos = new Float32Array(haloCount * 3);
    const hCol = new Float32Array(haloCount * 3);
    const cGold = new THREE.Color("#fde047");

    for (let i = 0; i < haloCount; i++) {
      const angle = Math.random() * Math.PI * 2;
      const ringBand = i % 3 === 0 ? 3.55 : 4.05;
      const r = ringBand + (Math.random() - 0.5) * 0.22;
      hPos[i * 3] = Math.cos(angle) * r;
      hPos[i * 3 + 1] = Math.sin(angle) * r;
      hPos[i * 3 + 2] = (Math.random() - 0.5) * 0.45;

      const pick = i % 5;
      const col = pick === 0 ? cCyan : pick === 1 ? cMagenta : pick === 2 ? cGold : cViolet;
      hCol[i * 3] = col.r;
      hCol[i * 3 + 1] = col.g;
      hCol[i * 3 + 2] = col.b;
    }

    const haloGeo = new THREE.BufferGeometry();
    haloGeo.setAttribute("position", new THREE.BufferAttribute(hPos, 3));
    haloGeo.setAttribute("color", new THREE.BufferAttribute(hCol, 3));

    const haloMat = new THREE.PointsMaterial({
      size: 0.11,
      map: glowTex ?? undefined,
      vertexColors: true,
      transparent: true,
      opacity: 0.88,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    });
    const haloPoints = new THREE.Points(haloGeo, haloMat);
    irisGroup.add(haloPoints);

    // Mouse parallax
    let targetRotX = 0.36;
    let targetRotY = -0.18;
    const onMouseMove = (e: MouseEvent) => {
      const nx = e.clientX / (globalThis.innerWidth || 1280) - 0.5;
      const ny = e.clientY / (globalThis.innerHeight || 720) - 0.5;
      targetRotX = 0.36 + ny * 0.18;
      targetRotY = -0.18 + nx * 0.22;
    };
    globalThis.addEventListener("mousemove", onMouseMove);

    const onResize = () => {
      const w = container.clientWidth || 1200;
      const h = container.clientHeight || 680;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      irisGroup.position.x = centered ? 0 : w > 900 ? 2.35 : 0;
    };
    globalThis.addEventListener("resize", onResize);

    let frameId = 0;
    let t = 0;
    const animate = () => {
      frameId = globalThis.requestAnimationFrame(animate);
      t += 0.008;

      coreWire.rotation.y += 0.0055;
      coreWire.rotation.x += 0.0025;
      filamentPoints.rotation.z -= 0.0024;
      haloPoints.rotation.z += 0.0014;

      const pulse = 1 + Math.sin(t * 1.4) * 0.025;
      irisGroup.scale.set(pulse, pulse, pulse);
      irisGroup.rotation.x += (targetRotX - irisGroup.rotation.x) * 0.04;
      irisGroup.rotation.y += (targetRotY - irisGroup.rotation.y) * 0.04;

      renderer.render(scene, camera);
    };
    animate();

    return () => {
      globalThis.cancelAnimationFrame(frameId);
      globalThis.removeEventListener("mousemove", onMouseMove);
      globalThis.removeEventListener("resize", onResize);
      coreGeo.dispose();
      coreMat.dispose();
      innerGeo.dispose();
      innerMat.dispose();
      filamentGeo.dispose();
      filamentMat.dispose();
      haloGeo.dispose();
      haloMat.dispose();
      glowTex?.dispose();
      if (coreSprite) coreSprite.material.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [centered]);

  return <div ref={containerRef} className="cyber-iris-canvas" aria-hidden="true" />;
}
