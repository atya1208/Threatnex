import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [tailwindcss(), react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/react") || id.includes("node_modules/scheduler")) {
            return "react-vendor";
          }
          if (id.includes("node_modules/three/build/three.core")) {
            return "vendor-three-core";
          }
          if (id.includes("node_modules/three")) {
            return "vendor-three";
          }
          if (
            id.includes("node_modules/recharts") ||
            id.includes("node_modules/d3-") ||
            id.includes("node_modules/victory-vendor") ||
            id.includes("node_modules/decimal.js-light") ||
            id.includes("node_modules/es-toolkit") ||
            id.includes("node_modules/@reduxjs/toolkit")
          ) {
            return "vendor-charts";
          }
          if (id.includes("node_modules/lucide-react")) {
            return "vendor-icons";
          }
          if (id.includes("node_modules/")) {
            return "vendor-misc";
          }
          if (id.includes("/src/lib/") || id.includes("/src/components/ui/")) {
            return "shared-ui";
          }
          if (
            id.includes("/features/vulnerabilities/") ||
            id.includes("/features/campaigns/") ||
            id.includes("/features/malware/") ||
            id.includes("/features/threat-actors/")
          ) {
            return "phase3-intel";
          }
          if (id.includes("/features/reports/")) {
            return "p2-reports";
          }
          if (id.includes("/features/hunting/")) {
            return "p3-hunting";
          }
          if (id.includes("/features/recommendations/")) {
            return "p4-recommender";
          }
          if (id.includes("/features/mitre/")) {
            return "p6-mitre";
          }
          if (id.includes("/features/threat-correlation/")) {
            return "p6-correlation";
          }
          if (id.includes("/features/ai-assistant/")) {
            return "p6-ai";
          }
          if (id.includes("/features/stix-taxii/")) {
            return "p6-stix";
          }
          if (id.includes("/features/analytics/")) {
            return "p6-analytics";
          }
          if (id.includes("/features/notifications/")) {
            return "p6-notifications";
          }
          if (id.includes("/features/detections/")) {
            return "p6-detections";
          }
          if (
            id.includes("/features/iocs/") ||
            id.includes("/features/ioc-imports/") ||
            id.includes("/features/ioc-classification/") ||
            id.includes("/features/enrichment/") ||
            id.includes("/features/risk-assessment/")
          ) {
            return "phase3-iocs";
          }
          if (
            id.includes("/features/sources/") ||
            id.includes("/features/feeds/") ||
            id.includes("/features/certin/") ||
            id.includes("/features/global-feed/") ||
            id.includes("/features/search/") ||
            id.includes("/features/processing/") ||
            id.includes("/features/correlation/") ||
            id.includes("/features/bookmarks/")
          ) {
            return "phase2-feeds";
          }
          return undefined;
        },
      },
    },
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
    },
    watch: {
      ignored: ["**/node_modules/**", "**/dist/**", "**/.git/**"],
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./tests/setup.ts",
  },
});
