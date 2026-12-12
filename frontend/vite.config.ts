import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// scripts/nullexpert.sh exports these to match whatever API host/port it actually
// started, so the dev proxy never points at a stale hardcoded value.
const apiHost = process.env.NULLEXPERT_API_HOST || "127.0.0.1";
const apiPort = process.env.NULLEXPERT_API_PORT || "5001";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": `http://${apiHost}:${apiPort}`,
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
  },
  build: {
    // No public source maps: the production bundle ships without them (KLR-078).
    sourcemap: false,
    target: "es2022",
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "vendor-react",
              test: /node_modules[\\/](react|react-dom|react-router|@tanstack|scheduler)[\\/]/,
              priority: 20,
            },
            {
              name: "vendor-icons",
              test: /node_modules[\\/]lucide-react[\\/]/,
              priority: 15,
            },
          ],
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    clearMocks: true,
    restoreMocks: true,
    // Headroom for the async waits above (see src/test/setup.ts).
    testTimeout: 15000,
  },
});
