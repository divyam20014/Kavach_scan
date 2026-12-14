import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// Dev server is loopback-only and proxies /api to the backend (python -m app on 127.0.0.1:8765).
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://127.0.0.1:8765", changeOrigin: false },
    },
  },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
  build: {
    outDir: "dist",
    sourcemap: false,
    rollupOptions: {
      output: {
        // Long-lived vendor chunks cache across releases; app code changes don't invalidate them.
        manualChunks(id: string) {
          if (!id.includes("node_modules")) return undefined;
          if (/[\\/](react|react-dom|scheduler|react-router|react-router-dom)[\\/]/.test(id)) return "react";
          if (id.includes("@mantine")) return "mantine";
          if (id.includes("@tanstack")) return "query";
          return "vendor";
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
    include: ["src/**/*.test.{ts,tsx}"],
    testTimeout: 30000, // multi-step form flows in jsdom are slow when test files run in parallel (6-12 s alone, >15 s under load)
  },
});
