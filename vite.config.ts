import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "/openui/agentshield/",
  plugins: [react()],
  build: {
    outDir: "dist/client",
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:3849",
      "^/openui/?$": "http://127.0.0.1:3849",
      "/openui/assets": "http://127.0.0.1:3849",
    },
  },
});
