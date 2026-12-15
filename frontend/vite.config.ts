import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
const target = process.env.API_PROXY || "http://127.0.0.1:8000";
const proxy = {
  "/api": { target, changeOrigin: true },
  // Telemetria ao vivo do host (WebSocket). O token viaja na primeira mensagem, não na URL.
  "/ws": { target, changeOrigin: true, ws: true },
};
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy, host: "127.0.0.1" },
  preview: { proxy, host: "127.0.0.1" },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (
            id.includes("node_modules/recharts") ||
            id.includes("node_modules/d3-")
          )
            return "charts";
        },
      },
    },
  },
});
