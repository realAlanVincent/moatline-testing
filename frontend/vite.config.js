import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const apiTarget = process.env.MOATLINE_API_TARGET || process.env.VITE_API_URL || "http://127.0.0.1:8000";

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": {
        target: apiTarget,
        changeOrigin: true,
      },
      "/v1": {
        target: apiTarget,
        changeOrigin: true,
      },
    },
  },
});
