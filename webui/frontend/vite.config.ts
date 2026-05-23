import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

export default defineConfig({
  base: process.env.WEBUI_BASE ?? "/webui/",
  plugins: [vue()],
  resolve: {
    // Prefer source TS modules when old generated JS files are still present locally.
    extensions: [".mjs", ".ts", ".tsx", ".js", ".jsx", ".json"],
  },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8765",
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
