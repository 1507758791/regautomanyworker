import { defineConfig } from "vitest/config";
import vue from "@vitejs/plugin-vue";

export default defineConfig({
  plugins: [vue()],
  resolve: {
    // Match the app build: source TS should beat stale generated JS files.
    extensions: [".mjs", ".ts", ".tsx", ".js", ".jsx", ".json"],
  },
  test: {
    environment: "happy-dom",
    globals: true,
  },
});
