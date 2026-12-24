import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import webExtension from "vite-plugin-web-extension";

const target = process.env.TARGET || "chrome";

export default defineConfig({
  plugins: [
    vue(),
    webExtension({
      manifest: "src/manifest.json",
      browser: target,
    }),
  ],
});
