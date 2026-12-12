// @ts-check
import { defineConfig } from "astro/config";
import sitemap from "@astrojs/sitemap";

// Never inline scripts or styles: the CSP is `script-src 'self'; style-src 'self'`.
export default defineConfig({
  site: "https://vestra.example",
  trailingSlash: "ignore",
  // Canonical URLs have no trailing slash, so the sitemap lists them the same way.
  integrations: [
    sitemap({
      serialize: (item) => ({ ...item, url: item.url.replace(/^(https:\/\/[^/]+\/.+)\/$/, "$1") }),
    }),
  ],
  build: { format: "directory", inlineStylesheets: "never" },
  vite: { build: { assetsInlineLimit: 0 } },
});
