import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { ROUTE_SEO_ENTRIES, renderRouteSeoHtml } from "./src/route-seo";

function staticRouteSeoHtmlPlugin(): Plugin {
  return {
    name: "arkhe-static-route-seo-html",
    apply: "build",
    enforce: "post",
    generateBundle(_options, bundle) {
      const indexAsset = bundle["index.html"];
      if (!indexAsset || indexAsset.type !== "asset") {
        throw new Error("FAIL_CLOSED: artefato index.html ausente no bundle de produção.");
      }

      const templateHtml =
        typeof indexAsset.source === "string"
          ? indexAsset.source
          : new TextDecoder().decode(indexAsset.source);

      for (const entry of ROUTE_SEO_ENTRIES) {
        const renderedHtml = renderRouteSeoHtml(templateHtml, entry);
        if (entry.path === "/") {
          indexAsset.source = renderedHtml;
        } else {
          this.emitFile({
            type: "asset",
            fileName: `${entry.path.replace(/^\/+/, "")}/index.html`,
            source: renderedHtml,
          });
        }
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), staticRouteSeoHtmlPlugin()],
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
  },
});
