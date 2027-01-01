import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { ALLOWED_P2_RELAYS, buildDecentralizedCspPolicy } from "./src/lib/p2p-contract";
import { ROUTE_SEO_ENTRIES, renderRouteSeoHtml } from "./src/route-seo";

function escapeHtmlAttr(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}

function injectDecentralizedCspMeta(html: string, metaContent: string): string {
  const metaTag = `<meta http-equiv="Content-Security-Policy" content="${escapeHtmlAttr(metaContent)}" />`;
  const existingPattern = /<meta\b[^>]*\bhttp-equiv=["']Content-Security-Policy["'][^>]*\/?>/i;
  if (existingPattern.test(html)) {
    return html.replace(existingPattern, () => metaTag);
  }
  return html.replace(/(<meta\b[^>]*\bcharset=["'][^"']+["'][^>]*\/?>)/i, `$1\n    ${metaTag}`);
}

function staticRouteSeoHtmlPlugin(): Plugin {
  let outDir = "dist";
  const cspPolicy = buildDecentralizedCspPolicy(ALLOWED_P2_RELAYS);

  return {
    name: "arkhe-static-route-seo-html",
    apply: "build",
    enforce: "post",
    configResolved(config) {
      outDir = config.build.outDir;
    },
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
        const renderedHtml = injectDecentralizedCspMeta(
          renderRouteSeoHtml(templateHtml, entry),
          cspPolicy.metaContent,
        );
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
    closeBundle() {
      const manifest = {
        schema: "arkhe.decentralized-csp.v1",
        distributionTargets: cspPolicy.distributionTargets,
        connectSrcDirective: cspPolicy.connectSrcDirective,
        relayOrigins: cspPolicy.relayOrigins,
        headers: {
          "Content-Security-Policy": cspPolicy.staticHeaderValue,
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "strict-origin-when-cross-origin",
          "X-Frame-Options": "DENY",
          "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        },
        metaContent: cspPolicy.metaContent,
      };
      writeFileSync(
        resolve(process.cwd(), outDir, "decentralized-csp-manifest.json"),
        `${JSON.stringify(manifest, null, 2)}\n`,
        "utf8",
      );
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
