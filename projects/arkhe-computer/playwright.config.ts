import { defineConfig, devices } from "@playwright/test";

const appPort = Number(process.env.ARKHE_COMPUTER_PORT || 4174);
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;

export const APP_BASE_URL = `http://127.0.0.1:${appPort}`;

const STATIC_SPA_SERVER_SCRIPT = [
  "import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';",
  "import { createServer } from 'node:http';",
  "import { extname, join, normalize, resolve } from 'node:path';",
  "import { pathToFileURL } from 'node:url';",
  "const root = resolve(process.cwd(), 'dist');",
  "const chainInspectModule = await import(pathToFileURL(resolve(process.cwd(), 'api/chain-inspect.js')).href);",
  "const chainInspectHandler = chainInspectModule.default;",
  "const vercelConfig = JSON.parse(readFileSync(resolve(process.cwd(), 'vercel.json'), 'utf8'));",
  "const globalHeaders = (vercelConfig.headers || []).find((rule) => rule.source === '/(.*)')?.headers || [];",
  "const securityHeaders = Object.fromEntries(globalHeaders.map(({ key, value }) => {",
  "  if (key.toLowerCase() === 'content-security-policy') {",
  "    return [key, value.replace(/;?\\s*upgrade-insecure-requests\\b/gi, '')];",
  "  }",
  "  return [key, value];",
  "}));",
  `const port = ${appPort};`,
  "const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.webmanifest': 'application/manifest+json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml; charset=utf-8' };",
  "const server = createServer(async (req, res) => {",
  "  const urlPath = (req.url || '/').split('?')[0];",
  "  if (urlPath === '/api/chain-inspect') {",
  "    const apiRes = {",
  "      statusCode: 200,",
  "      setHeader(k, v) { res.setHeader(k, v); },",
  "      status(code) { this.statusCode = code; res.statusCode = code; return this; },",
  "      json(payload) {",
  "        res.setHeader('Content-Type', 'application/json; charset=utf-8');",
  "        res.writeHead(this.statusCode);",
  "        res.end(JSON.stringify(payload));",
  "        return this;",
  "      },",
  "    };",
  "    await chainInspectHandler(req, apiRes);",
  "    return;",
  "  }",
  "  const safeRel = normalize(decodeURIComponent(urlPath)).replace(/^(\\.\\.[/\\\\])+/, '');",
  "  let target = resolve(root, '.' + (safeRel.startsWith('/') ? safeRel : '/' + safeRel));",
  "  if (!target.startsWith(root)) { res.writeHead(403, securityHeaders); res.end(); return; }",
  "  if (existsSync(target) && statSync(target).isDirectory()) target = join(target, 'index.html');",
  "  if (!existsSync(target) || !statSync(target).isFile()) {",
  "    target = join(root, 'index.html');",
  "  }",
  "  res.writeHead(200, { ...securityHeaders, 'Content-Type': mime[extname(target).toLowerCase()] || 'application/octet-stream' });",
  "  createReadStream(target).pipe(res);",
  "});",
  "server.listen(port, '127.0.0.1');",
].join(" ");

/**
 * Configuração hermética do Playwright para `projects/arkhe-computer`.
 *
 * Serve o build de produção `dist/` localmente em `127.0.0.1` via `node:http`
 * com fallback SPA para `/index.html` e os mesmos cabeçalhos de segurança/CSP
 * definidos em `vercel.json` (exceto `upgrade-insecure-requests` em loopback HTTP).
 */
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : [["list"]],
  use: {
    baseURL: APP_BASE_URL,
    trace: "on-first-retry",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        launchOptions: executablePath ? { executablePath, args: ["--no-sandbox"] } : undefined,
      },
    },
  ],
  webServer: {
    command: `node --input-type=module -e ${JSON.stringify(STATIC_SPA_SERVER_SCRIPT)}`,
    url: APP_BASE_URL,
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
});
