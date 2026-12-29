import { defineConfig, devices } from "@playwright/test";

const appPort = Number(process.env.ARKHE_COMPUTER_PORT || 4174);
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;

export const APP_BASE_URL = `http://127.0.0.1:${appPort}`;

const STATIC_SPA_SERVER_SCRIPT = [
  "import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';",
  "import { createServer } from 'node:http';",
  "import { extname, join, normalize, resolve } from 'node:path';",
  "import { pathToFileURL } from 'node:url';",
  "process.env.ARKHE_SKIP_LIVE = '1';",
  "const root = resolve(process.cwd(), 'dist');",
  "const apiDir = resolve(process.cwd(), 'api');",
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
  "const apiHandlers = new Map();",
  "const server = createServer(async (req, res) => {",
  "  const urlPath = (req.url || '/').split('?')[0];",
  "  if (urlPath.startsWith('/api/')) {",
  "    const epName = urlPath.slice(5).replace(/[^a-z0-9-]/gi, '');",
  "    const handlerPath = resolve(apiDir, epName + '.js');",
  "    if (epName && handlerPath.startsWith(apiDir) && existsSync(handlerPath)) {",
  "      try {",
  "        let fn = apiHandlers.get(epName);",
  "        if (!fn) { fn = (await import(pathToFileURL(handlerPath).href)).default; apiHandlers.set(epName, fn); }",
  "        let code = 200;",
  "        const adapter = {",
  "          setHeader: (k, v) => res.setHeader(k, v),",
  "          getHeader: (k) => res.getHeader(k),",
  "          status: (c) => { code = c; return adapter; },",
  "          json: (p) => { res.setHeader('Content-Type', 'application/json; charset=utf-8'); res.writeHead(code); res.end(JSON.stringify(p)); return adapter; },",
  "          send: (p) => { res.writeHead(code); res.end(typeof p === 'string' ? p : JSON.stringify(p)); return adapter; },",
  "          end: (p = '') => { res.writeHead(code); res.end(p); return adapter; },",
  "        };",
  "        await fn(req, adapter);",
  "        return;",
  "      } catch (err) { res.writeHead(500, { ...securityHeaders, 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: String(err) } })); return; }",
  "    }",
  "    res.writeHead(404, { ...securityHeaders, 'Content-Type': 'application/json' });",
  "    res.end(JSON.stringify({ error: { code: 'NOT_FOUND', message: 'Endpoint API não encontrado.' } }));",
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
  testDir: ".",
  testMatch: ["e2e/**/*.spec.ts", "tests/**/*.spec.ts"],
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
