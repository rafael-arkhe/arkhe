import { defineConfig, devices } from '@playwright/test';

const storybookPort = Number(process.env.ARKHE_UI_STORYBOOK_PORT || 6006);
const appPort = Number(process.env.ARKHE_UI_APP_PORT || 4173);
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;

export const STORYBOOK_BASE_URL = `http://127.0.0.1:${storybookPort}`;
export const APP_BASE_URL = `http://127.0.0.1:${appPort}`;

const STORYBOOK_STATIC_SERVER_SCRIPT = [
  "import { createReadStream, existsSync, statSync } from 'node:fs';",
  "import { createServer } from 'node:http';",
  "import { extname, join, normalize, resolve } from 'node:path';",
  "const root = resolve(process.cwd(), 'storybook-static');",
  `const port = ${storybookPort};`,
  "const mime = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff': 'font/woff', '.woff2': 'font/woff2', '.wasm': 'application/wasm', '.map': 'application/json' };",
  'const server = createServer((req, res) => {',
  "  const urlPath = (req.url || '/').split('?')[0];",
  "  const safeRel = normalize(decodeURIComponent(urlPath)).replace(/^(\\.\\.[/\\\\])+/, '');",
  "  let target = resolve(root, '.' + (safeRel.startsWith('/') ? safeRel : '/' + safeRel));",
  '  if (!target.startsWith(root)) { res.writeHead(403); res.end(); return; }',
  "  if (existsSync(target) && statSync(target).isDirectory()) target = join(target, 'index.html');",
  '  if (!existsSync(target) || !statSync(target).isFile()) { res.writeHead(404); res.end(); return; }',
  "  res.writeHead(200, { 'Content-Type': mime[extname(target).toLowerCase()] || 'application/octet-stream' });",
  '  createReadStream(target).pipe(res);',
  '});',
  "server.listen(port, '127.0.0.1');",
].join(' ');

/**
 * Config hermético do Playwright (chromium / firefox / webkit).
 *
 * Serve localmente, sem acesso externo à rede e sem `npx --yes`:
 *   1. `storybook-static/` em `STORYBOOK_BASE_URL` via `node:http` nativo
 *      (requer `npm run build-storybook`).
 *   2. `dist-app/` em `APP_BASE_URL` via `vite preview` já pinado em
 *      `devDependencies` (requer `npm run build:app`).
 */
export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : [['list']],
  use: {
    baseURL: STORYBOOK_BASE_URL,
    trace: 'on-first-retry',
  },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        launchOptions: executablePath ? { executablePath, args: ['--no-sandbox'] } : undefined,
      },
    },
    { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
    { name: 'webkit', use: { ...devices['Desktop Safari'] } },
  ],
  webServer: [
    {
      command: `node --input-type=module -e ${JSON.stringify(STORYBOOK_STATIC_SERVER_SCRIPT)}`,
      url: STORYBOOK_BASE_URL,
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
    },
    {
      command: `./node_modules/.bin/vite preview --config vite.config.app.ts --host 127.0.0.1 --port ${appPort} --strictPort`,
      url: APP_BASE_URL,
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
    },
  ],
});
