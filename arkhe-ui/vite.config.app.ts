import { resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

/**
 * Em modo desktop (`--mode desktop`), o entrypoint HTML é `desktop.html`.
 * No servidor de desenvolvimento reescreve `/` para `/desktop.html`, e no
 * build de produção renomeia `desktop.html` para `index.html` dentro de
 * `dist-desktop/` para que o Tauri (`frontendDist: "../dist-desktop"`) carregue
 * a página principal normalmente.
 */
function desktopEntryPlugin(): Plugin {
  return {
    name: 'arkhe-desktop-entry',
    enforce: 'post',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (req.url === '/' || req.url === '/index.html') {
          req.url = '/desktop.html';
        }
        next();
      });
    },
    generateBundle(_options, bundle) {
      const desktopHtml = bundle['desktop.html'];
      if (desktopHtml && desktopHtml.type === 'asset') {
        this.emitFile({
          type: 'asset',
          fileName: 'index.html',
          source: desktopHtml.source,
        });
        delete bundle['desktop.html'];
      }
    },
  };
}

/**
 * Injecta `<link rel="preload">` para o binário `.wasm` emitido no build de
 * produção, para que o navegador inicie o fetch durante o parsing do HTML em
 * paralelo com o bundle JS. Em modo dev (`ctx.bundle` indefinido) não faz nada.
 */
function preloadWasmPlugin(): Plugin {
  let base = '/';
  return {
    name: 'arkhe-preload-wasm',
    configResolved(config) {
      base = config.base;
    },
    transformIndexHtml: {
      order: 'post',
      handler(_html, ctx) {
        if (!ctx.bundle) return;
        const normalizedBase = base.endsWith('/') ? base : `${base}/`;
        return Object.values(ctx.bundle)
          .filter((item) => item.type === 'asset' && item.fileName.endsWith('.wasm'))
          .map((asset) => ({
            tag: 'link',
            attrs: {
              rel: 'preload',
              href: `${normalizedBase}${asset.fileName.replace(/^\/+/, '')}`,
              as: 'fetch',
              type: 'application/wasm',
              crossorigin: true,
            },
            injectTo: 'head' as const,
          }));
      },
    },
  };
}

/**
 * Config da **aplicação** (Fase 4) — deliberadamente separada de
 * `vite.config.ts`, que continua a ser o build da **biblioteca**.
 *
 * A separação é o ponto: `vite.config.ts` produz `dist/` (o pacote que o
 * `main`/`exports` do `package.json` vendem e que outras apps do monorepo
 * consomem, com `react` externalizado). Este produz um bundle de aplicação
 * normal — `react` incluído, entrada `index.html` — em `dist-app/`.
 *
 * `dist-app/` e não `dist/`: partilhar directoria faria com que um
 * `build:app` apagasse o pacote da biblioteca.
 *
 * Sem `@tailwindcss/vite` de propósito: a app não escreve utilidades do
 * Tailwind (ver o cabeçalho de `src/app/app.css`). Os estilos vêm do pacote
 * construído (`@arkhe/ui/styles.css`) mais o CSS semântico da app.
 *
 * **Pré-requisito:** `dist/` tem de existir — a app importa
 * `@arkhe/ui/styles.css`, que o `exports` mapeia para `dist/arkhe-ui.css`. Por
 * isso os scripts `dev:app`/`build:app` do `package.json` correm `npm run
 * build` (a biblioteca) antes deste config. Sem isso, o erro é uma pilha de
 * resolução em vez de uma mensagem.
 */
const STRICT_APP_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; worker-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types arkhe-verify-worker";

const APP_SECURITY_HEADERS = {
  'Content-Security-Policy': STRICT_APP_CSP,
  'X-Content-Type-Options': 'nosniff',
};

export default defineConfig(({ mode }) => {
  const isDesktop = mode === 'desktop';

  return {
    plugins: [react(), preloadWasmPlugin(), ...(isDesktop ? [desktopEntryPlugin()] : [])],
    optimizeDeps: {
      exclude: ['@arkhe/verify-wasm'],
    },
    worker: {
      format: 'es',
    },
    build: {
      outDir: isDesktop ? 'dist-desktop' : 'dist-app',
      emptyOutDir: true,
      rollupOptions: {
        input: resolve(import.meta.dirname, isDesktop ? 'desktop.html' : 'index.html'),
        output: {
          manualChunks(id) {
            if (/[\\/]node_modules[\\/](react|react-dom|scheduler|lucide-react)[\\/]/.test(id)) {
              return 'vendor';
            }
            return undefined;
          },
        },
      },
    },
    server: {
      // Permite servir o pacote local do workspace `@arkhe/verify-wasm` e o `pkg-web`.
      fs: { allow: ['..'] },
      headers: APP_SECURITY_HEADERS,
    },
    preview: {
      headers: APP_SECURITY_HEADERS,
    },
  };
});
