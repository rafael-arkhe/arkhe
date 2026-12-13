import { copyFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const CLIENT_ENTRIES = new Set(['index.js', 'primitives.js', 'shell.js', 'cockpit.js']);

/**
 * Preserva a diretiva `'use client';` no topo dos entrypoints React
 * para compatibilidade direta com Next.js App Router (RSC).
 */
function clientDirectiveBannerPlugin(): Plugin {
  return {
    name: 'arkhe-use-client-banner',
    generateBundle(_options, bundle) {
      for (const [fileName, chunk] of Object.entries(bundle)) {
        if (chunk.type === 'chunk' && CLIENT_ENTRIES.has(fileName)) {
          chunk.code = `'use client';\n${chunk.code}`;
        }
      }
    },
  };
}

/**
 * Copia as folhas de estilo agnósticas de framework (`tokens.css`, `theme.css`,
 * `styles/{base,enterprise,govtech,cockpit}.css`) para `dist/`.
 */
function copyStaticStylesPlugin(): Plugin {
  return {
    name: 'arkhe-copy-static-styles',
    closeBundle() {
      const root = import.meta.dirname;
      const distDir = resolve(root, 'dist');
      const stylesOutDir = resolve(distDir, 'styles');
      mkdirSync(stylesOutDir, { recursive: true });
      copyFileSync(resolve(root, 'src/tokens/tokens.css'), resolve(distDir, 'tokens.css'));
      copyFileSync(resolve(root, 'src/tokens/arkhe-tokens.css'), resolve(distDir, 'theme.css'));
      for (const file of ['base.css', 'enterprise.css', 'govtech.css', 'cockpit.css']) {
        copyFileSync(resolve(root, 'src/styles/surfaces', file), resolve(stylesOutDir, file));
      }
    },
  };
}

/**
 * Build de biblioteca multi-entrypoint do `@arkhe/ui`.
 * `react` e `react-dom` são externos para evitar duplicação de hooks.
 */
export default defineConfig({
  plugins: [react(), tailwindcss(), clientDirectiveBannerPlugin(), copyStaticStylesPlugin()],
  build: {
    lib: {
      entry: {
        index: 'src/index.ts',
        primitives: 'src/components/primitives/index.ts',
        shell: 'src/components/shell/index.ts',
        surfaces: 'src/surfaces/index.ts',
        cockpit: 'src/cockpit/index.tsx',
        'cockpit-rules': 'src/cockpit/rules.ts',
        elements: 'src/elements/index.ts',
      },
      formats: ['es'],
      fileName: (_format, entryName) => `${entryName}.js`,
      cssFileName: 'arkhe-ui',
    },
    rollupOptions: {
      external: [
        'react',
        'react-dom',
        'react/jsx-runtime',
        'react/jsx-dev-runtime',
        'lucide-react',
      ],
    },
    sourcemap: true,
    emptyOutDir: true,
  },
});
