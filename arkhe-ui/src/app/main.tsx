import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

// O design system, pelo caminho que o `package.json` expõe (`exports`):
// `./styles.css` → `dist/arkhe-ui.css`. A app consome o pacote construído em
// vez de reconstruir a biblioteca — e é por isso que `npm run build` (da
// biblioteca) tem de correr antes de `npm run build:app`.
import '@arkhe/ui/styles.css';

// Estilos compartilhados do verificador web. Sem Tailwind de propósito:
// utilitários aqui vazariam para o `dist/arkhe-ui.css`.
import './verifier.css';

import { App } from './App';
import { ErrorBoundary } from './ErrorBoundary';
import { loadVerify } from './verify-adapter';

const container = document.getElementById('root');
if (container === null) {
  throw new Error('index.html não tem <div id="root"> — a app não tem onde montar.');
}

// Valida o suporte a Web Worker e WebAssembly em paralelo com a montagem do React;
// o `App` liga-se à mesma fachada efêmera de `loadVerify({ mode: 'ephemeral' })`.
// O `.catch` evita avisos de rejeição não tratada se o ambiente não suportar Workers/WASM.
void loadVerify({ mode: 'ephemeral' }).catch(() => undefined);

createRoot(container).render(
  <StrictMode>
    <LocaleProvider>
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <ErrorBoundary>
            <App />
          </ErrorBoundary>
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>
  </StrictMode>,
);
