import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

// O design system, pelo caminho que o `package.json` expõe (`exports`):
// `./styles.css` → `dist/arkhe-ui.css`. A app consome o pacote construído em
// vez de reconstruir a biblioteca — e é por isso que `npm run build` (da
// biblioteca) tem de correr antes de `npm run build:app`.
import '@arkhe/ui/styles.css';

// Estilos próprios da app. Sem Tailwind de propósito: ver o cabeçalho de
// `app.css` (utilitários aqui vazariam para o `dist/arkhe-ui.css`).
import './app.css';

import { App } from './App';
import { ErrorBoundary } from './ErrorBoundary';
import { TrustRootProvider } from './TrustRootProvider';
import { loadVerify } from './verify-adapter';

const container = document.getElementById('root');
if (container === null) {
  throw new Error('index.html não tem <div id="root"> — a app não tem onde montar.');
}

// Inicia o carregamento do WASM em paralelo com a montagem do React; o `App`
// liga-se à mesma `Promise` partilhada em `loadVerify()`. O `.catch` evita
// avisos de rejeição não tratada se a inicialização falhar antes do mount.
void loadVerify().catch(() => undefined);

createRoot(container).render(
  <StrictMode>
    <LocaleProvider>
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <ErrorBoundary>
            <TrustRootProvider>
              <App />
            </TrustRootProvider>
          </ErrorBoundary>
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>
  </StrictMode>,
);
