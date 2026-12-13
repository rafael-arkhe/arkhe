import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import '@arkhe/ui/styles.css';
import './verifier.css';
import './desktop.css';

import { DesktopApp } from './DesktopApp';
import { ErrorBoundary } from './ErrorBoundary';
import { loadVerify } from './verify-adapter';

const container = document.getElementById('root');
if (container === null) {
  throw new Error('desktop.html não tem <div id="root"> — a app não tem onde montar.');
}

void loadVerify({ mode: 'ephemeral' }).catch(() => undefined);

createRoot(container).render(
  <StrictMode>
    <LocaleProvider>
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <ErrorBoundary>
            <DesktopApp />
          </ErrorBoundary>
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>
  </StrictMode>,
);
