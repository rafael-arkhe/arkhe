import * as React from 'react';

export type LivePoliteness = 'polite' | 'assertive';

export interface LiveAnnouncerContextValue {
  /** Envia uma mensagem para a região live persistente correspondente sem mover o foco. */
  announce: (message: string, politeness?: LivePoliteness) => void;
  /** Limpa o conteúdo da região live informada, ou de ambas quando omitido. */
  clear: (politeness?: LivePoliteness) => void;
}

interface AnnouncementSlot {
  message: string;
  seq: number;
}

const EMPTY_SLOT: AnnouncementSlot = { message: '', seq: 0 };

export const LiveAnnouncerContext = React.createContext<LiveAnnouncerContextValue | null>(null);

const FALLBACK_LIVE_ANNOUNCER_CONTEXT: LiveAnnouncerContextValue = {
  announce: () => {
    // Sem LiveAnnouncerProvider montado (Storybook ou testes isolados): no-op seguro.
  },
  clear: () => {
    // Sem LiveAnnouncerProvider montado (Storybook ou testes isolados): no-op seguro.
  },
};

export interface LiveAnnouncerProviderProps {
  children: React.ReactNode;
}

/**
 * Provedor raiz de regiões live persistentes (`role="status"` educado e
 * `role="alert"` assertivo) visualmente ocultas (`sr-only`), atendendo à
 * WCAG 2.2 SC 4.1.3 (Status Messages / ARIA22).
 *
 * Cada anúncio incrementa um token de sequência para recriar o nó interno,
 * garantindo que vereditos idênticos consecutivos voltem a ser lidos por
 * leitores de tela sem desmontar o contêiner live.
 */
export function LiveAnnouncerProvider({ children }: LiveAnnouncerProviderProps) {
  const [polite, setPolite] = React.useState<AnnouncementSlot>(EMPTY_SLOT);
  const [assertive, setAssertive] = React.useState<AnnouncementSlot>(EMPTY_SLOT);

  const announce = React.useCallback((message: string, politeness: LivePoliteness = 'polite') => {
    const trimmed = message.trim();
    const updater = (prev: AnnouncementSlot): AnnouncementSlot => ({
      message: trimmed,
      seq: prev.seq + 1,
    });
    if (politeness === 'assertive') {
      setAssertive(updater);
    } else {
      setPolite(updater);
    }
  }, []);

  const clear = React.useCallback((politeness?: LivePoliteness) => {
    const clearSlot = (prev: AnnouncementSlot): AnnouncementSlot =>
      prev.message === '' ? prev : { message: '', seq: prev.seq + 1 };
    if (politeness === 'polite') {
      setPolite(clearSlot);
      return;
    }
    if (politeness === 'assertive') {
      setAssertive(clearSlot);
      return;
    }
    setPolite(clearSlot);
    setAssertive(clearSlot);
  }, []);

  const value = React.useMemo<LiveAnnouncerContextValue>(
    () => ({ announce, clear }),
    [announce, clear],
  );

  return (
    <LiveAnnouncerContext.Provider value={value}>
      {children}
      <div
        data-slot="live-announcer-polite"
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="sr-only"
      >
        {polite.message ? <span key={polite.seq}>{polite.message}</span> : null}
      </div>
      <div
        data-slot="live-announcer-assertive"
        role="alert"
        aria-live="assertive"
        aria-atomic="true"
        className="sr-only"
      >
        {assertive.message ? <span key={assertive.seq}>{assertive.message}</span> : null}
      </div>
    </LiveAnnouncerContext.Provider>
  );
}

/**
 * Retorna a API de anúncios acessíveis (`announce` e `clear`).
 *
 * Quando usado fora de um `<LiveAnnouncerProvider>` (ex.: Storybook ou testes
 * isolados de componentes), degrada automaticamente para no-ops seguros.
 */
export function useLiveAnnouncer(): LiveAnnouncerContextValue {
  const context = React.useContext(LiveAnnouncerContext);
  return context ?? FALLBACK_LIVE_ANNOUNCER_CONTEXT;
}
