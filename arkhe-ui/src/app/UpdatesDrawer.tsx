import { useLocale } from '@arkhe/ui';
import { X } from 'lucide-react';
import { type RefObject, useEffect, useId, useRef } from 'react';

import { UpdatesPanel } from './UpdatesPanel';

export interface UpdatesDrawerProps {
  open: boolean;
  onClose: () => void;
  returnFocusRef: RefObject<HTMLElement | null>;
  restoreFocus?: boolean;
}

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  'textarea:not([disabled])',
  'select:not([disabled])',
  'a[href]',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('aria-hidden') && el.tabIndex !== -1,
  );
}

/**
 * Painel lateral deslizante (slide-over drawer) acessível para verificação e
 * instalação de atualizações do aplicativo desktop.
 *
 * Mantém a trava de foco por teclado (Tab/Shift+Tab), fecha com Escape ou
 * clique no backdrop e restaura o foco para o botão acionador no cabeçalho.
 */
export function UpdatesDrawer({
  open,
  onClose,
  returnFocusRef,
  restoreFocus = true,
}: UpdatesDrawerProps) {
  const { catalog } = useLocale();
  const drawerRef = useRef<HTMLElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const wasOpenRef = useRef(false);

  const titleId = useId();
  const subtitleId = useId();

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      closeButtonRef.current?.focus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      if (restoreFocus) {
        returnFocusRef.current?.focus();
      }
    }
  }, [open, restoreFocus, returnFocusRef]);

  useEffect(() => {
    if (!open) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }

      if (event.key !== 'Tab') return;
      const container = drawerRef.current;
      if (!container) return;

      const focusable = getFocusableElements(container);
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement as HTMLElement | null;

      if (event.shiftKey) {
        if (!active || active === first || !container.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !container.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="ovb-drawer-layer" data-testid="updates-drawer-layer">
      <button
        type="button"
        className="ovb-drawer-backdrop"
        data-testid="updates-drawer-backdrop"
        aria-label={catalog.app.updatesCard.closeDrawerAriaLabel}
        tabIndex={-1}
        onClick={onClose}
      />
      <aside
        ref={drawerRef}
        className="ovb-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={subtitleId}
        data-testid="updates-drawer"
      >
        <div className="ovb-drawer__header">
          <div className="ovb-drawer__titles">
            <h2 id={titleId} className="ovb-drawer__title">
              {catalog.app.workflows.updates.title}
            </h2>
            <p id={subtitleId} className="ovb-drawer__subtitle">
              {catalog.app.workflows.updates.lede}
            </p>
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            className="ovb-drawer__close"
            aria-label={catalog.app.updatesCard.closeDrawerAriaLabel}
            data-testid="updates-drawer-close"
            onClick={onClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        <div className="ovb-drawer__body">
          <UpdatesPanel />
        </div>
      </aside>
    </div>
  );
}
