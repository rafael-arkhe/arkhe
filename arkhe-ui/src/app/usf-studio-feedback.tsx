import { Button, useLiveAnnouncer } from '@arkhe/ui';
import { type ReactNode, useCallback, useState } from 'react';
import { copyToClipboardSafe } from './browser-io';
import type {
  ClipboardFeedbackState,
  EmptyTableRowProps,
  UseClipboardFeedbackOptions,
  UseClipboardFeedbackResult,
} from './usf-studio-model';

/** Estado visual e semântico compartilhado de feedback de ações no USF Studio. */
export interface UsfActionFeedback {
  readonly kind: 'ok' | 'error';
  readonly message: string;
}

/** Propriedades do banner compartilhado de feedback de ação (`ok` -> polite/status, `error` -> assertive/alert). */
export interface UsfActionBannerProps {
  readonly feedback: UsfActionFeedback | null;
  readonly testId?: string;
  readonly onDismiss?: () => void;
  readonly dismissLabel?: string;
  readonly dismissTestId?: string;
}

/** Propriedades do fieldset que bloqueia atomicamente controles e botões de um formulário em voo. */
export interface UsfBusyFieldsetProps {
  readonly busy: boolean;
  readonly className?: string;
  readonly testId?: string;
  readonly children: ReactNode;
}

/**
 * Hook reutilizável que acopla `copyToClipboardSafe` a estado visual
 * (`role="status"` em sucesso / `role="alert"` em erro) e `useLiveAnnouncer`
 * (`polite` em sucesso / `assertive` em erro).
 */
export function useClipboardFeedback({
  copiedMessage,
  failedMessage,
}: UseClipboardFeedbackOptions): UseClipboardFeedbackResult {
  const { announce } = useLiveAnnouncer();
  const [feedback, setFeedback] = useState<ClipboardFeedbackState | null>(null);

  const copyText = useCallback(
    async (text: string): Promise<boolean> => {
      const ok = await copyToClipboardSafe(text);
      if (ok) {
        setFeedback({ kind: 'ok', role: 'status', message: copiedMessage });
        announce(copiedMessage, 'polite');
      } else {
        setFeedback({ kind: 'error', role: 'alert', message: failedMessage });
        announce(failedMessage, 'assertive');
      }
      return ok;
    },
    [announce, copiedMessage, failedMessage],
  );

  const clearFeedback = useCallback(() => {
    setFeedback(null);
  }, []);

  return { feedback, copyText, clearFeedback };
}

/**
 * Banner compartilhado de feedback de ação no USF Studio.
 * Garante invariavelmente `usf-banner--err` + `role="alert"` + `aria-live="assertive"` em erro
 * e `usf-banner--ok` + `role="status"` + `aria-live="polite"` em sucesso.
 */
export function UsfActionBanner({
  feedback,
  testId,
  onDismiss,
  dismissLabel = 'Fechar',
  dismissTestId,
}: UsfActionBannerProps) {
  if (!feedback) return null;
  const isError = feedback.kind === 'error';
  return (
    <div
      className={isError ? 'usf-banner usf-banner--err' : 'usf-banner usf-banner--ok'}
      role={isError ? 'alert' : 'status'}
      aria-live={isError ? 'assertive' : 'polite'}
      data-testid={testId}
    >
      <span>{feedback.message}</span>
      {onDismiss && (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          data-testid={dismissTestId}
          onClick={onDismiss}
        >
          {dismissLabel}
        </Button>
      )}
    </div>
  );
}

/**
 * Wrapper `<fieldset disabled={busy}>` para bloquear atomicamente entradas e botões
 * de ação de formulários modais enquanto uma operação está em voo.
 */
export function UsfBusyFieldset({
  busy,
  className = 'usf-fieldset usf-stack',
  testId,
  children,
}: UsfBusyFieldsetProps) {
  return (
    <fieldset className={className} disabled={busy} data-testid={testId}>
      {children}
    </fieldset>
  );
}

/**
 * Linha padronizada de estado vazio para tabelas filtráveis com botão
 * "Limpar filtros" em pt-BR.
 */
export function EmptyTableRow({
  colSpan,
  message,
  onClearFilters,
  clearLabel = 'Limpar filtros',
  rowTestId,
  clearButtonTestId,
}: EmptyTableRowProps) {
  return (
    <tr>
      <td colSpan={colSpan}>
        <div className="usf-banner" data-testid={rowTestId}>
          <span>{message}</span>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            data-testid={clearButtonTestId}
            onClick={onClearFilters}
          >
            {clearLabel}
          </Button>
        </div>
      </td>
    </tr>
  );
}
