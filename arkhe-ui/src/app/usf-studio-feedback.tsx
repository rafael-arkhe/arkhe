import { Button, useLiveAnnouncer } from '@arkhe/ui';
import { useCallback, useState } from 'react';
import { copyToClipboardSafe } from './browser-io';
import type {
  ClipboardFeedbackState,
  EmptyTableRowProps,
  UseClipboardFeedbackOptions,
  UseClipboardFeedbackResult,
} from './usf-studio-model';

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
