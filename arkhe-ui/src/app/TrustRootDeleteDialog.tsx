import { Button, useLocale } from '@arkhe/ui';
import { Trash2, X } from 'lucide-react';
import { type RefObject, useId, useRef } from 'react';

import { isSessionProfile, type TrustRootProfile } from './trust-root-store';
import { useModalFocusTrap } from './verification/shared-ui';

export interface TrustRootDeleteDialogProps {
  /** Perfil de raiz de confiança pendente de confirmação de exclusão (`null` mantém o diálogo fechado). */
  profile: TrustRootProfile | null;
  /** Confirma a exclusão do perfil informado. */
  onConfirm: (profileId: string) => void;
  /** Cancela a exclusão e fecha o diálogo, restaurando o foco ao acionador. */
  onCancel: () => void;
  /** Elemento alternativo para foco quando o acionador original é desmontado após a exclusão. */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
}

/**
 * Diálogo modal acessível de confirmação de exclusão de perfil de raiz de confiança.
 *
 * Segue o padrão de `TrustSignerDialog`: `role="dialog"`, `aria-modal="true"`,
 * `useModalFocusTrap` (ciclo de Tab, cancelamento via `Escape` e retorno de foco ao acionador),
 * focando inicialmente o botão de cancelar para evitar confirmação destrutiva acidental.
 */
export function TrustRootDeleteDialog({
  profile,
  onConfirm,
  onCancel,
  fallbackFocusRef,
}: TrustRootDeleteDialogProps) {
  const { catalog } = useLocale();
  const copy = catalog.trustRoots.deleteDialog;
  const open = profile !== null;

  const modalRef = useRef<HTMLDivElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const titleId = useId();
  const descId = useId();

  useModalFocusTrap({
    open,
    containerRef: modalRef,
    initialFocusRef: cancelBtnRef,
    fallbackFocusRef,
    onClose: onCancel,
  });

  if (!profile) {
    return null;
  }

  const isSession = isSessionProfile(profile);

  return (
    <div
      className="ovb-recovery-backdrop ovb-recovery-backdrop--top"
      data-testid="trust-root-delete-dialog-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descId}
    >
      <div ref={modalRef} className="ovb-recovery-modal" data-testid="trust-root-delete-dialog">
        <div className="ovb-recovery-modal__header">
          <div className="ovb-recovery-modal__heading">
            <div className="ovb-recovery-modal__icon" aria-hidden="true">
              <Trash2 size={20} strokeWidth={1.75} />
            </div>
            <div className="ovb-recovery-modal__titles">
              <h2 id={titleId} className="ovb-recovery-modal__title">
                {copy.title}
              </h2>
              <span className="ovb-recovery-modal__tag" data-testid="trust-root-delete-dialog-name">
                {profile.name}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="ovb-recovery-modal__close"
            data-testid="trust-root-delete-dialog-close"
            aria-label={copy.closeAriaLabel}
            onClick={onCancel}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        <div className="ovb-recovery-modal__body">
          <p id={descId} className="ovb-recovery-modal__hint">
            {copy.description(profile.name)}
          </p>
          <p className="ovb-recovery-modal__hint">
            {isSession ? copy.sessionWarning : copy.customWarning}
          </p>
        </div>

        <div className="ovb-recovery-modal__footer">
          <div className="ovb-recovery-modal__actions">
            <Button
              ref={cancelBtnRef}
              type="button"
              variant="secondary"
              size="sm"
              data-testid="trust-root-delete-dialog-cancel"
              onClick={onCancel}
            >
              {copy.cancelButton}
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              data-testid="trust-root-delete-dialog-confirm"
              onClick={() => onConfirm(profile.id)}
            >
              {copy.confirmButton}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
