import { Button, DigestField } from '@arkhe/ui';
import { AlertCircle, Info, ShieldCheck, X } from 'lucide-react';
import { useCallback, useEffect, useId, useRef, useState } from 'react';

import type { MessageCatalog } from '../../i18n/types';
import { appendSignerKeyToTrustRootJson, shortSignerFingerprint } from '../trust-root-merge';
import { isSessionProfile, type TrustRootProfile } from '../trust-root-store';
import type { TrustRootValidation } from '../verify-protocol';

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute('disabled') && el.getAttribute('aria-hidden') !== 'true',
  );
}

export interface TrustSignerDialogProps {
  open: boolean;
  signerPublicKey: string;
  signerKeyFingerprint: string | null;
  activeProfile: TrustRootProfile;
  storageAvailable: boolean;
  catalog: MessageCatalog;
  validateTrustRoot: (trustRootJson: string) => Promise<TrustRootValidation>;
  onCreateProfile: (name: string, trustRootJson: string, description?: string) => TrustRootProfile;
  onUpdateProfileJson: (id: string, trustRootJson: string) => void;
  onClose: () => void;
  onAuthorized?: (announcement: string) => void;
  onCopy?: (key: string, value: string, label: string) => void;
}

type TargetMode = 'append' | 'create';

export function TrustSignerDialog({
  open,
  signerPublicKey,
  signerKeyFingerprint,
  activeProfile,
  storageAvailable,
  catalog,
  validateTrustRoot,
  onCreateProfile,
  onUpdateProfileJson,
  onClose,
  onAuthorized,
  onCopy,
}: TrustSignerDialogProps) {
  const m = catalog.app.ovb.trustSignerModal;
  const isReadonlyPreset = activeProfile.readonly;
  const isSession = isSessionProfile(activeProfile);
  const shortFp = shortSignerFingerprint(signerKeyFingerprint);

  const [targetMode, setTargetMode] = useState<TargetMode>(isReadonlyPreset ? 'create' : 'append');
  const [profileName, setProfileName] = useState<string>(() =>
    m.defaultClonedProfileName(activeProfile.name, shortFp),
  );
  const [oobConfirmed, setOobConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const modalRef = useRef<HTMLDivElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const activeRunRef = useRef(0);

  const titleId = useId();
  const descId = useId();
  const profileNameId = useId();
  const errorId = useId();
  const oobCheckboxId = useId();

  // Reset form state whenever the dialog opens or the active profile / signer changes.
  useEffect(() => {
    if (!open) return;
    activeRunRef.current += 1;
    setTargetMode(activeProfile.readonly ? 'create' : 'append');
    setProfileName(m.defaultClonedProfileName(activeProfile.name, shortFp));
    setOobConfirmed(false);
    setSubmitting(false);
    setErrorMessage(null);
  }, [open, activeProfile.name, activeProfile.readonly, shortFp, m]);

  const handleClose = useCallback(() => {
    activeRunRef.current += 1;
    setSubmitting(false);
    onClose();
    const prev = previousFocusRef.current;
    previousFocusRef.current = null;
    if (prev?.isConnected) {
      prev.focus();
    }
  }, [onClose]);

  // Focus trap and Escape dismissal while open.
  useEffect(() => {
    if (!open) return;
    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeBtnRef.current?.focus();

    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        handleClose();
        return;
      }
      if (event.key !== 'Tab' || !modalRef.current) return;
      const focusables = getFocusableElements(modalRef.current);
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (!first || !last) return;
      if (event.shiftKey) {
        if (
          document.activeElement === first ||
          !modalRef.current.contains(document.activeElement)
        ) {
          event.preventDefault();
          last.focus();
        }
      } else if (
        document.activeElement === last ||
        !modalRef.current.contains(document.activeElement)
      ) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open, handleClose]);

  if (!open) return null;

  const effectiveMode: TargetMode = isReadonlyPreset ? 'create' : targetMode;
  const trimmedProfileName = profileName.trim();
  const canSubmit = oobConfirmed && !submitting;

  const handleConfirm = async () => {
    if (!oobConfirmed || submitting) return;
    if (effectiveMode === 'create' && trimmedProfileName.length === 0) {
      setErrorMessage(m.profileNameRequiredError);
      return;
    }

    const merged = appendSignerKeyToTrustRootJson(activeProfile.trustRootJson, signerPublicKey);
    if (!merged.ok) {
      setErrorMessage(merged.error);
      return;
    }

    const runId = ++activeRunRef.current;
    setSubmitting(true);
    setErrorMessage(null);

    try {
      const validation = await validateTrustRoot(merged.trustRootJson);
      if (activeRunRef.current !== runId) return;

      if (!validation.ok) {
        setSubmitting(false);
        setErrorMessage(validation.error ?? m.validationFailedFallback);
        return;
      }

      if (effectiveMode === 'create' || activeProfile.readonly) {
        const created = onCreateProfile(
          trimmedProfileName,
          merged.trustRootJson,
          m.clonedProfileDescription(activeProfile.name, shortFp),
        );
        onAuthorized?.(m.announceProfileCreated(created.name));
      } else {
        onUpdateProfileJson(activeProfile.id, merged.trustRootJson);
        onAuthorized?.(
          isSession
            ? m.announceSessionProfileUpdated(activeProfile.name)
            : m.announceProfileUpdated(activeProfile.name),
        );
      }

      setSubmitting(false);
      handleClose();
    } catch (err) {
      if (activeRunRef.current !== runId) return;
      setSubmitting(false);
      setErrorMessage(err instanceof Error ? err.message : m.validationFailedFallback);
    }
  };

  return (
    <div
      className="ovb-recovery-backdrop"
      data-testid="trust-signer-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descId}
    >
      <div
        ref={modalRef}
        className="ovb-recovery-modal ovb-trust-signer-modal"
        data-testid="trust-signer-modal"
      >
        <div className="ovb-recovery-modal__header">
          <div className="ovb-recovery-modal__heading">
            <div
              className="ovb-recovery-modal__icon ovb-trust-signer-modal__icon"
              aria-hidden="true"
            >
              <ShieldCheck size={20} strokeWidth={1.75} />
            </div>
            <div className="ovb-recovery-modal__titles">
              <h2 id={titleId} className="ovb-recovery-modal__title">
                {m.title}
              </h2>
              <p id={descId} className="ovb-recovery-modal__hint">
                {m.description}
              </p>
            </div>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="ovb-recovery-modal__close"
            data-testid="btn-trust-signer-close"
            aria-label={m.closeAriaLabel}
            onClick={handleClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        <div className="ovb-recovery-modal__body">
          <dl className="ovb-meta-list ovb-trust-signer-modal__identity">
            <div className="ovb-meta-list__row ovb-meta-list__row--stacked">
              <dt className="ovb-meta-list__label">{m.fingerprintLabel}</dt>
              <dd>
                <DigestField
                  value={signerKeyFingerprint}
                  label={m.fingerprintLabel}
                  layout="stacked"
                  prefix="blake3"
                  defaultRevealed={true}
                  catalog={catalog}
                  valueTestId="trust-signer-fingerprint"
                  revealButtonTestId="btn-reveal-trust-signer-fingerprint"
                  copyButtonTestId="btn-copy-trust-signer-fingerprint"
                  onCopied={
                    onCopy
                      ? (copiedValue) =>
                          onCopy('trust-signer-fingerprint', copiedValue, m.fingerprintLabel)
                      : undefined
                  }
                />
              </dd>
            </div>

            <div className="ovb-meta-list__row ovb-meta-list__row--stacked">
              <dt className="ovb-meta-list__label">{m.publicKeyLabel}</dt>
              <dd>
                <DigestField
                  value={signerPublicKey}
                  label={m.publicKeyLabel}
                  layout="stacked"
                  prefix="mldsa65"
                  defaultRevealed={false}
                  catalog={catalog}
                  valueTestId="trust-signer-public-key"
                  revealButtonTestId="btn-reveal-trust-signer-public-key"
                  copyButtonTestId="btn-copy-trust-signer-public-key"
                  onCopied={
                    onCopy
                      ? (copiedValue) =>
                          onCopy('trust-signer-public-key', copiedValue, m.publicKeyLabel)
                      : undefined
                  }
                />
              </dd>
            </div>
          </dl>

          <fieldset className="ovb-trust-signer-modal__fieldset">
            <legend className="ovb-trust-signer-modal__legend">{m.targetSectionLabel}</legend>

            {isReadonlyPreset ? (
              <p
                className="ovb-trust-signer-modal__readonly-hint"
                data-testid="trust-signer-readonly-hint"
              >
                {m.targetReadonlyHint(activeProfile.name)}
              </p>
            ) : (
              <div className="ovb-trust-signer-modal__radios">
                <label className="ovb-trust-signer-modal__radio">
                  <input
                    type="radio"
                    name="trust-signer-target-mode"
                    value="append"
                    data-testid="trust-signer-mode-append"
                    checked={effectiveMode === 'append'}
                    onChange={() => {
                      setTargetMode('append');
                      setErrorMessage(null);
                    }}
                  />
                  <span>
                    {isSession
                      ? m.targetAppendSessionOption(activeProfile.name)
                      : m.targetAppendOption(activeProfile.name)}
                  </span>
                </label>

                <label className="ovb-trust-signer-modal__radio">
                  <input
                    type="radio"
                    name="trust-signer-target-mode"
                    value="create"
                    data-testid="trust-signer-mode-create"
                    checked={effectiveMode === 'create'}
                    onChange={() => {
                      setTargetMode('create');
                      setErrorMessage(null);
                    }}
                  />
                  <span>{m.targetCreateOption}</span>
                </label>
              </div>
            )}

            {effectiveMode === 'create' && (
              <div className="ovb-trust-signer-modal__field">
                <label htmlFor={profileNameId} className="ovb-trust-signer-modal__label">
                  {m.profileNameLabel}
                </label>
                <input
                  id={profileNameId}
                  type="text"
                  className="ovb-trust-signer-modal__input"
                  data-testid="trust-signer-profile-name-input"
                  value={profileName}
                  placeholder={m.profileNamePlaceholder}
                  required
                  aria-required="true"
                  aria-invalid={errorMessage !== null ? true : undefined}
                  aria-describedby={errorMessage !== null ? errorId : undefined}
                  onChange={(event) => {
                    setProfileName(event.target.value);
                    if (errorMessage) setErrorMessage(null);
                  }}
                />
              </div>
            )}
          </fieldset>

          {(!storageAvailable || (isSession && effectiveMode === 'append')) && (
            <div
              className="ovb-trust-signer-modal__notice"
              role="status"
              data-testid="trust-signer-session-only-notice"
            >
              <Info size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>
                {isSession && effectiveMode === 'append'
                  ? m.activeSessionNotice
                  : m.sessionOnlyNotice}
              </span>
            </div>
          )}

          <label htmlFor={oobCheckboxId} className="ovb-trust-signer-modal__checkbox">
            <input
              id={oobCheckboxId}
              type="checkbox"
              data-testid="trust-signer-oob-checkbox"
              checked={oobConfirmed}
              onChange={(event) => setOobConfirmed(event.target.checked)}
            />
            <span>{m.outOfBandCheckboxLabel}</span>
          </label>

          {errorMessage !== null && (
            <div
              id={errorId}
              className="ovb-trust-signer-modal__error"
              role="alert"
              data-testid="trust-signer-error"
            >
              <AlertCircle size={15} strokeWidth={1.75} aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}
        </div>

        <div className="ovb-recovery-modal__footer">
          <div className="ovb-recovery-modal__actions">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              data-testid="btn-trust-signer-cancel"
              onClick={handleClose}
              disabled={submitting}
            >
              {m.cancelButton}
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              data-testid="btn-trust-signer-confirm"
              disabled={!canSubmit}
              onClick={() => void handleConfirm()}
            >
              {submitting ? m.confirmingButton : m.confirmButton}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
