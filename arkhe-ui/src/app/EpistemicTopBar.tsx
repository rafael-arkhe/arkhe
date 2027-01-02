import { Lock, Search, ShieldAlert, Terminal, X } from 'lucide-react';
import { type KeyboardEvent, type RefObject, useEffect, useMemo, useRef, useState } from 'react';
import {
  type AgiOperationalProfile,
  type CommandPaletteAction,
  canExecuteCommandPaletteAction,
  type EpistemicTopBarState,
  type EpistemicTopBarTauStatus,
  filterCommandPaletteActions,
  formatBitLlmStatusBadge,
  formatFreezeGateBadge,
  formatOperationalProfileBadge,
} from './agi-shell-contract';
import styles from './VerifierShell.module.css';
import { useModalFocusTrap } from './verification/shared-ui';

export interface EpistemicTopBarProps {
  readonly state: EpistemicTopBarState;
  readonly onOpenCommandPalette: () => void;
  readonly commandPaletteOpen: boolean;
  readonly commandPaletteId: string;
  readonly commandPaletteTriggerRef?: RefObject<HTMLButtonElement | null>;
}

function tauBadgeClass(tau: EpistemicTopBarTauStatus): string {
  if (tau === 'VERIFIED') return `${styles.epistemicBadge} ${styles.epistemicBadgeVerified}`;
  if (tau === 'HOLD') return `${styles.epistemicBadge} ${styles.epistemicBadgeWarning}`;
  return `${styles.epistemicBadge} ${styles.epistemicBadgeError}`;
}

function operationalProfileBadgeClass(profile: AgiOperationalProfile): string {
  if (profile === 'LOCAL_ONLINE' || profile === 'DISTRIBUTED_CONNECTED') {
    return `${styles.epistemicBadge} ${styles.epistemicBadgeVerified}`;
  }
  if (profile === 'LOCAL_OFFLINE') {
    return `${styles.epistemicBadge} ${styles.epistemicBadgeWarning}`;
  }
  return `${styles.epistemicBadge} ${styles.epistemicBadgeError}`;
}

function categoryLabelPtBr(category: CommandPaletteAction['category']): string {
  switch (category) {
    case 'navigation':
      return 'Navegação';
    case 'verification':
      return 'Verificação';
    case 'epistemic':
      return 'Epistêmico';
    case 'governance':
      return 'Governança';
  }
}

/**
 * Top Bar Epistêmica persistente renderizada no `statusSlot` do `TopNav`.
 *
 * Mantém disciplina fail-closed explícita (`τ`, perfil operacional derivado,
 * `Freeze Gate`, `BitLLM: ONLINE | OFFLINE | DEGRADED` e aviso de ausência de
 * autoridade de segurança) e oferece gatilho acessível para a Paleta de Comandos (`Cmd/Ctrl+K`).
 */
export function EpistemicTopBar({
  state,
  onOpenCommandPalette,
  commandPaletteOpen,
  commandPaletteId,
  commandPaletteTriggerRef,
}: EpistemicTopBarProps) {
  return (
    <section
      className={styles.epistemicTopBar}
      aria-label="Barra epistêmica fail-closed"
      data-testid="epistemic-topbar"
      data-epistemic-tau={state.tau}
      data-freeze-gate={state.freezeGate}
      data-bitllm-status={state.bitLlmStatus}
      data-operational-profile={state.operationalProfile}
    >
      <span className={tauBadgeClass(state.tau)} data-testid="epistemic-tau-pill">
        <span className={styles.epistemicDot} aria-hidden="true" />
        {`τ: ${state.tau}`}
      </span>
      <span
        className={operationalProfileBadgeClass(state.operationalProfile)}
        data-testid="epistemic-operational-profile"
      >
        {formatOperationalProfileBadge(state.operationalProfile)}
      </span>
      <span
        className={`${styles.epistemicBadge} ${
          state.freezeGate === 'AUTHORIZED'
            ? styles.epistemicBadgeVerified
            : styles.epistemicBadgeError
        }`}
        data-testid="epistemic-freeze-gate"
      >
        {formatFreezeGateBadge(state.freezeGate)}
      </span>
      <span
        className={`${styles.epistemicBadge} ${
          state.bitLlmStatus === 'ONLINE'
            ? styles.epistemicBadgeVerified
            : styles.epistemicBadgeWarning
        }`}
        data-testid="epistemic-bitllm-status"
      >
        {formatBitLlmStatusBadge(state.bitLlmStatus)}
      </span>
      <span className={styles.epistemicAuthority} data-testid="epistemic-authority-notice">
        <ShieldAlert size={13} strokeWidth={1.75} aria-hidden="true" />
        <span>{state.authorityNotice}</span>
      </span>
      <button
        ref={commandPaletteTriggerRef}
        type="button"
        className={styles.commandTrigger}
        data-testid="command-palette-trigger"
        aria-label="Abrir paleta de comandos (Ctrl+K)"
        aria-haspopup="dialog"
        aria-expanded={commandPaletteOpen}
        aria-controls={commandPaletteOpen ? commandPaletteId : undefined}
        onClick={onOpenCommandPalette}
      >
        <Terminal size={13} strokeWidth={1.75} aria-hidden="true" />
        <span>Comandos</span>
        <kbd className={styles.commandKbd}>Ctrl+K</kbd>
      </button>
    </section>
  );
}

export interface CommandPaletteProps {
  readonly id: string;
  readonly open: boolean;
  readonly query: string;
  readonly onQueryChange: (query: string) => void;
  readonly onClose: () => void;
  readonly actions: readonly CommandPaletteAction[];
  readonly epistemicState: EpistemicTopBarState;
  readonly returnFocusRef?: RefObject<HTMLElement | null>;
}

/**
 * Paleta de Comandos global (`Cmd/Ctrl+K`) em camada web/React.
 *
 * Garante navegação por teclado (`ArrowDown`, `ArrowUp`, `Home`, `End`, `Enter`, `Escape`),
 * restauração de foco ao fechar e bloqueio fail-closed para ações marcadas com
 * `requiresVerifiedTau` quando `epistemicState.mutatingActionsLocked` é `true`.
 */
export function CommandPalette({
  id,
  open,
  query,
  onQueryChange,
  onClose,
  actions,
  epistemicState,
  returnFocusRef,
}: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const [blockedNotice, setBlockedNotice] = useState<string | null>(null);

  const filteredActions = useMemo(
    () => filterCommandPaletteActions(actions, query),
    [actions, query],
  );

  useModalFocusTrap({
    open,
    containerRef: dialogRef,
    initialFocusRef: inputRef,
    fallbackFocusRef: returnFocusRef,
    onClose,
  });

  useEffect(() => {
    if (!open) return;
    setActiveIndex(0);
    setBlockedNotice(null);
    inputRef.current?.select();
  }, [open]);

  useEffect(() => {
    setActiveIndex((current) => {
      if (filteredActions.length === 0) return 0;
      return current >= filteredActions.length ? 0 : current;
    });
  }, [filteredActions.length]);

  if (!open) return null;

  const titleId = `${id}-title`;
  const statusId = `${id}-status`;
  const listboxId = `${id}-listbox`;
  const activeAction = filteredActions[activeIndex] ?? null;
  const activeOptionId = activeAction ? `${id}-option-${activeAction.id}` : undefined;

  const executeAction = (action: CommandPaletteAction) => {
    if (!canExecuteCommandPaletteAction(action, epistemicState)) {
      setBlockedNotice(
        `Ação "${action.label}" bloqueada em modo fail-closed (${formatFreezeGateBadge(epistemicState.freezeGate)} · ${formatBitLlmStatusBadge(epistemicState.bitLlmStatus)}).`,
      );
      return;
    }
    setBlockedNotice(null);
    onClose();
    action.onSelect();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (filteredActions.length === 0) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveIndex((current) => (current + 1) % filteredActions.length);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveIndex((current) => (current - 1 + filteredActions.length) % filteredActions.length);
    } else if (event.key === 'Home') {
      event.preventDefault();
      setActiveIndex(0);
    } else if (event.key === 'End') {
      event.preventDefault();
      setActiveIndex(filteredActions.length - 1);
    } else if (event.key === 'Enter' && activeAction) {
      event.preventDefault();
      executeAction(activeAction);
    }
  };

  return (
    <div className={styles.paletteBackdrop} data-testid="command-palette-backdrop">
      <button
        type="button"
        tabIndex={-1}
        aria-label="Fechar paleta de comandos"
        className={styles.paletteBackdropButton}
        onClick={onClose}
      />
      <div
        ref={dialogRef}
        id={id}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={statusId}
        className={styles.paletteDialog}
        data-testid="command-palette-dialog"
        onKeyDown={handleKeyDown}
      >
        <div className={styles.paletteHeader}>
          <div className={styles.paletteHeadingGroup}>
            <h2 id={titleId} className={styles.paletteTitle}>
              Paleta de comandos
            </h2>
            <p id={statusId} className={styles.paletteSubtitle}>
              {`${epistemicState.activeSurface} · τ: ${epistemicState.tau} · ${formatFreezeGateBadge(epistemicState.freezeGate)} · ${formatBitLlmStatusBadge(epistemicState.bitLlmStatus)}`}
            </p>
          </div>
          <button
            type="button"
            className={styles.paletteClose}
            data-testid="command-palette-close"
            aria-label="Fechar paleta de comandos"
            onClick={onClose}
          >
            <X size={16} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        <div className={styles.paletteSearchWrap}>
          <Search size={15} strokeWidth={1.75} aria-hidden="true" />
          <input
            ref={inputRef}
            id={`${id}-input`}
            type="search"
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={activeOptionId}
            aria-autocomplete="list"
            aria-label="Filtrar comandos e navegação"
            placeholder="Filtrar abas, verificação ou controles…"
            className={styles.paletteInput}
            data-testid="command-palette-input"
            value={query}
            onChange={(event) => {
              onQueryChange(event.target.value);
              setBlockedNotice(null);
            }}
          />
        </div>

        {blockedNotice && (
          <div
            className={styles.paletteBlockedAlert}
            role="alert"
            data-testid="command-palette-blocked-alert"
          >
            <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{blockedNotice}</span>
          </div>
        )}

        <div
          id={listboxId}
          role="listbox"
          aria-label="Comandos disponíveis"
          className={styles.paletteList}
          data-testid="command-palette-listbox"
        >
          {filteredActions.length === 0 ? (
            <p className={styles.paletteEmpty} role="status" aria-live="polite">
              Nenhum comando encontrado para o filtro informado.
            </p>
          ) : (
            filteredActions.map((action, index) => {
              const executable = canExecuteCommandPaletteAction(action, epistemicState);
              const isSelected = index === activeIndex;
              return (
                <button
                  key={action.id}
                  id={`${id}-option-${action.id}`}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  aria-disabled={!executable || undefined}
                  data-testid={`command-palette-item-${action.id}`}
                  data-locked={!executable ? 'true' : undefined}
                  className={
                    isSelected
                      ? `${styles.paletteOption} ${styles.paletteOptionActive}`
                      : styles.paletteOption
                  }
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => executeAction(action)}
                >
                  <span className={styles.paletteOptionMain}>
                    <span className={styles.paletteOptionLabel}>{action.label}</span>
                    {action.description && (
                      <span className={styles.paletteOptionDesc}>{action.description}</span>
                    )}
                  </span>
                  <span className={styles.paletteOptionMeta}>
                    <span className={styles.paletteCategory}>
                      {categoryLabelPtBr(action.category)}
                    </span>
                    {!executable && (
                      <span className={styles.paletteLockedTag}>
                        <Lock size={11} strokeWidth={1.75} aria-hidden="true" />
                        Bloqueado
                      </span>
                    )}
                    {action.shortcutHint && (
                      <kbd className={styles.commandKbd}>{action.shortcutHint}</kbd>
                    )}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
