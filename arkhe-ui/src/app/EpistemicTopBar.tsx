import { ShieldAlert, Terminal } from 'lucide-react';
import type { RefObject } from 'react';
import {
  type EpistemicTopBarState,
  type EpistemicTopBarTauStatus,
  formatBitLlmStatusBadge,
  formatFreezeGateBadge,
} from './epistemic-topbar';
import styles from './VerifierShell.module.css';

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

/**
 * Top Bar Epistêmica persistente renderizada no `statusSlot` do `TopNav`.
 *
 * Mantém disciplina fail-closed explícita (`τ`, `Freeze Gate`, `BitLLM: UNPROBED_OFFLINE`
 * e aviso de ausência de autoridade de segurança) e oferece gatilho acessível para
 * a Paleta de Comandos (`Cmd/Ctrl+K`).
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
    >
      <span className={tauBadgeClass(state.tau)} data-testid="epistemic-tau-pill">
        <span className={styles.epistemicDot} aria-hidden="true" />
        {`τ: ${state.tau}`}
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
          state.bitLlmStatus === 'REACHABLE_LOCAL'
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
