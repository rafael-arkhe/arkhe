import {
  AlertTriangle,
  Bell,
  Command,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  type KeyboardEvent,
  memo,
  type RefObject,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import {
  AGI_COMMAND_CATEGORY_LABELS_PT_BR,
  AGI_NODE_MODES,
  AGI_WORKSPACES,
  type AgiCommandItem,
  type AgiNodeMode,
  type AgiOperationalProfile,
  type AgiShellEpistemicState,
  type AgiWorkspaceId,
  type AgiWorkspaceIsolatedState,
  evaluateCommandExecution,
  filterAgiCommands,
  formatOperationalProfileBadge,
  isAgiShellFailClosed,
  isOperationalProfileMutatingBlocked,
  resolveAgiFailClosedBannerRole,
} from './agi-shell-contract';
import { useModalFocusTrap } from './verification/shared-ui';

export interface AgiEpistemicTopBarProps {
  readonly state: AgiShellEpistemicState;
  readonly workspaceState: AgiWorkspaceIsolatedState;
  readonly paletteOpen: boolean;
  readonly paletteTriggerRef?: RefObject<HTMLButtonElement | null>;
  readonly onOpenPalette: () => void;
  readonly onNodeModeChange: (mode: AgiNodeMode) => void;
  readonly onWorkspaceChange: (workspaceId: AgiWorkspaceId) => void;
}

function resolveTauPillModifier(tau: AgiShellEpistemicState['tau']): string {
  switch (tau) {
    case 'VERIFIED':
      return 'agi-topbar__pill--verified';
    case 'HOLD':
      return 'agi-topbar__pill--warning';
    case 'EXPIRED':
    case 'MISSING':
    case 'INVALID':
      return 'agi-topbar__pill--error';
  }
}

function resolveOperationalProfileModifier(profile: AgiOperationalProfile): string {
  switch (profile) {
    case 'LOCAL_ONLINE':
    case 'DISTRIBUTED_CONNECTED':
      return 'agi-topbar__pill--verified';
    case 'LOCAL_OFFLINE':
      return 'agi-topbar__pill--warning';
    case 'DEGRADED':
    case 'RECOVERY':
      return 'agi-topbar__pill--error';
  }
}

export const AgiEpistemicTopBar = memo(function AgiEpistemicTopBar({
  state,
  workspaceState,
  paletteOpen,
  paletteTriggerRef,
  onOpenPalette,
  onNodeModeChange,
  onWorkspaceChange,
}: AgiEpistemicTopBarProps) {
  const workspaceSelectId = useId();
  const failClosed =
    isAgiShellFailClosed(state.tau) ||
    isOperationalProfileMutatingBlocked(state.operationalProfile);
  const failClosedBannerRole =
    state.operationalProfile === 'RECOVERY' ? 'alert' : resolveAgiFailClosedBannerRole(state.tau);
  const activeWorkspace =
    AGI_WORKSPACES.find((ws) => ws.id === state.workspaceId) ?? AGI_WORKSPACES[0];
  const activeNodeDescriptor = AGI_NODE_MODES[state.nodeMode];
  const notificationCount = workspaceState.notifications.length;

  return (
    <aside
      className="agi-topbar"
      aria-label="Barra epistêmica persistente AGI"
      data-testid="agi-epistemic-topbar"
      data-tau-state={state.tau}
      data-fail-closed={failClosed ? 'true' : 'false'}
      data-operational-profile={state.operationalProfile}
      data-node-mode={state.nodeMode}
      data-workspace-id={state.workspaceId}
    >
      <div className="agi-topbar__row">
        <div className="agi-topbar__group">
          <span
            className={`agi-topbar__pill ${resolveTauPillModifier(state.tau)}`}
            data-testid="agi-epistemic-tau-pill"
            data-tau-state={state.tau}
          >
            {failClosed ? (
              <ShieldAlert size={14} strokeWidth={1.75} aria-hidden="true" />
            ) : (
              <ShieldCheck size={14} strokeWidth={1.75} aria-hidden="true" />
            )}
            <span className="agi-mono-tabular">τ: {state.tau}</span>
          </span>

          <span
            className={`agi-topbar__pill agi-mono-tabular ${resolveOperationalProfileModifier(state.operationalProfile)}`}
            data-testid="agi-operational-profile-pill"
            data-operational-profile={state.operationalProfile}
          >
            {formatOperationalProfileBadge(state.operationalProfile)}
          </span>

          <span
            className="agi-topbar__pill agi-topbar__pill--neutral agi-mono-tabular"
            data-testid="agi-freeze-gate-badge"
          >
            <Lock size={13} strokeWidth={1.75} aria-hidden="true" />
            Freeze Gate: {state.freezeGate}
          </span>

          <span className="agi-topbar__seal" data-testid="agi-authority-seal">
            {state.authoritySeal}
          </span>
        </div>

        <div className="agi-topbar__group agi-topbar__controls">
          <div className="agi-topbar__workspace">
            <label htmlFor={workspaceSelectId} className="agi-topbar__label">
              Workspace
            </label>
            <select
              id={workspaceSelectId}
              className="agi-topbar__select"
              data-testid="agi-workspace-select"
              value={state.workspaceId}
              onChange={(event) => onWorkspaceChange(event.target.value as AgiWorkspaceId)}
            >
              {AGI_WORKSPACES.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.labelPtBr}
                </option>
              ))}
            </select>
            {activeWorkspace && (
              <span
                className="agi-topbar__scope-tag agi-mono-tabular"
                data-testid="agi-workspace-scope"
              >
                {activeWorkspace.scopeTag}
              </span>
            )}
          </div>

          {/* biome-ignore lint/a11y/useSemanticElements: intentional ARIA group for node mode toggle buttons */}
          <div
            className="agi-node-toggle"
            role="group"
            aria-label="Modo de nó P2P e runtime"
            data-testid="agi-node-mode-toggle"
          >
            <button
              type="button"
              className={
                state.nodeMode === 'browser-outbound'
                  ? 'agi-node-toggle__btn agi-node-toggle__btn--active'
                  : 'agi-node-toggle__btn'
              }
              aria-pressed={state.nodeMode === 'browser-outbound'}
              data-testid="agi-node-mode-browser"
              onClick={() => onNodeModeChange('browser-outbound')}
            >
              {AGI_NODE_MODES['browser-outbound'].labelPtBr}
            </button>
            <button
              type="button"
              className={
                state.nodeMode === 'native-daemon'
                  ? 'agi-node-toggle__btn agi-node-toggle__btn--active'
                  : 'agi-node-toggle__btn'
              }
              aria-pressed={state.nodeMode === 'native-daemon'}
              data-testid="agi-node-mode-native"
              onClick={() => onNodeModeChange('native-daemon')}
            >
              {AGI_NODE_MODES['native-daemon'].labelPtBr}
            </button>
          </div>

          <button
            ref={paletteTriggerRef}
            type="button"
            className="agi-topbar__cmd-trigger"
            data-testid="agi-command-palette-trigger"
            aria-haspopup="dialog"
            aria-expanded={paletteOpen}
            aria-controls={paletteOpen ? 'agi-command-palette-dialog' : undefined}
            onClick={onOpenPalette}
          >
            <Command size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>Comandos</span>
            <kbd className="agi-topbar__kbd agi-mono-tabular">Ctrl+K</kbd>
          </button>

          <span
            className="agi-topbar__pill agi-topbar__pill--neutral agi-mono-tabular"
            data-testid="agi-notifications-indicator"
          >
            <Bell size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>Alertas: {notificationCount}</span>
          </span>
        </div>
      </div>

      <div className="agi-topbar__health" data-testid="agi-local-health-strip">
        <span className="agi-topbar__health-label">
          <Server size={13} strokeWidth={1.75} aria-hidden="true" />
          Saúde local-first:
        </span>
        {state.endpoints.map((ep) => (
          <span
            key={ep.id}
            className={`agi-topbar__endpoint agi-mono-tabular agi-topbar__endpoint--${ep.status.toLowerCase()}`}
            data-testid={`agi-endpoint-${ep.id}`}
          >
            {ep.label} ({ep.address}) · {ep.status}
          </span>
        ))}
        <span className="agi-topbar__boundary-note" data-testid="agi-node-boundary-note">
          {activeNodeDescriptor.boundaryNoticePtBr}
        </span>
      </div>

      {failClosedBannerRole !== null && (
        <div
          className="agi-fail-closed-banner"
          role={failClosedBannerRole}
          aria-live={failClosedBannerRole === 'status' ? 'polite' : undefined}
          data-testid="agi-fail-closed-banner"
        >
          <div className="agi-fail-closed-banner__content">
            <AlertTriangle size={16} strokeWidth={2} aria-hidden="true" />
            <div>
              <strong className="agi-fail-closed-banner__title">
                Modo Fail-Closed Ativo (τ = {state.tau}) — Controles Mutantes Bloqueados
              </strong>
              <p className="agi-fail-closed-banner__detail">
                {state.reasonPtBr} Despacho no ActionGate e promoção no ModelRegistry permanecem
                travados até verificação criptográfica τ = VERIFIED.
              </p>
            </div>
          </div>
        </div>
      )}

      {workspaceState.lastFeedbackPtBr && (
        <div
          className="agi-topbar__feedback"
          role="status"
          aria-live="polite"
          data-testid="agi-workspace-feedback"
        >
          {workspaceState.lastFeedbackPtBr}
        </div>
      )}
    </aside>
  );
});

export interface AgiCommandPaletteProps {
  readonly open: boolean;
  readonly state: AgiShellEpistemicState;
  readonly commands: readonly AgiCommandItem[];
  readonly fallbackFocusRef?: RefObject<HTMLButtonElement | null>;
  readonly onClose: () => void;
  readonly onExecuteCommand: (command: AgiCommandItem) => void;
}

export function AgiCommandPalette({
  open,
  state,
  commands,
  fallbackFocusRef,
  onClose,
  onExecuteCommand,
}: AgiCommandPaletteProps) {
  const modalRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const titleId = useId();
  const descriptionId = useId();
  const searchInputId = useId();

  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [blockedMessage, setBlockedMessage] = useState<string | null>(null);

  useModalFocusTrap({
    open,
    containerRef: modalRef,
    initialFocusRef: searchInputRef,
    fallbackFocusRef,
    onClose,
  });

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIndex(0);
      setBlockedMessage(null);
    }
  }, [open]);

  const filteredCommands = useMemo(() => filterAgiCommands(commands, query), [commands, query]);

  useEffect(() => {
    if (selectedIndex >= filteredCommands.length) {
      setSelectedIndex(0);
    }
  }, [filteredCommands.length, selectedIndex]);

  const attemptExecute = useCallback(
    (item: AgiCommandItem) => {
      const decision = evaluateCommandExecution(item, state);
      if (!decision.allowed) {
        setBlockedMessage(decision.reasonPtBr);
        return;
      }
      setBlockedMessage(null);
      onExecuteCommand(item);
      onClose();
    },
    [onClose, onExecuteCommand, state],
  );

  const handleInputKeyDown = useCallback(
    (event: KeyboardEvent<HTMLInputElement>) => {
      if (filteredCommands.length === 0) return;

      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % filteredCommands.length);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setSelectedIndex((prev) => (prev - 1 + filteredCommands.length) % filteredCommands.length);
      } else if (event.key === 'Enter') {
        event.preventDefault();
        const selected = filteredCommands[selectedIndex];
        if (selected) {
          attemptExecute(selected);
        }
      }
    },
    [attemptExecute, filteredCommands, selectedIndex],
  );

  if (!open) return null;

  const failClosed = isAgiShellFailClosed(state.tau);

  return (
    <div
      className="ovb-recovery-backdrop ovb-recovery-backdrop--top"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      id="agi-command-palette-dialog"
      data-testid="agi-command-palette-backdrop"
    >
      <div
        ref={modalRef}
        className="ovb-recovery-modal agi-palette"
        data-testid="agi-command-palette"
      >
        <div className="agi-palette__header">
          <div className="agi-palette__titles">
            <h2 id={titleId} className="agi-palette__title">
              Central de Comandos AGI (Cmd/Ctrl + K)
            </h2>
            <p id={descriptionId} className="agi-palette__subtitle">
              Busque sessões, ActionGate, WormGraph, ModelRegistry, contenção e navegação 9 + 4.
            </p>
          </div>
          <button
            type="button"
            className="agi-palette__close"
            aria-label="Fechar central de comandos"
            data-testid="agi-command-palette-close"
            onClick={onClose}
          >
            <X size={18} strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        <div className="agi-palette__search-row">
          <label htmlFor={searchInputId} className="app__sr-only">
            Buscar comando AGI
          </label>
          <Search size={16} strokeWidth={1.75} aria-hidden="true" className="agi-palette__icon" />
          <input
            ref={searchInputRef}
            id={searchInputId}
            type="search"
            className="agi-palette__input"
            data-testid="agi-command-palette-input"
            placeholder="Filtrar por ActionGate, WormGraph, ModelRegistry, contenção ou visão..."
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setSelectedIndex(0);
              setBlockedMessage(null);
            }}
            onKeyDown={handleInputKeyDown}
          />
          <span className="agi-palette__count agi-mono-tabular" data-testid="agi-palette-count">
            {filteredCommands.length}/{commands.length}
          </span>
        </div>

        {failClosed && (
          <div
            className="agi-palette__notice"
            role="status"
            data-testid="agi-command-palette-tau-lock"
          >
            <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>
              τ = {state.tau}: comandos mutantes (ActionGate / ModelRegistry) estão travados em modo
              fail-closed.
            </span>
          </div>
        )}

        {blockedMessage && (
          <div
            className="agi-palette__blocked-alert"
            role="alert"
            data-testid="agi-command-palette-blocked-alert"
          >
            <ShieldAlert size={15} strokeWidth={1.75} aria-hidden="true" />
            <span>{blockedMessage}</span>
          </div>
        )}

        <div className="agi-palette__list" data-testid="agi-command-palette-list">
          {filteredCommands.length === 0 ? (
            <p className="agi-palette__empty" data-testid="agi-command-palette-empty">
              Nenhum comando encontrado para &ldquo;{query}&rdquo;.
            </p>
          ) : (
            filteredCommands.map((item, index) => {
              const decision = evaluateCommandExecution(item, state);
              const isSelected = index === selectedIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={
                    isSelected
                      ? 'agi-palette__item agi-palette__item--selected'
                      : 'agi-palette__item'
                  }
                  data-testid={`agi-cmd-${item.id}`}
                  data-mutating={item.mutating ? 'true' : 'false'}
                  data-blocked={decision.allowed ? 'false' : 'true'}
                  aria-disabled={!decision.allowed}
                  onMouseEnter={() => setSelectedIndex(index)}
                  onClick={() => attemptExecute(item)}
                >
                  <div className="agi-palette__item-main">
                    <span className="agi-palette__item-category">
                      {AGI_COMMAND_CATEGORY_LABELS_PT_BR[item.category]}
                    </span>
                    <span className="agi-palette__item-title">{item.title}</span>
                    <span className="agi-palette__item-desc">{item.description}</span>
                  </div>
                  <div className="agi-palette__item-meta">
                    {!decision.allowed && (
                      <span className="agi-palette__lock-badge agi-mono-tabular">
                        <Lock size={12} strokeWidth={2} aria-hidden="true" />
                        BLOQUEADO
                      </span>
                    )}
                    {item.mutating && decision.allowed && (
                      <span className="agi-palette__mutating-badge agi-mono-tabular">MUTANTE</span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>

        <div className="agi-palette__footer">
          <span className="agi-mono-tabular">↑↓ navegar · Enter executar · Esc fechar</span>
          <span className="agi-mono-tabular">{state.authoritySeal}</span>
        </div>
      </div>
    </div>
  );
}
