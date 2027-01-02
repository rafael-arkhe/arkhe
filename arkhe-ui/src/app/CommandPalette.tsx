import { Lock, Search, ShieldAlert, X } from 'lucide-react';
import {
  type ChangeEvent,
  type KeyboardEvent,
  type ReactNode,
  type RefObject,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import {
  type CommandPaletteAction as EpistemicLayerAction,
  filterCommandPaletteActions as filterEpistemicLayerActions,
} from './epistemic-top-bar';
import {
  canExecuteCommandPaletteAction,
  type EpistemicTopBarState,
  filterCommandPaletteActions as filterTopBarActions,
  formatBitLlmStatusBadge,
  formatFreezeGateBadge,
  type CommandPaletteAction as TopBarCommandPaletteAction,
} from './epistemic-topbar';
import styles from './VerifierShell.module.css';
import { useModalFocusTrap } from './verification/shared-ui';

export interface CommandPaletteDialogProps<T extends { readonly id: string }> {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly dialogId?: string;
  readonly title: string;
  readonly subtitle: ReactNode;
  readonly closeAriaLabel: string;
  readonly query: string;
  readonly onQueryChange: (query: string) => void;
  readonly items: readonly T[];
  readonly onSelectItem: (item: T) => void;
  readonly renderItem: (
    item: T,
    meta: {
      readonly index: number;
      readonly isSelected: boolean;
      readonly optionId: string;
      readonly onMouseEnter: () => void;
      readonly onSelect: () => void;
    },
  ) => ReactNode;
  readonly inputAriaLabel: string;
  readonly inputPlaceholder: string;
  readonly inputType?: 'text' | 'search';
  readonly inputTestId?: string;
  readonly listboxAriaLabel?: string;
  readonly inputAdornment?: ReactNode;
  readonly beforeList?: ReactNode;
  readonly emptyState: ReactNode;
  readonly footer?: ReactNode;
  readonly fallbackFocusRef?: RefObject<HTMLElement | null>;
  readonly variant?: 'shell' | 'agi';
}

/**
 * Diálogo canônico de Command Palette baseado em `useModalFocusTrap`.
 * Centraliza captura/restauração de foco, ciclo de `Tab`/`Shift+Tab`,
 * fechamento por `Escape` em qualquer elemento interno e navegação de lista.
 */
export function CommandPaletteDialog<T extends { readonly id: string }>({
  open,
  onClose,
  dialogId,
  title,
  subtitle,
  closeAriaLabel,
  query,
  onQueryChange,
  items,
  onSelectItem,
  renderItem,
  inputAriaLabel,
  inputPlaceholder,
  inputType = 'search',
  inputTestId,
  listboxAriaLabel,
  inputAdornment,
  beforeList,
  emptyState,
  footer,
  fallbackFocusRef,
  variant = 'shell',
}: CommandPaletteDialogProps<T>) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);

  const generatedId = useId();
  const baseId = dialogId ?? generatedId;
  const titleId = `${baseId}-title`;
  const descriptionId = `${baseId}-status`;
  const inputId = `${baseId}-input`;
  const listboxId = `${baseId}-listbox`;

  useModalFocusTrap({
    open,
    containerRef: dialogRef,
    initialFocusRef: inputRef,
    fallbackFocusRef,
    onClose,
  });

  useEffect(() => {
    if (!open) return;
    setActiveIndex(0);
    inputRef.current?.select();
  }, [open]);

  useEffect(() => {
    setActiveIndex((current) => (items.length === 0 || current >= items.length ? 0 : current));
  }, [items.length]);

  const isAgi = variant === 'agi';
  const clampedIndex = items.length > 0 ? Math.min(activeIndex, items.length - 1) : -1;
  const activeItem = clampedIndex >= 0 ? items[clampedIndex] : undefined;
  const activeOptionId =
    !isAgi && activeItem !== undefined ? `${baseId}-option-${activeItem.id}` : undefined;

  const handleInputKeyDown = useCallback(
    (event: KeyboardEvent<HTMLInputElement>) => {
      if (items.length === 0) return;

      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setActiveIndex((prev) => (prev + 1) % items.length);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setActiveIndex((prev) => (prev - 1 + items.length) % items.length);
      } else if (event.key === 'Home') {
        event.preventDefault();
        setActiveIndex(0);
      } else if (event.key === 'End') {
        event.preventDefault();
        setActiveIndex(items.length - 1);
      } else if (event.key === 'Enter' && activeItem !== undefined) {
        event.preventDefault();
        onSelectItem(activeItem);
      }
    },
    [activeItem, items.length, onSelectItem],
  );

  if (!open) return null;

  const inputProps = {
    ref: inputRef,
    type: inputType,
    placeholder: inputPlaceholder,
    value: query,
    onChange: (event: ChangeEvent<HTMLInputElement>) => {
      onQueryChange(event.target.value);
      setActiveIndex(0);
    },
    onKeyDown: handleInputKeyDown,
    className: isAgi ? 'agi-palette__input' : styles.paletteInput,
    'data-testid': inputTestId ?? (isAgi ? 'agi-command-palette-input' : 'command-palette-input'),
  };
  const listContent =
    items.length === 0
      ? emptyState
      : items.map((item, index) =>
          renderItem(item, {
            index,
            isSelected: index === clampedIndex,
            optionId: `${baseId}-option-${item.id}`,
            onMouseEnter: () => setActiveIndex(index),
            onSelect: () => onSelectItem(item),
          }),
        );
  const listClass = isAgi ? 'agi-palette__list' : styles.paletteList;
  const listTestId = isAgi ? 'agi-command-palette-list' : 'command-palette-listbox';

  const content = (
    <>
      <div className={isAgi ? 'agi-palette__header' : styles.paletteHeader}>
        <div className={isAgi ? 'agi-palette__titles' : styles.paletteHeadingGroup}>
          <h2 id={titleId} className={isAgi ? 'agi-palette__title' : styles.paletteTitle}>
            {title}
          </h2>
          <p
            id={descriptionId}
            className={isAgi ? 'agi-palette__subtitle' : styles.paletteSubtitle}
          >
            {subtitle}
          </p>
        </div>
        <button
          type="button"
          className={isAgi ? 'agi-palette__close' : styles.paletteClose}
          aria-label={closeAriaLabel}
          data-testid={isAgi ? 'agi-command-palette-close' : 'command-palette-close'}
          onClick={onClose}
        >
          <X size={isAgi ? 18 : 16} strokeWidth={1.75} aria-hidden="true" />
        </button>
      </div>

      <div className={isAgi ? 'agi-palette__search-row' : styles.paletteSearchWrap}>
        {isAgi && (
          <label htmlFor={inputId} className="app__sr-only">
            {inputAriaLabel}
          </label>
        )}
        <Search
          size={isAgi ? 16 : 15}
          strokeWidth={1.75}
          aria-hidden="true"
          className={isAgi ? 'agi-palette__icon' : styles.paletteSearchIcon}
        />
        {!isAgi ? (
          <input
            {...inputProps}
            id={inputId}
            aria-label={inputAriaLabel}
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={activeOptionId}
            aria-autocomplete="list"
          />
        ) : (
          <input {...inputProps} id={inputId} />
        )}
        {inputAdornment}
      </div>

      {beforeList}

      {!isAgi ? (
        <div
          id={listboxId}
          role="listbox"
          aria-label={listboxAriaLabel}
          className={listClass}
          data-testid={listTestId}
        >
          {listContent}
        </div>
      ) : (
        <div id={listboxId} className={listClass} data-testid={listTestId}>
          {listContent}
        </div>
      )}

      {footer}
    </>
  );

  if (isAgi) {
    return (
      <div
        className="ovb-recovery-backdrop ovb-recovery-backdrop--top"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        id={dialogId}
        data-testid="agi-command-palette-backdrop"
      >
        <div
          ref={dialogRef}
          className="ovb-recovery-modal agi-palette"
          data-testid="agi-command-palette"
        >
          {content}
        </div>
      </div>
    );
  }

  return (
    <div className={styles.paletteBackdrop} data-testid="command-palette-backdrop">
      <button
        type="button"
        tabIndex={-1}
        aria-label={closeAriaLabel}
        className={styles.paletteBackdropButton}
        onClick={onClose}
      />
      <div
        ref={dialogRef}
        id={dialogId}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        className={styles.paletteDialog}
        data-testid="command-palette-dialog"
      >
        {content}
      </div>
    </div>
  );
}

export interface EpistemicCommandPaletteProps {
  readonly open: boolean;
  readonly actions: readonly EpistemicLayerAction[];
  readonly workspaceId: string;
  readonly initialQuery?: string;
  readonly onClose: () => void;
  readonly onSelectAction: (action: EpistemicLayerAction) => void;
  readonly fallbackFocusRef?: RefObject<HTMLElement | null>;
}

export interface TopBarCommandPaletteProps {
  readonly id: string;
  readonly open: boolean;
  readonly query: string;
  readonly onQueryChange: (query: string) => void;
  readonly onClose: () => void;
  readonly actions: readonly TopBarCommandPaletteAction[];
  readonly epistemicState: EpistemicTopBarState;
  readonly returnFocusRef?: RefObject<HTMLElement | null>;
}

export type CommandPaletteProps = EpistemicCommandPaletteProps | TopBarCommandPaletteProps;

const CATEGORY_LABELS_PT_BR: Record<TopBarCommandPaletteAction['category'], string> = {
  navigation: 'Navegação',
  verification: 'Verificação',
  epistemic: 'Epistêmico',
  governance: 'Governança',
};

const optionClass = (selected: boolean) =>
  selected ? `${styles.paletteOption} ${styles.paletteOptionActive}` : styles.paletteOption;

function TopBarCommandPalette({
  id,
  open,
  query,
  onQueryChange,
  onClose,
  actions,
  epistemicState,
  returnFocusRef,
}: TopBarCommandPaletteProps) {
  const [blockedNotice, setBlockedNotice] = useState<string | null>(null);

  const filteredActions = useMemo(() => filterTopBarActions(actions, query), [actions, query]);

  useEffect(() => {
    if (open) {
      setBlockedNotice(null);
    }
  }, [open]);

  const executeAction = useCallback(
    (action: TopBarCommandPaletteAction) => {
      if (!canExecuteCommandPaletteAction(action, epistemicState)) {
        setBlockedNotice(
          `Ação "${action.label}" bloqueada em modo fail-closed (${formatFreezeGateBadge(epistemicState.freezeGate)} · ${formatBitLlmStatusBadge(epistemicState.bitLlmStatus)}).`,
        );
        return;
      }
      setBlockedNotice(null);
      onClose();
      action.onSelect();
    },
    [epistemicState, onClose],
  );

  return (
    <CommandPaletteDialog
      open={open}
      onClose={onClose}
      dialogId={id}
      title="Paleta de comandos"
      subtitle={`${epistemicState.activeSurface} · τ: ${epistemicState.tau} · ${formatFreezeGateBadge(epistemicState.freezeGate)} · ${formatBitLlmStatusBadge(epistemicState.bitLlmStatus)}`}
      closeAriaLabel="Fechar paleta de comandos"
      query={query}
      onQueryChange={(nextQuery) => {
        onQueryChange(nextQuery);
        setBlockedNotice(null);
      }}
      items={filteredActions}
      onSelectItem={executeAction}
      inputAriaLabel="Filtrar comandos e navegação"
      inputPlaceholder="Filtrar abas, verificação ou controles…"
      listboxAriaLabel="Comandos disponíveis"
      fallbackFocusRef={returnFocusRef}
      beforeList={
        blockedNotice && (
          <div
            className={styles.paletteBlockedAlert}
            role="alert"
            data-testid="command-palette-blocked-alert"
          >
            <Lock size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{blockedNotice}</span>
          </div>
        )
      }
      emptyState={
        <p className={styles.paletteEmpty} role="status" aria-live="polite">
          Nenhum comando encontrado para o filtro informado.
        </p>
      }
      renderItem={(action, { isSelected, optionId, onMouseEnter, onSelect }) => {
        const executable = canExecuteCommandPaletteAction(action, epistemicState);
        return (
          <button
            key={action.id}
            id={optionId}
            type="button"
            role="option"
            aria-selected={isSelected}
            aria-disabled={!executable || undefined}
            data-testid={`command-palette-item-${action.id}`}
            data-locked={!executable ? 'true' : undefined}
            className={optionClass(isSelected)}
            onMouseEnter={onMouseEnter}
            onClick={onSelect}
          >
            <span className={styles.paletteOptionMain}>
              <span className={styles.paletteOptionLabel}>{action.label}</span>
              {action.description && (
                <span className={styles.paletteOptionDesc}>{action.description}</span>
              )}
            </span>
            <span className={styles.paletteOptionMeta}>
              <span className={styles.paletteCategory}>
                {CATEGORY_LABELS_PT_BR[action.category]}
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
      }}
    />
  );
}

function EpistemicLayerCommandPalette({
  open,
  actions,
  workspaceId,
  initialQuery = '',
  onClose,
  onSelectAction,
  fallbackFocusRef,
}: EpistemicCommandPaletteProps) {
  const [query, setQuery] = useState(initialQuery);
  const filtered = useMemo(() => filterEpistemicLayerActions(actions, query), [actions, query]);

  useEffect(() => {
    if (open) {
      setQuery(initialQuery);
    }
  }, [initialQuery, open]);

  const handleSelect = useCallback(
    (action: EpistemicLayerAction) => {
      onSelectAction(action);
      onClose();
    },
    [onClose, onSelectAction],
  );

  return (
    <CommandPaletteDialog
      open={open}
      onClose={onClose}
      title="Command Center Epistêmico"
      subtitle={
        <>
          Workspace isolado: <span className={styles.tabularNums}>{workspaceId}</span> · Apenas
          navegação e abertura de portões fail-closed
        </>
      }
      closeAriaLabel="Fechar Command Palette"
      query={query}
      onQueryChange={setQuery}
      items={filtered}
      onSelectItem={handleSelect}
      inputAriaLabel="Filtrar ações epistêmicas L0–L10"
      inputPlaceholder="Ir para visão L0–L10, trocar workspace ou abrir portão fail-closed…"
      inputType="text"
      inputTestId="command-palette-combobox"
      listboxAriaLabel="Ações epistêmicas disponíveis"
      fallbackFocusRef={fallbackFocusRef}
      inputAdornment={<kbd className={`${styles.paletteKbd} ${styles.tabularNums}`}>Esc</kbd>}
      emptyState={
        <div className={styles.paletteEmpty}>
          Nenhuma ação encontrada para &ldquo;{query}&rdquo;.
        </div>
      }
      footer={
        <div className={styles.paletteFooter}>
          <span className={styles.paletteGuardNote}>
            <ShieldAlert size={13} aria-hidden="true" />
            Sem autoridade direta — ações mutáveis exigem portão fail-closed
          </span>
          <span className={`${styles.paletteHints} ${styles.tabularNums}`}>
            ↑↓ navegar · Enter abrir · Esc fechar
          </span>
        </div>
      }
      renderItem={(action, { isSelected, optionId, onMouseEnter, onSelect }) => (
        <div
          key={action.id}
          id={optionId}
          role="option"
          tabIndex={-1}
          aria-selected={isSelected}
          data-testid={`command-palette-option-${action.id}`}
          data-layer={action.layer}
          data-requires-authority={String(action.requiresAuthority)}
          className={optionClass(isSelected)}
          onMouseEnter={onMouseEnter}
          onMouseDown={(event) => {
            event.preventDefault();
            onSelect();
          }}
        >
          <span className={`${styles.paletteLayer} ${styles.tabularNums}`}>{action.layer}</span>
          <span className={styles.paletteOptionLabel}>{action.label}</span>
          <kbd className={`${styles.paletteKbd} ${styles.tabularNums}`}>{action.shortcut}</kbd>
        </div>
      )}
    />
  );
}

/**
 * Command Palette epistêmico global (`Cmd/Ctrl + K`) unificado sobre
 * `CommandPaletteDialog` + `useModalFocusTrap`.
 *
 * Suporta tanto o contrato de `VerifierShell`/`EpistemicTopBar` (bloqueio
 * fail-closed por `requiresVerifiedTau`) quanto o catálogo epistêmico `L0–L10`
 * sem autoridade direta (`requiresAuthority: false`).
 */
export function CommandPalette(props: CommandPaletteProps) {
  if ('epistemicState' in props) {
    return <TopBarCommandPalette {...props} />;
  }
  return <EpistemicLayerCommandPalette {...props} />;
}
