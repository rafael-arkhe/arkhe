import { Lock, Search, ShieldAlert, X } from 'lucide-react';
import {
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

export interface CommandPaletteItemRenderMeta {
  readonly index: number;
  readonly isSelected: boolean;
  readonly optionId: string;
  readonly onMouseEnter: () => void;
  readonly onSelect: () => void;
}

export interface CommandPaletteDialogTestIds {
  readonly backdrop?: string;
  readonly dialog?: string;
  readonly close?: string;
  readonly input?: string;
  readonly list?: string;
}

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
  readonly getOptionId?: (item: T, index: number) => string;
  readonly renderItem: (item: T, meta: CommandPaletteItemRenderMeta) => ReactNode;
  readonly inputAriaLabel: string;
  readonly inputPlaceholder: string;
  readonly inputType?: 'text' | 'search';
  readonly combobox?: boolean;
  readonly listboxAriaLabel?: string;
  readonly inputAdornment?: ReactNode;
  readonly beforeList?: ReactNode;
  readonly emptyState: ReactNode;
  readonly footer?: ReactNode;
  readonly fallbackFocusRef?: RefObject<HTMLElement | null>;
  readonly selectInputOnOpen?: boolean;
  readonly variant?: 'shell' | 'agi';
  readonly testIds?: CommandPaletteDialogTestIds;
}

/**
 * Diálogo canônico de Command Palette baseado em `useModalFocusTrap`.
 *
 * Centraliza captura e restauração determinística de foco, ciclo fechado de
 * `Tab`/`Shift+Tab`, fechamento por `Escape` a partir de qualquer elemento
 * interno (incluindo o botão Fechar) e navegação de lista por
 * `ArrowDown`/`ArrowUp`/`Home`/`End`/`Enter`.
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
  getOptionId,
  renderItem,
  inputAriaLabel,
  inputPlaceholder,
  inputType = 'search',
  combobox = true,
  listboxAriaLabel,
  inputAdornment,
  beforeList,
  emptyState,
  footer,
  fallbackFocusRef,
  selectInputOnOpen = false,
  variant = 'shell',
  testIds,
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
    if (selectInputOnOpen) {
      inputRef.current?.select();
    }
  }, [open, selectInputOnOpen]);

  useEffect(() => {
    setActiveIndex((current) => {
      if (items.length === 0) return 0;
      return current >= items.length ? 0 : current;
    });
  }, [items.length]);

  const clampedIndex = items.length > 0 ? Math.min(activeIndex, items.length - 1) : -1;

  const resolveOptionId = useCallback(
    (item: T, index: number) =>
      getOptionId ? getOptionId(item, index) : `${baseId}-option-${item.id}`,
    [baseId, getOptionId],
  );

  const activeItem = clampedIndex >= 0 ? items[clampedIndex] : undefined;
  const activeOptionId =
    combobox && activeItem !== undefined ? resolveOptionId(activeItem, clampedIndex) : undefined;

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

  const isAgi = variant === 'agi';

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
          data-testid={testIds?.close ?? 'command-palette-close'}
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
        {combobox ? (
          <input
            ref={inputRef}
            id={inputId}
            type={inputType}
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={activeOptionId}
            aria-autocomplete="list"
            aria-label={isAgi ? undefined : inputAriaLabel}
            placeholder={inputPlaceholder}
            value={query}
            onChange={(event) => {
              onQueryChange(event.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleInputKeyDown}
            className={isAgi ? 'agi-palette__input' : styles.paletteInput}
            data-testid={testIds?.input ?? 'command-palette-input'}
          />
        ) : (
          <input
            ref={inputRef}
            id={inputId}
            type={inputType}
            aria-label={isAgi ? undefined : inputAriaLabel}
            placeholder={inputPlaceholder}
            value={query}
            onChange={(event) => {
              onQueryChange(event.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleInputKeyDown}
            className={isAgi ? 'agi-palette__input' : styles.paletteInput}
            data-testid={testIds?.input ?? 'command-palette-input'}
          />
        )}
        {inputAdornment}
      </div>

      {beforeList}

      {combobox ? (
        <div
          id={listboxId}
          role="listbox"
          aria-label={listboxAriaLabel}
          className={isAgi ? 'agi-palette__list' : styles.paletteList}
          data-testid={testIds?.list ?? 'command-palette-listbox'}
        >
          {items.length === 0
            ? emptyState
            : items.map((item, index) =>
                renderItem(item, {
                  index,
                  isSelected: index === clampedIndex,
                  optionId: resolveOptionId(item, index),
                  onMouseEnter: () => setActiveIndex(index),
                  onSelect: () => onSelectItem(item),
                }),
              )}
        </div>
      ) : (
        <div
          id={listboxId}
          className={isAgi ? 'agi-palette__list' : styles.paletteList}
          data-testid={testIds?.list ?? 'command-palette-listbox'}
        >
          {items.length === 0
            ? emptyState
            : items.map((item, index) =>
                renderItem(item, {
                  index,
                  isSelected: index === clampedIndex,
                  optionId: resolveOptionId(item, index),
                  onMouseEnter: () => setActiveIndex(index),
                  onSelect: () => onSelectItem(item),
                }),
              )}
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
        data-testid={testIds?.backdrop ?? 'agi-command-palette-backdrop'}
      >
        <div
          ref={dialogRef}
          className="ovb-recovery-modal agi-palette"
          data-testid={testIds?.dialog ?? 'agi-command-palette'}
        >
          {content}
        </div>
      </div>
    );
  }

  return (
    <div
      className={styles.paletteBackdrop}
      data-testid={testIds?.backdrop ?? 'command-palette-backdrop'}
    >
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
        data-testid={testIds?.dialog ?? 'command-palette-dialog'}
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

function categoryLabelPtBr(category: TopBarCommandPaletteAction['category']): string {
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
      selectInputOnOpen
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
            className={
              isSelected
                ? `${styles.paletteOption} ${styles.paletteOptionActive}`
                : styles.paletteOption
            }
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
              <span className={styles.paletteCategory}>{categoryLabelPtBr(action.category)}</span>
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
  const optionIdPrefix = useId();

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
      getOptionId={(_item, index) => `${optionIdPrefix}-opt-${index}`}
      inputAriaLabel="Filtrar ações epistêmicas L0–L10"
      inputPlaceholder="Ir para visão L0–L10, trocar workspace ou abrir portão fail-closed…"
      inputType="text"
      listboxAriaLabel="Ações epistêmicas disponíveis"
      fallbackFocusRef={fallbackFocusRef}
      inputAdornment={<kbd className={`${styles.paletteKbd} ${styles.tabularNums}`}>Esc</kbd>}
      testIds={{ input: 'command-palette-combobox' }}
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
          className={
            isSelected
              ? `${styles.paletteOption} ${styles.paletteOptionActive}`
              : styles.paletteOption
          }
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
