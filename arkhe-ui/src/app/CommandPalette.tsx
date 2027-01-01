import { Search, ShieldAlert, X } from 'lucide-react';
import {
  type KeyboardEvent,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import { type CommandPaletteAction, filterCommandPaletteActions } from './epistemic-top-bar';
import styles from './VerifierShell.module.css';

export interface CommandPaletteProps {
  readonly open: boolean;
  readonly actions: readonly CommandPaletteAction[];
  readonly workspaceId: string;
  readonly initialQuery?: string;
  readonly onClose: () => void;
  readonly onSelectAction: (action: CommandPaletteAction) => void;
}

/**
 * Command Palette epistêmico global (`Cmd/Ctrl + K`) com `role="combobox"`,
 * gerenciamento determinístico de foco, navegação por setas/Home/End/Esc e
 * respeito a `prefers-reduced-motion`.
 *
 * Nunca executa ações mutáveis diretamente (`requiresAuthority: false`): apenas
 * navega entre visões `L0–L10`, alterna workspaces isolados ou abre os 4 modais
 * fail-closed.
 */
export function CommandPalette({
  open,
  actions,
  workspaceId,
  initialQuery = '',
  onClose,
  onSelectAction,
}: CommandPaletteProps) {
  const [query, setQuery] = useState(initialQuery);
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  const titleId = useId();
  const listboxId = useId();
  const optionIdPrefix = useId();

  const filtered = useMemo(() => filterCommandPaletteActions(actions, query), [actions, query]);

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setQuery(initialQuery);
    setActiveIndex(0);
    const frame = requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => {
      cancelAnimationFrame(frame);
      if (previousFocusRef.current?.isConnected) {
        previousFocusRef.current.focus();
      }
    };
  }, [initialQuery, open]);

  const handleSelect = useCallback(
    (action: CommandPaletteAction) => {
      onSelectAction(action);
      onClose();
    },
    [onClose, onSelectAction],
  );

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLInputElement>) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        onClose();
        return;
      }
      if (filtered.length === 0) return;

      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setActiveIndex((prev) => (prev + 1) % filtered.length);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setActiveIndex((prev) => (prev - 1 + filtered.length) % filtered.length);
      } else if (event.key === 'Home') {
        event.preventDefault();
        setActiveIndex(0);
      } else if (event.key === 'End') {
        event.preventDefault();
        setActiveIndex(filtered.length - 1);
      } else if (event.key === 'Enter') {
        event.preventDefault();
        const selected = filtered[activeIndex];
        if (selected) {
          handleSelect(selected);
        }
      }
    },
    [activeIndex, filtered, handleSelect, onClose],
  );

  if (!open) return null;

  const clampedIndex = filtered.length > 0 ? Math.min(activeIndex, filtered.length - 1) : -1;
  const activeOptionId = clampedIndex >= 0 ? `${optionIdPrefix}-opt-${clampedIndex}` : undefined;

  return (
    <div className={styles.paletteBackdrop} data-testid="command-palette-backdrop">
      <button
        type="button"
        tabIndex={-1}
        aria-hidden="true"
        className={styles.paletteBackdropDismiss}
        onClick={onClose}
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={styles.paletteDialog}
        data-testid="command-palette-dialog"
      >
        <div className={styles.paletteHeader}>
          <div>
            <h2 id={titleId} className={styles.paletteTitle}>
              Command Center Epistêmico
            </h2>
            <p className={styles.paletteSubtitle}>
              Workspace isolado: <span className={styles.tabularNums}>{workspaceId}</span> · Apenas
              navegação e abertura de portões fail-closed
            </p>
          </div>
          <button
            type="button"
            className={styles.paletteCloseBtn}
            aria-label="Fechar Command Palette"
            data-testid="command-palette-close"
            onClick={onClose}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <div className={styles.paletteInputWrap}>
          <Search size={16} aria-hidden="true" className={styles.paletteSearchIcon} />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-autocomplete="list"
            aria-activedescendant={activeOptionId}
            aria-label="Filtrar ações epistêmicas L0–L10"
            placeholder="Ir para visão L0–L10, trocar workspace ou abrir portão fail-closed…"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleKeyDown}
            className={styles.paletteInput}
            data-testid="command-palette-combobox"
          />
          <kbd className={`${styles.paletteKbd} ${styles.tabularNums}`}>Esc</kbd>
        </div>

        <div
          id={listboxId}
          role="listbox"
          aria-label="Ações epistêmicas disponíveis"
          className={styles.paletteList}
          data-testid="command-palette-listbox"
        >
          {filtered.length === 0 ? (
            <div className={styles.paletteEmpty}>
              Nenhuma ação encontrada para &ldquo;{query}&rdquo;.
            </div>
          ) : (
            filtered.map((action, index) => {
              const isSelected = index === clampedIndex;
              return (
                <div
                  key={action.id}
                  id={`${optionIdPrefix}-opt-${index}`}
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
                  onMouseEnter={() => setActiveIndex(index)}
                  onMouseDown={(event) => {
                    event.preventDefault();
                    handleSelect(action);
                  }}
                >
                  <span className={`${styles.paletteLayer} ${styles.tabularNums}`}>
                    {action.layer}
                  </span>
                  <span className={styles.paletteOptionLabel}>{action.label}</span>
                  <kbd className={`${styles.paletteKbd} ${styles.tabularNums}`}>
                    {action.shortcut}
                  </kbd>
                </div>
              );
            })
          )}
        </div>

        <div className={styles.paletteFooter}>
          <span className={styles.paletteGuardNote}>
            <ShieldAlert size={13} aria-hidden="true" />
            Sem autoridade direta — ações mutáveis exigem portão fail-closed
          </span>
          <span className={`${styles.paletteHints} ${styles.tabularNums}`}>
            ↑↓ navegar · Enter abrir · Esc fechar
          </span>
        </div>
      </div>
    </div>
  );
}
