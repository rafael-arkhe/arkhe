import type * as React from 'react';
import { useLocale } from '../../i18n';
import { cn } from '../../lib/cn';
import { TEXT } from './text';

/**
 * Alternador de modo — Básico / Avançado.
 *
 * O `DESIGN.md` descreve-o como uma das peças centrais do produto: o mesmo
 * sistema, dois níveis de exposição. O modo Básico mostra o painel executivo;
 * o Avançado expõe os protocolos, os hashes e as camadas Raw.
 *
 * É um `<nav>` com dois `<a>` no blueprint. Aqui é um grupo de botões com
 * `aria-pressed`, porque o que faz é **mudar um estado**, não navegar para um
 * recurso — e a diferença importa para quem usa leitor de tela.
 */
export type Mode = 'basic' | 'expert';

export interface ModeToggleOption<T extends string = Mode> {
  readonly id: T;
  readonly label: string;
  readonly testId?: string;
}

export type ModeToggleProps = Omit<React.ComponentPropsWithRef<'div'>, 'onChange'> & {
  /** Modo ativo. */
  mode?: Mode;
  /** Chamado com o modo escolhido. Sem ele o alternador é só apresentação. */
  onModeChange?: (mode: Mode) => void;
  /** Rótulo acessível opcional para o grupo de alternância. */
  groupAriaLabel?: string;
  /** Opções opcionais para reutilização semântica do alternador. */
  options?: ReadonlyArray<ModeToggleOption<Mode>>;
};

export function ModeToggle({
  className,
  mode = 'basic',
  onModeChange,
  groupAriaLabel,
  options: customOptions,
  ...props
}: ModeToggleProps) {
  const { catalog } = useLocale();
  const options: ReadonlyArray<ModeToggleOption<Mode>> = customOptions ?? [
    { id: 'basic', label: catalog.shell.modeToggle.basic },
    { id: 'expert', label: catalog.shell.modeToggle.advanced },
  ];

  return (
    // biome-ignore lint/a11y/useSemanticElements: intentional ARIA group role for mode toggle buttons
    <div
      data-slot="mode-toggle"
      data-mode={mode}
      role="group"
      aria-label={groupAriaLabel ?? catalog.shell.modeToggle.groupAriaLabel}
      className={cn('flex items-center gap-1 lg:gap-2', className)}
      {...props}
    >
      {options.map(({ id, label, testId }) => {
        const ativo = id === mode;
        return (
          <button
            key={id}
            type="button"
            data-testid={testId ?? `mode-${id}`}
            data-state={ativo ? 'active' : 'inactive'}
            data-motion-policy="calibrated"
            aria-pressed={ativo}
            onClick={() => onModeChange?.(id)}
            className={cn(
              'inline-flex min-h-8 min-w-6 flex-1 items-center justify-center whitespace-nowrap rounded-t-control px-2 py-1 arkhe-tactile lg:flex-none',
              'focus-ring',
              TEXT.labelXs,
              ativo
                ? 'border-b-2 border-brand bg-control/60 font-bold text-brand lg:bg-transparent'
                : 'border-b-2 border-transparent text-fg-subtle hover:text-fg',
            )}
          >
            {label}
          </button>
        );
      })}
    </div>
  );
}
