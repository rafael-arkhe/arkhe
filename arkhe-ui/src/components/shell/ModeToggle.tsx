import type * as React from 'react';
import { PT_BR } from '../../i18n/pt-BR';
import { cn } from '../../lib/cn';
import { TEXT } from './text';

/**
 * Alternador de modo — Básico / Expert.
 *
 * O `DESIGN.md` descreve-o como uma das peças centrais do produto: o mesmo
 * sistema, dois níveis de exposição. O modo Básico mostra o painel executivo;
 * o Expert expõe os protocolos, os hashes e as camadas Raw.
 *
 * É um `<nav>` com dois `<a>` no blueprint. Aqui é um grupo de botões com
 * `aria-pressed`, porque o que faz é **mudar um estado**, não navegar para um
 * recurso — e a diferença importa para quem usa leitor de ecrã.
 *
 * A `children` é a barra direita do par (o blueprint mostra dois `<a>` lado a
 * lado); este componente desenha só os dois botões.
 */
export type Mode = 'basic' | 'expert';

const MODO: { id: Mode; rotulo: string }[] = [
  { id: 'basic', rotulo: PT_BR.shell.modeToggle.basic },
  { id: 'expert', rotulo: PT_BR.shell.modeToggle.advanced },
];

export type ModeToggleProps = Omit<React.ComponentPropsWithRef<'div'>, 'onChange'> & {
  /** Modo activo. */
  mode?: Mode;
  /** Chamado com o modo escolhido. Sem ele o alternador é só apresentação. */
  onModeChange?: (mode: Mode) => void;
};

export function ModeToggle({ className, mode = 'basic', onModeChange, ...props }: ModeToggleProps) {
  return (
    // biome-ignore lint/a11y/useSemanticElements: intentional ARIA group role for mode toggle buttons
    <div
      data-slot="mode-toggle"
      data-mode={mode}
      role="group"
      aria-label={PT_BR.shell.modeToggle.groupAriaLabel}
      className={cn('flex items-center gap-1 lg:gap-2', className)}
      {...props}
    >
      {MODO.map(({ id, rotulo }) => {
        const activo = id === mode;
        return (
          <button
            key={id}
            type="button"
            data-testid={`mode-${id}`}
            aria-pressed={activo}
            onClick={() => onModeChange?.(id)}
            className={cn(
              'inline-flex min-h-8 min-w-6 flex-1 items-center justify-center whitespace-nowrap rounded-t-control px-2 py-1 transition-colors duration-150 lg:flex-none',
              'focus-ring',
              TEXT.labelXs,
              activo
                ? 'border-b-2 border-brand bg-control/60 font-bold text-brand lg:bg-transparent'
                : 'border-b-2 border-transparent text-fg-subtle hover:text-fg',
            )}
          >
            {rotulo}
          </button>
        );
      })}
    </div>
  );
}
