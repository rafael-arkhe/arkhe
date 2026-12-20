import { cva, type VariantProps } from 'class-variance-authority';
import * as React from 'react';

import { cn } from '../../lib/cn';

export const cardVariants = cva('rounded-panel border', {
  variants: {
    variant: {
      panel: 'border-border-default bg-panel text-fg',
      surface: 'border-border-default bg-surface text-fg',
      interactive: [
        'border-border-control bg-panel text-fg',
        'arkhe-tactile hover:border-border-control-strong hover:bg-control',
        // Cartão clicável tem de mostrar foco — senão é inalcançável por teclado.
        'focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus-ring',
      ],
    },
    padding: {
      none: 'p-0',
      sm: 'p-3',
      md: 'p-4',
      lg: 'p-6',
    },
    stale: {
      true: 'border-dashed border-border-stale bg-surface-stale',
      false: '',
    },
  },
  defaultVariants: {
    variant: 'panel',
    padding: 'md',
    stale: false,
  },
});

export type CardProps = React.ComponentPropsWithRef<'div'> & VariantProps<typeof cardVariants>;

export function Card({ className, variant, padding, stale = false, ...props }: CardProps) {
  return (
    <div
      data-slot="card"
      data-variant={variant ?? 'panel'}
      data-motion-policy={variant === 'interactive' ? 'calibrated' : undefined}
      data-stale={stale ? 'true' : undefined}
      className={cn(cardVariants({ variant, padding, stale }), className)}
      {...props}
    />
  );
}

export function CardHeader({ className, ...props }: React.ComponentPropsWithRef<'div'>) {
  return <div data-slot="card-header" className={cn('mb-3 space-y-1', className)} {...props} />;
}

export type HeadingLevel = 1 | 2 | 3 | 4 | 5 | 6;

export type HeadingTag = 'h1' | 'h2' | 'h3' | 'h4' | 'h5' | 'h6';

const HEADING_TAGS: Record<HeadingLevel, HeadingTag> = {
  1: 'h1',
  2: 'h2',
  3: 'h3',
  4: 'h4',
  5: 'h5',
  6: 'h6',
};

export const HeadingLevelContext = React.createContext<HeadingLevel | null>(null);

export interface HeadingLevelProviderProps {
  children: React.ReactNode;
  /**
   * Nível de cabeçalho explícito para cartões descendentes (`1`–`6`).
   * Quando omitido, incrementa o nível pai (limitado a `6`) ou usa `2` na raiz.
   */
  level?: HeadingLevel;
}

export function HeadingLevelProvider({ children, level }: HeadingLevelProviderProps) {
  const parentLevel = React.useContext(HeadingLevelContext);
  const resolvedLevel: HeadingLevel =
    level ?? (parentLevel === null ? 2 : (Math.min(6, parentLevel + 1) as HeadingLevel));

  return (
    <HeadingLevelContext.Provider value={resolvedLevel}>{children}</HeadingLevelContext.Provider>
  );
}

/**
 * Retorna o nível de cabeçalho ativo do `HeadingLevelProvider` mais próximo, ou
 * `null` quando usado fora de um provedor (fallback seguro para testes isolados).
 */
export function useHeadingLevel(): HeadingLevel | null {
  return React.useContext(HeadingLevelContext);
}

export type CardTitleProps = React.ComponentPropsWithRef<'h3'> & {
  as?: HeadingTag;
};

export function CardTitle({ as, className, ...props }: CardTitleProps) {
  const contextLevel = useHeadingLevel();
  const Tag: HeadingTag = as ?? (contextLevel ? HEADING_TAGS[contextLevel] : 'h3');
  return (
    <Tag
      data-slot="card-title"
      className={cn('text-base leading-tight font-semibold text-fg', className)}
      {...props}
    />
  );
}

export function CardDescription({ className, ...props }: React.ComponentPropsWithRef<'p'>) {
  return (
    <p data-slot="card-description" className={cn('text-sm text-fg-muted', className)} {...props} />
  );
}

export function CardContent({ className, ...props }: React.ComponentPropsWithRef<'div'>) {
  return <div data-slot="card-content" className={cn('text-sm text-fg', className)} {...props} />;
}

export function CardFooter({ className, ...props }: React.ComponentPropsWithRef<'div'>) {
  return (
    <div
      data-slot="card-footer"
      className={cn('mt-4 flex flex-wrap items-center gap-2', className)}
      {...props}
    />
  );
}
