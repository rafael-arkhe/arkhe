import type * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';

import { cn } from '../../lib/cn';

export const textareaVariants = cva(
  [
    'w-full rounded-control border bg-control text-fg',
    'placeholder:text-fg-subtle',
    'resize-y transition-colors duration-[var(--motion-duration-instant)] ease-[var(--motion-ease-standard)]',
    'hover:border-border-control-strong',
    'focus-ring',
    // Estado inválido: a cor reforça, mas `aria-invalid` é que o comunica.
    'aria-invalid:border-danger aria-invalid:outline-danger',
    'disabled:cursor-not-allowed disabled:opacity-50',
  ],
  {
    variants: {
      variant: {
        default: 'border-border-control',
        strong: 'border-border-control-strong',
      },
      // A padding vive SÓ aqui (não também na base): caso contrário o
      // tailwind-merge teria de escolher e a intenção ficava ambígua.
      size: {
        sm: 'min-h-20 px-2 py-1.5 text-sm',
        md: 'min-h-24 px-3 py-2 text-sm',
        lg: 'min-h-32 px-4 py-2.5 text-base',
      },
      monospace: {
        false: '',
        true: 'font-mono',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'md',
      monospace: false,
    },
  },
);

export type TextareaProps = React.ComponentPropsWithRef<'textarea'> &
  VariantProps<typeof textareaVariants>;

/**
 * `Textarea` é o controle multilinha nu, com paridade de variantes, foco e
 * acessibilidade com `Input`. O rótulo acessível tem de vir do consumidor:
 * um `<label htmlFor>` visível ou `aria-label`.
 */
export function Textarea({
  className,
  variant,
  size,
  monospace,
  rows = 4,
  ...props
}: TextareaProps) {
  return (
    <textarea
      data-slot="textarea"
      data-variant={variant ?? 'default'}
      data-size={size ?? 'md'}
      rows={rows}
      className={cn(textareaVariants({ variant, size, monospace }), className)}
      {...props}
    />
  );
}
