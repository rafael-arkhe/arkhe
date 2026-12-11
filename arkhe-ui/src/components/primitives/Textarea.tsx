import type * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';

import { cn } from '../../lib/cn';

export const textareaVariants = cva(
  [
    'w-full rounded-control border bg-control text-fg',
    'placeholder:text-fg-subtle',
    'resize-y transition-colors',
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
        sm: 'px-2 py-1.5 text-sm',
        md: 'px-3 py-2 text-sm',
        lg: 'px-4 py-3 text-base',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'md',
    },
  },
);

export type TextareaProps = React.ComponentPropsWithRef<'textarea'> &
  VariantProps<typeof textareaVariants>;

/**
 * `Textarea` é o controlo multilinha nu. O rótulo acessível tem de vir do
 * consumidor: ou um `<label htmlFor>` visível, ou `aria-label`. O componente
 * não inventa um nome acessível — inventá-lo produziria um nome enganador.
 */
export function Textarea({ className, variant, size, rows = 4, ...props }: TextareaProps) {
  return (
    <textarea
      data-slot="textarea"
      data-variant={variant ?? 'default'}
      data-size={size ?? 'md'}
      rows={rows}
      className={cn(textareaVariants({ variant, size }), className)}
      {...props}
    />
  );
}
