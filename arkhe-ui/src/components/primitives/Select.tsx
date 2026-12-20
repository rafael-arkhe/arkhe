import { cva, type VariantProps } from 'class-variance-authority';
import type * as React from 'react';

import { cn } from '../../lib/cn';

export const selectVariants = cva(
  [
    'rounded-control border bg-control text-fg font-medium',
    'transition-colors duration-[var(--motion-duration-instant)] ease-[var(--motion-ease-standard)]',
    'hover:border-border-control-strong',
    'focus-ring',
    'aria-invalid:border-danger aria-invalid:outline-danger',
    'disabled:cursor-not-allowed disabled:opacity-50',
  ],
  {
    variants: {
      variant: {
        default: 'border-border-control',
        strong: 'border-border-control-strong',
      },
      size: {
        sm: 'h-8 px-2.5 text-sm',
        md: 'h-9 px-3 text-sm',
        lg: 'h-11 px-4 text-base',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'md',
    },
  },
);

export type SelectProps = Omit<React.ComponentPropsWithRef<'select'>, 'size'> &
  VariantProps<typeof selectVariants>;

/**
 * Native `<select>` primitive styled with Arkhe semantic tokens and opaque
 * `--border-control` boundaries (WCAG 2.2 SC 1.4.3 and SC 1.4.11).
 */
export function Select({ className, variant, size, ...props }: SelectProps) {
  return (
    <select
      data-slot="select"
      data-variant={variant ?? 'default'}
      data-size={size ?? 'md'}
      className={cn(selectVariants({ variant, size }), className)}
      {...props}
    />
  );
}
