import { cva, type VariantProps } from 'class-variance-authority';
import type * as React from 'react';

import { cn } from '../../lib/cn';

export const segmentedControlVariants = cva([
  'm-0 inline-flex items-center gap-0.5 rounded-lg border border-border-control bg-surface p-0.5',
]);

export const segmentedControlItemVariants = cva(
  [
    'inline-flex cursor-pointer items-center justify-center rounded-control border border-transparent',
    'px-2.5 py-1 font-mono text-xs font-medium whitespace-nowrap text-fg-muted',
    'arkhe-tactile arkhe-tabular select-none',
    'focus-ring',
    'hover:text-fg',
    'disabled:pointer-events-none disabled:opacity-50',
    'aria-pressed:border-border-control aria-pressed:bg-control aria-pressed:text-fg aria-pressed:shadow-surface',
  ],
  {
    variants: {
      size: {
        sm: 'h-7 px-2.5 text-xs',
        md: 'h-8 px-3 text-sm',
      },
    },
    defaultVariants: {
      size: 'sm',
    },
  },
);

export type SegmentedControlProps = React.ComponentPropsWithRef<'fieldset'> &
  VariantProps<typeof segmentedControlVariants>;

/**
 * Accessible segmented filter group (`<fieldset>`) with `--border-control`
 * boundaries and semantic surface/control tokens (WCAG 2.2 SC 1.4.3 / 1.4.11).
 */
export function SegmentedControl({ className, ...props }: SegmentedControlProps) {
  return (
    <fieldset
      data-slot="segmented-control"
      className={cn(segmentedControlVariants(), className)}
      {...props}
    />
  );
}

export interface SegmentedControlItemProps
  extends React.ComponentPropsWithRef<'button'>,
    VariantProps<typeof segmentedControlItemVariants> {
  /** Whether this segment is currently active (`aria-pressed`). */
  pressed?: boolean;
}

export function SegmentedControlItem({
  className,
  size,
  pressed,
  type = 'button',
  'aria-pressed': ariaPressed,
  ...props
}: SegmentedControlItemProps) {
  const isPressed = ariaPressed ?? pressed ?? false;
  const active = isPressed === true || isPressed === 'true';

  return (
    <button
      data-slot="segmented-control-item"
      data-state={active ? 'active' : 'inactive'}
      data-size={size ?? 'sm'}
      data-motion-policy="calibrated"
      type={type}
      aria-pressed={isPressed}
      className={cn(segmentedControlItemVariants({ size }), className)}
      {...props}
    />
  );
}
