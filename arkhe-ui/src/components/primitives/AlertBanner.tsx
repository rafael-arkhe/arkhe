import { cva, type VariantProps } from 'class-variance-authority';
import type * as React from 'react';

import { cn } from '../../lib/cn';

export const alertBannerVariants = cva(
  ['flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm'],
  {
    variants: {
      /**
       * Uses opaque semantic status background/foreground pairs verified to
       * satisfy WCAG 2.2 SC 1.4.3 (>= 4.5:1) and SC 1.4.11 (>= 3.0:1) in both
       * dark and light themes.
       */
      tone: {
        warning: 'border-status-partial-fg bg-status-partial-bg text-status-partial-fg',
        error: 'border-status-error-fg bg-status-error-bg text-status-error-fg',
        info: 'border-border-control bg-status-pending-bg text-status-pending-fg',
        success: 'border-status-verified-fg bg-status-verified-bg text-status-verified-fg',
      },
    },
    defaultVariants: {
      tone: 'warning',
    },
  },
);

export interface AlertBannerProps
  extends Omit<React.ComponentPropsWithRef<'div'>, 'title'>,
    VariantProps<typeof alertBannerVariants> {
  /** Optional leading decorative icon (pass `aria-hidden="true"` on the icon). */
  icon?: React.ReactNode;
  /** Optional bold heading rendered above the banner message. */
  title?: React.ReactNode;
  /** Optional trailing action button or control. */
  action?: React.ReactNode;
}

/**
 * Shared accessible alert/status banner backed by opaque semantic status tokens.
 */
export function AlertBanner({
  className,
  tone,
  icon,
  title,
  action,
  role = 'status',
  children,
  ...props
}: AlertBannerProps) {
  return (
    <div
      data-slot="alert-banner"
      data-tone={tone ?? 'warning'}
      role={role}
      className={cn(alertBannerVariants({ tone }), className)}
      {...props}
    >
      <div className="flex min-w-0 flex-1 items-start gap-2.5">
        {icon && <span className="mt-0.5 shrink-0">{icon}</span>}
        <div className="flex min-w-0 flex-col gap-1">
          {title && <strong className="font-semibold">{title}</strong>}
          {children}
        </div>
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}
