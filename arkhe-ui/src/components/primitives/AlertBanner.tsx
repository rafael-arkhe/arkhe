import { cva, type VariantProps } from 'class-variance-authority';
import { AlertCircle, AlertTriangle } from 'lucide-react';
import type * as React from 'react';

import { cn } from '../../lib/cn';
import styles from './AlertBanner.module.css';

export type AlertBannerVariant = 'warning' | 'error';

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
  /** Variante semântica do banner (`warning` para aviso/parcial, `error` para erro). */
  variant?: AlertBannerVariant;
  /** Título opcional exibido em destaque acima da descrição. */
  title?: React.ReactNode;
  /** Descrição ou mensagem principal do alerta. */
  description?: React.ReactNode;
  /** Ícone opcional para substituir o ícone padrão da variante (use `aria-hidden="true"`). */
  icon?: React.ReactNode;
  /** Slot de ação alinhado à direita (por exemplo, botão de gerenciamento). */
  action?: React.ReactNode;
}

/**
 * Banner de alerta reutilizável estilizado exclusivamente com tokens semânticos
 * da Camada 2 (`--status-partial-*`, `--warning`, `--status-error-*`, `--danger`).
 */
export function AlertBanner({
  variant,
  tone,
  title,
  description,
  icon,
  action,
  role,
  className,
  children,
  ...props
}: AlertBannerProps) {
  const useScopedModule = variant !== undefined && tone === undefined;
  const resolvedTone = tone ?? variant ?? 'warning';
  const resolvedRole = role ?? (resolvedTone === 'error' ? 'alert' : 'status');
  const resolvedIcon =
    icon !== undefined ? (
      icon
    ) : useScopedModule ? (
      variant === 'error' ? (
        <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
      ) : (
        <AlertTriangle size={18} strokeWidth={1.75} aria-hidden="true" />
      )
    ) : null;

  return (
    <div
      data-slot="alert-banner"
      data-tone={resolvedTone}
      data-variant={variant ?? resolvedTone}
      role={resolvedRole}
      className={cn(
        useScopedModule
          ? [styles.banner, variant === 'error' ? styles.error : styles.warning]
          : alertBannerVariants({ tone: resolvedTone }),
        className,
      )}
      {...props}
    >
      <div className={useScopedModule ? styles.content : 'flex min-w-0 flex-1 items-start gap-2.5'}>
        {resolvedIcon && (
          <span className={useScopedModule ? styles.icon : 'mt-0.5 shrink-0'}>{resolvedIcon}</span>
        )}
        <div className={useScopedModule ? styles.body : 'flex min-w-0 flex-col gap-1'}>
          {title && (
            <strong className={useScopedModule ? styles.title : 'font-semibold'}>{title}</strong>
          )}
          {description && (
            <p className={useScopedModule ? styles.description : 'm-0'}>{description}</p>
          )}
          {children}
        </div>
      </div>
      {action && <div className={useScopedModule ? styles.action : 'shrink-0'}>{action}</div>}
    </div>
  );
}
