import { AlertCircle, AlertTriangle } from 'lucide-react';
import type * as React from 'react';

import { cn } from '../../lib/cn';
import styles from './AlertBanner.module.css';

export type AlertBannerVariant = 'warning' | 'error';

export interface AlertBannerProps extends Omit<React.ComponentPropsWithRef<'div'>, 'title'> {
  /** Variante semântica do banner (`warning` para aviso/parcial, `error` para erro). */
  variant?: AlertBannerVariant;
  /** Título opcional exibido em destaque acima da descrição. */
  title?: React.ReactNode;
  /** Descrição ou mensagem principal do alerta. */
  description?: React.ReactNode;
  /** Ícone opcional para substituir o ícone padrão da variante. */
  icon?: React.ReactNode;
  /** Slot de ação alinhado à direita (por exemplo, botão de gerenciamento). */
  action?: React.ReactNode;
}

/**
 * Banner de alerta reutilizável estilizado exclusivamente com tokens semânticos
 * da Camada 2 (`--status-partial-*`, `--warning`, `--status-error-*`, `--danger`).
 */
export function AlertBanner({
  variant = 'warning',
  title,
  description,
  icon,
  action,
  role,
  className,
  children,
  ...props
}: AlertBannerProps) {
  const resolvedRole = role ?? (variant === 'error' ? 'alert' : 'status');
  const resolvedIcon =
    icon !== undefined ? (
      icon
    ) : variant === 'error' ? (
      <AlertCircle size={18} strokeWidth={1.75} aria-hidden="true" />
    ) : (
      <AlertTriangle size={18} strokeWidth={1.75} aria-hidden="true" />
    );

  return (
    <div
      data-slot="alert-banner"
      data-variant={variant}
      role={resolvedRole}
      className={cn(styles.banner, variant === 'error' ? styles.error : styles.warning, className)}
      {...props}
    >
      <div className={styles.content}>
        {resolvedIcon && <span className={styles.icon}>{resolvedIcon}</span>}
        <div className={styles.body}>
          {title && <strong className={styles.title}>{title}</strong>}
          {description && <p className={styles.description}>{description}</p>}
          {children}
        </div>
      </div>
      {action && <div className={styles.action}>{action}</div>}
    </div>
  );
}
