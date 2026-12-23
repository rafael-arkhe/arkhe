'use client';

import { CheckCircle2, CircleHelp, Copy, FileSearch, XCircle } from 'lucide-react';
import { type ReactNode, useCallback, useEffect, useRef, useState } from 'react';

export type VerdictKind = 'PASS' | 'FAIL' | 'INCONCLUSIVE';

export function VerdictBadge({
  verdict,
  children,
}: {
  verdict: VerdictKind;
  children?: ReactNode;
}) {
  const Icon = verdict === 'PASS' ? CheckCircle2 : verdict === 'FAIL' ? XCircle : CircleHelp;
  return (
    <span className={`badge ${verdict.toLowerCase()}`}>
      <Icon size={13} aria-hidden="true" />
      {verdict}
      {children ? <> · {children}</> : null}
    </span>
  );
}

/** Estado visual e acessível da ação de cópia do componente `Digest`. */
export type DigestCopyStatus = 'idle' | 'copied' | 'error';

/** Duração padrão (ms) do feedback visual de cópia/erro em `Digest`. */
export const DEFAULT_DIGEST_FEEDBACK_MS = 2000;

export interface DigestProps {
  /** Valor completo do digest criptográfico a ser copiado. */
  value: string;
  /** Duração (em ms) antes de retornar o feedback visual ao estado `idle`. */
  feedbackDurationMs?: number;
  /** Callback opcional acionado quando a cópia para a área de transferência falha. */
  onCopyError?: (error: unknown) => void;
}

export function Digest({
  value,
  feedbackDurationMs = DEFAULT_DIGEST_FEEDBACK_MS,
  onCopyError,
}: DigestProps) {
  const [status, setStatus] = useState<DigestCopyStatus>('idle');
  const resetTimerRef = useRef<ReturnType<typeof globalThis.setTimeout> | null>(null);
  const isMountedRef = useRef(true);

  const clearResetTimer = useCallback(() => {
    if (resetTimerRef.current !== null) {
      globalThis.clearTimeout(resetTimerRef.current);
      resetTimerRef.current = null;
    }
  }, []);

  const scheduleReset = useCallback(() => {
    clearResetTimer();
    const delay =
      Number.isFinite(feedbackDurationMs) && feedbackDurationMs >= 0
        ? feedbackDurationMs
        : DEFAULT_DIGEST_FEEDBACK_MS;
    resetTimerRef.current = globalThis.setTimeout(() => {
      resetTimerRef.current = null;
      if (isMountedRef.current) {
        setStatus('idle');
      }
    }, delay);
  }, [clearResetTimer, feedbackDurationMs]);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      clearResetTimer();
    };
  }, [clearResetTimer]);

  const handleCopy = useCallback(async () => {
    if (typeof navigator === 'undefined' || typeof navigator.clipboard?.writeText !== 'function') {
      const unavailableError = new Error('Área de transferência indisponível neste navegador.');
      setStatus('error');
      scheduleReset();
      onCopyError?.(unavailableError);
      return;
    }

    try {
      await navigator.clipboard.writeText(value);
      if (!isMountedRef.current) return;
      setStatus('copied');
      scheduleReset();
    } catch (error: unknown) {
      if (!isMountedRef.current) return;
      setStatus('error');
      scheduleReset();
      onCopyError?.(error);
    }
  }, [onCopyError, scheduleReset, value]);

  const copied = status === 'copied';
  const failed = status === 'error';

  return (
    <button
      className="digest"
      type="button"
      title={value}
      data-copy-status={status}
      aria-label={
        copied
          ? 'Digest copiado'
          : failed
            ? 'Falha ao copiar. Tente novamente.'
            : `Copiar digest ${value}`
      }
      onBlur={() => {
        clearResetTimer();
        setStatus('idle');
      }}
      onClick={() => {
        void handleCopy();
      }}
    >
      <span aria-live="polite">
        {copied ? 'Copiado' : failed ? 'Falha ao copiar' : `${value.slice(0, 10)}…`}
      </span>
      {copied ? (
        <CheckCircle2 size={13} aria-hidden="true" />
      ) : failed ? (
        <XCircle size={13} aria-hidden="true" />
      ) : (
        <Copy size={13} aria-hidden="true" />
      )}
    </button>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <FileSearch size={30} aria-hidden="true" />
      <h3>{title}</h3>
      {children}
    </div>
  );
}

export function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return (
    <p className={`notice ${error ? 'error' : ''}`} role={error ? 'alert' : 'status'}>
      {children}
    </p>
  );
}

const DEFAULT_PAGE_DESCRIPTIONS: Record<string, string> = {
  'Documentos & minutas':
    'Encontre a versão certa, acompanhe as revisões e consulte as evidências de cada documento.',
  'Jurídico & Compliance':
    'Um repositório para políticas, compromissos e decisões com responsabilidades claras.',
  'Uma nova minuta':
    'Comece pelo conteúdo. Revisão, assinaturas e publicação acontecem nas próximas etapas.',
  'Trilha de auditoria':
    'Acompanhe quem fez o quê e confira a integridade dos registros da aplicação.',
  'Um apoio para pensar melhor':
    'Um espaço para explorar ideias com o modelo instalado no seu computador.',
  'Propor, decidir, segurar':
    'A proposta fica no centro. As camadas à direita dizem o que ainda está fechado.',
  'Confie no que você pode conferir':
    'Verifique um pacote exportado com critérios explícitos e processamento local.',
  'Evidência de publicação':
    'Consulte o documento, as assinaturas registradas e o recibo de ancoragem disponível.',
  'Verifique o compromisso, não a promessa':
    'Valide inclusão MMR e ancoragem Memo localmente no navegador com motivos explícitos.',
  'Verifique a assinatura do recibo':
    'Inspeção criptográfica local de recibos sintéticos, sem envio de dados ao servidor.',
};

export function PageTitle({
  eyebrow,
  title,
  description,
  children,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  children?: ReactNode;
}) {
  const resolvedDescription = description ?? DEFAULT_PAGE_DESCRIPTIONS[title];
  return (
    <div className="page-title">
      <div>
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        {resolvedDescription ? <p className="page-description">{resolvedDescription}</p> : null}
      </div>
      {children ? <div className="page-actions">{children}</div> : null}
    </div>
  );
}

export function PublicMain({
  children,
  className = 'main-content',
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <main id="conteudo" tabIndex={-1} className={className}>
      {children}
    </main>
  );
}

export function LoadingCards() {
  return (
    <div
      className="skeleton-grid"
      data-loading-mode="structured"
      role="status"
      aria-label="Carregando documentos"
      aria-busy="true"
    >
      <div className="skeleton-card" aria-hidden="true">
        <span className="arkhe-skeleton-line arkhe-skeleton-line--title" />
        <span className="arkhe-skeleton-line" />
        <span className="arkhe-skeleton-line arkhe-skeleton-line--short" />
      </div>
      <div className="skeleton-card" aria-hidden="true">
        <span className="arkhe-skeleton-line arkhe-skeleton-line--title" />
        <span className="arkhe-skeleton-line" />
        <span className="arkhe-skeleton-line arkhe-skeleton-line--short" />
      </div>
    </div>
  );
}
