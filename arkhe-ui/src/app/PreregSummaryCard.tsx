import { DigestField } from '@arkhe/ui';
import { useId } from 'react';

/**
 * Contrato de propriedades do cartão de pré-registro e critérios de refutação
 * exibido no resumo do cabeçalho do `DesktopApp`.
 */
export interface PreregSummaryCardProps {
  /** Digest SHA-256 do manifesto pré-registrado; ausente ou vazio aciona modo fail-closed. */
  readonly preregDigest?: string | null;
  /** Versão do protocolo pré-registrado (ex.: `"acal-v1.0"`). */
  readonly protocolVersion?: string | null;
  /** Lista legível em pt-BR das condições objetivas de refutação da hipótese. */
  readonly refutationCriteria: readonly string[];
  /** Identidade ou autoridade responsável pela assinatura do pré-registro. */
  readonly signedBy?: string | null;
}

const MISSING_PREREG_BADGE_TEXT = 'PRÉ-REGISTRO AUSENTE (EXPLORATÓRIO)';

/**
 * Cartão estruturado de pré-registro e critérios objetivos de refutação.
 *
 * Opera em modo fail-closed: quando `preregDigest` está ausente ou vazio,
 * sinaliza explicitamente `PRÉ-REGISTRO AUSENTE (EXPLORATÓRIO)` sem fabricar
 * metadados confirmatórios.
 */
export function PreregSummaryCard({
  preregDigest,
  protocolVersion,
  refutationCriteria,
  signedBy,
}: PreregSummaryCardProps) {
  const headingId = useId();
  const criteriaHeadingId = useId();

  const normalizedDigest = preregDigest?.trim() ? preregDigest.trim() : null;
  const normalizedProtocolVersion = protocolVersion?.trim() ? protocolVersion.trim() : null;
  const normalizedSignedBy = signedBy?.trim() ? signedBy.trim() : null;
  const normalizedCriteria = refutationCriteria
    .map((criterion) => criterion.trim())
    .filter((criterion) => criterion.length > 0);

  const seenCriteria = new Map<string, number>();
  const criteriaEntries = normalizedCriteria.map((criterion) => {
    const occurrence = (seenCriteria.get(criterion) ?? 0) + 1;
    seenCriteria.set(criterion, occurrence);
    return { key: `${criterion}#${occurrence}`, text: criterion };
  });

  const isPreregMissing = normalizedDigest === null;
  const hasRefutationCriteria = criteriaEntries.length > 0;

  if (isPreregMissing) {
    return (
      <section
        className="ovb-card desktop-prereg-card desktop-prereg-card--missing"
        aria-labelledby={headingId}
        data-testid="prereg-summary-card"
        data-prereg-state="missing"
      >
        <div className="desktop-prereg-card__header">
          <h2 id={headingId} className="ovb-card__eyebrow">
            Pré-registro e critérios de refutação
          </h2>
          <span
            className="ovb-pill ovb-pill--error"
            role="status"
            data-testid="prereg-status-badge"
          >
            {MISSING_PREREG_BADGE_TEXT}
          </span>
        </div>
        <p className="desktop-prereg-card__notice" data-testid="prereg-missing-notice">
          Nenhum manifesto pré-registrado vinculado a esta execução. Os resultados são estritamente
          exploratórios e não constituem evidência confirmatória.
        </p>
      </section>
    );
  }

  return (
    <section
      className="ovb-card desktop-prereg-card"
      aria-labelledby={headingId}
      data-testid="prereg-summary-card"
      data-prereg-state={hasRefutationCriteria ? 'registered' : 'incomplete'}
    >
      <div className="desktop-prereg-card__header">
        <h2 id={headingId} className="ovb-card__eyebrow">
          Pré-registro e critérios de refutação
        </h2>
        <span
          className={`ovb-pill ${hasRefutationCriteria ? 'ovb-pill--verified' : 'ovb-pill--warning'}`}
          data-testid="prereg-status-badge"
        >
          {hasRefutationCriteria
            ? 'PRÉ-REGISTRO VINCULADO'
            : 'CRITÉRIOS DE REFUTAÇÃO AUSENTES (EXPLORATÓRIO)'}
        </span>
      </div>

      <dl className="ovb-meta-list desktop-prereg-card__meta">
        <div className="ovb-meta-list__row ovb-meta-list__row--stacked">
          <dt className="ovb-meta-list__label">Digest SHA-256 do pré-registro</dt>
          <dd>
            <DigestField
              value={normalizedDigest}
              label="Digest SHA-256 do pré-registro"
              layout="stacked"
              prefix="sha256"
              defaultRevealed
              valueTestId="prereg-digest-value"
              revealButtonTestId="prereg-digest-reveal-btn"
              copyButtonTestId="prereg-digest-copy-btn"
            />
          </dd>
        </div>

        <div className="ovb-meta-list__row">
          <dt className="ovb-meta-list__label">Versão do protocolo</dt>
          <dd className="ovb-mono-code" data-testid="prereg-protocol-version">
            {normalizedProtocolVersion ?? '—'}
          </dd>
        </div>

        <div className="ovb-meta-list__row">
          <dt className="ovb-meta-list__label">Assinado por</dt>
          <dd className="ovb-mono-code" data-testid="prereg-signed-by">
            {normalizedSignedBy ?? '—'}
          </dd>
        </div>
      </dl>

      <div className="desktop-prereg-card__criteria">
        <p id={criteriaHeadingId} className="ovb-meta-list__label">
          Critérios de refutação
        </p>
        {hasRefutationCriteria ? (
          <ul
            className="desktop-prereg-card__criteria-list"
            aria-labelledby={criteriaHeadingId}
            data-testid="prereg-refutation-criteria"
          >
            {criteriaEntries.map((entry) => (
              <li key={entry.key} className="desktop-prereg-card__criterion">
                {entry.text}
              </li>
            ))}
          </ul>
        ) : (
          <p className="desktop-prereg-card__notice" data-testid="prereg-empty-criteria-notice">
            Nenhum critério objetivo de refutação declarado (execução não confirmatória).
          </p>
        )}
      </div>
    </section>
  );
}
