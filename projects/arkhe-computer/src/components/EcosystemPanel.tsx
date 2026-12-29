import type { ArkheRepository } from "../../lib/contracts";

export interface EcosystemPanelProps {
  repositories: readonly ArkheRepository[];
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  title?: string;
  subtitle?: string;
  checkedAt?: string | null;
}

export function EcosystemPanel({
  repositories,
  loading = false,
  error = null,
  onRetry,
  title = "5 Repositórios Conectados aos Loops",
  subtitle = "Estado canônico servido por GET /api/overview e GET /api/architecture sem artefatos legados.",
  checkedAt = null,
}: EcosystemPanelProps) {
  return (
    <section className="section" aria-labelledby="ecosystem-heading">
      <div className="section-header">
        <h2 id="ecosystem-heading">{title}</h2>
        <p className="section-subtitle">
          {subtitle}
          {checkedAt ? ` · Atualizado em ${checkedAt}` : ""}
        </p>
      </div>

      {loading && repositories.length === 0 ? (
        <div className="api-state-box" role="status" aria-live="polite">
          Carregando repositórios conectados da API serverless…
        </div>
      ) : error && repositories.length === 0 ? (
        <div className="api-state-box api-state-error" role="alert">
          <div>
            <strong>Falha ao carregar repositórios:</strong> {error}
          </div>
          {onRetry && (
            <button type="button" className="btn" onClick={onRetry}>
              Tentar novamente
            </button>
          )}
        </div>
      ) : repositories.length === 0 ? (
        <div className="api-state-box" role="status">
          Nenhum repositório disponível para o filtro atual.
        </div>
      ) : (
        <div className="card-grid">
          {repositories.map((repo) => (
            <article key={repo.id} className="card">
              <div className="card-title-row">
                <h3>
                  <a href={repo.url} target="_blank" rel="noreferrer">
                    {repo.slug}
                  </a>
                </h3>
                <span className="badge badge-info">PR #{repo.latestPr}</span>
              </div>

              <div className="meta-row">
                <span>branch: {repo.branch}</span>
                <span>commit: {repo.commit}</span>
              </div>

              <p>{repo.role}</p>

              <details className="details-box">
                <summary>Ver entregas e papel arquitetural</summary>
                <ul className="details-list">
                  {repo.highlights.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </details>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
