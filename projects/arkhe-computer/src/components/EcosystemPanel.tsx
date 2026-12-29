import type { ArkheRepository } from "../../lib/contracts";

export type BackendHydrationState = "loading" | "live" | "degraded" | "unavailable";

export interface EcosystemPanelProps {
  repositories?: ArkheRepository[] | null;
  checkedAt?: string | null;
  sourceState?: BackendHydrationState;
  errorMessage?: string | null;
  onRetry?: () => void;
}

export function EcosystemPanel({
  repositories = null,
  checkedAt = null,
  sourceState = "unavailable",
  errorMessage = null,
  onRetry,
}: EcosystemPanelProps = {}) {
  const hasLiveRepos = Array.isArray(repositories) && repositories.length > 0;
  const isDegradedOrUnavailable = sourceState === "degraded" || sourceState === "unavailable";

  return (
    <section className="section ecosystem-section" aria-labelledby="ecosystem-heading">
      <div className="section-header">
        <h2 id="ecosystem-heading">Repositórios Conectados aos Loops</h2>
        <p className="section-subtitle">
          {sourceState === "live" && checkedAt
            ? `Hidratado do backend em ${checkedAt}.`
            : sourceState === "loading"
              ? "Consultando estado autoritativo no backend..."
              : "Estado de backend indisponível ou degradado (I-07 fail-closed)."}
        </p>
      </div>

      {sourceState === "loading" && (
        <div className="usf-degraded-alert" role="status" aria-live="polite">
          <div className="usf-degraded-alert-body">
            <strong>Consultando backend:</strong> Carregando repositórios conectados a partir de{" "}
            <code>GET /api/overview</code> ou <code>GET /api/architecture</code>.
          </div>
          {onRetry && (
            <button type="button" className="btn" disabled>
              Consultando...
            </button>
          )}
        </div>
      )}

      {isDegradedOrUnavailable && (
        <div className="usf-degraded-alert" role="alert">
          <div className="usf-degraded-alert-body">
            <strong>
              {sourceState === "degraded" ? "Backend DEGRADED:" : "Backend UNAVAILABLE:"}
            </strong>{" "}
            {errorMessage ??
              "Não foi possível hidratar a lista de repositórios a partir do backend. Dados estáticos do bundle não são exibidos como estado vivo."}
          </div>
          {onRetry && (
            <button type="button" className="btn" onClick={onRetry}>
              Tentar novamente
            </button>
          )}
        </div>
      )}

      {!hasLiveRepos ? (
        <div className="card" role="status" aria-live="polite">
          <div className="card-title-row">
            <h3>
              {sourceState === "loading"
                ? "Consultando repositórios conectados..."
                : "Nenhum dado vivo de repositório disponível"}
            </h3>
            <span
              className={`badge ${sourceState === "loading" ? "badge-info" : "badge-error"}`}
            >
              {sourceState === "loading"
                ? "UNKNOWN"
                : sourceState === "degraded"
                  ? "DEGRADED"
                  : "UNAVAILABLE"}
            </span>
          </div>
          <p>
            A listagem autoritativa dos repositórios requer resposta JSON válida de{" "}
            <code>GET /api/overview</code> ou <code>GET /api/architecture</code>.
          </p>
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
