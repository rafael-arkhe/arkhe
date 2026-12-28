import { CONNECTED_REPOSITORIES } from "../data/snapshot";

export function EcosystemPanel() {
  return (
    <section className="section" aria-labelledby="ecosystem-heading">
      <div className="section-header">
        <h2 id="ecosystem-heading">5 Repositórios Conectados aos Loops</h2>
        <p className="section-subtitle">
          Estado canônico consolidado em 2026-12-28 sem artefatos legados.
        </p>
      </div>

      <div className="card-grid">
        {CONNECTED_REPOSITORIES.map((repo) => (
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
    </section>
  );
}
