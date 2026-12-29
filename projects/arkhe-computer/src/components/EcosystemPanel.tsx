import { useEffect, useState } from "react";
import type { ArkheOverviewResponse, ArkheRepository } from "../../lib/contracts";
import { CONNECTED_REPOSITORIES, SNAPSHOT_UPDATED_AT } from "../data/snapshot";

export function EcosystemPanel() {
  const [repositories, setRepositories] = useState<ArkheRepository[]>(CONNECTED_REPOSITORIES);
  const [sourceLabel, setSourceLabel] = useState<string>(
    `Snapshot canônico ${SNAPSHOT_UPDATED_AT} (fallback local).`,
  );

  useEffect(() => {
    let active = true;
    const controller = new AbortController();

    async function hydrateOverview() {
      try {
        const response = await fetch("/api/overview", {
          method: "GET",
          signal: controller.signal,
        });
        const contentType = response.headers.get("content-type") || "";
        if (!response.ok || !contentType.includes("application/json")) {
          return;
        }
        const json = (await response.json()) as ArkheOverviewResponse;
        if (
          active &&
          json?.schema === "arkhe.overview.v2" &&
          Array.isArray(json.ecosystem?.repositories) &&
          json.ecosystem.repositories.length > 0
        ) {
          setRepositories(json.ecosystem.repositories);
          setSourceLabel(`Metadados ao vivo de GET /api/overview (${json.checkedAt}).`);
        }
      } catch {
        // Fallback determinístico mantido sem falhas silenciosas no console
      }
    }

    void hydrateOverview();
    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  return (
    <section className="section" aria-labelledby="ecosystem-heading">
      <div className="section-header">
        <h2 id="ecosystem-heading">5 Repositórios Conectados aos Loops</h2>
        <p className="section-subtitle">{sourceLabel}</p>
      </div>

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
    </section>
  );
}
