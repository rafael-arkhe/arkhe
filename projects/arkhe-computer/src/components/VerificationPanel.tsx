import { useState } from "react";
import type {
  ArkheChainGate,
  ArkheChainSpec,
  ArkheGateStatus,
  ArkheMilestone,
} from "../../lib/contracts";
import { GATE_LABELS } from "../data/snapshot";

const FILTER_OPTIONS: Array<{ value: "all" | ArkheGateStatus; label: string }> = [
  { value: "all", label: "Todos" },
  { value: "logged", label: "Registrado" },
  { value: "partial", label: "Parcial" },
  { value: "pending", label: "Pendente" },
  { value: "open", label: "Aberto" },
  { value: "scaffold", label: "Scaffold" },
];

export interface VerificationPanelProps {
  chainSpec?: ArkheChainSpec | null;
  gates?: readonly ArkheChainGate[];
  milestones?: readonly ArkheMilestone[];
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
}

export function VerificationPanel({
  chainSpec = null,
  gates,
  milestones = [],
  loading = false,
  error = null,
  onRetry,
}: VerificationPanelProps = {}) {
  const [gateFilter, setGateFilter] = useState<"all" | ArkheGateStatus>("all");

  const resolvedGates = gates ?? chainSpec?.gates ?? [];
  const visibleGates =
    gateFilter === "all"
      ? resolvedGates
      : resolvedGates.filter((gate) => gate.status === gateFilter);

  return (
    <section className="section" aria-labelledby="verification-heading">
      <div className="section-header">
        <h2 id="verification-heading">Estado de Verificação &amp; Gates de Release</h2>
        <p className="section-subtitle">
          Reportagem transparente via <code>GET /api/chain</code> sem maquiagem de gates pendentes.
        </p>
      </div>

      {loading && !chainSpec && resolvedGates.length === 0 ? (
        <div className="api-state-box" role="status" aria-live="polite">
          Consultando gates de release em GET /api/chain…
        </div>
      ) : error && !chainSpec && resolvedGates.length === 0 ? (
        <div className="api-state-box api-state-error" role="alert">
          <div>
            <strong>Falha ao carregar gates de release:</strong> {error}
          </div>
          {onRetry && (
            <button type="button" className="btn" onClick={onRetry}>
              Tentar novamente
            </button>
          )}
        </div>
      ) : (
        <>
          {chainSpec && (
            <div className="card-grid section-block">
              <article className="card">
                <div className="card-title-row">
                  <h3>Checklist AGI Verificável</h3>
                  <span className="badge badge-ok">
                    {chainSpec.agiChecklist.passed}/{chainSpec.agiChecklist.total} (
                    {chainSpec.agiChecklist.percentage})
                  </span>
                </div>
                <p>
                  O-06: <strong>{chainSpec.agiChecklist.o06Status}</strong> · freeze_gate:{" "}
                  <strong>{chainSpec.agiChecklist.freezeGate}</strong>
                </p>
                <div className="meta-row">
                  <span>
                    {chainSpec.repository}@{chainSpec.commit}
                  </span>
                  <span>PR #{chainSpec.latestPr}</span>
                </div>
              </article>

              <article className="card">
                <div className="card-title-row">
                  <h3>Rattle M1-A</h3>
                  <span className="badge badge-warn">
                    {chainSpec.rattleM1A.status} / {chainSpec.rattleM1A.execution}
                  </span>
                </div>
                <p>
                  Gate mantido explicitamente aberto até execução empírica reproduzível, seguindo
                  disciplina epistêmica fail-closed.
                </p>
              </article>

              <article className="card">
                <div className="card-title-row">
                  <h3>AGIEVM, PQC &amp; USF P7</h3>
                  <span className="badge badge-ok">Operacional</span>
                </div>
                <p>
                  Roteamento PQC via <code>{chainSpec.agievm.pqcRouter}</code> +{" "}
                  <code>{chainSpec.agievm.pqcAdapter}</code>, provas Lean 4, Arkhe-OS, Quadratic-AGI
                  e integração RBB.
                </p>
              </article>
            </div>
          )}

          <div className="filter-bar" role="group" aria-label="Filtrar gates por estado">
            {FILTER_OPTIONS.map((option) => (
              <button
                key={option.value}
                type="button"
                className="btn"
                aria-pressed={gateFilter === option.value}
                onClick={() => setGateFilter(option.value)}
              >
                {option.label}
              </button>
            ))}
          </div>

          <p role="status" aria-live="polite" className="section-subtitle status-count">
            Exibindo {visibleGates.length} de {resolvedGates.length} gates de release.
          </p>

          <div className="table-wrap section-block">
            <table>
              <thead>
                <tr>
                  <th scope="col">Gate</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Resumo</th>
                  <th scope="col">Referência</th>
                </tr>
              </thead>
              <tbody>
                {visibleGates.length === 0 ? (
                  <tr role="status">
                    <td colSpan={4}>
                      Nenhum gate corresponde ao filtro selecionado.{" "}
                      <button
                        type="button"
                        className="btn"
                        onClick={() => setGateFilter("all")}
                      >
                        Limpar filtro
                      </button>
                    </td>
                  </tr>
                ) : (
                  visibleGates.map((gate) => (
                    <tr key={gate.id}>
                      <td>
                        <strong>{gate.name}</strong>
                      </td>
                      <td>
                        <span
                          className={`badge ${
                            gate.status === "logged"
                              ? "badge-ok"
                              : gate.status === "pending"
                                ? "badge-warn"
                                : "badge-info"
                          }`}
                        >
                          {GATE_LABELS[gate.status]}
                        </span>
                      </td>
                      <td>{gate.summary}</td>
                      <td>
                        <code>{gate.evidenceRef}</code>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {milestones.length > 0 && (
            <details className="details-box">
              <summary>Marcos recentes verificados ({milestones.length})</summary>
              <ul className="details-list">
                {milestones.map((milestone) => (
                  <li key={milestone.id}>
                    <strong>{milestone.repo}</strong> ({milestone.ref}): {milestone.title}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </section>
  );
}
