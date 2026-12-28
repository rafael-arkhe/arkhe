import { useState } from "react";
import type { ArkheChainGate, ArkheGateStatus } from "../../lib/contracts";
import { CHAIN_SPEC, GATE_LABELS, RECENT_MILESTONES } from "../data/snapshot";

const FILTER_OPTIONS: Array<{ value: "all" | ArkheGateStatus; label: string }> = [
  { value: "all", label: "Todos" },
  { value: "logged", label: "Registrado" },
  { value: "partial", label: "Parcial" },
  { value: "pending", label: "Pendente" },
  { value: "open", label: "Aberto" },
  { value: "scaffold", label: "Scaffold" },
];

export function VerificationPanel({ gates = CHAIN_SPEC.gates }: { gates?: ArkheChainGate[] } = {}) {
  const [gateFilter, setGateFilter] = useState<"all" | ArkheGateStatus>("all");

  const filteredGates =
    gateFilter === "all"
      ? gates
      : gates.filter((gate) => gate.status === gateFilter);

  return (
    <section className="section" aria-labelledby="verification-heading">
      <div className="section-header">
        <h2 id="verification-heading">Estado de Verificação &amp; Gates de Release</h2>
        <p className="section-subtitle">
          Reportagem transparente sem maquiagem de gates pendentes.
        </p>
      </div>

      <div className="card-grid" style={{ marginBlockEnd: "1.5rem" }}>
        <article className="card">
          <div className="card-title-row">
            <h3>Checklist AGI Verificável</h3>
            <span className="badge badge-ok">
              {CHAIN_SPEC.agiChecklist.passed}/{CHAIN_SPEC.agiChecklist.total} ({CHAIN_SPEC.agiChecklist.percentage})
            </span>
          </div>
          <p>
            O-06: <strong>{CHAIN_SPEC.agiChecklist.o06Status}</strong> · freeze_gate:{" "}
            <strong>{CHAIN_SPEC.agiChecklist.freezeGate}</strong>
          </p>
          <div className="meta-row">
            <span>{CHAIN_SPEC.repository}@{CHAIN_SPEC.commit}</span>
            <span>PR #{CHAIN_SPEC.latestPr}</span>
          </div>
        </article>

        <article className="card">
          <div className="card-title-row">
            <h3>Rattle M1-A</h3>
            <span className="badge badge-warn">
              {CHAIN_SPEC.rattleM1A.status} / {CHAIN_SPEC.rattleM1A.execution}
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
            Roteamento PQC via <code>{CHAIN_SPEC.agievm.pqcRouter}</code> +{" "}
            <code>{CHAIN_SPEC.agievm.pqcAdapter}</code>, provas Lean 4, Arkhe-OS,
            Quadratic-AGI e integração RBB.
          </p>
        </article>
      </div>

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

      <p role="status" aria-live="polite" className="section-subtitle" style={{ marginBlockEnd: "0.75rem" }}>
        Exibindo {filteredGates.length} de {gates.length} gates de release.
      </p>

      <div className="table-wrap" style={{ marginBlockEnd: "1.5rem" }}>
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
            {filteredGates.length === 0 ? (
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
              filteredGates.map((gate) => (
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

      <details className="details-box">
        <summary>Marcos recentes verificados (2026-12-28)</summary>
        <ul className="details-list">
          {RECENT_MILESTONES.map((milestone) => (
            <li key={milestone.id}>
              <strong>{milestone.repo}</strong> ({milestone.ref}): {milestone.title}
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}
