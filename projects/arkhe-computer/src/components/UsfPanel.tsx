import { useEffect, useState } from "react";
import type {
  ArkheUsfResponse,
  EpistemicTauLabelPtBr,
  UsfAcGateId,
  UsfEvidenceVerdict,
} from "../../lib/contracts";
import { USF_P7_SNAPSHOT } from "../data/snapshot";

function mapUsfStatusToCanonicalTauPtBr(status: string): EpistemicTauLabelPtBr {
  switch (status.trim().toUpperCase()) {
    case "VERIFIED":
      return "CONFIRMADO";
    case "IMPLEMENTED":
      return "DERIVADO";
    case "DECLARED":
      return "REPORTADO";
    case "FAIL_CLOSED_MISSING":
    case "MISSING":
    case "":
      return "NÃO ENCONTRADO";
    case "FAIL_CLOSED_EXPIRED":
    case "FAIL_CLOSED_INVALID":
    case "HOLD":
    default:
      return "HIPÓTESE";
  }
}

const VERDICT_FILTERS: ReadonlyArray<{ value: "ALL" | UsfEvidenceVerdict; label: string }> = [
  { value: "ALL", label: "Todos" },
  { value: "PASS", label: "PASS" },
  { value: "FAIL", label: "FAIL" },
  { value: "INCONCLUSIVE", label: "INCONCLUSIVE" },
  { value: "NOT_RUN", label: "NOT_RUN" },
  { value: "BLOCKED", label: "BLOCKED" },
  { value: "INVALID", label: "INVALID" },
];

export function UsfPanel() {
  const [payload, setPayload] = useState<ArkheUsfResponse>(USF_P7_SNAPSHOT);
  const [dataSource, setDataSource] = useState<"live" | "canonical-fallback">("canonical-fallback");
  const [selectedGate, setSelectedGate] = useState<"ALL" | UsfAcGateId>("ALL");
  const [selectedVerdict, setSelectedVerdict] = useState<"ALL" | UsfEvidenceVerdict>("ALL");
  const [labQuery, setLabQuery] = useState<string>("");

  useEffect(() => {
    let active = true;
    async function loadLiveUsf() {
      try {
        const response = await fetch("/api/usf", { method: "GET" });
        const contentType = response.headers.get("content-type") || "";
        if (!response.ok || !contentType.includes("application/json")) {
          return;
        }
        const json = (await response.json()) as ArkheUsfResponse;
        if (
          active &&
          json?.schema === "arkhe.usf.v1" &&
          json?.telemetry?.schema_version === "usf.telemetry.ac-matrix.v1"
        ) {
          setPayload(json);
          setDataSource("live");
        }
      } catch {
        // Mantém fallback canônico fail-closed em modo offline/estático
      }
    }
    void loadLiveUsf();
    return () => {
      active = false;
    };
  }, []);

  const visibleGates = payload.telemetry.ac_gates.filter((gate) => {
    if (selectedGate !== "ALL" && gate.ac_id !== selectedGate) return false;
    if (selectedVerdict !== "ALL" && gate.verdict !== selectedVerdict) return false;
    return true;
  });

  const normalizedLabQuery = labQuery.trim().toLowerCase();
  const visibleLabs = payload.telemetry.labs.filter((lab) => {
    if (selectedVerdict !== "ALL" && lab.verdict !== selectedVerdict) return false;
    if (!normalizedLabQuery) return true;
    return (
      lab.lab_id.toLowerCase().includes(normalizedLabQuery) ||
      lab.domain.toLowerCase().includes(normalizedLabQuery)
    );
  });

  const hasActiveFilters =
    selectedGate !== "ALL" || selectedVerdict !== "ALL" || normalizedLabQuery.length > 0;

  function clearFilters() {
    setSelectedGate("ALL");
    setSelectedVerdict("ALL");
    setLabQuery("");
  }

  return (
    <>
      <section
        className="usf-authority-banner"
        role="region"
        aria-labelledby="usf-authority-heading"
      >
        <div className="card-title-row">
          <h2 id="usf-authority-heading">
            {payload.authorityBanner.freeze_gate_label} ·{" "}
            {payload.authorityBanner.security_authority_label}
          </h2>
          <span className="badge badge-warn">SOMENTE LEITURA · FAIL-CLOSED</span>
        </div>
        <p>
          O portal público <code>arkhe.computer</code> é estritamente somente leitura e{" "}
          <strong>não possui autoridade de mutação ou liberação de segurança</strong>. Toda
          decisão de política e congelamento pertence exclusivamente ao motor{" "}
          <code>{payload.authorityBanner.policy_authority_id}</code> (contrato{" "}
          <code>{payload.contractVersion}</code>, estado epistêmico{" "}
          <code>tau={payload.failClosedPolicy.epistemic_tau_when_not_authorized}</code> sem
          autoridade).
        </p>
        <div className="meta-row usf-authority-meta">
          <span>spec: {payload.specId}</span>
          <span>fases: {payload.phases}</span>
          <span>schema: {payload.telemetry.schema_version}</span>
          <span>
            origem: {dataSource === "live" ? "GET /api/usf (ao vivo)" : "snapshot canônico local"}
          </span>
        </div>
      </section>

      <section className="section" aria-labelledby="usf-summary-heading">
        <div className="section-header">
          <h2 id="usf-summary-heading">Resumo Verificável USF P7 (Fases F0–F12)</h2>
          <p className="section-subtitle">
            Paridade normativa com <code>arkhe-ui/?mode=usf-studio</code>,{" "}
            <code>governance/usf-p7-contract.v1.json</code> e <code>arkhe-intra/usf</code>.
          </p>
        </div>

        <div className="kpi-grid">
          <div className="kpi-card">
            <p className="kpi-label">Portões Normativos (AC-01..AC-16)</p>
            <p className="kpi-value">
              {payload.summary.passed_ac_gates}/{payload.summary.total_ac_gates} PASS
            </p>
            <p className="kpi-sub">Contrato UsfAcMatrixTelemetryV1</p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Laboratórios Reais (LAB-01..LAB-25)</p>
            <p className="kpi-value">
              {payload.summary.verified_labs}/{payload.summary.total_labs} verificados
            </p>
            <p className="kpi-sub">
              Implementados: {payload.summary.implemented_labs}/{payload.summary.total_labs}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Checklist AGI Verificável</p>
            <p className="kpi-value">
              {payload.agiChecklist.passed}/{payload.agiChecklist.total} (
              {payload.agiChecklist.percentage})
            </p>
            <p className="kpi-sub">
              O-06:{" "}
              <span
                title={payload.agiChecklist.o06Status}
                data-epistemic-status={payload.agiChecklist.o06Status}
              >
                {mapUsfStatusToCanonicalTauPtBr(payload.agiChecklist.o06Status)}
              </span>{" "}
              · Portal: {payload.agiChecklist.portalFreezeGate}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Integridade JCS (SHA-256)</p>
            <p
              className="kpi-value"
              title={payload.telemetry.status}
              data-epistemic-status={payload.telemetry.status}
            >
              {payload.epistemicTauLabelPtBr ??
                mapUsfStatusToCanonicalTauPtBr(payload.telemetry.status)}
            </p>
            <p className="kpi-sub" title={payload.telemetry.jcs_sha256}>
              {payload.telemetry.jcs_sha256.slice(0, 23)}…
            </p>
          </div>
        </div>
      </section>

      <section className="section" aria-labelledby="usf-ac-matrix-heading">
        <div className="section-header">
          <h2 id="usf-ac-matrix-heading">
            Matriz de Portões Normativos AC-01..AC-16 (UsfAcMatrixTelemetryV1)
          </h2>
          <p className="section-subtitle">
            Filtragem acessível por teclado por portão (<code>?gate=</code>) e veredito (
            <code>?status=</code>).
          </p>
        </div>

        <div className="usf-filter-controls">
          <div className="form-row">
            <label htmlFor="usf-gate-select">Portão AC:</label>
            <select
              id="usf-gate-select"
              className="field-select"
              value={selectedGate}
              onChange={(e) => setSelectedGate(e.target.value as "ALL" | UsfAcGateId)}
            >
              <option value="ALL">Todos (AC-01..AC-16)</option>
              {payload.telemetry.ac_gates.map((gate) => (
                <option key={gate.ac_id} value={gate.ac_id}>
                  {gate.ac_id} — {gate.criterion}
                </option>
              ))}
            </select>

            {hasActiveFilters && (
              <button type="button" className="btn" onClick={clearFilters}>
                Limpar filtros
              </button>
            )}
          </div>

          <div className="filter-bar" role="group" aria-label="Filtrar portões e laboratórios por veredito">
            {VERDICT_FILTERS.map((option) => (
              <button
                key={option.value}
                type="button"
                className="btn"
                aria-pressed={selectedVerdict === option.value}
                onClick={() => setSelectedVerdict(option.value)}
              >
                {option.label}
              </button>
            ))}
          </div>

          <p role="status" aria-live="polite" className="section-subtitle">
            Exibindo {visibleGates.length} de {payload.telemetry.ac_gates.length} portões normativos
            e {visibleLabs.length} de {payload.telemetry.labs.length} laboratórios.
          </p>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Portão</th>
                <th scope="col">Critério Normativo</th>
                <th scope="col">Evidência Esperada</th>
                <th scope="col">Veredito</th>
                <th scope="col">Símbolo de Teste &amp; Digest</th>
              </tr>
            </thead>
            <tbody>
              {visibleGates.length === 0 ? (
                <tr>
                  <td colSpan={5}>
                    Nenhum portão corresponde aos filtros selecionados.{" "}
                    <button type="button" className="btn" onClick={clearFilters}>
                      Limpar filtros
                    </button>
                  </td>
                </tr>
              ) : (
                visibleGates.map((gate) => (
                  <tr key={gate.ac_id}>
                    <td>
                      <strong>{gate.ac_id}</strong>
                    </td>
                    <td>{gate.criterion}</td>
                    <td>{gate.expected_evidence}</td>
                    <td>
                      <span
                        className={`badge ${
                          gate.verdict === "PASS" ? "badge-ok" : "badge-warn"
                        }`}
                      >
                        {gate.verdict}
                      </span>
                    </td>
                    <td>
                      <div>
                        <code>{gate.test_symbol}</code>
                      </div>
                      <div className="meta-row">
                        <span title={gate.evidence_digest}>
                          {gate.evidence_digest.slice(0, 23)}…
                        </span>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="section" aria-labelledby="usf-labs-heading">
        <div className="section-header">
          <h2 id="usf-labs-heading">
            Cobertura de 25/25 Laboratórios Reais (LAB-01..LAB-25)
          </h2>
          <p className="section-subtitle">
            Catálogo fechado de engenharia de sistemas USF P7 com reivindicação epistêmica explícita.
          </p>
        </div>

        <div className="form-row">
          <label htmlFor="usf-lab-search">Filtrar laboratório (ID ou domínio):</label>
          <input
            id="usf-lab-search"
            type="search"
            className="field-input"
            placeholder="Ex.: LAB-06 ou Compiler"
            value={labQuery}
            onChange={(e) => setLabQuery(e.target.value)}
          />
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Domínio</th>
                <th scope="col">Estado Epistêmico</th>
                <th scope="col">Veredito</th>
                <th scope="col">Resumo &amp; Digest</th>
              </tr>
            </thead>
            <tbody>
              {visibleLabs.length === 0 ? (
                <tr>
                  <td colSpan={5}>
                    Nenhum laboratório corresponde ao filtro aplicado.{" "}
                    <button type="button" className="btn" onClick={clearFilters}>
                      Limpar filtros
                    </button>
                  </td>
                </tr>
              ) : (
                visibleLabs.map((lab) => (
                  <tr key={lab.lab_id}>
                    <td>
                      <strong>{lab.lab_id}</strong>
                    </td>
                    <td>{lab.domain}</td>
                    <td>
                      <span
                        className="badge badge-info"
                        title={lab.epistemic_claim}
                        data-epistemic-status={lab.epistemic_claim}
                      >
                        {mapUsfStatusToCanonicalTauPtBr(lab.epistemic_claim)}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`badge ${lab.verdict === "PASS" ? "badge-ok" : "badge-warn"}`}
                      >
                        {lab.verdict}
                      </span>
                    </td>
                    <td>
                      <div>{lab.summary_pt_br}</div>
                      <div className="meta-row">
                        <span title={lab.probe_digest}>{lab.probe_digest.slice(0, 23)}…</span>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
