import { useEffect, useState } from "react";
import type {
  ArkheUsfResponse,
  EpistemicTauLabelPtBr,
  UsfAcGateId,
  UsfEvidenceVerdict,
} from "../../lib/contracts";
import {
  buildUsfUrlSearch,
  degradeUsfSnapshotToHold,
  parseUsfUrlFilters,
  USF_P7_SNAPSHOT,
} from "../data/snapshot";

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
  const [payload, setPayload] = useState<ArkheUsfResponse>(() =>
    degradeUsfSnapshotToHold(USF_P7_SNAPSHOT),
  );
  const [dataSource, setDataSource] = useState<"live" | "degraded-offline">("degraded-offline");
  const [loadingLive, setLoadingLive] = useState<boolean>(true);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [reloadToken, setReloadToken] = useState<number>(0);

  const [selectedGate, setSelectedGate] = useState<"ALL" | UsfAcGateId>(
    () => parseUsfUrlFilters(typeof window !== "undefined" ? window.location.search : "").gate,
  );
  const [selectedVerdict, setSelectedVerdict] = useState<"ALL" | UsfEvidenceVerdict>(
    () => parseUsfUrlFilters(typeof window !== "undefined" ? window.location.search : "").status,
  );
  const [labQuery, setLabQuery] = useState<string>("");
  const [copyFeedback, setCopyFeedback] = useState<{
    key: string;
    kind: "status" | "alert";
    message: string;
  } | null>(null);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const nextSearch = buildUsfUrlSearch(window.location.search, {
      gate: selectedGate,
      status: selectedVerdict,
    });
    const nextUrl = `${window.location.pathname}${nextSearch}${window.location.hash}`;
    const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (nextUrl !== currentUrl) {
      window.history.replaceState(window.history.state, "", nextUrl);
    }
  }, [selectedGate, selectedVerdict]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    async function loadLiveUsf() {
      setLoadingLive(true);
      try {
        const response = await fetch("/api/usf", {
          method: "GET",
          signal: controller.signal,
        });
        const contentType = response.headers.get("content-type") || "";
        if (!response.ok) {
          throw new Error(`HTTP ${response.status} ao consultar GET /api/usf.`);
        }
        if (!contentType.includes("application/json")) {
          throw new Error("Resposta inválida de GET /api/usf (Content-Type não JSON).");
        }
        const json = (await response.json()) as ArkheUsfResponse;
        if (
          json?.schema !== "arkhe.usf.v1" ||
          json?.telemetry?.schema_version !== "usf.telemetry.ac-matrix.v1"
        ) {
          throw new Error("Payload de GET /api/usf fora do contrato usf.telemetry.ac-matrix.v1.");
        }
        if (!active) return;
        setPayload(json);
        setDataSource("live");
        setLiveError(null);
      } catch (err) {
        if (controller.signal.aborted || !active) return;
        const detail =
          err instanceof Error && err.message
            ? err.message
            : "Falha de rede ao consultar GET /api/usf.";
        setPayload(degradeUsfSnapshotToHold(USF_P7_SNAPSHOT));
        setDataSource("degraded-offline");
        setLiveError(
          `Telemetria ao vivo indisponível (${detail}) Estado degradado em modo fail-closed para HOLD.`,
        );
      } finally {
        if (active) {
          setLoadingLive(false);
        }
      }
    }

    void loadLiveUsf();
    return () => {
      active = false;
      controller.abort();
    };
  }, [reloadToken]);

  function handleRetryLiveUsf() {
    setReloadToken((n) => n + 1);
  }

  async function handleCopyDigest(key: string, label: string, fullDigest: string) {
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
        throw new Error("API de área de transferência indisponível.");
      }
      await navigator.clipboard.writeText(fullDigest);
      setCopyFeedback({
        key,
        kind: "status",
        message: `Digest completo de ${label} copiado para a área de transferência.`,
      });
    } catch {
      setCopyFeedback({
        key,
        kind: "alert",
        message: `Não foi possível copiar o digest completo de ${label}. Verifique as permissões da área de transferência.`,
      });
    }
  }

  function renderDigestCopy(key: string, label: string, fullDigest: string) {
    const isCopied = copyFeedback?.key === key && copyFeedback.kind === "status";
    return (
      <div className="digest-copy-row">
        <code className="digest-preview" title={fullDigest}>
          {fullDigest.slice(0, 23)}…
        </code>
        <button
          type="button"
          className="btn btn-compact"
          aria-label={`Copiar digest completo de ${label}`}
          onClick={() => void handleCopyDigest(key, label, fullDigest)}
        >
          {isCopied ? "Copiado" : "Copiar"}
        </button>
      </div>
    );
  }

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
            origem:{" "}
            {dataSource === "live"
              ? "GET /api/usf (ao vivo)"
              : "snapshot local degradado (HOLD)"}
          </span>
        </div>
      </section>

      {liveError && (
        <div className="usf-error-banner" role="alert">
          <div className="card-title-row">
            <strong>Falha ao consultar GET /api/usf — estado degradado para HOLD</strong>
            <span
              className="badge badge-warn"
              title={payload.telemetry.status}
              data-epistemic-status={payload.telemetry.status}
            >
              {payload.epistemicTauLabelPtBr ??
                mapUsfStatusToCanonicalTauPtBr(payload.telemetry.status)}
            </span>
          </div>
          <p>{liveError}</p>
          <div>
            <button
              type="button"
              className="btn"
              disabled={loadingLive}
              onClick={handleRetryLiveUsf}
            >
              {loadingLive ? "Tentando novamente…" : "Tentar novamente"}
            </button>
          </div>
        </div>
      )}

      {copyFeedback && (
        <p
          role={copyFeedback.kind === "alert" ? "alert" : "status"}
          aria-live={copyFeedback.kind === "alert" ? "assertive" : "polite"}
          className={
            copyFeedback.kind === "alert" ? "copy-feedback copy-feedback-error" : "copy-feedback"
          }
        >
          {copyFeedback.message}
        </p>
      )}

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
              <span
                className={`badge ${
                  payload.telemetry.status === "VERIFIED" ? "badge-ok" : "badge-warn"
                }`}
              >
                {payload.epistemicTauLabelPtBr ??
                  mapUsfStatusToCanonicalTauPtBr(payload.telemetry.status)}
              </span>
            </p>
            <div className="kpi-sub">
              {renderDigestCopy(
                "jcs",
                "Integridade JCS (SHA-256)",
                payload.telemetry.jcs_sha256,
              )}
            </div>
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
                        {renderDigestCopy(
                          `gate-${gate.ac_id}`,
                          `portão ${gate.ac_id}`,
                          gate.evidence_digest,
                        )}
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
                        {renderDigestCopy(
                          `lab-${lab.lab_id}`,
                          `laboratório ${lab.lab_id}`,
                          lab.probe_digest,
                        )}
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
