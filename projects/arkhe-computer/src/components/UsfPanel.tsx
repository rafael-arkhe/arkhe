import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ArkheUsfResponse,
  EpistemicTauLabelPtBr,
  UsfAcGateId,
  UsfEvidenceVerdict,
} from "../../lib/contracts";
import { USF_P7_SNAPSHOT } from "../data/snapshot";
import { DigestCopyButton } from "./DigestCopyButton";

function mapUsfStatusToCanonicalTauPtBr(status: string): EpistemicTauLabelPtBr {
  switch (status.trim().toUpperCase()) {
    case "FRESH":
    case "VERIFIED":
      return "CONFIRMADO";
    case "IMPLEMENTED":
      return "DERIVADO";
    case "DECLARED":
      return "REPORTADO";
    case "FAIL_CLOSED_MISSING":
    case "UNAVAILABLE":
    case "MISSING":
    case "":
      return "NÃO ENCONTRADO";
    case "STALE_UNVERIFIED":
    case "FAIL_CLOSED_EXPIRED":
    case "FAIL_CLOSED_INVALID":
    case "EXPIRED":
    case "HYPOTHESIS":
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
  { value: "UNKNOWN", label: "UNKNOWN" },
];

const VALID_GATE_IDS = new Set<string>(
  USF_P7_SNAPSHOT.telemetry.ac_gates.map((gate) => gate.ac_id),
);
const VALID_VERDICTS = new Set<string>(
  VERDICT_FILTERS.filter((item) => item.value !== "ALL").map((item) => item.value),
);

function readUrlFilters(): {
  gate: "ALL" | UsfAcGateId;
  verdict: "ALL" | UsfEvidenceVerdict;
} {
  if (typeof window === "undefined") {
    return { gate: "ALL", verdict: "ALL" };
  }
  const params = new URLSearchParams(window.location.search);
  const rawGate = params.get("gate")?.trim().toUpperCase() ?? "";
  const rawStatus = params.get("status")?.trim().toUpperCase() ?? "";

  return {
    gate: VALID_GATE_IDS.has(rawGate) ? (rawGate as UsfAcGateId) : "ALL",
    verdict: VALID_VERDICTS.has(rawStatus) ? (rawStatus as UsfEvidenceVerdict) : "ALL",
  };
}

function syncUrlFilters(gate: "ALL" | UsfAcGateId, verdict: "ALL" | UsfEvidenceVerdict): void {
  if (typeof window === "undefined") {
    return;
  }
  const params = new URLSearchParams(window.location.search);
  if (gate === "ALL") {
    params.delete("gate");
  } else {
    params.set("gate", gate);
  }
  if (verdict === "ALL") {
    params.delete("status");
  } else {
    params.set("status", verdict);
  }

  const nextQuery = params.toString();
  const nextUrl = `${window.location.pathname}${nextQuery ? `?${nextQuery}` : ""}${window.location.hash}`;
  const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  if (nextUrl !== currentUrl) {
    window.history.replaceState(window.history.state, "", nextUrl);
  }
}

export function degradeUsfSnapshotToHold(snapshot: ArkheUsfResponse): ArkheUsfResponse {
  const degradedGates = snapshot.telemetry.ac_gates.map((gate) => ({
    ...gate,
    verdict: "UNKNOWN" as const,
    evidence_digest: null,
    digest_source: null,
    evidence_status: "UNAVAILABLE" as const,
  }));
  const degradedLabs = snapshot.telemetry.labs.map((lab) => ({
    ...lab,
    epistemic_claim: "STALE_UNVERIFIED" as const,
    verdict: "UNKNOWN" as const,
    probe_digest: null,
    digest_source: null,
    evidence_status: "UNAVAILABLE" as const,
  }));
  return {
    ...snapshot,
    epistemicTauLabelPtBr: "HIPÓTESE",
    canonicalTauPtBr: "HIPÓTESE",
    live_verification: {
      ...(snapshot.live_verification ?? {
        checked_at_utc: snapshot.checkedAt,
        ttl_seconds: snapshot.telemetry.max_age_seconds,
        age_seconds: null,
      }),
      status: "UNKNOWN",
      freshness_status: "HOLD",
      within_ttl: false,
      passed_ac_gates: 0,
      verified_labs: 0,
      live_evidence_digests_present: 0,
      live_probe_digests_present: 0,
    },
    summary: {
      ...snapshot.summary,
      passed_ac_gates: 0,
      verified_labs: 0,
      declared_or_not_run_labs: degradedLabs.length,
    },
    telemetry: {
      ...snapshot.telemetry,
      status: "HOLD",
      ac_gates: degradedGates,
      labs: degradedLabs,
    },
    filteredGates: degradedGates,
    filteredLabs: degradedLabs,
  };
}

export type UsfConnectivityReasonCode = "CONEXAO_OFFLINE_DADOS_EM_CACHE" | null;

export interface UsfConnectivityResolution {
  readonly payload: ArkheUsfResponse;
  readonly dataSource: "loading" | "live" | "degraded-hold";
  readonly reasonCode: UsfConnectivityReasonCode;
  readonly alertMessage: string | null;
  readonly shouldRevalidate: boolean;
}

const NON_PROMOTABLE_FAIL_CLOSED_STATUSES = new Set<ArkheUsfResponse["telemetry"]["status"]>([
  "FAIL_CLOSED_EXPIRED",
  "FAIL_CLOSED_INVALID",
  "FAIL_CLOSED_MISSING",
  "UNAVAILABLE",
]);

export function resolveUsfConnectivityState(
  currentPayload: ArkheUsfResponse,
  isOnline: boolean,
): UsfConnectivityResolution {
  if (!isOnline) {
    const degraded = degradeUsfSnapshotToHold(currentPayload);
    const preservedStatus = NON_PROMOTABLE_FAIL_CLOSED_STATUSES.has(
      currentPayload.telemetry.status,
    )
      ? currentPayload.telemetry.status
      : "HOLD";
    const nextPayload: ArkheUsfResponse =
      preservedStatus === "HOLD"
        ? degraded
        : {
            ...degraded,
            telemetry: {
              ...degraded.telemetry,
              status: preservedStatus,
            },
          };

    return {
      payload: nextPayload,
      dataSource: "degraded-hold",
      reasonCode: "CONEXAO_OFFLINE_DADOS_EM_CACHE",
      alertMessage:
        "Conexão offline (CONEXAO_OFFLINE_DADOS_EM_CACHE). Telemetria ao vivo degradada fail-closed para HOLD; dados em cache não são mascarados como VERIFIED.",
      shouldRevalidate: false,
    };
  }

  const isFresh =
    currentPayload.telemetry.status === "FRESH" ||
    currentPayload.telemetry.status === "VERIFIED";

  return {
    payload: currentPayload,
    dataSource: isFresh ? "live" : "degraded-hold",
    reasonCode: null,
    alertMessage: null,
    shouldRevalidate: true,
  };
}

export function UsfPanel() {
  const initialFilters = readUrlFilters();
  const [payload, setPayload] = useState<ArkheUsfResponse>(() =>
    degradeUsfSnapshotToHold(USF_P7_SNAPSHOT),
  );
  const [dataSource, setDataSource] = useState<"loading" | "live" | "degraded-hold">("loading");
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [isRetrying, setIsRetrying] = useState<boolean>(false);
  const [selectedGate, setSelectedGate] = useState<"ALL" | UsfAcGateId>(initialFilters.gate);
  const [selectedVerdict, setSelectedVerdict] = useState<"ALL" | UsfEvidenceVerdict>(
    initialFilters.verdict,
  );
  const [labQuery, setLabQuery] = useState<string>("");
  const activeRef = useRef<boolean>(true);
  const requestSeqRef = useRef<number>(0);
  const payloadRef = useRef<ArkheUsfResponse>(payload);
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    payloadRef.current = payload;
  }, [payload]);

  const loadLiveUsf = useCallback(async () => {
    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const requestSeq = ++requestSeqRef.current;

    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      const offlineState = resolveUsfConnectivityState(payloadRef.current, false);
      if (activeRef.current && requestSeqRef.current === requestSeq) {
        payloadRef.current = offlineState.payload;
        setPayload(offlineState.payload);
        setDataSource(offlineState.dataSource);
        setFetchError(offlineState.alertMessage);
        setIsRetrying(false);
      }
      return;
    }

    setIsRetrying(true);
    try {
      if (typeof navigator !== "undefined" && navigator.onLine === false) {
        throw new Error("navegador offline");
      }
      const response = await fetch("/api/usf", {
        method: "GET",
        signal: controller.signal,
      });
      const contentType = response.headers.get("content-type") || "";
      if (!response.ok || !contentType.includes("application/json")) {
        throw new Error(`HTTP ${response.status} (${contentType || "sem content-type"})`);
      }
      const json = (await response.json()) as ArkheUsfResponse;
      if (
        json?.schema !== "arkhe.usf.v1" ||
        json?.telemetry?.schema_version !== "usf.telemetry.ac-matrix.v1"
      ) {
        throw new Error("Schema de resposta inválido para /api/usf.");
      }
      if (activeRef.current && requestSeqRef.current === requestSeq) {
        const isLiveFresh = json.telemetry.status === "FRESH";
        payloadRef.current = json;
        setPayload(json);
        setDataSource(isLiveFresh ? "live" : "degraded-hold");
        setFetchError(
          isLiveFresh
            ? null
            : `Telemetria USF em estado DEGRADED / UNKNOWN (${json.telemetry.status}). Contadores de portões e laboratórios rebaixados fail-closed para 0 até ingestão de artefato assinado dentro do TTL.`,
        );
      }
    } catch (error) {
      if (controller.signal.aborted) {
        return;
      }
      if (activeRef.current && requestSeqRef.current === requestSeq) {
        if (typeof navigator !== "undefined" && navigator.onLine === false) {
          const offlineState = resolveUsfConnectivityState(payloadRef.current, false);
          payloadRef.current = offlineState.payload;
          setPayload(offlineState.payload);
          setDataSource(offlineState.dataSource);
          setFetchError(offlineState.alertMessage);
          return;
        }
        const reason =
          error instanceof Error && error.message
            ? error.message
            : "falha de rede ou endpoint indisponível";
        const degraded = degradeUsfSnapshotToHold(USF_P7_SNAPSHOT);
        payloadRef.current = degraded;
        setPayload(degraded);
        setDataSource("degraded-hold");
        setFetchError(
          `GET /api/usf indisponível (${reason}). Estado degradado fail-closed de VERIFIED para HOLD.`,
        );
      }
    } finally {
      if (activeRef.current && requestSeqRef.current === requestSeq) {
        setIsRetrying(false);
      }
    }
  }, []);

  useEffect(() => {
    activeRef.current = true;
    void loadLiveUsf();
    return () => {
      activeRef.current = false;
      abortControllerRef.current?.abort();
    };
  }, [loadLiveUsf]);

  useEffect(() => {
    function handleOffline() {
      abortControllerRef.current?.abort();
      requestSeqRef.current += 1;
      if (!activeRef.current) return;
      const offlineState = resolveUsfConnectivityState(payloadRef.current, false);
      payloadRef.current = offlineState.payload;
      setPayload(offlineState.payload);
      setDataSource(offlineState.dataSource);
      setFetchError(offlineState.alertMessage);
      setIsRetrying(false);
    }

    function handleOnline() {
      if (!activeRef.current) return;
      const onlineState = resolveUsfConnectivityState(payloadRef.current, true);
      payloadRef.current = onlineState.payload;
      setPayload(onlineState.payload);
      setDataSource(onlineState.dataSource);
      if (onlineState.shouldRevalidate) {
        void loadLiveUsf();
      }
    }

    window.addEventListener("offline", handleOffline);
    window.addEventListener("online", handleOnline);
    return () => {
      window.removeEventListener("offline", handleOffline);
      window.removeEventListener("online", handleOnline);
    };
  }, [loadLiveUsf]);

  useEffect(() => {
    syncUrlFilters(selectedGate, selectedVerdict);
  }, [selectedGate, selectedVerdict]);

  useEffect(() => {
    function handlePopState() {
      const next = readUrlFilters();
      setSelectedGate(next.gate);
      setSelectedVerdict(next.verdict);
    }
    window.addEventListener("popstate", handlePopState);
    return () => {
      window.removeEventListener("popstate", handlePopState);
    };
  }, []);

  const isTelemetryFresh = payload.telemetry.status === "FRESH";
  const isWithinTtl =
    isTelemetryFresh &&
    (payload.live_verification ? payload.live_verification.within_ttl : true);

  const visibleGates = payload.telemetry.ac_gates.filter((gate) => {
    const effectiveVerdict: UsfEvidenceVerdict =
      !isWithinTtl && gate.verdict === "PASS" ? "INCONCLUSIVE" : gate.verdict;
    if (selectedGate !== "ALL" && gate.ac_id !== selectedGate) return false;
    if (selectedVerdict !== "ALL" && effectiveVerdict !== selectedVerdict) return false;
    return true;
  });

  const normalizedLabQuery = labQuery.trim().toLowerCase();
  const visibleLabs = payload.telemetry.labs.filter((lab) => {
    const effectiveVerdict: UsfEvidenceVerdict =
      !isWithinTtl && lab.verdict === "PASS" ? "INCONCLUSIVE" : lab.verdict;
    if (selectedVerdict !== "ALL" && effectiveVerdict !== selectedVerdict) return false;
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
          <span className="badge badge-warn">
            {isTelemetryFresh
              ? "SOMENTE LEITURA · FAIL-CLOSED"
              : `DEGRADED · UNKNOWN (${payload.telemetry.status})`}
          </span>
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
            verificação ao vivo: {payload.live_verification?.status ?? "UNKNOWN"}
          </span>
          <span>
            snapshot histórico: {payload.historical_snapshot?.origin ?? "LOCAL_BUILD"} ·{" "}
            {payload.historical_snapshot?.freshness ?? "EXPIRED"}
          </span>
          <span>
            origem:{" "}
            {dataSource === "live"
              ? "GET /api/usf (ao vivo)"
              : dataSource === "degraded-hold"
                ? "degradado fail-closed (HOLD)"
                : "consultando GET /api/usf…"}
          </span>
        </div>
      </section>

      {!fetchError && !isWithinTtl && (
        <div className="usf-degraded-alert" role="status" aria-live="polite">
          <div className="usf-degraded-alert-body">
            <strong>Fora da janela de TTL ({payload.telemetry.status}):</strong>{" "}
            {payload.historical_snapshot?.note_pt_br ??
              "Snapshot histórico local de build (LOCAL_BUILD) expirado; verificação ao vivo zerada como UNKNOWN sem selos VERIFIED ou PASS."}
          </div>
        </div>
      )}

      {fetchError && (
        <div className="usf-degraded-alert" role="alert">
          <div className="usf-degraded-alert-body">
            <strong>Modo degradado fail-closed (HOLD):</strong> {fetchError}
          </div>
          <button
            type="button"
            className="btn"
            disabled={isRetrying}
            onClick={() => void loadLiveUsf()}
          >
            {isRetrying ? "Tentando novamente…" : "Tentar novamente"}
          </button>
        </div>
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
              {isWithinTtl
                ? `${payload.summary.passed_ac_gates}/${payload.summary.total_ac_gates} PASS`
                : `DEGRADED · ${payload.summary.passed_ac_gates}/${payload.summary.total_ac_gates} UNKNOWN`}
            </p>
            <p className="kpi-sub">
              {isWithinTtl
                ? "Contrato UsfAcMatrixTelemetryV1 (artefato assinado FRESH)"
                : payload.summary.stale_snapshot_passed_ac_gates !== null
                  ? `Histórico expirado não promovido (${payload.summary.stale_snapshot_passed_ac_gates}/${payload.summary.total_ac_gates})`
                  : "Telemetria expirada ou indisponível (fail-closed)"}
            </p>
          </div>
          <div className="kpi-card">
            <p className="kpi-label">Laboratórios Reais (LAB-01..LAB-25)</p>
            <p className="kpi-value">
              {isWithinTtl
                ? `${payload.summary.verified_labs}/${payload.summary.total_labs} verificados`
                : `DEGRADED · ${payload.summary.verified_labs}/${payload.summary.total_labs} UNKNOWN`}
            </p>
            <p className="kpi-sub">
              {isWithinTtl
                ? `Implementados: ${payload.summary.implemented_labs}/${payload.summary.total_labs}`
                : "Estado epistêmico rebaixado (STALE_UNVERIFIED)"}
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
            <div className="kpi-sub">
              <DigestCopyButton
                value={payload.telemetry.jcs_sha256}
                label="digest JCS SHA-256"
              />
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
                  {gate.ac_id}: {gate.criterion}
                </option>
              ))}
            </select>

            {hasActiveFilters && (
              <button type="button" className="btn" onClick={clearFilters}>
                Limpar filtros
              </button>
            )}
          </div>

          <div
            className="filter-bar"
            role="group"
            aria-label="Filtrar portões e laboratórios por veredito"
          >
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

        <div className="table-wrap" tabIndex={0}>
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
                visibleGates.map((gate) => {
                  const effectiveVerdict: UsfEvidenceVerdict =
                    !isWithinTtl && gate.verdict === "PASS" ? "UNKNOWN" : gate.verdict;
                  const showOkBadge = isWithinTtl && effectiveVerdict === "PASS";
                  return (
                    <tr key={gate.ac_id}>
                      <td>
                        <strong>{gate.ac_id}</strong>
                      </td>
                      <td>{gate.criterion}</td>
                      <td>{gate.expected_evidence}</td>
                      <td>
                        <span className={`badge ${showOkBadge ? "badge-ok" : "badge-warn"}`}>
                          {effectiveVerdict}
                        </span>
                      </td>
                      <td>
                        <div>
                          <code>{gate.test_symbol}</code>
                        </div>
                        <div className="meta-row">
                          <DigestCopyButton
                            value={gate.evidence_digest}
                            label={`digest de evidência ${gate.ac_id}`}
                          />
                        </div>
                      </td>
                    </tr>
                  );
                })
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

        <div className="table-wrap" tabIndex={0}>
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
                visibleLabs.map((lab) => {
                  const effectiveClaim =
                    !isWithinTtl && lab.epistemic_claim === "VERIFIED"
                      ? "STALE_UNVERIFIED"
                      : lab.epistemic_claim;
                  const effectiveVerdict: UsfEvidenceVerdict =
                    !isWithinTtl && lab.verdict === "PASS" ? "UNKNOWN" : lab.verdict;
                  const showOkBadge = isWithinTtl && effectiveVerdict === "PASS";
                  return (
                    <tr key={lab.lab_id}>
                      <td>
                        <strong>{lab.lab_id}</strong>
                      </td>
                      <td>{lab.domain}</td>
                      <td>
                        <span
                          className={`badge ${
                            isWithinTtl && effectiveClaim === "VERIFIED"
                              ? "badge-info"
                              : "badge-warn"
                          }`}
                          title={effectiveClaim}
                          data-epistemic-status={lab.epistemic_claim}
                        >
                          {mapUsfStatusToCanonicalTauPtBr(effectiveClaim)}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${showOkBadge ? "badge-ok" : "badge-warn"}`}>
                          {effectiveVerdict}
                        </span>
                      </td>
                      <td>
                        <div>{lab.summary_pt_br}</div>
                        <div className="meta-row">
                          <DigestCopyButton
                            value={lab.probe_digest}
                            label={`digest de sonda ${lab.lab_id}`}
                          />
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
