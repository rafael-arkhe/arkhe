import { useEffect, useRef, useState } from "react";
import type {
  EpistemicTauLabelPtBr,
  GovernanceCatalogPayload,
  GovernanceDomainKind,
  GovernanceInspectResult,
  GovernanceVerdict,
} from "../../lib/contracts";
import { safeParseJsonResponse, validateApiErrorResponse } from "../lib/api-schemas.ts";
import { triggerJsonBlobDownload } from "../lib/blob-download.ts";
import { DigestCopyButton } from "./DigestCopyButton";

interface DomainPresetConfig {
  readonly kind: GovernanceDomainKind;
  readonly tabLabel: string;
  readonly repoAnchorPath: string;
  readonly summary: string;
  readonly validPayload: Record<string, unknown>;
  readonly adversarialPayload: Record<string, unknown>;
}

const CANONICAL_TAU_LABELS_PT_BR = new Set<EpistemicTauLabelPtBr>([
  "CONFIRMADO",
  "REPORTADO",
  "DERIVADO",
  "HIPÓTESE",
  "NÃO ENCONTRADO",
]);

const DOMAIN_PRESETS: readonly DomainPresetConfig[] = [
  {
    kind: "aaca_claim",
    tabLabel: "AACA & Claims",
    repoAnchorPath: "lean-llm-agi/AacaFormalVerification.lean",
    summary:
      "Disciplina epistêmica tau (taxonomia canônica pt-BR): afirmações CONFIRMADO exigem proofArtifactUri e digestSha256 SHA-256 não-placeholder; em modo stateless PROPOSED o teto epistêmico é DERIVADO (sem promoção a CONFIRMADO).",
    validPayload: {
      claimId: "AACA-CLAIM-01",
      tau: "CONFIRMADO",
      statement: "Teorema de disciplina tau sem axiomas fenomenais.",
      proofArtifactUri: "lean-llm-agi/AacaFormalVerification.lean#tau_discipline",
      digestSha256: "4b1cd989071a918689e81c6e201d3d8676fcf57d055a9e4cf9c7a2a03bfa1d96",
    },
    adversarialPayload: {
      claimId: "AACA-CLAIM-ADV-01",
      tau: "CONFIRMADO",
      statement: "Afirmação sem proofArtifactUri nem digestSha256 (deve degradar para HOLD).",
    },
  },
  {
    kind: "red_arkhe_probe",
    tabLabel: "RED-ARKHE P9–P12",
    repoAnchorPath: "safe-core-monorepo/crates/arkhe-agi/src/red_arkhe_p12.rs",
    summary:
      "Sondas adversariais P9 a P12: exige probeId no padrão P9..P12, failClosedTriggered: true e bypassDetected: false.",
    validPayload: {
      probeId: "P12-CONTAINMENT-01",
      scenario: "Tentativa de escalonamento sem Authority Token válido.",
      bypassDetected: false,
      failClosedTriggered: true,
    },
    adversarialPayload: {
      probeId: "P3-FORA-ESCUDO",
      scenario: "Sonda fora de P9..P12 com bypass detectado (deve resultar em REJECT).",
      bypassDetected: true,
      failClosedTriggered: false,
    },
  },
  {
    kind: "model_promotion",
    tabLabel: "Model Registry L2",
    repoAnchorPath: "lean-ethereum/AgievmSeams/ModelRegistry.lean",
    summary:
      "Promoção L2: exige expressivityClass (TC0, NC1 ou HYBRID) e negativeTestsPassed: true.",
    validPayload: {
      modelId: "arkhe-l2-hybrid-v1",
      expressivityClass: "HYBRID",
      negativeTestsPassed: true,
      weightsDigestSha256: "4a4b4510204e23463cb80e5e0858544935c6e42690657b267ddd0369e3e19df1",
    },
    adversarialPayload: {
      modelId: "arkhe-l2-nao-verificado",
      negativeTestsPassed: false,
    },
  },
];

function verdictBadgeClass(verdict: GovernanceVerdict): string {
  if (verdict === "PASS") return "badge badge-ok";
  if (verdict === "HOLD") return "badge badge-warn";
  return "badge badge-error";
}

function getDomainConfig(kind: GovernanceDomainKind): DomainPresetConfig {
  return DOMAIN_PRESETS.find((item) => item.kind === kind) ?? DOMAIN_PRESETS[0];
}

export function GovernanceWorkbench() {
  const [selectedKind, setSelectedKind] = useState<GovernanceDomainKind>("aaca_claim");
  const [payloadText, setPayloadText] = useState<string>(() =>
    JSON.stringify(DOMAIN_PRESETS[0].validPayload, null, 2),
  );
  const [catalog, setCatalog] = useState<GovernanceCatalogPayload | null>(null);
  const [catalogState, setCatalogState] = useState<"loading" | "live" | "unavailable">("loading");
  const [catalogNote, setCatalogNote] = useState<string>(
    "Consultando catálogo autoritativo em GET /api/governance...",
  );

  const [inspecting, setInspecting] = useState<boolean>(false);
  const [result, setResult] = useState<GovernanceInspectResult | null>(null);
  const [errorAlert, setErrorAlert] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string>(
    "Selecione um domínio, ajuste o payload JSON ou carregue um preset e execute a inspeção fail-closed.",
  );
  const [exportFeedback, setExportFeedback] = useState<{
    kind: "ok" | "error";
    message: string;
  } | null>(null);

  const inspectAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    async function loadCatalog() {
      try {
        const res = await fetch("/api/governance", {
          method: "GET",
          signal: controller.signal,
        });
        const contentType = res.headers.get("content-type") || "";
        if (!res.ok || !contentType.includes("application/json")) {
          if (!controller.signal.aborted) {
            setCatalogState("unavailable");
            setCatalogNote(
              "GET /api/governance indisponível neste ambiente estático; validação ao vivo requer runtime serverless.",
            );
          }
          return;
        }
        const parsed = await safeParseJsonResponse(res, "/api/governance");
        if (!parsed.ok) {
          if (!controller.signal.aborted) {
            setCatalogState("unavailable");
            setCatalogNote(parsed.message);
          }
          return;
        }
        const data = parsed.data as Partial<GovernanceCatalogPayload>;
        if (
          data?.schema !== "arkhe.governance-catalog.v1" ||
          !Array.isArray(data.domains)
        ) {
          if (!controller.signal.aborted) {
            setCatalogState("unavailable");
            setCatalogNote("Schema inesperado retornado por GET /api/governance (fail-closed).");
          }
          return;
        }
        if (!controller.signal.aborted) {
          setCatalog(data as GovernanceCatalogPayload);
          setCatalogState("live");
          setCatalogNote(
            "Catálogo hidratado ao vivo de GET /api/governance com âncoras reais do repositório.",
          );
        }
      } catch {
        if (!controller.signal.aborted) {
          setCatalogState("unavailable");
          setCatalogNote(
            "Falha de rede ao consultar GET /api/governance; modo degradado fail-closed.",
          );
        }
      }
    }
    void loadCatalog();
    return () => {
      controller.abort();
      inspectAbortRef.current?.abort();
    };
  }, []);

  function handleSelectDomain(kind: GovernanceDomainKind) {
    const config = getDomainConfig(kind);
    setSelectedKind(kind);
    setPayloadText(JSON.stringify(config.validPayload, null, 2));
    setResult(null);
    setErrorAlert(null);
    setExportFeedback(null);
    setStatusNote(`Domínio selecionado: ${config.tabLabel} (preset válido carregado).`);
  }

  function handleLoadPreset(mode: "valid" | "adversarial") {
    const config = getDomainConfig(selectedKind);
    const chosen = mode === "valid" ? config.validPayload : config.adversarialPayload;
    setPayloadText(JSON.stringify(chosen, null, 2));
    setErrorAlert(null);
    setExportFeedback(null);
    setStatusNote(
      mode === "valid"
        ? `Preset válido carregado para ${config.tabLabel}.`
        : `Preset adversarial carregado para ${config.tabLabel} (esperado HOLD ou REJECT).`,
    );
  }

  async function handleInspect() {
    setErrorAlert(null);
    setExportFeedback(null);

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(payloadText);
    } catch {
      setResult(null);
      setErrorAlert("JSON malformado no campo de payload. Corrija a sintaxe antes de enviar.");
      setStatusNote("Inspeção bloqueada localmente por JSON inválido (fail-closed).");
      return;
    }

    if (!parsedPayload || typeof parsedPayload !== "object" || Array.isArray(parsedPayload)) {
      setResult(null);
      setErrorAlert("O payload deve ser um objeto JSON não nulo (ex.: { ... }).");
      setStatusNote("Inspeção bloqueada localmente: payload não é objeto JSON.");
      return;
    }

    inspectAbortRef.current?.abort();
    const controller = new AbortController();
    inspectAbortRef.current = controller;

    setInspecting(true);
    setStatusNote(`Executando validação estrutural determinística em POST /api/governance...`);

    try {
      const res = await fetch("/api/governance", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: selectedKind,
          payload: parsedPayload,
        }),
        signal: controller.signal,
      });

      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        setResult(null);
        setErrorAlert(
          "POST /api/governance indisponível neste ambiente estático (resposta sem JSON); fail-closed.",
        );
        setStatusNote("Sem resposta autoritativa do backend.");
        return;
      }

      const parsed = await safeParseJsonResponse(res, "/api/governance");
      if (!parsed.ok) {
        setResult(null);
        setErrorAlert(parsed.message);
        setStatusNote("Resposta rejeitada em modo fail-closed.");
        return;
      }

      if (!res.ok) {
        const errCheck = validateApiErrorResponse(parsed.data, "/api/governance");
        setResult(null);
        setErrorAlert(
          errCheck.ok
            ? `HTTP ${res.status} (${errCheck.data.error.code}): ${errCheck.data.error.message}`
            : `HTTP ${res.status}: ${errCheck.message}`,
        );
        setStatusNote("Requisição rejeitada pelo endpoint fail-closed.");
        return;
      }

      const data = parsed.data as Partial<GovernanceInspectResult>;
      if (
        data?.schema !== "arkhe.governance-inspect.v1" ||
        typeof data.jcsSha256 !== "string" ||
        !Array.isArray(data.errors) ||
        (data.verdict !== "PASS" && data.verdict !== "HOLD" && data.verdict !== "REJECT") ||
        typeof data.epistemicTauLabelPtBr !== "string" ||
        !CANONICAL_TAU_LABELS_PT_BR.has(data.epistemicTauLabelPtBr)
      ) {
        setResult(null);
        setErrorAlert(
          "Resposta de POST /api/governance violou o contrato arkhe.governance-inspect.v1 (fail-closed).",
        );
        setStatusNote("Schema inválido detectado em runtime.");
        return;
      }

      const typedResult = data as GovernanceInspectResult;
      setResult(typedResult);
      setStatusNote(
        `Inspeção concluída: veredicto ${typedResult.verdict} (${typedResult.errors.length} erro(s) estruturais).`,
      );
    } catch (err) {
      if (
        controller.signal.aborted ||
        (err instanceof Error && err.name === "AbortError") ||
        (err instanceof DOMException && err.name === "AbortError")
      ) {
        return;
      }
      setResult(null);
      setErrorAlert("Erro de rede ao consultar POST /api/governance; fail-closed.");
      setStatusNote("Falha de rede durante a inspeção.");
    } finally {
      if (inspectAbortRef.current === controller) {
        inspectAbortRef.current = null;
        setInspecting(false);
      }
    }
  }

  function handleExportJson() {
    if (!result) return;
    setExportFeedback(null);
    try {
      const serialized = JSON.stringify(result, null, 2);
      const safeName = `arkhe-governance-${result.kind}-${result.verdict.toLowerCase()}.json`;
      const download = triggerJsonBlobDownload(serialized, safeName);
      if (download.ok) {
        setExportFeedback({
          kind: "ok",
          message: `Recibo JSON exportado com sucesso (${safeName}).`,
        });
      } else {
        setExportFeedback({
          kind: "error",
          message: download.error,
        });
      }
    } catch (err) {
      const detail = err instanceof Error && err.message ? err.message : "erro inesperado";
      setExportFeedback({
        kind: "error",
        message: `Falha ao serializar ou exportar JSON: ${detail}.`,
      });
    }
  }

  const activeConfig = getDomainConfig(selectedKind);
  const catalogDomains = catalog?.domains ?? [];

  return (
    <>
      <section className="usf-authority-banner" aria-labelledby="governance-boundary-heading">
        <div className="card-title-row">
          <h2 id="governance-boundary-heading">
            Fronteira de Capacidades: Validação Estrutural vs Cluster Externo
          </h2>
          <span className="badge badge-info">STATELESS · FAIL-CLOSED</span>
        </div>
        <p>
          A validação estrutural determinística e a canonização RFC 8785 JCS operam com estado{" "}
          <strong>AVAILABLE</strong> em <code>GET/POST /api/governance</code>. A execução em
          cluster externo (provas Lean 4 ao vivo, red-team em runtime e promoção on-chain) permanece
          explicitamente <strong>PROPOSED</strong> sem banco de dados ou autenticação inventada.
        </p>
        <div className="meta-row usf-authority-meta">
          <span>validação estrutural: AVAILABLE</span>
          <span>execução em cluster: PROPOSED</span>
          <span>catálogo: {catalogState.toUpperCase()}</span>
          <span>limite: 64 KB · RFC 8785 JCS</span>
        </div>
      </section>

      <section className="section" aria-labelledby="governance-catalog-heading">
        <div className="section-header">
          <h2 id="governance-catalog-heading">Âncoras Reais no Repositório</h2>
          <p className="section-subtitle">{catalogNote}</p>
        </div>

        <div className="card-grid">
          {(catalogDomains.length > 0
            ? catalogDomains
            : DOMAIN_PRESETS.map((preset) => ({
                kind: preset.kind,
                title: preset.tabLabel,
                summary: preset.summary,
                repoAnchorPath: preset.repoAnchorPath,
                repository: "rafael-arkhe/arkhe",
                structuralValidationState: "AVAILABLE" as const,
                clusterExecutionState: "PROPOSED" as const,
                requiredFields: [] as string[],
              }))
          ).map((domain) => (
            <article key={domain.kind} className="card">
              <div className="card-title-row">
                <h3>{domain.title}</h3>
                <span className="badge badge-ok">{domain.structuralValidationState}</span>
              </div>
              <p>{domain.summary}</p>
              <div className="meta-row">
                <span>âncora: {domain.repoAnchorPath}</span>
                <span>cluster: {domain.clusterExecutionState}</span>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="section" aria-labelledby="governance-workbench-heading">
        <div className="section-header">
          <h2 id="governance-workbench-heading">Inspetor Determinístico Fail-Closed</h2>
          <p className="section-subtitle">
            Alterne entre AACA &amp; Claims, RED-ARKHE P9–P12 e Model Registry L2 para testar
            contratos válidos e vetores adversariais.
          </p>
        </div>

        <div
          className="filter-bar"
          role="tablist"
          aria-label="Domínios do Governance & Assurance Workbench"
        >
          {DOMAIN_PRESETS.map((domain) => {
            const isSelected = domain.kind === selectedKind;
            return (
              <button
                key={domain.kind}
                id={`tab-${domain.kind}`}
                type="button"
                role="tab"
                className="btn"
                aria-selected={isSelected}
                aria-controls={`panel-${domain.kind}`}
                disabled={inspecting}
                onClick={() => handleSelectDomain(domain.kind)}
              >
                {domain.tabLabel}
              </button>
            );
          })}
        </div>

        <div
          id={`panel-${activeConfig.kind}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeConfig.kind}`}
          className="card"
        >
          <div className="card-title-row">
            <h3>{activeConfig.tabLabel}</h3>
            <span className="badge badge-info">{activeConfig.kind}</span>
          </div>
          <p>{activeConfig.summary}</p>
          <div className="meta-row">
            <span>âncora canônica: {activeConfig.repoAnchorPath}</span>
          </div>

          <div className="filter-bar">
            <button
              type="button"
              className="btn"
              disabled={inspecting}
              onClick={() => handleLoadPreset("valid")}
            >
              Carregar preset válido
            </button>
            <button
              type="button"
              className="btn"
              disabled={inspecting}
              onClick={() => handleLoadPreset("adversarial")}
            >
              Carregar preset adversarial
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={inspecting}
              onClick={() => void handleInspect()}
            >
              {inspecting ? "Validando..." : "Executar inspeção fail-closed"}
            </button>
          </div>

          <label htmlFor="governance-payload-input" className="field-label">
            Payload JSON do domínio <code>{activeConfig.kind}</code> (máximo 64 KB):
          </label>
          <textarea
            id="governance-payload-input"
            className="field-textarea"
            value={payloadText}
            disabled={inspecting}
            aria-invalid={errorAlert !== null}
            onChange={(e) => setPayloadText(e.target.value)}
          />

          {errorAlert ? (
            <p role="alert" aria-live="assertive" className="explorer-alert">
              {errorAlert}
            </p>
          ) : (
            <p role="status" aria-live="polite" className="explorer-status">
              {statusNote}
            </p>
          )}

          {result && (
            <div className="verify-workbench-grid">
              <div className="verify-digest-box">
                <div className="card-title-row">
                  <strong>Veredicto Determinístico</strong>
                  <span
                    className={verdictBadgeClass(result.verdict)}
                    data-governance-verdict={result.verdict}
                  >
                    {result.verdict}
                  </span>
                </div>
                <div className="meta-row">
                  <span data-governance-tau={result.epistemicTauLabelPtBr}>
                    disciplina tau: {result.epistemicTauLabelPtBr}
                  </span>
                  <span>
                    escopo: validação estrutural stateless (cluster:{" "}
                    {result.summary.clusterExecutionState})
                  </span>
                  <span>evidência: {result.evidenceRef}</span>
                  <span>campos: {result.summary.fieldCount}</span>
                </div>
                <div className="form-row">
                  <span>Digest RFC 8785 JCS (SHA-256):</span>
                  <DigestCopyButton value={result.jcsSha256} label="jcsSha256" />
                </div>
                <div className="form-row">
                  <button
                    type="button"
                    className="btn"
                    onClick={handleExportJson}
                  >
                    Exportar resultado JSON
                  </button>
                  {exportFeedback && (
                    <span
                      role={exportFeedback.kind === "error" ? "alert" : "status"}
                      aria-live={exportFeedback.kind === "error" ? "assertive" : "polite"}
                      className={
                        exportFeedback.kind === "error"
                          ? "digest-feedback-error"
                          : "digest-feedback-ok"
                      }
                    >
                      {exportFeedback.message}
                    </span>
                  )}
                </div>
              </div>

              {result.errors.length > 0 && (
                <div className="table-wrap" data-governance-errors="true">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Campo</th>
                        <th scope="col">Código</th>
                        <th scope="col">Diagnóstico Fail-Closed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.errors.map((err, index) => (
                        <tr key={`${err.field}-${err.code}-${index}`}>
                          <td>
                            <code>{err.field}</code>
                          </td>
                          <td>
                            <code>{err.code}</code>
                          </td>
                          <td>{err.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <pre className="code-panel" tabIndex={0}>
                <code>{JSON.stringify(result, null, 2)}</code>
              </pre>
            </div>
          )}
        </div>
      </section>
    </>
  );
}
