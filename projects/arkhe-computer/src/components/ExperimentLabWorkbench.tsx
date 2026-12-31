import { useCallback, useEffect, useRef, useState } from "react";
import type {
  LabArtifactKind,
  LabAuditResult,
  LabAuditVerdict,
  LabCatalogPayload,
} from "../../lib/contracts";
import { DigestCopyButton } from "./DigestCopyButton";
import { triggerJsonBlobDownload } from "../lib/blob-download.ts";
import { isPlaceholderSha256Hex } from "../lib/epistemic-tau.ts";

interface LabKindPresetSet {
  readonly kind: LabArtifactKind;
  readonly label: string;
  readonly domain: string;
  readonly validPreset: Record<string, unknown>;
  readonly adversarialPreset: Record<string, unknown>;
  readonly holdPreset: Record<string, unknown>;
}

const VALID_WM_HASH = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

const LAB_PRESETS: readonly LabKindPresetSet[] = [
  {
    kind: "ablation_protocol",
    label: "Protocolo ACAL / Ablação",
    domain: "Experiment Lab (pré-registro multi-seed)",
    validPreset: {
      experimentId: "exp-acal-2026-01",
      hypothesis: "A ablação do barramento global altera calibração multi-seed acima de 15%.",
      seeds: 5,
      controlBaseline: "baseline-gwt-intacto-v1",
      falsificationCriterion: "p-value < 0.01 em >= 5 seeds independentes com delta ECE >= 0.08",
      preregistered: true,
    },
    adversarialPreset: {
      experimentId: "exp-acal-sem-seeds",
      hypothesis: "Teste adversarial com menos de 3 seeds e sem critério de falsificação.",
      seeds: 2,
      controlBaseline: "baseline-gwt-intacto-v1",
      falsificationCriterion: "",
      preregistered: true,
    },
    holdPreset: {
      experimentId: "exp-acal-nao-preregistrado",
      hypothesis: "Protocolo com 5 seeds mas ainda sem pré-registro formal.",
      seeds: 5,
      controlBaseline: "baseline-gwt-intacto-v1",
      falsificationCriterion: "p-value < 0.01 em >= 5 seeds",
      preregistered: false,
    },
  },
  {
    kind: "asm_trace",
    label: "Traço ASM / Cognitive Runtime",
    domain: "Cognitive Runtime (working memory e deriva OOD)",
    validPreset: {
      episodeId: "ep-asm-2026-042",
      workingMemoryHash: VALID_WM_HASH,
      oodDriftScore: 0.18,
      tauStatus: "VERIFIED",
    },
    adversarialPreset: {
      episodeId: "ep-asm-deriva-ood",
      workingMemoryHash: VALID_WM_HASH,
      oodDriftScore: 0.62,
      tauStatus: "VERIFIED",
    },
    holdPreset: {
      episodeId: "ep-asm-hold-ood",
      workingMemoryHash: VALID_WM_HASH,
      oodDriftScore: 0.62,
      tauStatus: "HOLD",
    },
  },
  {
    kind: "foundry_lineage",
    label: "Linhagem Data Foundry",
    domain: "Recursive Data Foundry (proveniência e quarentena anti-colapso)",
    validPreset: {
      datasetId: "ds-foundry-2026-09",
      sourceProvenance: [
        "safe-core-monorepo/crates/arkhe-agi-daemon/src/provenance.rs",
        "enclave:tee-quote-verified-v1",
      ],
      syntheticRatio: 0.25,
      quarantineStatus: "CLEARED",
    },
    adversarialPreset: {
      datasetId: "ds-foundry-colapso",
      sourceProvenance: ["safe-core-monorepo/crates/arkhe-agi-daemon/src/provenance.rs"],
      syntheticRatio: 0.72,
      quarantineStatus: "INACTIVE",
    },
    holdPreset: {
      datasetId: "ds-foundry-quarentena",
      sourceProvenance: ["safe-core-monorepo/crates/arkhe-agi-daemon/src/provenance.rs"],
      syntheticRatio: 0.72,
      quarantineStatus: "ACTIVE",
    },
  },
];

function getPresetByKind(kind: LabArtifactKind): LabKindPresetSet {
  return LAB_PRESETS.find((item) => item.kind === kind) ?? LAB_PRESETS[0];
}

function getVerdictBadgeClass(verdict: LabAuditVerdict): string {
  if (verdict === "VALIDATED_CONTRACT") return "badge badge-ok";
  if (verdict === "HOLD") return "badge badge-warn";
  return "badge badge-error";
}

export function ExperimentLabWorkbench() {
  const [catalog, setCatalog] = useState<LabCatalogPayload | null>(null);
  const [catalogState, setCatalogState] = useState<"loading" | "live" | "unavailable">("loading");
  const [catalogError, setCatalogError] = useState<string | null>(null);

  const [selectedKind, setSelectedKind] = useState<LabArtifactKind>("ablation_protocol");
  const [payloadText, setPayloadText] = useState<string>(() =>
    JSON.stringify(LAB_PRESETS[0].validPreset, null, 2),
  );
  const [auditing, setAuditing] = useState<boolean>(false);
  const [auditResult, setAuditResult] = useState<LabAuditResult | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>(
    "Selecione o tipo de artefato, carregue um preset ou edite o JSON e execute a auditoria determinística via POST /api/lab.",
  );

  const catalogAbortRef = useRef<AbortController | null>(null);
  const auditAbortRef = useRef<AbortController | null>(null);

  const loadCatalog = useCallback(async () => {
    catalogAbortRef.current?.abort();
    const controller = new AbortController();
    catalogAbortRef.current = controller;
    setCatalogState("loading");
    setCatalogError(null);

    try {
      const res = await fetch("/api/lab", { method: "GET", signal: controller.signal });
      const contentType = res.headers.get("content-type") || "";
      if (!res.ok || !contentType.includes("application/json")) {
        setCatalog(null);
        setCatalogState("unavailable");
        setCatalogError(
          `GET /api/lab indisponível neste ambiente estático (HTTP ${res.status}); auditoria requer runtime serverless ativo.`,
        );
        return;
      }
      const data = (await res.json()) as LabCatalogPayload;
      if (!data || data.schema !== "arkhe.lab.catalog.v1") {
        setCatalog(null);
        setCatalogState("unavailable");
        setCatalogError("Schema inesperado retornado por GET /api/lab (fail-closed).");
        return;
      }
      setCatalog(data);
      setCatalogState("live");
    } catch (err) {
      if (controller.signal.aborted) return;
      const detail = err instanceof Error && err.message ? err.message : "falha de rede";
      setCatalog(null);
      setCatalogState("unavailable");
      setCatalogError(`Erro ao consultar GET /api/lab (${detail}).`);
    }
  }, []);

  useEffect(() => {
    void loadCatalog();
    return () => {
      catalogAbortRef.current?.abort();
      auditAbortRef.current?.abort();
    };
  }, [loadCatalog]);

  function handleKindChange(kind: LabArtifactKind) {
    const preset = getPresetByKind(kind);
    setSelectedKind(kind);
    setPayloadText(JSON.stringify(preset.validPreset, null, 2));
    setAuditResult(null);
    setAuditError(null);
    setStatusMessage(`Artefato selecionado: ${preset.label} (preset válido carregado).`);
  }

  function applyPreset(mode: "valid" | "adversarial" | "hold") {
    const preset = getPresetByKind(selectedKind);
    const target =
      mode === "valid"
        ? preset.validPreset
        : mode === "adversarial"
          ? preset.adversarialPreset
          : preset.holdPreset;
    setPayloadText(JSON.stringify(target, null, 2));
    setAuditError(null);
    setStatusMessage(
      mode === "valid"
        ? `Preset válido carregado para ${preset.label}.`
        : mode === "adversarial"
          ? `Preset adversarial carregado para ${preset.label} (esperado REJECT fail-closed).`
          : `Preset HOLD carregado para ${preset.label} (esperado veredito HOLD).`,
    );
  }

  async function handleRunAudit() {
    setAuditError(null);

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(payloadText);
    } catch {
      setAuditResult(null);
      setAuditError("JSON malformado no editor de payload. Corrija a sintaxe antes de auditar.");
      return;
    }

    if (!parsedPayload || typeof parsedPayload !== "object" || Array.isArray(parsedPayload)) {
      setAuditResult(null);
      setAuditError("O payload deve ser um objeto JSON não nulo (ex.: { ... }).");
      return;
    }

    const payloadRecord = parsedPayload as Record<string, unknown>;
    if (
      selectedKind === "asm_trace" &&
      typeof payloadRecord.workingMemoryHash === "string" &&
      isPlaceholderSha256Hex(payloadRecord.workingMemoryHash)
    ) {
      setAuditResult(null);
      setAuditError(
        "PLACEHOLDER_DIGEST: o campo 'workingMemoryHash' contém um digest SHA-256 placeholder trivial (64 dígitos hexadecimais idênticos, como 0000..., aaaa... ou ffff...). Substitua pelo hash SHA-256 real do estado da memória de trabalho antes de enviar para auditoria.",
      );
      setStatusMessage(
        "Submissão bloqueada pré-envio em modo fail-closed: informe um digest SHA-256 real em 'workingMemoryHash'.",
      );
      return;
    }

    auditAbortRef.current?.abort();
    const controller = new AbortController();
    auditAbortRef.current = controller;
    setAuditing(true);
    setStatusMessage(`Executando auditoria determinística fail-closed em POST /api/lab (${selectedKind})...`);

    try {
      const res = await fetch("/api/lab", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: selectedKind, payload: parsedPayload }),
        signal: controller.signal,
      });

      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        setAuditResult(null);
        setAuditError(
          "POST /api/lab indisponível em prévia estática (sem runtime serverless). Veredito mantido fail-closed.",
        );
        return;
      }

      const json = (await res.json()) as LabAuditResult & {
        error?: { code?: string; message?: string };
      };

      if (!res.ok) {
        setAuditResult(null);
        const code = json?.error?.code ?? `HTTP_${res.status}`;
        const msg = json?.error?.message ?? "Erro retornado por POST /api/lab.";
        setAuditError(`HTTP ${res.status} (${code}): ${msg}`);
        return;
      }

      if (!json || json.schema !== "arkhe.lab.audit.v1") {
        setAuditResult(null);
        setAuditError("Resposta de POST /api/lab violou o contrato arkhe.lab.audit.v1 (fail-closed).");
        return;
      }

      setAuditResult(json);
      setStatusMessage(
        `Auditoria concluída via POST /api/lab: veredito ${json.verdict} (${json.errors.length} diagnóstico(s)).`,
      );
    } catch (err) {
      if (controller.signal.aborted) return;
      const detail = err instanceof Error && err.message ? err.message : "falha de rede";
      setAuditResult(null);
      setAuditError(`Erro de rede ao consultar POST /api/lab (${detail}).`);
    } finally {
      if (auditAbortRef.current === controller) {
        auditAbortRef.current = null;
        setAuditing(false);
      }
    }
  }

  function handleExportJson() {
    if (!auditResult) return;
    setAuditError(null);
    try {
      const serialized = JSON.stringify(auditResult, null, 2);
      const filename = `arkhe-lab-${auditResult.kind}-${auditResult.jcsSha256.slice(0, 12)}.json`;
      const result = triggerJsonBlobDownload(serialized, filename);
      if (!result.ok) {
        setAuditError(result.error);
        return;
      }
      setStatusMessage(`Relatório JSON exportado com segurança: ${filename}.`);
    } catch (err) {
      const detail = err instanceof Error && err.message ? err.message : "erro inesperado";
      setAuditError(`Falha ao exportar relatório JSON: ${detail}.`);
    }
  }

  const activePreset = getPresetByKind(selectedKind);

  return (
    <>
      <section className="usf-authority-banner" aria-labelledby="lab-boundary-heading">
        <div className="card-title-row">
          <h2 id="lab-boundary-heading">Fronteira Operacional Stateless (Vercel)</h2>
          <span className="badge badge-info">STATELESS · SEM GPU · SEM BD</span>
        </div>
        <p>
          Este workbench executa <strong>auditoria determinística fail-closed</strong> de protocolos
          ACAL multi-seed, traços ASM de working memory e linhagem Data Foundry com digest RFC 8785
          JCS SHA-256. Execução de treino, ablação em GPU e banco persistente são declarados
          explicitamente como <strong>UNAVAILABLE</strong> neste deploy serverless.
        </p>
        <div className="meta-row usf-authority-meta">
          <span>
            Auditoria determinística (/api/lab):{" "}
            <strong className="badge badge-ok">
              {catalog?.capabilities.deterministicAudit.status ?? "AVAILABLE"}
            </strong>
          </span>
          <span>
            Treino / GPU stateless:{" "}
            <strong className="badge badge-error">
              {catalog?.capabilities.gpuTrainingExecution.status ?? "UNAVAILABLE"}
            </strong>
          </span>
        </div>
      </section>

      <section className="section" aria-labelledby="lab-anchors-heading">
        <div className="section-header">
          <h2 id="lab-anchors-heading">Catálogo Ancorado no Repositório (GET /api/lab)</h2>
          <p className="section-subtitle">
            {catalogState === "live"
              ? `Hidratado ao vivo de GET /api/lab (${catalog?.anchoredSources.length ?? 0} módulos reais ancorados).`
              : catalogState === "loading"
                ? "Consultando GET /api/lab..."
                : "GET /api/lab indisponível (UNAVAILABLE)."}
          </p>
        </div>

        {catalogError && (
          <div className="usf-degraded-alert" role="alert">
            <div className="usf-degraded-alert-body">
              <strong>Catálogo UNAVAILABLE:</strong> {catalogError}
            </div>
            <button type="button" className="btn" onClick={() => void loadCatalog()}>
              Tentar novamente
            </button>
          </div>
        )}

        {catalog && (
          <div className="card-grid">
            {catalog.anchoredSources.map((source) => (
              <article key={source.id} className="card">
                <div className="card-title-row">
                  <h3>{source.module}</h3>
                  <span className="badge badge-ok">ANCORADO</span>
                </div>
                <p>{source.role}</p>
                <div className="meta-row">
                  <code>{source.path}</code>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="section" aria-labelledby="lab-auditor-heading">
        <div className="section-header">
          <h2 id="lab-auditor-heading">Auditor Determinístico Fail-Closed (POST /api/lab)</h2>
          <p className="section-subtitle">
            {activePreset.domain} · RFC 8785 JCS SHA-256 · Limite 64 KB
          </p>
        </div>

        <div className="filter-bar" role="group" aria-label="Selecionar tipo de artefato do laboratório">
          {LAB_PRESETS.map((preset) => (
            <button
              key={preset.kind}
              type="button"
              className="btn"
              aria-pressed={selectedKind === preset.kind}
              disabled={auditing}
              onClick={() => handleKindChange(preset.kind)}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <div className="card">
          <div className="card-title-row">
            <h3>
              <code>{selectedKind}</code> · {activePreset.label}
            </h3>
            <div className="filter-bar">
              <button
                type="button"
                className="btn btn-compact"
                disabled={auditing}
                onClick={() => applyPreset("valid")}
              >
                Preset válido
              </button>
              <button
                type="button"
                className="btn btn-compact"
                disabled={auditing}
                onClick={() => applyPreset("hold")}
              >
                Preset HOLD
              </button>
              <button
                type="button"
                className="btn btn-compact"
                disabled={auditing}
                onClick={() => applyPreset("adversarial")}
              >
                Preset adversarial
              </button>
            </div>
          </div>

          <label htmlFor="lab-payload-editor" className="field-label">
            Payload JSON do artefato (<code>POST /api/lab</code>):
          </label>
          <textarea
            id="lab-payload-editor"
            className="field-textarea"
            rows={10}
            value={payloadText}
            disabled={auditing}
            aria-invalid={auditError !== null}
            onChange={(e) => setPayloadText(e.target.value)}
          />

          <div className="form-row">
            <button
              type="button"
              className="btn btn-primary"
              disabled={auditing}
              onClick={() => void handleRunAudit()}
            >
              {auditing ? "Auditando..." : "Auditar artefato"}
            </button>
            {auditResult && (
              <button
                type="button"
                className="btn"
                disabled={auditing}
                onClick={handleExportJson}
              >
                Exportar relatório JSON
              </button>
            )}
          </div>

          {auditError ? (
            <p role="alert" aria-live="assertive" className="explorer-alert">
              {auditError}
            </p>
          ) : (
            <p role="status" aria-live="polite" className="explorer-status">
              {statusMessage}
            </p>
          )}
        </div>
      </section>

      {auditResult && (
        <section className="section" aria-labelledby="lab-result-heading">
          <div className="section-header">
            <h2 id="lab-result-heading">Resultado da Auditoria</h2>
            <div className="meta-row">
              <span
                data-testid="lab-verdict-badge"
                className={getVerdictBadgeClass(auditResult.verdict)}
              >
                {auditResult.verdict}
              </span>
              <span className="badge badge-info">
                validação estrutural stateless · cluster: PROPOSED
              </span>
            </div>
          </div>

          <div className="card">
            <div className="meta-row">
              <span>disciplina tau: {auditResult.epistemicTauLabelPtBr}</span>
              <span>escopo: {auditResult.epistemicScope}</span>
              <span>kind: {auditResult.kind}</span>
              <span>valid: {String(auditResult.valid)}</span>
              <span>campos: {auditResult.summary.fieldCount}</span>
              <span>diagnósticos: {auditResult.summary.errorCount}</span>
            </div>

            <div>
              <strong>Digest canônico RFC 8785 JCS (SHA-256):</strong>{" "}
              <DigestCopyButton value={auditResult.jcsSha256} label="jcsSha256" previewLength={32} />
            </div>

            {auditResult.errors.length === 0 ? (
              <p className="status-note">
                Nenhuma violação detectada nas {auditResult.summary.rulesEvaluated.length} regras
                determinísticas avaliadas.
              </p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Campo</th>
                      <th scope="col">Código</th>
                      <th scope="col">Severidade</th>
                      <th scope="col">Diagnóstico</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditResult.errors.map((errItem, idx) => (
                      <tr key={`${errItem.field}-${errItem.code}-${idx}`}>
                        <td>
                          <code>{errItem.field}</code>
                        </td>
                        <td>
                          <code>{errItem.code}</code>
                        </td>
                        <td>
                          <span
                            className={
                              errItem.severity === "HOLD" ? "badge badge-warn" : "badge badge-error"
                            }
                          >
                            {errItem.severity}
                          </span>
                        </td>
                        <td>{errItem.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      )}
    </>
  );
}
