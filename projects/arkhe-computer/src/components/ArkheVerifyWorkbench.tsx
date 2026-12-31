import { useEffect, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import {
  safeParseJsonResponse,
  validateApiErrorResponse,
  validateVerifyApiResponse,
} from "../lib/api-schemas.ts";
import {
  MAX_VERIFY_FILE_BYTES,
  compareBlake3Digests,
  formatBytes,
  hashFileInChunksBlake3,
  normalizeExpectedBlake3,
  validateVerifyFile,
  type HashProgress,
} from "../lib/blake3.ts";
import {
  buildDefaultSolanaEvidence,
  clearReceiptHistory,
  createVerifyReceipt,
  loadReceiptHistory,
  saveReceiptToHistory,
  serializeReceiptJson,
  type ArkheVerifyReceipt,
  type ArkheVerifySolanaEvidence,
} from "../lib/verify-receipts.ts";
import { JSON_BLOB_MIME_TYPE, triggerBlobDownload } from "../lib/blob-download.ts";

const BASE58_SIGNATURE_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;

function getLayerBadgeClass(availability: string, status: string): string {
  if (availability === "UNAVAILABLE" || status === "UNAVAILABLE") {
    return "badge";
  }
  if (status === "MATCH" || status === "COMPUTED" || status === "VERIFIED") {
    return "badge badge-ok";
  }
  if (status === "MISMATCH" || status === "DEGRADED") {
    return "badge badge-error";
  }
  if (status === "NOT_VERIFIED") {
    return "badge badge-warn";
  }
  return "badge badge-info";
}

function getVerdictBadgeClass(verdict: ArkheVerifyReceipt["comparisonVerdict"]): string {
  if (verdict === "MATCH") return "badge badge-ok";
  if (verdict === "MISMATCH") return "badge badge-error";
  return "badge badge-info";
}

function getTauBadgeClass(label: ArkheVerifyReceipt["epistemicTauLabelPtBr"]): string {
  if (label === "CONFIRMADO") return "badge badge-ok";
  if (label === "HIPÓTESE" || label === "NÃO ENCONTRADO") return "badge badge-warn";
  return "badge badge-info";
}

function getScopeBadgeClass(scope: ArkheVerifyReceipt["epistemicScope"]): string {
  if (scope === "LOCAL_AND_DEVNET_VERIFIED") return "badge badge-ok";
  if (scope === "LOCAL_BLAKE3_ONLY") return "badge badge-info";
  return "badge badge-warn";
}

export function ArkheVerifyWorkbench() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [expectedDigest, setExpectedDigest] = useState<string>("");
  const [devnetSignature, setDevnetSignature] = useState<string>("");
  const [running, setRunning] = useState<boolean>(false);
  const [progress, setProgress] = useState<HashProgress | null>(null);
  const [errorAlert, setErrorAlert] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string>(
    "Selecione um arquivo local (limite 50 MiB) para calcular BLAKE3 no navegador e gerar um recibo verificável persistente.",
  );
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);

  const [history, setHistory] = useState<ArkheVerifyReceipt[]>(() => {
    const loaded = loadReceiptHistory();
    return loaded.receipts;
  });
  const [storageWarning, setStorageWarning] = useState<string | null>(() => {
    const loaded = loadReceiptHistory();
    return loaded.ok ? null : loaded.error;
  });
  const [activeReceipt, setActiveReceipt] = useState<ArkheVerifyReceipt | null>(() => {
    const loaded = loadReceiptHistory();
    return loaded.receipts[0] ?? null;
  });

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    setErrorAlert(null);
    setActionFeedback(null);
    setProgress(null);

    const file = event.target.files?.[0] ?? null;
    if (!file) {
      setSelectedFile(null);
      return;
    }

    const validation = validateVerifyFile(file, MAX_VERIFY_FILE_BYTES);
    if (!validation.ok) {
      setSelectedFile(null);
      setErrorAlert(validation.message);
      setStatusNote("Arquivo rejeitado antes do hashing (validação fail-closed).");
      return;
    }

    setSelectedFile(file);
    setStatusNote(
      `Arquivo pronto para hashing local BLAKE3: ${file.name} (${formatBytes(file.size)}).`,
    );
  }

  async function verifyOptionalSolanaSignature(
    trimmedSig: string,
    signal: AbortSignal,
  ): Promise<ArkheVerifySolanaEvidence> {
    if (!trimmedSig) {
      return buildDefaultSolanaEvidence();
    }

    try {
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ signature: trimmedSig, network: "devnet" }),
        signal,
      });

      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        return {
          provided: true,
          signature: trimmedSig,
          status: "NOT_VERIFIED",
          mode: "offline_fallback",
          reason:
            "Endpoint /api/verify indisponível em prévia estática; fail-closed como NOT_VERIFIED.",
          checkedAtUtc: new Date().toISOString(),
        };
      }

      const parsedJson = await safeParseJsonResponse(res, "/api/verify");
      if (!parsedJson.ok) {
        return {
          provided: true,
          signature: trimmedSig,
          status: "DEGRADED",
          mode: "schema_error",
          reason: parsedJson.message,
          checkedAtUtc: new Date().toISOString(),
        };
      }

      if (!res.ok) {
        const errSchema = validateApiErrorResponse(parsedJson.data, "/api/verify");
        const detail = errSchema.ok
          ? `${errSchema.data.error.code}: ${errSchema.data.error.message}`
          : errSchema.message;
        return {
          provided: true,
          signature: trimmedSig,
          status: "DEGRADED",
          mode: "schema_error",
          reason: `HTTP ${res.status} em /api/verify (${detail}); fail-closed.`,
          checkedAtUtc: new Date().toISOString(),
        };
      }

      const validated = validateVerifyApiResponse(parsedJson.data);
      if (!validated.ok) {
        return {
          provided: true,
          signature: trimmedSig,
          status: "DEGRADED",
          mode: "schema_error",
          reason: validated.message,
          checkedAtUtc: new Date().toISOString(),
        };
      }

      return {
        provided: true,
        signature: validated.data.signature,
        status: validated.data.verified ? "VERIFIED" : "NOT_VERIFIED",
        mode: validated.data.mode,
        reason:
          validated.data.reason ??
          (validated.data.verified
            ? "Assinatura confirmada na Solana Devnet via POST /api/verify."
            : "Assinatura não confirmada na Solana Devnet."),
        checkedAtUtc: validated.data.checkedAt,
      };
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw err;
      }
      return {
        provided: true,
        signature: trimmedSig,
        status: "NOT_VERIFIED",
        mode: "offline_fallback",
        reason: "Erro de rede ao consultar POST /api/verify; fail-closed como NOT_VERIFIED.",
        checkedAtUtc: new Date().toISOString(),
      };
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorAlert(null);
    setActionFeedback(null);

    if (!selectedFile) {
      setErrorAlert("Selecione um arquivo real antes de executar a verificação BLAKE3.");
      setStatusNote("Verificação bloqueada: nenhum arquivo selecionado.");
      return;
    }

    const fileCheck = validateVerifyFile(selectedFile, MAX_VERIFY_FILE_BYTES);
    if (!fileCheck.ok) {
      setErrorAlert(fileCheck.message);
      setStatusNote("Arquivo rejeitado pelo limite fail-closed de 50 MiB.");
      return;
    }

    const expectedCheck = normalizeExpectedBlake3(expectedDigest);
    if (!expectedCheck.ok) {
      setErrorAlert(expectedCheck.message);
      setStatusNote(
        expectedCheck.code === "PLACEHOLDER_DIGEST"
          ? "Digest BLAKE3 esperado rejeitado (placeholder trivial bloqueado em modo fail-closed)."
          : "Digest BLAKE3 esperado rejeitado (formato hex 64 caracteres inválido).",
      );
      return;
    }

    const trimmedSig = devnetSignature.trim();
    if (trimmedSig && !BASE58_SIGNATURE_RE.test(trimmedSig)) {
      setErrorAlert(
        "Assinatura Solana Devnet inválida. Informe entre 32 e 88 caracteres Base58 válidos ou deixe o campo vazio.",
      );
      setStatusNote("Assinatura Solana Devnet rejeitada localmente (fail-closed).");
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setRunning(true);
    setProgress({ loadedBytes: 0, totalBytes: selectedFile.size, percent: 0 });
    setStatusNote(`Calculando BLAKE3 localmente em chunks para ${selectedFile.name}...`);

    try {
      const computedHex = await hashFileInChunksBlake3(selectedFile, {
        maxBytes: MAX_VERIFY_FILE_BYTES,
        signal: controller.signal,
        onProgress: (nextProgress) => {
          setProgress(nextProgress);
        },
      });

      const comparison = compareBlake3Digests(computedHex, expectedDigest);
      if (!comparison.ok) {
        setErrorAlert(comparison.message);
        setStatusNote("Falha na comparação de digest BLAKE3.");
        return;
      }

      if (trimmedSig) {
        setStatusNote("Consultando camada Solana Devnet via POST /api/verify...");
      }
      const solanaEvidence = await verifyOptionalSolanaSignature(
        trimmedSig,
        controller.signal,
      );

      const receipt = createVerifyReceipt({
        fileName: selectedFile.name,
        fileSizeBytes: selectedFile.size,
        fileMimeType: selectedFile.type || "application/octet-stream",
        blake3Hex: computedHex,
        expectedBlake3Hex: comparison.expectedHex,
        comparisonVerdict: comparison.verdict,
        solanaDevnet: solanaEvidence,
      });

      const persisted = saveReceiptToHistory(receipt);
      setHistory(persisted.receipts);
      setActiveReceipt(receipt);
      setStorageWarning(persisted.ok ? null : persisted.error);

      if (solanaEvidence.status === "DEGRADED") {
        setErrorAlert(solanaEvidence.reason);
      }

      setStatusNote(
        `Recibo ${receipt.operationId} gerado com BLAKE3 local (${comparison.verdict}) · escopo ${receipt.epistemicScope} · disciplina tau ${receipt.epistemicTauLabelPtBr}.`,
      );
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      const msg =
        err instanceof Error
          ? err.message
          : "Falha inesperada durante o cálculo BLAKE3 local.";
      setErrorAlert(msg);
      setStatusNote("Verificação interrompida em modo fail-closed.");
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setRunning(false);
      }
    }
  }

  async function handleCopyText(text: string, label: string) {
    setActionFeedback(null);
    if (typeof navigator === "undefined" || !navigator.clipboard?.writeText) {
      setActionFeedback(`Área de transferência indisponível para copiar ${label}.`);
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      setActionFeedback(`${label} copiado para a área de transferência.`);
    } catch {
      setActionFeedback(`Não foi possível copiar ${label} (permissão negada).`);
    }
  }

  function handleExportJson(receipt: ArkheVerifyReceipt) {
    setActionFeedback(null);
    setErrorAlert(null);
    const json = serializeReceiptJson(receipt);
    const result = triggerBlobDownload(
      json,
      `arkhe-verify-${receipt.operationId}.json`,
      JSON_BLOB_MIME_TYPE,
    );
    if (!result.ok) {
      setErrorAlert(result.error);
      return;
    }
    setActionFeedback(`Recibo ${receipt.operationId} exportado em JSON.`);
  }

  function handleClearHistory() {
    const result = clearReceiptHistory();
    if (!result.ok) {
      setStorageWarning(result.error);
      return;
    }
    setHistory([]);
    setActiveReceipt(null);
    setStorageWarning(null);
    setActionFeedback("Histórico local de recibos limpo com sucesso.");
    setStatusNote("Histórico local vazio. Envie um arquivo para gerar um novo recibo BLAKE3.");
  }

  return (
    <section className="section" aria-labelledby="arkhe-verify-workbench-heading">
      <div className="section-header">
        <h2 id="arkhe-verify-workbench-heading">
          Arkhe Verify: Hashing Local BLAKE3 e Recibos Persistentes
        </h2>
        <p className="section-subtitle">
          Cálculo local em JavaScript puro compatível com CSP estrita, separação explícita de
          camadas criptográficas e persistência local verificável.
        </p>
      </div>

      <div className="card section-block">
        <form onSubmit={handleSubmit} noValidate>
          <div className="verify-workbench-grid">
            <div className="verify-field">
              <label htmlFor="verify-file-input">Arquivo local para hashing BLAKE3:</label>
              <input
                id="verify-file-input"
                type="file"
                className="field-input field-input-full"
                disabled={running}
                aria-describedby="verify-file-hint"
                onChange={handleFileChange}
              />
              <span id="verify-file-hint" className="field-hint">
                Limite máximo: {formatBytes(MAX_VERIFY_FILE_BYTES)} (rejeição fail-closed acima do
                limite). Leitura em chunks no navegador; o arquivo nunca é enviado ao servidor.
              </span>
            </div>

            <div className="verify-field">
              <label htmlFor="verify-expected-blake3">
                Digest BLAKE3 esperado (opcional, 64 hex):
              </label>
              <input
                id="verify-expected-blake3"
                type="text"
                className="field-input field-input-full"
                placeholder="Ex.: af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
                value={expectedDigest}
                disabled={running}
                aria-describedby="verify-expected-hint"
                onChange={(e) => {
                  setExpectedDigest(e.target.value);
                  if (errorAlert) setErrorAlert(null);
                }}
              />
              <span id="verify-expected-hint" className="field-hint">
                Normalizado para minúsculas (64 caracteres hex). Produz veredito explícito{" "}
                <code>MATCH</code> ou <code>MISMATCH</code>.
              </span>
            </div>

            <div className="verify-field">
              <label htmlFor="verify-devnet-signature">
                Assinatura Solana Devnet (opcional, Base58):
              </label>
              <input
                id="verify-devnet-signature"
                type="text"
                className="field-input field-input-full"
                placeholder="Opcional: 32 a 88 caracteres Base58"
                value={devnetSignature}
                disabled={running}
                aria-describedby="verify-devnet-sig-hint"
                onChange={(e) => {
                  setDevnetSignature(e.target.value);
                  if (errorAlert) setErrorAlert(null);
                }}
              />
              <span id="verify-devnet-sig-hint" className="field-hint">
                Quando preenchida, consulta <code>POST /api/verify</code> com validação de schema
                em runtime.
              </span>
            </div>
          </div>

          <div className="form-row form-row-spaced">
            <button type="submit" className="btn btn-primary" disabled={running}>
              {running ? "Calculando BLAKE3..." : "Calcular BLAKE3 e gerar recibo"}
            </button>
            {history.length > 0 && (
              <button
                type="button"
                className="btn"
                disabled={running}
                onClick={handleClearHistory}
              >
                Limpar histórico local ({history.length})
              </button>
            )}
          </div>
        </form>

        {progress && (
          <div className="verify-progress-wrap">
            <div className="meta-row">
              <span>Progresso BLAKE3: {progress.percent}%</span>
              <span>
                {formatBytes(progress.loadedBytes)} / {formatBytes(progress.totalBytes)}
              </span>
            </div>
            <progress
              className="verify-progress"
              value={progress.percent}
              max={100}
              aria-label="Progresso do hashing BLAKE3 local"
            />
          </div>
        )}

        {errorAlert && (
          <p role="alert" className="alert-error">
            {errorAlert}
          </p>
        )}

        {storageWarning && (
          <p role="alert" className="alert-error">
            {storageWarning}
          </p>
        )}

        <p role="status" aria-live="polite" className="status-note">
          {statusNote}
        </p>

        {actionFeedback && (
          <p role="status" aria-live="polite" className="digest-feedback-ok">
            {actionFeedback}
          </p>
        )}
      </div>

      {activeReceipt && (
        <article
          className="card section-block"
          aria-labelledby="active-receipt-heading"
          data-testid="arkhe-verify-receipt"
        >
          <div className="card-title-row">
            <div>
              <h3 id="active-receipt-heading">Recibo Verificável: {activeReceipt.operationId}</h3>
              <p className="field-hint">
                Schema <code>{activeReceipt.schema}</code> · UTC{" "}
                <span className="tabular-value">{activeReceipt.createdAtUtc}</span>
              </p>
            </div>
            <span
              className={getVerdictBadgeClass(activeReceipt.comparisonVerdict)}
              data-testid="verify-comparison-verdict"
            >
              {activeReceipt.comparisonVerdict}
            </span>
          </div>

          <div className="meta-row">
            <span>Arquivo: {activeReceipt.file.name}</span>
            <span>Tamanho: {formatBytes(activeReceipt.file.sizeBytes)}</span>
            <span>Tipo: {activeReceipt.file.mimeType}</span>
          </div>

          <div className="meta-row">
            <span data-testid="verify-epistemic-status">
              epistemicStatus: <code>{activeReceipt.epistemicStatus}</code>
            </span>
            <span data-testid="verify-epistemic-tau">
              disciplina tau:{" "}
              <span className={getTauBadgeClass(activeReceipt.epistemicTauLabelPtBr)}>
                {activeReceipt.epistemicTauLabelPtBr}
              </span>
            </span>
            <span data-testid="verify-epistemic-scope">
              escopo epistêmico:{" "}
              <span className={getScopeBadgeClass(activeReceipt.epistemicScope)}>
                {activeReceipt.epistemicScope}
              </span>
            </span>
          </div>

          <div className="verify-digest-box">
            <span className="kpi-label">Digest BLAKE3-256 calculado localmente:</span>
            <code className="digest-copy-value" data-testid="verify-computed-blake3">
              {activeReceipt.blake3Hex}
            </code>
          </div>

          {activeReceipt.expectedBlake3Hex && (
            <div className="verify-digest-box">
              <span className="kpi-label">Digest BLAKE3-256 esperado:</span>
              <code className="digest-copy-value" data-testid="verify-expected-blake3-display">
                {activeReceipt.expectedBlake3Hex}
              </code>
            </div>
          )}

          <div className="table-wrap">
            <table aria-label="Camadas criptográficas independentes do recibo">
              <thead>
                <tr>
                  <th scope="col">Camada Criptográfica</th>
                  <th scope="col">Disponibilidade</th>
                  <th scope="col">Status</th>
                  <th scope="col">Evidência / Limite</th>
                </tr>
              </thead>
              <tbody>
                {activeReceipt.layers.map((layer) => (
                  <tr key={layer.id} data-testid={`verify-layer-${layer.id}`}>
                    <td>
                      <strong>{layer.label}</strong>
                    </td>
                    <td>
                      <span
                        className={
                          layer.availability === "AVAILABLE" ? "badge badge-info" : "badge"
                        }
                      >
                        {layer.availability}
                      </span>
                    </td>
                    <td>
                      <span className={getLayerBadgeClass(layer.availability, layer.status)}>
                        {layer.status}
                      </span>
                    </td>
                    <td>{layer.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="form-row">
            <button
              type="button"
              className="btn"
              onClick={() => handleCopyText(activeReceipt.blake3Hex, "Digest BLAKE3")}
            >
              Copiar digest BLAKE3
            </button>
            <button
              type="button"
              className="btn"
              onClick={() =>
                handleCopyText(serializeReceiptJson(activeReceipt), "Recibo JSON")
              }
            >
              Copiar recibo JSON
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => handleExportJson(activeReceipt)}
            >
              Exportar recibo JSON
            </button>
          </div>

          <details className="details-box">
            <summary>Inspecionar JSON canônico do recibo</summary>
            <pre className="code-panel" tabIndex={0}>
              <code>{serializeReceiptJson(activeReceipt)}</code>
            </pre>
          </details>
        </article>
      )}

      {history.length > 0 && (
        <section className="card" aria-labelledby="receipt-history-heading">
          <div className="card-title-row">
            <h3 id="receipt-history-heading">
              Histórico Local de Recibos ({history.length})
            </h3>
            <span className="badge badge-info">Persistência localStorage v1</span>
          </div>
          <div className="verify-history-list" role="list">
            {history.map((item) => {
              const isSelected = activeReceipt?.operationId === item.operationId;
              return (
                <div key={item.operationId} role="listitem" className="verify-history-item">
                  <button
                    type="button"
                    className="endpoint-btn"
                    aria-pressed={isSelected}
                    onClick={() => setActiveReceipt(item)}
                  >
                    <div className="card-title-row">
                      <strong>{item.operationId}</strong>
                      <span className={getVerdictBadgeClass(item.comparisonVerdict)}>
                        {item.comparisonVerdict}
                      </span>
                    </div>
                    <div className="meta-row">
                      <span>{item.file.name}</span>
                      <span>{formatBytes(item.file.sizeBytes)}</span>
                      <span>{item.epistemicScope}</span>
                      <span>{item.epistemicTauLabelPtBr}</span>
                      <span>{item.createdAtUtc}</span>
                    </div>
                  </button>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </section>
  );
}
