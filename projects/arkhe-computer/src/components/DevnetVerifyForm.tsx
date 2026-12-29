import { useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import type {
  ArkheReadOnlyRpcMethod,
  ArkheRpcRequest,
  ArkheVerifyFailClosedResponse,
  ArkheVerifyRequest,
} from "../../lib/contracts";
import {
  blake3Hex,
  compareBlake3Digest,
  isValidBlake3Hex,
} from "../lib/blake3";
import {
  parseJsonResponseSafely,
  validateRpcResponse,
  validateVerifyResponse,
} from "../lib/response-validators";
import {
  buildVerificationReceipt,
  createOperationId,
  serializeVerificationReceipt,
} from "../lib/verify-receipt";
import type {
  Blake3ProofEvidence,
  SolanaDevnetProofEvidence,
} from "../lib/verify-receipt";

const BASE58_SIGNATURE_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;
const MAX_LOCAL_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB

const READ_ONLY_RPC_METHODS: ReadonlyArray<{
  method: ArkheReadOnlyRpcMethod;
  label: string;
  requiresSignature: boolean;
}> = [
  {
    method: "getSignatureStatuses",
    label: "getSignatureStatuses (requer assinatura)",
    requiresSignature: true,
  },
  {
    method: "getTransaction",
    label: "getTransaction (requer assinatura)",
    requiresSignature: true,
  },
  { method: "getHealth", label: "getHealth (saúde do nó)", requiresSignature: false },
  { method: "getSlot", label: "getSlot (slot atual)", requiresSignature: false },
  { method: "getVersion", label: "getVersion (versão RPC)", requiresSignature: false },
  { method: "getBlockHeight", label: "getBlockHeight (altura de bloco)", requiresSignature: false },
  { method: "getEpochInfo", label: "getEpochInfo (época atual)", requiresSignature: false },
];

interface LocalBlake3ComputedState {
  inputKind: "file" | "text";
  inputLabel: string;
  byteLength: number;
  computedDigestHex: string;
}

function buildFailClosedVerifyResponse(
  signature: string,
  reason: string,
): ArkheVerifyFailClosedResponse {
  return {
    schema: "arkhe.verify.v2",
    network: "devnet",
    signature,
    verified: false,
    mode: "offline_fallback",
    epistemicStatus: "HOLD",
    checkedAt: new Date().toISOString(),
    reason,
  };
}

function resolveBlake3BadgeClass(status: Blake3ProofEvidence["status"]): string {
  switch (status) {
    case "MATCH":
      return "badge badge-ok";
    case "MISMATCH":
    case "INVALID":
      return "badge badge-error";
    case "COMPUTED":
      return "badge badge-info";
    default:
      return "badge badge-warn";
  }
}

export function DevnetVerifyForm() {
  const [operationId, setOperationId] = useState<string>(() => createOperationId());
  const [signature, setSignature] = useState<string>("");
  const [rpcMethod, setRpcMethod] = useState<ArkheReadOnlyRpcMethod>("getSignatureStatuses");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorAlert, setErrorAlert] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string>(
    "Informe uma assinatura Base58 da Solana Devnet para verificar via POST /api/verify ou consulte o proxy somente leitura POST /api/rpc.",
  );
  const [responseText, setResponseText] = useState<string>(
    JSON.stringify(
      buildFailClosedVerifyResponse(
        "",
        "Nenhuma verificação executada ainda; estado inicial fail-closed (HOLD).",
      ),
      null,
      2,
    ),
  );

  // Local BLAKE3 state (in-memory only; post-reload history persistence deferred)
  const [blake3TextInput, setBlake3TextInput] = useState<string>("");
  const [expectedBlake3, setExpectedBlake3] = useState<string>("");
  const [blake3Computed, setBlake3Computed] = useState<LocalBlake3ComputedState | null>(null);
  const [blake3Error, setBlake3Error] = useState<string | null>(null);
  const [blake3Hashing, setBlake3Hashing] = useState<boolean>(false);
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);
  const [receiptFeedback, setReceiptFeedback] = useState<string | null>(null);

  // Solana Devnet proof state (explicitly separated from local BLAKE3, C2PA, and MMR)
  const [solanaProofState, setSolanaProofState] = useState<Partial<SolanaDevnetProofEvidence>>({
    mode: "not_run",
    verified: false,
    signature: null,
    checkedAt: null,
    reason: "Nenhuma consulta Solana Devnet executada nesta sessão.",
  });

  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
    };
  }, []);

  const blake3Proof: Blake3ProofEvidence = useMemo(() => {
    if (!blake3Computed) {
      return {
        kind: "BLAKE3_LOCAL_FINGERPRINT",
        algorithm: "BLAKE3-256",
        execution: "client_local",
        status: "NOT_RUN",
        inputKind: null,
        inputLabel: null,
        byteLength: null,
        computedDigestHex: null,
        expectedDigestHex: expectedBlake3.trim() || null,
        comparison: "NOT_RUN",
        note: "Nenhum cálculo local BLAKE3 executado nesta sessão.",
      };
    }

    const trimmedExpected = expectedBlake3.trim();
    const comparison = compareBlake3Digest(blake3Computed.computedDigestHex, trimmedExpected);
    let status: Blake3ProofEvidence["status"] = "COMPUTED";
    let note =
      "Fingerprint BLAKE3-256 calculado localmente no navegador (nenhum digest esperado informado para comparação).";

    if (comparison === "MATCH") {
      status = "MATCH";
      note =
        "MATCH determinístico: o digest BLAKE3-256 calculado localmente coincide exatamente com o digest esperado.";
    } else if (comparison === "MISMATCH") {
      status = "MISMATCH";
      note =
        "MISMATCH determinístico: o digest BLAKE3-256 calculado localmente diverge do digest esperado.";
    } else if (comparison === "INVALID_EXPECTED") {
      status = "INVALID";
      note =
        "Digest esperado inválido: informe exatamente 64 caracteres hexadecimais (BLAKE3-256).";
    }

    return {
      kind: "BLAKE3_LOCAL_FINGERPRINT",
      algorithm: "BLAKE3-256",
      execution: "client_local",
      status,
      inputKind: blake3Computed.inputKind,
      inputLabel: blake3Computed.inputLabel,
      byteLength: blake3Computed.byteLength,
      computedDigestHex: blake3Computed.computedDigestHex,
      expectedDigestHex: isValidBlake3Hex(trimmedExpected)
        ? trimmedExpected.toLowerCase()
        : trimmedExpected || null,
      comparison,
      note,
    };
  }, [blake3Computed, expectedBlake3]);

  const currentReceipt = useMemo(
    () =>
      buildVerificationReceipt({
        operationId,
        blake3: blake3Proof,
        solanaDevnet: solanaProofState,
      }),
    [operationId, blake3Proof, solanaProofState],
  );

  function validateBase58Signature(raw: string): string | null {
    const trimmed = raw.trim();
    if (!trimmed || !BASE58_SIGNATURE_RE.test(trimmed)) {
      return null;
    }
    return trimmed;
  }

  function handleComputeTextBlake3() {
    setBlake3Error(null);
    setCopyFeedback(null);
    setReceiptFeedback(null);

    const bytes = new TextEncoder().encode(blake3TextInput);
    const digest = blake3Hex(bytes);
    setOperationId(createOperationId());
    setBlake3Computed({
      inputKind: "text",
      inputLabel: "Entrada UTF-8 local",
      byteLength: bytes.byteLength,
      computedDigestHex: digest,
    });
  }

  async function handleFileBlake3Change(event: ChangeEvent<HTMLInputElement>) {
    setBlake3Error(null);
    setCopyFeedback(null);
    setReceiptFeedback(null);

    const file = event.target.files?.[0];
    if (!file) {
      return;
    }

    if (file.size > MAX_LOCAL_FILE_BYTES) {
      setBlake3Error(
        `Arquivo excede o limite seguro de 50 MiB (${file.size} bytes). Cálculo local bloqueado (fail-closed).`,
      );
      return;
    }

    setBlake3Hashing(true);
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      const digest = blake3Hex(bytes);
      setOperationId(createOperationId());
      setBlake3Computed({
        inputKind: "file",
        inputLabel: file.name,
        byteLength: bytes.byteLength,
        computedDigestHex: digest,
      });
    } catch {
      setBlake3Error("Falha ao ler arquivo local para cálculo BLAKE3 (fail-closed).");
    } finally {
      setBlake3Hashing(false);
    }
  }

  async function handleCopyBlake3Digest() {
    if (!blake3Proof.computedDigestHex) return;
    try {
      await navigator.clipboard.writeText(blake3Proof.computedDigestHex);
      setCopyFeedback("Digest BLAKE3 copiado.");
    } catch {
      setCopyFeedback("Não foi possível copiar automaticamente; selecione o digest manualmente.");
    }
  }

  function handleDownloadReceipt() {
    const receiptToExport = buildVerificationReceipt({
      operationId,
      blake3: blake3Proof,
      solanaDevnet: solanaProofState,
    });
    const jsonText = serializeVerificationReceipt(receiptToExport);
    const blob = new Blob([jsonText], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `arkhe-verify-receipt-${receiptToExport.operationId}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setReceiptFeedback(
      `Recibo JSON exportado (${receiptToExport.operationId}) com separação explícita de provas.`,
    );
  }

  async function handleCopyReceipt() {
    const receiptToExport = buildVerificationReceipt({
      operationId,
      blake3: blake3Proof,
      solanaDevnet: solanaProofState,
    });
    try {
      await navigator.clipboard.writeText(serializeVerificationReceipt(receiptToExport));
      setReceiptFeedback(`Recibo JSON copiado (${receiptToExport.operationId}).`);
    } catch {
      setReceiptFeedback("Não foi possível copiar o recibo; use o botão Exportar recibo JSON.");
    }
  }

  async function handleVerifySubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorAlert(null);
    setReceiptFeedback(null);

    const trimmed = validateBase58Signature(signature);
    if (!trimmed) {
      const reason =
        "Assinatura Base58 inválida. Informe entre 32 e 88 caracteres Base58 válidos (sem 0, O, I ou l).";
      setErrorAlert(reason);
      setStatusNote("Verificação bloqueada localmente (validação fail-closed).");
      setResponseText(
        JSON.stringify(buildFailClosedVerifyResponse(signature.trim(), reason), null, 2),
      );
      return;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    const nextOpId = createOperationId();
    setOperationId(nextOpId);
    setLoading(true);
    setStatusNote("Consultando POST /api/verify na Solana Devnet...");

    const payload: ArkheVerifyRequest = {
      signature: trimmed,
      network: "devnet",
    };

    try {
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        const reason =
          "Endpoint /api/verify indisponível em prévia estática; fail-closed como não verificado (verified: false).";
        const fallback = buildFailClosedVerifyResponse(trimmed, reason);
        setErrorAlert(reason);
        setStatusNote("Falha de disponibilidade: resultado mantido como verified: false.");
        setResponseText(JSON.stringify(fallback, null, 2));
        setSolanaProofState({
          mode: "offline_fallback",
          verified: false,
          signature: trimmed,
          checkedAt: fallback.checkedAt,
          reason,
        });
        return;
      }

      const parsed = await parseJsonResponseSafely(res, "/api/verify");
      if (!parsed.ok) {
        const fallback = buildFailClosedVerifyResponse(trimmed, parsed.message);
        setErrorAlert(parsed.message);
        setStatusNote("Falha de parse JSON: resultado mantido em fail-closed (HOLD).");
        setResponseText(
          JSON.stringify({ ...fallback, error: { code: parsed.code, message: parsed.message } }, null, 2),
        );
        setSolanaProofState({
          mode: "offline_fallback",
          verified: false,
          signature: trimmed,
          checkedAt: fallback.checkedAt,
          reason: parsed.message,
        });
        return;
      }

      if (!res.ok) {
        const reason = `HTTP ${res.status} ao verificar assinatura em /api/verify; fail-closed como não verificado.`;
        const fallback = buildFailClosedVerifyResponse(trimmed, reason);
        setErrorAlert(reason);
        setStatusNote(`HTTP ${res.status}: verificação rejeitada.`);
        setResponseText(
          JSON.stringify(
            {
              ...fallback,
              upstreamError: parsed.data,
            },
            null,
            2,
          ),
        );
        setSolanaProofState({
          mode: "offline_fallback",
          verified: false,
          signature: trimmed,
          checkedAt: fallback.checkedAt,
          reason,
        });
        return;
      }

      const validation = validateVerifyResponse(parsed.data);
      if (!validation.ok) {
        const fallback = buildFailClosedVerifyResponse(trimmed, validation.message);
        setErrorAlert(validation.message);
        setStatusNote("Falha de validação de schema em /api/verify (fail-closed HOLD).");
        setResponseText(
          JSON.stringify(
            {
              ...fallback,
              error: {
                code: validation.code,
                message: validation.message,
                issues: validation.issues,
              },
            },
            null,
            2,
          ),
        );
        setSolanaProofState({
          mode: "offline_fallback",
          verified: false,
          signature: trimmed,
          checkedAt: fallback.checkedAt,
          reason: validation.message,
        });
        return;
      }

      const verifiedData = validation.data;
      setResponseText(JSON.stringify(verifiedData, null, 2));
      setStatusNote(`HTTP ${res.status}: resposta validada de POST /api/verify (devnet).`);
      setSolanaProofState({
        mode: verifiedData.mode,
        verified: verifiedData.verified,
        signature: verifiedData.signature,
        checkedAt: verifiedData.checkedAt,
        reason:
          verifiedData.reason ??
          (verifiedData.verified
            ? "Assinatura confirmada na Solana Devnet."
            : "Assinatura não confirmada na Solana Devnet."),
      });
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      const reason =
        "Erro de rede ao consultar POST /api/verify; fail-closed como não verificado (verified: false).";
      const fallback = buildFailClosedVerifyResponse(trimmed, reason);
      setErrorAlert(reason);
      setStatusNote("Indisponibilidade de rede: resultado mantido em fail-closed.");
      setResponseText(JSON.stringify(fallback, null, 2));
      setSolanaProofState({
        mode: "offline_fallback",
        verified: false,
        signature: trimmed,
        checkedAt: fallback.checkedAt,
        reason,
      });
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
        setLoading(false);
      }
    }
  }

  async function handleReadOnlyRpc() {
    setErrorAlert(null);

    const methodSpec = READ_ONLY_RPC_METHODS.find((item) => item.method === rpcMethod);
    const trimmed = signature.trim();
    if (methodSpec?.requiresSignature && !validateBase58Signature(trimmed)) {
      const reason = `O método RPC '${rpcMethod}' exige uma assinatura Base58 válida (32 a 88 caracteres).`;
      setErrorAlert(reason);
      setStatusNote("Consulta RPC bloqueada localmente (validação fail-closed).");
      setResponseText(JSON.stringify(buildFailClosedVerifyResponse(trimmed, reason), null, 2));
      return;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setLoading(true);
    setStatusNote(`Consultando POST /api/rpc (${rpcMethod}) na Solana Devnet...`);

    let params: unknown[] = [];
    if (rpcMethod === "getSignatureStatuses") {
      params = [[trimmed], { searchTransactionHistory: true }];
    } else if (rpcMethod === "getTransaction") {
      params = [trimmed, { encoding: "json", maxSupportedTransactionVersion: 0 }];
    }

    const rpcBody: ArkheRpcRequest = {
      jsonrpc: "2.0",
      id: 1,
      method: rpcMethod,
      params,
      network: "devnet",
    };

    try {
      const res = await fetch("/api/rpc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(rpcBody),
        signal: controller.signal,
      });

      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        const reason =
          "Proxy JSON-RPC /api/rpc indisponível em prévia estática; fail-closed como não verificado (verified: false).";
        setErrorAlert(reason);
        setStatusNote("Falha de disponibilidade no proxy /api/rpc.");
        setResponseText(JSON.stringify(buildFailClosedVerifyResponse(trimmed, reason), null, 2));
        return;
      }

      const parsed = await parseJsonResponseSafely(res, "/api/rpc");
      if (!parsed.ok) {
        setErrorAlert(parsed.message);
        setStatusNote("Falha de parse JSON no proxy /api/rpc (fail-closed HOLD).");
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, parsed.message),
              error: { code: parsed.code, message: parsed.message },
            },
            null,
            2,
          ),
        );
        return;
      }

      if (!res.ok) {
        const reason = `HTTP ${res.status} retornado por POST /api/rpc (${rpcMethod}); fail-closed como não verificado.`;
        setErrorAlert(reason);
        setStatusNote(`HTTP ${res.status}: consulta RPC rejeitada.`);
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, reason),
              upstreamError: parsed.data,
            },
            null,
            2,
          ),
        );
        return;
      }

      const validation = validateRpcResponse(parsed.data);
      if (!validation.ok) {
        setErrorAlert(validation.message);
        setStatusNote("Falha de validação de schema em /api/rpc (fail-closed HOLD).");
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, validation.message),
              error: {
                code: validation.code,
                message: validation.message,
                issues: validation.issues,
              },
            },
            null,
            2,
          ),
        );
        return;
      }

      setResponseText(JSON.stringify(validation.data, null, 2));
      setStatusNote(
        `HTTP ${res.status}: resposta validada somente leitura de POST /api/rpc (${rpcMethod}).`,
      );
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      const reason =
        "Erro de rede ao consultar POST /api/rpc; fail-closed como não verificado (verified: false).";
      setErrorAlert(reason);
      setStatusNote("Indisponibilidade de rede no proxy /api/rpc.");
      setResponseText(JSON.stringify(buildFailClosedVerifyResponse(trimmed, reason), null, 2));
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
        setLoading(false);
      }
    }
  }

  return (
    <section className="section" aria-labelledby="devnet-verify-heading">
      <div className="section-header">
        <h2 id="devnet-verify-heading">
          Verificador Local BLAKE3 e Solana Devnet (Somente Leitura)
        </h2>
        <p className="section-subtitle">
          Cálculo local determinístico BLAKE3-256 no navegador, validação fail-closed via{" "}
          <code>POST /api/verify</code> e <code>POST /api/rpc</code>, e exportação de recibo JSON
          com separação explícita de provas.
        </p>
      </div>

      <div className="card verify-local-card">
        <div className="card-title-row">
          <h3>Fingerprint BLAKE3-256 Local (Navegador)</h3>
          <span className={resolveBlake3BadgeClass(blake3Proof.status)}>{blake3Proof.status}</span>
        </div>

        <div className="verify-blake3-grid">
          <div className="verify-field">
            <label htmlFor="blake3-file-input">Arquivo local (máx. 50 MiB, processado apenas no navegador):</label>
            <input
              id="blake3-file-input"
              type="file"
              className="field-input field-input-full"
              disabled={blake3Hashing}
              onChange={handleFileBlake3Change}
            />
            <span className="field-hint">
              Nenhum byte é enviado ao servidor. O hash BLAKE3-256 é calculado localmente.
            </span>
          </div>

          <div className="verify-field">
            <label htmlFor="blake3-expected-input">
              Digest BLAKE3 esperado (64 hex, opcional para MATCH/MISMATCH):
            </label>
            <input
              id="blake3-expected-input"
              type="text"
              className="field-input field-input-full"
              placeholder="Ex.: af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
              value={expectedBlake3}
              aria-invalid={blake3Proof.comparison === "INVALID_EXPECTED"}
              onChange={(e) => setExpectedBlake3(e.target.value)}
            />
            <span className="field-hint">
              Comparação determinística em tempo constante para <code>MATCH</code> ou{" "}
              <code>MISMATCH</code>.
            </span>
          </div>
        </div>

        <div className="verify-field verify-field-spaced">
          <label htmlFor="blake3-text-input">Ou texto UTF-8 para cálculo BLAKE3 local:</label>
          <textarea
            id="blake3-text-input"
            className="field-textarea"
            placeholder="Informe texto UTF-8 (ou deixe vazio para testar o vetor canônico vazio)..."
            value={blake3TextInput}
            onChange={(e) => setBlake3TextInput(e.target.value)}
          />
        </div>

        <div className="form-row form-row-spaced">
          <button
            type="button"
            className="btn btn-primary"
            disabled={blake3Hashing}
            onClick={handleComputeTextBlake3}
          >
            {blake3Hashing ? "Calculando BLAKE3..." : "Calcular BLAKE3 local"}
          </button>

          {blake3Proof.computedDigestHex && (
            <button type="button" className="btn" onClick={handleCopyBlake3Digest}>
              Copiar digest BLAKE3
            </button>
          )}
        </div>

        {blake3Error && (
          <p role="alert" className="alert-error">
            {blake3Error}
          </p>
        )}

        {blake3Proof.computedDigestHex && (
          <div className="verify-digest-box" role="status" aria-live="polite">
            <div className="digest-copy">
              <strong>BLAKE3-256:</strong>
              <code className="digest-copy-value">{blake3Proof.computedDigestHex}</code>
            </div>
            <p className="field-hint">
              Origem: <code>{blake3Proof.inputLabel}</code> ({blake3Proof.byteLength} bytes) ·
              Comparação: <strong>{blake3Proof.comparison}</strong> · {blake3Proof.note}
            </p>
            {copyFeedback && <p className="digest-feedback-ok">{copyFeedback}</p>}
          </div>
        )}
      </div>

      <div className="card verify-proofs-card">
        <div className="card-title-row">
          <h3>Separação Explícita de Provas e Recibo JSON</h3>
          <span className="badge badge-warn">OperationID: {operationId}</span>
        </div>

        <div className="proof-grid" aria-label="Separação de provas verificáveis">
          <article className="proof-item">
            <div className="card-title-row">
              <h4>1. BLAKE3 Local</h4>
              <span className={resolveBlake3BadgeClass(blake3Proof.status)}>
                {blake3Proof.status}
              </span>
            </div>
            <p className="field-hint">{blake3Proof.note}</p>
          </article>

          <article className="proof-item">
            <div className="card-title-row">
              <h4>2. Solana Devnet</h4>
              <span
                className={
                  currentReceipt.proofs.solanaDevnet.status === "VERIFIED"
                    ? "badge badge-ok"
                    : "badge badge-warn"
                }
              >
                {currentReceipt.proofs.solanaDevnet.status}
              </span>
            </div>
            <p className="field-hint">
              epistemicStatus: <code>{currentReceipt.proofs.solanaDevnet.epistemicStatus}</code> ·{" "}
              {currentReceipt.proofs.solanaDevnet.reason}
            </p>
          </article>

          <article className="proof-item">
            <div className="card-title-row">
              <h4>3. Manifesto C2PA</h4>
              <span className="badge badge-warn">UNAVAILABLE</span>
            </div>
            <p className="field-hint">{currentReceipt.proofs.c2pa.reason}</p>
          </article>

          <article className="proof-item">
            <div className="card-title-row">
              <h4>4. Prova MMR</h4>
              <span className="badge badge-warn">UNAVAILABLE</span>
            </div>
            <p className="field-hint">{currentReceipt.proofs.mmr.reason}</p>
          </article>
        </div>

        <div className="form-row form-row-spaced">
          <button type="button" className="btn btn-primary" onClick={handleDownloadReceipt}>
            Exportar recibo JSON
          </button>
          <button type="button" className="btn" onClick={handleCopyReceipt}>
            Copiar recibo JSON
          </button>
        </div>

        {receiptFeedback && (
          <p role="status" aria-live="polite" className="status-note">
            {receiptFeedback}
          </p>
        )}
      </div>

      <div className="card">
        <form onSubmit={handleVerifySubmit} noValidate>
          <div className="verify-form-grid">
            <div className="verify-field">
              <label htmlFor="devnet-signature-input">Assinatura da transação (Base58):</label>
              <input
                id="devnet-signature-input"
                type="text"
                className="field-input"
                placeholder="Ex.: 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp..."
                value={signature}
                disabled={loading}
                aria-invalid={Boolean(errorAlert)}
                aria-describedby="devnet-signature-hint"
                onChange={(e) => {
                  setSignature(e.target.value);
                  if (errorAlert) setErrorAlert(null);
                }}
              />
              <span id="devnet-signature-hint" className="field-hint">
                32 a 88 caracteres Base58 (sem <code>0</code>, <code>O</code>, <code>I</code> ou{" "}
                <code>l</code>). Validada localmente antes do envio.
              </span>
            </div>

            <div className="verify-field">
              <label htmlFor="devnet-network-select">Rede Solana (travada):</label>
              <select
                id="devnet-network-select"
                className="field-select"
                value="devnet"
                disabled
                aria-readonly="true"
              >
                <option value="devnet">devnet (somente leitura)</option>
              </select>
            </div>
          </div>

          <div className="form-row form-row-spaced">
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Verificando..." : "Verificar recibo (POST /api/verify)"}
            </button>

            <label htmlFor="devnet-rpc-method-select">Método RPC:</label>
            <select
              id="devnet-rpc-method-select"
              className="field-select"
              value={rpcMethod}
              disabled={loading}
              onChange={(e) => setRpcMethod(e.target.value as ArkheReadOnlyRpcMethod)}
            >
              {READ_ONLY_RPC_METHODS.map((item) => (
                <option key={item.method} value={item.method}>
                  {item.label}
                </option>
              ))}
            </select>

            <button
              type="button"
              className="btn"
              disabled={loading}
              onClick={handleReadOnlyRpc}
            >
              {loading ? "Consultando..." : "Consultar RPC (POST /api/rpc)"}
            </button>
          </div>
        </form>

        {errorAlert && (
          <p role="alert" className="alert-error">
            {errorAlert}
          </p>
        )}

        <p role="status" aria-live="polite" className="status-note">
          {statusNote}
        </p>

        <pre className="code-panel">
          <code>{responseText}</code>
        </pre>
      </div>
    </section>
  );
}
