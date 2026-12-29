import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type {
  ArkheReadOnlyRpcMethod,
  ArkheRpcRequest,
  ArkheVerifyFailClosedResponse,
  ArkheVerifyRequest,
} from "../../lib/contracts";
import {
  safeParseJsonResponse,
  validateApiErrorResponse,
  validateRpcApiResponse,
  validateVerifyApiResponse,
} from "../lib/api-schemas.ts";

const BASE58_SIGNATURE_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;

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

export function DevnetVerifyForm() {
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
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
    };
  }, []);

  function validateBase58Signature(raw: string): string | null {
    const trimmed = raw.trim();
    if (!trimmed || !BASE58_SIGNATURE_RE.test(trimmed)) {
      return null;
    }
    return trimmed;
  }

  async function handleVerifySubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorAlert(null);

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
        setErrorAlert(reason);
        setStatusNote("Falha de disponibilidade: resultado mantido como verified: false.");
        setResponseText(JSON.stringify(buildFailClosedVerifyResponse(trimmed, reason), null, 2));
        return;
      }

      const parsed = await safeParseJsonResponse(res, "/api/verify");
      if (!parsed.ok) {
        setErrorAlert(parsed.message);
        setStatusNote("DEGRADED: JSON malformado retornado por POST /api/verify (fail-closed).");
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, parsed.message),
              schemaStatus: parsed.status,
              schemaCode: parsed.code,
              schemaViolations: parsed.violations,
            },
            null,
            2,
          ),
        );
        return;
      }

      if (!res.ok) {
        const errCheck = validateApiErrorResponse(parsed.data, "/api/verify");
        const reason = errCheck.ok
          ? `HTTP ${res.status} (${errCheck.data.error.code}): ${errCheck.data.error.message}`
          : `HTTP ${res.status} em /api/verify com payload de erro malformado (DEGRADED): ${errCheck.message}`;
        setErrorAlert(reason);
        setStatusNote(`HTTP ${res.status}: verificação rejeitada.`);
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, reason),
              schemaStatus: errCheck.ok ? "ERROR" : errCheck.status,
              upstreamError: parsed.data,
            },
            null,
            2,
          ),
        );
        return;
      }

      const validated = validateVerifyApiResponse(parsed.data);
      if (!validated.ok) {
        setErrorAlert(validated.message);
        setStatusNote("DEGRADED: resposta de POST /api/verify violou o schema em runtime.");
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, validated.message),
              schemaStatus: validated.status,
              schemaCode: validated.code,
              schemaViolations: validated.violations,
              rawPayload: parsed.data,
            },
            null,
            2,
          ),
        );
        return;
      }

      setResponseText(JSON.stringify(validated.data, null, 2));
      setStatusNote(`HTTP ${res.status}: resposta de POST /api/verify (devnet).`);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      const reason =
        "Erro de rede ao consultar POST /api/verify; fail-closed como não verificado (verified: false).";
      setErrorAlert(reason);
      setStatusNote("Indisponibilidade de rede: resultado mantido em fail-closed.");
      setResponseText(JSON.stringify(buildFailClosedVerifyResponse(trimmed, reason), null, 2));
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

      const parsed = await safeParseJsonResponse(res, "/api/rpc");
      if (!parsed.ok) {
        setErrorAlert(parsed.message);
        setStatusNote(`DEGRADED: JSON malformado retornado por POST /api/rpc (${rpcMethod}).`);
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, parsed.message),
              schemaStatus: parsed.status,
              schemaCode: parsed.code,
              schemaViolations: parsed.violations,
            },
            null,
            2,
          ),
        );
        return;
      }

      if (!res.ok) {
        const errCheck = validateApiErrorResponse(parsed.data, "/api/rpc");
        const reason = errCheck.ok
          ? `HTTP ${res.status} (${errCheck.data.error.code}): ${errCheck.data.error.message}`
          : `HTTP ${res.status} em /api/rpc (${rpcMethod}) com erro malformado (DEGRADED): ${errCheck.message}`;
        setErrorAlert(reason);
        setStatusNote(`HTTP ${res.status}: consulta RPC rejeitada.`);
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, reason),
              schemaStatus: errCheck.ok ? "ERROR" : errCheck.status,
              upstreamError: parsed.data,
            },
            null,
            2,
          ),
        );
        return;
      }

      const validated = validateRpcApiResponse(parsed.data);
      if (!validated.ok) {
        setErrorAlert(validated.message);
        setStatusNote(`DEGRADED: resposta de POST /api/rpc (${rpcMethod}) violou o schema JSON-RPC 2.0.`);
        setResponseText(
          JSON.stringify(
            {
              ...buildFailClosedVerifyResponse(trimmed, validated.message),
              schemaStatus: validated.status,
              schemaCode: validated.code,
              schemaViolations: validated.violations,
              rawPayload: parsed.data,
            },
            null,
            2,
          ),
        );
        return;
      }

      setResponseText(JSON.stringify(validated.data, null, 2));
      setStatusNote(`HTTP ${res.status}: resposta somente leitura de POST /api/rpc (${rpcMethod}).`);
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
        <h2 id="devnet-verify-heading">Verificador Solana Devnet (Somente Leitura)</h2>
        <p className="section-subtitle">
          Validação fail-closed de recibos via <code>POST /api/verify</code> e consultas somente leitura via{" "}
          <code>POST /api/rpc</code>.
        </p>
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

        <pre className="code-panel" tabIndex={0}>
          <code>{responseText}</code>
        </pre>
      </div>
    </section>
  );
}
