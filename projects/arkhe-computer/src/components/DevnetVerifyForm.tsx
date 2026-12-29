import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type {
  ArkheChainInspectKind,
  ArkheChainInspectResponse,
  ArkheReadOnlyRpcMethod,
  ArkheRpcRequest,
  ArkheVerifyFailClosedResponse,
  ArkheVerifyRequest,
} from "../../lib/contracts";
import { CHAIN_INSPECT_SAMPLES, isChainInspectResponse } from "../data/snapshot";
import {
  safeParseJsonResponse,
  validateApiErrorResponse,
  validateRpcApiResponse,
  validateVerifyApiResponse,
} from "../lib/api-schemas.ts";

const BASE58_SIGNATURE_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;

const INSPECT_KINDS: readonly ArkheChainInspectKind[] = [
  "genesis",
  "anchor",
  "bundle",
  "status",
  "packet",
  "lease",
];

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

  const [inspectKind, setInspectKind] = useState<ArkheChainInspectKind>("anchor");
  const [inspectPayload, setInspectPayload] = useState<string>(
    JSON.stringify(CHAIN_INSPECT_SAMPLES.anchor, null, 2),
  );
  const [inspectLoading, setInspectLoading] = useState<boolean>(false);
  const [inspectAlert, setInspectAlert] = useState<string | null>(null);
  const [inspectStatus, setInspectStatus] = useState<string>(
    "Selecione um tipo de artefato (genesis, anchor, bundle, status, packet ou lease) e execute a inspeção estrutural fail-closed.",
  );
  const [inspectResult, setInspectResult] = useState<ArkheChainInspectResponse | null>(null);
  const [inspectRawOutput, setInspectRawOutput] = useState<string>(
    JSON.stringify(
      {
        schema: "arkhe.chain-inspect.v2",
        valid: false,
        epistemicStatus: "HOLD",
        reason: "Aguardando submissão para POST /api/chain-inspect.",
      },
      null,
      2,
    ),
  );
  const inspectAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
      inspectAbortRef.current?.abort();
    };
  }, []);

  function validateBase58Signature(raw: string): string | null {
    const trimmed = raw.trim();
    if (!trimmed || !BASE58_SIGNATURE_RE.test(trimmed)) {
      return null;
    }
    return trimmed;
  }

  async function handleInspectSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setInspectAlert(null);

    let parsed: unknown;
    try {
      parsed = JSON.parse(inspectPayload);
    } catch {
      const msg = "JSON malformado no payload do artefato. Corrija a sintaxe antes de enviar.";
      setInspectAlert(msg);
      setInspectStatus("Validação local bloqueada (JSON inválido).");
      setInspectResult(null);
      setInspectRawOutput(
        JSON.stringify(
          { valid: false, epistemicStatus: "HOLD", error: { code: "MALFORMED_JSON", message: msg } },
          null,
          2,
        ),
      );
      return;
    }

    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      const msg = "O payload do artefato deve ser um objeto JSON não nulo.";
      setInspectAlert(msg);
      setInspectStatus("Validação local bloqueada (payload não é objeto).");
      setInspectResult(null);
      return;
    }

    inspectAbortRef.current?.abort();
    const controller = new AbortController();
    inspectAbortRef.current = controller;

    setInspectLoading(true);
    setInspectStatus(`Executando validação estrutural (${inspectKind}) via POST /api/chain-inspect...`);

    try {
      const res = await fetch("/api/chain-inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: inspectKind, payload: parsed }),
        signal: controller.signal,
      });

      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        const msg =
          "Endpoint POST /api/chain-inspect indisponível nesta prévia estática (fail-closed: valid=false).";
        setInspectAlert(msg);
        setInspectStatus("Indisponibilidade de runtime serverless.");
        setInspectResult(null);
        setInspectRawOutput(
          JSON.stringify(
            {
              schema: "arkhe.chain-inspect.v2",
              valid: false,
              epistemicStatus: "HOLD",
              reason: "OFFLINE_UNVERIFIED",
              kind: inspectKind,
            },
            null,
            2,
          ),
        );
        return;
      }

      const parsedJson = await safeParseJsonResponse(res, "/api/chain-inspect");
      if (!parsedJson.ok) {
        setInspectResult(null);
        setInspectAlert(`Resposta JSON malformada de POST /api/chain-inspect: ${parsedJson.message}`);
        setInspectStatus("Resposta JSON inválida (fail-closed).");
        setInspectRawOutput(
          JSON.stringify(
            {
              schema: "arkhe.chain-inspect.v2",
              valid: false,
              epistemicStatus: "HOLD",
              error: { code: parsedJson.code, message: parsedJson.message },
            },
            null,
            2,
          ),
        );
        return;
      }

      const data: unknown = parsedJson.data;
      setInspectRawOutput(JSON.stringify(data, null, 2));

      if (!res.ok) {
        if (res.status === 422 && isChainInspectResponse(data)) {
          setInspectResult(data);
          setInspectAlert(null);
          setInspectStatus(
            `HTTP 422: artefato '${inspectKind}' rejeitado fail-closed (${data.errors.length} erro(s) estruturais).`,
          );
          return;
        }
        const errCheck = validateApiErrorResponse(data, "/api/chain-inspect");
        const errMsg = errCheck.ok
          ? `${errCheck.data.error.code}: ${errCheck.data.error.message}`
          : `HTTP ${res.status}: inspeção rejeitada por POST /api/chain-inspect.`;
        setInspectResult(null);
        setInspectAlert(errMsg);
        setInspectStatus(`HTTP ${res.status}: erro de contrato na requisição.`);
        return;
      }

      if (isChainInspectResponse(data)) {
        setInspectResult(data);
        if (data.valid) {
          const digestPreview = data.summary.digestSha256
            ? `${data.summary.digestSha256.slice(0, 18)}...`
            : "indisponível";
          setInspectStatus(`Artefato '${data.kind}' válido (digest ${digestPreview}).`);
        } else {
          setInspectStatus(
            `Artefato '${data.kind}' inválido: ${(data.errors ?? []).length} erro(s) estrutural(is) encontrado(s).`,
          );
        }
      } else {
        setInspectResult(null);
        setInspectAlert("Resposta de /api/chain-inspect fora do contrato arkhe.chain-inspect.v2.");
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      setInspectResult(null);
      setInspectAlert("Erro de rede ao consultar POST /api/chain-inspect (fail-closed).");
      setInspectStatus("Falha de conectividade na inspeção de artefato.");
    } finally {
      if (inspectAbortRef.current === controller) {
        inspectAbortRef.current = null;
        setInspectLoading(false);
      }
    }
  }

  function handleExportInspectJson() {
    try {
      const blob = new Blob([inspectRawOutput], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `arkhe-chain-inspect-${inspectKind}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setInspectStatus(`Relatório JSON exportado (arkhe-chain-inspect-${inspectKind}.json).`);
    } catch {
      setInspectAlert("Não foi possível exportar o arquivo JSON neste navegador.");
    }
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
    <>
      <section className="section" aria-labelledby="chain-inspect-heading">
        <div className="section-header">
          <h2 id="chain-inspect-heading">Inspetor Estrutural de Artefatos (POST /api/chain-inspect)</h2>
          <p className="section-subtitle">
            Validação determinística por tipo (<code>genesis</code>, <code>anchor</code>,{" "}
            <code>bundle</code>, <code>status</code>, <code>packet</code>, <code>lease</code>) com
            digest canônico RFC 8785 (JCS SHA-256) e erros estruturados por campo.
          </p>
        </div>

        <div className="card">
          <form onSubmit={handleInspectSubmit} noValidate>
            <div className="form-row">
              <label htmlFor="chain-inspect-kind-select">
                Tipo de artefato (/api/chain-inspect):
              </label>
              <select
                id="chain-inspect-kind-select"
                className="field-select"
                value={inspectKind}
                disabled={inspectLoading}
                onChange={(e) => {
                  const nextKind = e.target.value as ArkheChainInspectKind;
                  setInspectKind(nextKind);
                  setInspectPayload(JSON.stringify(CHAIN_INSPECT_SAMPLES[nextKind], null, 2));
                  setInspectAlert(null);
                }}
              >
                {INSPECT_KINDS.map((kind) => (
                  <option key={kind} value={kind}>
                    {kind}
                  </option>
                ))}
              </select>

              <button type="submit" className="btn btn-primary" disabled={inspectLoading}>
                {inspectLoading
                  ? "Inspecionando..."
                  : "Inspecionar artefato (POST /api/chain-inspect)"}
              </button>

              <button
                type="button"
                className="btn"
                disabled={inspectLoading}
                onClick={handleExportInspectJson}
              >
                Exportar relatório JSON
              </button>
            </div>

            <label htmlFor="chain-inspect-payload-input" className="field-label">
              Payload JSON do artefato:
            </label>
            <textarea
              id="chain-inspect-payload-input"
              className="field-textarea"
              value={inspectPayload}
              disabled={inspectLoading}
              aria-invalid={Boolean(inspectAlert || (inspectResult && !inspectResult.valid))}
              onChange={(e) => {
                setInspectPayload(e.target.value);
                if (inspectAlert) setInspectAlert(null);
              }}
            />
          </form>

          {inspectAlert && (
            <p role="alert" className="alert-error" data-testid="chain-inspect-errors">
              {inspectAlert}
            </p>
          )}

          <p role="status" aria-live="polite" className="status-note">
            {inspectStatus}
          </p>

          {inspectResult && !inspectResult.valid && (inspectResult.errors ?? []).length > 0 && (
            <div className="api-state-box api-state-error" data-testid="chain-inspect-errors">
              <div>
                <strong>Erros estruturais detectados ({(inspectResult.errors ?? []).length}):</strong>
                {(inspectResult.requiredKeysMissing ?? []).length > 0 && (
                  <p>
                    Chaves obrigatórias ausentes:{" "}
                    <code>{(inspectResult.requiredKeysMissing ?? []).join(", ")}</code>
                  </p>
                )}
                <ul className="error-list">
                  {(inspectResult.errors ?? []).map((item, idx) => (
                    <li key={`${item.field}-${item.code}-${idx}`}>
                      <code>{item.field}</code> (<code>{item.code}</code>): {item.message}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          <pre className="code-panel" tabIndex={0} data-testid="chain-inspect-result">
            <code>{inspectRawOutput}</code>
          </pre>
        </div>
      </section>

      <section className="section" aria-labelledby="devnet-verify-heading">
        <div className="section-header">
          <h2 id="devnet-verify-heading">Verificador Solana Devnet (Somente Leitura)</h2>
          <p className="section-subtitle">
            Validação fail-closed de recibos via <code>POST /api/verify</code> e consultas somente
            leitura via <code>POST /api/rpc</code>.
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
    </>
  );
}
