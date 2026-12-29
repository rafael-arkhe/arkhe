import { useEffect, useRef, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import type {
  ArkheChainInspectKind,
  ArkheChainInspectResponse,
  ArkheChainInspectValidationError,
} from "../../lib/contracts";
import { DigestCopyButton } from "./DigestCopyButton";

const MAX_UPLOAD_BYTES = 65536;

export const SUPPORTED_CHAIN_INSPECT_KINDS: readonly ArkheChainInspectKind[] = [
  "genesis",
  "anchor",
  "bundle",
  "status",
  "packet",
  "lease",
] as const;

export const CHAIN_KIND_METADATA: Record<
  ArkheChainInspectKind,
  {
    readonly label: string;
    readonly schemaId: string;
    readonly requiredKeys: readonly string[];
  }
> = {
  genesis: {
    label: "genesis (bloco inicial e validadores)",
    schemaId: "arkhe.chain-artifact.genesis.v1",
    requiredKeys: ["chainId", "genesisTime", "initialHeight", "validators"],
  },
  anchor: {
    label: "anchor (ancoragem de raiz de estado)",
    schemaId: "arkhe.chain-artifact.anchor.v1",
    requiredKeys: ["id", "epoch", "network", "rootHash"],
  },
  bundle: {
    label: "bundle (pacote de artefatos verificáveis)",
    schemaId: "arkhe.chain-artifact.bundle.v1",
    requiredKeys: ["bundleId", "version", "artifacts", "digest"],
  },
  status: {
    label: "status (telemetria estrutural de nó)",
    schemaId: "arkhe.chain-artifact.status.v1",
    requiredKeys: ["nodeId", "height", "state", "checkedAt"],
  },
  packet: {
    label: "packet (pacote intercadeias verificado)",
    schemaId: "arkhe.chain-artifact.packet.v1",
    requiredKeys: ["sequence", "sourceChannel", "destinationChannel", "payloadHash"],
  },
  lease: {
    label: "lease (concessão temporal com época)",
    schemaId: "arkhe.chain-artifact.lease.v1",
    requiredKeys: ["leaseId", "holder", "epoch", "expiresAt"],
  },
};

export const CHAIN_WORKBENCH_EXAMPLES: Record<
  ArkheChainInspectKind,
  Record<string, unknown>
> = {
  genesis: {
    chainId: "arkhe-chain-devnet-1",
    genesisTime: "2026-12-28T00:00:00.000Z",
    initialHeight: 0,
    validators: [
      {
        id: "val-arkhe-01",
        power: 100,
        pubkey: "ed25519:3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29",
      },
    ],
    metadata: {
      quorum: { numerator: 2, denominator: 3 },
      consensus: "bft-fail-closed",
    },
  },
  anchor: {
    id: "anchor-2026-12-28-01",
    epoch: 48,
    network: "devnet",
    rootHash: "a3f5c8e21b9d4076a3f5c8e21b9d4076a3f5c8e21b9d4076a3f5c8e21b9d4076",
  },
  bundle: {
    bundleId: "bundle-arkhe-2026-12-28",
    version: "2.0.0",
    artifacts: [
      { name: "receipt-anchor.json", kind: "anchor", sizeBytes: 512 },
    ],
    digest: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  },
  status: {
    nodeId: "arkhe-node-sp-01",
    height: 124800,
    state: "healthy",
    checkedAt: "2026-12-28T12:00:00.000Z",
  },
  packet: {
    sequence: 42,
    sourceChannel: "channel-arkhe-0",
    destinationChannel: "channel-juno-1",
    payloadHash: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  },
  lease: {
    leaseId: "lease-containment-2026-12-28",
    holder: "arkhe-validator-01",
    epoch: 48,
    expiresAt: "2026-12-29T00:00:00.000Z",
  },
};

type WorkbenchVerdict = "IDLE" | "VALID" | "INVALID" | "HOLD";

interface WorkbenchResultState {
  verdict: WorkbenchVerdict;
  httpStatus: number | null;
  operationId: string | null;
  digestSha256: string | null;
  schemaId: string;
  requiredKeysPresent: string[];
  missingRequiredKeys: string[];
  errors: ArkheChainInspectValidationError[];
  rawJson: string;
}

function isInspectResponse(value: unknown): value is ArkheChainInspectResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return (
    candidate.schema === "arkhe.chain-inspect.v2" &&
    typeof candidate.valid === "boolean" &&
    (candidate.verdict === "VALID" || candidate.verdict === "INVALID") &&
    typeof candidate.operationId === "string" &&
    Array.isArray(candidate.errors) &&
    candidate.summary !== null &&
    typeof candidate.summary === "object"
  );
}

function createInitialResult(kind: ArkheChainInspectKind): WorkbenchResultState {
  return {
    verdict: "IDLE",
    httpStatus: null,
    operationId: null,
    digestSha256: null,
    schemaId: CHAIN_KIND_METADATA[kind].schemaId,
    requiredKeysPresent: [],
    missingRequiredKeys: [],
    errors: [],
    rawJson: JSON.stringify(
      {
        schema: "arkhe.chain-inspect.v2",
        status: "HOLD",
        valid: false,
        kind,
        note: "Submeta um artefato JSON para POST /api/chain-inspect para obter veredito determinístico e digest RFC 8785 JCS.",
      },
      null,
      2,
    ),
  };
}

export function ChainWorkbench() {
  const [selectedKind, setSelectedKind] = useState<ArkheChainInspectKind>("genesis");
  const [payloadText, setPayloadText] = useState<string>(() =>
    JSON.stringify(CHAIN_WORKBENCH_EXAMPLES.genesis, null, 2),
  );
  const [loading, setLoading] = useState<boolean>(false);
  const [errorAlert, setErrorAlert] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>(
    "Selecione o tipo de artefato (kind), revise o JSON e submeta para POST /api/chain-inspect.",
  );
  const [result, setResult] = useState<WorkbenchResultState>(() =>
    createInitialResult("genesis"),
  );
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
    };
  }, []);

  const currentMeta = CHAIN_KIND_METADATA[selectedKind];

  function handleKindChange(nextKind: ArkheChainInspectKind) {
    setSelectedKind(nextKind);
    setPayloadText(JSON.stringify(CHAIN_WORKBENCH_EXAMPLES[nextKind], null, 2));
    setErrorAlert(null);
    setResult(createInitialResult(nextKind));
    setStatusMessage(
      `Schema ativo: ${CHAIN_KIND_METADATA[nextKind].schemaId}. Exemplo válido carregado.`,
    );
  }

  function handleLoadValidExample() {
    setPayloadText(JSON.stringify(CHAIN_WORKBENCH_EXAMPLES[selectedKind], null, 2));
    setErrorAlert(null);
    setStatusMessage(`Exemplo válido de '${selectedKind}' carregado no editor.`);
  }

  function handleLoadInvalidEmpty() {
    setPayloadText("{}");
    setErrorAlert(null);
    setStatusMessage(
      `Payload vazio ({}) carregado para testar rejeição fail-closed de '${selectedKind}'.`,
    );
  }

  async function handleFileUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;

    if (file.size > MAX_UPLOAD_BYTES) {
      setErrorAlert(
        `Arquivo '${file.name}' excede o limite máximo de ${MAX_UPLOAD_BYTES} bytes (64 KB).`,
      );
      setStatusMessage("Carregamento de arquivo bloqueado localmente (limite de 64 KB).");
      event.target.value = "";
      return;
    }

    try {
      const content = await file.text();
      setPayloadText(content);
      setErrorAlert(null);
      setStatusMessage(`Arquivo '${file.name}' carregado no editor (${file.size} bytes).`);
    } catch {
      setErrorAlert(`Falha ao ler o arquivo '${file.name}'.`);
      setStatusMessage("Não foi possível carregar o arquivo selecionado.");
    } finally {
      event.target.value = "";
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorAlert(null);

    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(payloadText);
    } catch {
      const msg = "JSON malformado no editor. Corrija a sintaxe antes de submeter.";
      setErrorAlert(msg);
      setStatusMessage("Inspeção bloqueada localmente: JSON inválido.");
      setResult({
        verdict: "INVALID",
        httpStatus: 400,
        operationId: null,
        digestSha256: null,
        schemaId: currentMeta.schemaId,
        requiredKeysPresent: [],
        missingRequiredKeys: [...currentMeta.requiredKeys],
        errors: [
          {
            field: "$",
            code: "CANONICALIZATION_ERROR",
            expected: "objeto JSON válido",
            message: msg,
          },
        ],
        rawJson: JSON.stringify(
          {
            schema: "arkhe.chain-inspect.v2",
            valid: false,
            verdict: "INVALID",
            error: { code: "MALFORMED_JSON", message: msg },
          },
          null,
          2,
        ),
      });
      return;
    }

    if (!parsedPayload || typeof parsedPayload !== "object" || Array.isArray(parsedPayload)) {
      const msg = "O payload do artefato deve ser um objeto JSON não nulo (ex.: { ... }).";
      setErrorAlert(msg);
      setStatusMessage("Inspeção bloqueada localmente: payload não é um objeto JSON.");
      return;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setLoading(true);
    setStatusMessage(`Submetendo artefato '${selectedKind}' para POST /api/chain-inspect...`);

    try {
      const response = await fetch("/api/chain-inspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: selectedKind,
          payload: parsedPayload,
        }),
        signal: controller.signal,
      });

      const contentType = response.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        const msg =
          "Backend /api/chain-inspect indisponível nesta prévia estática (fail-closed: HOLD).";
        setErrorAlert(msg);
        setStatusMessage("Estado HOLD: sem resposta JSON autoritativa do backend.");
        setResult({
          verdict: "HOLD",
          httpStatus: response.status,
          operationId: null,
          digestSha256: null,
          schemaId: currentMeta.schemaId,
          requiredKeysPresent: [],
          missingRequiredKeys: [],
          errors: [],
          rawJson: JSON.stringify(
            {
              schema: "arkhe.chain-inspect.v2",
              valid: false,
              status: "HOLD",
              kind: selectedKind,
              reason: "BACKEND_UNAVAILABLE",
            },
            null,
            2,
          ),
        });
        return;
      }

      const data: unknown = await response.json();
      const rawJson = JSON.stringify(data, null, 2);

      if (isInspectResponse(data)) {
        setResult({
          verdict: data.valid ? "VALID" : "INVALID",
          httpStatus: response.status,
          operationId: data.operationId,
          digestSha256: data.summary.digestSha256,
          schemaId: data.evidence?.schemaId ?? currentMeta.schemaId,
          requiredKeysPresent: data.summary.requiredKeysPresent,
          missingRequiredKeys: data.summary.missingRequiredKeys,
          errors: data.errors,
          rawJson,
        });

        if (data.valid) {
          setErrorAlert(null);
          setStatusMessage(
            `HTTP ${response.status}: artefato '${data.kind}' verificado como VALID (OperationID: ${data.operationId}).`,
          );
        } else {
          const missingSummary =
            data.summary.missingRequiredKeys.length > 0
              ? ` Campos obrigatórios ausentes: ${data.summary.missingRequiredKeys.join(", ")}.`
              : "";
          setErrorAlert(
            `Artefato '${data.kind}' rejeitado (HTTP ${response.status}, INVALID) com ${data.errors.length} erro(s).${missingSummary}`,
          );
          setStatusMessage(
            `HTTP ${response.status}: validação fail-closed concluída como INVALID.`,
          );
        }
        return;
      }

      const upstreamMessage =
        typeof (data as { error?: { message?: unknown } })?.error?.message === "string"
          ? String((data as { error: { message: string } }).error.message)
          : `HTTP ${response.status}: requisição rejeitada por /api/chain-inspect.`;

      setErrorAlert(upstreamMessage);
      setStatusMessage(`HTTP ${response.status}: resposta de erro de /api/chain-inspect.`);
      setResult({
        verdict: "INVALID",
        httpStatus: response.status,
        operationId: null,
        digestSha256: null,
        schemaId: currentMeta.schemaId,
        requiredKeysPresent: [],
        missingRequiredKeys: [],
        errors: [],
        rawJson,
      });
    } catch (err) {
      if (
        controller.signal.aborted ||
        (err instanceof Error && err.name === "AbortError") ||
        (err instanceof DOMException && err.name === "AbortError")
      ) {
        return;
      }
      const msg =
        "Erro de rede ao contatar POST /api/chain-inspect. Estado mantido em fail-closed (HOLD).";
      setErrorAlert(msg);
      setStatusMessage("Falha de rede: nenhuma validação foi assumida como válida.");
      setResult({
        verdict: "HOLD",
        httpStatus: null,
        operationId: null,
        digestSha256: null,
        schemaId: currentMeta.schemaId,
        requiredKeysPresent: [],
        missingRequiredKeys: [],
        errors: [],
        rawJson: JSON.stringify(
          {
            schema: "arkhe.chain-inspect.v2",
            valid: false,
            status: "HOLD",
            kind: selectedKind,
            reason: "NETWORK_UNAVAILABLE",
          },
          null,
          2,
        ),
      });
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
        setLoading(false);
      }
    }
  }

  const verdictBadgeClass =
    result.verdict === "VALID"
      ? "badge badge-ok"
      : result.verdict === "INVALID"
        ? "badge badge-error"
        : "badge badge-warn";

  return (
    <section className="section" aria-labelledby="chain-workbench-heading">
      <div className="section-header">
        <h2 id="chain-workbench-heading">Chain Workbench (Inspeção Estrita de Artefatos)</h2>
        <p className="section-subtitle">
          Validação determinística fail-closed via <code>POST /api/chain-inspect</code> com
          canonicalização RFC 8785 JCS e digest SHA-256. Apenas os{" "}
          {SUPPORTED_CHAIN_INSPECT_KINDS.length} inspetores suportados pelo backend estão ativos.
        </p>
      </div>

      <div className="workbench-grid">
        <div className="card">
          <div className="card-title-row">
            <h3>Entrada de Artefato JSON</h3>
            <span className="badge badge-info">{currentMeta.schemaId}</span>
          </div>

          <form onSubmit={handleSubmit} noValidate>
            <div className="form-row">
              <label htmlFor="workbench-kind-select">Tipo de artefato (kind):</label>
              <select
                id="workbench-kind-select"
                className="field-select"
                value={selectedKind}
                disabled={loading}
                onChange={(e) => handleKindChange(e.target.value as ArkheChainInspectKind)}
              >
                {SUPPORTED_CHAIN_INSPECT_KINDS.map((kind) => (
                  <option key={kind} value={kind}>
                    {CHAIN_KIND_METADATA[kind].label}
                  </option>
                ))}
              </select>
            </div>

            <p className="field-hint">
              Campos obrigatórios para <code>{selectedKind}</code>:{" "}
              <code>{currentMeta.requiredKeys.join(", ")}</code>
            </p>

            <div className="form-row form-row-spaced">
              <button
                type="button"
                className="btn"
                disabled={loading}
                onClick={handleLoadValidExample}
              >
                Carregar exemplo válido
              </button>
              <button
                type="button"
                className="btn"
                disabled={loading}
                onClick={handleLoadInvalidEmpty}
              >
                Carregar payload inválido ({`{}`})
              </button>
              <label htmlFor="workbench-file-input" className="btn">
                Carregar arquivo JSON
              </label>
              <input
                id="workbench-file-input"
                type="file"
                accept=".json,application/json"
                className="visually-hidden"
                disabled={loading}
                onChange={(e) => void handleFileUpload(e)}
              />
            </div>

            <label htmlFor="workbench-payload-textarea" className="field-label">
              Payload JSON do artefato (máximo 64 KB):
            </label>
            <textarea
              id="workbench-payload-textarea"
              className="field-textarea workbench-textarea"
              value={payloadText}
              disabled={loading}
              aria-invalid={Boolean(errorAlert)}
              onChange={(e) => setPayloadText(e.target.value)}
            />

            <div className="form-row form-row-spaced">
              <button type="submit" className="btn btn-primary" disabled={loading}>
                {loading ? "Inspecionando..." : "Inspecionar artefato (POST /api/chain-inspect)"}
              </button>
            </div>
          </form>

          {errorAlert && (
            <p role="alert" aria-live="assertive" className="alert-error">
              {errorAlert}
            </p>
          )}

          <p role="status" aria-live="polite" className="status-note">
            {statusMessage}
          </p>
        </div>

        <div className="card" role="region" aria-labelledby="workbench-verdict-heading">
          <div className="card-title-row">
            <h3 id="workbench-verdict-heading">Veredito Determinístico e Evidência</h3>
            <span className={verdictBadgeClass} data-testid="workbench-verdict">
              {result.verdict}
            </span>
          </div>

          <dl className="workbench-dl">
            <div className="workbench-dl-row">
              <dt>OperationID</dt>
              <dd data-testid="workbench-operation-id">
                <code>{result.operationId ?? "aguardando submissão"}</code>
              </dd>
            </div>
            <div className="workbench-dl-row">
              <dt>HTTP Status</dt>
              <dd>
                <code>{result.httpStatus !== null ? String(result.httpStatus) : "-"}</code>
              </dd>
            </div>
            <div className="workbench-dl-row">
              <dt>Digest canônico (RFC 8785 JCS · SHA-256)</dt>
              <dd data-testid="workbench-digest">
                {result.digestSha256 ? (
                  <DigestCopyButton
                    value={result.digestSha256}
                    label="digest SHA-256 canônico"
                    previewLength={32}
                  />
                ) : (
                  <code>indisponível</code>
                )}
              </dd>
            </div>
            <div className="workbench-dl-row">
              <dt>Campos obrigatórios presentes</dt>
              <dd data-testid="workbench-present-keys">
                <code>
                  {result.requiredKeysPresent.length > 0
                    ? result.requiredKeysPresent.join(", ")
                    : "nenhum"}
                </code>
              </dd>
            </div>
            <div className="workbench-dl-row">
              <dt>Campos obrigatórios ausentes (missingRequiredKeys)</dt>
              <dd data-testid="workbench-missing-keys">
                <code>
                  {result.missingRequiredKeys.length > 0
                    ? result.missingRequiredKeys.join(", ")
                    : "nenhum"}
                </code>
              </dd>
            </div>
          </dl>

          {result.errors.length > 0 && (
            <div className="workbench-errors" role="group" aria-label="Erros de validação estruturados">
              <h4>Erros de validação ({result.errors.length})</h4>
              <ul className="details-list">
                {result.errors.map((err, index) => (
                  <li key={`${err.field}-${err.code}-${index}`}>
                    <code>{err.field}</code> [{err.code}]: {err.message} (esperado:{" "}
                    <code>{err.expected}</code>)
                  </li>
                ))}
              </ul>
            </div>
          )}

          <pre className="code-panel" tabIndex={0}>
            <code>{result.rawJson}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
