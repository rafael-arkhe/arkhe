import { useEffect, useRef, useState } from "react";
import type {
  ArkheApiErrorPayload,
  ArkheChainInspectFallbackResponse,
  ArkheChainInspectKind,
} from "../../lib/contracts";
import {
  ARCHITECTURE_LAYERS,
  CHAIN_SPEC,
  CONNECTED_REPOSITORIES,
  PUBLIC_ENDPOINTS,
  RECENT_MILESTONES,
  TRUST_BOUNDARIES,
  USF_P7_SNAPSHOT,
} from "../data/snapshot";

const EXPLORABLE_PATHS = [
  "/api/overview",
  "/api/architecture",
  "/api/chain",
  "/api/usf",
  "/api/spec",
  "/api/status",
  "/api/chain-inspect",
] as const;

type ExplorablePath = (typeof EXPLORABLE_PATHS)[number];

const INSPECT_KINDS: ArkheChainInspectKind[] = [
  "genesis",
  "anchor",
  "bundle",
  "status",
  "packet",
  "lease",
];

function buildLocalFallback(
  path: ExplorablePath,
  inspectKind: ArkheChainInspectKind,
): unknown {
  const checkedAt = new Date().toISOString();
  switch (path) {
    case "/api/overview":
      return {
        schema: "arkhe.overview.v2",
        checkedAt,
        source: "static-preview-fallback",
        ecosystem: {
          connectedRepositoriesCount: CONNECTED_REPOSITORIES.length,
          repositories: CONNECTED_REPOSITORIES,
        },
        arkheChain: {
          repository: CHAIN_SPEC.repository,
          commit: CHAIN_SPEC.commit,
          latestPr: CHAIN_SPEC.latestPr,
          agiChecklist: CHAIN_SPEC.agiChecklist,
          rattleM1A: CHAIN_SPEC.rattleM1A,
        },
        trustBoundaries: TRUST_BOUNDARIES,
        endpoints: PUBLIC_ENDPOINTS,
      };
    case "/api/architecture":
      return {
        schema: "arkhe.architecture.v2",
        view: "full",
        source: "static-preview-fallback",
        layersCount: ARCHITECTURE_LAYERS.length,
        repositoriesCount: CONNECTED_REPOSITORIES.length,
        layers: ARCHITECTURE_LAYERS,
        repositories: CONNECTED_REPOSITORIES,
        recentMilestones: RECENT_MILESTONES,
      };
    case "/api/chain":
      return {
        schema: "arkhe.chain.v2",
        source: "static-preview-fallback",
        spec: CHAIN_SPEC,
        gateFilter: null,
        filteredGates: CHAIN_SPEC.gates,
      };
    case "/api/usf":
      return {
        ...USF_P7_SNAPSHOT,
        checkedAt,
        source: "static-preview-fallback",
      };
    case "/api/spec":
      return {
        schema: "arkhe.spec.v2",
        service: "arkhe.computer",
        source: "static-preview-fallback",
        endpoints: PUBLIC_ENDPOINTS,
        trustBoundaries: TRUST_BOUNDARIES,
      };
    case "/api/status":
      return {
        schema: "arkhe.status.v2",
        status: "ok",
        checkedAt,
        source: "static-preview-fallback",
        architecture: {
          layersCount: ARCHITECTURE_LAYERS.length,
          repositoriesCount: CONNECTED_REPOSITORIES.length,
        },
        arkheChain: {
          agiChecklist: CHAIN_SPEC.agiChecklist,
          rattleM1A: CHAIN_SPEC.rattleM1A,
        },
      };
    case "/api/chain-inspect": {
      const failClosedFallback: ArkheChainInspectFallbackResponse = {
        schema: "arkhe.chain-inspect.v2",
        valid: false,
        epistemicStatus: "HOLD",
        kind: inspectKind,
        checkedAt,
        source: "static-preview-fallback",
        reason:
          "Validação remota indisponível em prévia estática/modo offline; fail-closed como não validado (HOLD).",
      };
      return failClosedFallback;
    }
  }
}

export function ApiExplorer() {
  const [selectedPath, setSelectedPath] = useState<ExplorablePath>("/api/overview");
  const [inspectKind, setInspectKind] = useState<ArkheChainInspectKind>("anchor");
  const [inspectPayload, setInspectPayload] = useState<string>(
    JSON.stringify({ id: "anchor-2026-12-28", epoch: 48, network: "devnet" }, null, 2),
  );
  const [loading, setLoading] = useState(false);
  const [errorAlert, setErrorAlert] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string>("Selecione um endpoint e clique em Executar.");
  const [responseText, setResponseText] = useState<string>(
    JSON.stringify(buildLocalFallback("/api/overview", "anchor"), null, 2),
  );
  const abortControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
    };
  }, []);

  const selectedEndpoint = PUBLIC_ENDPOINTS.find((ep) => ep.path === selectedPath);

  async function runRequest() {
    setErrorAlert(null);

    const isPost = selectedPath === "/api/chain-inspect";
    let parsedInspectPayload: Record<string, unknown> | null = null;

    if (isPost) {
      let rawParsed: unknown;
      try {
        rawParsed = JSON.parse(inspectPayload);
      } catch {
        const message = "JSON malformado no campo de payload. Corrija a sintaxe antes de enviar.";
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "MALFORMED_JSON",
            message,
          },
        };
        setErrorAlert(message);
        setStatusNote("Requisição bloqueada localmente (validação fail-closed).");
        setResponseText(JSON.stringify(errorPayload, null, 2));
        return;
      }

      if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
        const message = "O payload deve ser um objeto JSON não nulo (ex.: {\"id\": \"anchor-1\"}).";
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "INVALID_ARTIFACT_PAYLOAD",
            message,
          },
        };
        setErrorAlert(message);
        setStatusNote("Requisição bloqueada localmente (validação fail-closed).");
        setResponseText(JSON.stringify(errorPayload, null, 2));
        return;
      }

      parsedInspectPayload = rawParsed as Record<string, unknown>;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setLoading(true);
    setStatusNote(`Consultando ${selectedPath}...`);
    try {
      const fetchInit: RequestInit = isPost
        ? {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              kind: inspectKind,
              payload: parsedInspectPayload,
            }),
            signal: controller.signal,
          }
        : { method: "GET", signal: controller.signal };

      const res = await fetch(selectedPath, fetchInit);
      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        const fallback = buildLocalFallback(selectedPath, inspectKind);
        setResponseText(JSON.stringify(fallback, null, 2));
        if (isPost) {
          setErrorAlert(
            "Runtime serverless indisponível para /api/chain-inspect: resultado mantido em fail-closed (valid: false / HOLD).",
          );
          setStatusNote("Prévia estática local: inspeção remota não executada (HOLD).");
        } else {
          setStatusNote(
            "Prévia estática local (sem runtime serverless Vercel): exibindo contrato canônico local.",
          );
        }
        return;
      }

      const data = await res.json();
      setResponseText(JSON.stringify(data, null, 2));
      if (!res.ok) {
        setErrorAlert(`HTTP ${res.status} retornado por ${selectedPath}.`);
      }
      setStatusNote(`HTTP ${res.status} — resposta ao vivo de ${selectedPath}.`);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      const fallback = buildLocalFallback(selectedPath, inspectKind);
      setResponseText(JSON.stringify(fallback, null, 2));
      if (isPost) {
        setErrorAlert(
          "Falha de rede ao consultar /api/chain-inspect: resultado mantido em fail-closed (valid: false / HOLD).",
        );
        setStatusNote("Modo offline/fallback: inspeção mantida em HOLD.");
      } else {
        setErrorAlert(`Falha de rede ao consultar ${selectedPath}; exibindo fallback local.`);
        setStatusNote("Modo offline/fallback: exibindo contrato canônico local.");
      }
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
        setLoading(false);
      }
    }
  }

  return (
    <section className="section" aria-labelledby="explorer-heading">
      <div className="section-header">
        <h2 id="explorer-heading">Explorador Interativo de APIs</h2>
        <p className="section-subtitle">
          Inspecione os endpoints públicos fail-closed de <code>arkhe.computer</code>.
        </p>
      </div>

      <div className="explorer-grid">
        <div className="endpoint-list" role="group" aria-label="Selecionar endpoint da API">
          {EXPLORABLE_PATHS.map((epPath) => {
            const spec = PUBLIC_ENDPOINTS.find((item) => item.path === epPath);
            return (
              <button
                key={epPath}
                type="button"
                className="endpoint-btn"
                aria-pressed={selectedPath === epPath}
                disabled={loading}
                onClick={() => {
                  setSelectedPath(epPath);
                  setErrorAlert(null);
                  setResponseText(
                    JSON.stringify(buildLocalFallback(epPath, inspectKind), null, 2),
                  );
                  setStatusNote(`Contrato selecionado: ${epPath}`);
                }}
              >
                <div className="card-title-row">
                  <code>{epPath}</code>
                  <span className="badge badge-info">{spec?.method ?? "GET"}</span>
                </div>
                <p style={{ marginTop: "0.35rem", fontSize: "0.82rem", color: "var(--text-secondary)" }}>
                  {spec?.description}
                </p>
              </button>
            );
          })}
        </div>

        <div className="card">
          <div className="card-title-row">
            <h3>
              <code>
                {selectedEndpoint?.method ?? "GET"} {selectedPath}
              </code>
            </h3>
            <button
              type="button"
              className="btn btn-primary"
              onClick={runRequest}
              disabled={loading}
            >
              {loading ? "Executando..." : "Executar requisição"}
            </button>
          </div>

          {selectedPath === "/api/chain-inspect" && (
            <div>
              <div className="form-row">
                <label htmlFor="inspect-kind-select">Tipo de artefato (kind):</label>
                <select
                  id="inspect-kind-select"
                  className="field-select"
                  value={inspectKind}
                  disabled={loading}
                  onChange={(e) => setInspectKind(e.target.value as ArkheChainInspectKind)}
                >
                  {INSPECT_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {kind}
                    </option>
                  ))}
                </select>
              </div>
              <label htmlFor="inspect-payload-input" style={{ display: "block", marginBottom: "0.35rem" }}>
                Payload JSON (máximo 64 KB):
              </label>
              <textarea
                id="inspect-payload-input"
                className="field-textarea"
                value={inspectPayload}
                disabled={loading}
                aria-invalid={Boolean(errorAlert)}
                onChange={(e) => {
                  setInspectPayload(e.target.value);
                  if (errorAlert) setErrorAlert(null);
                }}
              />
            </div>
          )}

          {errorAlert && (
            <p role="alert" className="alert-error">
              {errorAlert}
            </p>
          )}

          <p role="status" aria-live="polite" style={{ fontSize: "0.84rem" }}>
            {statusNote}
          </p>

          <pre className="code-panel">
            <code>{responseText}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
