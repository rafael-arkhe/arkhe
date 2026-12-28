import { useState } from "react";
import type { ArkheChainInspectKind } from "../../lib/contracts";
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

export type ExplorablePath = (typeof EXPLORABLE_PATHS)[number];

export type RequestFeedback = {
  kind: "ok" | "offline" | "validation_error" | "http_error";
  message: string;
};

export interface ApiExplorerProps {
  initialPath?: ExplorablePath;
}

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
  inspectPayloadText: string,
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
      try {
        const parsed = JSON.parse(inspectPayloadText) as Record<string, unknown>;
        return {
          schema: "arkhe.chain-inspect.v2",
          valid: true,
          kind: inspectKind,
          checkedAt,
          source: "static-preview-fallback",
          summary: {
            fieldCount: Object.keys(parsed).length,
            requiredKeysPresent: Object.keys(parsed).sort(),
          },
        };
      } catch {
        return {
          error: {
            code: "MALFORMED_JSON",
            message: "JSON malformado no campo de payload.",
          },
        };
      }
    }
  }
}

export function ApiExplorer({ initialPath }: ApiExplorerProps = {}) {
  const [selectedPath, setSelectedPath] = useState<ExplorablePath>(
    initialPath ?? "/api/overview",
  );
  const [inspectKind, setInspectKind] = useState<ArkheChainInspectKind>("anchor");
  const [inspectPayload, setInspectPayload] = useState<string>(
    JSON.stringify({ id: "anchor-2026-12-28", epoch: 48, network: "devnet" }, null, 2),
  );
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<RequestFeedback>({
    kind: "ok",
    message: "Selecione um endpoint e clique em Executar.",
  });
  const [responseText, setResponseText] = useState<string>(
    JSON.stringify(buildLocalFallback(initialPath ?? "/api/overview", "anchor", "{}"), null, 2),
  );

  const selectedEndpoint = PUBLIC_ENDPOINTS.find((ep) => ep.path === selectedPath);

  async function runRequest() {
    setLoading(true);
    setFeedback({ kind: "ok", message: `Consultando ${selectedPath}...` });
    try {
      const isPost = selectedPath === "/api/chain-inspect";
      const fetchInit: RequestInit = isPost
        ? {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              kind: inspectKind,
              payload: JSON.parse(inspectPayload),
            }),
          }
        : { method: "GET" };

      const res = await fetch(selectedPath, fetchInit);
      const contentType = res.headers.get("content-type") || "";
      if (!contentType.includes("application/json")) {
        const fallback = buildLocalFallback(selectedPath, inspectKind, inspectPayload);
        setResponseText(JSON.stringify(fallback, null, 2));
        setFeedback({
          kind: "offline",
          message:
            "Prévia estática local (sem runtime serverless Vercel): exibindo contrato canônico local.",
        });
        return;
      }

      const data = await res.json();
      setResponseText(JSON.stringify(data, null, 2));
      setFeedback({
        kind: "ok",
        message: `HTTP ${res.status} — resposta ao vivo de ${selectedPath}.`,
      });
    } catch {
      const fallback = buildLocalFallback(selectedPath, inspectKind, inspectPayload);
      setResponseText(JSON.stringify(fallback, null, 2));
      setFeedback({
        kind: "offline",
        message: "Modo offline/fallback: exibindo contrato canônico local.",
      });
    } finally {
      setLoading(false);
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
                onClick={() => {
                  setSelectedPath(epPath);
                  setResponseText(
                    JSON.stringify(buildLocalFallback(epPath, inspectKind, inspectPayload), null, 2),
                  );
                  setFeedback({ kind: "ok", message: `Contrato selecionado: ${epPath}` });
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
                onChange={(e) => setInspectPayload(e.target.value)}
              />
            </div>
          )}

          <p role="status" aria-live="polite" style={{ fontSize: "0.84rem" }}>
            {feedback.message}
          </p>

          <pre className="code-panel">
            <code>{responseText}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
