import { useEffect, useRef, useState } from "react";
import type {
  ArkheApiErrorPayload,
  ArkheChainInspectFallbackResponse,
  ArkheChainInspectKind,
  ArkheEndpointSpec,
  GovernanceDomainKind,
  LabArtifactKind,
} from "../../lib/contracts";
import {
  CHAIN_INSPECT_SAMPLES,
  PUBLIC_ENDPOINTS_FALLBACK,
  TRUST_BOUNDARIES_FALLBACK,
  USF_DEGRADED_FALLBACK,
} from "../data/snapshot";

import {
  safeParseJsonResponse,
  validateApiErrorResponse,
  validateEndpointResponse,
} from "../lib/api-schemas.ts";

const EXPLORABLE_PATHS = [
  "/api/overview",
  "/api/architecture",
  "/api/chain",
  "/api/usf",
  "/api/governance",
  "/api/lab",
  "/api/spec",
  "/api/status",
  "/api/chain-inspect",
  "/api/verify",
  "/api/rpc",
  "/api/csp-report",
] as const;

export type ExplorablePath = (typeof EXPLORABLE_PATHS)[number];

export type RequestFeedback = {
  kind: "ok" | "offline" | "validation_error" | "http_error" | "schema_error";
  message: string;
};

export interface ApiExplorerProps {
  initialPath?: ExplorablePath;
  endpoints?: readonly ArkheEndpointSpec[];
}

const INSPECT_KINDS: ArkheChainInspectKind[] = [
  "genesis",
  "anchor",
  "bundle",
  "status",
  "packet",
  "lease",
];

const READ_ONLY_RPC_METHODS = [
  "getHealth",
  "getVersion",
  "getSlot",
  "getBlockHeight",
  "getEpochInfo",
  "getLatestBlockhash",
  "getTransaction",
  "getSignatureStatuses",
  "getAccountInfo",
] as const;

type ReadOnlyRpcMethod = (typeof READ_ONLY_RPC_METHODS)[number];

const BASE58_SIG_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;

const GOVERNANCE_KINDS: GovernanceDomainKind[] = [
  "aaca_claim",
  "red_arkhe_probe",
  "model_promotion",
];

interface FallbackContext {
  inspectKind: ArkheChainInspectKind;
  governanceKind: GovernanceDomainKind;
  labKind: LabArtifactKind;
  verifySignature: string;
  rpcMethod: ReadOnlyRpcMethod;
}

function buildLocalFallback(path: ExplorablePath, ctx: FallbackContext): unknown {
  const checkedAt = new Date().toISOString();
  switch (path) {
    case "/api/overview":
      return {
        schema: "arkhe.overview.v2",
        checkedAt,
        offline: true,
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        source: "static-preview-fallback",
        endpoints: PUBLIC_ENDPOINTS_FALLBACK,
        trustBoundaries: TRUST_BOUNDARIES_FALLBACK,
      };
    case "/api/architecture":
      return {
        schema: "arkhe.architecture.v2",
        view: "summary",
        checkedAt,
        offline: true,
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        source: "static-preview-fallback",
      };
    case "/api/chain":
      return {
        schema: "arkhe.chain.v2",
        checkedAt,
        offline: true,
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        source: "static-preview-fallback",
      };
    case "/api/usf":
      return {
        ...USF_DEGRADED_FALLBACK,
        checkedAt,
        source: "static-preview-fallback",
      };
    case "/api/governance":
      return {
        schema: "arkhe.governance-inspect.v1",
        kind: ctx.governanceKind,
        verdict: "HOLD",
        valid: false,
        offline: true,
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        checkedAt,
        source: "static-preview-fallback",
      };
    case "/api/lab":
      return {
        schema: "arkhe.lab.audit.v1",
        kind: ctx.labKind,
        valid: false,
        verdict: "HOLD",
        offline: true,
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        checkedAt,
        source: "static-preview-fallback",
      };
    case "/api/spec":
      return {
        schema: "arkhe.spec.v2",
        service: "arkhe.computer",
        checkedAt,
        offline: true,
        source: "static-preview-fallback",
        endpoints: PUBLIC_ENDPOINTS_FALLBACK,
        trustBoundaries: TRUST_BOUNDARIES_FALLBACK,
      };
    case "/api/status":
      return {
        schema: "arkhe.status.v2",
        status: "degraded",
        checkedAt,
        offline: true,
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        source: "static-preview-fallback",
        capabilities: {
          home: {
            status: "DEGRADED",
            justification: "Prévia estática sem runtime serverless; backend indisponível.",
            route: "/",
            backendDependency: "/api/overview, /api/status",
          },
          verify_blake3: {
            status: "AVAILABLE",
            justification:
              "Cálculo local BLAKE3-256 em JavaScript puro via @noble/hashes ativo em /verify sem WASM externo nem dependência de backend.",
            route: "/verify",
            backendDependency: "client-local (@noble/hashes/blake3.js em /verify, sem WASM externo)",
          },
          verify_solana_devnet: {
            status: "DEGRADED",
            justification: "Sem resposta ao vivo de /api/status; fail-closed.",
            route: "/verify",
            backendDependency: "/api/verify, /api/rpc",
          },
          creator_solana_devnet: {
            status: "UNAVAILABLE",
            justification: "Backend /api/status indisponível em prévia estática.",
            route: "/creator",
            backendDependency: "/api/status, carteira Solana compatível",
          },
          chain_workbench: {
            status: "PROPOSED",
            justification:
              "Interface interativa em /chain declarada como PROPOSED até entrega dedicada; endpoints /api/chain e /api/chain-inspect indisponíveis offline.",
            route: "/chain",
            backendDependency: "/api/chain, /api/chain-inspect (UI interativa /chain: PROPOSED)",
          },
          usf_telemetry: {
            status: "DEGRADED",
            justification: "Endpoint /api/usf indisponível offline; degradado para HOLD.",
            route: "/usf",
            backendDependency: "/api/usf",
          },
          governance_workbench: {
            status: "DEGRADED",
            justification: "Endpoint /api/governance indisponível offline; degradado para HOLD.",
            route: "/governance",
            backendDependency: "/api/governance",
          },
          experiment_lab: {
            status: "DEGRADED",
            justification: "Endpoint /api/lab indisponível offline; degradado para HOLD.",
            route: "/lab",
            backendDependency: "/api/lab",
          },
          network_browser_node: {
            status: "AVAILABLE",
            justification:
              "Painel /network do Browser Node P6 operacional no navegador (DID:key Ed25519 não-extraível em IndexedDB); limitações permanentes P2P-AC07: sem daemon Tor local (NO_LOCAL_TOR_DAEMON), sem túnel WireGuard local (NO_LOCAL_WIREGUARD) e sem listening TCP direto (NO_DIRECT_TCP_LISTENING).",
            route: "/network",
            backendDependency: "nenhuma no servidor (WebCrypto/IndexedDB local e relays P2 autenticados)",
            limitations: [
              "NO_LOCAL_TOR_DAEMON",
              "NO_LOCAL_WIREGUARD",
              "NO_DIRECT_TCP_LISTENING",
            ],
          },
          developer_portal: {
            status: "DEGRADED",
            justification: "Runtime serverless indisponível em prévia estática.",
            route: "/developers",
            backendDependency: "/api/spec",
          },
          docs: {
            status: "AVAILABLE",
            justification: "Documentação estática disponível; contratos ao vivo requerem /api/spec.",
            route: "/docs",
            backendDependency: "/api/spec",
          },
        },
        arkheChain: {
          devnetRpc: {
            network: "devnet",
            reachable: false,
            mode: "offline_fallback",
            latencyMs: null,
          },
        },
      };
    case "/api/chain-inspect": {
      const failClosedFallback: ArkheChainInspectFallbackResponse & {
        verified: false;
        offline: true;
        status: "HOLD";
      } = {
        schema: "arkhe.chain-inspect.v2",
        valid: false,
        verified: false,
        offline: true,
        status: "HOLD",
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        kind: ctx.inspectKind,
        checkedAt,
        source: "static-preview-fallback",
      };
      return failClosedFallback;
    }
    case "/api/verify":
      return {
        schema: "arkhe.verify.v2",
        network: "devnet",
        signature: ctx.verifySignature.trim(),
        verified: false,
        offline: true,
        status: "HOLD",
        epistemicStatus: "HOLD",
        mode: "offline_fallback",
        checkedAt,
        reason: "OFFLINE_UNVERIFIED",
        source: "static-preview-fallback",
      };
    case "/api/rpc":
      return {
        jsonrpc: "2.0",
        id: 1,
        verified: false,
        offline: true,
        status: "HOLD",
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        result: {
          mode: "offline_fallback",
          network: "devnet",
          method: ctx.rpcMethod,
        },
        checkedAt,
        source: "static-preview-fallback",
      };
    case "/api/csp-report":
      return {
        schema: "arkhe.csp-report.v1",
        accepted: false,
        offline: true,
        dataBoundary: "DEGRADED",
        epistemicStatus: "HOLD",
        reason: "OFFLINE_UNVERIFIED",
        persistenceNote:
          "Registro em log estruturado sem persistência em banco de dados (serverless stateless).",
        checkedAt,
        source: "static-preview-fallback",
      };
  }
}

export function ApiExplorer({ initialPath, endpoints }: ApiExplorerProps = {}) {
  const endpointCatalog = endpoints && endpoints.length > 0 ? endpoints : PUBLIC_ENDPOINTS_FALLBACK;
  const defaultPath: ExplorablePath = initialPath ?? "/api/overview";
  const [selectedPath, setSelectedPath] = useState<ExplorablePath>(defaultPath);
  const [inspectKind, setInspectKind] = useState<ArkheChainInspectKind>("anchor");
  const [inspectPayload, setInspectPayload] = useState<string>(
    JSON.stringify(CHAIN_INSPECT_SAMPLES.anchor, null, 2),
  );
  const [governanceKind, setGovernanceKind] = useState<GovernanceDomainKind>("aaca_claim");
  const [governancePayload, setGovernancePayload] = useState<string>(
    JSON.stringify(
      {
        claimId: "AACA-CLAIM-01",
        tau: "CONFIRMADO",
        statement: "Teorema de disciplina tau sem axiomas fenomenais.",
        proofArtifactUri: "lean-llm-agi/AacaFormalVerification.lean#tau_discipline",
        digestSha256: "4b1cd989071a918689e81c6e201d3d8676fcf57d055a9e4cf9c7a2a03bfa1d96",
      },
      null,
      2,
    ),
  );
  const [labKind, setLabKind] = useState<LabArtifactKind>("ablation_protocol");
  const [labPayload, setLabPayload] = useState<string>(
    JSON.stringify(
      {
        experimentId: "exp-acal-2026-01",
        hypothesis: "Ablação multi-seed em modo determinístico.",
        seeds: 5,
        controlBaseline: "baseline-gwt-v1",
        falsificationCriterion: "p < 0.01",
        preregistered: true,
      },
      null,
      2,
    ),
  );
  const [verifySignature, setVerifySignature] = useState<string>(
    "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  );
  const [rpcMethod, setRpcMethod] = useState<ReadOnlyRpcMethod>("getHealth");
  const [rpcParams, setRpcParams] = useState<string>("[]");
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<RequestFeedback>({
    kind: "ok",
    message: "Selecione um endpoint e clique em Executar.",
  });
  const [responseText, setResponseText] = useState<string>(
    JSON.stringify(
      buildLocalFallback(defaultPath, {
        inspectKind: "anchor",
        governanceKind: "aaca_claim",
        labKind: "ablation_protocol",
        verifySignature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        rpcMethod: "getHealth",
      }),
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

  useEffect(() => {
    if (!initialPath) return;
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setLoading(false);
    setSelectedPath(initialPath);
    setResponseText(
      JSON.stringify(
        buildLocalFallback(initialPath, {
          inspectKind,
          governanceKind,
          labKind,
          verifySignature,
          rpcMethod,
        }),
        null,
        2,
      ),
    );
    setFeedback({ kind: "ok", message: `Contrato selecionado: ${initialPath}` });
  }, [initialPath]);

  const selectedEndpoint = endpointCatalog.find((ep) => ep.path === selectedPath);
  const currentFallbackCtx: FallbackContext = {
    inspectKind,
    governanceKind,
    labKind,
    verifySignature,
    rpcMethod,
  };

  async function runRequest() {
    let fetchInit: RequestInit = { method: "GET" };

    if (selectedPath === "/api/lab") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(labPayload);
      } catch {
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "MALFORMED_JSON",
            message: "JSON malformado no campo de payload do laboratório.",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: JSON malformado no campo de payload do laboratório.",
        });
        return;
      }

      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "INVALID_ARTIFACT_PAYLOAD",
            message: "O payload do laboratório deve ser um objeto JSON não nulo.",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: o payload do laboratório deve ser um objeto JSON não nulo.",
        });
        return;
      }

      fetchInit = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: labKind,
          payload: parsed,
        }),
      };
    } else if (selectedPath === "/api/chain-inspect") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(inspectPayload);
      } catch {
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "MALFORMED_JSON",
            message: "JSON malformado no campo de payload.",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: JSON malformado no campo de payload.",
        });
        return;
      }

      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "INVALID_ARTIFACT_PAYLOAD",
            message: "O payload deve ser um objeto JSON não nulo (ex.: { ... }).",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: o payload deve ser um objeto JSON não nulo.",
        });
        return;
      }

      fetchInit = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: inspectKind,
          payload: parsed,
        }),
      };
    } else if (selectedPath === "/api/governance") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(governancePayload);
      } catch {
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "MALFORMED_JSON",
            message: "JSON malformado no campo de payload de governança.",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: JSON malformado no campo de payload de governança.",
        });
        return;
      }

      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        const errorPayload: ArkheApiErrorPayload = {
          valid: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "INVALID_GOVERNANCE_PAYLOAD",
            message: "O payload de governança deve ser um objeto JSON não nulo (ex.: { ... }).",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: o payload de governança deve ser um objeto JSON não nulo.",
        });
        return;
      }

      fetchInit = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: governanceKind,
          payload: parsed,
        }),
      };
    } else if (selectedPath === "/api/verify") {
      const trimmedSig = verifySignature.trim();
      if (!trimmedSig || !BASE58_SIG_RE.test(trimmedSig)) {
        const errorPayload: ArkheApiErrorPayload = {
          verified: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "INVALID_SIGNATURE",
            message: "Informe uma assinatura base58 válida da Solana Devnet (32 a 88 caracteres).",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: assinatura Solana Devnet base58 inválida.",
        });
        return;
      }

      fetchInit = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          signature: trimmedSig,
          network: "devnet",
        }),
      };
    } else if (selectedPath === "/api/rpc") {
      let parsedParams: unknown;
      try {
        parsedParams = JSON.parse(rpcParams);
      } catch {
        const errorPayload: ArkheApiErrorPayload = {
          verified: false,
          epistemicStatus: "HOLD",
          checkedAt: new Date().toISOString(),
          error: {
            code: "MALFORMED_JSON",
            message: "JSON malformado no campo de parâmetros RPC.",
          },
        };
        setResponseText(JSON.stringify(errorPayload, null, 2));
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: parâmetros JSON-RPC malformados.",
        });
        return;
      }

      if (!Array.isArray(parsedParams)) {
        setResponseText(
          JSON.stringify(
            {
              verified: false,
              epistemicStatus: "HOLD",
              checkedAt: new Date().toISOString(),
              error: {
                code: "INVALID_RPC_PARAMS",
                message: "O campo 'params' deve ser um array JSON (ex.: []).",
              },
            },
            null,
            2,
          ),
        );
        setFeedback({
          kind: "validation_error",
          message: "Erro de validação: 'params' deve ser um array JSON.",
        });
        return;
      }

      fetchInit = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: rpcMethod,
          params: parsedParams,
          network: "devnet",
        }),
      };
    } else if (selectedPath === "/api/csp-report") {
      fetchInit = {
        method: "POST",
        headers: { "Content-Type": "application/csp-report" },
        body: JSON.stringify({
          "csp-report": {
            "document-uri": "https://arkhe.computer/developers",
            "violated-directive": "script-src-elem",
            "effective-directive": "script-src-elem",
            "blocked-uri": "https://example.invalid/probe.js",
            disposition: "report",
          },
        }),
      };
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setLoading(true);
    setFeedback({ kind: "ok", message: `Consultando ${selectedPath}...` });
    try {
      const res = await fetch(selectedPath, {
        ...fetchInit,
        signal: controller.signal,
      });
      const contentType = res.headers.get("content-type") || "";
      if (res.status === 204) {
        setResponseText(
          JSON.stringify(
            {
              status: 204,
              accepted: true,
              dataBoundary: "DEGRADED",
              persistenceNote:
                "Relatório CSP registrado em log estruturado (sem banco de dados).",
            },
            null,
            2,
          ),
        );
        setFeedback({
          kind: "ok",
          message: `HTTP 204: relatório aceito por ${selectedPath} (log estruturado sem banco).`,
        });
        return;
      }
      if (!contentType.includes("application/json")) {
        const fallback = buildLocalFallback(selectedPath, currentFallbackCtx);
        setResponseText(JSON.stringify(fallback, null, 2));
        setFeedback({
          kind: "offline",
          message:
            "Prévia estática local (sem runtime serverless Vercel): exibindo contrato fail-closed local.",
        });
        return;
      }

      const parsed = await safeParseJsonResponse(res, selectedPath);
      if (!parsed.ok) {
        setResponseText(
          JSON.stringify(
            {
              verified: false,
              valid: false,
              status: parsed.status,
              epistemicStatus: "HOLD",
              checkedAt: new Date().toISOString(),
              error: {
                code: parsed.code,
                message: parsed.message,
                violations: parsed.violations,
              },
            },
            null,
            2,
          ),
        );
        setFeedback({
          kind: "schema_error",
          message: `DEGRADED (${parsed.code}): ${parsed.message}`,
        });
        return;
      }

      if (!res.ok) {
        const errCheck = validateApiErrorResponse(parsed.data, selectedPath);
        setResponseText(
          JSON.stringify(
            errCheck.ok
              ? errCheck.data
              : {
                  verified: false,
                  valid: false,
                  status: errCheck.status,
                  epistemicStatus: "HOLD",
                  checkedAt: new Date().toISOString(),
                  error: {
                    code: errCheck.code,
                    message: errCheck.message,
                    violations: errCheck.violations,
                  },
                  rawPayload: parsed.data,
                },
            null,
            2,
          ),
        );
        setFeedback({
          kind: errCheck.ok ? "http_error" : "schema_error",
          message: errCheck.ok
            ? `HTTP ${res.status}: erro retornado por ${selectedPath}.`
            : `HTTP ${res.status} / DEGRADED: ${errCheck.message}`,
        });
        return;
      }

      if (selectedPath === "/api/csp-report") {
        setResponseText(JSON.stringify(parsed.data, null, 2));
        setFeedback({
          kind: "ok",
          message: `HTTP ${res.status}: resposta ao vivo de ${selectedPath}.`,
        });
        return;
      }

      const validated = validateEndpointResponse(selectedPath, parsed.data);
      if (!validated.ok) {
        setResponseText(
          JSON.stringify(
            {
              verified: false,
              valid: false,
              status: validated.status,
              epistemicStatus: "HOLD",
              checkedAt: new Date().toISOString(),
              error: {
                code: validated.code,
                message: validated.message,
                violations: validated.violations,
              },
              rawPayload: parsed.data,
            },
            null,
            2,
          ),
        );
        setFeedback({
          kind: "schema_error",
          message: `DEGRADED (${validated.code}): ${validated.message}`,
        });
        return;
      }

      setResponseText(JSON.stringify(validated.data, null, 2));
      setFeedback({
        kind: "ok",
        message: `HTTP ${res.status}: resposta ao vivo de ${selectedPath}.`,
      });
    } catch (err) {
      if (
        controller.signal.aborted ||
        (err instanceof Error && err.name === "AbortError") ||
        (err instanceof DOMException && err.name === "AbortError")
      ) {
        return;
      }
      const fallback = buildLocalFallback(selectedPath, currentFallbackCtx);
      setResponseText(JSON.stringify(fallback, null, 2));
      setFeedback({
        kind: "offline",
        message: "Modo offline/fallback: verificação indisponível (fail-closed).",
      });
    } finally {
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
        setLoading(false);
      }
    }
  }

  const isAlert =
    feedback.kind === "validation_error" ||
    feedback.kind === "http_error" ||
    feedback.kind === "schema_error";

  return (
    <section className="section" aria-labelledby="explorer-heading">
      <div className="section-header">
        <h2 id="explorer-heading">Explorador Interativo de APIs</h2>
        <p className="section-subtitle">
          Inspecione os {EXPLORABLE_PATHS.length} endpoints públicos fail-closed de{" "}
          <code>arkhe.computer</code>.
        </p>
      </div>

      <div className="explorer-grid">
        <div className="endpoint-list" role="group" aria-label="Selecionar endpoint da API">
          {EXPLORABLE_PATHS.map((epPath) => {
            const spec = endpointCatalog.find((item) => item.path === epPath);
            return (
              <button
                key={epPath}
                type="button"
                className="endpoint-btn"
                aria-pressed={selectedPath === epPath}
                disabled={loading}
                onClick={() => {
                  setSelectedPath(epPath);
                  setResponseText(
                    JSON.stringify(buildLocalFallback(epPath, currentFallbackCtx), null, 2),
                  );
                  setFeedback({ kind: "ok", message: `Contrato selecionado: ${epPath}` });
                }}
              >
                <div className="card-title-row">
                  <code>{epPath}</code>
                  <span
                    className={`badge ${spec?.dataBoundary === "DEGRADED" ? "badge-warn" : "badge-info"}`}
                  >
                    {spec?.method ?? "GET"}
                    {spec?.dataBoundary === "DEGRADED" ? " · DEGRADED" : ""}
                  </span>
                </div>
                <p className="endpoint-description">{spec?.description}</p>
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

          {selectedEndpoint?.persistenceNote && (
            <p className="status-note">
              <strong>Nota de fronteira ({selectedEndpoint.dataBoundary ?? "DEGRADED"}):</strong>{" "}
              {selectedEndpoint.persistenceNote}
            </p>
          )}

          {selectedPath === "/api/lab" && (
            <div>
              <div className="form-row">
                <label htmlFor="explorer-lab-kind-select">Tipo de artefato de laboratório (kind):</label>
                <select
                  id="explorer-lab-kind-select"
                  className="field-select"
                  value={labKind}
                  disabled={loading}
                  onChange={(e) => setLabKind(e.target.value as LabArtifactKind)}
                >
                  <option value="ablation_protocol">ablation_protocol</option>
                  <option value="asm_trace">asm_trace</option>
                  <option value="foundry_lineage">foundry_lineage</option>
                </select>
              </div>
              <label htmlFor="explorer-lab-payload-input" className="field-label">
                Payload JSON (máximo 64 KB):
              </label>
              <textarea
                id="explorer-lab-payload-input"
                className="field-textarea"
                value={labPayload}
                disabled={loading}
                aria-invalid={feedback.kind === "validation_error"}
                onChange={(e) => setLabPayload(e.target.value)}
              />
            </div>
          )}

          {selectedPath === "/api/chain-inspect" && (
            <div>
              <div className="form-row">
                <label htmlFor="inspect-kind-select">Tipo de artefato (kind):</label>
                <select
                  id="inspect-kind-select"
                  className="field-select"
                  value={inspectKind}
                  disabled={loading}
                  onChange={(e) => {
                    const nextKind = e.target.value as ArkheChainInspectKind;
                    setInspectKind(nextKind);
                    setInspectPayload(JSON.stringify(CHAIN_INSPECT_SAMPLES[nextKind], null, 2));
                  }}
                >
                  {INSPECT_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {kind}
                    </option>
                  ))}
                </select>
              </div>
              <label htmlFor="inspect-payload-input" className="field-label">
                Payload JSON (máximo 64 KB):
              </label>
              <textarea
                id="inspect-payload-input"
                className="field-textarea"
                value={inspectPayload}
                disabled={loading}
                aria-invalid={feedback.kind === "validation_error"}
                onChange={(e) => setInspectPayload(e.target.value)}
              />
            </div>
          )}

          {selectedPath === "/api/governance" && (
            <div>
              <div className="form-row">
                <label htmlFor="governance-kind-select">Domínio de governança (kind):</label>
                <select
                  id="governance-kind-select"
                  className="field-select"
                  value={governanceKind}
                  disabled={loading}
                  onChange={(e) => setGovernanceKind(e.target.value as GovernanceDomainKind)}
                >
                  {GOVERNANCE_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {kind}
                    </option>
                  ))}
                </select>
              </div>
              <label htmlFor="governance-explorer-payload-input" className="field-label">
                Payload JSON de governança (máximo 64 KB):
              </label>
              <textarea
                id="governance-explorer-payload-input"
                className="field-textarea"
                value={governancePayload}
                disabled={loading}
                aria-invalid={feedback.kind === "validation_error"}
                onChange={(e) => setGovernancePayload(e.target.value)}
              />
            </div>
          )}

          {selectedPath === "/api/verify" && (
            <div>
              <div className="form-row">
                <label htmlFor="verify-signature-input">
                  Assinatura Solana Devnet (<code>signature</code> base58):
                </label>
              </div>
              <input
                id="verify-signature-input"
                type="text"
                className="field-input field-input-full"
                value={verifySignature}
                disabled={loading}
                aria-invalid={feedback.kind === "validation_error"}
                placeholder="Ex.: 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
                onChange={(e) => setVerifySignature(e.target.value)}
              />
            </div>
          )}

          {selectedPath === "/api/rpc" && (
            <div>
              <div className="form-row">
                <label htmlFor="rpc-method-select">
                  Método JSON-RPC somente leitura (Devnet):
                </label>
                <select
                  id="rpc-method-select"
                  className="field-select"
                  value={rpcMethod}
                  disabled={loading}
                  onChange={(e) => setRpcMethod(e.target.value as ReadOnlyRpcMethod)}
                >
                  {READ_ONLY_RPC_METHODS.map((method) => (
                    <option key={method} value={method}>
                      {method}
                    </option>
                  ))}
                </select>
              </div>
              <label htmlFor="rpc-params-input" className="field-label">
                Parâmetros JSON (<code>params</code>, array máximo 12 KB):
              </label>
              <textarea
                id="rpc-params-input"
                className="field-textarea"
                value={rpcParams}
                disabled={loading}
                aria-invalid={feedback.kind === "validation_error"}
                onChange={(e) => setRpcParams(e.target.value)}
              />
            </div>
          )}

          {isAlert ? (
            <p role="alert" aria-live="assertive" className="explorer-alert">
              {feedback.message}
            </p>
          ) : (
            <p role="status" aria-live="polite" className="explorer-status">
              {feedback.message}
            </p>
          )}

          <pre className="code-panel" tabIndex={0}>
            <code>{responseText}</code>
          </pre>
        </div>
      </div>
    </section>
  );
}
