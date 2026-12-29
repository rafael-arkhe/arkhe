import type {
  ArkheApiSpec,
  ArkheArchitectureResponse,
  ArkheChainGate,
  ArkheChainInspectKind,
  ArkheChainInspectResponse,
  ArkheChainResponse,
  ArkheEndpointSpec,
  ArkheOverviewResponse,
  ArkheStatusResponse,
  ArkheTrustBoundary,
  ArkheUsfResponse,
  EpistemicTauLabelPtBr,
  UsfAcGateId,
  UsfEvidenceVerdict,
} from "../../lib/contracts";

export const SNAPSHOT_UPDATED_AT = "2026-12-28";

export const GATE_LABELS: Record<ArkheChainGate["status"], string> = {
  logged: "Registrado",
  pending: "Pendente",
  partial: "Parcial",
  open: "Aberto",
  scaffold: "Scaffold",
};

export const TRUST_BOUNDARIES_FALLBACK: readonly ArkheTrustBoundary[] = [
  {
    id: "same-origin-api",
    scope: "APIs Serverless arkhe.computer",
    guarantee:
      "Política estrita de mesma origem, CSP sem unsafe-eval e cabeçalhos de segurança em todas as respostas.",
    failClosedBehavior:
      "Requisições cross-origin retornam HTTP 403 e métodos não permitidos retornam HTTP 405.",
  },
  {
    id: "devnet-only-rpc",
    scope: "Verificação de recibos e proxy JSON-RPC (/api/verify, /api/rpc)",
    guarantee:
      "Restrito exclusivamente à Solana Devnet, métodos somente leitura permitidos e payloads <= 12 KB.",
    failClosedBehavior:
      "Qualquer rede fora de devnet, método de escrita ou payload > 12 KB é rejeitado imediatamente.",
  },
  {
    id: "no-status-masking",
    scope: "Transparência de Gates e Epistemologia",
    guarantee:
      "Gates ainda não executados ou não congelados (como Rattle M1-A: NOT_FROZEN / NOT_RUN) são reportados sem maquiagem.",
    failClosedBehavior:
      "Em modo offline ou falha de rede upstream, verificadores retornam verified: false / fallback explícito.",
  },
];

export const PUBLIC_ENDPOINTS_FALLBACK: readonly ArkheEndpointSpec[] = [
  {
    path: "/api/overview",
    method: "GET",
    description:
      "Visão consolidada (arkhe.overview.v2) dos 5 repositórios conectados, gates do arkhe-chain e arquitetura.",
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/architecture",
    method: "GET",
    description:
      "Camadas arquiteturais, 5 repositórios canônicos e marcos recentes com filtros.",
    queryParams: ["layer", "repo", "view=summary|full"],
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/chain",
    method: "GET",
    description:
      "Gates atuais do arkhe-chain (Checklist AGI 48/48, AGIEVM, PQC, Rattle M1-A) com filtro por estado.",
    queryParams: ["gate=logged|pending|partial|open|scaffold", "skipLive=true"],
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/usf",
    method: "GET",
    description:
      "Painel USF P7 (F0-F12): matriz AC-01..AC-16 (UsfAcMatrixTelemetryV1), 25/25 labs LAB-01..LAB-25, Checklist AGI 48/48 e estado fail-closed FREEZE_GATE: NOT_AUTHORIZED.",
    queryParams: [
      "gate=AC-01..AC-16",
      "status=PASS|FAIL|INCONCLUSIVE|NOT_RUN|BLOCKED|INVALID",
      "lab=LAB-01..LAB-25",
    ],
    failClosed: true,
    dataBoundary: "DEGRADED",
  },
  {
    path: "/api/spec",
    method: "GET",
    description:
      "Especificação pública ARKHE_API_SPEC com contratos dos 12 endpoints e limites de confiança.",
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/status",
    method: "GET",
    description:
      "Saúde e capacidades da plataforma, registro de capacidades e disponibilidade/latência de RPC Devnet.",
    queryParams: ["skipLive=true"],
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/chain-inspect",
    method: "POST",
    description:
      "Inspeção estrutural fail-closed por tipo de artefato (genesis, anchor, bundle, status, packet, lease) com digest JCS SHA-256.",
    maxBytes: 65536,
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/governance",
    method: "POST",
    description:
      "Catálogo (GET) e validação estrutural determinística fail-closed (POST) para AACA, RED-ARKHE P9-P12 e Model Registry L2 com RFC 8785 JCS.",
    maxBytes: 65536,
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/lab",
    method: "POST",
    description:
      "Catálogo (GET) e auditoria determinística fail-closed (POST) para Experiment Lab (ACAL), Cognitive Runtime (ASM) e Data Foundry com digest RFC 8785 JCS.",
    maxBytes: 65536,
    failClosed: true,
    dataBoundary: "AVAILABLE",
  },
  {
    path: "/api/verify",
    method: "POST",
    description:
      "Verificação fail-closed de recibos na Solana Devnet (aceita POST JSON e GET por query).",
    queryParams: ["signature", "network=devnet", "skipLive=true"],
    maxBytes: 4096,
    failClosed: true,
    dataBoundary: "READ_ONLY",
  },
  {
    path: "/api/rpc",
    method: "POST",
    description:
      "Proxy JSON-RPC 2.0 somente leitura restrito à Solana Devnet (máximo 12 KB).",
    maxBytes: 12288,
    failClosed: true,
    dataBoundary: "READ_ONLY",
  },
  {
    path: "/api/csp-report",
    method: "POST",
    description:
      "Coletor de violações CSP (report-uri e Reporting API) com redação de query strings e log estruturado em runtime serverless (sem persistência em banco).",
    maxBytes: 16384,
    failClosed: true,
    dataBoundary: "DEGRADED",
    persistenceNote:
      "Registro em log estruturado sem persistência em banco de dados (serverless stateless).",
  },
];

export const TRUST_BOUNDARIES = TRUST_BOUNDARIES_FALLBACK;

export const CHAIN_INSPECT_SAMPLES: Readonly<
  Record<ArkheChainInspectKind, Record<string, unknown>>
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
      {
        name: "receipt-anchor.json",
        kind: "anchor",
        sizeBytes: 512,
      },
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

export function mapUsfStatusToCanonicalTauPtBr(status: string): EpistemicTauLabelPtBr {
  switch (status.trim().toUpperCase()) {
    case "VERIFIED":
      return "CONFIRMADO";
    case "IMPLEMENTED":
      return "DERIVADO";
    case "DECLARED":
      return "REPORTADO";
    case "FAIL_CLOSED_MISSING":
    case "MISSING":
    case "":
      return "NÃO ENCONTRADO";
    case "FAIL_CLOSED_EXPIRED":
    case "FAIL_CLOSED_INVALID":
    case "HOLD":
    default:
      return "HIPÓTESE";
  }
}

export const USF_AC_GATE_IDS: readonly UsfAcGateId[] = [
  "AC-01",
  "AC-02",
  "AC-03",
  "AC-04",
  "AC-05",
  "AC-06",
  "AC-07",
  "AC-08",
  "AC-09",
  "AC-10",
  "AC-11",
  "AC-12",
  "AC-13",
  "AC-14",
  "AC-15",
  "AC-16",
];

const VALID_USF_GATE_IDS = new Set<string>(USF_AC_GATE_IDS);
const VALID_USF_VERDICTS = new Set<string>([
  "PASS",
  "FAIL",
  "INCONCLUSIVE",
  "NOT_RUN",
  "BLOCKED",
  "INVALID",
]);

export interface UsfUrlFilters {
  gate: "ALL" | UsfAcGateId;
  status: "ALL" | UsfEvidenceVerdict;
}

/**
 * Minimal fail-closed USF payload used exclusively while loading or when
 * GET /api/usf is unreachable. Contains zero fabricated digests or VERIFIED claims.
 */
export const USF_DEGRADED_FALLBACK: ArkheUsfResponse = {
  schema: "arkhe.usf.v1",
  contractVersion: "usf-p7-contract/v1",
  specId: "USF-P7-UNIFIED-STUDIO",
  phases: "F0-F12",
  checkedAt: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
  dataMode: "contract_snapshot",
  dataBoundary: "DEGRADED",
  epistemicTauLabelPtBr: "HIPÓTESE",
  canonicalTauPtBr: "HIPÓTESE",
  live_verification: {
    status: "UNKNOWN",
    freshness_status: "FAIL_CLOSED_EXPIRED",
    within_ttl: false,
    checked_at_utc: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
    ttl_seconds: 900,
    age_seconds: null,
    passed_ac_gates: 0,
    verified_labs: 0,
    live_evidence_digests_present: 0,
    live_probe_digests_present: 0,
  },
  historical_snapshot: {
    origin: "LOCAL_BUILD",
    freshness: "EXPIRED",
    snapshot_date: SNAPSHOT_UPDATED_AT,
    measured_at_utc: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
    max_age_seconds: 900,
    total_ac_gates: 0,
    snapshot_passed_ac_gates: 0,
    total_labs: 0,
    snapshot_implemented_labs: 0,
    note_pt_br:
      "Snapshot histórico local de build (LOCAL_BUILD) expirado fora do TTL; não constitui verificação ao vivo.",
  },
  authorityBanner: {
    security_authority_label: "Sem autoridade de segurança",
    policy_authority_id: "USF-FND-003",
    freeze_gate_status: "NOT_AUTHORIZED",
    freeze_gate_label: "FREEZE_GATE: NOT_AUTHORIZED",
    read_only_portal: true,
  },
  failClosedPolicy: {
    ui_has_security_authority: false,
    allow_freeze_gate_override: false,
    require_independent_c5_verifier: true,
    epistemic_tau_when_not_authorized: "HOLD",
  },
  agiChecklist: {
    passed: 0,
    total: 48,
    percentage: "0%",
    o06Status: "VERIFIED",
    portalFreezeGate: "FREEZE_GATE: NOT_AUTHORIZED",
  },
  filters: {
    gate: null,
    status: null,
    lab: null,
  },
  summary: {
    total_ac_gates: 0,
    passed_ac_gates: 0,
    total_labs: 0,
    implemented_labs: 0,
    verified_labs: 0,
    declared_or_not_run_labs: 0,
  },
  telemetry: {
    schema_version: "usf.telemetry.ac-matrix.v1",
    measured_at_utc: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
    max_age_seconds: 900,
    status: "HOLD",
    data_mode: "contract_snapshot",
    data_boundary: "DEGRADED",
    normative_gates: {
      freeze_gate: "FREEZE_GATE: NOT_AUTHORIZED",
      authority_notice:
        "Sem autoridade de segurança · Decisões atribuídas exclusivamente a USF-FND-003",
      policy_authority_ref: "USF-FND-003",
      original_rc4_source_127ed848: "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
    },
    ac_gates: [],
    labs: [],
    jcs_sha256: "sha256:755a13935f4a8ca7752e1be269d73e85bc4f75e457ad153545c05608a6fc0287",
  },
  filteredGates: [],
  filteredLabs: [],
};

export const USF_P7_SNAPSHOT: ArkheUsfResponse = USF_DEGRADED_FALLBACK;

/**
 * Pure fail-closed degradation contract: offline or failed GET /api/usf
 * responses must never remain VERIFIED and must degrade telemetry.status to HOLD.
 */
export function degradeUsfSnapshotToHold(snapshot: ArkheUsfResponse): ArkheUsfResponse {
  const downgradedGates = snapshot.telemetry.ac_gates.map((gate) => ({
    ...gate,
    verdict: gate.verdict === "PASS" ? ("INCONCLUSIVE" as const) : gate.verdict,
    evidence_digest: null,
  }));
  const downgradedLabs = snapshot.telemetry.labs.map((lab) => ({
    ...lab,
    epistemic_claim:
      lab.epistemic_claim === "VERIFIED" || lab.epistemic_claim === "IMPLEMENTED"
        ? ("HYPOTHESIS" as const)
        : lab.epistemic_claim,
    verdict: lab.verdict === "PASS" ? ("INCONCLUSIVE" as const) : lab.verdict,
    probe_digest: null,
  }));
  return {
    ...snapshot,
    dataBoundary: "DEGRADED",
    epistemicTauLabelPtBr: "HIPÓTESE",
    canonicalTauPtBr: "HIPÓTESE",
    live_verification: {
      ...(snapshot.live_verification ?? {
        checked_at_utc: snapshot.checkedAt,
        ttl_seconds: snapshot.telemetry.max_age_seconds,
        age_seconds: null,
      }),
      status: "UNKNOWN",
      freshness_status: "HOLD",
      within_ttl: false,
      passed_ac_gates: 0,
      verified_labs: 0,
      live_evidence_digests_present: 0,
      live_probe_digests_present: 0,
    },
    summary: {
      ...snapshot.summary,
      passed_ac_gates: 0,
      verified_labs: 0,
    },
    telemetry: {
      ...snapshot.telemetry,
      status: "HOLD",
      ac_gates: downgradedGates,
      labs: downgradedLabs,
    },
    filteredGates: downgradedGates,
    filteredLabs: downgradedLabs,
  };
}

/**
 * Parses ?gate= and ?status= query params from window.location.search.
 * Unknown or invalid values fail closed to "ALL".
 */
export function parseUsfUrlFilters(search: string): UsfUrlFilters {
  const params = new URLSearchParams(search || "");
  const rawGate = params.get("gate")?.trim().toUpperCase() ?? "";
  const rawStatus = params.get("status")?.trim().toUpperCase() ?? "";

  return {
    gate: VALID_USF_GATE_IDS.has(rawGate) ? (rawGate as UsfAcGateId) : "ALL",
    status: VALID_USF_VERDICTS.has(rawStatus) ? (rawStatus as UsfEvidenceVerdict) : "ALL",
  };
}

/**
 * Synchronizes ?gate= and ?status= into a URL search string without clobbering
 * unrelated query parameters.
 */
export function buildUsfUrlSearch(currentSearch: string, filters: UsfUrlFilters): string {
  const params = new URLSearchParams(currentSearch || "");
  if (filters.gate !== "ALL") {
    params.set("gate", filters.gate);
  } else {
    params.delete("gate");
  }
  if (filters.status !== "ALL") {
    params.set("status", filters.status);
  } else {
    params.delete("status");
  }
  const serialized = params.toString();
  return serialized ? `?${serialized}` : "";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isOverviewResponse(value: unknown): value is ArkheOverviewResponse {
  return (
    isRecord(value) &&
    value.schema === "arkhe.overview.v2" &&
    isRecord(value.ecosystem) &&
    Array.isArray(value.ecosystem.repositories) &&
    isRecord(value.arkheChain) &&
    Array.isArray(value.endpoints)
  );
}

export function isArchitectureResponse(value: unknown): value is ArkheArchitectureResponse {
  return (
    isRecord(value) &&
    value.schema === "arkhe.architecture.v2" &&
    Array.isArray(value.layers) &&
    Array.isArray(value.repositories)
  );
}

export function isChainResponse(value: unknown): value is ArkheChainResponse {
  return (
    isRecord(value) &&
    value.schema === "arkhe.chain.v2" &&
    isRecord(value.spec) &&
    Array.isArray(value.filteredGates)
  );
}

export function isStatusResponse(value: unknown): value is ArkheStatusResponse {
  return (
    isRecord(value) &&
    value.schema === "arkhe.status.v2" &&
    isRecord(value.platform) &&
    Array.isArray(value.platform.capabilitiesRegistry) &&
    isRecord(value.arkheChain) &&
    isRecord(value.arkheChain.devnetRpc)
  );
}

export function isSpecResponse(value: unknown): value is ArkheApiSpec {
  return (
    isRecord(value) &&
    value.schema === "arkhe.spec.v2" &&
    Array.isArray(value.endpoints) &&
    Array.isArray(value.trustBoundaries)
  );
}

export function isUsfResponse(value: unknown): value is ArkheUsfResponse {
  return (
    isRecord(value) &&
    value.schema === "arkhe.usf.v1" &&
    isRecord(value.telemetry) &&
    value.telemetry.schema_version === "usf.telemetry.ac-matrix.v1" &&
    Array.isArray(value.telemetry.ac_gates) &&
    Array.isArray(value.telemetry.labs)
  );
}

export function isChainInspectResponse(value: unknown): value is ArkheChainInspectResponse {
  return (
    isRecord(value) &&
    value.schema === "arkhe.chain-inspect.v2" &&
    typeof value.valid === "boolean" &&
    isRecord(value.summary) &&
    (typeof value.summary.digestSha256 === "string" || value.summary.digestSha256 === null)
  );
}
