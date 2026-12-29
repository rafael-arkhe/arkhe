import {
  ARKHE_API_ENDPOINTS,
  ARKHE_TRUST_BOUNDARIES,
  SNAPSHOT_DATE,
  USF_AC_MATRIX_TELEMETRY_SCHEMA,
  USF_AUTHORITY_BANNER,
  USF_CANONICAL_AC_SPECS,
  USF_FAIL_CLOSED_POLICY,
  USF_NORMATIVE_GATES,
  USF_P7_CONTRACT_VERSION,
  USF_P7_SPEC_ID,
  USF_VALID_VERDICTS,
} from "../../lib/catalog.js";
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
  UsfAcGateTelemetryEntry,
  UsfEvidenceVerdict,
  UsfLabTelemetryEntry,
} from "../../lib/contracts";

export const SNAPSHOT_UPDATED_AT: string = SNAPSHOT_DATE;

export const GATE_LABELS: Record<ArkheChainGate["status"], string> = {
  logged: "Registrado",
  pending: "Pendente",
  partial: "Parcial",
  open: "Aberto",
  scaffold: "Scaffold",
};

export const TRUST_BOUNDARIES_FALLBACK: readonly ArkheTrustBoundary[] = ARKHE_TRUST_BOUNDARIES;

export const PUBLIC_ENDPOINTS_FALLBACK: readonly ArkheEndpointSpec[] = ARKHE_API_ENDPOINTS;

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
    case "FRESH":
    case "VERIFIED":
      return "CONFIRMADO";
    case "IMPLEMENTED":
      return "DERIVADO";
    case "DECLARED":
      return "REPORTADO";
    case "FAIL_CLOSED_MISSING":
    case "UNAVAILABLE":
    case "MISSING":
    case "":
      return "NÃO ENCONTRADO";
    case "STALE_UNVERIFIED":
    case "FAIL_CLOSED_EXPIRED":
    case "FAIL_CLOSED_INVALID":
    case "EXPIRED":
    case "HYPOTHESIS":
    case "HOLD":
    default:
      return "HIPÓTESE";
  }
}

export const USF_AC_GATE_IDS: readonly UsfAcGateId[] = USF_CANONICAL_AC_SPECS.map(
  ([ac_id]) => ac_id,
);

const VALID_USF_GATE_IDS = new Set<string>(USF_AC_GATE_IDS);
const VALID_USF_VERDICTS = new Set<string>(USF_VALID_VERDICTS);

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
  contractVersion: USF_P7_CONTRACT_VERSION,
  specId: USF_P7_SPEC_ID,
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
  authorityBanner: USF_AUTHORITY_BANNER,
  failClosedPolicy: USF_FAIL_CLOSED_POLICY,
  agiChecklist: {
    passed: 0,
    total: 48,
    percentage: "0%",
    o06Status: "VERIFIED",
    portalFreezeGate: USF_AUTHORITY_BANNER.freeze_gate_label,
  },
  filters: {
    gate: null,
    status: null,
    lab: null,
  },
  summary: {
    total_ac_gates: 0,
    passed_ac_gates: 0,
    stale_snapshot_passed_ac_gates: null,
    total_labs: 0,
    implemented_labs: 0,
    verified_labs: 0,
    stale_snapshot_verified_labs: null,
    declared_or_not_run_labs: 0,
  },
  telemetry: {
    schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
    measured_at_utc: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
    max_age_seconds: 900,
    status: "HOLD",
    data_mode: "contract_snapshot",
    data_boundary: "DEGRADED",
    normative_gates: USF_NORMATIVE_GATES,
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
 * responses must never remain FRESH/VERIFIED and must degrade telemetry.status to HOLD,
 * counters to 0, verdicts to UNKNOWN, lab claims to STALE_UNVERIFIED, and digests to null.
 */
export function degradeUsfSnapshotToHold(snapshot: ArkheUsfResponse): ArkheUsfResponse {
  const degradedGates: UsfAcGateTelemetryEntry[] = snapshot.telemetry.ac_gates.map((gate) => ({
    ...gate,
    verdict: "UNKNOWN",
    evidence_digest: null,
    digest_source: null,
    evidence_status: "UNAVAILABLE",
  }));
  const degradedLabs: UsfLabTelemetryEntry[] = snapshot.telemetry.labs.map((lab) => ({
    ...lab,
    epistemic_claim: "STALE_UNVERIFIED",
    verdict: "UNKNOWN",
    probe_digest: null,
    digest_source: null,
    evidence_status: "UNAVAILABLE",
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
      declared_or_not_run_labs: degradedLabs.length,
    },
    telemetry: {
      ...snapshot.telemetry,
      status: "HOLD",
      ac_gates: degradedGates,
      labs: degradedLabs,
    },
    filteredGates: degradedGates,
    filteredLabs: degradedLabs,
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
