import {
  ARKHE_API_ENDPOINTS,
  ARKHE_ARCHITECTURE_LAYERS,
  ARKHE_CHAIN_SPEC,
  ARKHE_RECENT_MILESTONES,
  ARKHE_REPOSITORIES,
  ARKHE_TRUST_BOUNDARIES,
  SNAPSHOT_DATE,
  USF_AC_MATRIX_TELEMETRY_SCHEMA,
  USF_AUTHORITY_BANNER,
  USF_CANONICAL_AC_SPECS,
  USF_CANONICAL_LABS,
  USF_FAIL_CLOSED_POLICY,
  USF_NORMATIVE_GATES,
  USF_P7_CONTRACT_VERSION,
  USF_P7_SPEC_ID,
  USF_VALID_VERDICTS,
} from "../../lib/catalog.js";
import type {
  ArkheArchitectureLayer,
  ArkheChainGate,
  ArkheChainSpec,
  ArkheEndpointSpec,
  ArkheMilestone,
  ArkheRepository,
  ArkheTrustBoundary,
  ArkheUsfResponse,
  UsfAcGateId,
  UsfAcGateTelemetryEntry,
  UsfEvidenceVerdict,
  UsfLabTelemetryEntry,
} from "../../lib/contracts";

export const SNAPSHOT_UPDATED_AT: string = SNAPSHOT_DATE;

export const CONNECTED_REPOSITORIES: ArkheRepository[] = [...ARKHE_REPOSITORIES];

export const ARCHITECTURE_LAYERS: ArkheArchitectureLayer[] = [...ARKHE_ARCHITECTURE_LAYERS];

export const CHAIN_SPEC: ArkheChainSpec = ARKHE_CHAIN_SPEC;

export const RECENT_MILESTONES: ArkheMilestone[] = [...ARKHE_RECENT_MILESTONES];

export const TRUST_BOUNDARIES: ArkheTrustBoundary[] = [...ARKHE_TRUST_BOUNDARIES];

export const PUBLIC_ENDPOINTS: ArkheEndpointSpec[] = [...ARKHE_API_ENDPOINTS];

export const GATE_LABELS: Record<ArkheChainGate["status"], string> = {
  logged: "Registrado",
  pending: "Pendente",
  partial: "Parcial",
  open: "Aberto",
  scaffold: "Scaffold",
};

const USF_SNAPSHOT_GATES: UsfAcGateTelemetryEntry[] = USF_CANONICAL_AC_SPECS.map(
  ([ac_id, criterion, expected_evidence, test_symbol]) => ({
    ac_id,
    criterion,
    expected_evidence,
    test_symbol,
    verdict: "UNKNOWN" as const,
    evidence_digest: null,
    digest_source: null,
    evidence_status: "UNAVAILABLE" as const,
    summary_pt_br: `Critério ${ac_id} rebaixado fail-closed para UNKNOWN devido a telemetria expirada (FAIL_CLOSED_EXPIRED).`,
  }),
);

const USF_SNAPSHOT_LABS: UsfLabTelemetryEntry[] = USF_CANONICAL_LABS.map(([lab_id, domain]) => ({
  lab_id,
  domain,
  implemented: true,
  epistemic_claim: "STALE_UNVERIFIED" as const,
  verdict: "UNKNOWN" as const,
  probe_digest: null,
  digest_source: null,
  evidence_status: "UNAVAILABLE" as const,
  summary_pt_br: `Laboratório ${lab_id} (${domain}) rebaixado fail-closed para STALE_UNVERIFIED devido a telemetria expirada (FAIL_CLOSED_EXPIRED).`,
}));

export const USF_P7_SNAPSHOT: ArkheUsfResponse = {
  schema: "arkhe.usf.v1",
  contractVersion: USF_P7_CONTRACT_VERSION,
  specId: USF_P7_SPEC_ID,
  phases: "F0-F12",
  checkedAt: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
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
    total_ac_gates: USF_SNAPSHOT_GATES.length,
    snapshot_passed_ac_gates: 0,
    total_labs: USF_SNAPSHOT_LABS.length,
    snapshot_implemented_labs: USF_SNAPSHOT_LABS.length,
    note_pt_br:
      "Snapshot histórico local de build (LOCAL_BUILD) expirado fora do TTL; não constitui verificação ao vivo.",
  },
  authorityBanner: USF_AUTHORITY_BANNER,
  failClosedPolicy: USF_FAIL_CLOSED_POLICY,
  agiChecklist: {
    passed: CHAIN_SPEC.agiChecklist.passed,
    total: CHAIN_SPEC.agiChecklist.total,
    percentage: CHAIN_SPEC.agiChecklist.percentage,
    o06Status: CHAIN_SPEC.agiChecklist.o06Status,
    portalFreezeGate: USF_AUTHORITY_BANNER.freeze_gate_label,
  },
  filters: {
    gate: null,
    status: null,
    lab: null,
  },
  summary: {
    total_ac_gates: USF_SNAPSHOT_GATES.length,
    passed_ac_gates: 0,
    stale_snapshot_passed_ac_gates: null,
    total_labs: USF_SNAPSHOT_LABS.length,
    implemented_labs: USF_SNAPSHOT_LABS.length,
    verified_labs: 0,
    stale_snapshot_verified_labs: null,
    declared_or_not_run_labs: USF_SNAPSHOT_LABS.length,
  },
  telemetry: {
    schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
    measured_at_utc: `${SNAPSHOT_UPDATED_AT}T00:00:00.000Z`,
    max_age_seconds: 900,
    status: "FAIL_CLOSED_EXPIRED",
    normative_gates: USF_NORMATIVE_GATES,
    ac_gates: USF_SNAPSHOT_GATES,
    labs: USF_SNAPSHOT_LABS,
    jcs_sha256: "sha256:fc6ccd77fb7c5fb8de2a610924143d15b9da92d136df635d0bddfbbf7b8c0820",
  },
  filteredGates: USF_SNAPSHOT_GATES,
  filteredLabs: USF_SNAPSHOT_LABS,
};

const VALID_USF_GATE_IDS = new Set<string>(USF_SNAPSHOT_GATES.map((gate) => gate.ac_id));
const VALID_USF_VERDICTS = new Set<string>(USF_VALID_VERDICTS);

export interface UsfUrlFilters {
  gate: "ALL" | UsfAcGateId;
  status: "ALL" | UsfEvidenceVerdict;
}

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
