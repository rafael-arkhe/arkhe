import type {
  ArkheArchitectureLayer,
  ArkheChainSpec,
  ArkheEndpointCapabilityEntry,
  ArkheEndpointSpec,
  ArkheGateStatus,
  ArkheMilestone,
  ArkheRepository,
  ArkheTrustBoundary,
  UsfAcGateId,
  UsfAuthorityBanner,
  UsfEvidenceVerdict,
  UsfFailClosedPolicy,
  UsfNormativeGatesSnapshot,
} from "./contracts";

export declare const SNAPSHOT_DATE: string;
export declare const ARKHE_REPOSITORIES: readonly ArkheRepository[];
export declare const ARKHE_ARCHITECTURE_LAYERS: readonly ArkheArchitectureLayer[];
export declare const ARKHE_RECENT_MILESTONES: readonly ArkheMilestone[];
export declare const ARKHE_TRUST_BOUNDARIES: readonly ArkheTrustBoundary[];
export declare const VALID_GATE_STATUSES: readonly ArkheGateStatus[];
export declare const ARKHE_CHAIN_SPEC: ArkheChainSpec;
export declare const ARKHE_API_ENDPOINTS: readonly ArkheEndpointSpec[];
export declare const ARKHE_CAPABILITIES_REGISTRY: readonly ArkheEndpointCapabilityEntry[];
export declare const USF_P7_CONTRACT_VERSION: "usf-p7-contract/v1";
export declare const USF_P7_SPEC_ID: "USF-P7-UNIFIED-STUDIO";
export declare const USF_AC_MATRIX_TELEMETRY_SCHEMA: "usf.telemetry.ac-matrix.v1";
export declare const USF_VALID_VERDICTS: readonly UsfEvidenceVerdict[];
export declare const USF_AUTHORITY_BANNER: UsfAuthorityBanner;
export declare const USF_FAIL_CLOSED_POLICY: UsfFailClosedPolicy;
export declare const USF_NORMATIVE_GATES: UsfNormativeGatesSnapshot;
export declare const USF_CANONICAL_AC_SPECS: ReadonlyArray<
  readonly [UsfAcGateId, string, string, string]
>;
export declare const USF_CANONICAL_LABS: ReadonlyArray<readonly [string, string]>;
