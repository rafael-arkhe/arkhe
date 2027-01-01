export type ArkheGateStatus =
  | "logged"
  | "pending"
  | "partial"
  | "open"
  | "scaffold";

export type ArkheChainInspectKind =
  | "genesis"
  | "anchor"
  | "bundle"
  | "status"
  | "packet"
  | "lease";

export type ArkheArchitectureView = "summary" | "full";

export type ArkheCapabilityStatus =
  | "AVAILABLE"
  | "LOCAL_BUILD"
  | "PROPOSED"
  | "UNAVAILABLE"
  | "DEGRADED"
  | "UNKNOWN";

export type ArkheCapabilityState = ArkheCapabilityStatus;

export type ArkheCapabilitySurfaceId =
  | "home"
  | "verify_blake3"
  | "verify_solana_devnet"
  | "creator_solana_devnet"
  | "chain_workbench"
  | "usf_telemetry"
  | "governance_workbench"
  | "experiment_lab"
  | "network_browser_node"
  | "developer_portal"
  | "docs";

export interface ArkheCapabilityEntry {
  status: ArkheCapabilityStatus;
  justification: string;
  route: string;
  backendDependency: string;
  limitations?: readonly string[];
}

export interface ArkheCapabilityListEntry {
  id: string;
  name: string;
  route: string;
  endpoint: string | null;
  state: ArkheCapabilityState;
  reason: string;
}

export type ArkheCapabilityRegistry = Record<ArkheCapabilitySurfaceId, ArkheCapabilityEntry> & {
  schema?: "arkhe.capabilities.v1";
  states?: ArkheCapabilityState[];
  summary?: Record<ArkheCapabilityState, number>;
  registry?: ArkheCapabilityListEntry[];
};

export interface ArkheRepository {
  id: string;
  slug: string;
  branch: string;
  commit: string;
  latestPr: number;
  role: string;
  layer: string;
  highlights: string[];
  url: string;
}

export interface ArkheArchitectureLayer {
  id: string;
  name: string;
  description: string;
  repositories: string[];
  verificationStatus: string;
}

export interface ArkheMilestone {
  id: string;
  date: string;
  repo: string;
  ref: string;
  title: string;
  status: "verified" | "active" | "open_gate";
}

export interface ArkheTrustBoundary {
  id: string;
  scope: string;
  guarantee: string;
  failClosedBehavior: string;
}

export interface ArkheChainGate {
  id: string;
  name: string;
  status: ArkheGateStatus;
  summary: string;
  evidenceRef: string;
}

export interface ArkheGateSummary {
  total: number;
  byStatus: Record<ArkheGateStatus, number>;
}

export interface ArkheChainSpec {
  repository: string;
  branch: string;
  commit: string;
  latestPr: number;
  agiChecklist: {
    passed: number;
    total: number;
    percentage: string;
    o06Status: "VERIFIED";
    freezeGate: "AUTHORIZED";
  };
  rattleM1A: {
    status: "NOT_FROZEN";
    execution: "NOT_RUN";
  };
  agievm: {
    status: string;
    pqcRouter: string;
    pqcAdapter: string;
  };
  sandboxGates: string[];
  gates: ArkheChainGate[];
}

export interface ArkheEndpointCapabilityEntry {
  id: string;
  endpoint: string;
  status: ArkheCapabilityStatus;
  accessMode?: "read_only";
  summary: string;
  persistence: "none" | "stateless" | "structured_log_only" | "external_rpc";
}

export interface ArkheEndpointSpec {
  path: string;
  method: "GET" | "POST";
  description: string;
  queryParams?: string[];
  maxBytes?: number;
  failClosed: boolean;
  dataBoundary?: ArkheCapabilityStatus;
  accessMode?: "read_only";
  persistenceNote?: string;
}

export interface ArkheApiSpec {
  schema: "arkhe.spec.v2";
  service: "arkhe.computer";
  updatedAt: string;
  endpoints: ArkheEndpointSpec[];
  trustBoundaries: ArkheTrustBoundary[];
}

export interface ArkheOverviewResponse {
  schema: "arkhe.overview.v2";
  checkedAt: string;
  trustBoundaries: ArkheTrustBoundary[];
  ecosystem: {
    connectedRepositoriesCount: number;
    repositories: ArkheRepository[];
  };
  arkheChain: {
    repository: string;
    commit: string;
    latestPr: number;
    agiChecklist: ArkheChainSpec["agiChecklist"];
    rattleM1A: ArkheChainSpec["rattleM1A"];
    gateSummary: ArkheGateSummary;
  };
  usfP7?: {
    contractVersion: "usf-p7-contract/v1";
    specId: "USF-P7-UNIFIED-STUDIO";
    phases: "F0-F12";
    acGatesTotal: number;
    acGatesPassed: number;
    labsVerified: number;
    labsTotal: number;
    freezeGate: "FREEZE_GATE: NOT_AUTHORIZED";
    securityAuthorityLabel: "Sem autoridade de segurança";
    policyAuthorityId: "USF-FND-003";
  };
  architecture: {
    layers: ArkheArchitectureLayer[];
    repositories: ArkheRepository[];
    recentMilestones: ArkheMilestone[];
  };
  capabilities: ArkheCapabilityRegistry;
  endpoints: ArkheEndpointSpec[];
}

export type UsfAcGateId =
  | "AC-01"
  | "AC-02"
  | "AC-03"
  | "AC-04"
  | "AC-05"
  | "AC-06"
  | "AC-07"
  | "AC-08"
  | "AC-09"
  | "AC-10"
  | "AC-11"
  | "AC-12"
  | "AC-13"
  | "AC-14"
  | "AC-15"
  | "AC-16";

export type UsfTelemetryFreshnessStatus =
  | "FRESH"
  | "VERIFIED"
  | "HOLD"
  | "UNAVAILABLE"
  | "FAIL_CLOSED_MISSING"
  | "FAIL_CLOSED_EXPIRED"
  | "FAIL_CLOSED_INVALID";

export type UsfEvidenceVerdict =
  | "PASS"
  | "FAIL"
  | "INCONCLUSIVE"
  | "NOT_RUN"
  | "BLOCKED"
  | "INVALID"
  | "UNKNOWN";

export type UsfEpistemicClaim =
  | "DECLARED"
  | "IMPLEMENTED"
  | "VERIFIED"
  | "STALE_UNVERIFIED"
  | "HYPOTHESIS"
  | "EXPIRED";

export type UsfDigestSource = "verified_artifact" | null;

export type UsfEvidenceStatus = "VERIFIED" | "UNAVAILABLE";

export type UsfLiveVerificationStatus = "VERIFIED" | "UNKNOWN";

export type UsfHistoricalSnapshotFreshness = "WITHIN_TTL" | "EXPIRED" | "INVALID";

export interface UsfLiveVerificationState {
  status: UsfLiveVerificationStatus;
  freshness_status: UsfTelemetryFreshnessStatus;
  within_ttl: boolean;
  checked_at_utc: string;
  ttl_seconds: number;
  age_seconds: number | null;
  passed_ac_gates: number;
  verified_labs: number;
  live_evidence_digests_present: number;
  live_probe_digests_present: number;
}

export interface UsfHistoricalSnapshotState {
  origin: "LOCAL_BUILD";
  freshness: UsfHistoricalSnapshotFreshness;
  snapshot_date: string;
  measured_at_utc: string;
  max_age_seconds: number;
  total_ac_gates: number;
  snapshot_passed_ac_gates: number;
  total_labs: number;
  snapshot_implemented_labs: number;
  note_pt_br: string;
}

export type EpistemicTauLabelPtBr =
  | "CONFIRMADO"
  | "REPORTADO"
  | "DERIVADO"
  | "HIPÓTESE"
  | "NÃO ENCONTRADO";

export interface UsfSignedArtifactGate {
  ac_id: UsfAcGateId;
  verdict: Exclude<UsfEvidenceVerdict, "UNKNOWN">;
  evidence_digest: string;
  summary_pt_br?: string;
}

export interface UsfSignedArtifactLab {
  lab_id: string;
  implemented: boolean;
  epistemic_claim: Exclude<UsfEpistemicClaim, "STALE_UNVERIFIED">;
  verdict: Exclude<UsfEvidenceVerdict, "UNKNOWN">;
  probe_digest: string;
  summary_pt_br?: string;
}

export interface UsfSignedArtifactManifest {
  schema_version: "usf.telemetry.ac-matrix.v1";
  manifest_id: string;
  measured_at_utc: string;
  max_age_seconds: number;
  signature: {
    algorithm: string;
    key_id: string;
    value: string;
  };
  ac_gates: UsfSignedArtifactGate[];
  labs: UsfSignedArtifactLab[];
  jcs_sha256: string;
}

export type UsfDataMode = "contract_snapshot" | "live_telemetry";

export type UsfDataBoundary = "DEGRADED" | "LOCAL_BUILD" | "LIVE_VERIFIED";

export interface UsfBuildViewOptions {
  gate?: string | null;
  status?: string | null;
  lab?: string | null;
  nowMs?: number;
  artifact?: UsfSignedArtifactManifest | null;
  measuredAtUtc?: string | null;
  maxAgeSeconds?: number;
  dataMode?: UsfDataMode;
}

export interface UsfNormativeGatesSnapshot {
  freeze_gate: "FREEZE_GATE: NOT_AUTHORIZED";
  authority_notice: string;
  policy_authority_ref: "USF-FND-003";
  original_rc4_source_127ed848: "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED";
}

export interface UsfAuthorityBanner {
  security_authority_label: "Sem autoridade de segurança";
  policy_authority_id: "USF-FND-003";
  freeze_gate_status: "NOT_AUTHORIZED";
  freeze_gate_label: "FREEZE_GATE: NOT_AUTHORIZED";
  read_only_portal: true;
}

export interface UsfFailClosedPolicy {
  ui_has_security_authority: false;
  allow_freeze_gate_override: false;
  require_independent_c5_verifier: true;
  epistemic_tau_when_not_authorized: "HOLD";
}

export interface UsfAcGateTelemetryEntry {
  ac_id: UsfAcGateId;
  criterion: string;
  expected_evidence: string;
  test_symbol: string;
  verdict: UsfEvidenceVerdict;
  evidence_digest: string | null;
  digest_source: UsfDigestSource;
  evidence_status: UsfEvidenceStatus;
  summary_pt_br: string;
}

export interface UsfLabTelemetryEntry {
  lab_id: string;
  domain: string;
  implemented: boolean;
  epistemic_claim: UsfEpistemicClaim;
  verdict: UsfEvidenceVerdict;
  probe_digest: string | null;
  digest_source: UsfDigestSource;
  evidence_status: UsfEvidenceStatus;
  summary_pt_br: string;
}

export interface UsfAcMatrixTelemetryV1 {
  schema_version: "usf.telemetry.ac-matrix.v1";
  measured_at_utc: string;
  max_age_seconds: number;
  status: UsfTelemetryFreshnessStatus;
  data_mode?: UsfDataMode;
  data_boundary?: UsfDataBoundary;
  normative_gates: UsfNormativeGatesSnapshot;
  ac_gates: UsfAcGateTelemetryEntry[];
  labs: UsfLabTelemetryEntry[];
  jcs_sha256: string;
}

export interface UsfAcMatrixSummary {
  total_ac_gates: number;
  passed_ac_gates: number;
  stale_snapshot_passed_ac_gates: number | null;
  total_labs: number;
  implemented_labs: number;
  verified_labs: number;
  stale_snapshot_verified_labs: number | null;
  declared_or_not_run_labs: number;
}

export interface ArkheUsfViewOptions {
  gate?: string | null;
  status?: string | null;
  lab?: string | null;
  nowMs?: number;
  artifact?: UsfSignedArtifactManifest | null;
  measuredAtUtc?: string | null;
  maxAgeSeconds?: number;
  dataMode?: UsfDataMode;
}

export interface ArkheUsfResponse {
  schema: "arkhe.usf.v1";
  contractVersion: "usf-p7-contract/v1";
  specId: "USF-P7-UNIFIED-STUDIO";
  phases: "F0-F12";
  checkedAt: string;
  dataMode?: UsfDataMode;
  dataBoundary?: UsfDataBoundary;
  epistemicTauLabelPtBr: EpistemicTauLabelPtBr;
  canonicalTauPtBr: EpistemicTauLabelPtBr;
  live_verification: UsfLiveVerificationState;
  historical_snapshot: UsfHistoricalSnapshotState;
  authorityBanner: UsfAuthorityBanner;
  failClosedPolicy: UsfFailClosedPolicy;
  agiChecklist: {
    passed: number;
    total: number;
    percentage: string;
    o06Status: "VERIFIED";
    portalFreezeGate: "FREEZE_GATE: NOT_AUTHORIZED";
  };
  filters: {
    gate: UsfAcGateId | null;
    status: UsfEvidenceVerdict | null;
    lab: string | null;
  };
  summary: UsfAcMatrixSummary;
  telemetry: UsfAcMatrixTelemetryV1;
  filteredGates: UsfAcGateTelemetryEntry[];
  filteredLabs: UsfLabTelemetryEntry[];
}

export interface ArkheArchitectureResponse {
  schema: "arkhe.architecture.v2";
  view: ArkheArchitectureView;
  filters: {
    layer: string | null;
    repo: string | null;
  };
  layersCount: number;
  repositoriesCount: number;
  layers: ArkheArchitectureLayer[];
  repositories: ArkheRepository[];
  recentMilestones: ArkheMilestone[];
}

export interface ArkheChainResponse {
  schema: "arkhe.chain.v2";
  spec: ArkheChainSpec;
  gateFilter: ArkheGateStatus | null;
  filteredGates: ArkheChainGate[];
  gateSummary: ArkheGateSummary;
  liveRepository: {
    mode: "live" | "fallback";
    repo: string;
    branch: string;
    commit: string;
    latestPr: number;
    checkedAt: string;
    note?: string;
  };
}

export interface ArkheStatusResponse {
  schema: "arkhe.status.v2";
  status: "ok" | "degraded";
  checkedAt: string;
  capabilities: ArkheCapabilityRegistry;
  platform: {
    service: string;
    version: string;
    capabilities: string[];
    capabilitiesRegistry: ArkheEndpointCapabilityEntry[];
  };
  architecture: {
    layersCount: number;
    repositoriesCount: number;
  };
  arkheChain: {
    agiChecklist: ArkheChainSpec["agiChecklist"];
    rattleM1A: ArkheChainSpec["rattleM1A"];
    devnetRpc: {
      network: "devnet";
      reachable: boolean;
      mode: "live" | "offline_fallback";
      latencyMs: number | null;
    };
  };
}

export interface ArkheChainInspectRequest {
  kind: ArkheChainInspectKind;
  payload: Record<string, unknown>;
}

export type ArkheChainInspectErrorCode =
  | "MISSING_REQUIRED_FIELD"
  | "INVALID_FIELD_TYPE"
  | "INVALID_FIELD_FORMAT"
  | "INVALID_FIELD_VALUE"
  | "PLACEHOLDER_DIGEST"
  | "MAX_DEPTH_EXCEEDED"
  | "MAX_KEYS_EXCEEDED"
  | "MAX_ARRAY_LENGTH_EXCEEDED"
  | "MAX_STRING_LENGTH_EXCEEDED"
  | "PAYLOAD_TOO_LARGE"
  | "FORBIDDEN_JSON_KEY"
  | "CANONICALIZATION_ERROR";

export interface ArkheChainInspectValidationError {
  field: string;
  code: ArkheChainInspectErrorCode;
  expected: string;
  message: string;
}

export interface ArkheChainInspectEvidence {
  canonicalization: "RFC8785-JCS";
  digestAlgorithm: "SHA-256";
  digestSha256: string | null;
  schemaId: string;
  checkedFields: number;
  errorCount: number;
}
export interface ArkheChainInspectResponse {
  schema: "arkhe.chain-inspect.v2";
  valid: boolean;
  verdict: "VALID" | "INVALID";
  kind: ArkheChainInspectKind;
  operationId: string;
  checkedAt: string;
  errors: ArkheChainInspectValidationError[];
  requiredKeysMissing?: string[];
  evidence: ArkheChainInspectEvidence;
  summary: {
    fieldCount: number;
    digestSha256: string | null;
    requiredKeysPresent: string[];
    missingRequiredKeys: string[];
    requiredKeysMissing?: string[];
  };
}

export interface ArkheChainInspectFallbackResponse {
  schema: "arkhe.chain-inspect.v2";
  valid: false;
  epistemicStatus: "HOLD";
  kind: ArkheChainInspectKind;
  checkedAt: string;
  source: "static-preview-fallback";
  reason: string;
}

export type ArkheApiErrorCode =
  | "MALFORMED_JSON"
  | "INVALID_ARTIFACT_KIND"
  | "INCOMPLETE_ARTIFACT_PAYLOAD"
  | "INVALID_ARTIFACT_PAYLOAD"
  | "INVALID_GOVERNANCE_DOMAIN"
  | "INVALID_GOVERNANCE_PAYLOAD"
  | "INVALID_SIGNATURE"
  | "INVALID_RPC_PARAMS"
  | "INVALID_RESPONSE_SCHEMA"
  | "UNSUPPORTED_NETWORK"
  | "NETWORK_UNAVAILABLE";

export interface ArkheApiErrorPayload {
  valid?: false;
  verified?: false;
  epistemicStatus: "HOLD";
  checkedAt: string;
  error: {
    code: ArkheApiErrorCode;
    message: string;
  };
}

export interface ArkheVerifyRequest {
  signature: string;
  network: "devnet";
  skipLive?: boolean;
}

export interface ArkheVerifyResponse {
  schema: "arkhe.verify.v2";
  network: "devnet";
  signature: string;
  verified: boolean;
  mode: "live" | "offline_fallback";
  epistemicStatus?: "VERIFIED" | "HOLD";
  checkedAt: string;
  reason?: string;
}

export interface ArkheVerifyFailClosedResponse extends ArkheVerifyResponse {
  network: "devnet";
  verified: false;
  mode: "offline_fallback";
  epistemicStatus: "HOLD";
  reason: string;
}

export type ArkheVerifyEpistemicStatus = "VERIFIED_LOCAL" | "MISMATCH" | "HOLD";

export type ArkheVerifyEpistemicScope =
  | "LOCAL_BLAKE3_ONLY"
  | "LOCAL_AND_DEVNET_VERIFIED"
  | "UNVERIFIED_HOLD";

export interface ArkheVerifyReceipt {
  readonly schema: "arkhe.verify.receipt.v1";
  readonly operationId: string;
  readonly createdAtUtc: string;
  readonly file: {
    readonly name: string;
    readonly sizeBytes: number;
    readonly mimeType: string;
  };
  readonly blake3Hex: string;
  readonly expectedBlake3Hex: string | null;
  readonly comparisonVerdict: "MATCH" | "MISMATCH" | "NOT_PROVIDED";
  readonly solanaDevnet: {
    readonly provided: boolean;
    readonly signature: string | null;
    readonly status: "VERIFIED" | "NOT_VERIFIED" | "DEGRADED" | "NOT_PROVIDED";
    readonly mode: "live" | "offline_fallback" | "schema_error" | "not_requested";
    readonly reason: string;
    readonly checkedAtUtc: string | null;
  };
  readonly layers: ReadonlyArray<{
    readonly id:
      | "blake3_local"
      | "digest_comparison"
      | "solana_devnet_signature"
      | "c2pa_manifest"
      | "mmr_inclusion_proof";
    readonly label: string;
    readonly availability: "AVAILABLE" | "UNAVAILABLE";
    readonly status: string;
    readonly detail: string;
  }>;
  readonly epistemicStatus: ArkheVerifyEpistemicStatus;
  readonly epistemicTauLabelPtBr: EpistemicTauLabelPtBr;
  readonly epistemicScope: ArkheVerifyEpistemicScope;
}

export type ArkheCreatorReceiptStatus =
  | "CONFIRMED_DEVNET"
  | "UNCONFIRMED_HOLD"
  | "SIGNED_OFFCHAIN_UNVERIFIED"
  | "FAILED_CLOSED";

export type ArkheCreatorSubmissionMode =
  | "solana_devnet_memo_v2"
  | "wallet_sign_message_fallback";

export interface ArkheCreatorReceiptEvidence {
  memoProgramId: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
  payerPublicKey: string;
  assetTitle: string;
  contentDigestSha256: string;
  memoNote: string;
  memoPayload: string;
  recentBlockhash: string | null;
  transactionSignature: string | null;
  offchainSignatureHex: string | null;
  verifyEndpoint: "/api/verify" | null;
  verifyMode: "live" | "offline_fallback" | "schema_error" | "not_requested";
  verifyConfirmed: boolean;
  verifyReason: string;
  checkedAtUtc: string | null;
}

export interface ArkheCreatorReceipt {
  schema: "arkhe.creator.receipt.v1";
  operationId: string;
  status: ArkheCreatorReceiptStatus;
  epistemicStatus: "VERIFIED" | "HOLD";
  epistemicTauLabelPtBr: EpistemicTauLabelPtBr;
  createdAtUtc: string;
  network: "devnet";
  custody: "client-wallet-only";
  legalOwnershipClaim: false;
  submissionMode: ArkheCreatorSubmissionMode;
  evidence: ArkheCreatorReceiptEvidence;
}

export interface ArkheCreatorReceiptStore {
  schema: "arkhe.creator.receipt-store.v1";
  updatedAtUtc: string;
  receipts: ArkheCreatorReceipt[];
}

export type ArkheReadOnlyRpcMethod =
  | "getHealth"
  | "getVersion"
  | "getSlot"
  | "getBlockHeight"
  | "getEpochInfo"
  | "getLatestBlockhash"
  | "getTransaction"
  | "getSignatureStatuses"
  | "getAccountInfo";

export interface ArkheRpcRequest {
  jsonrpc: "2.0";
  id: string | number;
  method: ArkheReadOnlyRpcMethod | string;
  params?: unknown[];
  network?: "devnet";
}

export type CspReportFormat = "csp-report-legacy" | "reporting-api-v1";

export type CspViolationClassification =
  | "extension_noise"
  | "first_party_legitimate"
  | "third_party_noise";

export interface CspReportRecord {
  schema: "arkhe.csp-report.v1";
  receivedAt: string;
  format: CspReportFormat;
  classification: CspViolationClassification;
  isNoise: boolean;
  disposition: string;
  effectiveDirective: string;
  violatedDirective: string;
  documentUri: string;
  blockedUri: string;
  sourceFile: string;
  scriptSample: string;
  lineNumber: number | null;
  columnNumber: number | null;
}

export type GovernanceDomainKind =
  | "aaca_claim"
  | "red_arkhe_probe"
  | "model_promotion";

export type GovernanceVerdict = "PASS" | "HOLD" | "REJECT";

export interface GovernanceValidationError {
  field: string;
  code: string;
  message: string;
}

export interface GovernanceDomainCatalogEntry {
  kind: GovernanceDomainKind;
  title: string;
  summary: string;
  repoAnchorPath: string;
  repository: string;
  structuralValidationState: "AVAILABLE";
  clusterExecutionState: "PROPOSED";
  requiredFields: string[];
}

export interface GovernanceCatalogPayload {
  schema: "arkhe.governance-catalog.v1";
  checkedAt: string;
  capabilities: {
    structuralValidation: {
      state: "AVAILABLE";
      justification: string;
    };
    clusterExecution: {
      state: "PROPOSED";
      justification: string;
    };
  };
  domains: GovernanceDomainCatalogEntry[];
  limits: {
    maxBytes: number;
    canonicalization: "RFC 8785 JCS";
    digestAlgorithm: "SHA-256";
  };
}

export interface GovernanceInspectRequest {
  kind: GovernanceDomainKind;
  payload: Record<string, unknown>;
}

export type EpistemicValidationScope = "STRUCTURAL_VALIDATION_ONLY";

export interface GovernanceInspectResult {
  schema: "arkhe.governance-inspect.v1";
  kind: GovernanceDomainKind;
  verdict: GovernanceVerdict;
  valid: boolean;
  epistemicTauLabelPtBr: EpistemicTauLabelPtBr;
  epistemicScope: EpistemicValidationScope;
  checkedAt: string;
  jcsSha256: string;
  errors: GovernanceValidationError[];
  evidenceRef: string;
  summary: {
    fieldCount: number;
    domainAnchor: string;
    structuralValidationState: "AVAILABLE";
    clusterExecutionState: "PROPOSED";
  };
}

export type LabArtifactKind = "ablation_protocol" | "asm_trace" | "foundry_lineage";

export type LabAuditVerdict = "VALIDATED_CONTRACT" | "HOLD" | "REJECT";

export type LabAuditErrorCode =
  | "INVALID_EXPERIMENT_ID"
  | "INVALID_HYPOTHESIS"
  | "INSUFFICIENT_SEEDS"
  | "MISSING_CONTROL_BASELINE"
  | "MISSING_FALSIFICATION_CRITERION"
  | "NOT_PREREGISTERED"
  | "INVALID_PREREGISTERED"
  | "INVALID_EPISODE_ID"
  | "INVALID_WORKING_MEMORY_HASH"
  | "PLACEHOLDER_DIGEST"
  | "INVALID_OOD_DRIFT_SCORE"
  | "INVALID_TAU_STATUS"
  | "OOD_DRIFT_WITHOUT_HOLD"
  | "INVALID_DATASET_ID"
  | "MISSING_SOURCE_PROVENANCE"
  | "INVALID_SYNTHETIC_RATIO"
  | "INVALID_QUARANTINE_STATUS"
  | "SYNTHETIC_RATIO_WITHOUT_QUARANTINE";

export interface LabAuditError {
  field: string;
  code: LabAuditErrorCode;
  severity: "HOLD" | "REJECT";
  message: string;
}

export interface LabAuditRequest {
  kind: LabArtifactKind;
  payload: Record<string, unknown>;
}

export interface LabAuditResult {
  schema: "arkhe.lab.audit.v1";
  kind: LabArtifactKind;
  valid: boolean;
  verdict: LabAuditVerdict;
  epistemicTauLabelPtBr: EpistemicTauLabelPtBr;
  epistemicScope: EpistemicValidationScope;
  checkedAt: string;
  jcsSha256: string;
  errors: LabAuditError[];
  summary: {
    fieldCount: number;
    errorCount: number;
    rulesEvaluated: string[];
  };
}

export interface LabAnchoredSource {
  id: string;
  module: string;
  path: string;
  repository: "rafael-arkhe/arkhe";
  role: string;
}

export interface LabRuntimeCapability {
  id: string;
  label: string;
  status: "AVAILABLE" | "UNAVAILABLE";
  justification: string;
}

export interface LabCatalogPayload {
  schema: "arkhe.lab.catalog.v1";
  checkedAt: string;
  service: "arkhe.computer";
  statelessDeployment: true;
  anchoredSources: LabAnchoredSource[];
  capabilities: {
    deterministicAudit: LabRuntimeCapability;
    gpuTrainingExecution: LabRuntimeCapability;
  };
  artifactKinds: {
    kind: LabArtifactKind;
    label: string;
    requiredFields: string[];
    failClosedRules: string[];
  }[];
  failClosedPolicy: {
    maxBytes: number;
    canonicalization: "RFC 8785 JCS";
    digestAlgorithm: "SHA-256";
    statelessNoDbNoGpu: true;
  };
}
