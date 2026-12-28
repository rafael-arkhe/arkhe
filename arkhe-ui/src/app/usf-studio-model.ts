/**
 * Contratos tipados do **USF P7 · Unified Studio** (`?mode=usf-studio`).
 *
 * Separação explícita de autoridade: esta camada modela apenas visualização,
 * simulação determinística e geração de prévia de relatório. Toda autoridade
 * de política e segurança pertence exclusivamente ao motor `USF-FND-003`.
 */

export type UsfViewId =
  | 'workspace'
  | 'dependency-graph'
  | 'execution-debugger'
  | 'policy-mount'
  | 'artifacts-worm'
  | 'conformance'
  | 'xcf-review'
  | 'trust-identity'
  | 'ipc-rpc';

export type UsfLabFamily = 'A' | 'B' | 'C' | 'D' | 'E' | 'F';

export type UsfLabStatus = 'SPECIFIED' | 'DESIGN_DEFINED';

export interface UsfLabRecord {
  readonly id: string;
  readonly name: string;
  readonly family: UsfLabFamily;
  readonly familyTitle: string;
  readonly scope: string;
  readonly profiles: string;
  readonly status: UsfLabStatus;
  readonly deps: readonly string[];
  readonly upstream: readonly string[];
  readonly downstream: readonly string[];
}

export interface UsfCycleCheckResult {
  readonly hasCycle: boolean;
  readonly cycles: readonly (readonly string[])[];
  readonly totalNodes: number;
  readonly totalEdges: number;
}

export interface UsfIsolationDimension {
  readonly id: string;
  readonly name: string;
  readonly property: string;
  readonly evidenceDigest: string;
  readonly state: 'ENFORCED';
}

export interface UsfSyscallTraceEntry {
  readonly id: string;
  readonly timestamp: string;
  readonly operation: string;
  readonly target: string;
  readonly decision: string;
  readonly allowed: boolean;
}

export interface UsfHierarchyPath {
  readonly path: string;
  readonly purpose: string;
  readonly storageClass:
    | 'DURABLE_MUTABLE'
    | 'DURABLE_IMMUTABLE'
    | 'WORM_PROTECTED'
    | 'RECOVERY_CRITICAL'
    | 'EPHEMERAL';
  readonly retentionPolicy: string;
  readonly deletionAuthority: string;
  readonly semantics: string;
}

export type UsfProjectionModality =
  | 'READ_ONLY_ARTIFACT_PROJECTION'
  | 'CONTROLLED_DATA_EXCHANGE'
  | 'NATIVE_OBJECT_ACCESS';

export interface UsfProjectionRecord {
  readonly id: string;
  readonly modality: UsfProjectionModality;
  readonly sourceObject: string;
  readonly executionId: string;
  readonly limits: string;
  readonly policyDecision: string;
  readonly state: 'ACTIVE' | 'COMMITTED';
}

export type UsfFhsCategory = 'PROJECTION' | 'CONTROLLED' | 'RESTRICTED';

export interface UsfFhsMatrixRow {
  readonly fhsPath: string;
  readonly matrixState: string;
  readonly category: UsfFhsCategory;
  readonly nativeMapping: string;
  readonly mechanism: string;
  readonly semantics: string;
}

export type UsfTemporaryLeaseState =
  | 'ACTIVE'
  | 'RECONCILIATION_REQUIRED'
  | 'QUARANTINED'
  | 'CLEANED';

export interface UsfTemporaryLeaseRecord {
  readonly tmpId: string;
  readonly executionId: string;
  readonly leaseId: string;
  readonly ownerPrincipal: string;
  readonly state: UsfTemporaryLeaseState;
  readonly reconciliationState: string;
  readonly expiresAt: string;
  readonly ruleNote: string;
}

export type UsfArtifactState = 'PUBLISHED' | 'UNKNOWN' | 'REJECTED';

export interface UsfArtifactRecord {
  readonly id: string;
  readonly name: string;
  readonly digest: string;
  readonly state: UsfArtifactState;
  readonly authority: string;
  readonly policyId: string;
  readonly executionId: string;
  readonly sequenceStage: number;
}

export interface UsfWormRecord {
  readonly id: string;
  readonly operation: string;
  readonly wormClass: 'WORM_PROTECTED';
  readonly timestamp: string;
}

export type UsfReconciliationOutcome =
  | 'EFFECT_UNKNOWN_QUARANTINED'
  | 'RECONCILIATION_REQUIRED'
  | 'EFFECT_CONFIRMED'
  | 'NO_EFFECT_CONFIRMED';

export interface UsfQuarantineRecord {
  readonly id: string;
  readonly operation: string;
  readonly interruptedStage: string;
  readonly digest: string;
  readonly state: UsfReconciliationOutcome;
}

export type UsfPublishSimulationMode = 'SUCCESS' | 'FS-ART-002' | 'FS-ART-003';

export type UsfTestVerdict = 'NOT_RUN' | 'PASS';

export type UsfFsTestCategory = 'FS-CONF' | 'FS-ART' | 'FS-EVD' | 'FS-TMP' | 'FS-REC';

export interface UsfConformanceTest {
  readonly id: string;
  readonly category: UsfFsTestCategory;
  readonly name: string;
  readonly procedure: string;
  readonly expected: string;
  readonly verdict: UsfTestVerdict;
}

export type UsfNegBucket = 'TRUST_POLICY' | 'RPC_ID' | 'EXEC_ISO' | 'EVD_ART' | 'DEP_HOST';

export interface UsfNegativeVector {
  readonly id: string;
  readonly group: string;
  readonly bucket: UsfNegBucket;
  readonly description: string;
  readonly expected: string;
  readonly verdict: UsfTestVerdict;
}

export type UsfProfileId =
  | 'USF-C0-DECLARATION'
  | 'USF-C1-POLICY'
  | 'USF-C2-EXECUTION'
  | 'USF-C3-EVIDENCE'
  | 'USF-C4-SECURITY'
  | 'USF-C5-INDEPENDENT';

export interface UsfConformanceProfile {
  readonly id: UsfProfileId;
  readonly requirements: string;
  readonly normativeLimit: string;
  readonly verifierRequirement: string;
}

export interface UsfConformanceReport {
  readonly report_id: string;
  readonly component_id: string;
  readonly declaration_digest: string;
  readonly policy_id: string;
  readonly artifact_digest: string;
  readonly suite_version: string;
  readonly profile_id: UsfProfileId;
  readonly environment_id: string;
  readonly verdict: 'CONFORMANT (PASS)' | 'NOT_CONFORMANT';
  readonly test_results: {
    readonly filesystem_pass: string;
    readonly negative_vectors_pass: string;
  };
  readonly failed_tests: readonly string[];
  readonly blocked_tests: readonly string[];
  readonly not_run_tests: readonly string[];
  readonly limitations: readonly string[];
  readonly executor_principal: string;
  readonly verifier_principal: string;
  readonly report_digest: string;
  readonly signature: {
    readonly profile: 'USF-HYBRID-SIG-01';
    readonly algorithms: readonly ['Ed25519', 'ML-DSA-65'];
  };
}

export type UsfXcfSeverity = 'BLOCKER' | 'MAJOR';

export interface UsfXcfFinding {
  readonly id: string;
  readonly severity: UsfXcfSeverity;
  readonly domains: string;
  readonly title: string;
  readonly risk: string;
  readonly fixes: readonly string[];
  readonly spec: string;
  readonly tests: readonly string[];
}

export interface UsfPrincipalMatrixRow {
  readonly type: string;
  readonly canRequest: string;
  readonly canExecute: string;
  readonly canAuthorize: string;
  readonly canVerify: string;
}

export interface UsfTrustDomain {
  readonly id: string;
  readonly uriPrefix: string;
  readonly scope: string;
  readonly isolationRule: string;
}

export interface UsfCredentialPolicyRow {
  readonly credential: string;
  readonly maxValidity: string;
  readonly rotationPolicy: string;
}

export interface UsfRevocationEffectRow {
  readonly revokedObject: string;
  readonly activeOperationsEffect: string;
}

export interface UsfTrustTestCriterion {
  readonly id: string;
  readonly scenario: string;
  readonly expected: string;
  readonly status: 'SPEC_CLOSED';
}

export type UsfRpcEnvelopePresetId = 'exec' | 'transfer' | 'cancel' | 'conflict';

export interface UsfRpcEnvelopePreset {
  readonly id: UsfRpcEnvelopePresetId;
  readonly label: string;
  readonly envBytes: string;
  readonly payBytes: string;
  readonly usagePercent: number;
  readonly envelope: Readonly<Record<string, unknown>>;
}

export interface UsfRpcOperationRow {
  readonly operation: string;
  readonly service: string;
  readonly effect: string;
  readonly idempotency: 'IDEMPOTENT' | 'READ_ONLY' | 'NON_IDEMPOTENT';
}

export interface UsfRpcCriterion {
  readonly id: string;
  readonly scenario: string;
  readonly expected: string;
}

export type UsfRpcValidationCase = 'ok' | 'size' | 'replay' | 'conflict';

export interface UsfRpcValidationResult {
  readonly accepted: boolean;
  readonly code: string;
  readonly message: string;
}

export interface UsfStudioAuthorityBanner {
  readonly securityAuthorityLabel: 'Sem autoridade de segurança';
  readonly policyAuthorityId: 'USF-FND-003';
  readonly freezeGateStatus: 'NOT_AUTHORIZED';
}
