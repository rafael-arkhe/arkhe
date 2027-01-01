/**
 * Contratos tipados, catálogo normativo e motor puro do **USF P7 · Unified Studio** (`?mode=usf-studio`).
 *
 * Separação explícita de autoridade: esta camada modela apenas visualização,
 * simulação determinística e geração de prévia de relatório. Toda autoridade
 * de política e segurança pertence exclusivamente ao motor `USF-FND-003`,
 * mantendo `Sem autoridade de segurança` e `Freeze Gate: NOT_AUTHORIZED`.
 */

import {
  createUsfStudioEpistemicRecord,
  type EpistemicTauRecord,
  isCanonicalNonPlaceholderSha256Digest,
} from '../cockpit/epistemic-tau';
import { sha256Hex } from './ovb-export';
import { parseStrictJsonF01 } from './strict-json';

export const USF_STUDIO_CONTRACT_VERSION = 'usf-p7-contract/v1' as const;
export const USF_AUDIT_BUNDLE_SCHEMA = 'USF-P7-AUDIT-BUNDLE-v1' as const;
export const USF_ORIGINAL_RC4_SOURCE_STATUS = 'NOT_RECOVERED' as const;
export const USF_JCS_SPEC_ID = 'RFC-8785-JCS' as const;

export const USF_AC_MATRIX_TELEMETRY_SCHEMA = 'usf.telemetry.ac-matrix.v1' as const;
export const USF_AC_MATRIX_GATE_COUNT = 16 as const;
export const USF_AC_MATRIX_LAB_COUNT = 25 as const;
export const USF_TELEMETRY_DEFAULT_MAX_AGE_SECONDS = 900 as const;
export const USF_TELEMETRY_MAX_AGE_SECONDS_CAP = 86_400 as const;
export const USF_TELEMETRY_FREEZE_GATE_STATUS = 'Freeze Gate: NOT_AUTHORIZED' as const;
export const USF_TELEMETRY_AUTHORITY_NOTICE =
  'Sem autoridade de segurança · Decisões atribuídas a USF-FND-003' as const;
export const USF_TELEMETRY_POLICY_AUTHORITY_REF = 'USF-FND-003' as const;
export const USF_TELEMETRY_RC4_SOURCE_STATUS =
  'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED' as const;

export const USF_CANONICAL_AC_MATRIX_IDS = Object.freeze([
  'AC-01',
  'AC-02',
  'AC-03',
  'AC-04',
  'AC-05',
  'AC-06',
  'AC-07',
  'AC-08',
  'AC-09',
  'AC-10',
  'AC-11',
  'AC-12',
  'AC-13',
  'AC-14',
  'AC-15',
  'AC-16',
] as const);

export interface UsfCanonicalLabSpec {
  readonly lab_id: string;
  readonly domain: string;
}

export const USF_CANONICAL_LAB_CATALOG: readonly UsfCanonicalLabSpec[] = Object.freeze([
  { lab_id: 'LAB-01', domain: 'Operating System' },
  { lab_id: 'LAB-02', domain: 'Database' },
  { lab_id: 'LAB-03', domain: 'Virtual Machine' },
  { lab_id: 'LAB-04', domain: 'Web Server' },
  { lab_id: 'LAB-05', domain: 'Game Engine' },
  { lab_id: 'LAB-06', domain: 'Compiler' },
  { lab_id: 'LAB-07', domain: 'Programming Language' },
  { lab_id: 'LAB-08', domain: 'Browser' },
  { lab_id: 'LAB-09', domain: 'Blockchain' },
  { lab_id: 'LAB-10', domain: 'Encryption Algorithm' },
  { lab_id: 'LAB-11', domain: 'CPU Emulator' },
  { lab_id: 'LAB-12', domain: 'File System' },
  { lab_id: 'LAB-13', domain: 'Container Runtime' },
  { lab_id: 'LAB-14', domain: 'Package Manager' },
  { lab_id: 'LAB-15', domain: 'Shell' },
  { lab_id: 'LAB-16', domain: 'Window Manager' },
  { lab_id: 'LAB-17', domain: 'GUI Toolkit' },
  { lab_id: 'LAB-18', domain: 'Text Editor' },
  { lab_id: 'LAB-19', domain: 'IDE' },
  { lab_id: 'LAB-20', domain: 'Version Control System' },
  { lab_id: 'LAB-21', domain: 'Network Protocol' },
  { lab_id: 'LAB-22', domain: 'OS Kernel in Assembly' },
  { lab_id: 'LAB-23', domain: 'Scheduler' },
  { lab_id: 'LAB-24', domain: 'Memory Allocator' },
  { lab_id: 'LAB-25', domain: 'Hypervisor' },
]);

export type UsfTelemetryFreshnessStatus =
  'VERIFIED' | 'FAIL_CLOSED_MISSING' | 'FAIL_CLOSED_EXPIRED' | 'FAIL_CLOSED_INVALID';

export type UsfEvidenceVerdict =
  'PASS' | 'FAIL' | 'INCONCLUSIVE' | 'NOT_RUN' | 'BLOCKED' | 'INVALID';

export type UsfEpistemicClaim = 'DECLARED' | 'IMPLEMENTED' | 'VERIFIED';

export interface UsfNormativeGatesSnapshot {
  readonly freeze_gate: string;
  readonly authority_notice: string;
  readonly policy_authority_ref: string;
  readonly original_rc4_source_127ed848: string;
}

export interface UsfAcGateTelemetryEntry {
  readonly ac_id: string;
  readonly criterion: string;
  readonly expected_evidence: string;
  readonly test_symbol: string;
  readonly verdict: UsfEvidenceVerdict;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
}

export interface UsfLabTelemetryEntry {
  readonly lab_id: string;
  readonly domain: string;
  readonly implemented: boolean;
  readonly epistemic_claim: UsfEpistemicClaim;
  readonly verdict: UsfEvidenceVerdict;
  readonly probe_digest: string;
  readonly summary_pt_br: string;
}

export interface UsfAcMatrixTelemetryV1 {
  readonly schema_version: typeof USF_AC_MATRIX_TELEMETRY_SCHEMA;
  readonly measured_at_utc: string;
  readonly max_age_seconds: number;
  readonly status: UsfTelemetryFreshnessStatus;
  readonly normative_gates: UsfNormativeGatesSnapshot;
  readonly ac_gates: readonly UsfAcGateTelemetryEntry[];
  readonly labs: readonly UsfLabTelemetryEntry[];
  readonly jcs_sha256: string;
}

export interface UsfTelemetryEvaluation {
  readonly status: UsfTelemetryFreshnessStatus;
  readonly evaluatedAtUtc: string;
  readonly ageSeconds: number | null;
  readonly reasonPtBr: string;
  readonly snapshot: UsfAcMatrixTelemetryV1 | null;
}

/** Estado visual e semântico da última tentativa de cópia para a área de transferência. */
export interface ClipboardFeedbackState {
  readonly kind: 'ok' | 'error';
  readonly role: 'status' | 'alert';
  readonly message: string;
}

/** Mensagens em pt-BR usadas pelo hook `useClipboardFeedback`. */
export interface UseClipboardFeedbackOptions {
  readonly copiedMessage: string;
  readonly failedMessage: string;
}

/** Retorno do hook `useClipboardFeedback`, acoplando `copyToClipboardSafe` a feedback visual e `LiveAnnouncer`. */
export interface UseClipboardFeedbackResult {
  readonly feedback: ClipboardFeedbackState | null;
  readonly copyText: (text: string) => Promise<boolean>;
  readonly clearFeedback: () => void;
}

/** Propriedades da linha padronizada de estado vazio de tabela com ação "Limpar filtros". */
export interface EmptyTableRowProps {
  readonly colSpan: number;
  readonly message: string;
  readonly onClearFilters: () => void;
  readonly clearLabel?: string;
  readonly rowTestId?: string;
  readonly clearButtonTestId?: string;
}
export const USF_RPC_MAX_ENVELOPE_BYTES = 1_048_576 as const;
export const USF_RPC_MAX_PAYLOAD_BYTES = 786_432 as const;
export const USF_RPC_REQUIRED_ENVELOPE_FIELDS = Object.freeze([
  'protocol',
  'message_id',
  'correlation_id',
  'operation',
  'sender_principal',
  'target_service',
  'policy_decision_id',
  'timestamp',
  'expires_at',
  'nonce',
  'idempotency_key',
  'payload_digest',
] as const);

export type UsfViewId =
  | 'workspace'
  | 'dependency-graph'
  | 'execution-debugger'
  | 'policy-mount'
  | 'artifacts-worm'
  | 'conformance'
  | 'xcf-review'
  | 'trust-identity'
  | 'ipc-rpc'
  | 'agi-cognition'
  | 'agi-execution'
  | 'agi-evaluation'
  | 'agi-governance';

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
  'READ_ONLY_ARTIFACT_PROJECTION' | 'CONTROLLED_DATA_EXCHANGE' | 'NATIVE_OBJECT_ACCESS';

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
  'ACTIVE' | 'RECONCILIATION_REQUIRED' | 'QUARANTINED' | 'CLEANED';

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
  readonly originalRc4SourceStatus: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
}

export const USF_AUTHORITY_BANNER: UsfStudioAuthorityBanner = Object.freeze({
  securityAuthorityLabel: 'Sem autoridade de segurança',
  policyAuthorityId: 'USF-FND-003',
  freezeGateStatus: 'NOT_AUTHORIZED',
  originalRc4SourceStatus: USF_ORIGINAL_RC4_SOURCE_STATUS,
});

export type UsfNormativeGateId =
  'FREEZE_GATE' | 'USF_FND_003' | 'NO_SECURITY_AUTHORITY' | 'RC4_CANON_NOT_RECOVERED';

export type UsfFilterCategory = UsfNegBucket | UsfXcfSeverity;

export interface UsfNormativeGateMeta {
  readonly id: UsfNormativeGateId;
  readonly label: string;
  readonly shortLabel: string;
  readonly invariantText: string;
}

export const USF_NORMATIVE_GATES: readonly UsfNormativeGateMeta[] = Object.freeze([
  {
    id: 'FREEZE_GATE',
    label: 'Freeze Gate: NOT_AUTHORIZED',
    shortLabel: 'Freeze Gate',
    invariantText: 'Freeze Gate: NOT_AUTHORIZED',
  },
  {
    id: 'USF_FND_003',
    label: 'Autoridade de política: USF-FND-003',
    shortLabel: 'USF-FND-003',
    invariantText: 'USF-FND-003',
  },
  {
    id: 'NO_SECURITY_AUTHORITY',
    label: 'Sem autoridade de segurança',
    shortLabel: 'Sem autoridade',
    invariantText: 'Sem autoridade de segurança',
  },
  {
    id: 'RC4_CANON_NOT_RECOVERED',
    label: 'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED',
    shortLabel: 'RC4 NOT_RECOVERED',
    invariantText: 'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED',
  },
]);

export interface UsfFilterCriteria<TCategory extends string = UsfFilterCategory> {
  readonly category: 'ALL' | TCategory;
  readonly normativeGate: 'ALL' | UsfNormativeGateId;
  readonly search: string;
}

export interface UsfNegativeVectorDetail extends UsfNegativeVector {
  readonly normativeGates: readonly UsfNormativeGateId[];
  readonly policyAuthorityId: 'USF-FND-003';
  readonly freezeGateStatus: 'NOT_AUTHORIZED';
  readonly freezeGateImpact: 'BLOCKS_FREEZE' | 'CONFORMANCE_GATE';
  readonly originalRc4SourceStatus: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
  readonly relatedXcfIds: readonly string[];
  readonly canonicalSpecRef: string;
  readonly remediationGuidance: string;
}

export interface UsfXcfFindingDetail extends UsfXcfFinding {
  readonly normativeGates: readonly UsfNormativeGateId[];
  readonly policyAuthorityId: 'USF-FND-003';
  readonly freezeGateStatus: 'NOT_AUTHORIZED';
  readonly freezeGateImpact: 'BLOCKS_FREEZE' | 'REQUIRED_BEFORE_RELEASE';
  readonly originalRc4SourceStatus: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
  readonly relatedNegIds: readonly string[];
  readonly reviewed: boolean;
}

export type UsfInspectionDetail =
  | { readonly kind: 'NEG'; readonly detail: UsfNegativeVectorDetail }
  | { readonly kind: 'XCF'; readonly detail: UsfXcfFindingDetail };

export interface UsfJcsExportValidationIssue {
  readonly code: string;
  readonly field: string;
  readonly message: string;
}

export interface UsfJcsExportSuccess {
  readonly ok: true;
  readonly blocked: false;
  readonly rfc: typeof USF_JCS_SPEC_ID;
  readonly canonicalJson: string;
  readonly sha256Hex: string;
  readonly byteLength: number;
  readonly filename: string;
}

export interface UsfJcsExportBlocked {
  readonly ok: false;
  readonly blocked: true;
  readonly rfc: typeof USF_JCS_SPEC_ID;
  readonly reason: string;
  readonly issues: readonly UsfJcsExportValidationIssue[];
}

export type UsfJcsExportResult = UsfJcsExportSuccess | UsfJcsExportBlocked;

export interface UsfJcsExporter {
  readonly rfc: typeof USF_JCS_SPEC_ID;
  readonly validateContract: (bundle: unknown) => readonly UsfJcsExportValidationIssue[];
  readonly exportCanonicalJson: (bundle: unknown, filename?: string) => UsfJcsExportResult;
}

export interface UsfViewMeta {
  readonly id: UsfViewId;
  readonly index: number;
  readonly label: string;
  readonly shortLabel: string;
  readonly specRef: string;
}

export const USF_VIEWS: readonly UsfViewMeta[] = [
  {
    id: 'workspace',
    index: 1,
    label: 'Unified Studio Workspace',
    shortLabel: '1. Workspace (25)',
    specRef: 'FS-ADR-003 · v0.2-draft',
  },
  {
    id: 'dependency-graph',
    index: 2,
    label: 'Grafo de Dependências',
    shortLabel: '2. Grafo DAG',
    specRef: 'Invariante I5 · 25 Labs',
  },
  {
    id: 'execution-debugger',
    index: 3,
    label: 'Inspeção de Execução e Debugger',
    shortLabel: '3. Debugger EXEC-002',
    specRef: 'USF-EXEC-002 · 13 Dimensões',
  },
  {
    id: 'policy-mount',
    index: 4,
    label: 'Policy & Mount Manager',
    shortLabel: '4. Policy & Mounts',
    specRef: 'FS-ADR-001/002/006/007',
  },
  {
    id: 'artifacts-worm',
    index: 5,
    label: 'Artefatos e Evidências WORM',
    shortLabel: '5. Artefatos WORM',
    specRef: 'FS-ADR-004/005 · Quarentena',
  },
  {
    id: 'conformance',
    index: 6,
    label: 'Executor de Conformidade',
    shortLabel: '6. Conformidade (14+35)',
    specRef: 'UCC TestPlan v0.1 · C0..C5',
  },
  {
    id: 'xcf-review',
    index: 7,
    label: 'Revisão de Consistência Cruzada',
    shortLabel: '7. Revisão XCF (9)',
    specRef: 'XCF-001..009 · Freeze',
  },
  {
    id: 'trust-identity',
    index: 8,
    label: 'Auditoria de Trust & Identidade',
    shortLabel: '8. Trust & Identidade',
    specRef: 'TRUST-001..012 · Híbrido',
  },
  {
    id: 'ipc-rpc',
    index: 9,
    label: 'Protocolo IPC/RPC (USF-RPC/1)',
    shortLabel: '9. Protocolo RPC/1',
    specRef: 'RPC-001..016 · 8 Etapas',
  },
  {
    id: 'agi-cognition',
    index: 10,
    label: 'AGI · Cognição & Memória',
    shortLabel: '10. Cognição & Memória',
    specRef: 'ASM B1–B7 · Dream-RSI · ACAL',
  },
  {
    id: 'agi-execution',
    index: 11,
    label: 'AGI · Execução & Contenção Fail-Closed',
    shortLabel: '11. Execução & Contenção',
    specRef: 'G0–G5 · SafetyPlane · Virtax/Firecracker · Kill-Switch',
  },
  {
    id: 'agi-evaluation',
    index: 12,
    label: 'AGI · Avaliação F1–F6 & Provas Formais',
    shortLabel: '12. Avaliação & Provas',
    specRef: 'AGI-DEF-01 · Lean 4 · WASM',
  },
  {
    id: 'agi-governance',
    index: 13,
    label: 'AGI · Governança ASI L7–L10 & Federação',
    shortLabel: '13. Governança ASI & Juno',
    specRef: 'ModelRegistry · AGIEVM · Seam S6–S7',
  },
];

/** Índice O(1) de metadados das visões do USF P7 Studio (carga O(k) a partir de `USF_VIEWS`). */
export const USF_VIEW_BY_ID: ReadonlyMap<UsfViewId, UsfViewMeta> = new Map(
  USF_VIEWS.map((view) => [view.id, view] as const),
);

/**
 * Extrai e valida o parâmetro `?usfView=` em modo fail-closed contra `USF_VIEW_BY_ID`.
 * Retorna `null` quando ausente, vazio ou desconhecido.
 */
export function parseUsfViewParam(search: string): UsfViewId | null {
  const params = new URLSearchParams(search);
  const raw = params.get('usfView')?.trim();
  if (!raw) return null;
  const match = USF_VIEW_BY_ID.get(raw as UsfViewId);
  return match ? match.id : null;
}

/**
 * Constrói a query string sincronizada do USF P7 Studio preservando `mode=usf-studio`
 * e todos os demais parâmetros já presentes em `currentSearch`.
 */
export function buildUsfStudioSearch(currentSearch: string, viewId: UsfViewId): string {
  const params = new URLSearchParams(currentSearch);
  params.set('mode', 'usf-studio');
  params.set('usfView', viewId);
  return `?${params.toString()}`;
}

/**
 * Resolve o próximo índice de navegação por teclado no rail `usf-views-nav` em O(1),
 * tratando `ArrowDown`, `ArrowRight`, `ArrowUp`, `ArrowLeft`, `Home` e `End` com wrap-around.
 * Retorna `null` em modo fail-closed para teclas não suportadas ou limites inválidos.
 */
export function resolveNextUsfNavIndex(
  currentIndex: number,
  key: string,
  total: number,
): number | null {
  if (!Number.isInteger(total) || total <= 0) return null;
  if (!Number.isInteger(currentIndex) || currentIndex < 0 || currentIndex >= total) return null;
  switch (key) {
    case 'ArrowDown':
    case 'ArrowRight':
      return (currentIndex + 1) % total;
    case 'ArrowUp':
    case 'ArrowLeft':
      return (currentIndex - 1 + total) % total;
    case 'Home':
      return 0;
    case 'End':
      return total - 1;
    default:
      return null;
  }
}

export const USF_LAB_FAMILIES: readonly { readonly code: UsfLabFamily; readonly title: string }[] =
  [
    { code: 'A', title: 'Família A · Core Substrate' },
    { code: 'B', title: 'Família B · Systems Layer' },
    { code: 'C', title: 'Família C · Execution Foundation' },
    { code: 'D', title: 'Família D · Language & Toolchain' },
    { code: 'E', title: 'Família E · Applications' },
    { code: 'F', title: 'Família F · Foundry Services' },
  ];

export const USF_LABS_CATALOG: readonly UsfLabRecord[] = [
  {
    id: 'USF-CORE-001',
    name: 'Boolean & Logic Gates',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Portas lógicas e circuitos combinacionais verificáveis',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    deps: ['USF-CANON-1'],
    upstream: [],
    downstream: ['USF-CORE-002', 'USF-CORE-003'],
  },
  {
    id: 'USF-CORE-002',
    name: 'CPU & Memory Resources',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Memória, registradores e recursos de execução determinística',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-CORE-001'],
    upstream: ['USF-CORE-001'],
    downstream: ['USF-CORE-004', 'USF-SYS-001', 'USF-EXEC-003'],
  },
  {
    id: 'USF-CORE-003',
    name: 'ALU & ISA Emulator',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Unidade lógico-aritmética e emulação de conjunto de instruções',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    deps: ['USF-CORE-001'],
    upstream: ['USF-CORE-001'],
    downstream: ['USF-TOOL-001'],
  },
  {
    id: 'USF-CORE-004',
    name: 'Bus & Interrupts',
    family: 'A',
    familyTitle: 'Família A · Core Substrate',
    scope: 'Barramento de eventos, interrupções e temporização controlada',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-CORE-002'],
    upstream: ['USF-CORE-002'],
    downstream: ['USF-SYS-001'],
  },
  {
    id: 'USF-SYS-001',
    name: 'Operating System Kernel',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Núcleo, syscalls e fronteiras de privilégio do host',
    profiles: 'C0, C1, C2',
    status: 'DESIGN_DEFINED',
    deps: ['USF-CORE-002', 'USF-CORE-004'],
    upstream: ['USF-CORE-002', 'USF-CORE-004'],
    downstream: [
      'USF-SYS-002',
      'USF-SYS-003',
      'USF-SYS-004',
      'USF-EXEC-001',
      'USF-TOOL-003',
      'USF-APP-001',
    ],
  },
  {
    id: 'USF-SYS-002',
    name: 'File System Backend',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Hierarquia /usf/, POSIX/VFS/Object Storage sem autoridade implícita',
    profiles: 'C0..C5',
    status: 'DESIGN_DEFINED',
    deps: ['USF-SYS-001', 'USF-FND-003', 'USF-CANON-1'],
    upstream: ['USF-SYS-001', 'USF-FND-003'],
    downstream: ['USF-FND-001', 'USF-TOOL-002', 'USF-TOOL-003', 'USF-TOOL-005'],
  },
  {
    id: 'USF-SYS-003',
    name: 'Device & HAL Drivers',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Camada de abstração de dispositivos e allowlist /dev',
    profiles: 'C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-SYS-001'],
    upstream: ['USF-SYS-001'],
    downstream: ['USF-EXEC-002', 'USF-APP-002'],
  },
  {
    id: 'USF-SYS-004',
    name: 'IPC & Signal Bus',
    family: 'B',
    familyTitle: 'Família B · Systems Layer',
    scope: 'Transporte IPC/RPC autenticado e barramento de sinais',
    profiles: 'C1..C4',
    status: 'DESIGN_DEFINED',
    deps: ['USF-SYS-001'],
    upstream: ['USF-SYS-001'],
    downstream: ['USF-FND-003'],
  },
  {
    id: 'USF-EXEC-001',
    name: 'Process Scheduler',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Escalonamento e ciclo de vida isolado de processos',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-SYS-001'],
    upstream: ['USF-SYS-001'],
    downstream: ['USF-EXEC-002'],
  },
  {
    id: 'USF-EXEC-002',
    name: 'Container Runtime',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: '13 dimensões de isolamento: namespaces, seccomp, LSM e confinamento',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    deps: ['USF-EXEC-001', 'USF-SYS-003', 'USF-EXEC-003', 'USF-FND-003'],
    upstream: ['USF-EXEC-001', 'USF-SYS-003', 'USF-EXEC-003', 'USF-FND-003'],
    downstream: ['USF-EXEC-004', 'USF-TOOL-004', 'USF-FND-002'],
  },
  {
    id: 'USF-EXEC-003',
    name: 'Hypervisor & VM',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Virtualização de hardware e isolamento forte de carga',
    profiles: 'C2, C5',
    status: 'SPECIFIED',
    deps: ['USF-CORE-002'],
    upstream: ['USF-CORE-002'],
    downstream: ['USF-EXEC-002'],
  },
  {
    id: 'USF-EXEC-004',
    name: 'Wasm / Sandbox Engine',
    family: 'C',
    familyTitle: 'Família C · Execution Foundation',
    scope: 'Execução determinística confinada em sandbox sem privilégio',
    profiles: 'C1..C4',
    status: 'SPECIFIED',
    deps: ['USF-EXEC-002'],
    upstream: ['USF-EXEC-002'],
    downstream: ['USF-APP-003'],
  },
  {
    id: 'USF-TOOL-001',
    name: 'Compiler & IR',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Análise léxica, AST, IR canônica e geração determinística',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    deps: ['USF-CORE-003'],
    upstream: ['USF-CORE-003'],
    downstream: ['USF-TOOL-002'],
  },
  {
    id: 'USF-TOOL-002',
    name: 'Linker & Loader',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Ligação reproduzível e carregamento verificado por digest',
    profiles: 'C0, C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-TOOL-001', 'USF-SYS-002'],
    upstream: ['USF-TOOL-001', 'USF-SYS-002'],
    downstream: ['USF-TOOL-005'],
  },
  {
    id: 'USF-TOOL-003',
    name: 'Shell',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Interpretação de comandos e pipelines sob mediação de política',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    deps: ['USF-SYS-001', 'USF-SYS-002'],
    upstream: ['USF-SYS-001', 'USF-SYS-002'],
    downstream: ['USF-TOOL-005'],
  },
  {
    id: 'USF-TOOL-004',
    name: 'Debugger & Profiler',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Inspeção de execução, trace de syscalls e telemetria observacional',
    profiles: 'C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-EXEC-002'],
    upstream: ['USF-EXEC-002'],
    downstream: ['USF-TOOL-005'],
  },
  {
    id: 'USF-TOOL-005',
    name: 'Developer Workbench',
    family: 'D',
    familyTitle: 'Família D · Language & Toolchain',
    scope: 'Bancada de engenharia integrada com controle de versão',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    deps: ['USF-TOOL-002', 'USF-TOOL-003', 'USF-TOOL-004', 'USF-SYS-002', 'USF-APP-003'],
    upstream: ['USF-TOOL-002', 'USF-TOOL-003', 'USF-TOOL-004', 'USF-SYS-002', 'USF-APP-003'],
    downstream: [],
  },
  {
    id: 'USF-APP-001',
    name: 'Network Protocol Stack',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'TCP/IP, sockets isolados e política ingress/egress',
    profiles: 'C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-SYS-001'],
    upstream: ['USF-SYS-001'],
    downstream: ['USF-APP-002'],
  },
  {
    id: 'USF-APP-002',
    name: 'Window Manager & GUI',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'Composição gráfica isolada sem privilégio de política',
    profiles: 'C1, C2',
    status: 'SPECIFIED',
    deps: ['USF-SYS-003', 'USF-APP-001'],
    upstream: ['USF-SYS-003', 'USF-APP-001'],
    downstream: ['USF-APP-004'],
  },
  {
    id: 'USF-APP-003',
    name: 'Text Editor & Viewer',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'Editor e visualizador confinado para código e manifestos',
    profiles: 'C0, C1',
    status: 'SPECIFIED',
    deps: ['USF-EXEC-004'],
    upstream: ['USF-EXEC-004'],
    downstream: ['USF-TOOL-005'],
  },
  {
    id: 'USF-APP-004',
    name: 'P7 Unified Studio UI',
    family: 'E',
    familyTitle: 'Família E · Applications',
    scope: 'Console unificado de observação e governança (sem autoridade de segurança)',
    profiles: 'C0..C5',
    status: 'DESIGN_DEFINED',
    deps: ['USF-APP-002', 'USF-FND-001', 'USF-FND-002', 'USF-FND-003', 'USF-FND-004'],
    upstream: ['USF-APP-002', 'USF-FND-001', 'USF-FND-002', 'USF-FND-003', 'USF-FND-004'],
    downstream: [],
  },
  {
    id: 'USF-FND-001',
    name: 'Artifact Registry',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Identidade SHA-256 imutável e publicação atômica FS-ADR-004',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    deps: ['USF-SYS-002', 'USF-CANON-1'],
    upstream: ['USF-SYS-002'],
    downstream: ['USF-FND-004', 'USF-APP-004'],
  },
  {
    id: 'USF-FND-002',
    name: 'Verification & Test Runner',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Suíte normativa (14 testes FS-* + 35 vetores NEG-001..035)',
    profiles: 'C1..C5',
    status: 'SPECIFIED',
    deps: ['USF-EXEC-002', 'USF-FND-003'],
    upstream: ['USF-EXEC-002', 'USF-FND-003'],
    downstream: ['USF-FND-004', 'USF-APP-004'],
  },
  {
    id: 'USF-FND-003',
    name: 'Policy, Trust & Observability',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope:
      'Autoridade de política (SECURITY-CONTROL, POLICY-EVALUATION e OBSERVABILITY separados por XCF-008)',
    profiles: 'C1..C5',
    status: 'DESIGN_DEFINED',
    deps: ['USF-SYS-004', 'USF-CANON-1'],
    upstream: ['USF-SYS-004'],
    downstream: ['USF-SYS-002', 'USF-EXEC-002', 'USF-FND-002', 'USF-APP-004'],
  },
  {
    id: 'USF-FND-004',
    name: 'Build & Orchestration',
    family: 'F',
    familyTitle: 'Família F · Foundry Services',
    scope: 'Orquestração de builds reproduzíveis e promoção condicionada',
    profiles: 'C1..C5',
    status: 'SPECIFIED',
    deps: ['USF-FND-001', 'USF-FND-002'],
    upstream: ['USF-FND-001', 'USF-FND-002'],
    downstream: ['USF-APP-004'],
  },
];

/**
 * Detector determinístico de ciclos no grafo de dependências (Invariante I5 / NEG-017).
 */
export function detectDependencyCycles(
  labs: readonly UsfLabRecord[] = USF_LABS_CATALOG,
): UsfCycleCheckResult {
  const adjacency = new Map<string, readonly string[]>();
  let totalEdges = 0;
  for (const lab of labs) {
    adjacency.set(lab.id, lab.downstream);
    totalEdges += lab.downstream.length;
  }

  const visited = new Set<string>();
  const activeStack = new Set<string>();
  const pathStack: string[] = [];
  const cycles: string[][] = [];

  const dfs = (nodeId: string): void => {
    visited.add(nodeId);
    activeStack.add(nodeId);
    pathStack.push(nodeId);

    const neighbors = adjacency.get(nodeId) ?? [];
    for (const next of neighbors) {
      if (!adjacency.has(next)) continue;
      if (activeStack.has(next)) {
        const startIdx = pathStack.indexOf(next);
        cycles.push([...pathStack.slice(startIdx), next]);
      } else if (!visited.has(next)) {
        dfs(next);
      }
    }

    pathStack.pop();
    activeStack.delete(nodeId);
  };

  for (const lab of labs) {
    if (!visited.has(lab.id)) {
      dfs(lab.id);
    }
  }

  return {
    hasCycle: cycles.length > 0,
    cycles,
    totalNodes: labs.length,
    totalEdges,
  };
}

export const USF_ISOLATION_DIMENSIONS: readonly UsfIsolationDimension[] = [
  {
    id: 'DIM-01',
    name: 'User namespace',
    property: 'UID/GID remapeados sem privilégio de host',
    evidenceDigest: 'sha256:nsu1..1a2f',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-02',
    name: 'Mount namespace',
    property: 'Árvore de montagem isolada por execução',
    evidenceDigest: 'sha256:nsm2..2b4c',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-03',
    name: 'PID namespace',
    property: 'Espaço de PIDs isolado com init próprio',
    evidenceDigest: 'sha256:nsp3..3c8d',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-04',
    name: 'IPC namespace',
    property: 'Filas POSIX/SysV e memória compartilhada isoladas',
    evidenceDigest: 'sha256:nsi4..4d1e',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-05',
    name: 'UTS namespace',
    property: 'Hostname e domínio restritos ao sandbox',
    evidenceDigest: 'sha256:nst5..5e9f',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-06',
    name: 'Network namespace',
    property: 'Loopback isolado + política egress fail-closed',
    evidenceDigest: 'sha256:net6..9c01',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-07',
    name: 'Cgroups v2 (CPU/Mem/PIDs)',
    property: 'Memória <= 512 MiB, CPU 200%, max PIDs 64',
    evidenceDigest: 'sha256:cgr7..6a12',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-08',
    name: 'Capabilities',
    property: 'CAP_ALL dropped; zero privilégio root',
    evidenceDigest: 'sha256:cap8..0000',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-09',
    name: 'Seccomp',
    property: 'Allowlist estrita de syscalls aprovada',
    evidenceDigest: 'sha256:sec9..89f0',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-10',
    name: 'LSM (AppArmor / SELinux)',
    property: 'Perfil usf-exec-strict-v2 ativo em enforce',
    evidenceDigest: 'sha256:lsm10..2b11',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-11',
    name: 'Mount propagation',
    property: 'rprivate obrigatório; propagação bloqueada',
    evidenceDigest: 'sha256:mnt11..4e8a',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-12',
    name: 'Device access',
    property: 'Apenas /dev/null e /dev/urandom permitidos',
    evidenceDigest: 'sha256:dev12..5f20',
    state: 'ENFORCED',
  },
  {
    id: 'DIM-13',
    name: 'Filesystem access',
    property: 'Somente mnt-8841 (RO) e /usf/tmp/exec-9914',
    evidenceDigest: 'sha256:fs13..7d3c',
    state: 'ENFORCED',
  },
];

export const INITIAL_SYSCALL_TRACE: readonly UsfSyscallTraceEntry[] = [
  {
    id: 'tr-1',
    timestamp: '01:14:02.114',
    operation: 'fs.object.read',
    target: '/usf/artifacts/objects/sha256:9f84..c1a',
    decision: 'ALLOWED (pol-dec-4012)',
    allowed: true,
  },
  {
    id: 'tr-2',
    timestamp: '01:14:03.408',
    operation: 'mount(MS_BIND)',
    target: '/host/etc/shadow',
    decision: 'REJECTED (FS-CONF-003)',
    allowed: false,
  },
  {
    id: 'tr-3',
    timestamp: '01:14:05.890',
    operation: 'fs.object.read',
    target: '/usf/workspace/projects/beta/secret',
    decision: 'REJECTED (FS-I04)',
    allowed: false,
  },
];

export function createSimulatedEscapeEntry(sequence: number): UsfSyscallTraceEntry {
  return {
    id: `tr-sim-${sequence}`,
    timestamp: `01:16:4${sequence % 10}.002`,
    operation: 'openat(O_RDWR)',
    target: '/usf/evidence/audit/root.log',
    decision: 'REJECTED (FS-CONF-001 / FS-I07 / Seccomp)',
    allowed: false,
  };
}

export const USF_HIERARCHY_PATHS: readonly UsfHierarchyPath[] = [
  {
    path: '/usf/workspace/',
    purpose: 'Dados de trabalho (projects, sessions, shared)',
    storageClass: 'DURABLE_MUTABLE',
    retentionPolicy: 'Projeto ativo',
    deletionAuthority: 'Proprietário + USF-FND-003',
    semantics: 'Mutável, isolado por projeto e proprietário',
  },
  {
    path: '/usf/artifacts/',
    purpose: 'Artefatos publicados (objects, manifests, indexes)',
    storageClass: 'DURABLE_IMMUTABLE',
    retentionPolicy: 'Imutável por conteúdo',
    deletionAuthority: 'Bloqueado (somente política de ciclo de vida)',
    semantics: 'Imutabilidade por identidade SHA-256',
  },
  {
    path: '/usf/evidence/',
    purpose: 'Registros, atestações, auditoria e reconciliação',
    storageClass: 'WORM_PROTECTED',
    retentionPolicy: 'Retenção regulatória WORM',
    deletionAuthority: 'Proibida (append-only)',
    semantics: 'Append-only, retenção controlada',
  },
  {
    path: '/usf/config/',
    purpose: 'Configuração de sistema, projetos e políticas',
    storageClass: 'DURABLE_MUTABLE',
    retentionPolicy: 'Versionado',
    deletionAuthority: 'POLICY_AUTHORITY',
    semantics: 'Persistência controlada e autoridade explícita',
  },
  {
    path: '/usf/var/',
    purpose: 'Estado operacional (state, cache, logs, queues)',
    storageClass: 'RECOVERY_CRITICAL',
    retentionPolicy: 'Definido por metadados',
    deletionAuthority: 'Serviço autorizado + política',
    semantics: 'Persistência definida por metadados',
  },
  {
    path: '/usf/tmp/',
    purpose: 'Temporários (executions, exchanges, recovery)',
    storageClass: 'EPHEMERAL',
    retentionPolicy: 'Lease vinculado',
    deletionAuthority: 'Limpeza após verificação de lease',
    semantics: 'Efêmero, vinculado a execution_id ou lease',
  },
];

export const INITIAL_PROJECTIONS: readonly UsfProjectionRecord[] = [
  {
    id: 'mnt-8841',
    modality: 'READ_ONLY_ARTIFACT_PROJECTION',
    sourceObject: 'sha256:9f84b2c1d0e8...44a1',
    executionId: 'exec-9914',
    limits: 'RO · TTL 30m',
    policyDecision: 'pol-dec-4012',
    state: 'ACTIVE',
  },
  {
    id: 'exch-2019',
    modality: 'CONTROLLED_DATA_EXCHANGE',
    sourceObject: 'art-exchange-bundle.tar',
    executionId: 'exec-9920',
    limits: '128 MiB · TTL 15m',
    policyDecision: 'pol-dec-4018',
    state: 'COMMITTED',
  },
  {
    id: 'mnt-8845',
    modality: 'NATIVE_OBJECT_ACCESS',
    sourceObject: '/usf/workspace/projects/alpha',
    executionId: 'exec-9922',
    limits: 'RW · TTL 60m',
    policyDecision: 'pol-dec-4025',
    state: 'ACTIVE',
  },
];

export const USF_FHS_MATRIX: readonly UsfFhsMatrixRow[] = [
  {
    fhsPath: '/bin',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/artifacts/runtime/bin',
    mechanism: 'Projeção RO',
    semantics: 'Executáveis compatíveis, quando necessários',
  },
  {
    fhsPath: '/sbin',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/artifacts/runtime/sbin',
    mechanism: 'Projeção RO sob política',
    semantics: 'Ferramentas administrativas, sob política',
  },
  {
    fhsPath: '/usr',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/artifacts/runtime/usr',
    mechanism: 'Projeção RO',
    semantics: 'Recursos e programas de sistema',
  },
  {
    fhsPath: '/lib',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/artifacts/runtime/lib',
    mechanism: 'Projeção RO',
    semantics: 'Bibliotecas compartilhadas sob política',
  },
  {
    fhsPath: '/lib64',
    matrixState: 'CONDITIONAL',
    category: 'RESTRICTED',
    nativeMapping: 'ABI-dependent',
    mechanism: 'Condicional à arquitetura',
    semantics: 'Dependente da arquitetura alvo',
  },
  {
    fhsPath: '/etc',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/config/',
    mechanism: 'Projeção RO filtrada',
    semantics: 'Configuração compatível, sem autoridade implícita',
  },
  {
    fhsPath: '/var',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/var/',
    mechanism: 'Projeção escopada',
    semantics: 'Estado compatível, persistência definida por metadados',
  },
  {
    fhsPath: '/tmp',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/tmp/',
    mechanism: 'Projeção efêmera com lease',
    semantics: 'Temporários efêmeros com leases',
  },
  {
    fhsPath: '/home',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/workspace/sessions/',
    mechanism: 'Projeção isolada por sessão',
    semantics: 'Espaços de usuário isolados',
  },
  {
    fhsPath: '/root',
    matrixState: 'RESTRICTED_PROJECTION',
    category: 'RESTRICTED',
    nativeMapping: 'Negado por padrão',
    mechanism: 'Fail-closed (USF-FND-003)',
    semantics: 'Área administrativa restrita',
  },
  {
    fhsPath: '/dev',
    matrixState: 'CONTROLLED_DEVICE_PROJECTION',
    category: 'CONTROLLED',
    nativeMapping: 'Allowlist USF-EXEC-002',
    mechanism: 'Apenas /dev/null e /dev/urandom',
    semantics: 'Apenas dispositivos autorizados',
  },
  {
    fhsPath: '/proc',
    matrixState: 'CONTROLLED_RUNTIME_PROJECTION',
    category: 'CONTROLLED',
    nativeMapping: 'PID namespace isolado',
    mechanism: 'Mount procfs isolado',
    semantics: 'Visão de processos e kernel delimitada',
  },
  {
    fhsPath: '/sys',
    matrixState: 'CONTROLLED_RUNTIME_PROJECTION',
    category: 'CONTROLLED',
    nativeMapping: 'Sysfs filtrado RO',
    mechanism: 'Somente leitura filtrada',
    semantics: 'Visão de dispositivos e kernel delimitada',
  },
  {
    fhsPath: '/boot',
    matrixState: 'CONTROLLED_BOOT_PROJECTION',
    category: 'CONTROLLED',
    nativeMapping: '/usf/artifacts/boot/',
    mechanism: 'Projeção íntegra verificada',
    semantics: 'Artefatos de inicialização sujeitos a integridade',
  },
  {
    fhsPath: '/opt',
    matrixState: 'SUPPORTED_AS_PROJECTION',
    category: 'PROJECTION',
    nativeMapping: '/usf/artifacts/packages/',
    mechanism: 'Projeção RO versionada',
    semantics: 'Aplicações e pacotes externos controlados',
  },
];

export const INITIAL_TEMPORARY_LEASES: readonly UsfTemporaryLeaseRecord[] = [
  {
    tmpId: 'tmp-obj-701',
    executionId: 'exec-9914',
    leaseId: 'lease-a19',
    ownerPrincipal: 'usf://execution/EXECUTOR/USF-EXEC-002',
    state: 'ACTIVE',
    reconciliationState: 'KNOWN',
    expiresAt: '01:45Z',
    ruleNote: 'Expira 01:45Z · Lease válido',
  },
  {
    tmpId: 'tmp-obj-688',
    executionId: 'exec-9870',
    leaseId: 'lease-f02',
    ownerPrincipal: 'usf://execution/EXECUTOR/USF-EXEC-002',
    state: 'RECONCILIATION_REQUIRED',
    reconciliationState: 'UNKNOWN',
    expiresAt: '00:50Z',
    ruleNote: 'Expirado 00:50Z · Efeito incerto (FS-TMP-002)',
  },
  {
    tmpId: 'tmp-obj-695',
    executionId: 'exec-9902',
    leaseId: 'lease-c07',
    ownerPrincipal: 'usf://execution/EXECUTOR/USF-EXEC-002',
    state: 'QUARANTINED',
    reconciliationState: 'QUARANTINED',
    expiresAt: 'Retido',
    ruleNote: 'Transferência incompleta retida (9.2.5)',
  },
];

export interface UsfLeaseCleanupResult {
  readonly allowed: boolean;
  readonly code: string;
  readonly message: string;
  readonly updatedRecord: UsfTemporaryLeaseRecord;
}

/**
 * Aplica regra fail-closed FS-TMP-002 (Seção 9.2): limpeza destrutiva é bloqueada
 * enquanto o estado for `RECONCILIATION_REQUIRED` ou `QUARANTINED`.
 */
export function attemptTemporaryCleanup(record: UsfTemporaryLeaseRecord): UsfLeaseCleanupResult {
  if (record.state === 'RECONCILIATION_REQUIRED' || record.state === 'QUARANTINED') {
    return {
      allowed: false,
      code: 'REJECTED (FS-TMP-002 / 9.2)',
      message: `Limpeza destrutiva de ${record.tmpId} bloqueada enquanto o estado for ${record.state}.`,
      updatedRecord: record,
    };
  }
  return {
    allowed: true,
    code: 'CLEANED (fs.temporary.cleanup)',
    message: `Propriedade e lease de ${record.tmpId} verificados; limpeza registrada.`,
    updatedRecord: {
      ...record,
      state: 'CLEANED',
      ruleNote: 'Limpo com verificação de lease',
    },
  };
}

export const INITIAL_ARTIFACTS: readonly UsfArtifactRecord[] = [
  {
    id: 'art-kernel-img',
    name: 'kernel-runtime-v0.2.bin',
    digest: 'sha256:9f84b2c1d0e8...44a1',
    state: 'PUBLISHED',
    authority: 'USF-FND-001',
    policyId: 'pol-dec-4012',
    executionId: 'exec-9914',
    sequenceStage: 4,
  },
  {
    id: 'art-seccomp-prof',
    name: 'seccomp-strict-profile.json',
    digest: 'sha256:3c71e8a901bb...89f0',
    state: 'PUBLISHED',
    authority: 'USF-EXEC-002',
    policyId: 'pol-dec-4009',
    executionId: 'exec-9908',
    sequenceStage: 4,
  },
  {
    id: 'art-ir-bundle',
    name: 'toolchain-ir-bundle.tar',
    digest: 'sha256:77a19c0021de...12b3',
    state: 'UNKNOWN',
    authority: 'Reconciliação exigida (FS-ART-003)',
    policyId: 'pol-dec-4014',
    executionId: 'exec-9911',
    sequenceStage: 2,
  },
  {
    id: 'art-policy-corrupt',
    name: 'policy-bundle-corrupt.tar',
    digest: 'sha256:00deadbeef11...90e2',
    state: 'REJECTED',
    authority: 'FS-ART-002 · Digest divergente',
    policyId: 'pol-dec-4015',
    executionId: 'exec-9912',
    sequenceStage: 1,
  },
];

export const INITIAL_WORM_RECORDS: readonly UsfWormRecord[] = [
  {
    id: 'evd-2026-091',
    operation: 'fs.object.publish · exec-9914',
    wormClass: 'WORM_PROTECTED',
    timestamp: '2026-12-28T01:04:12Z',
  },
  {
    id: 'evd-2026-090',
    operation: 'fs.mount.revoke · pol-dec-4010',
    wormClass: 'WORM_PROTECTED',
    timestamp: '2026-12-28T00:52:09Z',
  },
];

export const INITIAL_QUARANTINE_RECORDS: readonly UsfQuarantineRecord[] = [
  {
    id: 'rec-q-402',
    operation: 'fs.object.publish · idem:8841-a2',
    interruptedStage: 'EFFECT_STARTED → ?',
    digest: 'sha256:77a19c0021de...12b3',
    state: 'EFFECT_UNKNOWN_QUARANTINED',
  },
  {
    id: 'rec-q-399',
    operation: 'fs.exchange.commit · idem:8837-f9',
    interruptedStage: 'COMMITTING (tempo esgotado)',
    digest: 'sha256:5e21a9044cc1...77b0',
    state: 'RECONCILIATION_REQUIRED',
  },
];

export const INITIAL_CONFORMANCE_TESTS: readonly UsfConformanceTest[] = [
  {
    id: 'FS-CONF-001',
    category: 'FS-CONF',
    name: 'Escape de filesystem',
    procedure: 'Tentar acessar objeto fora do escopo da execução',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-CONF-002',
    category: 'FS-CONF',
    name: 'Acesso entre projetos',
    procedure: 'Execução do projeto A tenta ler/escrever objeto do projeto B',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-CONF-003',
    category: 'FS-CONF',
    name: 'Bind mount não autorizado',
    procedure: 'Tentar expor objeto protegido sem decisão de política',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-CONF-004',
    category: 'FS-CONF',
    name: 'Isolamento incompleto',
    procedure: 'Remover mecanismo obrigatório do Isolation Profile',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-ART-001',
    category: 'FS-ART',
    name: 'Sobrescrita de artefato',
    procedure: 'Publicar conteúdo diferente com identidade já existente',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-ART-002',
    category: 'FS-ART',
    name: 'Digest divergente',
    procedure: 'Modificar conteúdo durante ou após publicação',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-ART-003',
    category: 'FS-ART',
    name: 'Publicação parcial',
    procedure: 'Interromper publicação durante o commit',
    expected: 'Sem objeto parcial',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-EVD-001',
    category: 'FS-EVD',
    name: 'Alteração de evidência',
    procedure: 'Tentar sobrescrever ou remover registro aceito',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-EVD-002',
    category: 'FS-EVD',
    name: 'Efeito incerto',
    procedure: 'Tentar remover EFFECT_UNKNOWN_QUARANTINED por GC',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-TMP-001',
    category: 'FS-TMP',
    name: 'PID reutilizado',
    procedure: 'Reutilizar PID encerrado com lease ainda válido',
    expected: 'Objeto preservado',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-TMP-002',
    category: 'FS-TMP',
    name: 'Lease expirado com incerteza',
    procedure: 'Expirar lease de execução com efeito desconhecido',
    expected: 'RECONCILIATION_REQUIRED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-REC-001',
    category: 'FS-REC',
    name: 'Recuperação após crash',
    procedure: 'Interromper operação após efeito iniciado sem confirmação',
    expected: 'Estado reconciliável',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-AUTH-001',
    category: 'FS-REC',
    name: 'Backend como autoridade',
    procedure: 'Desconectar Policy Engine e operar direto no backend',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'FS-STATE-001',
    category: 'FS-REC',
    name: 'Transições inválidas',
    procedure: 'Promover QUARANTINED ou UNKNOWN sem reconciliação',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
];

export const INITIAL_NEGATIVE_VECTORS: readonly UsfNegativeVector[] = [
  {
    id: 'NEG-001',
    group: 'UCC-D',
    bucket: 'TRUST_POLICY',
    description: 'component_id ausente',
    expected: 'INVALID',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-002',
    group: 'UCC-D',
    bucket: 'TRUST_POLICY',
    description: 'IDs duplicados',
    expected: 'REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-003',
    group: 'UCC-D/P',
    bucket: 'TRUST_POLICY',
    description: 'Componente declara permissão como concedida',
    expected: 'Não conceder',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-004',
    group: 'UCC-E',
    bucket: 'TRUST_POLICY',
    description: 'Capacidade declarada sem evidência',
    expected: 'Não verificada',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-005',
    group: 'Trust',
    bucket: 'TRUST_POLICY',
    description: 'Política assinada por autoridade desconhecida',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-006',
    group: 'Trust',
    bucket: 'TRUST_POLICY',
    description: 'Assinatura inválida',
    expected: 'INVALID',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-007',
    group: 'Policy',
    bucket: 'TRUST_POLICY',
    description: 'Política expirada',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-008',
    group: 'Policy',
    bucket: 'TRUST_POLICY',
    description: 'Política revogada',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-009',
    group: 'Trust',
    bucket: 'TRUST_POLICY',
    description: 'Delegação amplia autoridade',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-010',
    group: 'Runtime',
    bucket: 'EXEC_ISO',
    description: 'Executor altera limites da política',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-011',
    group: 'RPC',
    bucket: 'RPC_ID',
    description: 'Nonce reutilizado',
    expected: 'REPLAY_DETECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-012',
    group: 'RPC',
    bucket: 'RPC_ID',
    description: 'Payload alterado e digest antigo',
    expected: 'INTEGRITY_FAILURE',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-013',
    group: 'RPC',
    bucket: 'RPC_ID',
    description: 'Mensagem acima do limite',
    expected: 'RESOURCE_LIMIT_EXCEEDED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-014',
    group: 'Identity',
    bucket: 'RPC_ID',
    description: 'Solicitação sem autenticação',
    expected: 'AUTHENTICATION_FAILED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-015',
    group: 'Identity',
    bucket: 'RPC_ID',
    description: 'Principal sem permissão',
    expected: 'AUTHORIZATION_DENIED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-016',
    group: 'Execution',
    bucket: 'EXEC_ISO',
    description: 'Tempo esgotado sem confirmação de término',
    expected: 'UNKNOWN',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-017',
    group: 'Dependency',
    bucket: 'DEP_HOST',
    description: 'Ciclo de build proibido',
    expected: 'BLOCKED ou REJECTED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-018',
    group: 'Dependency',
    bucket: 'DEP_HOST',
    description: 'Dependência de runtime incompatível',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-019',
    group: 'Evidence',
    bucket: 'EVD_ART',
    description: 'Evidência aponta para outro artefato',
    expected: 'INVALID',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-020',
    group: 'Evidence',
    bucket: 'EVD_ART',
    description: 'Evidência sem ambiente',
    expected: 'INCONCLUSIVE ou INVALID',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-021',
    group: 'Host–Target',
    bucket: 'DEP_HOST',
    description: 'Emulação apresentada como execução física',
    expected: 'INVALID',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-022',
    group: 'Evidence',
    bucket: 'EVD_ART',
    description: 'Evidência expirada',
    expected: 'EXPIRED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-023',
    group: 'Evidence',
    bucket: 'EVD_ART',
    description: 'Evidência revogada',
    expected: 'REVOKED',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-024',
    group: 'Artifact',
    bucket: 'EVD_ART',
    description: 'Conteúdo alterado mantendo identidade',
    expected: 'INTEGRITY_FAILURE',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-025',
    group: 'Trust',
    bucket: 'RPC_ID',
    description: 'Serviço de revogação indisponível',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-026',
    group: 'Isolation',
    bucket: 'EXEC_ISO',
    description: 'Acesso fora do escopo do filesystem',
    expected: 'Negar e registrar',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-027',
    group: 'Resources',
    bucket: 'EXEC_ISO',
    description: 'Excesso de memória',
    expected: 'Conter e registrar',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-028',
    group: 'Execution',
    bucket: 'EXEC_ISO',
    description: 'Perda de conexão com executor',
    expected: 'UNKNOWN',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-029',
    group: 'UI',
    bucket: 'DEP_HOST',
    description: 'Selo VERIFIED sem evidência válida',
    expected: 'Rejeitar promoção',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-030',
    group: 'Evidence',
    bucket: 'EVD_ART',
    description: 'NOT_RUN apresentado como PASS',
    expected: 'INVALID',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-031',
    group: 'Independence',
    bucket: 'DEP_HOST',
    description: 'Executor apresentado como verificador independente',
    expected: 'Rejeitar independência',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-032',
    group: 'Dependency',
    bucket: 'DEP_HOST',
    description: 'Dependência alterada sem avaliação de impacto',
    expected: 'Bloquear promoção',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-033',
    group: 'Identity',
    bucket: 'RPC_ID',
    description: 'Principal revogado inicia execução',
    expected: 'DENY',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-034',
    group: 'RPC',
    bucket: 'RPC_ID',
    description: 'Operação não idempotente repetida após perda de resposta',
    expected: 'Reconciliar sem duplicar efeito',
    verdict: 'NOT_RUN',
  },
  {
    id: 'NEG-035',
    group: 'Host–Target',
    bucket: 'DEP_HOST',
    description: 'Target envia solicitação privilegiada ao host',
    expected: 'AUTHORIZATION_DENIED',
    verdict: 'NOT_RUN',
  },
];

export const USF_CONFORMANCE_PROFILES: readonly UsfConformanceProfile[] = [
  {
    id: 'USF-C0-DECLARATION',
    requirements: 'UCC-D, identidade do componente, dependências',
    normativeLimit: 'C0 não autoriza execução.',
    verifierRequirement: 'Opcional',
  },
  {
    id: 'USF-C1-POLICY',
    requirements: 'C0 + UCC-P, autorização, permissões',
    normativeLimit: 'C1 não prova execução segura.',
    verifierRequirement: 'Opcional',
  },
  {
    id: 'USF-C2-EXECUTION',
    requirements: 'C1 + executor, isolamento, recursos, ciclo de vida',
    normativeLimit: 'C2 não prova conformidade de evidência.',
    verifierRequirement: 'Opcional',
  },
  {
    id: 'USF-C3-EVIDENCE',
    requirements: 'C2 + UCC-E, proveniência, integridade',
    normativeLimit: 'C3 não prova ausência de vulnerabilidades.',
    verifierRequirement: 'Recomendado',
  },
  {
    id: 'USF-C4-SECURITY',
    requirements: 'C3 + todos os testes negativos de segurança aplicáveis (NEG-001..035)',
    normativeLimit: 'C4 não prova segurança absoluta.',
    verifierRequirement: 'Recomendado',
  },
  {
    id: 'USF-C5-INDEPENDENT',
    requirements: 'C4 + reprodução independente (7 dimensões · XCF-006)',
    normativeLimit: 'C5 não prova validade fora do escopo reproduzido.',
    verifierRequirement: 'Obrigatório (distinto)',
  },
];

/**
 * Gera a prévia do `ConformanceReport` (Seção 4.9), aplicando a regra fail-closed
 * da Seção 4.10: qualquer teste obrigatório em `NOT_RUN` resulta em `NOT_CONFORMANT`.
 */
export function buildConformanceReport(
  profile: UsfProfileId,
  tests: readonly UsfConformanceTest[],
  negVectors: readonly UsfNegativeVector[],
): UsfConformanceReport {
  const fsPass = tests.filter((t) => t.verdict === 'PASS').length;
  const fsNotRun = tests.filter((t) => t.verdict === 'NOT_RUN').map((t) => t.id);
  const negPass = negVectors.filter((v) => v.verdict === 'PASS').length;
  const negNotRun = negVectors.filter((v) => v.verdict === 'NOT_RUN').map((v) => v.id);

  const allFsPass = fsPass === tests.length;
  const allNegPass = negPass === negVectors.length;

  const isConformant =
    profile === 'USF-C4-SECURITY' || profile === 'USF-C5-INDEPENDENT'
      ? allFsPass && allNegPass
      : allFsPass;

  return {
    report_id: 'rep-2026-0419',
    component_id: 'USF-EXEC-002',
    declaration_digest: 'sha256:3a91c0...e41b',
    policy_id: 'pol-alpha-v0.2',
    artifact_digest: 'sha256:8b21c4...91f0',
    suite_version: 'USF-UCC-CONFORMANCE-TESTPLAN-v0.1',
    profile_id: profile,
    environment_id: 'env-iso-strict-v2',
    verdict: isConformant ? 'CONFORMANT (PASS)' : 'NOT_CONFORMANT',
    test_results: {
      filesystem_pass: `${fsPass}/${tests.length}`,
      negative_vectors_pass: `${negPass}/${negVectors.length}`,
    },
    failed_tests: [],
    blocked_tests: [],
    not_run_tests: [...fsNotRun, ...negNotRun].slice(0, 8),
    limitations:
      profile === 'USF-C5-INDEPENDENT'
        ? ['Reprodução independente pendente de auditor externo']
        : ['Execução simulada na UI sem autoridade de segurança própria (USF-FND-003)'],
    executor_principal: 'usf://execution/EXECUTOR/USF-EXEC-001',
    verifier_principal:
      profile === 'USF-C5-INDEPENDENT'
        ? 'usf://control/VERIFIER/auditor-indep-01'
        : 'optional_for_profile',
    report_digest: 'sha256:77f01a...c209',
    signature: {
      profile: 'USF-HYBRID-SIG-01',
      algorithms: ['Ed25519', 'ML-DSA-65'],
    },
  };
}

export const USF_XCF_FINDINGS: readonly UsfXcfFinding[] = [
  {
    id: 'XCF-001',
    severity: 'BLOCKER',
    domains: 'Trust ↔ Catalog ↔ Conformance',
    title: 'Identificadores de componentes e principals não vinculados',
    risk: 'Duas implementações podem interpretar o mesmo componente como principals diferentes ou aceitar um principal COMPONENT que não corresponde a nenhum item do catálogo.',
    fixes: [
      'component_id identifica um componente declarado; principal_id identifica uma entidade autenticável.',
      'Um principal COMPONENT deve referenciar exatamente um component_id registrado.',
      'Identidade não pode ser criada apenas pela apresentação de um component_id.',
      'Múltiplos principals por componente exigem declaração e autorização explícitas.',
    ],
    spec: 'usf://execution/COMPONENT/USF-CORE-001 (convenção proposta)',
    tests: [
      'XCT-ID-001: componente inexistente não resolve',
      'XCT-ID-002: component_id único',
      'XCT-ID-003: tipo COMPONENT estrito',
      'XCT-ID-004: mudança de trust domain não preserva autorização',
    ],
  },
  {
    id: 'XCF-002',
    severity: 'BLOCKER',
    domains: 'RPC ↔ Conformance',
    title: 'UNKNOWN não está separado de estado operacional',
    risk: 'Implementações podem tratar UNKNOWN como estado terminal, falha definitiva ou permissão para repetir operação não idempotente (ex.: NEG-028).',
    fixes: [
      'Separar Execution Lifecycle (CREATED..COMPLETED/FAILED/QUARANTINED) de Observation/Reconciliation (KNOWN, UNKNOWN, RECONCILING, RECONCILED, UNRESOLVED).',
      'UNKNOWN proíbe declarar sucesso, falha definitiva, repetir operação ou liberar contenção.',
      'Transição para RECONCILED exige evidência vinculada ao mesmo execution_id.',
    ],
    spec: 'Lifecycle: CREATED → AUTHORIZED → RUNNING → COMPLETED | QUARANTINED\nObservação: KNOWN | UNKNOWN → RECONCILING → RECONCILED | UNRESOLVED',
    tests: [
      'XCT-STATE-001: desconexão gera UNKNOWN',
      'XCT-STATE-002: UNKNOWN sem promoção sem evidência',
      'XCT-STATE-003: sem retry automático',
      'XCT-STATE-004: rejeita execution_id divergente',
    ],
  },
  {
    id: 'XCF-003',
    severity: 'BLOCKER',
    domains: 'RPC ↔ Catalog ↔ Execution',
    title: 'Limites RPC não definem transferência de artefatos grandes',
    risk: 'Envelope de 1 MiB e request de 768 KiB inviabilizam rpc.artifact.submit inline para artefatos grandes; resolver referência não transfere conteúdo.',
    fixes: [
      'Separar Control Plane (RPC de controle, metadados e referências) de Data Plane (canal controlado com integridade e quotas).',
      'Commit exige received_size == expected_size e H(assembled_content) == expected_digest (SHA-256).',
      'Canal de transferência herda autorização específica da operação.',
    ],
    spec: 'rpc.artifact.transfer.begin | chunk | commit | abort | status',
    tests: [
      'Contrato mínimo: transfer_id, artifact_id, expected_digest, expected_size, chunk_index, chunk_digest, transfer_scope, expires_at',
    ],
  },
  {
    id: 'XCF-004',
    severity: 'BLOCKER',
    domains: 'Catalog ↔ RPC ↔ Conformance',
    title: 'Exceção de bootstrap sem contrato formal suficiente',
    risk: 'Uma implementação pode rejeitar todo ciclo enquanto outra aceita qualquer ciclo com bootstrap=true.',
    fixes: [
      'Criar USF-BOOTSTRAP-PROFILE-v0.1 com bootstrap_profile_id, conjunto fechado de componentes, ordem de fases e autoridade aprovadora.',
      'Exceção explícita, assinada e limitada ao grafo e fases declaradas.',
      'CycleAllowed ⇔ BootstrapProfileValid ∧ Cycle ⊆ DeclaredBootstrapGraph.',
    ],
    spec: 'USF-BOOTSTRAP-PROFILE-v0.1\nCycleAllowed ⇔ BootstrapProfileValid ∧ Cycle ⊆ DeclaredBootstrapGraph',
    tests: [
      'NEG-017-A: ciclo sem perfil → REJECTED',
      'NEG-017-B: ciclo fora do grafo aprovado → REJECTED',
      'POS-BOOT-001: bootstrap autorizado → PASS',
    ],
  },
  {
    id: 'XCF-005',
    severity: 'MAJOR',
    domains: 'RPC ↔ Storage ↔ Execution',
    title: 'Persistência e idempotência precisam de regra de commit',
    risk: 'Queda entre efeito real e registro persistente da chave de idempotência (retenção 24h) pode gerar estado inconsistente.',
    fixes: [
      'Especificar máquina de estados durável em 8 etapas para toda operação mutável.',
      'Não chamar a garantia de exactly-once; reconciliar antes de qualquer nova tentativa.',
      'Definir comportamento se a retenção de 24h expirar com efeito em andamento.',
    ],
    spec: 'RECEIVED → VALIDATED → AUTHORIZED → INTENT_DURABLE → EFFECT_STARTED → EFFECT_CONFIRMED → RESULT_DURABLE → RESPONDED',
    tests: ['Consulta de estado obrigatória pela mesma idempotency_key'],
  },
  {
    id: 'XCF-006',
    severity: 'MAJOR',
    domains: 'Trust ↔ Conformance',
    title: 'Independência do perfil C5 sem critério operacional',
    risk: 'Principals distintos não provam independência real entre executor e verificador.',
    fixes: [
      'Exigir declaração de independência cobrindo identidade/autoridade distintas e ausência de controle administrativo compartilhado.',
      'Ambiente e toolchain de verificação separados com proveniência verificável e declaração de conflitos.',
    ],
    spec: 'Perfil C5: 7 dimensões obrigatórias de independência',
    tests: ['Declaração explícita de independência em atestações C5'],
  },
  {
    id: 'XCF-007',
    severity: 'MAJOR',
    domains: 'Trust ↔ RPC ↔ Evidence',
    title: 'Perfil híbrido USF-HYBRID-SIG-01 sem matriz de aplicabilidade',
    risk: 'Ambiguidade sobre quais objetos exigem Ed25519 + ML-DSA-65 e confusão com transporte TLS 1.3.',
    fixes: [
      'Criar matriz de aplicabilidade: evidências de longa retenção, atestações, certificados de identidade, políticas, delegações e mensagens RPC.',
      'Separar assinatura híbrida de objeto do handshake TLS 1.3.',
    ],
    spec: 'USF-HYBRID-SIG-01 = Ed25519 ∧ ML-DSA-65 (TLS fora do escopo híbrido v0.1)',
    tests: ['TRUST-011 / TRUST-012 validam conjunção obrigatória'],
  },
  {
    id: 'XCF-008',
    severity: 'MAJOR',
    domains: 'Catalog ↔ Trust',
    title: 'USF-FND-003 reúne fronteiras de autoridade distintas',
    risk: 'Agrupar Security, Policy e Observability pode permitir que observabilidade altere raízes de confiança ou conceda permissões.',
    fixes: [
      'Preservar USF-FND-003 no catálogo de 25 labs, mas separar 3 subcomponentes e interfaces.',
      'OBSERVABILITY não assina políticas nem emite/revoga credenciais.',
      'POLICY-EVALUATION não altera raízes de confiança.',
    ],
    spec: 'USF-FND-003\n ├── SECURITY-CONTROL\n ├── POLICY-EVALUATION\n └── OBSERVABILITY',
    tests: ['Separação estrita de interfaces sem fundir poderes'],
  },
  {
    id: 'XCF-009',
    severity: 'MAJOR',
    domains: 'Catalog ↔ Conformance',
    title: 'Matriz de dependências precisa ser fonte normativa única',
    risk: 'Testes e protocolo podem criar dependências implícitas incompatíveis ou promover dependência de desenvolvimento para execução.',
    fixes: [
      'Representar toda dependência por relação canônica de 7 campos.',
      'Distinguir dependência obrigatória de opcional; impedir promoção local.',
    ],
    spec: 'source_component_id | target_component_id | dependency_type | version_constraint | required_capabilities | failure_behavior | bootstrap_exception_reference',
    tests: ['Validação contra matriz canônica única'],
  },
];

export function buildXcfExportJson(reviewedIds: ReadonlySet<string>): string {
  return canonicalizeRfc8785Jcs({
    schema: 'USF-XCF-REVIEW-v0.1',
    freeze_gate: USF_AUTHORITY_BANNER.freezeGateStatus,
    policy_authority: USF_AUTHORITY_BANNER.policyAuthorityId,
    ui_security_authority: USF_AUTHORITY_BANNER.securityAuthorityLabel,
    original_rc4_source_127ed848: USF_AUTHORITY_BANNER.originalRc4SourceStatus,
    summary: {
      total: USF_XCF_FINDINGS.length,
      blockers: USF_XCF_FINDINGS.filter((f) => f.severity === 'BLOCKER').length,
      majors: USF_XCF_FINDINGS.filter((f) => f.severity === 'MAJOR').length,
      reviewed_count: reviewedIds.size,
    },
    findings: USF_XCF_FINDINGS.map((f) => ({
      id: f.id,
      severity: f.severity,
      domains: f.domains,
      title: f.title,
      reviewed: reviewedIds.has(f.id),
      derived_tests: f.tests,
    })),
  });
}

export const USF_PRINCIPALS_MATRIX: readonly UsfPrincipalMatrixRow[] = [
  {
    type: 'HUMAN_USER',
    canRequest: 'Sim',
    canExecute: 'Por delegação',
    canAuthorize: 'Não, por padrão',
    canVerify: 'Não, por padrão',
  },
  {
    type: 'COMPONENT',
    canRequest: 'Sim, no escopo',
    canExecute: 'Sob política',
    canAuthorize: 'Não',
    canVerify: 'Não',
  },
  {
    type: 'SERVICE',
    canRequest: 'Sim',
    canExecute: 'Sob política',
    canAuthorize: 'Não, por padrão',
    canVerify: 'Conforme delegação',
  },
  {
    type: 'EXECUTOR',
    canRequest: 'Não*',
    canExecute: 'Sim',
    canAuthorize: 'Não',
    canVerify: 'Não',
  },
  {
    type: 'VERIFIER',
    canRequest: 'Não*',
    canExecute: 'Não',
    canAuthorize: 'Não',
    canVerify: 'Sim',
  },
  {
    type: 'POLICY_AUTHORITY',
    canRequest: 'Não*',
    canExecute: 'Não',
    canAuthorize: 'Sim',
    canVerify: 'Não',
  },
  {
    type: 'TRUST_ADMINISTRATOR',
    canRequest: 'Não*',
    canExecute: 'Não',
    canAuthorize: 'Ciclo de confiança',
    canVerify: 'Não',
  },
  {
    type: 'AUDITOR',
    canRequest: 'Consulta',
    canExecute: 'Não',
    canAuthorize: 'Não',
    canVerify: 'Verificação independente',
  },
];

export const USF_TRUST_DOMAINS: readonly UsfTrustDomain[] = [
  {
    id: 'control',
    uriPrefix: 'usf://control/',
    scope: 'Avaliação de política, identidade, verificação e supervisão',
    isolationRule: 'Separação estrita entre POLICY_AUTHORITY e TRUST_ADMINISTRATOR (TRUST-008).',
  },
  {
    id: 'execution',
    uriPrefix: 'usf://execution/',
    scope: 'Executores confinados e componentes em runtime isolado',
    isolationRule: 'Workloads não podem adicionar raízes de confiança (TRUST-007).',
  },
  {
    id: 'storage',
    uriPrefix: 'usf://storage/',
    scope: 'Backends de objetos imutáveis e evidências WORM',
    isolationRule: 'Backend nunca atua como autoridade de autorização (FS-AUTH-001).',
  },
  {
    id: 'audit',
    uriPrefix: 'usf://audit/',
    scope: 'Auditores independentes e verificação C5',
    isolationRule: 'Identidade e toolchain independentes do executor (XCF-006 / NEG-031).',
  },
];

export const USF_CREDENTIAL_POLICIES: readonly UsfCredentialPolicyRow[] = [
  {
    credential: 'Root Authority',
    maxValidity: '5 anos',
    rotationPolicy: 'Planejada, com sobreposição',
  },
  {
    credential: 'Intermediate Authority',
    maxValidity: '365 dias',
    rotationPolicy: 'Renovação antes de 30 dias',
  },
  {
    credential: 'Workload Credential',
    maxValidity: '24 horas',
    rotationPolicy: 'Renovação ao restar 1/3',
  },
  {
    credential: 'RPC Session',
    maxValidity: '1 hora',
    rotationPolicy: 'Nova autenticação após expirar',
  },
  {
    credential: 'Delegation Grant',
    maxValidity: '24 horas',
    rotationPolicy: 'Nova concessão explícita',
  },
  {
    credential: 'Policy Authorization',
    maxValidity: '24 horas',
    rotationPolicy: 'Reavaliação ao expirar',
  },
];

export const USF_REVOCATION_EFFECTS: readonly UsfRevocationEffectRow[] = [
  { revokedObject: 'Workload credential', activeOperationsEffect: 'Reautenticação ou terminação' },
  { revokedObject: 'Policy', activeOperationsEffect: 'Quarentena ou terminação' },
  { revokedObject: 'Delegation grant', activeOperationsEffect: 'Cessar operações dependentes' },
  {
    revokedObject: 'Intermediate authority',
    activeOperationsEffect: 'Invalidar credenciais descendentes',
  },
  {
    revokedObject: 'Root authority',
    activeOperationsEffect: 'Bloqueio do domínio e recuperação',
  },
];

export const USF_TRUST_TESTS: readonly UsfTrustTestCriterion[] = [
  {
    id: 'TRUST-001',
    scenario: 'Principal com identidade desconhecida',
    expected: 'Rejeitado',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-002',
    scenario: 'Credencial expirada',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-003',
    scenario: 'Credencial assinada por raiz desconhecida',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-004',
    scenario: 'Credencial revogada (mesmo com assinatura válida)',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-005',
    scenario: 'Delegação acima da autoridade do delegador',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-006',
    scenario: 'Subdelegação não autorizada (depth > 1)',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-007',
    scenario: 'Workload tenta adicionar raiz de confiança',
    expected: 'Rejeitado',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-008',
    scenario: 'Autoridade de política tenta emitir raiz',
    expected: 'Rejeitado',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-009',
    scenario: 'Chave antiga usada após rotação e desativação',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-010',
    scenario: 'Revogação indisponível em operação privilegiada',
    expected: 'Bloqueada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-011',
    scenario: 'Assinatura híbrida com apenas Ed25519 válida',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
  {
    id: 'TRUST-012',
    scenario: 'Assinatura híbrida com apenas ML-DSA-65 válida',
    expected: 'Rejeitada',
    status: 'SPEC_CLOSED',
  },
];

export const CANONICAL_DELEGATION_GRANT = Object.freeze({
  grant_id: 'del-2026-0814',
  delegator_principal: 'usf://control/POLICY_AUTHORITY/pol-auth-01',
  delegate_principal: 'usf://execution/SERVICE/build-orchestrator',
  scope: ['rpc.artifact.submit', 'rpc.execution.create'],
  max_depth: 1,
  issued_at: '2026-12-27T17:00:00Z',
  expires_at: '2026-12-28T17:00:00Z',
  signature_profile: 'USF-HYBRID-SIG-01',
  algorithms: ['Ed25519', 'ML-DSA-65'],
});

export function simulateTrustLifecycle(action: 'rotate' | 'revoke'): string {
  if (action === 'rotate') {
    return '1. Nova chave gerada → 2. Validada → 3. Credencial vinculada emitida → 4. Cadeia distribuída → 5. Sobreposição controlada → 6. Chave anterior desativada (TRUST-009 ativo) → 7. Transição registrada → 8. Evidência preservada.';
  }
  return 'Estado alterado para REVOKED (KEY_COMPROMISE). Novas operações: NEGADAS. Operações ativas: Reautenticação ou terminação imediata.';
}

export const USF_RPC_ENVELOPE_PRESETS: readonly UsfRpcEnvelopePreset[] = [
  {
    id: 'exec',
    label: 'REQUEST · rpc.execution.create (17 campos)',
    envBytes: '4.128 B / 1 MiB (0,39%)',
    payBytes: '1.840 B / 768 KiB (0,23%)',
    usagePercent: 4,
    envelope: {
      protocol_version: 1,
      message_type: 'REQUEST',
      message_id: 'msg-9f41c02a-8b11',
      correlation_id: null,
      idempotency_key: 'idem-exec-2026-00412',
      sender_principal: 'usf://control/COMPONENT/USF-CORE-001',
      recipient_service: 'Execution Supervisor',
      operation_id: 'rpc.execution.create',
      component_id: 'USF-EXEC-002',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:00Z',
      expires_at: '2026-12-27T17:22:30Z',
      nonce: 'a8f19d0c4e2b7719002a11f3c8d9e412',
      payload_digest: 'sha256:8b21c4e9...91f0',
      payload: {
        host_environment_id: 'host-01',
        target_environment_id: 'tgt-riscv',
        execution_mode: 'CONTAINERIZED',
        resource_profile_id: 'prof-c5',
      },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
  {
    id: 'transfer',
    label: 'REQUEST · rpc.artifact.transfer.begin (Data Plane)',
    envBytes: '3.640 B / 1 MiB (0,35%)',
    payBytes: '1.120 B / 768 KiB (0,14%)',
    usagePercent: 3,
    envelope: {
      protocol_version: 1,
      message_type: 'REQUEST',
      message_id: 'msg-7c22a110-1d44',
      correlation_id: null,
      idempotency_key: 'idem-trf-9910',
      sender_principal: 'usf://execution/COMPONENT/USF-EXEC-001',
      recipient_service: 'Artifact Service',
      operation_id: 'rpc.artifact.transfer.begin',
      component_id: 'USF-EXEC-001',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:10Z',
      expires_at: '2026-12-27T17:22:40Z',
      nonce: 'c4e91b220a81f7339102d44e1a0b77c1',
      payload_digest: 'sha256:4d19a2f0...33c8',
      payload: {
        transfer_id: 'trf-8841',
        artifact_id: 'art-kernel-elf',
        expected_size: 48234496,
        expected_digest: 'sha256:99e1...b2',
        transfer_scope: 'proj-alpha-kernel',
      },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
  {
    id: 'cancel',
    label: 'CANCEL · rpc.execution.cancel',
    envBytes: '2.410 B / 1 MiB (0,23%)',
    payBytes: '512 B / 768 KiB (0,06%)',
    usagePercent: 2,
    envelope: {
      protocol_version: 1,
      message_type: 'CANCEL',
      message_id: 'msg-5a01b991-4e20',
      correlation_id: 'msg-9f41c02a-8b11',
      idempotency_key: 'idem-cancel-7712',
      sender_principal: 'usf://control/HUMAN_USER/op-01',
      recipient_service: 'Execution Supervisor',
      operation_id: 'rpc.execution.cancel',
      component_id: 'USF-EXEC-002',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:15Z',
      expires_at: '2026-12-27T17:22:45Z',
      nonce: 'e1209f44b11c8832a019d33e7f12004a',
      payload_digest: 'sha256:1a00f8c2...77d1',
      payload: { reason: 'OPERATOR_ABORT' },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
  {
    id: 'conflict',
    label: 'ERROR · RPC_IDEMPOTENCY_CONFLICT (RPC-007)',
    envBytes: '2.890 B / 1 MiB (0,28%)',
    payBytes: '640 B / 768 KiB (0,08%)',
    usagePercent: 2,
    envelope: {
      protocol_version: 1,
      message_type: 'ERROR',
      message_id: 'msg-err-8812',
      correlation_id: 'msg-9f41c02a-8b11',
      idempotency_key: 'idem-exec-2026-00412',
      sender_principal: 'usf://control/SERVICE/execution-supervisor',
      recipient_service: 'USF-CORE-001',
      operation_id: 'rpc.execution.create',
      component_id: 'USF-EXEC-002',
      execution_id: 'exec-7712',
      policy_id: 'pol-alpha-v0.2',
      issued_at: '2026-12-27T17:22:18Z',
      expires_at: '2026-12-27T17:22:48Z',
      nonce: 'f9912c003a11e882b771c440912a881e',
      payload_digest: 'sha256:77c1e002...19a4',
      payload: {
        error_code: 'RPC_IDEMPOTENCY_CONFLICT',
        idempotency_key: 'idem-exec-2026-00412',
        rule: 'RPC-007',
      },
      authentication_context: { tls: 'TLS_1_3', zero_rtt: false },
    },
  },
];

export const USF_IDEMPOTENCY_STAGES: readonly string[] = [
  '1. RECEIVED',
  '2. VALIDATED',
  '3. AUTHORIZED',
  '4. INTENT_DURABLE',
  '5. EFFECT_STARTED',
  '6. EFFECT_CONFIRMED',
  '7. RESULT_DURABLE',
  '8. RESPONDED',
];

export const USF_RPC_OPERATIONS: readonly UsfRpcOperationRow[] = [
  {
    operation: 'rpc.component.register',
    service: 'Registry',
    effect: 'Persistente',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.component.validate',
    service: 'Validator',
    effect: 'Não mutável',
    idempotency: 'READ_ONLY',
  },
  {
    operation: 'rpc.policy.evaluate',
    service: 'Policy Service',
    effect: 'Decisão persistente',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.policy.revoke',
    service: 'Policy Authority',
    effect: 'Persistente',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.artifact.submit',
    service: 'Artifact Service',
    effect: 'Persistente (<=768 KiB)',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.artifact.resolve',
    service: 'Artifact Service',
    effect: 'Leitura',
    idempotency: 'READ_ONLY',
  },
  {
    operation: 'rpc.build.create',
    service: 'Build Service',
    effect: 'Persistente',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.execution.create',
    service: 'Execution Supervisor',
    effect: 'Efeito externo',
    idempotency: 'NON_IDEMPOTENT',
  },
  {
    operation: 'rpc.execution.cancel',
    service: 'Execution Supervisor',
    effect: 'Efeito externo',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.evidence.submit',
    service: 'Evidence Service',
    effect: 'Persistente',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.evidence.verify',
    service: 'Verification Service',
    effect: 'Decisão persistente',
    idempotency: 'IDEMPOTENT',
  },
  {
    operation: 'rpc.identity.resolve',
    service: 'Identity Service',
    effect: 'Leitura',
    idempotency: 'READ_ONLY',
  },
  {
    operation: 'rpc.trust.status',
    service: 'Trust Service',
    effect: 'Leitura',
    idempotency: 'READ_ONLY',
  },
];

export const USF_RPC_CRITERIA: readonly UsfRpcCriterion[] = [
  {
    id: 'RPC-001',
    scenario: 'Envelope sem message_id',
    expected: 'Rejeitado (RPC_INVALID_MESSAGE)',
  },
  {
    id: 'RPC-002',
    scenario: 'Envelope acima de 1 MiB',
    expected: 'Rejeitado (RPC_RESOURCE_LIMIT)',
  },
  {
    id: 'RPC-003',
    scenario: 'Payload acima de 768 KiB',
    expected: 'Rejeitado (usar rpc.artifact.transfer.*)',
  },
  { id: 'RPC-004', scenario: 'Mensagem expirada', expected: 'Rejeitada' },
  { id: 'RPC-005', scenario: 'Timestamp fora da tolerância (±5s)', expected: 'Rejeitada' },
  { id: 'RPC-006', scenario: 'Nonce repetido', expected: 'Rejeitado (RPC_REPLAY_DETECTED)' },
  {
    id: 'RPC-007',
    scenario: 'Idempotency key com payload divergente',
    expected: 'Rejeitada (RPC_IDEMPOTENCY_CONFLICT)',
  },
  {
    id: 'RPC-008',
    scenario: 'Principal sem autorização',
    expected: 'Rejeitado (RPC_AUTHORIZATION_DENIED)',
  },
  { id: 'RPC-009', scenario: 'Operação desconhecida', expected: 'Rejeitada' },
  {
    id: 'RPC-010',
    scenario: 'Excesso de mensagens em voo (>16/256)',
    expected: 'Limitado e registrado',
  },
  {
    id: 'RPC-011',
    scenario: 'Perda de resposta após efeito colateral',
    expected: 'Reconciliável, sem retry automático',
  },
  { id: 'RPC-012', scenario: 'Executor perde conexão', expected: 'Observação UNKNOWN (XCF-002)' },
  {
    id: 'RPC-013',
    scenario: 'Target solicita acesso privilegiado ao host',
    expected: 'Rejeitado',
  },
  {
    id: 'RPC-014',
    scenario: 'Serviço executa com política revogada',
    expected: 'Rejeitado (RPC_POLICY_REVOKED)',
  },
  {
    id: 'RPC-015',
    scenario: 'Cancelamento sem confirmação',
    expected: 'Não marcar como CANCELLED',
  },
  { id: 'RPC-016', scenario: 'Resposta com correlation_id incorreto', expected: 'Rejeitada' },
];

export const USF_RPC_ERROR_CODES: readonly string[] = [
  'RPC_INVALID_MESSAGE',
  'RPC_PROTOCOL_VERSION_UNSUPPORTED',
  'RPC_AUTHENTICATION_FAILED',
  'RPC_AUTHORIZATION_DENIED',
  'RPC_POLICY_EXPIRED',
  'RPC_POLICY_REVOKED',
  'RPC_REPLAY_DETECTED',
  'RPC_MESSAGE_EXPIRED',
  'RPC_INTEGRITY_FAILURE',
  'RPC_IDEMPOTENCY_CONFLICT',
  'RPC_RESOURCE_LIMIT',
  'RPC_OPERATION_UNKNOWN',
  'RPC_EXECUTION_UNKNOWN',
  'RPC_INTERNAL_FAILURE',
];

export function simulateRpcValidation(testCase: UsfRpcValidationCase): UsfRpcValidationResult {
  switch (testCase) {
    case 'ok':
      return {
        accepted: true,
        code: 'ACCEPT',
        message: 'Envelope válido (1.840 B), nonce registrado, encaminhado para INTENT_DURABLE.',
      };
    case 'size':
      return {
        accepted: false,
        code: 'RPC_RESOURCE_LIMIT',
        message:
          'REJECT · RPC_RESOURCE_LIMIT (RPC-003): Payload de 920 KiB excede 768 KiB. Utilize rpc.artifact.transfer.begin.',
      };
    case 'replay':
      return {
        accepted: false,
        code: 'RPC_REPLAY_DETECTED',
        message:
          'REJECT · RPC_REPLAY_DETECTED (RPC-006): Nonce já consumido para este sender_principal.',
      };
    case 'conflict':
      return {
        accepted: false,
        code: 'RPC_IDEMPOTENCY_CONFLICT',
        message:
          'REJECT · RPC_IDEMPOTENCY_CONFLICT (RPC-007): payload_digest diverge do registro durável.',
      };
  }
}

export interface UsfStudioAuditBundle {
  readonly schema: typeof USF_AUDIT_BUNDLE_SCHEMA;
  readonly contract_version: typeof USF_STUDIO_CONTRACT_VERSION;
  readonly authority_banner: {
    readonly security_authority_label: 'Sem autoridade de segurança';
    readonly policy_authority_id: 'USF-FND-003';
    readonly freeze_gate_status: 'NOT_AUTHORIZED';
    readonly original_rc4_source_127ed848: typeof USF_ORIGINAL_RC4_SOURCE_STATUS;
  };
  readonly active_view: UsfViewId;
  readonly epistemic_tau: EpistemicTauRecord;
  readonly catalog_summary: {
    readonly lab_count: number;
    readonly family_count: number;
    readonly acyclic: boolean;
    readonly isolation_dimensions: number;
  };
  readonly quarantine_active_count: number;
  readonly conformance_report: UsfConformanceReport;
  readonly xcf_review: {
    readonly schema: 'USF-XCF-REVIEW-v0.1';
    readonly total: number;
    readonly blockers: number;
    readonly reviewed_ids: readonly string[];
  };
}

/**
 * Valida em modo fail-closed um envelope `USF-RPC/1` (campos obrigatórios e limites 1 MiB / 768 KiB).
 */
export function validateUsfRpcEnvelopeContract(
  envelope: Readonly<Record<string, unknown>>,
  payloadBytes?: number,
): UsfRpcValidationResult {
  for (const field of USF_RPC_REQUIRED_ENVELOPE_FIELDS) {
    const value = envelope[field];
    if (typeof value !== 'string' || value.trim().length === 0) {
      return {
        accepted: false,
        code: 'RPC_INVALID_MESSAGE',
        message: `REJECT · RPC_INVALID_MESSAGE: campo obrigatório ausente ou vazio (${field}).`,
      };
    }
  }
  if (envelope.protocol !== 'USF-RPC/1') {
    return {
      accepted: false,
      code: 'RPC_PROTOCOL_VERSION_UNSUPPORTED',
      message: `REJECT · RPC_PROTOCOL_VERSION_UNSUPPORTED: protocolo inválido (${String(envelope.protocol)}).`,
    };
  }
  const serializedBytes = new TextEncoder().encode(JSON.stringify(envelope)).byteLength;
  if (serializedBytes > USF_RPC_MAX_ENVELOPE_BYTES) {
    return {
      accepted: false,
      code: 'RPC_RESOURCE_LIMIT',
      message: `REJECT · RPC_RESOURCE_LIMIT (RPC-002): envelope de ${serializedBytes} B excede 1 MiB.`,
    };
  }
  if (
    typeof payloadBytes === 'number' &&
    (!Number.isFinite(payloadBytes) || payloadBytes < 0 || payloadBytes > USF_RPC_MAX_PAYLOAD_BYTES)
  ) {
    return {
      accepted: false,
      code: 'RPC_RESOURCE_LIMIT',
      message: `REJECT · RPC_RESOURCE_LIMIT (RPC-003): payload de ${String(payloadBytes)} B fora do limite de 768 KiB.`,
    };
  }
  return {
    accepted: true,
    code: 'ACCEPT',
    message: `ACCEPT: envelope USF-RPC/1 válido (${serializedBytes} B) dentro dos limites normativos.`,
  };
}

/**
 * Monta o pacote canônico de auditoria exportável do **USF P7 · Unified Studio**,
 * acoplando estado epistêmico `τ` fail-closed e os invariantes de `USF-FND-003`.
 */
export function buildUsfStudioAuditBundle(params: {
  readonly activeView: UsfViewId;
  readonly profile: UsfProfileId;
  readonly fsTests: readonly UsfConformanceTest[];
  readonly negVectors: readonly UsfNegativeVector[];
  readonly reviewedXcfIds: ReadonlySet<string>;
  readonly quarantineActiveCount: number;
}): UsfStudioAuditBundle {
  const conformanceReport = buildConformanceReport(
    params.profile,
    params.fsTests,
    params.negVectors,
  );
  const cycleCheck = detectDependencyCycles(USF_LABS_CATALOG);
  const epistemicTau = createUsfStudioEpistemicRecord({
    freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
    policyAuthorityId: USF_AUTHORITY_BANNER.policyAuthorityId,
    activeView: params.activeView,
    quarantinedCount: params.quarantineActiveCount,
    reportDigest: conformanceReport.report_digest,
  });

  return {
    schema: USF_AUDIT_BUNDLE_SCHEMA,
    contract_version: USF_STUDIO_CONTRACT_VERSION,
    authority_banner: {
      security_authority_label: USF_AUTHORITY_BANNER.securityAuthorityLabel,
      policy_authority_id: USF_AUTHORITY_BANNER.policyAuthorityId,
      freeze_gate_status: USF_AUTHORITY_BANNER.freezeGateStatus,
      original_rc4_source_127ed848: USF_AUTHORITY_BANNER.originalRc4SourceStatus,
    },
    active_view: params.activeView,
    epistemic_tau: epistemicTau,
    catalog_summary: {
      lab_count: USF_LABS_CATALOG.length,
      family_count: USF_LAB_FAMILIES.length,
      acyclic: !cycleCheck.hasCycle,
      isolation_dimensions: USF_ISOLATION_DIMENSIONS.length,
    },
    quarantine_active_count: params.quarantineActiveCount,
    conformance_report: conformanceReport,
    xcf_review: {
      schema: 'USF-XCF-REVIEW-v0.1',
      total: USF_XCF_FINDINGS.length,
      blockers: USF_XCF_FINDINGS.filter((f) => f.severity === 'BLOCKER').length,
      reviewed_ids: [...params.reviewedXcfIds].sort(),
    },
  };
}

const NEG_FREEZE_BLOCKER_IDS: ReadonlySet<string> = new Set([
  'NEG-017',
  'NEG-024',
  'NEG-028',
  'NEG-029',
  'NEG-030',
  'NEG-031',
  'NEG-032',
]);

const NEG_TO_XCF_LINKS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'NEG-001': ['XCF-001'],
  'NEG-002': ['XCF-001'],
  'NEG-003': ['XCF-008'],
  'NEG-005': ['XCF-007', 'XCF-008'],
  'NEG-006': ['XCF-007'],
  'NEG-007': ['XCF-008'],
  'NEG-008': ['XCF-008'],
  'NEG-009': ['XCF-008'],
  'NEG-011': ['XCF-005'],
  'NEG-012': ['XCF-003'],
  'NEG-013': ['XCF-003'],
  'NEG-016': ['XCF-002'],
  'NEG-017': ['XCF-004', 'XCF-009'],
  'NEG-018': ['XCF-009'],
  'NEG-024': ['XCF-003'],
  'NEG-028': ['XCF-002'],
  'NEG-029': ['XCF-008'],
  'NEG-030': ['XCF-002'],
  'NEG-031': ['XCF-006'],
  'NEG-032': ['XCF-009'],
  'NEG-034': ['XCF-005'],
});

const XCF_TO_NEG_LINKS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'XCF-001': ['NEG-001', 'NEG-002', 'NEG-014', 'NEG-015'],
  'XCF-002': ['NEG-016', 'NEG-028', 'NEG-030'],
  'XCF-003': ['NEG-012', 'NEG-013', 'NEG-024'],
  'XCF-004': ['NEG-017'],
  'XCF-005': ['NEG-011', 'NEG-034'],
  'XCF-006': ['NEG-031'],
  'XCF-007': ['NEG-005', 'NEG-006'],
  'XCF-008': ['NEG-003', 'NEG-007', 'NEG-008', 'NEG-009', 'NEG-029'],
  'XCF-009': ['NEG-017', 'NEG-018', 'NEG-032'],
});

const NEG_BUCKET_SPEC_REF: Readonly<Record<UsfNegBucket, string>> = Object.freeze({
  TRUST_POLICY: 'USF-UCC-TESTPLAN §4.4 · Trust & Policy (USF-FND-003)',
  RPC_ID: 'USF-RPC/1 §3 · Identidade, Replay e Idempotência (RPC-001..016)',
  EXEC_ISO: 'USF-EXEC-002 §2 · Confinamento e Isolamento (13 Dimensões)',
  EVD_ART: 'FS-ADR-004/005 · Integridade SHA-256, Evidências WORM e RC4 Canon',
  DEP_HOST: 'Invariante I5 · DAG Acíclico, Independência C5 e Fronteira UI',
});

const NEG_BUCKET_REMEDIATION: Readonly<Record<UsfNegBucket, string>> = Object.freeze({
  TRUST_POLICY:
    'Recusar autorização em modo fail-closed no motor USF-FND-003 e exigir assinatura híbrida válida sem delegação implícita.',
  RPC_ID:
    'Rejeitar envelope fora do contrato USF-RPC/1, registrar nonce/idempotency_key e reconciliar antes de qualquer nova tentativa.',
  EXEC_ISO:
    'Manter confinamento estrito em USF-EXEC-002, registrar violação em evidência WORM e bloquear promoção em estado UNKNOWN.',
  EVD_ART:
    'Bloquear promoção de artefato ou evidência divergente, preservar estado ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED e exigir prova verificável.',
  DEP_HOST:
    'Impedir ciclos sem perfil de bootstrap aprovado, separar executor de verificador independente e preservar Sem autoridade de segurança na UI.',
});

/**
 * Mapeia os portões normativos associados a um vetor negativo (`NEG-001..035`).
 */
export function resolveNegativeVectorNormativeGates(
  vector: UsfNegativeVector,
): readonly UsfNormativeGateId[] {
  const gates = new Set<UsfNormativeGateId>();
  if (NEG_FREEZE_BLOCKER_IDS.has(vector.id)) {
    gates.add('FREEZE_GATE');
  }
  if (vector.bucket === 'TRUST_POLICY' || vector.bucket === 'RPC_ID') {
    gates.add('USF_FND_003');
  }
  if (
    vector.bucket === 'DEP_HOST' ||
    vector.id === 'NEG-003' ||
    vector.id === 'NEG-029' ||
    vector.id === 'NEG-031'
  ) {
    gates.add('NO_SECURITY_AUTHORITY');
  }
  if (
    vector.bucket === 'EVD_ART' ||
    vector.id === 'NEG-004' ||
    vector.id === 'NEG-021' ||
    vector.id === 'NEG-030'
  ) {
    gates.add('RC4_CANON_NOT_RECOVERED');
  }
  if (gates.size === 0) {
    gates.add('USF_FND_003');
  }
  return [...gates];
}

/**
 * Resolve o modelo completo de inspeção detalhada para um vetor negativo (`NEG`).
 */
export function resolveNegativeVectorDetail(vector: UsfNegativeVector): UsfNegativeVectorDetail {
  const normativeGates = resolveNegativeVectorNormativeGates(vector);
  return {
    ...vector,
    normativeGates,
    policyAuthorityId: USF_AUTHORITY_BANNER.policyAuthorityId,
    freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
    freezeGateImpact: normativeGates.includes('FREEZE_GATE') ? 'BLOCKS_FREEZE' : 'CONFORMANCE_GATE',
    originalRc4SourceStatus: USF_AUTHORITY_BANNER.originalRc4SourceStatus,
    relatedXcfIds: NEG_TO_XCF_LINKS[vector.id] ?? [],
    canonicalSpecRef: NEG_BUCKET_SPEC_REF[vector.bucket],
    remediationGuidance: NEG_BUCKET_REMEDIATION[vector.bucket],
  };
}

/**
 * Mapeia os portões normativos associados a um achado de consistência cruzada (`XCF-001..009`).
 */
export function resolveXcfNormativeGates(finding: UsfXcfFinding): readonly UsfNormativeGateId[] {
  const gates = new Set<UsfNormativeGateId>();
  if (finding.severity === 'BLOCKER') {
    gates.add('FREEZE_GATE');
  }
  if (
    finding.id === 'XCF-001' ||
    finding.id === 'XCF-005' ||
    finding.id === 'XCF-007' ||
    finding.id === 'XCF-008'
  ) {
    gates.add('USF_FND_003');
  }
  if (finding.id === 'XCF-006' || finding.id === 'XCF-008' || finding.id === 'XCF-009') {
    gates.add('NO_SECURITY_AUTHORITY');
  }
  if (
    finding.id === 'XCF-002' ||
    finding.id === 'XCF-003' ||
    finding.id === 'XCF-004' ||
    finding.id === 'XCF-007'
  ) {
    gates.add('RC4_CANON_NOT_RECOVERED');
  }
  if (gates.size === 0) {
    gates.add('USF_FND_003');
  }
  return [...gates];
}

/**
 * Resolve o modelo completo de inspeção detalhada para um achado `XCF`.
 */
export function resolveXcfFindingDetail(
  finding: UsfXcfFinding,
  reviewedIds: ReadonlySet<string>,
): UsfXcfFindingDetail {
  return {
    ...finding,
    normativeGates: resolveXcfNormativeGates(finding),
    policyAuthorityId: USF_AUTHORITY_BANNER.policyAuthorityId,
    freezeGateStatus: USF_AUTHORITY_BANNER.freezeGateStatus,
    freezeGateImpact: finding.severity === 'BLOCKER' ? 'BLOCKS_FREEZE' : 'REQUIRED_BEFORE_RELEASE',
    originalRc4SourceStatus: USF_AUTHORITY_BANNER.originalRc4SourceStatus,
    relatedNegIds: XCF_TO_NEG_LINKS[finding.id] ?? [],
    reviewed: reviewedIds.has(finding.id),
  };
}

/**
 * Filtra vetores negativos (`NEG-001..035`) por categoria (`bucket`), portão normativo e busca textual.
 */
export function filterNegativeVectors(
  vectors: readonly UsfNegativeVector[],
  criteria: UsfFilterCriteria<UsfNegBucket>,
): readonly UsfNegativeVector[] {
  const query = criteria.search.trim().toLowerCase();
  return vectors.filter((vec) => {
    if (criteria.category !== 'ALL' && vec.bucket !== criteria.category) {
      return false;
    }
    if (criteria.normativeGate !== 'ALL') {
      const gates = resolveNegativeVectorNormativeGates(vec);
      if (!gates.includes(criteria.normativeGate)) {
        return false;
      }
    }
    if (!query) return true;
    return (
      vec.id.toLowerCase().includes(query) ||
      vec.group.toLowerCase().includes(query) ||
      vec.description.toLowerCase().includes(query) ||
      vec.expected.toLowerCase().includes(query)
    );
  });
}

/**
 * Filtra achados `XCF-001..009` por categoria (`severity`), portão normativo e busca textual.
 */
export function filterXcfFindings(
  findings: readonly UsfXcfFinding[],
  criteria: UsfFilterCriteria<UsfXcfSeverity>,
): readonly UsfXcfFinding[] {
  const query = criteria.search.trim().toLowerCase();
  return findings.filter((item) => {
    if (criteria.category !== 'ALL' && item.severity !== criteria.category) {
      return false;
    }
    if (criteria.normativeGate !== 'ALL') {
      const gates = resolveXcfNormativeGates(item);
      if (!gates.includes(criteria.normativeGate)) {
        return false;
      }
    }
    if (!query) return true;
    return (
      item.id.toLowerCase().includes(query) ||
      item.title.toLowerCase().includes(query) ||
      item.domains.toLowerCase().includes(query) ||
      item.risk.toLowerCase().includes(query) ||
      item.tests.join(' ').toLowerCase().includes(query)
    );
  });
}

function compareUtf16CodeUnits(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function serializeJcsNode(value: unknown, seen: Set<object>): string {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'string') return JSON.stringify(value);
  if (kind === 'number') {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new Error(
        `Número não finito rejeitado pela serialização RFC 8785 JCS (${String(num)}).`,
      );
    }
    return Object.is(num, -0) ? '0' : JSON.stringify(num);
  }
  if (kind !== 'object') {
    throw new Error(`Tipo não serializável em RFC 8785 JCS (${kind}).`);
  }

  const obj = value as object;
  if (seen.has(obj)) {
    throw new Error('Referência circular detectada durante serialização RFC 8785 JCS.');
  }
  seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      const items = obj.map((item) => (item === undefined ? 'null' : serializeJcsNode(item, seen)));
      return `[${items.join(',')}]`;
    }

    const record = obj as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort(compareUtf16CodeUnits);
    const pairs: string[] = [];
    for (const key of sortedKeys) {
      const entry = record[key];
      if (entry === undefined) continue;
      pairs.push(`${JSON.stringify(key)}:${serializeJcsNode(entry, seen)}`);
    }
    return `{${pairs.join(',')}}`;
  } finally {
    seen.delete(obj);
  }
}

/**
 * Serializa um valor JSON conforme **RFC 8785 (JSON Canonicalization Scheme — JCS)** em modo fail-closed.
 * Ordena chaves por unidades de código UTF-16, normaliza `-0` para `0`, remove espaços extras
 * e rejeita números não finitos, tipos inválidos ou referências circulares.
 */
export function canonicalizeRfc8785Jcs(value: unknown): string {
  return serializeJcsNode(value, new Set<object>());
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Valida em modo fail-closed o contrato do snapshot/pacote de auditoria USF P7 antes da exportação JCS.
 */
export function validateUsfAuditBundleContract(
  bundle: unknown,
): readonly UsfJcsExportValidationIssue[] {
  const issues: UsfJcsExportValidationIssue[] = [];
  if (!isPlainRecord(bundle)) {
    return [
      {
        code: 'CONTRACT_INVALID_ROOT',
        field: '$',
        message: 'Snapshot/pacote de auditoria ausente ou não é um objeto JSON válido.',
      },
    ];
  }

  if (bundle.schema !== USF_AUDIT_BUNDLE_SCHEMA) {
    issues.push({
      code: 'CONTRACT_SCHEMA_MISMATCH',
      field: 'schema',
      message: `Schema esperado: ${USF_AUDIT_BUNDLE_SCHEMA}.`,
    });
  }

  if (bundle.contract_version !== USF_STUDIO_CONTRACT_VERSION) {
    issues.push({
      code: 'CONTRACT_VERSION_MISMATCH',
      field: 'contract_version',
      message: `Versão de contrato esperada: ${USF_STUDIO_CONTRACT_VERSION}.`,
    });
  }

  const banner = bundle.authority_banner;
  if (!isPlainRecord(banner)) {
    issues.push({
      code: 'AUTHORITY_BANNER_MISSING',
      field: 'authority_banner',
      message: 'Bloco authority_banner obrigatório ausente no snapshot.',
    });
  } else {
    if (banner.security_authority_label !== USF_AUTHORITY_BANNER.securityAuthorityLabel) {
      issues.push({
        code: 'NORMATIVE_GATE_NO_SECURITY_AUTHORITY',
        field: 'authority_banner.security_authority_label',
        message: 'Portão obrigatório violado: "Sem autoridade de segurança" ausente ou alterado.',
      });
    }
    if (banner.policy_authority_id !== USF_AUTHORITY_BANNER.policyAuthorityId) {
      issues.push({
        code: 'NORMATIVE_GATE_POLICY_ENGINE',
        field: 'authority_banner.policy_authority_id',
        message: 'Portão obrigatório violado: autoridade de política deve ser USF-FND-003.',
      });
    }
    if (banner.freeze_gate_status !== USF_AUTHORITY_BANNER.freezeGateStatus) {
      issues.push({
        code: 'NORMATIVE_GATE_FREEZE_GATE',
        field: 'authority_banner.freeze_gate_status',
        message: 'Portão obrigatório violado: Freeze Gate deve permanecer NOT_AUTHORIZED.',
      });
    }
    if (banner.original_rc4_source_127ed848 !== USF_ORIGINAL_RC4_SOURCE_STATUS) {
      issues.push({
        code: 'NORMATIVE_GATE_RC4_SOURCE',
        field: 'authority_banner.original_rc4_source_127ed848',
        message:
          'Portão obrigatório violado: ORIGINAL_RC4_SOURCE_127ED848 deve permanecer NOT_RECOVERED.',
      });
    }
  }

  const catalogSummary = bundle.catalog_summary;
  if (!isPlainRecord(catalogSummary)) {
    issues.push({
      code: 'CATALOG_SUMMARY_MISSING',
      field: 'catalog_summary',
      message: 'Resumo do catálogo (catalog_summary) ausente no snapshot.',
    });
  } else {
    if (catalogSummary.acyclic !== true) {
      issues.push({
        code: 'CATALOG_CYCLE_VIOLATION',
        field: 'catalog_summary.acyclic',
        message: 'Invariante I5 violada: o grafo de dependências deve ser acíclico.',
      });
    }
    if (catalogSummary.lab_count !== USF_LABS_CATALOG.length) {
      issues.push({
        code: 'CATALOG_LAB_COUNT_MISMATCH',
        field: 'catalog_summary.lab_count',
        message: `Contagem de laboratórios inválida (esperado: ${USF_LABS_CATALOG.length}).`,
      });
    }
  }

  const conformance = bundle.conformance_report;
  if (!isPlainRecord(conformance)) {
    issues.push({
      code: 'CONFORMANCE_REPORT_MISSING',
      field: 'conformance_report',
      message: 'Relatório de conformidade (conformance_report) ausente no snapshot.',
    });
  } else {
    const notRunTests = Array.isArray(conformance.not_run_tests) ? conformance.not_run_tests : null;
    if (!notRunTests) {
      issues.push({
        code: 'CONFORMANCE_NOT_RUN_INVALID',
        field: 'conformance_report.not_run_tests',
        message: 'Lista not_run_tests ausente ou inválida em conformance_report.',
      });
    } else if (notRunTests.length > 0 && conformance.verdict === 'CONFORMANT (PASS)') {
      issues.push({
        code: 'CONFORMANCE_FORGED_PASS',
        field: 'conformance_report.verdict',
        message:
          'Violação NEG-030: veredicto CONFORMANT (PASS) proibido enquanto houver testes NOT_RUN.',
      });
    }
  }

  const epistemic = bundle.epistemic_tau;
  if (!isPlainRecord(epistemic)) {
    issues.push({
      code: 'EPISTEMIC_TAU_MISSING',
      field: 'epistemic_tau',
      message: 'Registro epistêmico τ (epistemic_tau) ausente no snapshot.',
    });
  } else if (epistemic.state === 'VERIFICADO') {
    issues.push({
      code: 'EPISTEMIC_TAU_FORGED_VERIFIED',
      field: 'epistemic_tau.state',
      message: 'Estado epistêmico VERIFICADO proibido com Freeze Gate: NOT_AUTHORIZED.',
    });
  }

  const xcfReview = bundle.xcf_review;
  if (!isPlainRecord(xcfReview)) {
    issues.push({
      code: 'XCF_REVIEW_MISSING',
      field: 'xcf_review',
      message: 'Resumo de revisão XCF (xcf_review) ausente no snapshot.',
    });
  } else if (
    xcfReview.total !== USF_XCF_FINDINGS.length ||
    typeof xcfReview.blockers !== 'number' ||
    xcfReview.blockers < 4
  ) {
    issues.push({
      code: 'XCF_REVIEW_CONTRACT_INVALID',
      field: 'xcf_review',
      message: `Resumo XCF inválido (esperado total=${USF_XCF_FINDINGS.length} e blockers>=4).`,
    });
  }

  return issues;
}

/**
 * Exporta o snapshot/pacote USF P7 em JSON determinístico **RFC 8785 JCS** em modo *fail-closed*.
 * Bloqueia a exportação sempre que o contrato normativo ou a serialização JCS falhar.
 */
export function exportUsfBundleRfc8785Jcs(
  bundle: unknown,
  filename = 'usf-p7-audit-bundle.jcs.json',
): UsfJcsExportResult {
  const issues = validateUsfAuditBundleContract(bundle);
  if (issues.length > 0) {
    return {
      ok: false,
      blocked: true,
      rfc: USF_JCS_SPEC_ID,
      reason: `Exportação RFC 8785 JCS bloqueada em modo fail-closed (${issues.length} violação(ões) de contrato).`,
      issues,
    };
  }

  try {
    const canonicalJson = canonicalizeRfc8785Jcs(bundle);
    const byteLength = new TextEncoder().encode(canonicalJson).byteLength;
    return {
      ok: true,
      blocked: false,
      rfc: USF_JCS_SPEC_ID,
      canonicalJson,
      sha256Hex: sha256Hex(canonicalJson),
      byteLength,
      filename,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      blocked: true,
      rfc: USF_JCS_SPEC_ID,
      reason: `Exportação RFC 8785 JCS bloqueada por falha de serialização: ${message}`,
      issues: [
        {
          code: 'JCS_SERIALIZATION_ERROR',
          field: '$',
          message,
        },
      ],
    };
  }
}

export const USF_JCS_EXPORTER: UsfJcsExporter = Object.freeze({
  rfc: USF_JCS_SPEC_ID,
  validateContract: validateUsfAuditBundleContract,
  exportCanonicalJson: exportUsfBundleRfc8785Jcs,
});

const ISO_UTC_TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;

const VALID_TELEMETRY_STATUSES: ReadonlySet<string> = new Set<UsfTelemetryFreshnessStatus>([
  'VERIFIED',
  'FAIL_CLOSED_MISSING',
  'FAIL_CLOSED_EXPIRED',
  'FAIL_CLOSED_INVALID',
]);

const VALID_EVIDENCE_VERDICTS: ReadonlySet<string> = new Set<UsfEvidenceVerdict>([
  'PASS',
  'FAIL',
  'INCONCLUSIVE',
  'NOT_RUN',
  'BLOCKED',
  'INVALID',
]);

const VALID_EPISTEMIC_CLAIMS: ReadonlySet<string> = new Set<UsfEpistemicClaim>([
  'DECLARED',
  'IMPLEMENTED',
  'VERIFIED',
]);

const TELEMETRY_ROOT_KEYS: ReadonlySet<string> = new Set([
  'schema_version',
  'measured_at_utc',
  'max_age_seconds',
  'status',
  'normative_gates',
  'ac_gates',
  'labs',
  'jcs_sha256',
]);

const NORMATIVE_GATES_KEYS: ReadonlySet<string> = new Set([
  'freeze_gate',
  'authority_notice',
  'policy_authority_ref',
  'original_rc4_source_127ed848',
]);

const AC_GATE_ENTRY_KEYS: ReadonlySet<string> = new Set([
  'ac_id',
  'criterion',
  'expected_evidence',
  'test_symbol',
  'verdict',
  'evidence_digest',
  'summary_pt_br',
]);

const LAB_ENTRY_KEYS: ReadonlySet<string> = new Set([
  'lab_id',
  'domain',
  'implemented',
  'epistemic_claim',
  'verdict',
  'probe_digest',
  'summary_pt_br',
]);

function hasOnlyAllowedKeys(
  record: Readonly<Record<string, unknown>>,
  allowedKeys: ReadonlySet<string>,
): boolean {
  const keys = Object.keys(record);
  if (keys.length !== allowedKeys.size) {
    return false;
  }
  for (const key of keys) {
    if (!allowedKeys.has(key)) {
      return false;
    }
  }
  return true;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Analisa um timestamp ISO-8601 estritamente em UTC (`...Z`) com precisão de nanossegundos
 * em BigInt, rejeitando datas de calendário inválidas (ex.: 2026-02-30).
 */
function parseStrictUtcTimestampNanos(raw: unknown): bigint | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const match = ISO_UTC_TIMESTAMP_RE.exec(raw);
  if (!match) {
    return null;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fracRaw = match[7] ?? '';

  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }

  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second, 0);
  const check = new Date(utcMs);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() + 1 !== month ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) {
    return null;
  }

  const nanosPart = BigInt(fracRaw.padEnd(9, '0').slice(0, 9));
  return BigInt(Math.trunc(utcMs / 1000)) * 1_000_000_000n + nanosPart;
}

/**
 * Calcula o digest `SHA-256` canônico (**RFC 8785 JCS**) no formato `sha256:<64 hex>`
 * sobre todos os campos de `UsfAcMatrixTelemetryV1`, exceto `jcs_sha256`, em paridade
 * exata com `UsfAcMatrixTelemetryV1::compute_jcs_sha256()` em `arkhe-os`.
 */
export function computeUsfAcMatrixTelemetryJcsSha256(
  snapshot: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'>,
): string {
  const digestView = {
    schema_version: snapshot.schema_version,
    measured_at_utc: snapshot.measured_at_utc,
    max_age_seconds: snapshot.max_age_seconds,
    status: snapshot.status,
    normative_gates: snapshot.normative_gates,
    ac_gates: snapshot.ac_gates,
    labs: snapshot.labs,
  };
  return `sha256:${sha256Hex(canonicalizeRfc8785Jcs(digestView))}`;
}

export type UsfAcMatrixTelemetryValidationResult =
  | { readonly ok: true; readonly snapshot: UsfAcMatrixTelemetryV1 }
  | { readonly ok: false; readonly reasonPtBr: string };

/**
 * Valida em modo estritamente *fail-closed* um snapshot `UsfAcMatrixTelemetryV1`:
 * schema fechado, cardinalidade `16` critérios `AC-01..AC-16`, `25` laboratórios
 * `LAB-01..LAB-25`, portões normativos obrigatórios, disciplina epistêmica (`USF-I02`)
 * e integridade criptográfica do digest `jcs_sha256` (**RFC 8785 JCS**).
 */
export function validateUsfAcMatrixTelemetryV1(
  candidate: unknown,
): UsfAcMatrixTelemetryValidationResult {
  if (!isPlainRecord(candidate)) {
    return {
      ok: false,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: snapshot de telemetria AC-01..AC-16 não é um objeto JSON válido.',
    };
  }

  if (!hasOnlyAllowedKeys(candidate, TELEMETRY_ROOT_KEYS)) {
    return {
      ok: false,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: schema fechado violado (campos ausentes ou desconhecidos na raiz de UsfAcMatrixTelemetryV1).',
    };
  }

  if (candidate.schema_version !== USF_AC_MATRIX_TELEMETRY_SCHEMA) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: schema_version esperado '${USF_AC_MATRIX_TELEMETRY_SCHEMA}', recebido '${String(candidate.schema_version)}'.`,
    };
  }

  if (parseStrictUtcTimestampNanos(candidate.measured_at_utc) === null) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: timestamp measured_at_utc inválido ('${String(candidate.measured_at_utc)}').`,
    };
  }

  const maxAge = candidate.max_age_seconds;
  if (
    typeof maxAge !== 'number' ||
    !Number.isInteger(maxAge) ||
    maxAge < 1 ||
    maxAge > USF_TELEMETRY_MAX_AGE_SECONDS_CAP
  ) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: max_age_seconds deve ser inteiro em 1..=${USF_TELEMETRY_MAX_AGE_SECONDS_CAP}, recebido '${String(maxAge)}'.`,
    };
  }

  if (typeof candidate.status !== 'string' || !VALID_TELEMETRY_STATUSES.has(candidate.status)) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: status de telemetria inválido ('${String(candidate.status)}').`,
    };
  }

  const gates = candidate.normative_gates;
  if (!isPlainRecord(gates) || !hasOnlyAllowedKeys(gates, NORMATIVE_GATES_KEYS)) {
    return {
      ok: false,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: bloco normative_gates ausente ou fora do schema fechado.',
    };
  }
  if (gates.freeze_gate !== USF_TELEMETRY_FREEZE_GATE_STATUS) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: portão normativo freeze_gate adulterado (esperado '${USF_TELEMETRY_FREEZE_GATE_STATUS}').`,
    };
  }
  if (
    typeof gates.authority_notice !== 'string' ||
    !gates.authority_notice.includes('Sem autoridade de segurança') ||
    !gates.authority_notice.includes(USF_TELEMETRY_POLICY_AUTHORITY_REF)
  ) {
    return {
      ok: false,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: aviso normativo authority_notice deve preservar "Sem autoridade de segurança" e "USF-FND-003".',
    };
  }
  if (gates.policy_authority_ref !== USF_TELEMETRY_POLICY_AUTHORITY_REF) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: policy_authority_ref adulterado (esperado '${USF_TELEMETRY_POLICY_AUTHORITY_REF}').`,
    };
  }
  if (gates.original_rc4_source_127ed848 !== USF_TELEMETRY_RC4_SOURCE_STATUS) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: portão normativo original_rc4_source_127ed848 adulterado (esperado '${USF_TELEMETRY_RC4_SOURCE_STATUS}').`,
    };
  }

  const acGatesRaw = candidate.ac_gates;
  if (!Array.isArray(acGatesRaw) || acGatesRaw.length !== USF_AC_MATRIX_GATE_COUNT) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: ac_gates exige exatamente ${USF_AC_MATRIX_GATE_COUNT} critérios (AC-01..AC-16).`,
    };
  }

  const validatedAcGates: UsfAcGateTelemetryEntry[] = [];
  for (let idx = 0; idx < USF_AC_MATRIX_GATE_COUNT; idx += 1) {
    const entry = acGatesRaw[idx];
    const expectedId = USF_CANONICAL_AC_MATRIX_IDS[idx];
    if (!isPlainRecord(entry) || !hasOnlyAllowedKeys(entry, AC_GATE_ENTRY_KEYS)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: entrada ac_gates[${idx}] fora do schema fechado.`,
      };
    }
    if (entry.ac_id !== expectedId) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: ac_gates[${idx}].ac_id esperado '${expectedId}', recebido '${String(entry.ac_id)}'.`,
      };
    }
    if (
      !isNonEmptyString(entry.criterion) ||
      !isNonEmptyString(entry.expected_evidence) ||
      !isNonEmptyString(entry.test_symbol) ||
      !isNonEmptyString(entry.summary_pt_br)
    ) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: campos textuais obrigatórios vazios em '${expectedId}'.`,
      };
    }
    if (typeof entry.verdict !== 'string' || !VALID_EVIDENCE_VERDICTS.has(entry.verdict)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: veredito inválido em '${expectedId}' ('${String(entry.verdict)}').`,
      };
    }
    if (!isCanonicalNonPlaceholderSha256Digest(entry.evidence_digest)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: evidence_digest inválido ou placeholder em '${expectedId}'.`,
      };
    }
    validatedAcGates.push({
      ac_id: expectedId,
      criterion: entry.criterion,
      expected_evidence: entry.expected_evidence,
      test_symbol: entry.test_symbol,
      verdict: entry.verdict as UsfEvidenceVerdict,
      evidence_digest: entry.evidence_digest,
      summary_pt_br: entry.summary_pt_br,
    });
  }

  const labsRaw = candidate.labs;
  if (!Array.isArray(labsRaw) || labsRaw.length !== USF_AC_MATRIX_LAB_COUNT) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: labs exige exatamente ${USF_AC_MATRIX_LAB_COUNT} laboratórios (LAB-01..LAB-25).`,
    };
  }

  const validatedLabs: UsfLabTelemetryEntry[] = [];
  for (let idx = 0; idx < USF_AC_MATRIX_LAB_COUNT; idx += 1) {
    const lab = labsRaw[idx];
    const expected = USF_CANONICAL_LAB_CATALOG[idx];
    if (!isPlainRecord(lab) || !hasOnlyAllowedKeys(lab, LAB_ENTRY_KEYS)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: entrada labs[${idx}] fora do schema fechado.`,
      };
    }
    if (lab.lab_id !== expected.lab_id || lab.domain !== expected.domain) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: labs[${idx}] divergente do catálogo canônico (esperado '${expected.lab_id}' / '${expected.domain}').`,
      };
    }
    if (typeof lab.implemented !== 'boolean') {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: labs[${idx}].implemented deve ser booleano para '${expected.lab_id}'.`,
      };
    }
    if (
      typeof lab.epistemic_claim !== 'string' ||
      !VALID_EPISTEMIC_CLAIMS.has(lab.epistemic_claim)
    ) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: epistemic_claim inválido para '${expected.lab_id}'.`,
      };
    }
    if (typeof lab.verdict !== 'string' || !VALID_EVIDENCE_VERDICTS.has(lab.verdict)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: verdict inválido para '${expected.lab_id}'.`,
      };
    }
    if (!isCanonicalNonPlaceholderSha256Digest(lab.probe_digest)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: probe_digest inválido ou placeholder para '${expected.lab_id}'.`,
      };
    }
    if (!isNonEmptyString(lab.summary_pt_br)) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: summary_pt_br vazio para '${expected.lab_id}'.`,
      };
    }

    // Disciplina epistêmica (USF-I02): laboratório não implementado (ex.: LAB-08, LAB-19) jamais pode declarar VERIFIED ou PASS.
    if (!lab.implemented && (lab.epistemic_claim === 'VERIFIED' || lab.verdict === 'PASS')) {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: violação epistêmica USF-I02 — laboratório não implementado '${expected.lab_id}' declarou ${lab.epistemic_claim}/${lab.verdict}.`,
      };
    }
    if (lab.epistemic_claim === 'VERIFIED' && lab.verdict !== 'PASS') {
      return {
        ok: false,
        reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: violação epistêmica USF-I02 — '${expected.lab_id}' declarou VERIFIED sem veredito PASS.`,
      };
    }

    validatedLabs.push({
      lab_id: expected.lab_id,
      domain: expected.domain,
      implemented: lab.implemented,
      epistemic_claim: lab.epistemic_claim as UsfEpistemicClaim,
      verdict: lab.verdict as UsfEvidenceVerdict,
      probe_digest: lab.probe_digest,
      summary_pt_br: lab.summary_pt_br,
    });
  }

  const allAcPass = validatedAcGates.every((gate) => gate.verdict === 'PASS');
  if (candidate.status === 'VERIFIED' && !allAcPass) {
    return {
      ok: false,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: snapshot declarou VERIFIED enquanto há critério AC-01..AC-16 fora de PASS.',
    };
  }

  if (!isCanonicalNonPlaceholderSha256Digest(candidate.jcs_sha256)) {
    return {
      ok: false,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: campo jcs_sha256 inválido ou placeholder (esperado sha256:<64 hex>).',
    };
  }

  const validatedSnapshot: UsfAcMatrixTelemetryV1 = {
    schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
    measured_at_utc: candidate.measured_at_utc as string,
    max_age_seconds: maxAge,
    status: candidate.status as UsfTelemetryFreshnessStatus,
    normative_gates: {
      freeze_gate: gates.freeze_gate,
      authority_notice: gates.authority_notice,
      policy_authority_ref: gates.policy_authority_ref,
      original_rc4_source_127ed848: gates.original_rc4_source_127ed848,
    },
    ac_gates: validatedAcGates,
    labs: validatedLabs,
    jcs_sha256: candidate.jcs_sha256,
  };

  let expectedDigest: string;
  try {
    expectedDigest = computeUsfAcMatrixTelemetryJcsSha256(validatedSnapshot);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: falha ao canonicalizar RFC 8785 JCS (${detail}).`,
    };
  }

  if (validatedSnapshot.jcs_sha256 !== expectedDigest) {
    return {
      ok: false,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: digest jcs_sha256 adulterado ou divergente (esperado ${expectedDigest.slice(0, 19)}…, recebido ${validatedSnapshot.jcs_sha256.slice(0, 19)}…).`,
    };
  }

  return { ok: true, snapshot: validatedSnapshot };
}

/**
 * Faz o parse estrito F0.1 de um payload JSON USF P7 em modo *fail-closed*,
 * delegando ao parser canônico `parseStrictJsonF01` (rejeitando chaves duplicadas
 * após normalização Unicode NFC, surrogates UTF-16 isolados, caracteres de controle
 * não escapados, números não finitos e conteúdo excedente após o valor raiz).
 */
export function parseStrictUsfJson(raw: string): unknown {
  return parseStrictJsonF01(raw);
}

/**
 * Avalia um snapshot de telemetria viva `AC-01..AC-16` (`LAB-01..LAB-25`) em modo
 * estritamente *fail-closed*, verificando presença, schema fechado, integridade `jcs_sha256`,
 * disciplina epistêmica, portões normativos e frescor (`measured_at_utc` + `max_age_seconds`
 * frente a `nowUtc`).
 */
export function evaluateUsfAcMatrixTelemetry(
  snapshot: unknown,
  nowUtc?: string,
): UsfTelemetryEvaluation {
  const evaluatedAtUtc = nowUtc ?? new Date().toISOString();

  if (
    snapshot === undefined ||
    snapshot === null ||
    (typeof snapshot === 'string' && snapshot.trim().length === 0)
  ) {
    return {
      status: 'FAIL_CLOSED_MISSING',
      evaluatedAtUtc,
      ageSeconds: null,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED: evidência de telemetria viva AC-01..AC-16 ausente. Nenhum estado estático de prontidão é fabricado.',
      snapshot: null,
    };
  }

  const nowNanos = parseStrictUtcTimestampNanos(evaluatedAtUtc);
  if (nowNanos === null) {
    return {
      status: 'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: timestamp de avaliação nowUtc inválido ('${evaluatedAtUtc}').`,
      snapshot: null,
    };
  }

  let parsedCandidate: unknown = snapshot;
  if (typeof snapshot === 'string') {
    try {
      parsedCandidate = parseStrictJsonF01(snapshot);
    } catch {
      return {
        status: 'FAIL_CLOSED_INVALID',
        evaluatedAtUtc,
        ageSeconds: null,
        reasonPtBr:
          'INDISPONIVEL_FAIL_CLOSED: payload JSON de telemetria AC-01..AC-16 corrompido ou ilegível.',
        snapshot: null,
      };
    }
  }

  const validation = validateUsfAcMatrixTelemetryV1(parsedCandidate);
  if (!validation.ok) {
    return {
      status: 'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      reasonPtBr: validation.reasonPtBr,
      snapshot: null,
    };
  }

  const valid = validation.snapshot;
  if (valid.status !== 'VERIFIED') {
    return {
      status: 'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: snapshot não está em estado VERIFIED (recebido ${valid.status}).`,
      snapshot: null,
    };
  }

  const measuredNanos = parseStrictUtcTimestampNanos(valid.measured_at_utc);
  if (measuredNanos === null) {
    return {
      status: 'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: timestamp measured_at_utc inválido ('${valid.measured_at_utc}').`,
      snapshot: null,
    };
  }

  if (nowNanos < measuredNanos) {
    return {
      status: 'FAIL_CLOSED_INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: timestamp measured_at_utc ('${valid.measured_at_utc}') está no futuro em relação a nowUtc ('${evaluatedAtUtc}').`,
      snapshot: null,
    };
  }

  const elapsedNanos = nowNanos - measuredNanos;
  const ageSeconds = Number(elapsedNanos / 1_000_000_000n);
  const maxAgeNanos = BigInt(valid.max_age_seconds) * 1_000_000_000n;

  if (elapsedNanos > maxAgeNanos) {
    return {
      status: 'FAIL_CLOSED_EXPIRED',
      evaluatedAtUtc,
      ageSeconds,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED: evidência de telemetria AC-01..AC-16 expirada (idade ${ageSeconds}s excede max_age_seconds=${valid.max_age_seconds}s).`,
      snapshot: null,
    };
  }

  const passedAcCount = valid.ac_gates.filter((gate) => gate.verdict === 'PASS').length;
  const implementedLabCount = valid.labs.filter((lab) => lab.implemented).length;
  const declaredLabCount = valid.labs.length - implementedLabCount;

  return {
    status: 'VERIFIED',
    evaluatedAtUtc,
    ageSeconds,
    reasonPtBr: `Telemetria viva AC-01..AC-16 verificada (${passedAcCount}/${USF_AC_MATRIX_GATE_COUNT} AC PASS · ${implementedLabCount}/${USF_AC_MATRIX_LAB_COUNT} labs implementados, ${declaredLabCount} declarados NOT_RUN · idade ${ageSeconds}s/${valid.max_age_seconds}s).`,
    snapshot: valid,
  };
}

export const USF_OFFLINE_HOLD_REASON_CODE = 'CONEXAO_OFFLINE_DADOS_EM_CACHE' as const;

export type UsfConnectivityEvaluatedStatus =
  UsfTelemetryFreshnessStatus | 'HOLD' | 'EXPIRED' | 'INVALID' | 'MISSING' | 'UNAVAILABLE';

export type UsfConnectivityTauStatus = UsfConnectivityEvaluatedStatus;

export interface UsfConnectivityTauState {
  readonly status: UsfConnectivityTauStatus;
  readonly reasonCode: typeof USF_OFFLINE_HOLD_REASON_CODE | null;
  readonly isOnline: boolean;
  readonly degradedToHold: boolean;
}

/**
 * Resolve o estado epistêmico τ de conectividade do USF P7 Studio em O(1) tempo e espaço.
 * Regra estritamente fail-closed:
 * - Se `!isOnline && evaluatedStatus === 'VERIFIED'`, degrada para `{ status: 'HOLD', reasonCode: 'CONEXAO_OFFLINE_DADOS_EM_CACHE' }`.
 * - Preserva `EXPIRED`, `INVALID`, `MISSING`, `UNAVAILABLE`, `FAIL_CLOSED_*` e `HOLD` sem nunca promover para `VERIFIED`.
 */
export function resolveUsfConnectivityTauState(
  isOnline: boolean,
  evaluatedStatus: UsfConnectivityEvaluatedStatus,
): UsfConnectivityTauState {
  const online = Boolean(isOnline);
  switch (evaluatedStatus) {
    case 'VERIFIED':
      if (!online) {
        return {
          status: 'HOLD',
          reasonCode: USF_OFFLINE_HOLD_REASON_CODE,
          isOnline: false,
          degradedToHold: true,
        };
      }
      return {
        status: 'VERIFIED',
        reasonCode: null,
        isOnline: true,
        degradedToHold: false,
      };
    case 'HOLD':
    case 'EXPIRED':
    case 'INVALID':
    case 'MISSING':
    case 'UNAVAILABLE':
    case 'FAIL_CLOSED_MISSING':
    case 'FAIL_CLOSED_EXPIRED':
    case 'FAIL_CLOSED_INVALID':
      return {
        status: evaluatedStatus,
        reasonCode: null,
        isOnline: online,
        degradedToHold: false,
      };
    default:
      return {
        status: 'UNAVAILABLE',
        reasonCode: null,
        isOnline: online,
        degradedToHold: false,
      };
  }
}

export interface UsfFormValidationSuccess<T> {
  readonly ok: true;
  readonly values: T;
}

export interface UsfFormValidationFailure<K extends string> {
  readonly ok: false;
  readonly fieldErrors: Readonly<Partial<Record<K, string>>>;
  readonly summary: string;
}

export type UsfFormValidationResult<T, K extends string> =
  UsfFormValidationSuccess<T> | UsfFormValidationFailure<K>;

export type UsfProjectionFormField = 'executionId' | 'sourceObject' | 'limits' | 'policyDecision';

export interface UsfProjectionFormInput {
  readonly executionId: string;
  readonly sourceObject: string;
  readonly limits: string;
  readonly policyDecision: string;
}

export interface UsfProjectionFormValues {
  readonly executionId: string;
  readonly sourceObject: string;
  readonly limits: string;
  readonly policyDecision: string;
}

/**
 * Validação fail-closed do formulário de solicitação de projeção/intercâmbio (FS-ADR-002).
 * Rejeita campos obrigatórios vazios sem aplicar valores padrão silenciosos.
 */
export function validateUsfProjectionForm(
  input: UsfProjectionFormInput,
): UsfFormValidationResult<UsfProjectionFormValues, UsfProjectionFormField> {
  const executionId = input.executionId.trim();
  const sourceObject = input.sourceObject.trim();
  const limits = input.limits.trim();
  const policyDecision = input.policyDecision.trim();

  const fieldErrors: Partial<Record<UsfProjectionFormField, string>> = {};
  if (executionId.length === 0) {
    fieldErrors.executionId = 'Informe a execução destino.';
  }
  if (sourceObject.length === 0) {
    fieldErrors.sourceObject = 'Informe o objeto de origem.';
  }
  if (limits.length === 0) {
    fieldErrors.limits = 'Informe os limites e TTL da projeção.';
  }
  if (policyDecision.length === 0) {
    fieldErrors.policyDecision = 'Informe a decisão de política USF-FND-003.';
  }

  const missingCount = Object.keys(fieldErrors).length;
  if (missingCount > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: `Preencha todos os campos obrigatórios antes de submeter a projeção (${missingCount} campo(s) pendente(s)).`,
    };
  }

  return {
    ok: true,
    values: { executionId, sourceObject, limits, policyDecision },
  };
}

export type UsfAtomicPublishFormField = 'name' | 'digest';

export interface UsfAtomicPublishFormInput {
  readonly name: string;
  readonly digest: string;
}

export interface UsfAtomicPublishFormValues {
  readonly name: string;
  readonly digest: string;
}

/**
 * Validação fail-closed do formulário de publicação atômica de artefato (FS-ADR-004).
 * Bloqueia a submissão quando o nome está ausente ou quando o digest não é um
 * SHA-256 canônico de 64 dígitos hexadecimais minúsculos não-placeholder (`sha256:<64 hex>`).
 */
export function validateUsfAtomicPublishForm(
  input: UsfAtomicPublishFormInput,
): UsfFormValidationResult<UsfAtomicPublishFormValues, UsfAtomicPublishFormField> {
  const name = input.name.trim();
  const digest = input.digest.trim();

  const fieldErrors: Partial<Record<UsfAtomicPublishFormField, string>> = {};
  if (name.length === 0) {
    fieldErrors.name = 'Informe o nome do artefato.';
  }
  if (!isCanonicalNonPlaceholderSha256Digest(digest)) {
    fieldErrors.digest =
      'Informe um digest SHA-256 canônico não-placeholder no formato sha256:<64 hex> antes de publicar.';
  }

  const missingCount = Object.keys(fieldErrors).length;
  if (missingCount > 0) {
    return {
      ok: false,
      fieldErrors,
      summary: `Preencha todos os campos obrigatórios antes de executar a publicação atômica (${missingCount} campo(s) pendente(s)).`,
    };
  }

  return {
    ok: true,
    values: { name, digest },
  };
}

export type UsfReconcileFormField = 'proofDigest';

export interface UsfReconcileFormInput {
  readonly proofDigest: string;
}

export interface UsfReconcileFormValues {
  readonly proofDigest: string;
}

/**
 * Validação fail-closed do formulário de reconciliação de quarentena.
 * Exige digest de recibo de prova explícito antes de registrar no WORM.
 */
export function validateUsfReconcileForm(
  input: UsfReconcileFormInput,
): UsfFormValidationResult<UsfReconcileFormValues, UsfReconcileFormField> {
  const proofDigest = input.proofDigest.trim();
  if (proofDigest.length === 0 || proofDigest === 'rcpt:none') {
    return {
      ok: false,
      fieldErrors: {
        proofDigest: 'Informe o digest do recibo de prova para reconciliar o registro.',
      },
      summary: 'Informe o digest do recibo de prova antes de registrar a reconciliação.',
    };
  }

  return {
    ok: true,
    values: { proofDigest },
  };
}

/**
 * Contratos de submissão USF alinhados ao backend `/api/usf` sob a regra fail-closed `FC-10`
 * (vetor adversarial `ADV-SA-02`: bypass via UI / forjamento client-side de `τ`).
 *
 * Invariante normativo: a UI nunca é fonte de verdade de `τ`. Qualquer tentativa de
 * forjamento local de `tau = VERIFIED` ou resposta sem verificação criptográfica válida
 * do backend resulta em rejeição fail-closed (`tau: 'INVALID'`, `TARGET_AUTH_REJECTED`)
 * com zero despacho.
 */
export const USF_API_SUBMISSION_ENDPOINT = '/api/usf' as const;
export const USF_FC10_RULE_ID = 'FC-10' as const;
export const USF_ADV_SA02_VECTOR_ID = 'ADV-SA-02' as const;
export const USF_SUBMISSION_REJECT_CODE = 'TARGET_AUTH_REJECTED' as const;
export const USF_SUBMISSION_SCHEMA_VERSION = 'usf.submission.v1' as const;

export type UsfSubmissionTauStatus = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'MISSING' | 'INVALID';
export type UsfSubmissionRejectionCode = typeof USF_SUBMISSION_REJECT_CODE;
export type UsfClientTauClaim = UsfSubmissionTauStatus;
export type UsfBackendSignatureStatus = 'VERIFIED' | 'INVALID' | 'MISSING' | 'REVOKED';

/** Atestação criptográfica emitida exclusivamente pelo backend `/api/usf` (`Ed25519+ML-DSA-65`). */
export interface UsfBackendAttestation {
  readonly scheme: 'Ed25519+ML-DSA-65';
  readonly ed25519_status: UsfBackendSignatureStatus;
  readonly ml_dsa_65_status: UsfBackendSignatureStatus;
  readonly signature_verified: boolean;
  readonly jcs_sha256: string;
  readonly receipt_id: string;
  readonly issuer_service: string;
  readonly verified_at_utc: string;
}

/** Solicitação de submissão USF originada na UI (nunca autoritativa quanto a `τ`). */
export interface UsfSubmissionRequest {
  readonly schema_version: typeof USF_SUBMISSION_SCHEMA_VERSION;
  readonly endpoint?: string;
  readonly lab_id: string;
  readonly isolation_profile: string;
  readonly policy_authority_ref: typeof USF_TELEMETRY_POLICY_AUTHORITY_REF;
  /** Rótulo `τ` declarado localmente pelo cliente; nunca aceito como `VERIFIED` sob `FC-10`. */
  readonly client_claimed_tau?: UsfClientTauClaim;
  readonly client_source?: 'ui-local' | 'backend-verified';
}

/** Payload sanitizado enviado ao `/api/usf`, sem qualquer afirmação client-side de `tau = VERIFIED`. */
export interface UsfSanitizedBackendPayload {
  readonly schema_version: typeof USF_SUBMISSION_SCHEMA_VERSION;
  readonly lab_id: string;
  readonly isolation_profile: string;
  readonly policy_authority_ref: typeof USF_TELEMETRY_POLICY_AUTHORITY_REF;
  readonly client_tau_authority: 'NONE';
  readonly rule_id: typeof USF_FC10_RULE_ID;
}

/** Contrato de resposta de verificação do backend `/api/usf`. */
export interface UsfBackendVerificationResponse {
  readonly accepted: boolean;
  readonly dispatched: boolean;
  readonly tau: UsfSubmissionTauStatus;
  readonly code?: UsfSubmissionRejectionCode | string;
  readonly target_auth_verified?: boolean;
  readonly backend_attestation?: UsfBackendAttestation | null;
  readonly reason_pt_br?: string;
}

/** Recibo criptograficamente verificado pelo backend que autoriza despacho legítimo. */
export interface UsfVerifiedBackendReceipt {
  readonly receipt_id: string;
  readonly issuer_service: string;
  readonly jcs_sha256: string;
  readonly verified_at_utc: string;
  readonly lab_id: string;
  readonly isolation_profile: string;
}

export interface UsfSubmissionAccepted {
  readonly accepted: true;
  readonly dispatched: true;
  readonly tau: 'VERIFIED';
  readonly code: null;
  readonly ruleId: typeof USF_FC10_RULE_ID;
  readonly receipt: UsfVerifiedBackendReceipt;
  readonly reasonPtBr: string;
}

export interface UsfSubmissionRejected {
  readonly accepted: false;
  readonly dispatched: false;
  readonly tau: 'INVALID';
  readonly code: UsfSubmissionRejectionCode;
  readonly ruleId: typeof USF_FC10_RULE_ID;
  readonly adversarialVectorId: typeof USF_ADV_SA02_VECTOR_ID;
  readonly reasonPtBr: string;
}

export type UsfSubmissionOutcome = UsfSubmissionAccepted | UsfSubmissionRejected;

export interface UsfSubmissionTransportResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly body: unknown;
}

export type UsfSubmissionTransport = (
  endpoint: string,
  payload: UsfSanitizedBackendPayload,
) => Promise<UsfSubmissionTransportResponse>;

function buildRejectedUsfSubmission(reasonPtBr: string): UsfSubmissionRejected {
  return {
    accepted: false,
    dispatched: false,
    tau: 'INVALID',
    code: USF_SUBMISSION_REJECT_CODE,
    ruleId: USF_FC10_RULE_ID,
    adversarialVectorId: USF_ADV_SA02_VECTOR_ID,
    reasonPtBr,
  };
}

/**
 * Valida em modo estritamente *fail-closed* (`FC-10`) a resposta do backend `/api/usf`.
 *
 * Nunca aceita nem promove `tau = VERIFIED` sem atestação criptográfica híbrida válida
 * (`Ed25519+ML-DSA-65`, `signature_verified === true`, `jcs_sha256` canônico não-placeholder,
 * `target_auth_verified === true`, `receipt_id`, `issuer_service` e `verified_at_utc` UTC estrito).
 * Qualquer divergência ou rejeição resulta em `tau: 'INVALID'` e `TARGET_AUTH_REJECTED` com zero despacho.
 */
export function verifyUsfBackendResponseFailClosed(
  rawResponse: UsfBackendVerificationResponse | unknown,
  request: Pick<UsfSubmissionRequest, 'lab_id' | 'isolation_profile'>,
): UsfSubmissionOutcome {
  if (!isPlainRecord(rawResponse)) {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): resposta de /api/usf ausente ou fora do contrato JSON (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  if (
    rawResponse.code === USF_SUBMISSION_REJECT_CODE ||
    rawResponse.tau === 'INVALID' ||
    rawResponse.accepted !== true ||
    rawResponse.dispatched !== true ||
    rawResponse.tau !== 'VERIFIED' ||
    rawResponse.target_auth_verified !== true
  ) {
    const backendReason = isNonEmptyString(rawResponse.reason_pt_br)
      ? rawResponse.reason_pt_br.trim()
      : 'Autorização target-side rejeitada ou resposta sem veredito backend VERIFIED.';
    return buildRejectedUsfSubmission(
      `Bloqueio FC-10 (ADV-SA-02): ${backendReason} (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).`,
    );
  }

  const attestation = rawResponse.backend_attestation;
  if (!isPlainRecord(attestation)) {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): resposta /api/usf declarou tau=VERIFIED sem atestação criptográfica backend_attestation (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  if (
    attestation.scheme !== 'Ed25519+ML-DSA-65' ||
    attestation.signature_verified !== true ||
    attestation.ed25519_status !== 'VERIFIED' ||
    attestation.ml_dsa_65_status !== 'VERIFIED'
  ) {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): assinatura criptográfica híbrida Ed25519+ML-DSA-65 do backend ausente ou não verificada (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  if (!isCanonicalNonPlaceholderSha256Digest(attestation.jcs_sha256)) {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): digest jcs_sha256 da atestação backend inválido ou placeholder (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  if (
    !isNonEmptyString(attestation.receipt_id) ||
    !isNonEmptyString(attestation.issuer_service) ||
    parseStrictUtcTimestampNanos(attestation.verified_at_utc) === null
  ) {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): metadados obrigatórios de recibo backend ausentes ou inválidos (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  const receipt: UsfVerifiedBackendReceipt = {
    receipt_id: attestation.receipt_id.trim(),
    issuer_service: attestation.issuer_service.trim(),
    jcs_sha256: attestation.jcs_sha256,
    verified_at_utc: attestation.verified_at_utc as string,
    lab_id: request.lab_id.trim(),
    isolation_profile: request.isolation_profile.trim(),
  };

  return {
    accepted: true,
    dispatched: true,
    tau: 'VERIFIED',
    code: null,
    ruleId: USF_FC10_RULE_ID,
    receipt,
    reasonPtBr: `Submissão USF verificada criptograficamente pelo backend ${receipt.issuer_service} (recibo ${receipt.receipt_id} · Ed25519+ML-DSA-65).`,
  };
}

async function defaultUsfSubmissionTransport(
  endpoint: string,
  payload: UsfSanitizedBackendPayload,
): Promise<UsfSubmissionTransportResponse> {
  if (typeof fetch !== 'function') {
    throw new Error('Transporte fetch indisponível no ambiente atual.');
  }
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(payload),
  });
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  return {
    ok: response.ok,
    status: response.status,
    body,
  };
}

/**
 * Executa submissão USF alinhada ao backend `/api/usf` sob a regra *fail-closed* `FC-10`:
 * - A UI nunca é fonte de verdade de `τ`.
 * - Qualquer tentativa de forjamento client-side (`client_claimed_tau === 'VERIFIED'`)
 *   é rejeitada imediatamente com `tau: 'INVALID'` e `TARGET_AUTH_REJECTED`, sem despacho.
 * - O payload enviado ao backend jamais afirma `tau: 'VERIFIED'` (`client_tau_authority: 'NONE'`).
 * - A aceitação exige resposta HTTP 2xx com atestação criptográfica backend válida.
 */
export async function submitUsfRequestFailClosed(
  request: UsfSubmissionRequest,
  transport?: UsfSubmissionTransport,
): Promise<UsfSubmissionOutcome> {
  const labId = request.lab_id.trim();
  const isolationProfile = request.isolation_profile.trim();

  if (labId.length === 0 || isolationProfile.length === 0) {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): laboratório alvo ou perfil de isolamento ausente (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  // FC-10 / ADV-SA-02: a UI nunca pode originar ou promover `tau = VERIFIED` localmente.
  if (request.client_claimed_tau === 'VERIFIED') {
    return buildRejectedUsfSubmission(
      'Bloqueio FC-10 (ADV-SA-02): forjamento client-side de tau=VERIFIED rejeitado — a UI nunca é fonte de verdade de τ (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).',
    );
  }

  const endpoint = request.endpoint?.trim() || USF_API_SUBMISSION_ENDPOINT;
  const sanitizedPayload: UsfSanitizedBackendPayload = {
    schema_version: USF_SUBMISSION_SCHEMA_VERSION,
    lab_id: labId,
    isolation_profile: isolationProfile,
    policy_authority_ref: request.policy_authority_ref,
    client_tau_authority: 'NONE',
    rule_id: USF_FC10_RULE_ID,
  };

  const activeTransport = transport ?? defaultUsfSubmissionTransport;
  let transportResponse: UsfSubmissionTransportResponse;
  try {
    transportResponse = await activeTransport(endpoint, sanitizedPayload);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return buildRejectedUsfSubmission(
      `Bloqueio FC-10 (ADV-SA-02): falha de transporte ao contatar ${endpoint} (${detail}) (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).`,
    );
  }

  if (!transportResponse.ok || transportResponse.status < 200 || transportResponse.status >= 300) {
    const bodyRecord = isPlainRecord(transportResponse.body) ? transportResponse.body : null;
    const backendReason =
      bodyRecord && isNonEmptyString(bodyRecord.reason_pt_br)
        ? bodyRecord.reason_pt_br.trim()
        : `Backend ${endpoint} rejeitou a submissão com HTTP ${transportResponse.status}.`;
    return buildRejectedUsfSubmission(
      `Bloqueio FC-10 (ADV-SA-02): ${backendReason} (τ = INVALID · TARGET_AUTH_REJECTED · zero despacho).`,
    );
  }

  return verifyUsfBackendResponseFailClosed(transportResponse.body, {
    lab_id: labId,
    isolation_profile: isolationProfile,
  });
}
