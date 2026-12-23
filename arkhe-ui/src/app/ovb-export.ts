import type { Tau } from '../cockpit/rules';
import { PT_BR } from '../i18n/pt-BR';
import type { MessageCatalog } from '../i18n/types';
import { resolveOvbCheckLabel, resolveOvbDiagnostic } from './ovb-diagnostics';
import { resolveOvbPhaseLabel } from './ovb-phase-label';
import type {
  OvbCheckReport,
  OvbMetadata,
  OvbPhaseReport,
  OvbReceiptSummary,
  OvbVerdictKind,
  OvbVerificationReport,
} from './verify-protocol';

/**
 * Formato snake_case idêntico ao JSON emitido por `arkhe-cli verify-ovb --json`
 * (`safe-core-monorepo/crates/arkhe-verify-wasm/src/ovb.rs`).
 */
export interface CliOvbCheckReport {
  id: string;
  label: string;
  ok: boolean;
  detail: string | null;
  code?: string;
  params?: Record<string, string>;
}

export interface CliOvbPhaseReport {
  number: number;
  key: string;
  label: string;
  ok: boolean;
  passed_checks: number;
  total_checks: number;
  checks: CliOvbCheckReport[];
  error: string | null;
  code?: string;
  params?: Record<string, string>;
}

export interface CliOvbReceiptSummary {
  index: number;
  path: string;
  receipt_id: string;
  blake3_hex: string;
  expected_blake3_hex: string | null;
  ok: boolean;
  error: string | null;
  code?: string;
  params?: Record<string, string>;
}

export interface CliOvbMetadata {
  format_version: number | null;
  bundle_id: string | null;
  algorithm: string | null;
  mmr_root: string | null;
  computed_mmr_root: string | null;
  wasm_digest: string | null;
  policy_digest: string | null;
  signer_public_key?: string | null;
  signer_key_fingerprint?: string | null;
  receipt_count: number;
  archive_bytes: number;
}

export interface CliOvbVerificationReport {
  ok: boolean;
  verdict_kind: OvbVerdictKind;
  passed_phases: number;
  total_phases: number;
  passed_checks: number;
  total_checks: number;
  phases: CliOvbPhaseReport[];
  metadata: CliOvbMetadata;
  receipts: CliOvbReceiptSummary[];
  error: string | null;
  code?: string;
  params?: Record<string, string>;
}

/** Versão de esquema do pacote diagnóstico verificável exportado pelo console OVB. */
export const VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION =
  'arkhe.ovb.diagnostic-bundle.v1' as const;

/** Estado epistêmico sincronizado com a disciplina tau da interface. */
export interface OvbEpistemicState {
  tau: Tau;
  degraded: boolean;
  reason: string;
}

/**
 * Pacote diagnóstico verificável exportado pelo console OVB, contendo
 * explicitamente o estado epistêmico (`tau`, `degraded`, `reason`),
 * o relatório OVB completo e o digest SHA-256 canônico de integridade.
 */
export interface VerifiableDiagnosticBundle {
  schema_version: typeof VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION;
  generated_at: string;
  epistemic_state: OvbEpistemicState;
  ovb_payload: CliOvbVerificationReport;
  bundle_digest: string;
}

/** Parâmetros de entrada para construção de um `VerifiableDiagnosticBundle`. */
export interface BuildVerifiableDiagnosticBundleOptions {
  report: OvbVerificationReport;
  isTampered: boolean;
  catalog?: MessageCatalog;
  generatedAt?: string;
}

/** Assinatura canônica do construtor de `VerifiableDiagnosticBundle`. */
export type BuildVerifiableDiagnosticBundle = (
  options: BuildVerifiableDiagnosticBundleOptions,
) => VerifiableDiagnosticBundle;

function toCliCheck(check: OvbCheckReport, catalog?: MessageCatalog): CliOvbCheckReport {
  const label = catalog ? resolveOvbCheckLabel(check, catalog).text : check.label;
  const detail = catalog
    ? (resolveOvbDiagnostic(
        { code: check.code, params: check.params, message: check.detail },
        catalog,
      )?.text ?? check.detail)
    : check.detail;
  return {
    id: check.id,
    label,
    ok: check.ok,
    detail,
    ...(check.code ? { code: check.code } : {}),
    ...(check.params ? { params: check.params } : {}),
  };
}

function toCliPhase(
  phase: OvbPhaseReport,
  receiptCount: number,
  catalog?: MessageCatalog,
): CliOvbPhaseReport {
  const error = catalog
    ? (resolveOvbDiagnostic(
        { code: phase.code, params: phase.params, message: phase.error },
        catalog,
      )?.text ?? phase.error)
    : phase.error;
  return {
    number: phase.number,
    key: phase.key,
    label: catalog ? resolveOvbPhaseLabel(phase, receiptCount, catalog).text : phase.label,
    ok: phase.ok,
    passed_checks: phase.passedChecks,
    total_checks: phase.totalChecks,
    checks: (phase.checks ?? []).map((check) => toCliCheck(check, catalog)),
    error,
    ...(phase.code ? { code: phase.code } : {}),
    ...(phase.params ? { params: phase.params } : {}),
  };
}

function toCliReceipt(receipt: OvbReceiptSummary, catalog?: MessageCatalog): CliOvbReceiptSummary {
  const error = catalog
    ? (resolveOvbDiagnostic(
        { code: receipt.code, params: receipt.params, message: receipt.error },
        catalog,
      )?.text ?? receipt.error)
    : receipt.error;
  return {
    index: receipt.index,
    path: receipt.path,
    receipt_id: receipt.receiptId,
    blake3_hex: receipt.blake3Hex,
    expected_blake3_hex: receipt.expectedBlake3Hex,
    ok: receipt.ok,
    error,
    ...(receipt.code ? { code: receipt.code } : {}),
    ...(receipt.params ? { params: receipt.params } : {}),
  };
}

function toCliMetadata(metadata: OvbMetadata | null | undefined): CliOvbMetadata {
  return {
    format_version: metadata?.formatVersion ?? 0,
    bundle_id: metadata?.bundleId ?? null,
    algorithm: metadata?.algorithm ?? null,
    mmr_root: metadata?.mmrRoot ?? null,
    computed_mmr_root: metadata?.computedMmrRoot ?? null,
    wasm_digest: metadata?.wasmDigest ?? null,
    policy_digest: metadata?.policyDigest ?? null,
    ...(metadata?.signerPublicKey !== undefined
      ? { signer_public_key: metadata.signerPublicKey }
      : {}),
    ...(metadata?.signerKeyFingerprint !== undefined
      ? { signer_key_fingerprint: metadata.signerKeyFingerprint }
      : {}),
    receipt_count: metadata?.receiptCount ?? 0,
    archive_bytes: metadata?.archiveBytes ?? 0,
  };
}

/**
 * Converte o relatório camelCase da UI para o contrato snake_case canônico
 * produzido por `arkhe-cli verify-ovb --json`.
 *
 * Quando `catalog` é fornecido, `phase.label`, `check.label`, `check.detail`,
 * `phase.error`, `receipt.error` e `report.error` são localizados via catálogo
 * da UI. Sem `catalog`, preserva os campos textuais brutos para compatibilidade
 * com chamadores existentes.
 */
export function toCliOvbReport(
  report: OvbVerificationReport,
  catalog?: MessageCatalog,
): CliOvbVerificationReport {
  const error = catalog
    ? (resolveOvbDiagnostic(
        { code: report.code, params: report.params, message: report.error },
        catalog,
      )?.text ?? report.error)
    : report.error;
  return {
    ok: report.ok,
    verdict_kind: report.verdictKind,
    passed_phases: report.passedPhases,
    total_phases: report.totalPhases,
    passed_checks: report.passedChecks,
    total_checks: report.totalChecks,
    phases: (report.phases ?? []).map((phase) =>
      toCliPhase(phase, report.metadata.receiptCount, catalog),
    ),
    metadata: toCliMetadata(report.metadata),
    receipts: (report.receipts ?? []).map((receipt) => toCliReceipt(receipt, catalog)),
    error,
    ...(report.code ? { code: report.code } : {}),
    ...(report.params ? { params: report.params } : {}),
  };
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15] ?? 0;
      const w2 = w[i - 2] ?? 0;
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Serializa qualquer valor JSON de forma canônica (chaves ordenadas
 * lexicograficamente em todos os níveis e sem espaços extras) para cálculo
 * determinístico de digest SHA-256.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalizeJson(item))).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const entry = record[key];
    if (entry === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalizeJson(entry)}`);
  }
  return `{${pairs.join(',')}}`;
}

/**
 * Resolve o estado epistêmico (`tau`, `degraded` e `reason`) de um relatório
 * OVB, mantendo fonte única sincronizada entre o `TauBadge` da interface e o
 * `VerifiableDiagnosticBundle` exportado.
 */
export function resolveOvbTau(
  report: OvbVerificationReport,
  isTampered: boolean,
): OvbEpistemicState {
  if (!isTampered && (report.ok || report.verdictKind === 'verified')) {
    return {
      tau: 'CONFIRMADO',
      degraded: false,
      reason: 'Todas as fases de verificação criptográfica foram confirmadas sem adulteração.',
    };
  }
  if (report.verdictKind === 'untrusted_signer' && !isTampered) {
    return {
      tau: 'REPORTADO',
      degraded: false,
      reason:
        'Assinatura válida, mas a chave do signatário não está autorizada na raiz de confiança ativa.',
    };
  }
  if (report.verdictKind === 'policy_violation' && !isTampered) {
    return {
      tau: 'HIPÓTESE',
      degraded: true,
      reason:
        report.error?.trim() ||
        'Violação de política de execução detectada durante a verificação do pacote.',
    };
  }
  if (isTampered) {
    return {
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason:
        report.error?.trim() ||
        'Adulteração detectada em recibo do pacote; integridade criptográfica comprometida.',
    };
  }
  if (report.verdictKind === 'invalid_format') {
    return {
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: report.error?.trim() || 'Formato de pacote .ovb inválido ou incompleto.',
    };
  }
  return {
    tau: 'NÃO ENCONTRADO',
    degraded: true,
    reason:
      report.error?.trim() ||
      'Violação de integridade criptográfica detectada durante a verificação.',
  };
}

/**
 * Mapeia o resultado real do verificador OVB para o contrato canônico de
 * estado epistêmico `τ` da UI (`VERIFICADO | HOLD | INDETERMINATE | NAO_DEMONSTRADO`).
 */
export function resolveOvbEpistemicTau(
  report: OvbVerificationReport,
  isTampered: boolean,
): import('@arkhe/ui').EpistemicTauRecord {
  const base = resolveOvbTau(report, isTampered);
  const receiptDigest = report.receipts[0]?.blake3Hex ?? null;

  if (!isTampered && (report.ok || report.verdictKind === 'verified')) {
    return {
      state: 'VERIFICADO',
      labelPtBr: 'VERIFICADO',
      justificationPtBr: base.reason,
      provenance: {
        source: 'ovb-bundle',
        receiptDigest,
        cryptographicallyVerified: true,
      },
    };
  }
  if (!isTampered && report.verdictKind === 'policy_violation') {
    return {
      state: 'HOLD',
      labelPtBr: 'HOLD',
      justificationPtBr: base.reason,
      provenance: {
        source: 'ovb-bundle',
        receiptDigest,
        cryptographicallyVerified: false,
      },
    };
  }
  if (!isTampered && report.verdictKind === 'untrusted_signer') {
    return {
      state: 'INDETERMINATE',
      labelPtBr: 'INDETERMINATE',
      justificationPtBr: base.reason,
      provenance: {
        source: 'ovb-bundle',
        receiptDigest,
        cryptographicallyVerified: false,
      },
    };
  }
  return {
    state: 'NAO_DEMONSTRADO',
    labelPtBr: 'NÃO DEMONSTRADO',
    justificationPtBr: base.reason,
    provenance: {
      source: 'ovb-bundle',
      receiptDigest,
      cryptographicallyVerified: false,
    },
  };
}

/**
 * Constrói um `VerifiableDiagnosticBundle` completo com estado epistêmico
 * sincronizado (`resolveOvbTau`), payload OVB snake_case e `bundle_digest`
 * SHA-256 calculado sobre o JSON canônico do conteúdo sem o digest.
 */
export const buildVerifiableDiagnosticBundle: BuildVerifiableDiagnosticBundle = ({
  report,
  isTampered,
  catalog,
  generatedAt,
}) => {
  const unsignedBundle = {
    schema_version: VERIFIABLE_DIAGNOSTIC_BUNDLE_SCHEMA_VERSION,
    generated_at: generatedAt ?? new Date().toISOString(),
    epistemic_state: resolveOvbTau(report, isTampered),
    ovb_payload: toCliOvbReport(report, catalog),
  };

  return {
    ...unsignedBundle,
    bundle_digest: sha256Hex(canonicalizeJson(unsignedBundle)),
  };
};

/** Regra SARIF v2.1.0 derivada de uma verificação ou fase com falha. */
export interface SarifReportingDescriptor {
  id: string;
  name: string;
  shortDescription: {
    text: string;
  };
  defaultConfiguration: {
    level: 'error' | 'warning' | 'note';
  };
}

/** Ocorrência SARIF v2.1.0 para uma verificação ou fase que falhou. */
export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note';
  message: {
    text: string;
  };
  locations: Array<{
    physicalLocation: {
      artifactLocation: {
        uri: string;
      };
    };
  }>;
  properties: {
    phaseNumber: number;
    phaseKey: string;
    phaseLabel: string;
    checkId?: string;
    bundlePath?: string;
    receiptPath?: string;
  };
}

/** Metadados de invocação SARIF v2.1.0 (pacote individual ou lote da sessão). */
export interface SarifInvocationProperties {
  ok: boolean;
  verdictKind?: OvbVerificationReport['verdictKind'];
  passedPhases?: number;
  totalPhases?: number;
  passedChecks?: number;
  totalChecks?: number;
  bundleId?: string | null;
  mmrRoot?: string | null;
  computedMmrRoot?: string | null;
  signerKeyFingerprint?: string | null;
  total?: number;
  passed?: number;
  failed?: number;
}

/** Execução SARIF v2.1.0 do verificador offline de pacotes `.ovb`. */
export interface SarifRun {
  tool: {
    driver: {
      name: string;
      informationUri: string;
      rules: SarifReportingDescriptor[];
    };
  };
  results: SarifResult[];
  invocations: Array<{
    executionSuccessful: boolean;
    properties: SarifInvocationProperties;
  }>;
}

/** Documento SARIF v2.1.0 completo para integração em CI e auditoria offline. */
export interface SarifLog {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json';
  version: '2.1.0';
  runs: SarifRun[];
}

function resolveReceiptUriForCheck(
  report: OvbVerificationReport,
  check: OvbCheckReport,
  fallbackUri: string,
): string {
  const haystack = `${check.id} ${check.label} ${check.detail ?? ''}`.toLowerCase();
  for (const receipt of report.receipts ?? []) {
    if (
      (receipt.path && haystack.includes(receipt.path.toLowerCase())) ||
      (receipt.receiptId && haystack.includes(receipt.receiptId.toLowerCase()))
    ) {
      return receipt.path;
    }
  }
  return fallbackUri;
}

/**
 * Converte o relatório de verificação `.ovb` em um objeto SARIF v2.1.0,
 * mapeando cada fase e verificação com falha sem nenhuma chamada de rede.
 *
 * Quando `catalog` é fornecido, `phase.label`, `check.label`, `check.detail` e
 * `phase.error` são resolvidos no idioma ativo do catálogo da UI. Sem `catalog`,
 * preserva as strings brutas do relatório.
 */
export function toOvbSarifLog(
  report: OvbVerificationReport,
  bundleName = 'bundle.ovb',
  catalog?: MessageCatalog,
): SarifLog {
  const rulesById = new Map<string, SarifReportingDescriptor>();
  const results: SarifResult[] = [];
  const artifactUri = bundleName.trim() || 'bundle.ovb';

  for (const phase of report.phases ?? []) {
    const phaseLabel = catalog
      ? resolveOvbPhaseLabel(phase, report.metadata.receiptCount, catalog).text
      : phase.label;
    const failedChecks = (phase.checks ?? []).filter((check) => !check.ok);

    if (failedChecks.length > 0) {
      for (const check of failedChecks) {
        const ruleId = check.id.trim() || `phase.${phase.key || phase.number}`;
        const level: 'error' | 'warning' =
          report.verdictKind === 'untrusted_signer' && check.id === '3.6' ? 'warning' : 'error';
        const checkLabel = catalog ? resolveOvbCheckLabel(check, catalog).text : check.label;
        const checkDetail = catalog
          ? (resolveOvbDiagnostic(
              { code: check.code, params: check.params, message: check.detail },
              catalog,
            )?.text ?? check.detail)
          : check.detail;

        if (!rulesById.has(ruleId)) {
          rulesById.set(ruleId, {
            id: ruleId,
            name: phase.key || `phase_${phase.number}`,
            shortDescription: { text: checkLabel || phaseLabel },
            defaultConfiguration: { level },
          });
        }

        const messageText = checkDetail ? `${checkLabel}: ${checkDetail}` : checkLabel;
        const uri = resolveReceiptUriForCheck(report, check, artifactUri);

        results.push({
          ruleId,
          level,
          message: { text: messageText },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri },
              },
            },
          ],
          properties: {
            phaseNumber: phase.number,
            phaseKey: phase.key,
            phaseLabel,
            checkId: check.id,
          },
        });
      }
      continue;
    }

    if (!phase.ok) {
      const ruleId = `phase.${phase.key || phase.number}`;
      const level: 'error' | 'warning' =
        report.verdictKind === 'untrusted_signer' && phase.key === 'mldsa65_signature'
          ? 'warning'
          : 'error';
      const phaseError = catalog
        ? (resolveOvbDiagnostic(
            { code: phase.code, params: phase.params, message: phase.error },
            catalog,
          )?.text ?? phase.error)
        : phase.error;

      if (!rulesById.has(ruleId)) {
        rulesById.set(ruleId, {
          id: ruleId,
          name: phase.key || `phase_${phase.number}`,
          shortDescription: { text: phaseLabel },
          defaultConfiguration: { level },
        });
      }

      results.push({
        ruleId,
        level,
        message: { text: phaseError ?? phaseLabel },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: artifactUri },
            },
          },
        ],
        properties: {
          phaseNumber: phase.number,
          phaseKey: phase.key,
          phaseLabel,
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'arkhe-ovb-verifier',
            informationUri: 'https://github.com/rafael-arkhe/arkhe',
            rules: Array.from(rulesById.values()),
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              ok: report.ok,
              verdictKind: report.verdictKind,
              passedPhases: report.passedPhases,
              totalPhases: report.totalPhases,
              passedChecks: report.passedChecks,
              totalChecks: report.totalChecks,
              bundleId: report.metadata.bundleId,
              mmrRoot: report.metadata.mmrRoot,
              computedMmrRoot: report.metadata.computedMmrRoot,
              ...(report.metadata.signerKeyFingerprint
                ? { signerKeyFingerprint: report.metadata.signerKeyFingerprint }
                : {}),
            },
          },
        ],
      },
    ],
  };
}

/** Formata falhas de fases e verificações `.ovb` em JSON SARIF v2.1.0 indentado. */
export function formatOvbSarif(
  report: OvbVerificationReport,
  bundleName = 'bundle.ovb',
  catalog?: MessageCatalog,
): string {
  return JSON.stringify(toOvbSarifLog(report, bundleName, catalog), null, 2);
}

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

/**
 * Gera uma tabela CSV RFC 4180 com todos os recibos AFiR do pacote `.ovb`.
 */
export function formatReceiptsCsv(receipts: readonly OvbReceiptSummary[]): string {
  const header = 'index,path,receipt_id,blake3_hex,expected_blake3_hex,status,error';
  const rows = receipts.map((receipt) =>
    [
      String(receipt.index + 1).padStart(2, '0'),
      receipt.path,
      receipt.receiptId,
      receipt.blake3Hex,
      receipt.expectedBlake3Hex ?? '',
      receipt.ok ? 'passed' : 'failed',
      receipt.error ?? '',
    ]
      .map(escapeCsvCell)
      .join(','),
  );
  return [header, ...rows].join('\r\n');
}

/** Deriva um nome de arquivo limpo para exportação local a partir do nome do pacote. */
export function buildExportFilename(bundleName: string, suffix: string, ext: string): string {
  const base = bundleName
    .replace(/\.(ovb|zip)$/i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const stem = base || 'arkhe-ovb';
  return `${stem}-${suffix}.${ext}`;
}

/** Atraso padrão (ms) antes de revogar ObjectURL criado para download local. */
export const DEFAULT_OBJECT_URL_REVOKE_DELAY_MS = 1000;

/** Opções para controle de ciclo de vida do download local em `downloadTextFile`. */
export interface DownloadTextFileOptions {
  /** Atraso (em ms) antes de chamar `URL.revokeObjectURL(url)` após `link.click()`. */
  revokeDelayMs?: number;
}

/**
 * Baixa um arquivo de texto localmente no navegador usando Blob + ObjectURL,
 * sem qualquer pedido de rede.
 */
export function downloadTextFile(
  filename: string,
  content: string,
  mimeType: string,
  options?: DownloadTextFileOptions,
): void {
  const rawDelay = options?.revokeDelayMs;
  const revokeDelayMs =
    typeof rawDelay === 'number' && Number.isFinite(rawDelay) && rawDelay >= 0
      ? rawDelay
      : DEFAULT_OBJECT_URL_REVOKE_DELAY_MS;
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    link.remove();
    globalThis.setTimeout(() => {
      URL.revokeObjectURL(url);
    }, revokeDelayMs);
  }
}

/** Abrevia um digest BLAKE3 para pré-visualização tabular preservando início e fim. */
export function shortenReceiptDigest(hex: string | null): string {
  if (!hex) return '—';
  if (hex.length <= 16) return `b3:${hex}`;
  return `b3:${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

/**
 * Entrada para exportação de relatório em lote (JSON compatível com `arkhe-cli`
 * ou resumo CSV plano).
 */
export interface BatchOvbExportEntry {
  /** Nome do arquivo/pacote `.ovb` (mapeado para `path` no `BatchItemJson`). */
  name: string;
  /** Tamanho do arquivo em bytes. */
  sizeBytes: number;
  /** Estado atual na sessão (`verified`, `failed`, `error`, `queued`, `verifying`, `cancelled`). */
  status: string;
  /** Relatório estruturado quando a verificação produziu veredito. */
  report: OvbVerificationReport | null;
  /** Erro de leitura/validação/execução quando não há relatório. */
  error: string | null;
}

/**
 * Item individual do esquema `BatchItemJson` em
 * `safe-core-monorepo/crates/arkhe-cli/src/main.rs`.
 */
export interface CliBatchItemJson {
  path: string;
  ok: boolean;
  report?: CliOvbVerificationReport;
  error?: string;
}

/**
 * Esquema `BatchReportJson` em `safe-core-monorepo/crates/arkhe-cli/src/main.rs`.
 */
export interface CliBatchReportJson {
  ok: boolean;
  total: number;
  passed: number;
  failed: number;
  results: CliBatchItemJson[];
}

/**
 * Converte entradas da sessão para o esquema `BatchReportJson` do `arkhe-cli`.
 * A ordem das chaves de topo (`ok`, `total`, `passed`, `failed`, `results`) e
 * o comportamento `skip_serializing_if = "Option::is_none"` em `report`/`error`
 * correspondem exatamente às structs Rust.
 */
export function toCliBatchOvbReport(entries: readonly BatchOvbExportEntry[]): CliBatchReportJson {
  const results: CliBatchItemJson[] = entries.map((entry) => {
    const item: CliBatchItemJson = {
      path: entry.name,
      ok: entry.report?.ok === true,
    };
    if (entry.report !== null) {
      item.report = toCliOvbReport(entry.report);
    } else if (entry.error !== null && entry.error.trim().length > 0) {
      item.error = entry.error;
    }
    return item;
  });

  const total = results.length;
  const passed = results.filter((item) => item.ok).length;
  const failed = total - passed;

  return {
    ok: total > 0 && failed === 0,
    total,
    passed,
    failed,
    results,
  };
}

/**
 * Serializa o relatório em lote em JSON formatado (indentação de 2 espaços)
 * compatível com `arkhe-cli verify-ovb --format json`.
 */
export function serializeBatchOvbReportToCliJson(entries: readonly BatchOvbExportEntry[]): string {
  return JSON.stringify(toCliBatchOvbReport(entries), null, 2);
}

/**
 * Serializa um resumo plano em CSV (RFC 4180) de todos os pacotes da sessão.
 */
export function serializeBatchOvbReportToCsv(entries: readonly BatchOvbExportEntry[]): string {
  const header = [
    'filename',
    'size_bytes',
    'receipts',
    'status',
    'verdict',
    'passed_phases',
    'total_phases',
    'passed_checks',
    'total_checks',
    'bundle_id',
    'mmr_root',
    'error',
  ].join(',');

  const rows = entries.map((entry) => {
    const report = entry.report;
    const verdict = report
      ? (report.verdictKind ?? (report.ok ? 'verified' : 'failed'))
      : entry.status;
    return [
      entry.name,
      String(entry.sizeBytes),
      report ? String(report.metadata.receiptCount) : '',
      entry.status,
      verdict,
      report ? String(report.passedPhases) : '',
      report ? String(report.totalPhases) : '',
      report ? String(report.passedChecks) : '',
      report ? String(report.totalChecks) : '',
      report?.metadata.bundleId ?? '',
      report?.metadata.mmrRoot ?? '',
      report?.error ?? entry.error ?? '',
    ]
      .map(escapeCsvCell)
      .join(',');
  });

  return [header, ...rows].join('\r\n');
}

/**
 * Combina os achados SARIF de todos os pacotes da sessão em um único documento
 * SARIF v2.1.0, preservando URIs relativos de pacote sem nenhuma chamada de rede.
 */
export function toBatchOvbSarifLog(
  entries: readonly BatchOvbExportEntry[],
  catalog: MessageCatalog = PT_BR,
): SarifLog {
  const bundleErrorLabel = catalog.app.ovb.batch.sarifBundleError;
  const rulesById = new Map<string, SarifReportingDescriptor>();
  const results: SarifResult[] = [];
  let passed = 0;
  let failed = 0;

  for (const entry of entries) {
    const artifactUri = entry.name.trim() || 'bundle.ovb';

    if (entry.report !== null) {
      if (entry.report.ok) {
        passed += 1;
      } else {
        failed += 1;
      }

      const singleLog = toOvbSarifLog(entry.report, artifactUri, catalog);
      const singleRun = singleLog.runs[0];
      if (!singleRun) continue;

      for (const rule of singleRun.tool.driver.rules) {
        if (!rulesById.has(rule.id)) {
          rulesById.set(rule.id, rule);
        }
      }

      for (const result of singleRun.results) {
        const originalUri = result.locations[0]?.physicalLocation.artifactLocation.uri;
        const receiptPath = originalUri && originalUri !== artifactUri ? originalUri : undefined;
        results.push({
          ...result,
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
              },
            },
          ],
          properties: {
            ...result.properties,
            bundlePath: artifactUri,
            ...(receiptPath ? { receiptPath } : {}),
          },
        });
      }
      continue;
    }

    if (entry.status === 'error' || entry.status === 'failed') {
      failed += 1;
      const ruleId = 'bundle.error';
      if (!rulesById.has(ruleId)) {
        rulesById.set(ruleId, {
          id: ruleId,
          name: 'bundle_error',
          shortDescription: { text: bundleErrorLabel },
          defaultConfiguration: { level: 'error' },
        });
      }
      results.push({
        ruleId,
        level: 'error',
        message: { text: entry.error?.trim() || bundleErrorLabel },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: artifactUri },
            },
          },
        ],
        properties: {
          phaseNumber: 0,
          phaseKey: 'bundle_error',
          phaseLabel: bundleErrorLabel,
          bundlePath: artifactUri,
        },
      });
    }
  }

  const total = entries.length;

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'arkhe-ovb-verifier',
            informationUri: 'https://github.com/rafael-arkhe/arkhe',
            rules: Array.from(rulesById.values()),
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              ok: total > 0 && failed === 0 && passed === total,
              total,
              passed,
              failed,
            },
          },
        ],
      },
    ],
  };
}

/**
 * Serializa os achados combinados da sessão em JSON SARIF v2.1.0 indentado.
 */
export function serializeBatchOvbReportToSarif(
  entries: readonly BatchOvbExportEntry[],
  catalog: MessageCatalog = PT_BR,
): string {
  return JSON.stringify(toBatchOvbSarifLog(entries, catalog), null, 2);
}

/**
 * Constrói um nome de arquivo determinístico para o relatório em lote exportado.
 */
export function buildBatchOvbReportFilename(ext: 'json' | 'csv' | 'sarif'): string {
  return `arkhe-ovb-batch-report.${ext}`;
}

/**
 * Baixa localmente o relatório em lote em formato SARIF v2.1.0
 * sem chamadas de rede.
 */
export function downloadBatchOvbReportSarif(
  entries: readonly BatchOvbExportEntry[],
  catalog: MessageCatalog = PT_BR,
): {
  filename: string;
  sarif: string;
} {
  const sarif = serializeBatchOvbReportToSarif(entries, catalog);
  const filename = buildBatchOvbReportFilename('sarif');
  downloadTextFile(filename, sarif, 'application/sarif+json;charset=utf-8');
  return { filename, sarif };
}

/**
 * Baixa localmente o relatório em lote em formato JSON (`BatchReportJson`)
 * sem chamadas de rede.
 */
export function downloadBatchOvbReportJson(entries: readonly BatchOvbExportEntry[]): {
  filename: string;
  json: string;
} {
  const json = serializeBatchOvbReportToCliJson(entries);
  const filename = buildBatchOvbReportFilename('json');
  downloadTextFile(filename, json, 'application/json;charset=utf-8');
  return { filename, json };
}

/**
 * Baixa localmente o resumo em lote em formato CSV (RFC 4180)
 * sem chamadas de rede.
 */
export function downloadBatchOvbReportCsv(entries: readonly BatchOvbExportEntry[]): {
  filename: string;
  csv: string;
} {
  const csv = serializeBatchOvbReportToCsv(entries);
  const filename = buildBatchOvbReportFilename('csv');
  downloadTextFile(filename, csv, 'text/csv;charset=utf-8');
  return { filename, csv };
}
