import type {
  OvbCheckReport,
  OvbMetadata,
  OvbPhaseReport,
  OvbReceiptSummary,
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
  receipt_count: number;
  archive_bytes: number;
}

export interface CliOvbVerificationReport {
  ok: boolean;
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

function toCliCheck(check: OvbCheckReport): CliOvbCheckReport {
  return {
    id: check.id,
    label: check.label,
    ok: check.ok,
    detail: check.detail,
    ...(check.code ? { code: check.code } : {}),
    ...(check.params ? { params: check.params } : {}),
  };
}

function toCliPhase(phase: OvbPhaseReport): CliOvbPhaseReport {
  return {
    number: phase.number,
    key: phase.key,
    label: phase.label,
    ok: phase.ok,
    passed_checks: phase.passedChecks,
    total_checks: phase.totalChecks,
    checks: phase.checks.map(toCliCheck),
    error: phase.error,
    ...(phase.code ? { code: phase.code } : {}),
    ...(phase.params ? { params: phase.params } : {}),
  };
}

function toCliReceipt(receipt: OvbReceiptSummary): CliOvbReceiptSummary {
  return {
    index: receipt.index,
    path: receipt.path,
    receipt_id: receipt.receiptId,
    blake3_hex: receipt.blake3Hex,
    expected_blake3_hex: receipt.expectedBlake3Hex,
    ok: receipt.ok,
    error: receipt.error,
    ...(receipt.code ? { code: receipt.code } : {}),
    ...(receipt.params ? { params: receipt.params } : {}),
  };
}

function toCliMetadata(metadata: OvbMetadata): CliOvbMetadata {
  return {
    format_version: metadata.formatVersion,
    bundle_id: metadata.bundleId,
    algorithm: metadata.algorithm,
    mmr_root: metadata.mmrRoot,
    computed_mmr_root: metadata.computedMmrRoot,
    wasm_digest: metadata.wasmDigest,
    policy_digest: metadata.policyDigest,
    receipt_count: metadata.receiptCount,
    archive_bytes: metadata.archiveBytes,
  };
}

/**
 * Converte o relatório camelCase da UI para o contrato snake_case canónico
 * produzido por `arkhe-cli verify-ovb --json`.
 */
export function toCliOvbReport(report: OvbVerificationReport): CliOvbVerificationReport {
  return {
    ok: report.ok,
    passed_phases: report.passedPhases,
    total_phases: report.totalPhases,
    passed_checks: report.passedChecks,
    total_checks: report.totalChecks,
    phases: report.phases.map(toCliPhase),
    metadata: toCliMetadata(report.metadata),
    receipts: report.receipts.map(toCliReceipt),
    error: report.error,
    ...(report.code ? { code: report.code } : {}),
    ...(report.params ? { params: report.params } : {}),
  };
}

/** Formata o relatório completo em JSON indentado compatível com o CLI. */
export function formatCliOvbJson(report: OvbVerificationReport): string {
  return JSON.stringify(toCliOvbReport(report), null, 2);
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

/** Deriva um nome de ficheiro limpo para exportação local a partir do nome do pacote. */
export function buildExportFilename(bundleName: string, suffix: string, ext: string): string {
  const base = bundleName
    .replace(/\.(ovb|zip)$/i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const stem = base || 'arkhe-ovb';
  return `${stem}-${suffix}.${ext}`;
}

/**
 * Descarrega um ficheiro de texto localmente no navegador usando Blob + ObjectURL,
 * sem qualquer pedido de rede.
 */
export function downloadTextFile(filename: string, content: string, mimeType: string): void {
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
    URL.revokeObjectURL(url);
  }
}

/** Abrevia um digest BLAKE3 para pré-visualização tabular preservando início e fim. */
export function shortenReceiptDigest(hex: string | null): string {
  if (!hex) return '—';
  if (hex.length <= 16) return `b3:${hex}`;
  return `b3:${hex.slice(0, 8)}…${hex.slice(-8)}`;
}
