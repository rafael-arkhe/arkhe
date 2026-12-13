/**
 * Utilitários 100% locais para serialização, exportação e cópia do relatório
 * `.ovb` em formato JSON compatível com `arkhe-cli verify-ovb --json`.
 *
 * A ordem e os nomes das chaves em snake_case seguem exactamente a declaração
 * das structs Rust em `safe-core-monorepo/crates/arkhe-verify-wasm/src/ovb.rs`,
 * sem fabricar timestamps nem campos não verificados.
 */
import type { OvbVerificationReport } from './verify-protocol';

export interface CliOvbCheckReport {
  id: string;
  label: string;
  ok: boolean;
  detail: string | null;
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

export interface CliOvbReceiptSummary {
  index: number;
  path: string;
  receipt_id: string;
  blake3_hex: string;
  expected_blake3_hex: string | null;
  ok: boolean;
  error: string | null;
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
}

/**
 * Entrada individual de `BatchReportJson`, espelhando `BatchItemJson` em
 * `safe-core-monorepo/crates/arkhe-cli/src/main.rs:L1688-L1696`.
 */
export interface CliBatchItemJson {
  path: string;
  ok: boolean;
  report?: CliOvbVerificationReport;
  error?: string;
}

/**
 * Relatório JSON em lote compatível com `arkhe-cli verify-ovb --format json`,
 * espelhando `BatchReportJson` em `safe-core-monorepo/crates/arkhe-cli/src/main.rs:L1698-L1705`.
 */
export interface CliBatchReportJson {
  ok: boolean;
  total: number;
  passed: number;
  failed: number;
  results: CliBatchItemJson[];
}

export interface BatchExportItemInput {
  /** Relative folder path (or filename) of the `.ovb` bundle. */
  path: string;
  report: OvbVerificationReport | null;
  error: string | null;
}

/**
 * Converte `OvbVerificationReport` para o esquema snake_case determinístico
 * emitido por `serde_json::to_string_pretty(&report)` no `arkhe-cli`.
 */
export function toCliOvbReport(report: OvbVerificationReport): CliOvbVerificationReport {
  return {
    ok: report.ok,
    passed_phases: report.passedPhases,
    total_phases: report.totalPhases,
    passed_checks: report.passedChecks,
    total_checks: report.totalChecks,
    phases: report.phases.map((phase) => ({
      number: phase.number,
      key: phase.key,
      label: phase.label,
      ok: phase.ok,
      passed_checks: phase.passedChecks,
      total_checks: phase.totalChecks,
      checks: phase.checks.map((check) => ({
        id: check.id,
        label: check.label,
        ok: check.ok,
        detail: check.detail,
      })),
      error: phase.error,
    })),
    metadata: {
      format_version: report.metadata.formatVersion,
      bundle_id: report.metadata.bundleId,
      algorithm: report.metadata.algorithm,
      mmr_root: report.metadata.mmrRoot,
      computed_mmr_root: report.metadata.computedMmrRoot,
      wasm_digest: report.metadata.wasmDigest,
      policy_digest: report.metadata.policyDigest,
      receipt_count: report.metadata.receiptCount,
      archive_bytes: report.metadata.archiveBytes,
    },
    receipts: report.receipts.map((receipt) => ({
      index: receipt.index,
      path: receipt.path,
      receipt_id: receipt.receiptId,
      blake3_hex: receipt.blake3Hex,
      expected_blake3_hex: receipt.expectedBlake3Hex,
      ok: receipt.ok,
      error: receipt.error,
    })),
    error: report.error,
  };
}

/**
 * Serializa o relatório `.ovb` em JSON formatado (indentação de 2 espaços)
 * idêntico ao comando `arkhe-cli verify-ovb --json`.
 */
export function serializeOvbReportToCliJson(report: OvbVerificationReport): string {
  return JSON.stringify(toCliOvbReport(report), null, 2);
}

/**
 * Constrói um nome de ficheiro determinístico para o relatório JSON exportado.
 */
export function buildOvbReportFilename(bundleName: string): string {
  const trimmed = bundleName.trim();
  const base = trimmed.length > 0 ? trimmed.replace(/[^a-zA-Z0-9._-]+/g, '-') : 'bundle.ovb';
  const stripped = base.replace(/\.json$/i, '');
  return `${stripped}-report.json`;
}

/**
 * Descarrega localmente o relatório `.ovb` como ficheiro `.json` sem chamadas
 * de rede.
 */
export function downloadOvbReportJson(
  report: OvbVerificationReport,
  bundleName: string,
): { filename: string; json: string } {
  const json = serializeOvbReportToCliJson(report);
  const filename = buildOvbReportFilename(bundleName);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
  return { filename, json };
}

/**
 * Converte uma lista de resultados em lote para `BatchReportJson` compatível com
 * `arkhe-cli verify-ovb --format json`, preservando caminhos relativos em `path`.
 */
export function toCliBatchReport(items: readonly BatchExportItemInput[]): CliBatchReportJson {
  const results: CliBatchItemJson[] = items.map((item) => {
    const entry: CliBatchItemJson = {
      path: item.path,
      ok: item.report?.ok === true,
    };
    if (item.report !== null) {
      entry.report = toCliOvbReport(item.report);
    }
    if (item.error !== null) {
      entry.error = item.error;
    }
    return entry;
  });

  const total = results.length;
  const passed = results.filter((entry) => entry.ok).length;
  const failed = total - passed;

  return {
    ok: failed === 0 && total > 0,
    total,
    passed,
    failed,
    results,
  };
}

/**
 * Serializa o relatório em lote para JSON formatado (indentação de 2 espaços)
 * compatível com `arkhe-cli verify-ovb --format json`.
 */
export function serializeBatchReportToCliJson(items: readonly BatchExportItemInput[]): string {
  return JSON.stringify(toCliBatchReport(items), null, 2);
}

/**
 * Constrói um nome de ficheiro determinístico para o relatório em lote exportado.
 */
export function buildBatchReportFilename(rootName?: string | null): string {
  const trimmed = rootName?.trim() ?? '';
  const base = trimmed.length > 0 ? trimmed.replace(/[^a-zA-Z0-9._-]+/g, '-') : 'arkhe-batch';
  const stripped = base.replace(/\.json$/i, '').replace(/^-+|-+$/g, '') || 'arkhe-batch';
  return `${stripped}-batch-report.json`;
}

/**
 * Descarrega localmente o relatório em lote como ficheiro `.json` sem chamadas
 * de rede.
 */
export function downloadBatchReportJson(
  items: readonly BatchExportItemInput[],
  rootName?: string | null,
): { filename: string; json: string } {
  const json = serializeBatchReportToCliJson(items);
  const filename = buildBatchReportFilename(rootName);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  try {
    link.click();
  } finally {
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
  return { filename, json };
}

/**
 * Copia texto para a área de transferência localmente, com fallback seguro
 * quando `navigator.clipboard` não está disponível.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback abaixo para contextos restritos sem permissão Clipboard API.
    }
  }

  if (typeof document === 'undefined' || typeof document.execCommand !== 'function') {
    return false;
  }

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  textarea.style.pointerEvents = 'none';
  document.body.appendChild(textarea);
  textarea.select();
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
  }
}
