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
 * Entrada para exportação de relatório em lote (JSON compatível com `arkhe-cli`
 * ou resumo CSV plano).
 */
export interface BatchOvbExportEntry {
  /** Nome do ficheiro/pacote `.ovb` (mapeado para `path` no `BatchItemJson`). */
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

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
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
 * Constrói um nome de ficheiro determinístico para o relatório em lote exportado.
 */
export function buildBatchOvbReportFilename(ext: 'json' | 'csv'): string {
  return `arkhe-ovb-batch-report.${ext}`;
}

function triggerLocalBlobDownload(filename: string, content: string, mimeType: string): void {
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
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
}

/**
 * Descarrega localmente o relatório em lote em formato JSON (`BatchReportJson`)
 * sem chamadas de rede.
 */
export function downloadBatchOvbReportJson(entries: readonly BatchOvbExportEntry[]): {
  filename: string;
  json: string;
} {
  const json = serializeBatchOvbReportToCliJson(entries);
  const filename = buildBatchOvbReportFilename('json');
  triggerLocalBlobDownload(filename, json, 'application/json;charset=utf-8');
  return { filename, json };
}

/**
 * Descarrega localmente o resumo em lote em formato CSV (RFC 4180)
 * sem chamadas de rede.
 */
export function downloadBatchOvbReportCsv(entries: readonly BatchOvbExportEntry[]): {
  filename: string;
  csv: string;
} {
  const csv = serializeBatchOvbReportToCsv(entries);
  const filename = buildBatchOvbReportFilename('csv');
  triggerLocalBlobDownload(filename, csv, 'text/csv;charset=utf-8');
  return { filename, csv };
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
