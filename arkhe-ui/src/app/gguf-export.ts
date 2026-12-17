import type {
  GgufAttestationReport,
  GgufHeaderReport,
  GgufInspectionScope,
  GgufMetadataEntry,
  ModelInspection,
} from './gguf-adapter';

/**
 * Formato snake_case canônico de inspeção GGUF exportado em JSON,
 * alinhado ao contrato de `arkhe-cli` / `arkhe-verify-wasm`.
 */
export interface CliGgufInspectionReport {
  path: string;
  bytes: number;
  inspection_scope: GgufInspectionScope;
  digest_hex: string | null;
  header: GgufHeaderReport;
  metadata_entries: GgufMetadataEntry[];
  metadata_truncated: boolean;
  metadata_error: string | null;
  attestation_report: GgufAttestationReport | null;
}

function fileStemFromPath(modelPath: string): string {
  const normalized = modelPath.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  const base = idx >= 0 ? normalized.slice(idx + 1) : normalized;
  const stem = base.replace(/\.gguf$/i, '').replace(/[^a-zA-Z0-9._-]+/g, '-');
  return stem.length > 0 ? stem : 'gguf-model';
}

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 0);
}

/**
 * Converte a inspeção GGUF (e eventual veredito de atestação) para o contrato snake_case.
 */
export function toCliGgufInspectionReport(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): CliGgufInspectionReport {
  return {
    path: inspection.path,
    bytes: inspection.bytes,
    inspection_scope:
      inspection.inspection_scope ?? (inspection.digest_hex === null ? 'prefix_only' : 'full_file'),
    digest_hex: inspection.digest_hex,
    header: inspection.header,
    metadata_entries: inspection.metadata_entries ?? [],
    metadata_truncated: inspection.metadata_truncated === true,
    metadata_error: inspection.metadata_error ?? null,
    attestation_report: attestationReport,
  };
}

/**
 * Serializa o relatório GGUF em JSON indentado (2 espaços).
 */
export function serializeGgufInspectionToJson(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): string {
  return JSON.stringify(toCliGgufInspectionReport(inspection, attestationReport), null, 2);
}

/**
 * Serializa o resumo do modelo GGUF e seus pares KV em CSV compatível com RFC 4180.
 */
export function serializeGgufInspectionToCsv(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): string {
  const report = toCliGgufInspectionReport(inspection, attestationReport);
  const rows: string[][] = [
    ['section', 'key', 'value_type', 'value', 'truncated'],
    ['summary', 'path', 'string', report.path, 'false'],
    ['summary', 'bytes', 'uint64', String(report.bytes), 'false'],
    ['summary', 'inspection_scope', 'string', report.inspection_scope, 'false'],
    ['summary', 'digest_hex', 'string', report.digest_hex ?? '', 'false'],
    ['summary', 'header.ok', 'bool', String(report.header.ok), 'false'],
    [
      'summary',
      'header.version',
      'uint32',
      report.header.version !== null ? String(report.header.version) : '',
      'false',
    ],
    [
      'summary',
      'header.tensor_count',
      'uint64',
      report.header.tensor_count !== null ? String(report.header.tensor_count) : '',
      'false',
    ],
    [
      'summary',
      'header.metadata_kv_count',
      'uint64',
      report.header.metadata_kv_count !== null ? String(report.header.metadata_kv_count) : '',
      'false',
    ],
    ['summary', 'metadata_truncated', 'bool', String(report.metadata_truncated), 'false'],
    [
      'summary',
      'attestation.ok',
      'bool',
      report.attestation_report !== null ? String(report.attestation_report.ok) : '',
      'false',
    ],
  ];

  for (const entry of report.metadata_entries) {
    rows.push(['metadata', entry.key, entry.value_type, entry.value, String(entry.truncated)]);
  }

  return `${rows.map((row) => row.map(escapeCsvCell).join(',')).join('\r\n')}\r\n`;
}

/**
 * Constrói um nome determinístico para os arquivos exportados do GGUF Workbench.
 */
export function buildGgufExportFilename(modelPath: string, ext: 'json' | 'csv'): string {
  return `arkhe-gguf-${fileStemFromPath(modelPath)}.${ext}`;
}

/**
 * Baixa localmente o relatório de inspeção GGUF em JSON (zero chamadas de rede).
 */
export function downloadGgufInspectionJson(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): { filename: string; json: string } {
  const json = serializeGgufInspectionToJson(inspection, attestationReport);
  const filename = buildGgufExportFilename(inspection.path, 'json');
  downloadTextFile(filename, json, 'application/json;charset=utf-8');
  return { filename, json };
}

/**
 * Baixa localmente o resumo + metadados KV do modelo GGUF em CSV (zero chamadas de rede).
 */
export function downloadGgufInspectionCsv(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): { filename: string; csv: string } {
  const csv = serializeGgufInspectionToCsv(inspection, attestationReport);
  const filename = buildGgufExportFilename(inspection.path, 'csv');
  downloadTextFile(filename, csv, 'text/csv;charset=utf-8');
  return { filename, csv };
}
