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

export interface CliOvbReceiptSummary {
  index: number;
  path: string;
  receipt_id: string;
  blake3_hex: string;
  expected_blake3_hex: string | null;
  ok: boolean;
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

function toCliCheck(check: OvbCheckReport): CliOvbCheckReport {
  return {
    id: check.id,
    label: check.label,
    ok: check.ok,
    detail: check.detail,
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
    checks: (phase.checks ?? []).map(toCliCheck),
    error: phase.error,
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
 * Converte o relatório camelCase da UI para o contrato snake_case canônico
 * produzido por `arkhe-cli verify-ovb --json`.
 */
export function toCliOvbReport(report: OvbVerificationReport): CliOvbVerificationReport {
  return {
    ok: report.ok,
    passed_phases: report.passedPhases,
    total_phases: report.totalPhases,
    passed_checks: report.passedChecks,
    total_checks: report.totalChecks,
    phases: (report.phases ?? []).map(toCliPhase),
    metadata: toCliMetadata(report.metadata),
    receipts: (report.receipts ?? []).map(toCliReceipt),
    error: report.error,
  };
}

/** Formata o relatório completo em JSON indentado compatível com o CLI. */
export function formatCliOvbJson(report: OvbVerificationReport): string {
  return JSON.stringify(toCliOvbReport(report), null, 2);
}

/**
 * Entrada individual de `BatchReportJson`, espelhando `BatchItemJson` em
 * `safe-core-monorepo/crates/arkhe-cli/src/main.rs`.
 */
export interface CliBatchItemJson {
  path: string;
  ok: boolean;
  report?: CliOvbVerificationReport;
  error?: string;
}

/**
 * Relatório JSON em lote compatível com `arkhe-cli verify-ovb --format json`,
 * espelhando `BatchReportJson` em `safe-core-monorepo/crates/arkhe-cli/src/main.rs`.
 */
export interface CliBatchReportJson {
  ok: boolean;
  total: number;
  passed: number;
  failed: number;
  results: CliBatchItemJson[];
}

export interface BatchExportItemInput {
  /** Caminho relativo de pasta (ou nome do arquivo) do pacote `.ovb`. */
  path: string;
  report: OvbVerificationReport | null;
  error: string | null;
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
 * Constrói um nome de arquivo determinístico para o relatório em lote exportado.
 */
export function buildBatchReportFilename(rootName?: string | null): string {
  const trimmed = rootName?.trim() ?? '';
  const base = trimmed.length > 0 ? trimmed.replace(/[^a-zA-Z0-9._-]+/g, '-') : 'arkhe-batch';
  const stripped = base.replace(/\.json$/i, '').replace(/^-+|-+$/g, '') || 'arkhe-batch';
  return `${stripped}-batch-report.json`;
}

/**
 * Baixa localmente o relatório em lote como arquivo `.json` sem chamadas de rede.
 */
export function downloadBatchReportJson(
  items: readonly BatchExportItemInput[],
  rootName?: string | null,
): { filename: string; json: string } {
  const json = serializeBatchReportToCliJson(items);
  const filename = buildBatchReportFilename(rootName);
  downloadTextFile(filename, json, 'application/json;charset=utf-8');
  return { filename, json };
}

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
  };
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
    properties: {
      ok: boolean;
      verdictKind: OvbVerificationReport['verdictKind'];
      passedPhases: number;
      totalPhases: number;
      passedChecks: number;
      totalChecks: number;
      bundleId: string | null;
      mmrRoot: string | null;
      computedMmrRoot: string | null;
    };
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
 */
export function toOvbSarifLog(report: OvbVerificationReport, bundleName = 'bundle.ovb'): SarifLog {
  const rulesById = new Map<string, SarifReportingDescriptor>();
  const results: SarifResult[] = [];
  const artifactUri = bundleName.trim() || 'bundle.ovb';

  for (const phase of report.phases ?? []) {
    const failedChecks = (phase.checks ?? []).filter((check) => !check.ok);

    if (failedChecks.length > 0) {
      for (const check of failedChecks) {
        const ruleId = check.id.trim() || `phase.${phase.key || phase.number}`;
        const level: 'error' | 'warning' =
          report.verdictKind === 'untrusted_signer' && check.id === '3.6' ? 'warning' : 'error';

        if (!rulesById.has(ruleId)) {
          rulesById.set(ruleId, {
            id: ruleId,
            name: phase.key || `phase_${phase.number}`,
            shortDescription: { text: check.label || phase.label },
            defaultConfiguration: { level },
          });
        }

        const messageText = check.detail ? `${check.label}: ${check.detail}` : check.label;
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
            phaseLabel: phase.label,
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

      if (!rulesById.has(ruleId)) {
        rulesById.set(ruleId, {
          id: ruleId,
          name: phase.key || `phase_${phase.number}`,
          shortDescription: { text: phase.label },
          defaultConfiguration: { level },
        });
      }

      results.push({
        ruleId,
        level,
        message: { text: phase.error ?? phase.label },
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
          phaseLabel: phase.label,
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
            },
          },
        ],
      },
    ],
  };
}

/** Formata falhas de fases e verificações `.ovb` em JSON SARIF v2.1.0 indentado. */
export function formatOvbSarif(report: OvbVerificationReport, bundleName = 'bundle.ovb'): string {
  return JSON.stringify(toOvbSarifLog(report, bundleName), null, 2);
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

/**
 * Baixa um arquivo de texto localmente no navegador usando Blob + ObjectURL,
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
