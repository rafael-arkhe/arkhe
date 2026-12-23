import { type MessageCatalog, PT_BR } from '../i18n';
import type { GgufAttestationReport, ModelInspection } from './gguf-adapter';
import { downloadTextFile, type SarifReportingDescriptor } from './ovb-export';

/** Ocorrência SARIF v2.1.0 para uma verificação GGUF com falha. */
export interface GgufSarifResult {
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
    stage: string;
    modelDigestHex: string;
    bindingMode?: string;
  };
}

/** Documento SARIF v2.1.0 gerado para inspeção e atestação de modelos GGUF. */
export interface GgufSarifLog {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json';
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        informationUri: string;
        rules: SarifReportingDescriptor[];
      };
    };
    results: GgufSarifResult[];
    invocations: Array<{
      executionSuccessful: boolean;
      properties: {
        ok: boolean;
        path: string;
        bytes: number;
        digest_hex: string;
        header_ok: boolean;
        version: number | null;
        tensor_count: number | null;
        metadata_kv_count: number | null;
        binding_mode: string | null;
        attestation_verified: boolean | null;
      };
    }>;
  }>;
}

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

function fileNameFromPath(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

/** Deriva um nome de arquivo limpo para exportação local a partir do nome do modelo GGUF. */
export function buildGgufExportFilename(modelPath: string, suffix: string, ext: string): string {
  const stem = fileNameFromPath(modelPath)
    .replace(/\.gguf$/i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return `${stem || 'arkhe-gguf'}-${suffix}.${ext}`;
}

/** Serializa o relatório completo de inspeção e atestação GGUF em JSON indentado. */
export function formatGgufJson(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): string {
  return JSON.stringify(
    {
      schema: 'arkhe.gguf.verification.v1',
      ok: attestationReport ? attestationReport.ok : inspection.header.ok,
      inspection,
      attestation_report: attestationReport,
    },
    null,
    2,
  );
}

/**
 * Gera uma tabela CSV (RFC 4180) contendo o resumo do modelo GGUF e todas as
 * entradas de metadados KV extraídas.
 */
export function formatGgufCsv(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): string {
  const header = 'section,key,value_type,value,truncated';
  const rows: string[][] = [
    ['summary', 'path', 'string', inspection.path, 'false'],
    ['summary', 'bytes', 'uint64', String(inspection.bytes), 'false'],
    ['summary', 'digest_hex', 'sha256', inspection.digest_hex, 'false'],
    ['summary', 'header.ok', 'bool', String(inspection.header.ok), 'false'],
    [
      'summary',
      'header.version',
      'uint32',
      inspection.header.version !== null ? String(inspection.header.version) : '',
      'false',
    ],
    [
      'summary',
      'header.tensor_count',
      'int64',
      inspection.header.tensor_count !== null ? String(inspection.header.tensor_count) : '',
      'false',
    ],
    [
      'summary',
      'header.metadata_kv_count',
      'int64',
      inspection.header.metadata_kv_count !== null
        ? String(inspection.header.metadata_kv_count)
        : '',
      'false',
    ],
  ];

  if (attestationReport) {
    rows.push(
      ['attestation', 'ok', 'bool', String(attestationReport.ok), 'false'],
      ['attestation', 'binding_mode', 'string', attestationReport.binding_mode ?? '', 'false'],
      ['attestation', 'link.ok', 'bool', String(attestationReport.link?.ok ?? false), 'false'],
      ['attestation', 'sha256', 'bool', String(attestationReport.attestation.sha256), 'false'],
      [
        'attestation',
        'signature',
        'bool',
        String(attestationReport.attestation.signature),
        'false',
      ],
      [
        'attestation',
        'inclusion',
        'bool',
        String(attestationReport.attestation.inclusion),
        'false',
      ],
      ['attestation', 'quorum', 'bool', String(attestationReport.attestation.quorum), 'false'],
    );
  }

  for (const entry of inspection.metadata_entries ?? []) {
    rows.push(['metadata', entry.key, entry.value_type, entry.value, String(entry.truncated)]);
  }

  return [header, ...rows.map((cols) => cols.map(escapeCsvCell).join(','))].join('\r\n');
}

/**
 * Converte a inspeção e atestação GGUF em um documento SARIF v2.1.0 compatível
 * com pipelines de auditoria e CI, sem chamadas de rede.
 */
export function toGgufSarifLog(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  catalog: MessageCatalog = PT_BR,
): GgufSarifLog {
  void catalog;
  const rulesById = new Map<string, SarifReportingDescriptor>();
  const results: GgufSarifResult[] = [];
  const artifactUri = fileNameFromPath(inspection.path) || 'model.gguf';

  const addFinding = (
    ruleId: string,
    name: string,
    shortDescription: string,
    level: 'error' | 'warning',
    messageText: string,
    stage: string,
  ) => {
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name,
        shortDescription: { text: shortDescription },
        defaultConfiguration: { level },
      });
    }
    results.push({
      ruleId,
      level,
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
          },
        },
      ],
      properties: {
        stage,
        modelDigestHex: inspection.digest_hex,
        ...(attestationReport?.binding_mode ? { bindingMode: attestationReport.binding_mode } : {}),
      },
    });
  };

  if (!inspection.header.ok) {
    addFinding(
      'gguf.header.invalid',
      'gguf_header_invalid',
      'Invalid GGUF v2/v3 header',
      'error',
      inspection.header.error ?? 'Invalid GGUF header.',
      'header',
    );
  }

  if (inspection.metadata_error) {
    addFinding(
      'gguf.metadata.error',
      'gguf_metadata_error',
      'GGUF metadata parsing error',
      'warning',
      inspection.metadata_error,
      'metadata',
    );
  }

  if (attestationReport && !attestationReport.ok) {
    if (attestationReport.link && !attestationReport.link.ok) {
      addFinding(
        'gguf.attestation.digest_mismatch',
        'gguf_digest_mismatch',
        'Model SHA-256 digest does not match attestation',
        'error',
        attestationReport.link.error ??
          `Expected ${attestationReport.link.expected_hex}, computed ${attestationReport.link.computed_hex}`,
        'link',
      );
    }

    const stages: Array<{ key: 'sha256' | 'signature' | 'inclusion' | 'quorum'; desc: string }> = [
      { key: 'sha256', desc: 'Attestation SHA-256 digest verification failed' },
      { key: 'signature', desc: 'Attestation cryptographic signature verification failed' },
      { key: 'inclusion', desc: 'Attestation Merkle inclusion proof verification failed' },
      { key: 'quorum', desc: 'Attestation witness quorum verification failed' },
    ];

    for (const stage of stages) {
      if (!attestationReport.attestation[stage.key]) {
        addFinding(
          `gguf.attestation.${stage.key}`,
          `gguf_attestation_${stage.key}`,
          stage.desc,
          'error',
          attestationReport.attestation.error ?? attestationReport.error ?? stage.desc,
          stage.key,
        );
      }
    }

    if (results.length === 0) {
      addFinding(
        'gguf.attestation.failed',
        'gguf_attestation_failed',
        'GGUF attestation verification failed',
        'error',
        attestationReport.error ?? 'GGUF attestation rejected.',
        'attestation',
      );
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'arkhe-gguf-verifier',
            informationUri: 'https://github.com/rafael-arkhe/arkhe',
            rules: Array.from(rulesById.values()),
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              ok: attestationReport ? attestationReport.ok : inspection.header.ok,
              path: inspection.path,
              bytes: inspection.bytes,
              digest_hex: inspection.digest_hex,
              header_ok: inspection.header.ok,
              version: inspection.header.version,
              tensor_count: inspection.header.tensor_count,
              metadata_kv_count: inspection.header.metadata_kv_count,
              binding_mode: attestationReport?.binding_mode ?? null,
              attestation_verified: attestationReport ? attestationReport.ok : null,
            },
          },
        ],
      },
    ],
  };
}

/** Formata o documento SARIF v2.1.0 do modelo GGUF em JSON indentado. */
export function formatGgufSarif(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  catalog: MessageCatalog = PT_BR,
): string {
  return JSON.stringify(toGgufSarifLog(inspection, attestationReport, catalog), null, 2);
}

/** Baixa localmente o relatório GGUF em formato JSON sem chamadas de rede. */
export function downloadGgufJson(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): { filename: string; content: string } {
  const content = formatGgufJson(inspection, attestationReport);
  const filename = buildGgufExportFilename(inspection.path, 'report', 'json');
  downloadTextFile(filename, content, 'application/json;charset=utf-8');
  return { filename, content };
}

/** Baixa localmente os metadados e resumo GGUF em formato CSV sem chamadas de rede. */
export function downloadGgufCsv(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
): { filename: string; content: string } {
  const content = formatGgufCsv(inspection, attestationReport);
  const filename = buildGgufExportFilename(inspection.path, 'metadata', 'csv');
  downloadTextFile(filename, content, 'text/csv;charset=utf-8');
  return { filename, content };
}

/** Baixa localmente o relatório SARIF v2.1.0 do modelo GGUF sem chamadas de rede. */
export function downloadGgufSarif(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  catalog: MessageCatalog = PT_BR,
): { filename: string; content: string } {
  const content = formatGgufSarif(inspection, attestationReport, catalog);
  const filename = buildGgufExportFilename(inspection.path, 'audit', 'sarif');
  downloadTextFile(filename, content, 'application/sarif+json;charset=utf-8');
  return { filename, content };
}
