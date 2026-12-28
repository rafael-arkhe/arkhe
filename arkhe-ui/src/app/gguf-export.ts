import type { Tau } from '../cockpit/rules';
import { type MessageCatalog, PT_BR } from '../i18n';
import { downloadTextFile } from './browser-io';
import type { GgufAttestationReport, ModelInspection } from './gguf-adapter';
import type { SarifReportingDescriptor } from './ovb-export';

/**
 * Classificação discriminada do resultado de inferência/avaliação no Workbench GGUF,
 * separando conclusão normal, abstenção calibrada por mudança de regra e erro técnico.
 */
export type InferenceOutcomeKind = 'completed' | 'calibrated_abstention' | 'runtime_error';

/**
 * Metadados da regra alterada em tempo real que acionou abstenção calibrada segura.
 */
export interface GgufRuleChangeMetadata {
  /** Identificador estável da regra ou política alterada. */
  ruleId: string;
  /** Versão ou revisão da regra após a mudança (opcional). */
  ruleVersion?: string;
  /** Motivo legível explicando a abstenção calibrada após mudança de regra. */
  reason: string;
  /** Instante ISO-8601 em que a mudança de regra foi detectada (opcional). */
  changedAt?: string;
  /** Rótulo auxiliar de retenção epistêmica exibido junto a τ: HIPÓTESE. */
  holdLabel?: 'HOLD';
}

/**
 * Metadados diagnósticos de uma falha técnica de execução no runtime GGUF.
 */
export interface GgufRuntimeErrorMetadata {
  /** Código diagnóstico estável da falha técnica (ex.: `GGUF_HEADER_INVALID`). */
  diagnosticCode: string;
  /** Mensagem técnica da falha de execução. */
  message: string;
}

/**
 * Resultado discriminado da avaliação/inferência GGUF na sessão atual.
 */
export type GgufInferenceOutcome =
  | {
      kind: 'completed';
    }
  | {
      kind: 'calibrated_abstention';
      ruleChange: GgufRuleChangeMetadata;
    }
  | {
      kind: 'runtime_error';
      error: GgufRuntimeErrorMetadata;
    };

/** Causa canônica que determinou o rótulo epistêmico τ de uma inspeção/atestação GGUF. */
export type GgufEpistemicReason =
  | 'verified'
  | 'stale'
  | 'header-valid'
  | 'attention'
  | 'calibrated-abstention'
  | 'runtime-error'
  | 'failed';

/** Estado epistêmico canônico τ propagado para UI e exportações GGUF (JSON, CSV e SARIF). */
export interface GgufEpistemicState {
  readonly tau: Tau;
  readonly degraded: boolean;
  readonly note?: string;
  readonly reason: GgufEpistemicReason;
  readonly cryptographically_verified: boolean;
}

/** Documento JSON de verificação GGUF serializado por `formatGgufJson`. */
export interface GgufJsonReport {
  schema: 'arkhe.gguf.verification.v1';
  ok: boolean;
  epistemic_state: GgufEpistemicState;
  inspection: ModelInspection;
  attestation_report: GgufAttestationReport | null;
}

/**
 * Resolve o estado epistêmico canônico τ para um modelo GGUF a partir da inspeção,
 * do relatório de atestação (quando presente), do desfecho de inferência e do estado de obsolescência.
 */
export function resolveGgufTau(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  inferenceOutcome: GgufInferenceOutcome | null = null,
  isStale = false,
): GgufEpistemicState {
  if (inferenceOutcome?.kind === 'calibrated_abstention') {
    return {
      tau: 'HIPÓTESE',
      degraded: false,
      note: inferenceOutcome.ruleChange.holdLabel ?? 'HOLD',
      reason: 'calibrated-abstention',
      cryptographically_verified: false,
    };
  }
  if (inferenceOutcome?.kind === 'runtime_error' || !inspection.header.ok) {
    return {
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: 'runtime-error',
      cryptographically_verified: false,
    };
  }
  if (attestationReport !== null) {
    if (isStale) {
      return {
        tau: 'HIPÓTESE',
        degraded: true,
        reason: 'stale',
        cryptographically_verified: false,
      };
    }
    if (attestationReport.ok) {
      return {
        tau: 'CONFIRMADO',
        degraded: false,
        reason: 'verified',
        cryptographically_verified: true,
      };
    }
    return {
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: 'failed',
      cryptographically_verified: false,
    };
  }
  if (inspection.metadata_error) {
    return {
      tau: 'HIPÓTESE',
      degraded: true,
      reason: 'attention',
      cryptographically_verified: false,
    };
  }
  return {
    tau: 'REPORTADO',
    degraded: false,
    reason: 'header-valid',
    cryptographically_verified: false,
  };
}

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
    properties: {
      epistemicTau: Tau;
      epistemicDegraded: boolean;
      epistemicReason: GgufEpistemicReason;
      cryptographicallyVerified: boolean;
      epistemicNote?: string;
    };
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
  inferenceOutcome: GgufInferenceOutcome | null = null,
): string {
  const epistemicState = resolveGgufTau(inspection, attestationReport, inferenceOutcome);
  const payload: GgufJsonReport = {
    schema: 'arkhe.gguf.verification.v1',
    ok: attestationReport ? attestationReport.ok : inspection.header.ok,
    epistemic_state: epistemicState,
    inspection,
    attestation_report: attestationReport,
  };
  return JSON.stringify(payload, null, 2);
}

/**
 * Gera uma tabela CSV (RFC 4180) contendo o resumo do modelo GGUF e todas as
 * entradas de metadados KV extraídas.
 */
export function formatGgufCsv(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  inferenceOutcome: GgufInferenceOutcome | null = null,
): string {
  const epistemicState = resolveGgufTau(inspection, attestationReport, inferenceOutcome);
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
    ['epistemic', 'tau', 'string', epistemicState.tau, 'false'],
    ['epistemic', 'degraded', 'bool', String(epistemicState.degraded), 'false'],
    ['epistemic', 'reason', 'string', epistemicState.reason, 'false'],
    [
      'epistemic',
      'cryptographically_verified',
      'bool',
      String(epistemicState.cryptographically_verified),
      'false',
    ],
    ...(epistemicState.note !== undefined
      ? [['epistemic', 'note', 'string', epistemicState.note, 'false']]
      : []),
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
  inferenceOutcome: GgufInferenceOutcome | null = null,
): GgufSarifLog {
  const epistemicState = resolveGgufTau(inspection, attestationReport, inferenceOutcome);
  const sarifMessages = catalog.app.ggufWorkbench.sarif;
  const rulesById = new Map<string, SarifReportingDescriptor>();
  const results: GgufSarifResult[] = [];
  const artifactUri = fileNameFromPath(inspection.path) || 'model.gguf';

  const addFinding = (
    ruleId: string,
    name: string,
    shortDescription: string,
    level: 'error' | 'warning' | 'note',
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
      sarifMessages.headerInvalidShortDescription,
      'error',
      inspection.header.error ?? sarifMessages.headerInvalidFallback,
      'header',
    );
  }

  if (inspection.metadata_error) {
    addFinding(
      'gguf.metadata.error',
      'gguf_metadata_error',
      sarifMessages.metadataErrorShortDescription,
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
        sarifMessages.digestMismatchShortDescription,
        'error',
        attestationReport.link.error ??
          sarifMessages.digestMismatchFallback(
            attestationReport.link.expected_hex,
            attestationReport.link.computed_hex,
          ),
        'link',
      );
    }

    const stages: Array<{ key: 'sha256' | 'signature' | 'inclusion' | 'quorum'; desc: string }> = [
      { key: 'sha256', desc: sarifMessages.stageFailed.sha256 },
      { key: 'signature', desc: sarifMessages.stageFailed.signature },
      { key: 'inclusion', desc: sarifMessages.stageFailed.inclusion },
      { key: 'quorum', desc: sarifMessages.stageFailed.quorum },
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
        sarifMessages.attestationFailedShortDescription,
        'error',
        attestationReport.error ?? sarifMessages.attestationFailedFallback,
        'attestation',
      );
    }
  }

  if (attestationReport === null) {
    addFinding(
      'gguf.attestation.unattested',
      'gguf_attestation_unattested',
      sarifMessages.unattestedShortDescription,
      'note',
      sarifMessages.unattestedMessage,
      'attestation',
    );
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
        properties: {
          epistemicTau: epistemicState.tau,
          epistemicDegraded: epistemicState.degraded,
          epistemicReason: epistemicState.reason,
          cryptographicallyVerified: epistemicState.cryptographically_verified,
          ...(epistemicState.note !== undefined ? { epistemicNote: epistemicState.note } : {}),
        },
      },
    ],
  };
}

/** Formata o documento SARIF v2.1.0 do modelo GGUF em JSON indentado. */
export function formatGgufSarif(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  catalog: MessageCatalog = PT_BR,
  inferenceOutcome: GgufInferenceOutcome | null = null,
): string {
  return JSON.stringify(
    toGgufSarifLog(inspection, attestationReport, catalog, inferenceOutcome),
    null,
    2,
  );
}

/** Baixa localmente o relatório GGUF em formato JSON sem chamadas de rede. */
export function downloadGgufJson(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  inferenceOutcome: GgufInferenceOutcome | null = null,
): { filename: string; content: string } {
  const content = formatGgufJson(inspection, attestationReport, inferenceOutcome);
  const filename = buildGgufExportFilename(inspection.path, 'report', 'json');
  downloadTextFile(filename, content, 'application/json;charset=utf-8');
  return { filename, content };
}

/** Baixa localmente os metadados e resumo GGUF em formato CSV sem chamadas de rede. */
export function downloadGgufCsv(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  inferenceOutcome: GgufInferenceOutcome | null = null,
): { filename: string; content: string } {
  const content = formatGgufCsv(inspection, attestationReport, inferenceOutcome);
  const filename = buildGgufExportFilename(inspection.path, 'metadata', 'csv');
  downloadTextFile(filename, content, 'text/csv;charset=utf-8');
  return { filename, content };
}

/** Baixa localmente o relatório SARIF v2.1.0 do modelo GGUF sem chamadas de rede. */
export function downloadGgufSarif(
  inspection: ModelInspection,
  attestationReport: GgufAttestationReport | null = null,
  catalog: MessageCatalog = PT_BR,
  inferenceOutcome: GgufInferenceOutcome | null = null,
): { filename: string; content: string } {
  const content = formatGgufSarif(inspection, attestationReport, catalog, inferenceOutcome);
  const filename = buildGgufExportFilename(inspection.path, 'audit', 'sarif');
  downloadTextFile(filename, content, 'application/sarif+json;charset=utf-8');
  return { filename, content };
}
