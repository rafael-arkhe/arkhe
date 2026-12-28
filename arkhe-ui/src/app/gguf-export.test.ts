// @vitest-environment node
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

import { describe, expect, it } from 'vitest';

import { EN, PT_BR, PT_PT } from '../i18n';
import type { GgufAttestationReport, ModelInspection } from './gguf-adapter';

import {
  DEMO_GGUF_ATTESTATION_JSON,
  DEMO_GGUF_DIGEST_HEX,
  DEMO_GGUF_FILENAME,
  DEMO_GGUF_TRUST_ROOT_JSON,
  getDemoGgufBytes,
} from './gguf-demo-fixture';
import {
  buildGgufExportFilename,
  formatGgufCsv,
  formatGgufJson,
  formatGgufSarif,
  type GgufEpistemicState,
  type GgufInferenceOutcome,
  type GgufJsonReport,
  resolveGgufTau,
  toGgufSarifLog,
} from './gguf-export';
import { initVerifyFromBytes } from './verify-adapter';

const require = createRequire(import.meta.url);
const WASM_PATH = require.resolve('@arkhe/verify-wasm/arkhe_verify_wasm_bg.wasm');
const verify = initVerifyFromBytes(readFileSync(WASM_PATH));

describe('GGUF WASM streaming, demo fixture, and export parity', () => {
  it('streams the bundled GGUF v3 demo fixture across arbitrary chunk sizes and verifies Ed25519 attestation in full_payload and streaming_digest modes', () => {
    const bytes = getDemoGgufBytes();
    const singlePass = verify.inspectGgufBytes(bytes);
    const chunkedPass = verify.inspectGgufBytes(bytes, 17);

    expect(chunkedPass).toEqual(singlePass);
    expect(singlePass.header.ok).toBe(true);
    expect(singlePass.header.version).toBe(3);
    expect(singlePass.header.tensor_count).toBe(4);
    expect(singlePass.header.metadata_kv_count).toBe(6);
    expect(singlePass.digest_hex).toBe(DEMO_GGUF_DIGEST_HEX);
    expect(singlePass.metadata_entries).toHaveLength(6);
    expect(singlePass.metadata_entries[0]).toEqual({
      key: 'general.architecture',
      value_type: 'string',
      value: 'llama',
      truncated: false,
    });

    // Full payload mode (<= 256 MiB)
    const fullReport = verify.verifyGgufAttestationDigest(
      singlePass.header,
      singlePass.digest_hex,
      singlePass.bytes,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );
    expect(fullReport.ok).toBe(true);
    expect(fullReport.binding_mode).toBe('full_payload');
    expect(fullReport.payload_is_model).toBe(true);
    expect(fullReport.link?.ok).toBe(true);
    expect(fullReport.attestation.ok).toBe(true);
    expect(fullReport.attestation.sha256).toBe(true);
    expect(fullReport.attestation.signature).toBe(true);
    expect(fullReport.attestation.inclusion).toBe(true);
    expect(fullReport.attestation.quorum).toBe(true);

    // Streaming digest mode (> 256 MiB)
    const streamingReport = verify.verifyGgufAttestationDigest(
      singlePass.header,
      singlePass.digest_hex,
      256 * 1024 * 1024 + 4096,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );
    expect(streamingReport.ok).toBe(true);
    expect(streamingReport.binding_mode).toBe('streaming_digest');
    expect(streamingReport.payload_is_model).toBe(false);
    expect(streamingReport.attestation.ok).toBe(true);

    // Tampered digest fails cleanly
    const failedReport = verify.verifyGgufAttestationDigest(
      singlePass.header,
      '00'.repeat(32),
      singlePass.bytes,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );
    expect(failedReport.ok).toBe(false);
    expect(failedReport.link?.ok).toBe(false);
  });

  it('exports valid JSON, RFC 4180 CSV, and SARIF v2.1.0 audit reports for both passing and failing GGUF models', () => {
    const bytes = getDemoGgufBytes();
    const stream = verify.inspectGgufBytes(bytes);
    const inspection = { path: DEMO_GGUF_FILENAME, ...stream };
    const verifiedReport = verify.verifyGgufAttestationDigest(
      stream.header,
      stream.digest_hex,
      stream.bytes,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );

    expect(buildGgufExportFilename('/models/llama-3.gguf', 'audit', 'sarif')).toBe(
      'llama-3-audit.sarif',
    );

    const parsedJson = JSON.parse(formatGgufJson(inspection, verifiedReport)) as {
      schema: string;
      ok: boolean;
      inspection: { digest_hex: string };
      attestation_report: { ok: boolean; binding_mode: string };
    };
    expect(parsedJson.schema).toBe('arkhe.gguf.verification.v1');
    expect(parsedJson.ok).toBe(true);
    expect(parsedJson.inspection.digest_hex).toBe(DEMO_GGUF_DIGEST_HEX);
    expect(parsedJson.attestation_report.binding_mode).toBe('full_payload');

    const csv = formatGgufCsv(inspection, verifiedReport);
    const lines = csv.split('\r\n');
    expect(lines[0]).toBe('section,key,value_type,value,truncated');
    expect(csv).toContain(`summary,digest_hex,sha256,${DEMO_GGUF_DIGEST_HEX},false`);
    expect(csv).toContain('metadata,general.architecture,string,llama,false');
    expect(csv).toContain('attestation,binding_mode,string,full_payload,false');

    const passSarif = toGgufSarifLog(inspection, verifiedReport);
    expect(passSarif.version).toBe('2.1.0');
    expect(passSarif.runs[0].tool.driver.name).toBe('arkhe-gguf-verifier');
    expect(passSarif.runs[0].results).toHaveLength(0);
    expect(passSarif.runs[0].invocations[0].properties.ok).toBe(true);

    // Failing attestation produces SARIF error findings
    const failedReport = verify.verifyGgufAttestationDigest(
      stream.header,
      'ff'.repeat(32),
      stream.bytes,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );
    const failSarif = JSON.parse(formatGgufSarif(inspection, failedReport)) as ReturnType<
      typeof toGgufSarifLog
    >;
    expect(failSarif.runs[0].invocations[0].properties.ok).toBe(false);
    expect(failSarif.runs[0].results.length).toBeGreaterThan(0);
    expect(
      failSarif.runs[0].results.some((r) => r.ruleId === 'gguf.attestation.digest_mismatch'),
    ).toBe(true);
  });

  it('localizes GGUF SARIF rule descriptions and fallback messages in pt-BR by default and honors explicit PT_BR, PT_PT, and EN catalogs', () => {
    const brokenHeader = {
      ok: false,
      magic_ok: false,
      version: null,
      tensor_count: null,
      metadata_kv_count: null,
      available_bytes: 128,
      error: null,
    };

    const brokenInspection: ModelInspection = {
      path: '/models/corrupted.gguf',
      bytes: 128,
      digest_hex: 'aa'.repeat(32),
      header: brokenHeader,
      metadata_entries: [],
      metadata_truncated: false,
      metadata_error: 'Truncated KV table',
    };

    const failedAttestation: GgufAttestationReport = {
      ok: false,
      header: brokenHeader,
      model_digest_hex: 'aa'.repeat(32),
      declared_payload_digest_hex: '11'.repeat(32),
      binding_mode: 'streaming_digest',
      payload_is_model: false,
      link: {
        ok: false,
        expected_hex: '11'.repeat(32),
        computed_hex: 'aa'.repeat(32),
        error: null,
      },
      attestation: {
        ok: false,
        sha256: false,
        signature: false,
        inclusion: false,
        quorum: false,
        error: null,
      },
      error: null,
    };

    // Default (PT_BR) and explicit PT_BR must emit localized pt-BR text without English strings.
    const defaultSarif = toGgufSarifLog(brokenInspection, failedAttestation);
    const explicitPtBrSarif = JSON.parse(
      formatGgufSarif(brokenInspection, failedAttestation, PT_BR),
    ) as ReturnType<typeof toGgufSarifLog>;
    expect(explicitPtBrSarif).toEqual(defaultSarif);

    const ptBrRaw = JSON.stringify(defaultSarif);
    expect(ptBrRaw).not.toContain('Invalid GGUF');
    expect(ptBrRaw).not.toContain('Model SHA-256 digest does not match attestation');
    expect(ptBrRaw).not.toMatch(/Attestation .+ verification failed/);
    expect(ptBrRaw).not.toContain('GGUF metadata parsing error');

    const ptBrRules = new Map(defaultSarif.runs[0].tool.driver.rules.map((r) => [r.id, r]));
    expect(ptBrRules.get('gguf.header.invalid')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.headerInvalidShortDescription,
    );
    expect(ptBrRules.get('gguf.metadata.error')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.metadataErrorShortDescription,
    );
    expect(ptBrRules.get('gguf.attestation.digest_mismatch')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.digestMismatchShortDescription,
    );
    expect(ptBrRules.get('gguf.attestation.sha256')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.stageFailed.sha256,
    );
    expect(ptBrRules.get('gguf.attestation.signature')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.stageFailed.signature,
    );
    expect(ptBrRules.get('gguf.attestation.inclusion')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.stageFailed.inclusion,
    );
    expect(ptBrRules.get('gguf.attestation.quorum')?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.stageFailed.quorum,
    );

    const ptBrResults = new Map(defaultSarif.runs[0].results.map((r) => [r.ruleId, r]));
    expect(ptBrResults.get('gguf.header.invalid')?.message.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.headerInvalidFallback,
    );
    expect(ptBrResults.get('gguf.attestation.digest_mismatch')?.message.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.digestMismatchFallback('11'.repeat(32), 'aa'.repeat(32)),
    );
    expect(ptBrResults.get('gguf.attestation.signature')?.message.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.stageFailed.signature,
    );

    // Generic fallback rule (gguf.attestation.failed) when no sub-stage failed
    const validHeader = {
      ok: true,
      magic_ok: true,
      version: 3,
      tensor_count: 1,
      metadata_kv_count: 1,
      available_bytes: 128,
      error: null,
    };
    const validHeaderInspection: ModelInspection = {
      ...brokenInspection,
      header: validHeader,
      metadata_error: null,
    };
    const genericFailedReport: GgufAttestationReport = {
      ok: false,
      header: validHeader,
      model_digest_hex: 'aa'.repeat(32),
      declared_payload_digest_hex: 'aa'.repeat(32),
      binding_mode: 'full_payload',
      payload_is_model: true,
      link: { ok: true, expected_hex: 'aa'.repeat(32), computed_hex: 'aa'.repeat(32), error: null },
      attestation: {
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      },
      error: null,
    };
    const genericPtBr = toGgufSarifLog(validHeaderInspection, genericFailedReport, PT_BR);
    expect(genericPtBr.runs[0].tool.driver.rules[0]?.shortDescription.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.attestationFailedShortDescription,
    );
    expect(genericPtBr.runs[0].results[0]?.message.text).toBe(
      PT_BR.app.ggufWorkbench.sarif.attestationFailedFallback,
    );

    // Explicit EN catalog
    const enSarif = toGgufSarifLog(brokenInspection, failedAttestation, EN);
    const enRules = new Map(enSarif.runs[0].tool.driver.rules.map((r) => [r.id, r]));
    expect(enRules.get('gguf.header.invalid')?.shortDescription.text).toBe(
      EN.app.ggufWorkbench.sarif.headerInvalidShortDescription,
    );
    expect(enRules.get('gguf.attestation.digest_mismatch')?.shortDescription.text).toBe(
      EN.app.ggufWorkbench.sarif.digestMismatchShortDescription,
    );
    expect(enRules.get('gguf.attestation.quorum')?.shortDescription.text).toBe(
      EN.app.ggufWorkbench.sarif.stageFailed.quorum,
    );

    // Explicit PT_PT catalog
    const ptPtSarif = JSON.parse(
      formatGgufSarif(brokenInspection, failedAttestation, PT_PT),
    ) as ReturnType<typeof toGgufSarifLog>;
    const ptPtRules = new Map(ptPtSarif.runs[0].tool.driver.rules.map((r) => [r.id, r]));
    expect(ptPtRules.get('gguf.attestation.digest_mismatch')?.shortDescription.text).toBe(
      PT_PT.app.ggufWorkbench.sarif.digestMismatchShortDescription,
    );
  });

  it('exports epistemic_state REPORTADO for unattested header-valid models and CONFIRMADO only when attestation passes across JSON, CSV, and SARIF', () => {
    const bytes = getDemoGgufBytes();
    const stream = verify.inspectGgufBytes(bytes);
    const inspection: ModelInspection = { path: DEMO_GGUF_FILENAME, ...stream };
    const verifiedReport = verify.verifyGgufAttestationDigest(
      stream.header,
      stream.digest_hex,
      stream.bytes,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );
    const failedReport = verify.verifyGgufAttestationDigest(
      stream.header,
      'ff'.repeat(32),
      stream.bytes,
      DEMO_GGUF_ATTESTATION_JSON,
      DEMO_GGUF_TRUST_ROOT_JSON,
    );

    // 1. Unattested header-valid model => REPORTADO (never CONFIRMADO), cryptographically_verified: false
    const unattestedTau = resolveGgufTau(inspection, null);
    expect(unattestedTau).toEqual({
      tau: 'REPORTADO',
      degraded: false,
      reason: 'header-valid',
      cryptographically_verified: false,
    });

    const unattestedJson = JSON.parse(formatGgufJson(inspection, null)) as GgufJsonReport;
    expect(unattestedJson.ok).toBe(true);
    expect(unattestedJson.epistemic_state).toEqual(unattestedTau);
    expect(unattestedJson.epistemic_state.tau).toBe('REPORTADO');
    expect(unattestedJson.epistemic_state.cryptographically_verified).toBe(false);

    const unattestedWithMetadataError = JSON.parse(
      formatGgufJson({ ...inspection, metadata_error: 'Truncated KV table' }, null),
    ) as GgufJsonReport;
    expect(unattestedWithMetadataError.ok).toBe(true);
    expect(unattestedWithMetadataError.epistemic_state).toEqual({
      tau: 'HIPÓTESE',
      degraded: true,
      reason: 'attention',
      cryptographically_verified: false,
    });

    const invalidHeader = JSON.parse(
      formatGgufJson(
        {
          ...inspection,
          header: { ...inspection.header, ok: false, magic_ok: false, error: 'Bad magic' },
        },
        null,
      ),
    ) as GgufJsonReport;
    expect(invalidHeader.ok).toBe(false);
    expect(invalidHeader.epistemic_state).toEqual({
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: 'runtime-error',
      cryptographically_verified: false,
    });

    const unattestedCsv = formatGgufCsv(inspection, null);
    expect(unattestedCsv).toContain('epistemic,tau,string,REPORTADO,false');
    expect(unattestedCsv).toContain('epistemic,degraded,bool,false,false');
    expect(unattestedCsv).toContain('epistemic,reason,string,header-valid,false');
    expect(unattestedCsv).toContain('epistemic,cryptographically_verified,bool,false,false');

    const unattestedSarif = toGgufSarifLog(inspection, null);
    expect(unattestedSarif.runs[0].properties).toEqual({
      epistemicTau: 'REPORTADO',
      epistemicDegraded: false,
      epistemicReason: 'header-valid',
      cryptographicallyVerified: false,
    });
    expect(
      unattestedSarif.runs[0].results.some(
        (r) => r.ruleId === 'gguf.attestation.unattested' && r.level === 'note',
      ),
    ).toBe(true);

    // 2. Verified attestation => CONFIRMADO, cryptographically_verified: true, no unattested note
    const verifiedTau = resolveGgufTau(inspection, verifiedReport);
    expect(verifiedTau).toEqual({
      tau: 'CONFIRMADO',
      degraded: false,
      reason: 'verified',
      cryptographically_verified: true,
    });

    const verifiedJson = JSON.parse(formatGgufJson(inspection, verifiedReport)) as GgufJsonReport;
    expect(verifiedJson.ok).toBe(true);
    expect(verifiedJson.epistemic_state).toEqual(verifiedTau);

    const verifiedCsv = formatGgufCsv(inspection, verifiedReport);
    expect(verifiedCsv).toContain('epistemic,tau,string,CONFIRMADO,false');
    expect(verifiedCsv).toContain('epistemic,degraded,bool,false,false');
    expect(verifiedCsv).toContain('epistemic,cryptographically_verified,bool,true,false');

    const verifiedSarif = toGgufSarifLog(inspection, verifiedReport);
    expect(verifiedSarif.runs[0].properties).toEqual({
      epistemicTau: 'CONFIRMADO',
      epistemicDegraded: false,
      epistemicReason: 'verified',
      cryptographicallyVerified: true,
    });
    expect(
      verifiedSarif.runs[0].results.some((r) => r.ruleId === 'gguf.attestation.unattested'),
    ).toBe(false);

    // 3. Failing attestation => NÃO ENCONTRADO, degraded: true
    const failedJson = JSON.parse(formatGgufJson(inspection, failedReport)) as GgufJsonReport;
    expect(failedJson.ok).toBe(false);
    expect(failedJson.epistemic_state).toEqual({
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: 'failed',
      cryptographically_verified: false,
    });
    expect(formatGgufCsv(inspection, failedReport)).toContain(
      'epistemic,tau,string,NÃO ENCONTRADO,false',
    );
    expect(formatGgufCsv(inspection, failedReport)).toContain('epistemic,degraded,bool,true,false');
    expect(toGgufSarifLog(inspection, failedReport).runs[0].properties).toMatchObject({
      epistemicTau: 'NÃO ENCONTRADO',
      epistemicDegraded: true,
      epistemicReason: 'failed',
      cryptographicallyVerified: false,
    });

    // 4. Calibrated abstention outcome => HIPÓTESE (HOLD), degraded: false
    const abstentionOutcome: GgufInferenceOutcome = {
      kind: 'calibrated_abstention',
      ruleChange: {
        ruleId: 'policy.max-quant-drift',
        reason: 'Política de quantização alterada em tempo real',
        holdLabel: 'HOLD',
      },
    };
    const abstentionJson = JSON.parse(
      formatGgufJson(inspection, verifiedReport, abstentionOutcome),
    ) as {
      epistemic_state: GgufEpistemicState;
    };
    expect(abstentionJson.epistemic_state).toEqual({
      tau: 'HIPÓTESE',
      degraded: false,
      note: 'HOLD',
      reason: 'calibrated-abstention',
      cryptographically_verified: false,
    });
    expect(formatGgufCsv(inspection, verifiedReport, abstentionOutcome)).toContain(
      'epistemic,tau,string,HIPÓTESE,false',
    );
    expect(formatGgufCsv(inspection, verifiedReport, abstentionOutcome)).toContain(
      'epistemic,note,string,HOLD,false',
    );
    expect(
      toGgufSarifLog(inspection, verifiedReport, PT_BR, abstentionOutcome).runs[0].properties,
    ).toEqual({
      epistemicTau: 'HIPÓTESE',
      epistemicDegraded: false,
      epistemicReason: 'calibrated-abstention',
      cryptographicallyVerified: false,
      epistemicNote: 'HOLD',
    });

    // 5. Runtime error outcome => NÃO ENCONTRADO, degraded: true
    const runtimeErrorOutcome: GgufInferenceOutcome = {
      kind: 'runtime_error',
      error: {
        diagnosticCode: 'GGUF_RUNTIME_FAULT',
        message: 'Falha de execução no runtime GGUF',
      },
    };
    const runtimeErrJson = JSON.parse(
      formatGgufJson(inspection, verifiedReport, runtimeErrorOutcome),
    ) as {
      epistemic_state: GgufEpistemicState;
    };
    expect(runtimeErrJson.epistemic_state).toEqual({
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      reason: 'runtime-error',
      cryptographically_verified: false,
    });
    expect(
      toGgufSarifLog(inspection, verifiedReport, PT_BR, runtimeErrorOutcome).runs[0].properties,
    ).toMatchObject({
      epistemicTau: 'NÃO ENCONTRADO',
      epistemicDegraded: true,
      epistemicReason: 'runtime-error',
      cryptographicallyVerified: false,
    });
  });
});
