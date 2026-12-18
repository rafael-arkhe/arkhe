// @vitest-environment node
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

import { describe, expect, it } from 'vitest';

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
});
