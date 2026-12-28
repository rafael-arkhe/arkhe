/**
 * Contrato e verificador offline fail-closed para pacotes de replicação
 * independente de terceiros no `DesktopApp`.
 */
import {
  Badge,
  Button,
  type CanonicalTauLabel,
  createEpistemicTauRecord,
  EpistemicTauBadge,
  type EpistemicTauRecord,
  Input,
  Textarea,
} from '@arkhe/ui';
import { useCallback, useEffect, useRef, useState } from 'react';

import type { WasmState } from './verification/shared-ui';
import type { VerifyApi } from './verify-adapter';

export type OfflineReplicationSignatureStatus = 'valid' | 'invalid' | 'missing';

export type OfflineReplicationTau = CanonicalTauLabel;

export type OfflineReplicationComponent = 'signature' | 'model' | 'harness' | 'seeds';

export interface OfflineReplicationExpectedHashes {
  modelHash: string;
  harnessHash: string;
  seedsHash: string;
}

export interface OfflineReplicationBundle {
  bundleId?: string;
  modelHash: string;
  harnessHash: string;
  seedsHash: string;
  attestation?: Record<string, unknown> | string | null;
  signature?: string | null;
}

export interface OfflineReplicationVerificationResult {
  valid: boolean;
  modelHashMatch: boolean;
  harnessHashMatch: boolean;
  seedsHashMatch: boolean;
  signatureStatus: OfflineReplicationSignatureStatus;
  tau: OfflineReplicationTau;
  epistemicState: EpistemicTauRecord;
  promotionBlocked: boolean;
  mismatchedComponents: readonly OfflineReplicationComponent[];
  error: string | null;
}

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

const COMPONENT_LABELS_PT_BR: Record<OfflineReplicationComponent, string> = {
  signature: 'assinatura',
  model: 'hash do modelo',
  harness: 'hash do harness',
  seeds: 'hash das seeds',
};

function normalizeSha256Hex(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  return SHA256_HEX_RE.test(normalized) ? normalized : null;
}

function hashesEqualStrict(actual: unknown, expected: unknown): boolean {
  const actualHex = normalizeSha256Hex(actual);
  const expectedHex = normalizeSha256Hex(expected);
  if (actualHex === null || expectedHex === null) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < actualHex.length; i += 1) {
    diff |= actualHex.charCodeAt(i) ^ expectedHex.charCodeAt(i);
  }
  return diff === 0;
}

function readBundleHashField(
  record: Record<string, unknown>,
  camelKey: string,
  snakeKey: string,
): unknown {
  if (typeof record[camelKey] === 'string') return record[camelKey];
  if (typeof record[snakeKey] === 'string') return record[snakeKey];
  const hashesObj =
    record.hashes && typeof record.hashes === 'object' && !Array.isArray(record.hashes)
      ? (record.hashes as Record<string, unknown>)
      : null;
  if (hashesObj) {
    if (typeof hashesObj[camelKey] === 'string') return hashesObj[camelKey];
    if (typeof hashesObj[snakeKey] === 'string') return hashesObj[snakeKey];
    const shortKey = camelKey.replace(/Hash$/, '');
    if (typeof hashesObj[shortKey] === 'string') return hashesObj[shortKey];
  }
  return undefined;
}

function hasNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function extractSignedAttestationJson(record: Record<string, unknown>): string | null {
  const rawAttestation = record.attestation;
  const rawSignature =
    record.signature ?? record.signature_hex ?? record.signatureHex ?? record.sig;

  if (typeof rawAttestation === 'string') {
    const trimmed = rawAttestation.trim();
    if (trimmed.length === 0) return null;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const attObj = parsed as Record<string, unknown>;
        const embeddedSig =
          attObj.signature ?? attObj.signature_hex ?? attObj.signatureHex ?? attObj.sig;
        if (!hasNonEmptyString(embeddedSig) && !hasNonEmptyString(rawSignature)) {
          return null;
        }
      }
      return trimmed;
    } catch {
      return null;
    }
  }

  if (rawAttestation && typeof rawAttestation === 'object' && !Array.isArray(rawAttestation)) {
    const attObj = rawAttestation as Record<string, unknown>;
    const embeddedSig =
      attObj.signature ?? attObj.signature_hex ?? attObj.signatureHex ?? attObj.sig;
    if (!hasNonEmptyString(embeddedSig) && !hasNonEmptyString(rawSignature)) {
      return null;
    }
    if (!hasNonEmptyString(embeddedSig) && hasNonEmptyString(rawSignature)) {
      return JSON.stringify({ ...attObj, signature_hex: rawSignature.trim() });
    }
    return JSON.stringify(attObj);
  }

  if (hasNonEmptyString(rawSignature)) {
    return JSON.stringify({
      bundle_id: typeof record.bundleId === 'string' ? record.bundleId : record.bundle_id,
      model_hash: readBundleHashField(record, 'modelHash', 'model_hash'),
      harness_hash: readBundleHashField(record, 'harnessHash', 'harness_hash'),
      seeds_hash: readBundleHashField(record, 'seedsHash', 'seeds_hash'),
      signature_hex: rawSignature.trim(),
    });
  }

  return null;
}

function formatMismatchError(
  signatureStatus: OfflineReplicationSignatureStatus,
  mismatched: readonly OfflineReplicationComponent[],
  signatureDetail: string | null,
): string {
  const parts: string[] = [];
  for (const component of mismatched) {
    if (component === 'signature') {
      if (signatureStatus === 'missing') {
        parts.push('assinatura ausente');
      } else {
        parts.push(
          signatureDetail ? `assinatura inválida (${signatureDetail})` : 'assinatura inválida',
        );
      }
    } else {
      parts.push(`divergência em ${COMPONENT_LABELS_PT_BR[component]}`);
    }
  }
  return `Promoção bloqueada (fail-closed): ${parts.join('; ')}.`;
}

/**
 * Executa verificação criptográfica e de integridade 100% offline (sem rede)
 * para um pacote de replicação independente usando `wasm.api`.
 *
 * Emite `tau: 'CONFIRMADO'` exclusivamente quando a assinatura é validada pelo
 * verificador WASM e os hashes SHA-256 de modelo, harness e seeds conferem.
 */
export async function verifyOfflineReplicationBundle(
  bundleJson: string,
  expectedHashes: OfflineReplicationExpectedHashes,
  trustRootJson: string,
  verifyApi: VerifyApi | null,
): Promise<OfflineReplicationVerificationResult> {
  if (bundleJson.trim().length === 0) {
    const error = 'Promoção bloqueada (fail-closed): pacote de replicação JSON vazio.';
    const epistemicState = createEpistemicTauRecord({
      state: 'INDETERMINATE',
      justificationPtBr: error,
      provenance: {
        source: 'offline-replication',
        cryptographicallyVerified: false,
      },
    });
    return {
      valid: false,
      modelHashMatch: false,
      harnessHashMatch: false,
      seedsHashMatch: false,
      signatureStatus: 'missing',
      tau: epistemicState.canonicalTau,
      epistemicState,
      promotionBlocked: true,
      mismatchedComponents: ['signature', 'model', 'harness', 'seeds'],
      error,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bundleJson);
  } catch {
    const error = 'Promoção bloqueada (fail-closed): JSON do pacote de replicação inválido.';
    const epistemicState = createEpistemicTauRecord({
      state: 'NAO_DEMONSTRADO',
      justificationPtBr: error,
      provenance: {
        source: 'offline-replication',
        cryptographicallyVerified: false,
      },
    });
    return {
      valid: false,
      modelHashMatch: false,
      harnessHashMatch: false,
      seedsHashMatch: false,
      signatureStatus: 'missing',
      tau: epistemicState.canonicalTau,
      epistemicState,
      promotionBlocked: true,
      mismatchedComponents: ['signature', 'model', 'harness', 'seeds'],
      error,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const error =
      'Promoção bloqueada (fail-closed): o pacote de replicação deve ser um objeto JSON.';
    const epistemicState = createEpistemicTauRecord({
      state: 'NAO_DEMONSTRADO',
      justificationPtBr: error,
      provenance: {
        source: 'offline-replication',
        cryptographicallyVerified: false,
      },
    });
    return {
      valid: false,
      modelHashMatch: false,
      harnessHashMatch: false,
      seedsHashMatch: false,
      signatureStatus: 'missing',
      tau: epistemicState.canonicalTau,
      epistemicState,
      promotionBlocked: true,
      mismatchedComponents: ['signature', 'model', 'harness', 'seeds'],
      error,
    };
  }

  const record = parsed as Record<string, unknown>;
  const modelHashMatch = hashesEqualStrict(
    readBundleHashField(record, 'modelHash', 'model_hash'),
    expectedHashes.modelHash,
  );
  const harnessHashMatch = hashesEqualStrict(
    readBundleHashField(record, 'harnessHash', 'harness_hash'),
    expectedHashes.harnessHash,
  );
  const seedsHashMatch = hashesEqualStrict(
    readBundleHashField(record, 'seedsHash', 'seeds_hash'),
    expectedHashes.seedsHash,
  );

  const attestationJson = extractSignedAttestationJson(record);
  let signatureStatus: OfflineReplicationSignatureStatus = 'missing';
  let signatureDetail: string | null = null;

  if (attestationJson === null) {
    signatureStatus = 'missing';
  } else if (verifyApi === null) {
    signatureStatus = 'invalid';
    signatureDetail = 'verificador WASM indisponível';
  } else {
    try {
      const report = await verifyApi.verifyAttestation(attestationJson, trustRootJson);
      if (report.ok && report.signature) {
        signatureStatus = 'valid';
      } else {
        signatureStatus = 'invalid';
        signatureDetail = report.error;
      }
    } catch (error: unknown) {
      signatureStatus = 'invalid';
      signatureDetail = error instanceof Error ? error.message : String(error);
    }
  }

  const mismatchedComponents: OfflineReplicationComponent[] = [];
  if (signatureStatus !== 'valid') mismatchedComponents.push('signature');
  if (!modelHashMatch) mismatchedComponents.push('model');
  if (!harnessHashMatch) mismatchedComponents.push('harness');
  if (!seedsHashMatch) mismatchedComponents.push('seeds');

  const valid = signatureStatus === 'valid' && modelHashMatch && harnessHashMatch && seedsHashMatch;
  const mismatchError = valid
    ? null
    : formatMismatchError(signatureStatus, mismatchedComponents, signatureDetail);
  const wasmUnavailable = attestationJson !== null && verifyApi === null;
  const workloadId =
    typeof record.bundleId === 'string'
      ? record.bundleId
      : typeof record.bundle_id === 'string'
        ? record.bundle_id
        : null;
  const receiptDigest = normalizeSha256Hex(readBundleHashField(record, 'modelHash', 'model_hash'));
  const epistemicState = createEpistemicTauRecord({
    state: valid ? 'VERIFICADO' : wasmUnavailable ? 'INDETERMINATE' : 'NAO_DEMONSTRADO',
    justificationPtBr: valid
      ? 'Pacote de replicação verificado offline: assinatura criptográfica válida e hashes SHA-256 de modelo, harness e seeds confirmados.'
      : mismatchError,
    provenance: {
      source: 'offline-replication',
      receiptDigest,
      workloadId,
      cryptographicallyVerified: valid,
    },
  });

  return {
    valid,
    modelHashMatch,
    harnessHashMatch,
    seedsHashMatch,
    signatureStatus,
    tau: epistemicState.canonicalTau,
    epistemicState,
    promotionBlocked: !valid,
    mismatchedComponents,
    error: mismatchError,
  };
}

export interface OfflineReplicationVerifierProps {
  wasm: WasmState;
  trustRootJson: string;
  onAnnounceResult?: (message: string) => void;
  onVerificationComplete?: (result: OfflineReplicationVerificationResult) => void;
}

export function OfflineReplicationVerifier({
  wasm,
  trustRootJson,
  onAnnounceResult,
  onVerificationComplete,
}: OfflineReplicationVerifierProps) {
  const [bundleJson, setBundleJson] = useState('');
  const [expectedModelHash, setExpectedModelHash] = useState('');
  const [expectedHarnessHash, setExpectedHarnessHash] = useState('');
  const [expectedSeedsHash, setExpectedSeedsHash] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState<OfflineReplicationVerificationResult | null>(null);
  const [staleNotice, setStaleNotice] = useState(false);
  const verificationSeqRef = useRef(0);
  const hasVerifiedOrPendingRef = useRef(false);
  const prevTrustRootRef = useRef(trustRootJson);

  const invalidateResult = useCallback(() => {
    verificationSeqRef.current += 1;
    setResult(null);
    setVerifying(false);
    if (hasVerifiedOrPendingRef.current) {
      setStaleNotice(true);
    }
  }, []);

  useEffect(() => {
    if (prevTrustRootRef.current !== trustRootJson) {
      prevTrustRootRef.current = trustRootJson;
      invalidateResult();
    }
  }, [trustRootJson, invalidateResult]);

  useEffect(
    () => () => {
      verificationSeqRef.current += 1;
    },
    [],
  );

  const handleBundleJsonChange = useCallback(
    (value: string) => {
      setBundleJson(value);
      invalidateResult();
    },
    [invalidateResult],
  );

  const handleExpectedModelHashChange = useCallback(
    (value: string) => {
      setExpectedModelHash(value);
      invalidateResult();
    },
    [invalidateResult],
  );

  const handleExpectedHarnessHashChange = useCallback(
    (value: string) => {
      setExpectedHarnessHash(value);
      invalidateResult();
    },
    [invalidateResult],
  );

  const handleExpectedSeedsHashChange = useCallback(
    (value: string) => {
      setExpectedSeedsHash(value);
      invalidateResult();
    },
    [invalidateResult],
  );

  const handleVerify = useCallback(async () => {
    const seq = ++verificationSeqRef.current;
    hasVerifiedOrPendingRef.current = true;
    setStaleNotice(false);
    setVerifying(true);
    try {
      const verifyApi = wasm.kind === 'ready' ? wasm.api : null;
      const nextResult = await verifyOfflineReplicationBundle(
        bundleJson,
        {
          modelHash: expectedModelHash,
          harnessHash: expectedHarnessHash,
          seedsHash: expectedSeedsHash,
        },
        trustRootJson,
        verifyApi,
      );
      if (seq !== verificationSeqRef.current) {
        return;
      }
      setResult(nextResult);
      onVerificationComplete?.(nextResult);
      onAnnounceResult?.(
        nextResult.valid
          ? 'Pacote de replicação CONFIRMADO offline; promoção liberada.'
          : (nextResult.error ??
              'Pacote de replicação não confirmado offline; promoção bloqueada.'),
      );
    } finally {
      if (seq === verificationSeqRef.current) {
        setVerifying(false);
      }
    }
  }, [
    bundleJson,
    expectedHarnessHash,
    expectedModelHash,
    expectedSeedsHash,
    onAnnounceResult,
    onVerificationComplete,
    trustRootJson,
    wasm,
  ]);

  return (
    <section
      className="ovb-card"
      data-testid="offline-replication-verifier"
      aria-labelledby="offline-replication-verifier-title"
    >
      <div className="ovb-header__row">
        <div>
          <h2 id="offline-replication-verifier-title" className="ovb-card__title">
            Verificador offline de pacote de replicação independente
          </h2>
          <p className="ovb-card__subtitle">
            Valide localmente (sem rede) a assinatura criptográfica e os hashes SHA-256 de modelo,
            harness e seeds antes de promover resultados de terceiros.
          </p>
        </div>
        <Badge status={wasm.kind === 'ready' ? 'verified' : 'pending'}>
          {wasm.kind === 'ready' ? 'Verificação local pronta' : 'Aguardando WASM'}
        </Badge>
      </div>

      <div className="app-form__field">
        <label className="app-form__label" htmlFor="replication-bundle-json">
          Pacote de replicação independente (JSON)
        </label>
        <Textarea
          id="replication-bundle-json"
          data-testid="replication-bundle-json"
          value={bundleJson}
          onChange={(event) => handleBundleJsonChange(event.target.value)}
          rows={6}
          placeholder='{"modelHash":"...","harnessHash":"...","seedsHash":"...","attestation":{...}}'
        />
      </div>

      <div className="app-form__field">
        <label className="app-form__label" htmlFor="replication-expected-model-hash">
          Hash SHA-256 esperado do modelo
        </label>
        <Input
          id="replication-expected-model-hash"
          data-testid="replication-expected-model-hash"
          type="text"
          value={expectedModelHash}
          onChange={(event) => handleExpectedModelHashChange(event.target.value)}
          placeholder="64 caracteres hexadecimais (SHA-256)"
        />
      </div>

      <div className="app-form__field">
        <label className="app-form__label" htmlFor="replication-expected-harness-hash">
          Hash SHA-256 esperado do harness
        </label>
        <Input
          id="replication-expected-harness-hash"
          data-testid="replication-expected-harness-hash"
          type="text"
          value={expectedHarnessHash}
          onChange={(event) => handleExpectedHarnessHashChange(event.target.value)}
          placeholder="64 caracteres hexadecimais (SHA-256)"
        />
      </div>

      <div className="app-form__field">
        <label className="app-form__label" htmlFor="replication-expected-seeds-hash">
          Hash SHA-256 esperado das seeds
        </label>
        <Input
          id="replication-expected-seeds-hash"
          data-testid="replication-expected-seeds-hash"
          type="text"
          value={expectedSeedsHash}
          onChange={(event) => handleExpectedSeedsHashChange(event.target.value)}
          placeholder="64 caracteres hexadecimais (SHA-256)"
        />
      </div>

      <div className="app-form__actions">
        <Button
          type="button"
          data-testid="btn-verify-replication-bundle"
          disabled={verifying}
          onClick={() => {
            void handleVerify();
          }}
        >
          {verifying ? 'Verificando pacote offline…' : 'Verificar pacote de replicação offline'}
        </Button>
      </div>

      {staleNotice && result === null && (
        <p
          className="ovb-card__subtitle"
          role="status"
          aria-live="polite"
          data-testid="offline-replication-stale-notice"
        >
          Entradas alteradas após a última verificação. Execute uma nova verificação offline para
          emitir um veredito atualizado.
        </p>
      )}

      {result !== null && (
        <div
          className="ovb-card"
          data-testid="offline-replication-result"
          data-tau={result.tau}
          data-epistemic-tau={result.epistemicState.state}
          data-promotion-blocked={String(result.promotionBlocked)}
          role={result.valid ? 'status' : undefined}
          aria-live={result.valid ? 'polite' : undefined}
          aria-atomic={result.valid ? 'true' : undefined}
        >
          <div className="ovb-header__row">
            <div className="ovb-header__badges">
              <Badge
                status={result.valid ? 'verified' : 'error'}
                data-testid="replication-tau-verdict"
              >
                {result.tau}
              </Badge>
              <EpistemicTauBadge
                record={result.epistemicState}
                data-testid="replication-epistemic-tau"
              />
            </div>
            <span data-testid="replication-promotion-status">
              {result.promotionBlocked ? 'Promoção bloqueada' : 'Promoção liberada'}
            </span>
          </div>

          <ul>
            <li data-testid="replication-check-signature" data-status={result.signatureStatus}>
              Assinatura:{' '}
              {result.signatureStatus === 'valid'
                ? 'válida'
                : result.signatureStatus === 'missing'
                  ? 'ausente'
                  : 'inválida'}
            </li>
            <li data-testid="replication-check-model" data-match={String(result.modelHashMatch)}>
              Modelo: {result.modelHashMatch ? 'confere' : 'divergente'}
            </li>
            <li
              data-testid="replication-check-harness"
              data-match={String(result.harnessHashMatch)}
            >
              Harness: {result.harnessHashMatch ? 'confere' : 'divergente'}
            </li>
            <li data-testid="replication-check-seeds" data-match={String(result.seedsHashMatch)}>
              Seeds: {result.seedsHashMatch ? 'confere' : 'divergente'}
            </li>
          </ul>

          {result.valid && (
            <p
              role="status"
              aria-live="polite"
              aria-atomic="true"
              data-testid="replication-verified-summary"
            >
              {result.epistemicState.justificationPtBr}
            </p>
          )}

          {result.error !== null && (
            <p role="alert" data-testid="replication-mismatch-summary">
              {result.error}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
