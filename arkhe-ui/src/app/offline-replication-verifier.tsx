/**
 * Contrato de verificação offline fail-closed para pacotes de replicação
 * independente de terceiros no `DesktopApp`.
 */

export type OfflineReplicationSignatureStatus = 'valid' | 'invalid' | 'missing';

export type OfflineReplicationTau = 'CONFIRMADO' | 'BLOQUEADO';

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
  promotionBlocked: boolean;
  mismatchedComponents: readonly OfflineReplicationComponent[];
  error: string | null;
}
