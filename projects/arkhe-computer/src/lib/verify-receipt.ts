import type { Blake3ComparisonResult } from "./blake3.ts";

export type Blake3ProofStatus =
  | "COMPUTED"
  | "MATCH"
  | "MISMATCH"
  | "INVALID"
  | "NOT_RUN";

export type SolanaDevnetProofStatus = "VERIFIED" | "NOT_VERIFIED" | "NOT_RUN";

export interface Blake3ProofEvidence {
  kind: "BLAKE3_LOCAL_FINGERPRINT";
  algorithm: "BLAKE3-256";
  execution: "client_local";
  status: Blake3ProofStatus;
  inputKind: "file" | "text" | null;
  inputLabel: string | null;
  byteLength: number | null;
  computedDigestHex: string | null;
  expectedDigestHex: string | null;
  comparison: Blake3ComparisonResult | "NOT_RUN";
  note: string;
}

export interface SolanaDevnetProofEvidence {
  kind: "SOLANA_DEVNET_RECEIPT";
  network: "devnet";
  status: SolanaDevnetProofStatus;
  epistemicStatus: "VERIFIED" | "HOLD";
  mode: "live" | "offline_fallback" | "not_run";
  signature: string | null;
  verified: boolean;
  checkedAt: string | null;
  reason: string;
}

export interface UnavailableProofEvidence {
  kind: "C2PA_MANIFEST" | "MMR_INCLUSION_PROOF";
  status: "UNAVAILABLE";
  available: false;
  verified: false;
  epistemicStatus: "HOLD";
  reason: string;
}

export interface ArkheVerificationReceiptV1 {
  schema: "arkhe.verify-receipt.v1";
  operationId: string;
  generatedAt: string;
  proofSeparationEnforced: true;
  epistemicStatus: "HOLD";
  proofs: {
    blake3: Blake3ProofEvidence;
    solanaDevnet: SolanaDevnetProofEvidence;
    c2pa: UnavailableProofEvidence;
    mmr: UnavailableProofEvidence;
  };
  disclaimers: string[];
}

export interface BuildVerificationReceiptInput {
  operationId?: string;
  generatedAt?: string;
  blake3?: Partial<Blake3ProofEvidence> | null;
  solanaDevnet?: Partial<SolanaDevnetProofEvidence> | null;
}

export function createOperationId(prefix = "op-verify"): string {
  if (typeof globalThis.crypto !== "undefined") {
    if (typeof globalThis.crypto.randomUUID === "function") {
      return `${prefix}-${globalThis.crypto.randomUUID()}`;
    }
    if (typeof globalThis.crypto.getRandomValues === "function") {
      const bytes = new Uint8Array(12);
      globalThis.crypto.getRandomValues(bytes);
      let hex = "";
      for (let i = 0; i < bytes.length; i += 1) {
        hex += bytes[i].toString(16).padStart(2, "0");
      }
      return `${prefix}-${Date.now().toString(36)}-${hex}`;
    }
  }
  return `${prefix}-${Date.now().toString(36)}`;
}

export function buildVerificationReceipt(
  input: BuildVerificationReceiptInput = {},
): ArkheVerificationReceiptV1 {
  const operationId =
    input.operationId && input.operationId.trim().length > 0
      ? input.operationId.trim()
      : createOperationId();
  const generatedAt = input.generatedAt ?? new Date().toISOString();

  const blake3Proof: Blake3ProofEvidence = {
    kind: "BLAKE3_LOCAL_FINGERPRINT",
    algorithm: "BLAKE3-256",
    execution: "client_local",
    status: input.blake3?.status ?? "NOT_RUN",
    inputKind: input.blake3?.inputKind ?? null,
    inputLabel: input.blake3?.inputLabel ?? null,
    byteLength:
      typeof input.blake3?.byteLength === "number" ? input.blake3.byteLength : null,
    computedDigestHex: input.blake3?.computedDigestHex ?? null,
    expectedDigestHex: input.blake3?.expectedDigestHex ?? null,
    comparison: input.blake3?.comparison ?? "NOT_RUN",
    note:
      input.blake3?.note ??
      "Nenhum cálculo local BLAKE3 executado nesta sessão.",
  };

  const solanaVerified = input.solanaDevnet?.verified === true;
  const solanaMode = input.solanaDevnet?.mode ?? "not_run";
  const solanaStatus: SolanaDevnetProofStatus =
    solanaMode === "not_run"
      ? "NOT_RUN"
      : solanaVerified && solanaMode === "live"
        ? "VERIFIED"
        : "NOT_VERIFIED";

  const solanaProof: SolanaDevnetProofEvidence = {
    kind: "SOLANA_DEVNET_RECEIPT",
    network: "devnet",
    status: solanaStatus,
    epistemicStatus: solanaStatus === "VERIFIED" ? "VERIFIED" : "HOLD",
    mode: solanaMode,
    signature: input.solanaDevnet?.signature ?? null,
    verified: solanaStatus === "VERIFIED",
    checkedAt: input.solanaDevnet?.checkedAt ?? null,
    reason:
      input.solanaDevnet?.reason ??
      "Nenhuma consulta Solana Devnet executada nesta sessão.",
  };

  const c2paProof: UnavailableProofEvidence = {
    kind: "C2PA_MANIFEST",
    status: "UNAVAILABLE",
    available: false,
    verified: false,
    epistemicStatus: "HOLD",
    reason:
      "Verificação de manifesto C2PA (assinatura de proveniência e cadeia OCSP) está UNAVAILABLE neste cliente web estático; estado mantido em HOLD.",
  };

  const mmrProof: UnavailableProofEvidence = {
    kind: "MMR_INCLUSION_PROOF",
    status: "UNAVAILABLE",
    available: false,
    verified: false,
    epistemicStatus: "HOLD",
    reason:
      "Prova de inclusão MMR (Merkle Mountain Range) está UNAVAILABLE neste cliente web estático; estado mantido em HOLD.",
  };

  return {
    schema: "arkhe.verify-receipt.v1",
    operationId,
    generatedAt,
    proofSeparationEnforced: true,
    epistemicStatus: "HOLD",
    proofs: {
      blake3: blake3Proof,
      solanaDevnet: solanaProof,
      c2pa: c2paProof,
      mmr: mmrProof,
    },
    disclaimers: [
      "As provas BLAKE3 local, Solana Devnet, C2PA e MMR são reportadas separadamente e nunca colapsadas em um único selo de aprovação.",
      "C2PA e MMR permanecem explicitamente UNAVAILABLE neste portal web e não foram verificados.",
      "Confirmação na Solana Devnet é ambiente de testes somente leitura e não constitui finalidade em mainnet nem prova legal.",
    ],
  };
}

export function serializeVerificationReceipt(receipt: ArkheVerificationReceiptV1): string {
  return JSON.stringify(receipt, null, 2);
}
