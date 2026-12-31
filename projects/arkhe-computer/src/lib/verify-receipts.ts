import type {
  ArkheVerifyEpistemicScope,
  ArkheVerifyEpistemicStatus,
  EpistemicTauLabelPtBr,
} from "../../lib/contracts";
import { BLAKE3_HEX_RE, type DigestComparisonVerdict } from "./blake3.ts";
import {
  isCanonicalTauLabelPtBr,
  isPlaceholderSha256Hex,
  mapEpistemicStatusToCanonicalTauPtBr,
} from "./epistemic-tau.ts";

export type {
  ArkheVerifyEpistemicScope,
  ArkheVerifyEpistemicStatus,
  EpistemicTauLabelPtBr,
};

const VALID_VERIFY_EPISTEMIC_SCOPES: ReadonlySet<ArkheVerifyEpistemicScope> =
  new Set<ArkheVerifyEpistemicScope>([
    "LOCAL_BLAKE3_ONLY",
    "LOCAL_AND_DEVNET_VERIFIED",
    "UNVERIFIED_HOLD",
  ]);

export function isValidVerifyEpistemicScope(
  value: unknown,
): value is ArkheVerifyEpistemicScope {
  return (
    typeof value === "string" &&
    VALID_VERIFY_EPISTEMIC_SCOPES.has(value as ArkheVerifyEpistemicScope)
  );
}

export function projectVerifyEpistemicTauPtBr(
  status: ArkheVerifyEpistemicStatus,
): EpistemicTauLabelPtBr {
  return mapEpistemicStatusToCanonicalTauPtBr(
    status === "VERIFIED_LOCAL" ? "VERIFIED" : "HOLD",
  );
}

export const ARKHE_VERIFY_RECEIPT_SCHEMA = "arkhe.verify.receipt.v1" as const;
export const ARKHE_VERIFY_STORE_SCHEMA = "arkhe.verify.receipt-store.v1" as const;
export const ARKHE_VERIFY_STORAGE_KEY = "arkhe.computer.verify.receipts.v1" as const;
export const MAX_STORED_RECEIPTS = 25;

export type CryptoLayerId =
  | "blake3_local"
  | "digest_comparison"
  | "solana_devnet_signature"
  | "c2pa_manifest"
  | "mmr_inclusion_proof";

export type CryptoLayerAvailability = "AVAILABLE" | "UNAVAILABLE";

export type SolanaLayerStatus =
  | "VERIFIED"
  | "NOT_VERIFIED"
  | "DEGRADED"
  | "NOT_PROVIDED";

export interface ArkheVerifyCryptoLayer {
  readonly id: CryptoLayerId;
  readonly label: string;
  readonly availability: CryptoLayerAvailability;
  readonly status: string;
  readonly detail: string;
}

export interface ArkheVerifySolanaEvidence {
  readonly provided: boolean;
  readonly signature: string | null;
  readonly status: SolanaLayerStatus;
  readonly mode: "live" | "offline_fallback" | "schema_error" | "not_requested";
  readonly reason: string;
  readonly checkedAtUtc: string | null;
}

export interface ArkheVerifyReceipt {
  readonly schema: typeof ARKHE_VERIFY_RECEIPT_SCHEMA;
  readonly operationId: string;
  readonly createdAtUtc: string;
  readonly file: {
    readonly name: string;
    readonly sizeBytes: number;
    readonly mimeType: string;
  };
  readonly blake3Hex: string;
  readonly expectedBlake3Hex: string | null;
  readonly comparisonVerdict: DigestComparisonVerdict;
  readonly solanaDevnet: ArkheVerifySolanaEvidence;
  readonly layers: readonly ArkheVerifyCryptoLayer[];
  readonly epistemicStatus: ArkheVerifyEpistemicStatus;
  readonly epistemicTauLabelPtBr: EpistemicTauLabelPtBr;
  readonly epistemicScope: ArkheVerifyEpistemicScope;
}

export interface ArkheVerifyReceiptStore {
  readonly schema: typeof ARKHE_VERIFY_STORE_SCHEMA;
  readonly updatedAtUtc: string;
  readonly receipts: readonly ArkheVerifyReceipt[];
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface CreateVerifyReceiptInput {
  readonly fileName: string;
  readonly fileSizeBytes: number;
  readonly fileMimeType: string;
  readonly blake3Hex: string;
  readonly expectedBlake3Hex: string | null;
  readonly comparisonVerdict: DigestComparisonVerdict;
  readonly solanaDevnet?: ArkheVerifySolanaEvidence;
  readonly operationId?: string;
  readonly createdAtUtc?: string;
}

export function generateOperationId(): string {
  const ts = Date.now().toString(36).toUpperCase();
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    const suffix = crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase();
    return `ARK-VRF-${ts}-${suffix}`;
  }
  const bytes = new Uint8Array(5);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  }
  const suffix = Array.from(bytes, (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return `ARK-VRF-${ts}-${suffix}`;
}

export function buildDefaultSolanaEvidence(): ArkheVerifySolanaEvidence {
  return {
    provided: false,
    signature: null,
    status: "NOT_PROVIDED",
    mode: "not_requested",
    reason:
      "Nenhuma assinatura Solana Devnet informada; verificação on-chain disponível via POST /api/verify quando fornecida.",
    checkedAtUtc: null,
  };
}

export function createVerifyReceipt(
  input: CreateVerifyReceiptInput,
): ArkheVerifyReceipt {
  const solana = input.solanaDevnet ?? buildDefaultSolanaEvidence();
  const createdAtUtc = input.createdAtUtc ?? new Date().toISOString();
  const operationId = input.operationId ?? generateOperationId();

  const comparisonDetail =
    input.comparisonVerdict === "MATCH"
      ? "O digest BLAKE3 local coincide integralmente com o digest esperado informado."
      : input.comparisonVerdict === "MISMATCH"
        ? "Divergência detectada entre o digest BLAKE3 local e o digest esperado informado."
        : "Nenhum digest BLAKE3 esperado informado para comparação.";

  const layers: ArkheVerifyCryptoLayer[] = [
    {
      id: "blake3_local",
      label: "BLAKE3 Local",
      availability: "AVAILABLE",
      status: "COMPUTED",
      detail: "Digest BLAKE3-256 calculado localmente no navegador em JavaScript puro.",
    },
    {
      id: "digest_comparison",
      label: "Digest Comparison",
      availability: "AVAILABLE",
      status: input.comparisonVerdict,
      detail: comparisonDetail,
    },
    {
      id: "solana_devnet_signature",
      label: "Solana Devnet Signature",
      availability: "AVAILABLE",
      status: solana.status,
      detail: solana.reason,
    },
    {
      id: "c2pa_manifest",
      label: "C2PA Manifest",
      availability: "UNAVAILABLE",
      status: "UNAVAILABLE",
      detail: "Não verificado neste fluxo.",
    },
    {
      id: "mmr_inclusion_proof",
      label: "MMR Inclusion Proof",
      availability: "UNAVAILABLE",
      status: "UNAVAILABLE",
      detail: "Não verificado neste fluxo.",
    },
  ];

  const solanaFailedClosed =
    solana.status === "DEGRADED" ||
    (solana.provided && solana.status !== "VERIFIED");

  let epistemicStatus: ArkheVerifyEpistemicStatus = "HOLD";
  let epistemicScope: ArkheVerifyEpistemicScope = "UNVERIFIED_HOLD";
  if (input.comparisonVerdict === "MISMATCH") {
    epistemicStatus = "MISMATCH";
    epistemicScope = "UNVERIFIED_HOLD";
  } else if (input.comparisonVerdict === "MATCH" && !solanaFailedClosed) {
    epistemicStatus = "VERIFIED_LOCAL";
    epistemicScope =
      solana.provided && solana.status === "VERIFIED"
        ? "LOCAL_AND_DEVNET_VERIFIED"
        : "LOCAL_BLAKE3_ONLY";
  }

  const epistemicTauLabelPtBr = projectVerifyEpistemicTauPtBr(epistemicStatus);

  return {
    schema: ARKHE_VERIFY_RECEIPT_SCHEMA,
    operationId,
    createdAtUtc,
    file: {
      name: input.fileName,
      sizeBytes: input.fileSizeBytes,
      mimeType: input.fileMimeType || "application/octet-stream",
    },
    blake3Hex: input.blake3Hex.toLowerCase(),
    expectedBlake3Hex: input.expectedBlake3Hex
      ? input.expectedBlake3Hex.toLowerCase()
      : null,
    comparisonVerdict: input.comparisonVerdict,
    solanaDevnet: solana,
    layers,
    epistemicStatus,
    epistemicTauLabelPtBr,
    epistemicScope,
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isValidVerifyReceipt(value: unknown): value is ArkheVerifyReceipt {
  if (!isPlainObject(value)) return false;
  if (value.schema !== ARKHE_VERIFY_RECEIPT_SCHEMA) return false;
  if (typeof value.operationId !== "string" || value.operationId.length === 0) return false;
  if (typeof value.createdAtUtc !== "string" || value.createdAtUtc.length === 0) return false;
  if (
    typeof value.blake3Hex !== "string" ||
    !BLAKE3_HEX_RE.test(value.blake3Hex) ||
    isPlaceholderSha256Hex(value.blake3Hex)
  ) {
    return false;
  }
  if (
    value.expectedBlake3Hex !== null &&
    (typeof value.expectedBlake3Hex !== "string" ||
      !BLAKE3_HEX_RE.test(value.expectedBlake3Hex) ||
      isPlaceholderSha256Hex(value.expectedBlake3Hex))
  ) {
    return false;
  }
  if (
    value.comparisonVerdict !== "MATCH" &&
    value.comparisonVerdict !== "MISMATCH" &&
    value.comparisonVerdict !== "NOT_PROVIDED"
  ) {
    return false;
  }
  if (!isPlainObject(value.file)) return false;
  if (
    typeof value.file.name !== "string" ||
    typeof value.file.sizeBytes !== "number" ||
    !Number.isFinite(value.file.sizeBytes) ||
    value.file.sizeBytes < 0
  ) {
    return false;
  }
  if (!isPlainObject(value.solanaDevnet)) return false;
  if (!Array.isArray(value.layers) || value.layers.length < 5) return false;
  if (
    value.epistemicStatus !== "VERIFIED_LOCAL" &&
    value.epistemicStatus !== "MISMATCH" &&
    value.epistemicStatus !== "HOLD"
  ) {
    return false;
  }
  if (!isCanonicalTauLabelPtBr(value.epistemicTauLabelPtBr)) return false;
  if (!isValidVerifyEpistemicScope(value.epistemicScope)) return false;
  return true;
}

function resolveStorage(storage?: StorageLike): StorageLike | null {
  if (storage) return storage;
  if (typeof window !== "undefined" && window.localStorage) {
    return window.localStorage;
  }
  return null;
}

export function loadReceiptHistory(
  storage?: StorageLike,
):
  | { readonly ok: true; readonly receipts: ArkheVerifyReceipt[] }
  | { readonly ok: false; readonly receipts: ArkheVerifyReceipt[]; readonly error: string } {
  const target = resolveStorage(storage);
  if (!target) {
    return {
      ok: false,
      receipts: [],
      error: "Armazenamento local indisponível neste ambiente.",
    };
  }

  let raw: string | null;
  try {
    raw = target.getItem(ARKHE_VERIFY_STORAGE_KEY);
  } catch {
    return {
      ok: false,
      receipts: [],
      error: "Não foi possível ler o histórico local de recibos (acesso bloqueado).",
    };
  }

  if (!raw) {
    return { ok: true, receipts: [] };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      ok: false,
      receipts: [],
      error:
        "Histórico local de recibos corrompido (JSON inválido); ignorado em modo fail-closed.",
    };
  }

  if (
    !isPlainObject(parsed) ||
    parsed.schema !== ARKHE_VERIFY_STORE_SCHEMA ||
    !Array.isArray(parsed.receipts)
  ) {
    return {
      ok: false,
      receipts: [],
      error:
        "Versão de schema do histórico local incompatível; ignorado em modo fail-closed.",
    };
  }

  const validReceipts = parsed.receipts.filter(isValidVerifyReceipt);
  if (validReceipts.length !== parsed.receipts.length) {
    return {
      ok: false,
      receipts: validReceipts,
      error:
        "Alguns recibos persistidos estavam malformados e foram descartados em modo fail-closed.",
    };
  }

  return { ok: true, receipts: validReceipts };
}

export function saveReceiptToHistory(
  receipt: ArkheVerifyReceipt,
  storage?: StorageLike,
):
  | { readonly ok: true; readonly receipts: ArkheVerifyReceipt[] }
  | { readonly ok: false; readonly receipts: ArkheVerifyReceipt[]; readonly error: string } {
  const target = resolveStorage(storage);
  const existing = loadReceiptHistory(target ?? undefined);
  const deduped = existing.receipts.filter(
    (item) => item.operationId !== receipt.operationId,
  );
  const next = [receipt, ...deduped].slice(0, MAX_STORED_RECEIPTS);

  if (!target) {
    return {
      ok: false,
      receipts: next,
      error: "Armazenamento local indisponível; o recibo não pôde ser persistido após reload.",
    };
  }

  const envelope: ArkheVerifyReceiptStore = {
    schema: ARKHE_VERIFY_STORE_SCHEMA,
    updatedAtUtc: new Date().toISOString(),
    receipts: next,
  };

  try {
    target.setItem(ARKHE_VERIFY_STORAGE_KEY, JSON.stringify(envelope));
    return { ok: true, receipts: next };
  } catch {
    return {
      ok: false,
      receipts: next,
      error:
        "Falha ao persistir recibo no localStorage (cota excedida ou armazenamento bloqueado).",
    };
  }
}

export function clearReceiptHistory(
  storage?: StorageLike,
): { readonly ok: true } | { readonly ok: false; readonly error: string } {
  const target = resolveStorage(storage);
  if (!target) {
    return {
      ok: false,
      error: "Armazenamento local indisponível para limpeza.",
    };
  }
  try {
    target.removeItem(ARKHE_VERIFY_STORAGE_KEY);
    return { ok: true };
  } catch {
    return {
      ok: false,
      error: "Falha ao limpar o histórico local de recibos.",
    };
  }
}

export function serializeReceiptJson(receipt: ArkheVerifyReceipt): string {
  return JSON.stringify(receipt, null, 2);
}
