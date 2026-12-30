import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import type {
  ArkheCapabilityEntry,
  ArkheCreatorReceipt,
  ArkheCreatorReceiptStatus,
  ArkheCreatorReceiptStore,
  ArkheStatusResponse,
  EpistemicTauLabelPtBr,
} from "../../lib/contracts";
import {
  safeParseJsonResponse,
  validateRpcApiResponse,
  validateVerifyApiResponse,
} from "../lib/api-schemas";
import { triggerJsonBlobDownload } from "../lib/blob-download";
import {
  isCanonicalNonPlaceholderSha256Hex,
  isCanonicalTauLabelPtBr,
  isPlaceholderSha256Hex,
  mapEpistemicStatusToCanonicalTauPtBr,
} from "../lib/epistemic-tau.ts";

export const SOLANA_MEMO_V2_PROGRAM_ID =
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr" as const;
export const CREATOR_DRAFT_STORAGE_KEY = "arkhe.creator.draft.v1" as const;
export const CREATOR_RECEIPTS_STORAGE_KEY = "arkhe.creator.receipts.v1" as const;
const CREATOR_RECEIPT_STORE_SCHEMA = "arkhe.creator.receipt-store.v1" as const;
const CREATOR_RECEIPT_SCHEMA = "arkhe.creator.receipt.v1" as const;
const MAX_STORED_RECEIPTS = 20;

const BASE58_SIG_RE = /^[1-9A-HJ-NP-Za-km-z]{32,88}$/;

export function projectCreatorEpistemicTauPtBr(
  status: ArkheCreatorReceiptStatus,
): EpistemicTauLabelPtBr {
  return mapEpistemicStatusToCanonicalTauPtBr(
    status === "CONFIRMED_DEVNET" ? "VERIFIED" : "HOLD",
  );
}
const BASE58_HASH_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export interface SolanaMemoInstruction {
  readonly programId: typeof SOLANA_MEMO_V2_PROGRAM_ID;
  readonly keys: ReadonlyArray<{
    readonly pubkey: string;
    readonly isSigner: true;
    readonly isWritable: true;
  }>;
  readonly data: Uint8Array;
}

export interface SolanaDevnetMemoTransaction {
  readonly network: "devnet";
  readonly feePayer: string;
  readonly recentBlockhash: string;
  readonly instructions: readonly [SolanaMemoInstruction];
  readonly messageBytes: Uint8Array;
  serializeMessage(): Uint8Array;
  serialize(): Uint8Array;
}

interface SolanaWalletProvider {
  isPhantom?: boolean;
  isBackpack?: boolean;
  isSolflare?: boolean;
  publicKey?: { toBase58(): string } | null;
  connect?: (options?: {
    onlyIfTrusted?: boolean;
  }) => Promise<{ publicKey: { toBase58(): string } }>;
  disconnect?: () => Promise<void>;
  signAndSendTransaction?: (
    transaction: SolanaDevnetMemoTransaction,
    options?: { skipPreflight?: boolean; preflightCommitment?: string },
  ) => Promise<{ signature: string } | string>;
  signMessage?: (
    message: Uint8Array,
    display?: string,
  ) => Promise<{ signature: Uint8Array }>;
}

interface WindowWithSolana extends Window {
  solana?: SolanaWalletProvider;
}

export interface CreatorDraft {
  assetTitle: string;
  contentDigestSha256: string;
  memoNote: string;
  reviewed: boolean;
}

export interface CreatorPanelProps {
  statusData: ArkheStatusResponse | null;
  backendState: "loading" | "live" | "degraded" | "unavailable";
  backendError: string | null;
  onRetryBackend?: () => void;
}

const EMPTY_DRAFT: CreatorDraft = {
  assetTitle: "",
  contentDigestSha256: "",
  memoNote: "",
  reviewed: false,
};

function decodeBase58(encoded: string): Uint8Array {
  if (typeof encoded !== "string" || encoded.length === 0) {
    throw new Error("String Base58 vazia.");
  }
  const bytes: number[] = [0];
  for (let i = 0; i < encoded.length; i += 1) {
    const value = BASE58_ALPHABET.indexOf(encoded[i]);
    if (value < 0) {
      throw new Error(`Caractere Base58 inválido: '${encoded[i]}'.`);
    }
    let carry = value;
    for (let j = 0; j < bytes.length; j += 1) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  for (let i = 0; i < encoded.length && encoded[i] === "1"; i += 1) {
    leadingZeros += 1;
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[leadingZeros + i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

function encodeCompactU16(value: number): number[] {
  const out: number[] = [];
  let rem = value;
  for (;;) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      out.push(elem);
      break;
    }
    elem |= 0x80;
    out.push(elem);
  }
  return out;
}

function generateCreatorOperationId(): string {
  const ts = Date.now().toString(36).toUpperCase();
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    const suffix = crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase();
    return `ARK-CRT-${ts}-${suffix}`;
  }
  const bytes = new Uint8Array(5);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  }
  const suffix = Array.from(bytes, (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return `ARK-CRT-${ts}-${suffix}`;
}

export function buildCanonicalMemoPayload(
  draft: CreatorDraft,
  operationId: string,
): string {
  return JSON.stringify({
    digest: draft.contentDigestSha256.trim().toLowerCase(),
    note: draft.memoNote.trim(),
    op: operationId,
    schema: "arkhe.creator.memo.v2",
    title: draft.assetTitle.trim(),
  });
}

export function buildSolanaMemoV2Transaction(params: {
  payerPublicKey: string;
  recentBlockhash: string;
  memoPayload: string;
}): SolanaDevnetMemoTransaction {
  const payerBytes = decodeBase58(params.payerPublicKey);
  if (payerBytes.length !== 32) {
    throw new Error("Chave pública da carteira não possui 32 bytes válidos.");
  }
  const memoProgramBytes = decodeBase58(SOLANA_MEMO_V2_PROGRAM_ID);
  const blockhashBytes = decodeBase58(params.recentBlockhash);
  if (blockhashBytes.length !== 32) {
    throw new Error("recentBlockhash retornado pelo RPC não possui 32 bytes válidos.");
  }
  const memoBytes = new TextEncoder().encode(params.memoPayload);
  if (memoBytes.length > 566) {
    throw new Error("Payload Memo v2 excede o limite de 566 bytes.");
  }

  const messageParts: number[] = [
    1,
    0,
    1,
    ...encodeCompactU16(2),
    ...payerBytes,
    ...memoProgramBytes,
    ...blockhashBytes,
    ...encodeCompactU16(1),
    1,
    ...encodeCompactU16(1),
    0,
    ...encodeCompactU16(memoBytes.length),
    ...memoBytes,
  ];
  const messageBytes = new Uint8Array(messageParts);
  const txBytes = new Uint8Array(1 + 64 + messageBytes.length);
  txBytes[0] = 1;
  txBytes.set(messageBytes, 65);

  return {
    network: "devnet",
    feePayer: params.payerPublicKey,
    recentBlockhash: params.recentBlockhash,
    instructions: [
      {
        programId: SOLANA_MEMO_V2_PROGRAM_ID,
        keys: [
          {
            pubkey: params.payerPublicKey,
            isSigner: true,
            isWritable: true,
          },
        ],
        data: memoBytes,
      },
    ],
    messageBytes,
    serializeMessage: () => new Uint8Array(messageBytes),
    serialize: () => new Uint8Array(txBytes),
  };
}

function loadPersistedDraft(): CreatorDraft {
  if (typeof window === "undefined") {
    return EMPTY_DRAFT;
  }
  try {
    const raw = window.localStorage.getItem(CREATOR_DRAFT_STORAGE_KEY);
    if (!raw) return EMPTY_DRAFT;
    const parsed = JSON.parse(raw) as Partial<CreatorDraft>;
    const contentDigestSha256 =
      typeof parsed.contentDigestSha256 === "string"
        ? parsed.contentDigestSha256.slice(0, 64)
        : "";
    return {
      assetTitle:
        typeof parsed.assetTitle === "string" ? parsed.assetTitle.slice(0, 120) : "",
      contentDigestSha256,
      memoNote:
        typeof parsed.memoNote === "string" ? parsed.memoNote.slice(0, 240) : "",
      reviewed:
        Boolean(parsed.reviewed) &&
        isCanonicalNonPlaceholderSha256Hex(contentDigestSha256),
    };
  } catch {
    return EMPTY_DRAFT;
  }
}

function savePersistedDraft(draft: CreatorDraft): boolean {
  if (typeof window === "undefined") return false;
  try {
    window.localStorage.setItem(CREATOR_DRAFT_STORAGE_KEY, JSON.stringify(draft));
    return true;
  } catch {
    return false;
  }
}

function isValidStoredReceipt(value: unknown): value is ArkheCreatorReceipt {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Partial<ArkheCreatorReceipt>;
  return (
    candidate.schema === CREATOR_RECEIPT_SCHEMA &&
    typeof candidate.operationId === "string" &&
    candidate.operationId.length > 0 &&
    typeof candidate.status === "string" &&
    (candidate.epistemicStatus === "VERIFIED" ||
      candidate.epistemicStatus === "HOLD") &&
    (candidate.epistemicTauLabelPtBr === undefined ||
      isCanonicalTauLabelPtBr(candidate.epistemicTauLabelPtBr)) &&
    candidate.network === "devnet" &&
    candidate.custody === "client-wallet-only" &&
    candidate.legalOwnershipClaim === false &&
    typeof candidate.evidence === "object" &&
    candidate.evidence !== null
  );
}

function normalizeStoredReceipt(
  receipt: ArkheCreatorReceipt,
): ArkheCreatorReceipt {
  const canonicalTau = projectCreatorEpistemicTauPtBr(receipt.status);
  if (receipt.epistemicTauLabelPtBr === canonicalTau) {
    return receipt;
  }
  return {
    ...receipt,
    epistemicTauLabelPtBr: projectCreatorEpistemicTauPtBr(receipt.status),
  };
}

function loadPersistedReceipts(): ArkheCreatorReceipt[] {
  if (typeof window === "undefined") {
    return [];
  }
  try {
    const raw = window.localStorage.getItem(CREATOR_RECEIPTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Partial<ArkheCreatorReceiptStore>;
    if (
      parsed.schema !== CREATOR_RECEIPT_STORE_SCHEMA ||
      !Array.isArray(parsed.receipts)
    ) {
      return [];
    }
    return parsed.receipts
      .filter(isValidStoredReceipt)
      .slice(0, MAX_STORED_RECEIPTS)
      .map(normalizeStoredReceipt);
  } catch {
    return [];
  }
}

function savePersistedReceipts(receipts: readonly ArkheCreatorReceipt[]): boolean {
  if (typeof window === "undefined") return false;
  try {
    const payload: ArkheCreatorReceiptStore = {
      schema: CREATOR_RECEIPT_STORE_SCHEMA,
      updatedAtUtc: new Date().toISOString(),
      receipts: receipts.slice(0, MAX_STORED_RECEIPTS),
    };
    window.localStorage.setItem(
      CREATOR_RECEIPTS_STORAGE_KEY,
      JSON.stringify(payload),
    );
    return true;
  } catch {
    return false;
  }
}

function getInjectedSolanaProvider(): SolanaWalletProvider | null {
  if (typeof window === "undefined") return null;
  const provider = (window as WindowWithSolana).solana;
  if (provider && typeof provider.connect === "function") {
    return provider;
  }
  return null;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function extractBlockhashFromRpcResult(result: unknown): string | null {
  if (typeof result !== "object" || result === null || Array.isArray(result)) {
    return null;
  }
  const obj = result as Record<string, unknown>;
  if (obj.mode === "offline_fallback") {
    return null;
  }
  const value = obj.value;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const blockhash = (value as Record<string, unknown>).blockhash;
  if (typeof blockhash === "string" && BASE58_HASH_RE.test(blockhash.trim())) {
    return blockhash.trim();
  }
  return null;
}

export function CreatorPanel({
  statusData,
  backendState,
  backendError,
  onRetryBackend,
}: CreatorPanelProps) {
  const [draft, setDraft] = useState<CreatorDraft>(() => loadPersistedDraft());
  const [receipts, setReceipts] = useState<ArkheCreatorReceipt[]>(() =>
    loadPersistedReceipts(),
  );
  const [walletProvider, setWalletProvider] =
    useState<SolanaWalletProvider | null>(null);
  const [walletAddress, setWalletAddress] = useState<string | null>(null);
  const [walletConnecting, setWalletConnecting] = useState<boolean>(false);
  const [signing, setSigning] = useState<boolean>(false);
  const [signatureProofHex, setSignatureProofHex] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>(
    "Preencha e revise o rascunho de atestação antes de assinar na Solana Devnet.",
  );

  useEffect(() => {
    const provider = getInjectedSolanaProvider();
    setWalletProvider(provider);
    if (provider?.publicKey) {
      setWalletAddress(provider.publicKey.toBase58());
    }
  }, []);

  useEffect(() => {
    savePersistedDraft(draft);
  }, [draft]);

  const capability: ArkheCapabilityEntry =
    statusData?.capabilities?.creator_solana_devnet ?? {
      status: backendState === "loading" ? "UNKNOWN" : "UNAVAILABLE",
      justification:
        backendState === "loading"
          ? "Consultando GET /api/status para confirmar disponibilidade do RPC Solana Devnet."
          : "Backend /api/status indisponível ou em modo offline; capacidade declarada como UNAVAILABLE (fail-closed).",
      route: "/creator",
      backendDependency:
        "/api/status, /api/rpc, /api/verify, carteira Solana compatível no navegador",
    };

  const devnetReachable = Boolean(statusData?.arkheChain?.devnetRpc?.reachable);
  const canSubmitDevnetMemo = Boolean(
    walletProvider &&
      walletAddress &&
      devnetReachable &&
      draft.reviewed &&
      typeof walletProvider.signAndSendTransaction === "function",
  );
  const canSignOffchainPreCheck = Boolean(
    walletProvider &&
      walletAddress &&
      devnetReachable &&
      draft.reviewed &&
      typeof walletProvider.signMessage === "function",
  );

  const canonicalPreSignPayload = {
    schema: "arkhe.creator.presign.v1",
    network: "devnet",
    memoProgramId: SOLANA_MEMO_V2_PROGRAM_ID,
    custody: "client-wallet-only",
    legalOwnershipClaim: false,
    payerPublicKey: walletAddress ?? "NAO_CONECTADA",
    assetTitle: draft.assetTitle.trim(),
    contentDigestSha256: draft.contentDigestSha256.trim().toLowerCase(),
    memoNote: draft.memoNote.trim(),
  };

  function recordReceipt(receipt: ArkheCreatorReceipt) {
    setReceipts((prev) => {
      const next = [receipt, ...prev].slice(0, MAX_STORED_RECEIPTS);
      savePersistedReceipts(next);
      return next;
    });
  }

  async function handleConnectWallet() {
    setValidationError(null);
    const provider = getInjectedSolanaProvider();
    if (!provider || typeof provider.connect !== "function") {
      setValidationError(
        "Nenhuma carteira Solana compatível detectada no navegador (window.solana ausente). Conexão não simulada.",
      );
      return;
    }
    setWalletConnecting(true);
    try {
      const response = await provider.connect();
      const pubkey =
        response?.publicKey?.toBase58?.() ??
        provider.publicKey?.toBase58?.() ??
        null;
      if (!pubkey) {
        throw new Error("A carteira não retornou uma chave pública válida.");
      }
      setWalletProvider(provider);
      setWalletAddress(pubkey);
      setStatusMessage(
        `Carteira Solana conectada (somente chave pública): ${pubkey}`,
      );
    } catch (error) {
      const detail =
        error instanceof Error
          ? error.message
          : "conexão rejeitada pela carteira";
      setValidationError(`Falha ao conectar carteira Solana: ${detail}`);
    } finally {
      setWalletConnecting(false);
    }
  }

  async function handleDisconnectWallet() {
    if (signing) return;
    setValidationError(null);
    if (walletProvider && typeof walletProvider.disconnect === "function") {
      try {
        await walletProvider.disconnect();
      } catch {
        // Ignora erro de desconexão do provedor externo e limpa estado local
      }
    }
    setWalletAddress(null);
    setSignatureProofHex(null);
    setStatusMessage("Carteira desconectada localmente.");
  }

  function handlePrepareReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (signing) return;
    setValidationError(null);
    setSignatureProofHex(null);

    const trimmedTitle = draft.assetTitle.trim();
    const trimmedDigest = draft.contentDigestSha256.trim().toLowerCase();

    if (trimmedTitle.length < 3) {
      setValidationError(
        "Informe um título de artefato com pelo menos 3 caracteres.",
      );
      setDraft((prev) => ({ ...prev, reviewed: false }));
      return;
    }
    if (isPlaceholderSha256Hex(trimmedDigest)) {
      setValidationError(
        "Digest SHA-256 placeholder trivial (64 dígitos hexadecimais idênticos) rejeitado em modo fail-closed. Informe o hash real do artefato.",
      );
      setDraft((prev) => ({ ...prev, reviewed: false }));
      return;
    }
    if (!isCanonicalNonPlaceholderSha256Hex(trimmedDigest)) {
      setValidationError(
        "Informe um digest SHA-256 hexadecimal válido com exatamente 64 caracteres (0-9, a-f).",
      );
      setDraft((prev) => ({ ...prev, reviewed: false }));
      return;
    }

    setDraft((prev) => ({
      ...prev,
      assetTitle: trimmedTitle,
      contentDigestSha256: trimmedDigest,
      reviewed: true,
    }));
    setStatusMessage(
      "Resumo pré-assinatura preparado e salvo localmente (nenhuma transação foi enviada ainda).",
    );
  }

  function handleClearDraft() {
    if (signing) return;
    setDraft(EMPTY_DRAFT);
    setValidationError(null);
    setSignatureProofHex(null);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.removeItem(CREATOR_DRAFT_STORAGE_KEY);
      } catch {
        // Sem impacto se storage estiver bloqueado
      }
    }
    setStatusMessage("Rascunho pré-assinatura limpo.");
  }

  async function handleSubmitDevnetMemo() {
    if (signing) return;
    setValidationError(null);
    if (
      !canSubmitDevnetMemo ||
      !walletProvider?.signAndSendTransaction ||
      !walletAddress ||
      !isCanonicalNonPlaceholderSha256Hex(draft.contentDigestSha256)
    ) {
      setValidationError(
        "Envio Memo v2 requer carteira Solana com signAndSendTransaction, RPC Devnet acessível, digest SHA-256 real não-placeholder e revisão pré-assinatura confirmada.",
      );
      return;
    }

    const operationId = generateCreatorOperationId();
    const memoPayload = buildCanonicalMemoPayload(draft, operationId);
    setSigning(true);
    setStatusMessage(
      `Operação ${operationId}: consultando getLatestBlockhash somente leitura via POST /api/rpc...`,
    );

    try {
      // 1. Consulta recente blockhash via proxy somente leitura POST /api/rpc
      const rpcRes = await fetch("/api/rpc", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "getLatestBlockhash",
          params: [{ commitment: "confirmed" }],
          network: "devnet",
        }),
      });
      if (!rpcRes.ok) {
        throw new Error(`POST /api/rpc retornou HTTP ${rpcRes.status}.`);
      }
      const parsedRpc = await safeParseJsonResponse(rpcRes, "/api/rpc");
      if (!parsedRpc.ok) {
        throw new Error(parsedRpc.message);
      }
      const validatedRpc = validateRpcApiResponse(parsedRpc.data);
      if (!validatedRpc.ok) {
        throw new Error(validatedRpc.message);
      }
      if (validatedRpc.data.error) {
        throw new Error(
          `RPC Devnet recusou getLatestBlockhash: ${validatedRpc.data.error.message}`,
        );
      }
      const recentBlockhash = extractBlockhashFromRpcResult(
        validatedRpc.data.result,
      );
      if (!recentBlockhash) {
        throw new Error(
          "RPC Solana Devnet em fallback offline ou sem blockhash válido; envio bloqueado em modo fail-closed.",
        );
      }

      // 2. Montagem determinística da instrução Memo v2 e assinatura exclusiva na carteira do navegador
      const transaction = buildSolanaMemoV2Transaction({
        payerPublicKey: walletAddress,
        recentBlockhash,
        memoPayload,
      });

      setStatusMessage(
        `Operação ${operationId}: aguardando aprovação e transmissão na carteira externa (Solana Devnet)...`,
      );
      const sendResult = await walletProvider.signAndSendTransaction(
        transaction,
        { skipPreflight: false, preflightCommitment: "confirmed" },
      );
      const signature =
        typeof sendResult === "string"
          ? sendResult.trim()
          : typeof sendResult?.signature === "string"
            ? sendResult.signature.trim()
            : "";

      if (!BASE58_SIG_RE.test(signature)) {
        throw new Error(
          "A carteira não retornou uma assinatura Base58 válida para a transação.",
        );
      }

      // 3. Nunca afirmar sucesso antes da verificação via POST /api/verify
      setStatusMessage(
        `Operação ${operationId}: assinatura ${signature} recebida; verificando confirmação on-chain via POST /api/verify...`,
      );
      const verifyRes = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ signature, network: "devnet" }),
      });

      let verifyConfirmed = false;
      let verifyMode: "live" | "offline_fallback" | "schema_error" =
        "offline_fallback";
      let verifyReason =
        "Falha ao consultar POST /api/verify; recibo mantido em HOLD (fail-closed).";
      let checkedAtUtc: string | null = new Date().toISOString();

      if (!verifyRes.ok) {
        verifyReason = `POST /api/verify retornou HTTP ${verifyRes.status}; confirmação não comprovada (HOLD).`;
      } else {
        const parsedVerify = await safeParseJsonResponse(
          verifyRes,
          "/api/verify",
        );
        if (!parsedVerify.ok) {
          verifyMode = "schema_error";
          verifyReason = parsedVerify.message;
        } else {
          const validatedVerify = validateVerifyApiResponse(parsedVerify.data);
          if (!validatedVerify.ok) {
            verifyMode = "schema_error";
            verifyReason = validatedVerify.message;
          } else {
            verifyMode = validatedVerify.data.mode;
            verifyConfirmed =
              validatedVerify.data.verified === true &&
              validatedVerify.data.mode === "live";
            verifyReason =
              validatedVerify.data.reason ??
              (verifyConfirmed
                ? "Recibo confirmado na Solana Devnet."
                : "Assinatura ainda não confirmada na Solana Devnet (HOLD).");
            checkedAtUtc = validatedVerify.data.checkedAt;
          }
        }
      }

      const receiptStatus: ArkheCreatorReceiptStatus = verifyConfirmed
        ? "CONFIRMED_DEVNET"
        : "UNCONFIRMED_HOLD";
      const receipt: ArkheCreatorReceipt = {
        schema: CREATOR_RECEIPT_SCHEMA,
        operationId,
        status: receiptStatus,
        epistemicStatus: verifyConfirmed ? "VERIFIED" : "HOLD",
        epistemicTauLabelPtBr: projectCreatorEpistemicTauPtBr(receiptStatus),
        createdAtUtc: new Date().toISOString(),
        network: "devnet",
        custody: "client-wallet-only",
        legalOwnershipClaim: false,
        submissionMode: "solana_devnet_memo_v2",
        evidence: {
          memoProgramId: SOLANA_MEMO_V2_PROGRAM_ID,
          payerPublicKey: walletAddress,
          assetTitle: draft.assetTitle.trim(),
          contentDigestSha256: draft.contentDigestSha256.trim().toLowerCase(),
          memoNote: draft.memoNote.trim(),
          memoPayload,
          recentBlockhash,
          transactionSignature: signature,
          offchainSignatureHex: null,
          verifyEndpoint: "/api/verify",
          verifyMode,
          verifyConfirmed,
          verifyReason,
          checkedAtUtc,
        },
      };
      recordReceipt(receipt);

      if (verifyConfirmed) {
        setStatusMessage(
          `Operação ${operationId} confirmada na Solana Devnet via POST /api/verify (${signature}).`,
        );
      } else {
        setValidationError(
          `Operação ${operationId} registrada em HOLD (não confirmada): ${verifyReason}`,
        );
        setStatusMessage(
          `Recibo ${operationId} salvo localmente em estado UNCONFIRMED_HOLD.`,
        );
      }
    } catch (error) {
      const detail =
        error instanceof Error
          ? error.message
          : "operação cancelada ou recusada";
      setValidationError(
        `Falha fail-closed na operação ${operationId}: ${detail}`,
      );
      setStatusMessage(
        `Operação ${operationId} interrompida sem confirmação on-chain.`,
      );
    } finally {
      setSigning(false);
    }
  }

  async function handleSignPreCheckMessage() {
    if (signing) return;
    setValidationError(null);
    if (
      !canSignOffchainPreCheck ||
      !walletProvider?.signMessage ||
      !walletAddress ||
      !isCanonicalNonPlaceholderSha256Hex(draft.contentDigestSha256)
    ) {
      setValidationError(
        "Assinatura pré-envio requer carteira Solana conectada, RPC Devnet acessível, digest SHA-256 real não-placeholder e revisão confirmada.",
      );
      return;
    }
    const operationId = generateCreatorOperationId();
    const memoPayload = buildCanonicalMemoPayload(draft, operationId);
    setSigning(true);
    try {
      const encoded = new TextEncoder().encode(
        JSON.stringify({ ...canonicalPreSignPayload, operationId }),
      );
      const signed = await walletProvider.signMessage(encoded, "utf8");
      const hex = bytesToHex(signed.signature);
      setSignatureProofHex(hex);
      const fallbackStatus: ArkheCreatorReceiptStatus =
        "SIGNED_OFFCHAIN_UNVERIFIED";
      const receipt: ArkheCreatorReceipt = {
        schema: CREATOR_RECEIPT_SCHEMA,
        operationId,
        status: fallbackStatus,
        epistemicStatus: "HOLD",
        epistemicTauLabelPtBr: projectCreatorEpistemicTauPtBr(fallbackStatus),
        createdAtUtc: new Date().toISOString(),
        network: "devnet",
        custody: "client-wallet-only",
        legalOwnershipClaim: false,
        submissionMode: "wallet_sign_message_fallback",
        evidence: {
          memoProgramId: SOLANA_MEMO_V2_PROGRAM_ID,
          payerPublicKey: walletAddress,
          assetTitle: draft.assetTitle.trim(),
          contentDigestSha256: draft.contentDigestSha256.trim().toLowerCase(),
          memoNote: draft.memoNote.trim(),
          memoPayload,
          recentBlockhash: null,
          transactionSignature: null,
          offchainSignatureHex: hex,
          verifyEndpoint: null,
          verifyMode: "not_requested",
          verifyConfirmed: false,
          verifyReason:
            "Fallback auditável via signMessage (sem transmissão on-chain); estado epistêmico mantido em HOLD.",
          checkedAtUtc: new Date().toISOString(),
        },
      };
      recordReceipt(receipt);
      setStatusMessage(
        `Mensagem de revisão assinada pela carteira externa (${operationId}). Nenhuma transação on-chain foi transmitida.`,
      );
    } catch (error) {
      const detail =
        error instanceof Error ? error.message : "assinatura cancelada";
      setValidationError(`Assinatura rejeitada pela carteira: ${detail}`);
    } finally {
      setSigning(false);
    }
  }

  function handleExportReceiptJson(receipt: ArkheCreatorReceipt) {
    setValidationError(null);
    const filename = `arkhe-creator-receipt-${receipt.operationId.toLowerCase()}.json`;
    const result = triggerJsonBlobDownload(
      JSON.stringify(receipt, null, 2),
      filename,
    );
    if (!result.ok) {
      setValidationError(result.error);
      return;
    }
    setStatusMessage(`Recibo ${receipt.operationId} exportado em JSON (${filename}).`);
  }

  function handleClearReceipts() {
    if (signing) return;
    setReceipts([]);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.removeItem(CREATOR_RECEIPTS_STORAGE_KEY);
      } catch {
        // Sem impacto se storage estiver bloqueado
      }
    }
    setStatusMessage("Histórico local de recibos Creator limpo.");
  }

  const latestReceipt = receipts[0] ?? null;

  const capabilityBadgeClass =
    capability.status === "AVAILABLE"
      ? "badge-ok"
      : capability.status === "UNAVAILABLE"
        ? "badge-error"
        : "badge-warn";

  return (
    <>
      <section
        className="usf-authority-banner"
        role="region"
        aria-labelledby="creator-capability-heading"
      >
        <div className="card-title-row">
          <h2 id="creator-capability-heading">
            Fronteira de Capacidade · Arkhe Creator (Solana Devnet)
          </h2>
          <span
            className={`badge ${capabilityBadgeClass}`}
            data-capability-status={capability.status}
          >
            {capability.status}
          </span>
        </div>
        <p>{capability.justification}</p>
        <p>
          <strong>Aviso legal e técnico:</strong> registros em Solana Devnet são
          estritamente técnicos de teste e{" "}
          <strong>não conferem propriedade legal</strong>. O portal{" "}
          <code>arkhe.computer</code> não realiza custódia de chaves, não simula
          carteira e mantém <code>POST /api/rpc</code> estritamente somente
          leitura.
        </p>
        <div className="meta-row usf-authority-meta">
          <span>rede: devnet (somente teste)</span>
          <span>programa memo v2: {SOLANA_MEMO_V2_PROGRAM_ID}</span>
          <span>
            rpc devnet:{" "}
            {backendState === "loading"
              ? "consultando..."
              : devnetReachable
                ? "acessível"
                : "inacessível / offline"}
          </span>
          <span>
            carteira detectada:{" "}
            {walletProvider ? "provedor Solana presente" : "nenhuma carteira"}
          </span>
        </div>
        {backendError && onRetryBackend && (
          <div className="form-row">
            <button type="button" className="btn" onClick={onRetryBackend}>
              Reconsultar /api/status
            </button>
          </div>
        )}
      </section>

      <section className="section" aria-labelledby="creator-wallet-heading">
        <div className="section-header">
          <h2 id="creator-wallet-heading">
            1. Conexão Real de Carteira Solana (Sem Simulação)
          </h2>
          <p className="section-subtitle">
            Detecção passiva de <code>window.solana</code>. Nenhuma chave privada
            sai da sua carteira.
          </p>
        </div>

        <div className="card">
          {walletProvider ? (
            <>
              <div className="card-title-row">
                <h3>Provedor Solana detectado no navegador</h3>
                <span
                  className={`badge ${walletAddress ? "badge-ok" : "badge-info"}`}
                >
                  {walletAddress ? "Conectada" : "Desconectada"}
                </span>
              </div>
              {walletAddress ? (
                <>
                  <p>
                    Chave pública ativa: <code>{walletAddress}</code>
                  </p>
                  <div className="form-row">
                    <button
                      type="button"
                      className="btn"
                      disabled={signing}
                      onClick={() => void handleDisconnectWallet()}
                    >
                      Desconectar carteira
                    </button>
                  </div>
                </>
              ) : (
                <div className="form-row">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={walletConnecting}
                    onClick={() => void handleConnectWallet()}
                  >
                    {walletConnecting
                      ? "Conectando..."
                      : "Conectar carteira Solana"}
                  </button>
                </div>
              )}
            </>
          ) : (
            <>
              <div className="card-title-row">
                <h3>Carteira Solana não detectada</h3>
                <span className="badge badge-warn">UNAVAILABLE</span>
              </div>
              <p>
                Nenhum provedor compatível (ex.: Phantom, Solflare ou Backpack em
                modo Devnet) foi encontrado em <code>window.solana</code>. Você
                ainda pode preparar e revisar o rascunho canônico abaixo; as
                etapas de assinatura e envio permanecem desabilitadas até que uma
                carteira real esteja disponível.
              </p>
            </>
          )}
        </div>
      </section>

      <section className="section" aria-labelledby="creator-presign-heading">
        <div className="section-header">
          <h2 id="creator-presign-heading">
            2. Preparação, Revisão Pré-Assinatura e Envio Memo v2 (Solana Devnet)
          </h2>
          <p className="section-subtitle">
            Rascunho não-secreto persistido localmente em{" "}
            <code>localStorage</code> para revisão obrigatória antes de assinar e
            verificar em <code>POST /api/verify</code>.
          </p>
        </div>

        <div className="card">
          <form onSubmit={handlePrepareReview} aria-busy={signing} noValidate>
            <div className="verify-form-grid">
              <div className="verify-field">
                <label htmlFor="creator-title-input">Título do artefato:</label>
                <input
                  id="creator-title-input"
                  type="text"
                  className="field-input"
                  placeholder="Ex.: Especificação USF P7 v1"
                  value={draft.assetTitle}
                  disabled={signing}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      assetTitle: e.target.value,
                      reviewed: false,
                    }))
                  }
                />
              </div>

              <div className="verify-field">
                <label htmlFor="creator-network-select">
                  Rede Solana (travada):
                </label>
                <select
                  id="creator-network-select"
                  className="field-select"
                  value="devnet"
                  disabled
                  aria-readonly="true"
                >
                  <option value="devnet">devnet (somente teste)</option>
                </select>
              </div>
            </div>

            <div className="verify-field form-row-spaced">
              <label htmlFor="creator-digest-input">
                Digest SHA-256 do conteúdo (64 hex):
              </label>
              <input
                id="creator-digest-input"
                type="text"
                className="field-input field-input-full"
                placeholder="Ex.: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                value={draft.contentDigestSha256}
                disabled={signing}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    contentDigestSha256: e.target.value,
                    reviewed: false,
                  }))
                }
              />
            </div>

            <div className="verify-field form-row-spaced">
              <label htmlFor="creator-memo-input">
                Nota técnica opcional (máx. 240 caracteres):
              </label>
              <textarea
                id="creator-memo-input"
                className="field-textarea"
                maxLength={240}
                placeholder="Contexto verificável da atestação na Devnet..."
                value={draft.memoNote}
                disabled={signing}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    memoNote: e.target.value,
                    reviewed: false,
                  }))
                }
              />
            </div>

            <div className="form-row form-row-spaced">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={signing}
              >
                Preparar revisão pré-assinatura
              </button>
              <button
                type="button"
                className="btn"
                disabled={signing}
                onClick={handleClearDraft}
              >
                Limpar rascunho
              </button>
              {canSubmitDevnetMemo && (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={signing}
                  onClick={() => void handleSubmitDevnetMemo()}
                >
                  {signing
                    ? "Aguardando carteira e /api/verify..."
                    : "Assinar e enviar Memo v2 (Solana Devnet)"}
                </button>
              )}
              {canSignOffchainPreCheck && (
                <button
                  type="button"
                  className="btn"
                  disabled={signing}
                  onClick={() => void handleSignPreCheckMessage()}
                >
                  {signing
                    ? "Aguardando carteira..."
                    : "Assinar payload de revisão"}
                </button>
              )}
            </div>
          </form>

          {validationError && (
            <p role="alert" className="alert-error">
              {validationError}
            </p>
          )}

          <p role="status" aria-live="polite" className="status-note">
            Estado da capacidade: {capability.status}. {statusMessage}
          </p>

          <pre
            className="code-panel"
            tabIndex={0}
            aria-label="Payload canônico pré-assinatura"
          >
            <code>{JSON.stringify(canonicalPreSignPayload, null, 2)}</code>
          </pre>

          {signatureProofHex && (
            <div className="meta-row">
              <span>assinatura ed25519 (hex): {signatureProofHex}</span>
            </div>
          )}
        </div>
      </section>

      <section className="section" aria-labelledby="creator-receipts-heading">
        <div className="section-header">
          <h2 id="creator-receipts-heading">
            3. Recibo Verificável e Histórico Local (OperationID + Status +
            Evidence)
          </h2>
          <p className="section-subtitle">
            Recibos não-secretos persistidos em{" "}
            <code>{CREATOR_RECEIPTS_STORAGE_KEY}</code> com exportação JSON
            fail-closed.
          </p>
        </div>

        <div className="card">
          {latestReceipt ? (
            <div data-testid="creator-latest-receipt">
              <div className="card-title-row">
                <h3>Último recibo emitido</h3>
                <span
                  className={`badge ${
                    latestReceipt.status === "CONFIRMED_DEVNET"
                      ? "badge-ok"
                      : "badge-warn"
                  }`}
                  data-testid="creator-receipt-status"
                >
                  {latestReceipt.status}
                </span>
              </div>
              <div className="meta-row">
                <span data-testid="creator-receipt-opid">
                  OperationID: {latestReceipt.operationId}
                </span>
                <span>epistemicStatus: {latestReceipt.epistemicStatus}</span>
                <span data-testid="creator-receipt-tau">
                  disciplina tau: {latestReceipt.epistemicTauLabelPtBr}
                </span>
                <span>modo: {latestReceipt.submissionMode}</span>
              </div>
              <p>{latestReceipt.evidence.verifyReason}</p>
              <div className="form-row form-row-spaced">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => handleExportReceiptJson(latestReceipt)}
                >
                  Exportar recibo JSON
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={signing}
                  onClick={handleClearReceipts}
                >
                  Limpar histórico de recibos
                </button>
              </div>
              <pre
                className="code-panel"
                tabIndex={0}
                aria-label="Evidência estruturada do último recibo Creator"
              >
                <code>{JSON.stringify(latestReceipt, null, 2)}</code>
              </pre>
            </div>
          ) : (
            <p>
              Nenhum recibo emitido ainda neste navegador. Prepare a revisão
              pré-assinatura e assine com sua carteira Solana Devnet para gerar
              um recibo verificável.
            </p>
          )}

          {receipts.length > 1 && (
            <div className="form-row-spaced">
              <h3>Histórico persistido ({receipts.length})</h3>
              <ul className="plain-list">
                {receipts.slice(1).map((item) => (
                  <li key={item.operationId} className="meta-row">
                    <code>{item.operationId}</code>
                    <span>{item.status}</span>
                    <span>{item.evidence.assetTitle}</span>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => handleExportReceiptJson(item)}
                    >
                      Exportar JSON
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </section>
    </>
  );
}
