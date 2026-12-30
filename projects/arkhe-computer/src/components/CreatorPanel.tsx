import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import type {
  ArkheCapabilityEntry,
  ArkheStatusResponse,
} from "../../lib/contracts";
import { triggerJsonBlobDownload } from "../lib/blob-download.ts";

interface SolanaWalletProvider {
  isPhantom?: boolean;
  isBackpack?: boolean;
  isSolflare?: boolean;
  publicKey?: { toBase58(): string } | null;
  connect?: (options?: { onlyIfTrusted?: boolean }) => Promise<{ publicKey: { toBase58(): string } }>;
  disconnect?: () => Promise<void>;
  signMessage?: (message: Uint8Array, display?: string) => Promise<{ signature: Uint8Array }>;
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

export const CREATOR_RECEIPT_SCHEMA = "arkhe.creator.receipt.v1" as const;
export const CREATOR_RECEIPT_STORE_SCHEMA = "arkhe.creator.receipt-store.v1" as const;
export const CREATOR_RECEIPTS_STORAGE_KEY = "arkhe.creator.receipts.v1" as const;
export const MAX_STORED_CREATOR_RECEIPTS = 25;

export interface CreatorReceiptEvidence {
  readonly signerPublicKey: string;
  readonly assetTitle: string;
  readonly contentDigestSha256: string;
  readonly memoNote: string;
  readonly canonicalPayloadSchema: "arkhe.creator.presign.v1";
  readonly canonicalPayloadJson: string;
  readonly signatureAlgorithm: "Ed25519";
  readonly signatureHex: string;
}

export interface CreatorReceipt {
  readonly schema: typeof CREATOR_RECEIPT_SCHEMA;
  readonly operationId: string;
  readonly status: "SIGNED_OFFCHAIN_PRECHECK";
  readonly createdAtUtc: string;
  readonly network: "devnet";
  readonly custody: "client-wallet-only";
  readonly onchainSubmission: "PROPOSED_OUT_OF_SCOPE";
  readonly legalOwnershipClaim: false;
  readonly evidence: CreatorReceiptEvidence;
}

interface CreatorReceiptStore {
  readonly schema: typeof CREATOR_RECEIPT_STORE_SCHEMA;
  readonly updatedAtUtc: string;
  readonly receipts: readonly CreatorReceipt[];
}

export interface CreatorPanelProps {
  statusData: ArkheStatusResponse | null;
  backendState: "loading" | "live" | "degraded" | "unavailable";
  backendError: string | null;
  onRetryBackend?: () => void;
}

const DRAFT_STORAGE_KEY = "arkhe.creator.draft.v1";
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const HEX_BYTES_RE = /^[0-9a-fA-F]+$/;

const EMPTY_DRAFT: CreatorDraft = {
  assetTitle: "",
  contentDigestSha256: "",
  memoNote: "",
  reviewed: false,
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

function isValidCreatorReceipt(value: unknown): value is CreatorReceipt {
  if (!isPlainObject(value)) return false;
  if (value.schema !== CREATOR_RECEIPT_SCHEMA) return false;
  if (typeof value.operationId !== "string" || !value.operationId.startsWith("ARK-CRT-")) {
    return false;
  }
  if (value.status !== "SIGNED_OFFCHAIN_PRECHECK") return false;
  if (typeof value.createdAtUtc !== "string" || value.createdAtUtc.length === 0) return false;
  if (value.network !== "devnet") return false;
  if (value.custody !== "client-wallet-only") return false;
  if (value.onchainSubmission !== "PROPOSED_OUT_OF_SCOPE") return false;
  if (value.legalOwnershipClaim !== false) return false;
  if (!isPlainObject(value.evidence)) return false;
  const ev = value.evidence;
  if (typeof ev.signerPublicKey !== "string" || ev.signerPublicKey.length === 0) return false;
  if (typeof ev.assetTitle !== "string" || ev.assetTitle.trim().length < 3) return false;
  if (typeof ev.contentDigestSha256 !== "string" || !SHA256_HEX_RE.test(ev.contentDigestSha256)) {
    return false;
  }
  if (typeof ev.memoNote !== "string") return false;
  if (ev.canonicalPayloadSchema !== "arkhe.creator.presign.v1") return false;
  if (typeof ev.canonicalPayloadJson !== "string" || ev.canonicalPayloadJson.length === 0) {
    return false;
  }
  if (ev.signatureAlgorithm !== "Ed25519") return false;
  if (
    typeof ev.signatureHex !== "string" ||
    ev.signatureHex.length < 2 ||
    ev.signatureHex.length % 2 !== 0 ||
    !HEX_BYTES_RE.test(ev.signatureHex)
  ) {
    return false;
  }
  return true;
}

function loadPersistedCreatorReceipts():
  | { readonly ok: true; readonly receipts: CreatorReceipt[] }
  | { readonly ok: false; readonly receipts: CreatorReceipt[]; readonly error: string } {
  if (typeof window === "undefined" || !window.localStorage) {
    return {
      ok: false,
      receipts: [],
      error: "Armazenamento local indisponível neste ambiente.",
    };
  }
  let raw: string | null;
  try {
    raw = window.localStorage.getItem(CREATOR_RECEIPTS_STORAGE_KEY);
  } catch {
    return {
      ok: false,
      receipts: [],
      error: "Não foi possível ler o histórico local de recibos do Creator (acesso bloqueado).",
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
        "Histórico local de recibos do Creator corrompido (JSON inválido); ignorado em modo fail-closed.",
    };
  }
  if (
    !isPlainObject(parsed) ||
    parsed.schema !== CREATOR_RECEIPT_STORE_SCHEMA ||
    !Array.isArray(parsed.receipts)
  ) {
    return {
      ok: false,
      receipts: [],
      error:
        "Versão de schema do histórico local de recibos do Creator incompatível; ignorado em modo fail-closed.",
    };
  }
  const validReceipts = parsed.receipts.filter(isValidCreatorReceipt);
  if (validReceipts.length !== parsed.receipts.length) {
    return {
      ok: false,
      receipts: validReceipts,
      error:
        "Alguns recibos persistidos do Creator estavam malformados e foram descartados em modo fail-closed.",
    };
  }
  return { ok: true, receipts: validReceipts };
}

function saveCreatorReceiptToHistory(
  receipt: CreatorReceipt,
):
  | { readonly ok: true; readonly receipts: CreatorReceipt[] }
  | { readonly ok: false; readonly receipts: CreatorReceipt[]; readonly error: string } {
  const existing = loadPersistedCreatorReceipts();
  const deduped = existing.receipts.filter((item) => item.operationId !== receipt.operationId);
  const next = [receipt, ...deduped].slice(0, MAX_STORED_CREATOR_RECEIPTS);

  if (typeof window === "undefined" || !window.localStorage) {
    return {
      ok: false,
      receipts: next,
      error: "Armazenamento local indisponível; o recibo não pôde ser persistido após reload.",
    };
  }

  const envelope: CreatorReceiptStore = {
    schema: CREATOR_RECEIPT_STORE_SCHEMA,
    updatedAtUtc: new Date().toISOString(),
    receipts: next,
  };

  try {
    window.localStorage.setItem(CREATOR_RECEIPTS_STORAGE_KEY, JSON.stringify(envelope));
    return { ok: true, receipts: next };
  } catch {
    return {
      ok: false,
      receipts: next,
      error:
        "Falha ao persistir recibo do Creator no localStorage (cota excedida ou armazenamento bloqueado).",
    };
  }
}

function clearCreatorReceiptHistory():
  | { readonly ok: true }
  | { readonly ok: false; readonly error: string } {
  if (typeof window === "undefined" || !window.localStorage) {
    return {
      ok: false,
      error: "Armazenamento local indisponível para limpeza.",
    };
  }
  try {
    window.localStorage.removeItem(CREATOR_RECEIPTS_STORAGE_KEY);
    return { ok: true };
  } catch {
    return {
      ok: false,
      error: "Falha ao limpar o histórico local de recibos do Creator.",
    };
  }
}

function serializeCreatorReceiptJson(receipt: CreatorReceipt): string {
  return JSON.stringify(receipt, null, 2);
}

function loadPersistedDraft(): CreatorDraft {
  if (typeof window === "undefined") {
    return EMPTY_DRAFT;
  }
  try {
    const raw = window.localStorage.getItem(DRAFT_STORAGE_KEY);
    if (!raw) return EMPTY_DRAFT;
    const parsed = JSON.parse(raw) as Partial<CreatorDraft>;
    return {
      assetTitle: typeof parsed.assetTitle === "string" ? parsed.assetTitle.slice(0, 120) : "",
      contentDigestSha256:
        typeof parsed.contentDigestSha256 === "string"
          ? parsed.contentDigestSha256.slice(0, 64)
          : "",
      memoNote: typeof parsed.memoNote === "string" ? parsed.memoNote.slice(0, 240) : "",
      reviewed: Boolean(parsed.reviewed),
    };
  } catch {
    return EMPTY_DRAFT;
  }
}

function savePersistedDraft(draft: CreatorDraft): boolean {
  if (typeof window === "undefined") return false;
  try {
    window.localStorage.setItem(DRAFT_STORAGE_KEY, JSON.stringify(draft));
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

export function CreatorPanel({
  statusData,
  backendState,
  backendError,
  onRetryBackend,
}: CreatorPanelProps) {
  const [draft, setDraft] = useState<CreatorDraft>(() => loadPersistedDraft());
  const [walletProvider, setWalletProvider] = useState<SolanaWalletProvider | null>(null);
  const [walletAddress, setWalletAddress] = useState<string | null>(null);
  const [walletConnecting, setWalletConnecting] = useState<boolean>(false);
  const [signing, setSigning] = useState<boolean>(false);
  const [signatureProofHex, setSignatureProofHex] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [exportFeedback, setExportFeedback] = useState<string | null>(null);
  const [receiptHistory, setReceiptHistory] = useState<CreatorReceipt[]>(() => {
    const loaded = loadPersistedCreatorReceipts();
    return loaded.receipts;
  });
  const [storageWarning, setStorageWarning] = useState<string | null>(() => {
    const loaded = loadPersistedCreatorReceipts();
    return loaded.ok ? null : loaded.error;
  });
  const [activeReceipt, setActiveReceipt] = useState<CreatorReceipt | null>(() => {
    const loaded = loadPersistedCreatorReceipts();
    return loaded.receipts[0] ?? null;
  });
  const [statusMessage, setStatusMessage] = useState<string>(
    "Estado da capacidade: PROPOSED. Preencha o rascunho de atestação para revisão pré-assinatura na Solana Devnet.",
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

  const capability: ArkheCapabilityEntry = statusData?.capabilities?.creator_solana_devnet ?? {
    status: backendState === "loading" ? "UNKNOWN" : "UNAVAILABLE",
    justification:
      backendState === "loading"
        ? "Consultando GET /api/status para confirmar disponibilidade do RPC Solana Devnet."
        : "Backend /api/status indisponível ou em modo offline; capacidade declarada como UNAVAILABLE (fail-closed).",
    route: "/creator",
    backendDependency: "/api/status, carteira Solana compatível no navegador",
  };

  const devnetReachable = Boolean(statusData?.arkheChain?.devnetRpc?.reachable);
  const canSignOffchainPreCheck = Boolean(
    walletProvider &&
      walletAddress &&
      devnetReachable &&
      draft.reviewed &&
      typeof walletProvider.signMessage === "function",
  );

  const canonicalPreSignPayload = {
    schema: "arkhe.creator.presign.v1" as const,
    network: "devnet" as const,
    custody: "client-wallet-only" as const,
    legalOwnershipClaim: false as const,
    payerPublicKey: walletAddress ?? "NAO_CONECTADA",
    assetTitle: draft.assetTitle.trim(),
    contentDigestSha256: draft.contentDigestSha256.trim().toLowerCase(),
    memoNote: draft.memoNote.trim(),
  };

  async function handleConnectWallet() {
    setValidationError(null);
    setExportFeedback(null);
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
      const pubkey = response?.publicKey?.toBase58?.() ?? provider.publicKey?.toBase58?.() ?? null;
      if (!pubkey) {
        throw new Error("A carteira não retornou uma chave pública válida.");
      }
      setWalletAddress(pubkey);
      setStatusMessage(`Carteira Solana conectada (somente chave pública): ${pubkey}`);
    } catch (error) {
      const detail = error instanceof Error ? error.message : "conexão rejeitada pela carteira";
      setValidationError(`Falha ao conectar carteira Solana: ${detail}`);
    } finally {
      setWalletConnecting(false);
    }
  }

  async function handleDisconnectWallet() {
    if (signing) return;
    setValidationError(null);
    setExportFeedback(null);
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
    setExportFeedback(null);
    setSignatureProofHex(null);

    const trimmedTitle = draft.assetTitle.trim();
    const trimmedDigest = draft.contentDigestSha256.trim().toLowerCase();

    if (trimmedTitle.length < 3) {
      setValidationError("Informe um título de artefato com pelo menos 3 caracteres.");
      setDraft((prev) => ({ ...prev, reviewed: false }));
      return;
    }
    if (!SHA256_HEX_RE.test(trimmedDigest)) {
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
      "Resumo pré-assinatura preparado e salvo localmente (sem envio on-chain automático).",
    );
  }

  function handleClearDraft() {
    if (signing) return;
    setDraft(EMPTY_DRAFT);
    setValidationError(null);
    setExportFeedback(null);
    setSignatureProofHex(null);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.removeItem(DRAFT_STORAGE_KEY);
      } catch {
        // Sem impacto se storage estiver bloqueado
      }
    }
    setStatusMessage("Rascunho pré-assinatura limpo.");
  }

  async function handleSignPreCheckMessage() {
    setValidationError(null);
    setExportFeedback(null);
    if (!canSignOffchainPreCheck || !walletProvider?.signMessage || !walletAddress) {
      setValidationError(
        "Assinatura pré-envio requer carteira Solana conectada, RPC Devnet acessível e revisão confirmada.",
      );
      return;
    }
    setSigning(true);
    try {
      const canonicalPayloadJson = JSON.stringify(canonicalPreSignPayload);
      const encoded = new TextEncoder().encode(canonicalPayloadJson);
      const signed = await walletProvider.signMessage(encoded, "utf8");
      if (!signed || !(signed.signature instanceof Uint8Array) || signed.signature.length === 0) {
        throw new Error("A carteira retornou uma assinatura Ed25519 vazia ou inválida.");
      }
      const signatureHex = bytesToHex(signed.signature);
      const receipt: CreatorReceipt = {
        schema: CREATOR_RECEIPT_SCHEMA,
        operationId: generateCreatorOperationId(),
        status: "SIGNED_OFFCHAIN_PRECHECK",
        createdAtUtc: new Date().toISOString(),
        network: "devnet",
        custody: "client-wallet-only",
        onchainSubmission: "PROPOSED_OUT_OF_SCOPE",
        legalOwnershipClaim: false,
        evidence: {
          signerPublicKey: walletAddress,
          assetTitle: canonicalPreSignPayload.assetTitle,
          contentDigestSha256: canonicalPreSignPayload.contentDigestSha256,
          memoNote: canonicalPreSignPayload.memoNote,
          canonicalPayloadSchema: canonicalPreSignPayload.schema,
          canonicalPayloadJson,
          signatureAlgorithm: "Ed25519",
          signatureHex,
        },
      };
      const persisted = saveCreatorReceiptToHistory(receipt);
      setReceiptHistory(persisted.receipts);
      setActiveReceipt(receipt);
      setStorageWarning(persisted.ok ? null : persisted.error);
      setSignatureProofHex(signatureHex);
      setStatusMessage(
        `Recibo ${receipt.operationId} emitido com prova de assinatura off-chain (signMessage). Nenhuma transação on-chain foi transmitida pelo portal.`,
      );
    } catch (error) {
      const detail = error instanceof Error ? error.message : "assinatura cancelada";
      setValidationError(`Assinatura rejeitada pela carteira: ${detail}`);
    } finally {
      setSigning(false);
    }
  }

  function handleExportReceiptJson(receipt: CreatorReceipt) {
    setValidationError(null);
    setExportFeedback(null);
    const serialized = serializeCreatorReceiptJson(receipt);
    const result = triggerJsonBlobDownload(
      serialized,
      `arkhe-creator-${receipt.operationId}.json`,
    );
    if (!result.ok) {
      setValidationError(result.error);
      return;
    }
    setExportFeedback(`Recibo ${receipt.operationId} exportado em JSON.`);
  }

  function handleClearReceiptHistory() {
    if (signing) return;
    setValidationError(null);
    setExportFeedback(null);
    const result = clearCreatorReceiptHistory();
    if (!result.ok) {
      setStorageWarning(result.error);
      return;
    }
    setReceiptHistory([]);
    setActiveReceipt(null);
    setSignatureProofHex(null);
    setStorageWarning(null);
    setStatusMessage("Histórico local de recibos do Creator limpo.");
  }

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
          <span className={`badge ${capabilityBadgeClass}`} data-capability-status={capability.status}>
            {capability.status}
          </span>
        </div>
        <p>{capability.justification}</p>
        <p>
          <strong>Aviso legal e técnico:</strong> registros em Solana Devnet são estritamente
          técnicos de teste e <strong>não conferem propriedade legal</strong>. O portal{" "}
          <code>arkhe.computer</code> não realiza custódia de chaves, não simula carteira e mantém{" "}
          <code>POST /api/rpc</code> estritamente somente leitura.
        </p>
        <div className="meta-row usf-authority-meta">
          <span>rede: devnet (somente teste)</span>
          <span>
            rpc devnet:{" "}
            {backendState === "loading"
              ? "consultando..."
              : devnetReachable
                ? "acessível"
                : "inacessível / offline"}
          </span>
          <span>
            carteira detectada: {walletProvider ? "provedor Solana presente" : "nenhuma carteira"}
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
          <h2 id="creator-wallet-heading">1. Conexão Real de Carteira Solana (Sem Simulação)</h2>
          <p className="section-subtitle">
            Detecção passiva de <code>window.solana</code>. Nenhuma chave privada sai da sua
            carteira.
          </p>
        </div>

        <div className="card">
          {walletProvider ? (
            <>
              <div className="card-title-row">
                <h3>Provedor Solana detectado no navegador</h3>
                <span className={`badge ${walletAddress ? "badge-ok" : "badge-info"}`}>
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
                    {walletConnecting ? "Conectando..." : "Conectar carteira Solana"}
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
                Nenhum provedor compatível (ex.: Phantom, Solflare ou Backpack em modo Devnet) foi
                encontrado em <code>window.solana</code>. Você ainda pode preparar e revisar o
                rascunho canônico abaixo; a etapa de assinatura criptográfica permanece desabilitada
                até que uma carteira real esteja disponível.
              </p>
            </>
          )}
        </div>
      </section>

      <section className="section" aria-labelledby="creator-presign-heading">
        <div className="section-header">
          <h2 id="creator-presign-heading">
            2. Preparação e Revisão Pré-Assinatura (Solana Devnet)
          </h2>
          <p className="section-subtitle">
            Rascunho não-secreto persistido localmente em <code>localStorage</code> para revisão
            antes de qualquer assinatura.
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
                <label htmlFor="creator-network-select">Rede Solana (travada):</label>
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
              <label htmlFor="creator-digest-input">Digest SHA-256 do conteúdo (64 hex):</label>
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
              <label htmlFor="creator-memo-input">Nota técnica opcional (máx. 240 caracteres):</label>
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
              <button type="submit" className="btn btn-primary" disabled={signing}>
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
              {canSignOffchainPreCheck && (
                <button
                  type="button"
                  className="btn"
                  disabled={signing}
                  onClick={() => void handleSignPreCheckMessage()}
                >
                  {signing ? "Aguardando carteira..." : "Assinar payload de revisão"}
                </button>
              )}
            </div>
          </form>

          {validationError && (
            <p role="alert" className="alert-error">
              {validationError}
            </p>
          )}

          {storageWarning && (
            <p role="alert" className="alert-error">
              {storageWarning}
            </p>
          )}

          <p role="status" aria-live="polite" className="status-note">
            {statusMessage}
          </p>

          {exportFeedback && (
            <p role="status" aria-live="polite" className="digest-feedback-ok">
              {exportFeedback}
            </p>
          )}

          <pre className="code-panel" tabIndex={0} aria-label="Payload canônico pré-assinatura">
            <code>{JSON.stringify(canonicalPreSignPayload, null, 2)}</code>
          </pre>

          {signatureProofHex && (
            <div className="meta-row">
              <span>assinatura ed25519 (hex): {signatureProofHex}</span>
            </div>
          )}
        </div>
      </section>

      {activeReceipt && (
        <section className="section" aria-labelledby="creator-receipt-section-heading">
          <div className="section-header">
            <h2 id="creator-receipt-section-heading">
              3. Recibo Verificável de Assinatura Off-Chain (I-10)
            </h2>
            <p className="section-subtitle">
              Registro local não-secreto contendo <code>OperationID</code>, <code>Status</code> e{" "}
              <code>Evidence</code> da prova <code>signMessage</code>. Envio de transação on-chain
              permanece <code>PROPOSED</code> (fora do escopo stateless do portal).
            </p>
          </div>

          <article
            className="card section-block"
            aria-labelledby="creator-active-receipt-heading"
            data-testid="creator-signed-receipt"
          >
            <div className="card-title-row">
              <div>
                <h3 id="creator-active-receipt-heading">
                  Recibo Verificável: {activeReceipt.operationId}
                </h3>
                <p className="field-hint">
                  Schema <code>{activeReceipt.schema}</code> · UTC{" "}
                  <span className="tabular-value">{activeReceipt.createdAtUtc}</span>
                </p>
              </div>
              <span className="badge badge-ok" data-testid="creator-receipt-status">
                {activeReceipt.status}
              </span>
            </div>

            <div className="meta-row">
              <span>OperationID: {activeReceipt.operationId}</span>
              <span>Rede: {activeReceipt.network}</span>
              <span>Envio on-chain: {activeReceipt.onchainSubmission}</span>
              <span>Propriedade legal: não</span>
            </div>

            <div className="verify-digest-box">
              <span className="kpi-label">Chave pública assinante (carteira externa):</span>
              <code className="digest-copy-value" data-testid="creator-receipt-signer">
                {activeReceipt.evidence.signerPublicKey}
              </code>
            </div>

            <div className="verify-digest-box">
              <span className="kpi-label">Digest SHA-256 do conteúdo:</span>
              <code className="digest-copy-value" data-testid="creator-receipt-digest">
                {activeReceipt.evidence.contentDigestSha256}
              </code>
            </div>

            <div className="verify-digest-box">
              <span className="kpi-label">Assinatura Ed25519 off-chain (hex):</span>
              <code className="digest-copy-value" data-testid="creator-receipt-signature">
                {activeReceipt.evidence.signatureHex}
              </code>
            </div>

            <div className="form-row form-row-spaced">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleExportReceiptJson(activeReceipt)}
              >
                Exportar recibo JSON
              </button>
              {receiptHistory.length > 0 && (
                <button
                  type="button"
                  className="btn"
                  disabled={signing}
                  onClick={handleClearReceiptHistory}
                >
                  Limpar histórico de recibos ({receiptHistory.length})
                </button>
              )}
            </div>

            <details className="details-box">
              <summary>Inspecionar JSON canônico do recibo</summary>
              <pre className="code-panel" tabIndex={0}>
                <code>{serializeCreatorReceiptJson(activeReceipt)}</code>
              </pre>
            </details>
          </article>

          {receiptHistory.length > 0 && (
            <div
              className="card"
              role="region"
              aria-labelledby="creator-receipt-history-heading"
              data-testid="creator-receipt-history"
            >
              <div className="card-title-row">
                <h3 id="creator-receipt-history-heading">
                  Histórico Local de Recibos Creator ({receiptHistory.length})
                </h3>
                <span className="badge badge-info">Persistência localStorage v1</span>
              </div>
              <div className="verify-history-list" role="list">
                {receiptHistory.map((item) => {
                  const isSelected = activeReceipt?.operationId === item.operationId;
                  return (
                    <div key={item.operationId} role="listitem" className="verify-history-item">
                      <button
                        type="button"
                        className="endpoint-btn"
                        aria-pressed={isSelected}
                        onClick={() => setActiveReceipt(item)}
                      >
                        <div className="card-title-row">
                          <strong>{item.operationId}</strong>
                          <span className="badge badge-ok">{item.status}</span>
                        </div>
                        <div className="meta-row">
                          <span>{item.evidence.assetTitle}</span>
                          <span>{item.evidence.signerPublicKey}</span>
                          <span>{item.createdAtUtc}</span>
                        </div>
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </section>
      )}
    </>
  );
}
