import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import type {
  ArkheCapabilityEntry,
  ArkheStatusResponse,
} from "../../lib/contracts";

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

export interface CreatorPanelProps {
  statusData: ArkheStatusResponse | null;
  backendState: "loading" | "live" | "degraded" | "unavailable";
  backendError: string | null;
  onRetryBackend?: () => void;
}

const DRAFT_STORAGE_KEY = "arkhe.creator.draft.v1";
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;

const EMPTY_DRAFT: CreatorDraft = {
  assetTitle: "",
  contentDigestSha256: "",
  memoNote: "",
  reviewed: false,
};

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
    schema: "arkhe.creator.presign.v1",
    network: "devnet",
    custody: "client-wallet-only",
    legalOwnershipClaim: false,
    payerPublicKey: walletAddress ?? "NAO_CONECTADA",
    assetTitle: draft.assetTitle.trim(),
    contentDigestSha256: draft.contentDigestSha256.trim().toLowerCase(),
    memoNote: draft.memoNote.trim(),
  };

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
    if (!canSignOffchainPreCheck || !walletProvider?.signMessage) {
      setValidationError(
        "Assinatura pré-envio requer carteira Solana conectada, RPC Devnet acessível e revisão confirmada.",
      );
      return;
    }
    setSigning(true);
    try {
      const encoded = new TextEncoder().encode(JSON.stringify(canonicalPreSignPayload));
      const signed = await walletProvider.signMessage(encoded, "utf8");
      setSignatureProofHex(bytesToHex(signed.signature));
      setStatusMessage(
        "Mensagem de revisão assinada pela carteira externa. Nenhuma transação on-chain foi transmitida pelo servidor.",
      );
    } catch (error) {
      const detail = error instanceof Error ? error.message : "assinatura cancelada";
      setValidationError(`Assinatura rejeitada pela carteira: ${detail}`);
    } finally {
      setSigning(false);
    }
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

          <p role="status" aria-live="polite" className="status-note">
            {statusMessage}
          </p>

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
    </>
  );
}
