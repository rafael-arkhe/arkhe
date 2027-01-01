import {
  ALLOWED_P2_RELAYS,
  BROWSER_NODE_LIMITATIONS,
  P2P_BROWSER_PROTOCOL_VERSION,
  P2P_WEBRTC_OOB_SDP_VERSION,
  assertAllowedRelayUrl,
  assertHonestConnectivitySnapshot,
  assertValidEd25519PeerId,
  buildChallengeTranscript,
  buildHandshakeTranscript,
  buildReceiptTranscript,
  buildSignedSdpOutOfBandTranscript,
  createDisconnectedSnapshot,
  decodeEd25519DidKey,
  decodeEd25519PeerId,
  decodeSignedSdpEnvelopeFromQr,
  encodeEd25519DidKey,
  encodeEd25519PeerId,
  encodeSignedSdpEnvelopeForQr,
  type BrowserActiveTransport,
  type BrowserNodeIdentity,
  type ConnectivitySnapshot,
  type P2RelayEndpoint,
  type RelayHandshakeChallenge,
  type RelayHandshakeReceipt,
  type SdpOutOfBandKind,
  type SignedSdpOutOfBandEnvelope,
} from "./p2p-contract.ts";

export const BROWSER_NODE_IDB_NAME = "arkhe-browser-node-p6";
export const BROWSER_NODE_IDB_VERSION = 1;
export const BROWSER_NODE_IDB_STORE = "identity";
export const BROWSER_NODE_IDB_KEY = "ed25519-primary";

interface StoredBrowserIdentityRecord {
  readonly id: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  readonly did: string;
  readonly publicKeyMultibase: string;
  readonly createdAt: string;
}

export interface BrowserNodeSignatureSelfTest {
  readonly verified: boolean;
  readonly did: string;
  readonly signatureHex: string;
  readonly testedAt: string;
}

function assertWebCryptoAndIdbAvailable(): {
  subtle: SubtleCrypto;
  idb: IDBFactory;
} {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "FAIL_CLOSED: WebCrypto SubtleCrypto indisponível neste contexto (requer HTTPS ou loopback seguro).",
    );
  }
  const idb = globalThis.indexedDB;
  if (!idb) {
    throw new Error(
      "FAIL_CLOSED: IndexedDB indisponível; o Browser Node recusa fallback inseguro em localStorage.",
    );
  }
  return { subtle, idb };
}

function openIdentityDatabase(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = idb.open(BROWSER_NODE_IDB_NAME, BROWSER_NODE_IDB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(BROWSER_NODE_IDB_STORE)) {
        db.createObjectStore(BROWSER_NODE_IDB_STORE, { keyPath: "id" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(
        new Error(
          `FAIL_CLOSED: falha ao abrir IndexedDB (${request.error?.message ?? "erro desconhecido"}).`,
        ),
      );
  });
}

function readIdentityRecord(db: IDBDatabase): Promise<StoredBrowserIdentityRecord | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(BROWSER_NODE_IDB_STORE, "readonly");
    const store = tx.objectStore(BROWSER_NODE_IDB_STORE);
    const req = store.get(BROWSER_NODE_IDB_KEY);
    req.onsuccess = () => {
      resolve((req.result as StoredBrowserIdentityRecord | undefined) ?? null);
    };
    req.onerror = () =>
      reject(
        new Error(
          `FAIL_CLOSED: falha ao ler identidade em IndexedDB (${req.error?.message ?? "erro desconhecido"}).`,
        ),
      );
  });
}

function writeIdentityRecord(db: IDBDatabase, record: StoredBrowserIdentityRecord): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(BROWSER_NODE_IDB_STORE, "readwrite");
    const store = tx.objectStore(BROWSER_NODE_IDB_STORE);
    store.put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () =>
      reject(
        new Error(
          `FAIL_CLOSED: falha ao persistir identidade em IndexedDB (${tx.error?.message ?? "erro desconhecido"}).`,
        ),
      );
    tx.onabort = () =>
      reject(
        new Error(
          `FAIL_CLOSED: transação IndexedDB abortada (${tx.error?.message ?? "abortada"}).`,
        ),
      );
  });
}

function isCryptoKeyPair(value: CryptoKeyPair | CryptoKey): value is CryptoKeyPair {
  return typeof value === "object" && value !== null && "privateKey" in value && "publicKey" in value;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error("FAIL_CLOSED: representação hexadecimal de assinatura inválida.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy.buffer;
}

async function verifyEd25519Signature(
  publicKeyRaw: Uint8Array,
  signatureHex: string,
  transcript: Uint8Array,
): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return false;
  }
  if (typeof signatureHex !== "string" || signatureHex.length !== 128) {
    return false;
  }
  let sigBytes: Uint8Array;
  try {
    sigBytes = hexToBytes(signatureHex);
  } catch {
    return false;
  }
  const key = await subtle.importKey(
    "raw",
    toArrayBuffer(publicKeyRaw),
    { name: "Ed25519" },
    true,
    ["verify"],
  );
  return subtle.verify("Ed25519", key, toArrayBuffer(sigBytes), toArrayBuffer(transcript));
}

export interface BrowserNodeHandshakeSigner {
  readonly did: string;
  readonly publicKeyHex: string;
  sign(payload: Uint8Array): Promise<Uint8Array>;
}

async function loadIndexedDbHandshakeSigner(): Promise<BrowserNodeHandshakeSigner> {
  const { subtle, idb } = assertWebCryptoAndIdbAvailable();
  const db = await openIdentityDatabase(idb);
  try {
    const existing = await readIdentityRecord(db);
    if (!existing) {
      throw new Error("FAIL_CLOSED: identidade Ed25519 ainda não inicializada em IndexedDB.");
    }
    if (existing.privateKey.extractable !== false) {
      throw new Error("FAIL_CLOSED: chave privada Ed25519 viola extractable: false.");
    }
    const rawPub = new Uint8Array(await subtle.exportKey("raw", existing.publicKey));
    return {
      did: existing.did,
      publicKeyHex: bytesToHex(rawPub),
      async sign(payload: Uint8Array): Promise<Uint8Array> {
        const sigBuf = await subtle.sign("Ed25519", existing.privateKey, toArrayBuffer(payload));
        return new Uint8Array(sigBuf);
      },
    };
  } finally {
    db.close();
  }
}

/**
 * Carrega ou gera a identidade Ed25519 do Browser Node P6 com extractable: false
 * persistida exclusivamente em IndexedDB (nunca em localStorage/sessionStorage).
 */
export async function loadOrCreateBrowserNodeIdentity(): Promise<BrowserNodeIdentity> {
  const { subtle, idb } = assertWebCryptoAndIdbAvailable();
  const db = await openIdentityDatabase(idb);

  try {
    const existing = await readIdentityRecord(db);
    if (existing) {
      if (!existing.privateKey || !existing.publicKey) {
        throw new Error("FAIL_CLOSED: registro de identidade incompleto em IndexedDB.");
      }
      if (existing.privateKey.extractable !== false) {
        throw new Error(
          "FAIL_CLOSED: chave privada Ed25519 em IndexedDB viola extractable: false.",
        );
      }
      const rawPub = new Uint8Array(await subtle.exportKey("raw", existing.publicKey));
      const derived = encodeEd25519DidKey(rawPub);
      if (derived.did !== existing.did || derived.publicKeyMultibase !== existing.publicKeyMultibase) {
        throw new Error(
          "FAIL_CLOSED: divergência criptográfica entre chave pública persistida e DID:key.",
        );
      }
      return {
        did: existing.did,
        publicKeyMultibase: existing.publicKeyMultibase,
        extractable: false,
        algorithm: "Ed25519",
        persistedIn: "indexeddb",
        createdAt: existing.createdAt,
      };
    }

    const generated = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    if (!isCryptoKeyPair(generated)) {
      throw new Error("FAIL_CLOSED: WebCrypto não retornou par de chaves Ed25519.");
    }
    if (generated.privateKey.extractable !== false) {
      throw new Error(
        "FAIL_CLOSED: WebCrypto violou extractable: false ao gerar chave privada Ed25519.",
      );
    }

    const rawPublicKey = new Uint8Array(await subtle.exportKey("raw", generated.publicKey));
    const { did, publicKeyMultibase } = encodeEd25519DidKey(rawPublicKey);
    const createdAt = new Date().toISOString();

    await writeIdentityRecord(db, {
      id: BROWSER_NODE_IDB_KEY,
      privateKey: generated.privateKey,
      publicKey: generated.publicKey,
      did,
      publicKeyMultibase,
      createdAt,
    });

    return {
      did,
      publicKeyMultibase,
      extractable: false,
      algorithm: "Ed25519",
      persistedIn: "indexeddb",
      createdAt,
    };
  } finally {
    db.close();
  }
}

/**
 * Executa autoteste criptográfico real assinando um desafio com a chave privada
 * não-extraível em IndexedDB e verificando com a chave pública correspondente.
 */
export async function signChallengeWithBrowserNode(
  challenge: Uint8Array,
): Promise<BrowserNodeSignatureSelfTest> {
  const { subtle, idb } = assertWebCryptoAndIdbAvailable();
  const db = await openIdentityDatabase(idb);

  try {
    const existing = await readIdentityRecord(db);
    if (!existing) {
      throw new Error("FAIL_CLOSED: identidade Ed25519 ainda não inicializada em IndexedDB.");
    }
    if (existing.privateKey.extractable !== false) {
      throw new Error("FAIL_CLOSED: chave privada Ed25519 viola extractable: false.");
    }
    const payload = new Uint8Array(challenge);
    const signatureBuffer = await subtle.sign("Ed25519", existing.privateKey, payload);
    const verified = await subtle.verify("Ed25519", existing.publicKey, signatureBuffer, payload);
    return {
      verified,
      did: existing.did,
      signatureHex: bytesToHex(new Uint8Array(signatureBuffer)),
      testedAt: new Date().toISOString(),
    };
  } finally {
    db.close();
  }
}

function isSupportedLiveTransport(value: unknown): value is BrowserActiveTransport {
  return value === "webrtc" || value === "webtransport" || value === "circuit-relay-v2";
}

export type ConnectivityListener = (snapshot: ConnectivitySnapshot) => void;

export interface BrowserP2PClientOptions {
  readonly relays?: readonly P2RelayEndpoint[];
  readonly connectTimeoutMs?: number;
  readonly allowInsecureLoopbackForTesting?: boolean;
  readonly signer?: BrowserNodeHandshakeSigner;
}

const MIN_CHALLENGE_NONCE_LENGTH = 32;
const DEFAULT_OOB_SDP_TTL_MS = 120_000;
const MAX_OOB_SDP_TTL_MS = 900_000;
const MAX_OOB_SDP_CLOCK_SKEW_MS = 60_000;

function generateRandomHex(byteLength: number): string {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.getRandomValues) {
    throw new Error("FAIL_CLOSED: WebCrypto getRandomValues indisponível para geração de nonce.");
  }
  const bytes = new Uint8Array(byteLength);
  cryptoObj.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function assertValidSdpPayload(sdp: unknown): string {
  if (typeof sdp !== "string" || sdp.trim().length === 0 || !/(?:^|\r?\n)v=0(?:\r?\n|$)/.test(sdp)) {
    throw new Error("FAIL_CLOSED: payload SDP inválido ou vazio (esperado cabeçalho SDP v=0).");
  }
  return sdp;
}

export interface CreateSignedSdpOfferOptions {
  readonly sdp?: string;
  readonly peerConnection?: RTCPeerConnection;
  readonly signer?: BrowserNodeHandshakeSigner;
  readonly sessionId?: string;
  readonly ttlMs?: number;
  readonly nowMs?: number;
  readonly kind?: SdpOutOfBandKind;
}

export interface SignedSdpOfferResult {
  readonly envelope: SignedSdpOutOfBandEnvelope;
  readonly qrPayload: string;
}

export interface VerifyAndAcceptSignedSdpOptions {
  readonly expectedKind?: SdpOutOfBandKind;
  readonly expectedDid?: string;
  readonly expectedSessionId?: string;
  readonly nowMs?: number;
  readonly peerConnection?: RTCPeerConnection;
  readonly answerSigner?: BrowserNodeHandshakeSigner;
  readonly answerSdp?: string;
  readonly answerTtlMs?: number;
}

export interface VerifiedSdpAcceptanceResult {
  readonly accepted: true;
  readonly envelope: SignedSdpOutOfBandEnvelope;
  readonly remoteDid: string;
  readonly remotePeerId: string;
  readonly verifiedAt: string;
  readonly answer?: SignedSdpOfferResult;
}

/**
 * Cria um envelope SDP out-of-band (WebRTC Direct sem servidor de sinalização centralizado)
 * assinado em Ed25519 com o signer não-extraível do Browser Node e serializado para QR code.
 */
export async function createSignedSdpOffer(
  options: CreateSignedSdpOfferOptions = {},
): Promise<SignedSdpOfferResult> {
  const kind: SdpOutOfBandKind = options.kind ?? "offer";
  if (kind !== "offer" && kind !== "answer") {
    throw new Error(`FAIL_CLOSED: tipo de envelope SDP inválido ("${String(kind)}").`);
  }

  const ttlMs = options.ttlMs ?? DEFAULT_OOB_SDP_TTL_MS;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > MAX_OOB_SDP_TTL_MS) {
    throw new Error(
      `FAIL_CLOSED: TTL inválido para envelope SDP out-of-band (${String(ttlMs)}ms).`,
    );
  }

  let resolvedSdp: string;
  if (typeof options.sdp === "string") {
    resolvedSdp = assertValidSdpPayload(options.sdp);
  } else if (options.peerConnection) {
    const description =
      kind === "offer"
        ? await options.peerConnection.createOffer()
        : await options.peerConnection.createAnswer();
    await options.peerConnection.setLocalDescription(description);
    resolvedSdp = assertValidSdpPayload(options.peerConnection.localDescription?.sdp ?? description.sdp);
  } else if (typeof RTCPeerConnection === "function" && kind === "offer") {
    const pc = new RTCPeerConnection({ iceServers: [] });
    try {
      pc.createDataChannel("arkhe-p2p-direct");
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      resolvedSdp = assertValidSdpPayload(pc.localDescription?.sdp ?? offer.sdp);
    } finally {
      pc.close();
    }
  } else {
    throw new Error("FAIL_CLOSED: SDP ausente e RTCPeerConnection indisponível neste ambiente.");
  }

  const activeSigner = options.signer ?? (await loadIndexedDbHandshakeSigner());
  const signerPubRaw = hexToBytes(activeSigner.publicKeyHex);
  const derivedSigner = encodeEd25519DidKey(signerPubRaw);
  if (derivedSigner.did !== activeSigner.did) {
    throw new Error("FAIL_CLOSED: DID do signer diverge da chave pública Ed25519 fornecida.");
  }

  const nowMs = options.nowMs ?? Date.now();
  const issuedAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlMs).toISOString();
  const sessionId =
    typeof options.sessionId === "string" && options.sessionId.trim().length >= 8
      ? options.sessionId.trim()
      : `oob-${generateRandomHex(12)}`;
  const nonce = generateRandomHex(32);
  const normalizedPubHex = activeSigner.publicKeyHex.toLowerCase();

  const transcript = buildSignedSdpOutOfBandTranscript({
    version: P2P_WEBRTC_OOB_SDP_VERSION,
    kind,
    sessionId,
    did: activeSigner.did,
    publicKeyHex: normalizedPubHex,
    nonce,
    issuedAt,
    expiresAt,
    sdp: resolvedSdp,
  });
  const signatureBytes = await activeSigner.sign(transcript);
  const envelope: SignedSdpOutOfBandEnvelope = Object.freeze({
    version: P2P_WEBRTC_OOB_SDP_VERSION,
    kind,
    sessionId,
    did: activeSigner.did,
    publicKeyHex: normalizedPubHex,
    sdp: resolvedSdp,
    issuedAt,
    expiresAt,
    nonce,
    signatureHex: bytesToHex(signatureBytes),
  });

  return {
    envelope,
    qrPayload: encodeSignedSdpEnvelopeForQr(envelope),
  };
}

/**
 * Verifica em modo estrito fail-closed um envelope SDP out-of-band (objeto ou payload QR `arkhe-sdp1:...`).
 * Rejeita qualquer oferta/resposta sem assinatura Ed25519 válida, expirada ou com DID divergente.
 */
export async function verifyAndAcceptSignedSdpEnvelope(
  input: SignedSdpOutOfBandEnvelope | string,
  options: VerifyAndAcceptSignedSdpOptions = {},
): Promise<VerifiedSdpAcceptanceResult> {
  const envelope: SignedSdpOutOfBandEnvelope =
    typeof input === "string" ? decodeSignedSdpEnvelopeFromQr(input) : input;

  if (typeof envelope !== "object" || envelope === null) {
    throw new Error("FAIL_CLOSED: envelope SDP out-of-band ausente ou inválido.");
  }
  if (envelope.version !== P2P_WEBRTC_OOB_SDP_VERSION) {
    throw new Error(
      `FAIL_CLOSED: versão de protocolo SDP out-of-band não suportada ("${String(envelope.version)}").`,
    );
  }
  if (envelope.kind !== "offer" && envelope.kind !== "answer") {
    throw new Error(`FAIL_CLOSED: tipo de envelope SDP inválido ("${String(envelope.kind)}").`);
  }
  if (options.expectedKind && envelope.kind !== options.expectedKind) {
    throw new Error(
      `FAIL_CLOSED: tipo de envelope SDP divergente (esperado "${options.expectedKind}", recebido "${envelope.kind}").`,
    );
  }
  if (typeof envelope.sessionId !== "string" || envelope.sessionId.trim().length < 8) {
    throw new Error("FAIL_CLOSED: sessionId inválido no envelope SDP out-of-band.");
  }
  if (options.expectedSessionId && envelope.sessionId !== options.expectedSessionId) {
    throw new Error("FAIL_CLOSED: sessionId do envelope SDP diverge da sessão esperada.");
  }
  if (
    typeof envelope.nonce !== "string" ||
    envelope.nonce.length < MIN_CHALLENGE_NONCE_LENGTH ||
    !/^[0-9a-fA-F]+$/.test(envelope.nonce)
  ) {
    throw new Error("FAIL_CLOSED: nonce ausente ou inválido no envelope SDP out-of-band.");
  }

  assertValidSdpPayload(envelope.sdp);

  const nowMs = options.nowMs ?? Date.now();
  const issuedMs = Date.parse(envelope.issuedAt);
  const expiresMs = Date.parse(envelope.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    throw new Error("FAIL_CLOSED: janela temporal issuedAt/expiresAt inválida no envelope SDP.");
  }
  if (issuedMs > nowMs + MAX_OOB_SDP_CLOCK_SKEW_MS) {
    throw new Error("FAIL_CLOSED: envelope SDP com issuedAt no futuro além da tolerância de clock.");
  }
  if (expiresMs <= nowMs) {
    throw new Error("FAIL_CLOSED: envelope SDP out-of-band expirado (TTL vencido).");
  }

  const didPubKeyRaw = decodeEd25519DidKey(envelope.did);
  const expectedPubHex = bytesToHex(didPubKeyRaw);
  if (
    typeof envelope.publicKeyHex !== "string" ||
    envelope.publicKeyHex.toLowerCase() !== expectedPubHex
  ) {
    throw new Error("FAIL_CLOSED: DID do envelope SDP diverge da chave pública Ed25519 declarada.");
  }
  if (options.expectedDid && envelope.did !== options.expectedDid) {
    throw new Error("FAIL_CLOSED: DID do envelope SDP diverge do peer esperado.");
  }
  if (typeof envelope.signatureHex !== "string" || envelope.signatureHex.length !== 128) {
    throw new Error("FAIL_CLOSED: assinatura Ed25519 ausente ou malformada no envelope SDP.");
  }

  const transcript = buildSignedSdpOutOfBandTranscript({
    version: envelope.version,
    kind: envelope.kind,
    sessionId: envelope.sessionId,
    did: envelope.did,
    publicKeyHex: expectedPubHex,
    nonce: envelope.nonce,
    issuedAt: envelope.issuedAt,
    expiresAt: envelope.expiresAt,
    sdp: envelope.sdp,
  });
  const signatureValid = await verifyEd25519Signature(
    didPubKeyRaw,
    envelope.signatureHex,
    transcript,
  );
  if (!signatureValid) {
    throw new Error("FAIL_CLOSED: assinatura Ed25519 inválida no envelope SDP out-of-band.");
  }

  if (options.peerConnection) {
    await options.peerConnection.setRemoteDescription({
      type: envelope.kind,
      sdp: envelope.sdp,
    });
  }

  let answer: SignedSdpOfferResult | undefined;
  if (
    envelope.kind === "offer" &&
    (options.answerSdp !== undefined || (options.peerConnection && options.answerSigner))
  ) {
    answer = await createSignedSdpOffer({
      kind: "answer",
      sessionId: envelope.sessionId,
      sdp: options.answerSdp,
      peerConnection: options.peerConnection,
      signer: options.answerSigner,
      ttlMs: options.answerTtlMs,
      nowMs,
    });
  }

  return {
    accepted: true,
    envelope,
    remoteDid: envelope.did,
    remotePeerId: encodeEd25519PeerId(didPubKeyRaw),
    verifiedAt: new Date(nowMs).toISOString(),
    ...(answer ? { answer } : {}),
  };
}

export class BrowserP2PClient {
  private readonly relays: readonly P2RelayEndpoint[];
  private readonly connectTimeoutMs: number;
  private readonly allowInsecureLoopbackForTesting: boolean;
  private readonly signer?: BrowserNodeHandshakeSigner;
  private readonly listeners = new Set<ConnectivityListener>();
  private activeSocket: WebSocket | null = null;
  private snapshot: ConnectivitySnapshot;

  constructor(options: BrowserP2PClientOptions = {}) {
    this.allowInsecureLoopbackForTesting = options.allowInsecureLoopbackForTesting ?? false;
    this.signer = options.signer;

    if (options.relays !== undefined && options.relays.length === 0) {
      throw new Error("FAIL_CLOSED: nenhum relay P2 configurado na allowlist.");
    }

    const configured = options.relays ?? ALLOWED_P2_RELAYS;
    for (const relay of configured) {
      assertAllowedRelayUrl(relay.wssUrl, {
        allowInsecureLoopbackForTesting: this.allowInsecureLoopbackForTesting,
      });
      assertAllowedRelayUrl(relay.httpsUrl, {
        allowInsecureLoopbackForTesting: this.allowInsecureLoopbackForTesting,
      });
      assertValidEd25519PeerId(relay.relayPeerId);
    }
    this.relays = configured;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 2500;
    this.snapshot = createDisconnectedSnapshot(
      this.relays.length === 0
        ? "Nenhum relay P2 configurado em VITE_ARKHE_P2_RELAYS (modo fail-closed com 0 peers verificados)."
        : "Conexão com relays P2 não iniciada. Acione Conectar aos relays P2 para negociar transporte real.",
    );
  }

  getSnapshot(): ConnectivitySnapshot {
    return this.snapshot;
  }

  subscribe(listener: ConnectivityListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private publish(next: ConnectivitySnapshot): ConnectivitySnapshot {
    const validated = assertHonestConnectivitySnapshot(next);
    this.snapshot = validated;
    for (const listener of this.listeners) {
      listener(validated);
    }
    return validated;
  }

  disconnect(reason = "Conexão encerrada manualmente pelo operador."): ConnectivitySnapshot {
    if (this.activeSocket) {
      try {
        this.activeSocket.close(1000, "operator-disconnect");
      } catch {
        // Ignora erro de fechamento em socket já encerrado.
      }
      this.activeSocket = null;
    }
    return this.publish(createDisconnectedSnapshot(reason));
  }

  async connect(identity: BrowserNodeIdentity | null): Promise<ConnectivitySnapshot> {
    if (this.activeSocket) {
      this.disconnect("Reiniciando negociação de transporte com relays P2.");
    }

    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      return this.publish(
        createDisconnectedSnapshot(
          "Navegador offline: não é possível alcançar os relays do Domínio B (P2). Exibindo 0 peers verificados.",
        ),
      );
    }

    if (this.relays.length === 0) {
      return this.publish(
        createDisconnectedSnapshot(
          "Nenhum relay P2 autenticado configurado em VITE_ARKHE_P2_RELAYS. Operando desconectado com 0 peers verificados.",
        ),
      );
    }

    let activeSigner: BrowserNodeHandshakeSigner;
    try {
      activeSigner = this.signer ?? (await loadIndexedDbHandshakeSigner());
    } catch (error) {
      const detail =
        error instanceof Error ? error.message : "identidade Ed25519 indisponível para handshake";
      return this.publish(
        createDisconnectedSnapshot(
          `Handshake bloqueado (${detail}). Operando desconectado com 0 peers verificados.`,
        ),
      );
    }

    if (identity && identity.did !== activeSigner.did) {
      return this.publish(
        createDisconnectedSnapshot(
          "FAIL_CLOSED: DID da sessão diverge da chave Ed25519 ativa. Operando desconectado com 0 peers verificados.",
        ),
      );
    }

    this.publish({
      mode: "browser-node",
      connectionState: "connecting",
      activeTransport: "disconnected",
      relayPeerId: null,
      relayEndpoint: null,
      verifiedPeers: 0,
      verifiedPeerIds: [],
      fallbackReason: "Negociando handshake Ed25519 mútuo com relays P2 da allowlist...",
      limitations: BROWSER_NODE_LIMITATIONS,
      observedAt: new Date().toISOString(),
      origin: "offline-fail-closed",
    });

    const failureReasons: string[] = [];

    for (const relay of this.relays) {
      const attempt = await this.dialRelay(relay, activeSigner);
      if (attempt.ok) {
        return this.publish(attempt.snapshot);
      }
      failureReasons.push(`${relay.id}: ${attempt.reason}`);
    }

    const summary =
      failureReasons.length > 0
        ? `Nenhum relay P2 autenticado respondeu (${failureReasons.join(" | ")}). Operando desconectado com 0 peers verificados.`
        : "Nenhum relay P2 autenticado respondeu. Operando desconectado com 0 peers verificados.";

    return this.publish(createDisconnectedSnapshot(summary));
  }

  private dialRelay(
    relay: P2RelayEndpoint,
    signer: BrowserNodeHandshakeSigner,
  ): Promise<{ ok: true; snapshot: ConnectivitySnapshot } | { ok: false; reason: string }> {
    assertAllowedRelayUrl(relay.wssUrl, {
      allowInsecureLoopbackForTesting: this.allowInsecureLoopbackForTesting,
    });
    const pinnedRelayPubKeyRaw = decodeEd25519PeerId(relay.relayPeerId);
    const pinnedRelayPubKeyHex = bytesToHex(pinnedRelayPubKeyRaw);

    if (typeof WebSocket !== "function") {
      return Promise.resolve({
        ok: false,
        reason: "API WebSocket indisponível neste ambiente.",
      });
    }

    return new Promise((resolve) => {
      let settled = false;
      let awaitingReceipt = false;
      let expectedNonce: string | null = null;
      let ws: WebSocket;

      const finish = (
        result: { ok: true; snapshot: ConnectivitySnapshot } | { ok: false; reason: string },
      ) => {
        if (settled) {
          return;
        }
        settled = true;
        globalThis.clearTimeout(timer);
        if (!result.ok && ws) {
          try {
            ws.close();
          } catch {
            // Ignora falha ao fechar socket rejeitado.
          }
        }
        resolve(result);
      };

      const timer = globalThis.setTimeout(() => {
        finish({
          ok: false,
          reason: `tempo limite (${this.connectTimeoutMs}ms) ao negociar handshake em ${relay.wssUrl}`,
        });
      }, this.connectTimeoutMs);

      try {
        ws = new WebSocket(relay.wssUrl);
      } catch (error) {
        const detail = error instanceof Error ? error.message : "erro ao instanciar WebSocket";
        finish({ ok: false, reason: detail });
        return;
      }

      ws.addEventListener("open", () => {
        try {
          ws.send(
            JSON.stringify({
              type: "hello",
              protocolVersion: P2P_BROWSER_PROTOCOL_VERSION,
              clientRole: "browser-light-client",
              did: signer.did,
              publicKeyHex: signer.publicKeyHex,
              relayUrl: relay.wssUrl,
            }),
          );
        } catch (error) {
          const detail = error instanceof Error ? error.message : "falha ao enviar hello";
          finish({ ok: false, reason: detail });
        }
      });

      ws.addEventListener("message", (event) => {
        void (async () => {
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(String(event.data)) as Record<string, unknown>;
          } catch {
            finish({ ok: false, reason: "payload JSON inválido recebido do relay P2" });
            return;
          }

          if (parsed.type === "error") {
            finish({
              ok: false,
              reason: `relay rejeitou handshake (${String(parsed.code ?? "ERROR")}): ${String(parsed.message ?? "falha")}`,
            });
            return;
          }

          if (!awaitingReceipt && parsed.type === "challenge") {
            const challenge = parsed as unknown as RelayHandshakeChallenge;
            if (
              challenge.relayPeerId !== relay.relayPeerId ||
              challenge.relayId !== relay.relayPeerId
            ) {
              finish({
                ok: false,
                reason: "relayPeerId no desafio diverge do pin Ed25519 autenticado (fail-closed)",
              });
              return;
            }
            if (
              typeof challenge.relayPublicKeyHex !== "string" ||
              challenge.relayPublicKeyHex.toLowerCase() !== pinnedRelayPubKeyHex
            ) {
              finish({
                ok: false,
                reason: "relayPublicKeyHex no desafio diverge do PeerId Ed25519 (fail-closed)",
              });
              return;
            }
            if (
              typeof challenge.nonce !== "string" ||
              challenge.nonce.length < MIN_CHALLENGE_NONCE_LENGTH ||
              !/^[0-9a-fA-F]+$/.test(challenge.nonce)
            ) {
              finish({ ok: false, reason: "nonce inválido no desafio do relay P2" });
              return;
            }
            const expiresMs = Date.parse(challenge.expiresAt);
            if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
              finish({ ok: false, reason: "desafio do relay P2 expirado" });
              return;
            }

            const challengeTranscript = buildChallengeTranscript({
              relayPeerId: challenge.relayPeerId,
              relayPublicKeyHex: challenge.relayPublicKeyHex,
              clientDid: signer.did,
              nonce: challenge.nonce,
              issuedAt: challenge.issuedAt,
              expiresAt: challenge.expiresAt,
            });
            const challengeVerified = await verifyEd25519Signature(
              pinnedRelayPubKeyRaw,
              challenge.challengeSignatureHex,
              challengeTranscript,
            );
            if (!challengeVerified) {
              finish({
                ok: false,
                reason: "assinatura Ed25519 do desafio do relay P2 ausente ou inválida (fail-closed)",
              });
              return;
            }

            awaitingReceipt = true;
            expectedNonce = challenge.nonce;
            try {
              const clientTranscript = buildHandshakeTranscript({
                relayUrl: relay.wssUrl,
                relayId: challenge.relayId,
                did: signer.did,
                nonce: challenge.nonce,
                issuedAt: challenge.issuedAt,
                expiresAt: challenge.expiresAt,
              });
              const sigBytes = await signer.sign(clientTranscript);
              if (settled) return;
              ws.send(
                JSON.stringify({
                  type: "authenticate",
                  did: signer.did,
                  nonce: challenge.nonce,
                  signatureHex: bytesToHex(sigBytes),
                }),
              );
            } catch (error) {
              const detail = error instanceof Error ? error.message : "falha ao assinar desafio";
              finish({ ok: false, reason: detail });
            }
            return;
          }

          if (awaitingReceipt && parsed.type === "authenticated") {
            const receipt = parsed as unknown as RelayHandshakeReceipt;
            if (
              receipt.relayPeerId !== relay.relayPeerId ||
              receipt.relayId !== relay.relayPeerId ||
              typeof receipt.relayPublicKeyHex !== "string" ||
              receipt.relayPublicKeyHex.toLowerCase() !== pinnedRelayPubKeyHex
            ) {
              finish({
                ok: false,
                reason: "identidade do relay no recibo diverge do pin Ed25519 (fail-closed)",
              });
              return;
            }
            if (
              typeof receipt.sessionId !== "string" ||
              receipt.sessionId.trim().length < 8 ||
              receipt.nonce !== expectedNonce ||
              receipt.clientDid !== signer.did
            ) {
              finish({
                ok: false,
                reason: "recibo de handshake com sessionId, nonce ou clientDid inválido",
              });
              return;
            }
            if (!isSupportedLiveTransport(receipt.activeTransport)) {
              finish({ ok: false, reason: "transporte reportado pelo relay não suportado" });
              return;
            }
            if (
              !Array.isArray(receipt.verifiedPeerIds) ||
              !Number.isInteger(receipt.verifiedPeerCount) ||
              receipt.verifiedPeerCount !== receipt.verifiedPeerIds.length
            ) {
              finish({ ok: false, reason: "lista verifiedPeerIds inválida no recibo do relay" });
              return;
            }

            const uniquePeerIds: string[] = [];
            const seenPeers = new Set<string>();
            for (const item of receipt.verifiedPeerIds) {
              if (typeof item !== "string" || seenPeers.has(item)) {
                finish({ ok: false, reason: "verifiedPeerIds contém entrada inválida ou duplicada" });
                return;
              }
              try {
                assertValidEd25519PeerId(item);
              } catch {
                finish({
                  ok: false,
                  reason: "verifiedPeerIds contém PeerId placeholder ou inválido (fail-closed)",
                });
                return;
              }
              seenPeers.add(item);
              uniquePeerIds.push(item);
            }

            const receiptTranscript = buildReceiptTranscript({
              relayPeerId: receipt.relayPeerId,
              sessionId: receipt.sessionId,
              clientDid: receipt.clientDid,
              nonce: receipt.nonce,
              activeTransport: receipt.activeTransport,
              verifiedPeerIds: uniquePeerIds,
              verifiedPeerCount: uniquePeerIds.length,
              serverTime: receipt.serverTime,
            });
            const receiptVerified = await verifyEd25519Signature(
              pinnedRelayPubKeyRaw,
              receipt.receiptSignatureHex,
              receiptTranscript,
            );
            if (!receiptVerified) {
              finish({
                ok: false,
                reason: "recibo sem assinatura Ed25519 válida do relay P2 (fail-closed)",
              });
              return;
            }

            this.activeSocket = ws;

            ws.addEventListener("close", () => {
              if (this.activeSocket === ws) {
                this.activeSocket = null;
                this.publish(
                  createDisconnectedSnapshot(
                    `Conexão com ${relay.label} encerrada pelo endpoint remoto.`,
                  ),
                );
              }
            });

            const liveSnapshot = assertHonestConnectivitySnapshot({
              mode: "browser-node",
              connectionState: "connected",
              activeTransport: receipt.activeTransport,
              relayPeerId: relay.relayPeerId,
              relayEndpoint: relay.wssUrl,
              verifiedPeers: uniquePeerIds.length,
              verifiedPeerIds: uniquePeerIds,
              fallbackReason: null,
              limitations: BROWSER_NODE_LIMITATIONS,
              observedAt: new Date().toISOString(),
              origin: "live-relay",
            });
            finish({ ok: true, snapshot: liveSnapshot });
            return;
          }

          finish({
            ok: false,
            reason: `handshake inválido: mensagem inesperada ou protocolo legado não assinado ("${String(parsed.type)}")`,
          });
        })();
      });

      ws.addEventListener("error", () => {
        finish({
          ok: false,
          reason: `falha de conexão/TLS ao alcançar ${relay.wssUrl}`,
        });
      });

      ws.addEventListener("close", () => {
        finish({
          ok: false,
          reason: `relay encerrou conexão antes do handshake autenticado (${relay.wssUrl})`,
        });
      });
    });
  }
}
