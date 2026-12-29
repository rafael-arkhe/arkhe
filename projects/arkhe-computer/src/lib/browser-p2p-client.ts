import {
  ALLOWED_P2_RELAYS,
  BROWSER_NODE_LIMITATIONS,
  assertAllowedRelayUrl,
  assertEd25519PublicKeyHex,
  assertHonestConnectivitySnapshot,
  assertNoPlaceholderRelayPeerId,
  assertSignedRelayHandshakeReceipt,
  buildRelayReceiptTranscript,
  createDisconnectedSnapshot,
  encodeEd25519DidKey,
  hexToBytes,
  type BrowserNodeIdentity,
  type ConnectivitySnapshot,
  type P2RelayEndpoint,
  type SignedRelayHandshakeReceipt,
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

function generateHandshakeNonce(): string {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error("FAIL_CLOSED: crypto.getRandomValues indisponível para gerar nonce de handshake.");
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

async function verifySignedRelayReceipt(
  relay: P2RelayEndpoint,
  receipt: SignedRelayHandshakeReceipt,
  expectedNonce: string,
): Promise<boolean> {
  if (receipt.relayPeerId !== relay.relayPeerId || receipt.nonce !== expectedNonce) {
    return false;
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return false;
  }
  try {
    const publicKeyBytes = new Uint8Array(assertEd25519PublicKeyHex(relay.relayPublicKeyHex));
    const publicKey = await subtle.importKey("raw", publicKeyBytes, { name: "Ed25519" }, false, [
      "verify",
    ]);
    const signatureBytes = new Uint8Array(hexToBytes(receipt.signatureHex));
    const transcript = new Uint8Array(
      buildRelayReceiptTranscript({
        type: receipt.type,
        relayPeerId: receipt.relayPeerId,
        activeTransport: receipt.activeTransport,
        verifiedPeerIds: receipt.verifiedPeerIds,
        issuedAt: receipt.issuedAt,
        nonce: receipt.nonce,
        signatureAlgorithm: receipt.signatureAlgorithm,
      }),
    );
    return await subtle.verify("Ed25519", publicKey, signatureBytes, transcript);
  } catch {
    return false;
  }
}

export type ConnectivityListener = (snapshot: ConnectivitySnapshot) => void;

export interface BrowserP2PClientOptions {
  readonly relays?: readonly P2RelayEndpoint[];
  readonly connectTimeoutMs?: number;
}

export class BrowserP2PClient {
  private readonly relays: readonly P2RelayEndpoint[];
  private readonly connectTimeoutMs: number;
  private readonly listeners = new Set<ConnectivityListener>();
  private activeSocket: WebSocket | null = null;
  private snapshot: ConnectivitySnapshot;

  constructor(options: BrowserP2PClientOptions = {}) {
    const configured = options.relays ?? ALLOWED_P2_RELAYS;
    for (const relay of configured) {
      assertAllowedRelayUrl(relay.wssUrl);
      assertAllowedRelayUrl(relay.httpsUrl);
      assertNoPlaceholderRelayPeerId(relay.relayPeerId);
      assertEd25519PublicKeyHex(relay.relayPublicKeyHex);
    }
    this.relays = configured;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 2500;
    this.snapshot = createDisconnectedSnapshot(
      configured.length === 0
        ? "Offline / sem relay P2 assinado configurado. Operando em modo fail-closed com 0 peers verificados."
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

    if (this.relays.length === 0) {
      return this.publish(
        createDisconnectedSnapshot(
          "Offline / sem relay P2 assinado configurado. Operando em modo fail-closed com 0 peers verificados.",
        ),
      );
    }

    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      return this.publish(
        createDisconnectedSnapshot(
          "Navegador offline: não é possível alcançar os relays do Domínio B (P2). Exibindo 0 peers verificados.",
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
      fallbackReason: "Negociando transporte autenticado com relays P2 da allowlist...",
      limitations: BROWSER_NODE_LIMITATIONS,
      observedAt: new Date().toISOString(),
      origin: "offline-fail-closed",
    });

    const failureReasons: string[] = [];

    for (const relay of this.relays) {
      const attempt = await this.dialRelay(relay, identity);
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
    identity: BrowserNodeIdentity | null,
  ): Promise<{ ok: true; snapshot: ConnectivitySnapshot } | { ok: false; reason: string }> {
    assertAllowedRelayUrl(relay.wssUrl);

    if (typeof WebSocket !== "function") {
      return Promise.resolve({
        ok: false,
        reason: "API WebSocket indisponível neste ambiente.",
      });
    }

    return new Promise((resolve) => {
      let settled = false;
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

      let handshakeNonce: string;
      try {
        handshakeNonce = generateHandshakeNonce();
      } catch (error) {
        const detail = error instanceof Error ? error.message : "falha ao gerar nonce de handshake";
        finish({ ok: false, reason: detail });
        return;
      }

      ws.addEventListener("open", () => {
        try {
          ws.send(
            JSON.stringify({
              type: "arkhe.browser-node.hello",
              mode: "browser-node",
              did: identity?.did ?? null,
              expectedRelayPeerId: relay.relayPeerId,
              nonce: handshakeNonce,
              supportedTransports: relay.transports,
            }),
          );
        } catch (error) {
          const detail = error instanceof Error ? error.message : "falha ao enviar hello";
          finish({ ok: false, reason: detail });
        }
      });

      ws.addEventListener("message", (event) => {
        void (async () => {
          try {
            const parsed: unknown = JSON.parse(String(event.data));
            const receipt = assertSignedRelayHandshakeReceipt(parsed);
            if (receipt.relayPeerId !== relay.relayPeerId) {
              finish({
                ok: false,
                reason: "relayPeerId divergente do pin autenticado (fail-closed)",
              });
              return;
            }
            if (receipt.nonce !== handshakeNonce) {
              finish({
                ok: false,
                reason: "nonce divergente no recibo assinado do relay (fail-closed)",
              });
              return;
            }
            const signatureValid = await verifySignedRelayReceipt(relay, receipt, handshakeNonce);
            if (!signatureValid) {
              finish({
                ok: false,
                reason: "assinatura Ed25519 do recibo de relay inválida (fail-closed)",
              });
              return;
            }

            const uniquePeerIds = Array.from(new Set(receipt.verifiedPeerIds));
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
          } catch (error) {
            const detail =
              error instanceof Error
                ? error.message
                : "recibo de handshake inválido ou sem assinatura Ed25519 (fail-closed)";
            finish({ ok: false, reason: detail });
          }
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
