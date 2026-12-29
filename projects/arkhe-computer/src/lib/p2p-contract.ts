/**
 * Contratos normativos do Browser Node P6 para arkhe.computer.
 *
 * Invariantes protegidos:
 * - I-01 / P2P-AC01: identidade DID:key (Ed25519) gerada via WebCrypto com extractable: false.
 * - I-11: nenhum segredo privado pode ser exportado ou gravado em localStorage/logs.
 * - I-13 / P2P-AC22..AC24 / P2P-AC28 / P2P-AC30: métricas de conectividade sempre reais,
 *   proibição explícita de dados sintéticos (SyntheticMetricForbiddenError) e limitações
 *   permanentes do Browser Node visíveis ao operador.
 */

export type BrowserNodeTransport =
  | "webrtc"
  | "webtransport"
  | "circuit-relay-v2"
  | "disconnected";

export type BrowserNodeConnectionState =
  | "connected"
  | "connecting"
  | "degraded"
  | "disconnected";

export type BrowserNodeLimitationCode =
  | "NO_LOCAL_TOR_DAEMON"
  | "NO_LOCAL_WIREGUARD"
  | "NO_DIRECT_TCP_LISTENING";

export interface BrowserNodeLimitation {
  readonly code: BrowserNodeLimitationCode;
  readonly title: string;
  readonly description: string;
}

export interface P2RelayEndpoint {
  readonly id: string;
  readonly label: string;
  readonly region: string;
  readonly wssUrl: string;
  readonly httpsUrl: string;
  readonly relayPeerId: string;
  readonly transports: readonly ("webtransport" | "webrtc" | "circuit-relay-v2")[];
}

export interface BrowserNodeIdentity {
  readonly did: string;
  readonly publicKeyMultibase: string;
  readonly extractable: false;
  readonly algorithm: "Ed25519";
  readonly persistedIn: "indexeddb";
  readonly createdAt: string;
}

export interface ConnectivitySnapshot {
  readonly mode: "browser-node";
  readonly connectionState: BrowserNodeConnectionState;
  readonly activeTransport: BrowserNodeTransport;
  readonly relayPeerId: string | null;
  readonly relayEndpoint: string | null;
  readonly verifiedPeers: number;
  readonly verifiedPeerIds: readonly string[];
  readonly fallbackReason: string | null;
  readonly limitations: readonly BrowserNodeLimitation[];
  readonly observedAt: string;
  readonly origin: "live-relay" | "offline-fail-closed";
}

export class SyntheticMetricForbiddenError extends Error {
  readonly code = "SYNTHETIC_METRIC_FORBIDDEN" as const;
  readonly metricName: string;

  constructor(metricName: string, detail: string) {
    super(`SYNTHETIC_METRIC_FORBIDDEN (${metricName}): ${detail}`);
    this.name = "SyntheticMetricForbiddenError";
    this.metricName = metricName;
  }
}

export const BROWSER_NODE_LIMITATIONS: readonly BrowserNodeLimitation[] = Object.freeze([
  Object.freeze({
    code: "NO_LOCAL_TOR_DAEMON" as const,
    title: "Sem daemon Tor local",
    description:
      "O sandbox do navegador não executa daemon Tor nativo nem roteia circuitos .onion diretamente.",
  }),
  Object.freeze({
    code: "NO_LOCAL_WIREGUARD" as const,
    title: "Sem túnel WireGuard local",
    description:
      "O navegador não possui acesso a interfaces TUN/L3 do sistema operacional para túneis WireGuard.",
  }),
  Object.freeze({
    code: "NO_DIRECT_TCP_LISTENING" as const,
    title: "Sem listening TCP direto",
    description:
      "O Browser Node atua apenas como cliente de saída via WebRTC, WebTransport ou Circuit Relay v2 autenticado.",
  }),
]);

export const ALLOWED_P2_RELAYS: readonly P2RelayEndpoint[] = Object.freeze([
  Object.freeze({
    id: "relay-1",
    label: "Arkhe Relay P2 Primário (EU)",
    region: "eu-central",
    wssUrl: "wss://relay-1.arkhe.computer/p2p/v2",
    httpsUrl: "https://relay-1.arkhe.computer/p2p/v2",
    relayPeerId: "12D3KooWArkheRelayDomainBP2Primary000000000000000001",
    transports: Object.freeze(["webtransport", "webrtc", "circuit-relay-v2"] as const),
  }),
  Object.freeze({
    id: "relay-2",
    label: "Arkhe Relay P2 Secundário (US)",
    region: "us-east",
    wssUrl: "wss://relay-2.arkhe.computer/p2p/v2",
    httpsUrl: "https://relay-2.arkhe.computer/p2p/v2",
    relayPeerId: "12D3KooWArkheRelayDomainBP2Secondary0000000000000002",
    transports: Object.freeze(["webtransport", "webrtc", "circuit-relay-v2"] as const),
  }),
]);

export const ALLOWED_P2_CONNECT_SRC_ORIGINS: readonly string[] = Object.freeze([
  "wss://relay-1.arkhe.computer",
  "https://relay-1.arkhe.computer",
  "wss://relay-2.arkhe.computer",
  "https://relay-2.arkhe.computer",
]);

const ALLOWED_ORIGIN_SET = new Set<string>(ALLOWED_P2_CONNECT_SRC_ORIGINS);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function encodeBase58Btc(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return "";
  }
  const digits: number[] = [0];
  for (let i = 0; i < bytes.length; i += 1) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }

  let output = "1".repeat(leadingZeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    output += BASE58_ALPHABET[digits[i]];
  }
  return output;
}

/**
 * Codifica uma chave pública Ed25519 raw (32 bytes) no formato canônico W3C DID:key
 * usando multicodec varint 0xed 0x01 + multibase Base58BTC ('z').
 */
export function encodeEd25519DidKey(rawPublicKey: Uint8Array): {
  did: string;
  publicKeyMultibase: string;
} {
  if (!(rawPublicKey instanceof Uint8Array) || rawPublicKey.byteLength !== 32) {
    throw new Error(
      `FAIL_CLOSED: chave pública Ed25519 inválida (esperados 32 bytes, recebidos ${rawPublicKey?.byteLength ?? 0}).`,
    );
  }
  const prefixed = new Uint8Array(34);
  prefixed[0] = 0xed;
  prefixed[1] = 0x01;
  prefixed.set(rawPublicKey, 2);
  const publicKeyMultibase = `z${encodeBase58Btc(prefixed)}`;
  return {
    did: `did:key:${publicKeyMultibase}`,
    publicKeyMultibase,
  };
}

/**
 * Valida em modo fail-closed se uma URL de relay pertence explicitamente à allowlist P2
 * (somente wss:// ou https://, sem wildcards e sem plaintext).
 */
export function assertAllowedRelayUrl(rawUrl: string): URL {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0 || rawUrl.includes("*")) {
    throw new Error(`FAIL_CLOSED: URL de relay inválida ou com wildcard: "${String(rawUrl)}".`);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`FAIL_CLOSED: URL de relay malformada: "${rawUrl}".`);
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "https:") {
    throw new Error(
      `FAIL_CLOSED: protocolo inseguro rejeitado para relay P2 ("${parsed.protocol}"); use apenas wss: ou https:.`,
    );
  }
  if (!ALLOWED_ORIGIN_SET.has(parsed.origin)) {
    throw new Error(
      `FAIL_CLOSED: origem de relay fora da allowlist P2/CSP ("${parsed.origin}").`,
    );
  }
  return parsed;
}

/**
 * Garante que um ConnectivitySnapshot não contém métricas sintéticas ou inconsistentes.
 * Lança SyntheticMetricForbiddenError diante de qualquer violação.
 */
export function assertHonestConnectivitySnapshot(
  snapshot: ConnectivitySnapshot,
): ConnectivitySnapshot {
  if (snapshot.mode !== "browser-node") {
    throw new SyntheticMetricForbiddenError("mode", 'mode deve ser estritamente "browser-node".');
  }
  if (!Number.isInteger(snapshot.verifiedPeers) || snapshot.verifiedPeers < 0) {
    throw new SyntheticMetricForbiddenError(
      "verifiedPeers",
      `contagem de peers inválida: ${String(snapshot.verifiedPeers)}.`,
    );
  }
  if (snapshot.verifiedPeers !== snapshot.verifiedPeerIds.length) {
    throw new SyntheticMetricForbiddenError(
      "verifiedPeers",
      `verifiedPeers (${snapshot.verifiedPeers}) diverge da lista real de peer IDs verificados (${snapshot.verifiedPeerIds.length}).`,
    );
  }
  if (
    (snapshot.activeTransport === "disconnected" ||
      snapshot.connectionState === "disconnected" ||
      snapshot.origin === "offline-fail-closed") &&
    snapshot.verifiedPeers > 0
  ) {
    throw new SyntheticMetricForbiddenError(
      "verifiedPeers",
      "não é permitido exibir peers > 0 quando desconectado ou offline (fail-closed).",
    );
  }
  if (
    snapshot.connectionState === "connected" &&
    (snapshot.activeTransport === "disconnected" || !snapshot.relayPeerId || !snapshot.relayEndpoint)
  ) {
    throw new SyntheticMetricForbiddenError(
      "activeTransport",
      "estado connected exige transporte ativo, relayPeerId autenticado e relayEndpoint explícito.",
    );
  }
  if (snapshot.limitations.length < BROWSER_NODE_LIMITATIONS.length) {
    throw new SyntheticMetricForbiddenError(
      "limitations",
      "aviso permanente das limitações do Browser Node não pode ser omitido.",
    );
  }
  if (!snapshot.observedAt || Number.isNaN(Date.parse(snapshot.observedAt))) {
    throw new SyntheticMetricForbiddenError(
      "observedAt",
      "observedAt deve ser um timestamp ISO-8601 válido.",
    );
  }
  return snapshot;
}

export function createDisconnectedSnapshot(
  fallbackReason: string,
  observedAt: string = new Date().toISOString(),
): ConnectivitySnapshot {
  return assertHonestConnectivitySnapshot({
    mode: "browser-node",
    connectionState: "disconnected",
    activeTransport: "disconnected",
    relayPeerId: null,
    relayEndpoint: null,
    verifiedPeers: 0,
    verifiedPeerIds: [],
    fallbackReason,
    limitations: BROWSER_NODE_LIMITATIONS,
    observedAt,
    origin: "offline-fail-closed",
  });
}
