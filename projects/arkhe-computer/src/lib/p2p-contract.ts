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

export const P2P_BROWSER_PROTOCOL_VERSION = "arkhe-p2p-browser/1" as const;
export const P2P_BROWSER_HANDSHAKE_PATH = "/p2p/browser-handshake" as const;
export const P2P_WEBRTC_OOB_SDP_VERSION = "arkhe-webrtc-oob-sdp/1" as const;
export const WEBRTC_OOB_SDP_QR_PREFIX = "arkhe-sdp1:" as const;

export type BrowserNodeTransport =
  | "webrtc"
  | "webtransport"
  | "circuit-relay-v2"
  | "disconnected";

export type BrowserActiveTransport = Exclude<BrowserNodeTransport, "disconnected">;

export interface RelayHelloMessage {
  readonly type: "hello";
  readonly protocolVersion: typeof P2P_BROWSER_PROTOCOL_VERSION;
  readonly clientRole: "browser-light-client";
  readonly did: string;
  readonly publicKeyHex: string;
  readonly relayUrl: string;
}

export interface RelayHandshakeChallenge {
  readonly type: "challenge";
  readonly relayId: string;
  readonly relayPeerId: string;
  readonly relayPublicKeyHex: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly challengeSignatureHex: string;
}

export interface RelayAuthenticateMessage {
  readonly type: "authenticate";
  readonly did: string;
  readonly nonce: string;
  readonly signatureHex: string;
}

export interface RelayHandshakeReceipt {
  readonly type: "authenticated";
  readonly relayId: string;
  readonly relayPeerId: string;
  readonly relayPublicKeyHex: string;
  readonly sessionId: string;
  readonly nonce: string;
  readonly clientDid: string;
  readonly activeTransport: BrowserActiveTransport;
  readonly verifiedPeerIds: readonly string[];
  readonly verifiedPeerCount: number;
  readonly serverTime: string;
  readonly receiptSignatureHex: string;
}

export interface RelayErrorMessage {
  readonly type: "error";
  readonly code: string;
  readonly message: string;
}

export type RelayInboundMessage =
  | RelayHandshakeChallenge
  | RelayHandshakeReceipt
  | RelayErrorMessage;

export type RelayOutboundMessage = RelayHelloMessage | RelayAuthenticateMessage;

export type BrowserNodeConnectionState =
  | "connected"
  | "connecting"
  | "degraded"
  | "disconnected";

export type BrowserNodeLimitationCode =
  | "NO_LOCAL_TOR_DAEMON"
  | "NO_LOCAL_WIREGUARD"
  | "NO_DIRECT_TCP_LISTENING"
  | "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT";
export type SdpOutOfBandKind = "offer" | "answer";

export interface SignedSdpOutOfBandEnvelope {
  readonly version: typeof P2P_WEBRTC_OOB_SDP_VERSION;
  readonly kind: SdpOutOfBandKind;
  readonly sessionId: string;
  readonly did: string;
  readonly publicKeyHex: string;
  readonly sdp: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly nonce: string;
  readonly signatureHex: string;
}

export interface DecentralizedCspPolicy {
  readonly connectSrcOrigins: readonly string[];
  readonly relayOrigins: readonly string[];
  readonly connectSrcDirective: string;
  readonly headerValue: string;
  readonly staticHeaderValue: string;
  readonly metaContent: string;
  readonly distributionTargets: readonly ("ipfs-dnslink" | "arweave-ens-arns" | "self-hosted-gateway")[];
}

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
  Object.freeze({
    code: "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT" as const,
    title: "Hole punching (DCUtR) falha sob NAT simétrico",
    description:
      "Sob NAT simétrico, o hole punching direto (DCUtR/WebRTC) falha por limitação física de mapeamento de portas e exige fallback explícito para Circuit Relay v2 ou troca de SDP out-of-band.",
  }),
]);

export const ALLOWED_P2_CONNECT_SRC_ORIGINS: readonly string[] = Object.freeze([
  "wss://relay-1.arkhe.computer",
  "https://relay-1.arkhe.computer",
  "wss://relay-2.arkhe.computer",
  "https://relay-2.arkhe.computer",
]);

export const PORTABLE_CSP_BASE_CONNECT_SRC_ORIGINS: readonly string[] = Object.freeze([
  "'self'",
  "https://api.devnet.solana.com",
  "https://api.github.com",
]);

const FORBIDDEN_CENTRALIZED_HOST_PATTERN =
  /(?:^|\.)(?:vercel\.(?:app|com|sh)|vercel-dns\.com|vercel-insights\.com|cloudflare\.(?:com|net)|cloudflareinsights\.com|cloudflare-ipfs\.com|cf-ipfs\.com|workers\.dev|pages\.dev|trycloudflare\.com)$/i;

const DECENTRALIZED_DISTRIBUTION_TARGETS = Object.freeze([
  "ipfs-dnslink",
  "arweave-ens-arns",
  "self-hosted-gateway",
] as const);

/**
 * Valida uma origem de política CSP `connect-src` portável (IPFS/DNSLink e Arweave/ArNS)
 * em modo fail-closed: proíbe wildcards, protocolos plaintext e acoplamento a domínios
 * centralizados de hosting/relay Vercel ou Cloudflare.
 */
function normalizePortableConnectSrcEntry(
  rawEntry: string,
  options?: { readonly allowSelfKeyword?: boolean },
): string {
  if (typeof rawEntry !== "string" || rawEntry.trim().length === 0) {
    throw new Error("FAIL_CLOSED: entrada vazia na política CSP connect-src portável.");
  }
  const trimmed = rawEntry.trim();
  if (options?.allowSelfKeyword && trimmed === "'self'") {
    return "'self'";
  }
  if (trimmed.includes("*") || /vercel\.json/i.test(trimmed)) {
    throw new Error(
      `FAIL_CLOSED: entrada CSP connect-src inválida ou com wildcard/acoplamento de hosting: "${trimmed}".`,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`FAIL_CLOSED: origem CSP connect-src malformada: "${trimmed}".`);
  }
  if (parsed.protocol !== "wss:" && parsed.protocol !== "https:") {
    throw new Error(
      `FAIL_CLOSED: protocolo inseguro rejeitado em CSP connect-src portável ("${parsed.protocol}"); use apenas wss: ou https:.`,
    );
  }
  if (FORBIDDEN_CENTRALIZED_HOST_PATTERN.test(parsed.hostname)) {
    throw new Error(
      `FAIL_CLOSED: origem acoplada a hosting/relay centralizado Cloudflare ou Vercel proibida na CSP portável ("${parsed.hostname}").`,
    );
  }
  return parsed.origin;
}

/**
 * Gera a diretiva CSP `connect-src` portável para deploys estáticos descentralizados
 * (IPFS/DNSLink e Arweave/ArNS) sem dependência de `vercel.json` ou relays Cloudflare.
 */
export function buildPortableConnectSrcDirective(options?: {
  readonly relayOrigins?: readonly string[];
  readonly baseOrigins?: readonly string[];
}): string {
  const baseOrigins = options?.baseOrigins ?? PORTABLE_CSP_BASE_CONNECT_SRC_ORIGINS;
  const relayOrigins = options?.relayOrigins ?? ALLOWED_P2_CONNECT_SRC_ORIGINS;

  const seen = new Set<string>();
  const normalized: string[] = [];

  for (const entry of baseOrigins) {
    const valid = normalizePortableConnectSrcEntry(entry, { allowSelfKeyword: true });
    if (!seen.has(valid)) {
      seen.add(valid);
      normalized.push(valid);
    }
  }
  for (const entry of relayOrigins) {
    const valid = normalizePortableConnectSrcEntry(entry, { allowSelfKeyword: false });
    if (!seen.has(valid)) {
      seen.add(valid);
      normalized.push(valid);
    }
  }

  return `connect-src ${normalized.join(" ")}`;
}

export const PORTABLE_P2P_CONNECT_SRC_DIRECTIVE: string = buildPortableConnectSrcDirective();

const ALLOWED_ORIGIN_SET = new Set<string>(ALLOWED_P2_CONNECT_SRC_ORIGINS);
const LOOPBACK_HOSTS = new Set<string>(["127.0.0.1", "localhost", "::1", "[::1]"]);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, number>(
  Array.from(BASE58_ALPHABET).map((char, index) => [char, index]),
);

const LIBP2P_ED25519_PEER_ID_PREFIX = new Uint8Array([0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
const CHALLENGE_DOMAIN_SEPARATOR = "arkhe-p2p-browser-challenge-v1";
const HANDSHAKE_DOMAIN_SEPARATOR = "arkhe-p2p-browser-handshake-v1";
const RECEIPT_DOMAIN_SEPARATOR = "arkhe-p2p-browser-receipt-v1";
const WEBRTC_OOB_SDP_DOMAIN_SEPARATOR = "arkhe-p2p-webrtc-oob-sdp-v1";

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

function decodeBase58Btc(encoded: string): Uint8Array {
  if (typeof encoded !== "string" || encoded.length === 0) {
    throw new Error("FAIL_CLOSED: identificador Base58BTC vazio não é permitido.");
  }
  let leadingZeros = 0;
  for (const char of encoded) {
    if (char === "1") {
      leadingZeros += 1;
    } else {
      break;
    }
  }
  const bytes: number[] = [0];
  for (const char of encoded) {
    const value = BASE58_MAP.get(char);
    if (value === undefined) {
      throw new Error(`FAIL_CLOSED: caractere inválido "${char}" em identificador Base58BTC.`);
    }
    let carry = value;
    for (let i = 0; i < bytes.length; i += 1) {
      const next = bytes[i] * 58 + carry;
      bytes[i] = next & 0xff;
      carry = next >> 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  while (bytes.length > 1 && bytes[bytes.length - 1] === 0) {
    bytes.pop();
  }
  const decoded = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    decoded[leadingZeros + i] = bytes[bytes.length - 1 - i];
  }
  return decoded;
}

/**
 * Codifica uma chave pública Ed25519 bruta (32 bytes) no formato canônico `PeerId` libp2p (`12D3KooW...`).
 */
export function encodeEd25519PeerId(rawPublicKey: Uint8Array): string {
  if (!(rawPublicKey instanceof Uint8Array) || rawPublicKey.byteLength !== 32) {
    throw new Error(
      `FAIL_CLOSED: chave pública Ed25519 inválida para PeerId (esperados 32 bytes, recebidos ${rawPublicKey?.byteLength ?? 0}).`,
    );
  }
  const encoded = new Uint8Array(LIBP2P_ED25519_PEER_ID_PREFIX.length + 32);
  encoded.set(LIBP2P_ED25519_PEER_ID_PREFIX, 0);
  encoded.set(rawPublicKey, LIBP2P_ED25519_PEER_ID_PREFIX.length);
  return encodeBase58Btc(encoded);
}

/**
 * Decodifica e valida um `PeerId` libp2p Ed25519 (`12D3KooW...`) em modo fail-closed.
 * Rejeita PeerIDs placeholder (ex.: `12D3KooWArkheRelayDomainBP2...`) ou multihash inválido.
 */
export function decodeEd25519PeerId(peerId: string): Uint8Array {
  if (
    typeof peerId !== "string" ||
    peerId.trim().length === 0 ||
    /ArkheRelayDomainBP2|placeholder/i.test(peerId)
  ) {
    throw new Error(`FAIL_CLOSED: PeerId inválido ou placeholder proibido ("${String(peerId)}").`);
  }
  const decoded = decodeBase58Btc(peerId);
  const expectedLength = LIBP2P_ED25519_PEER_ID_PREFIX.length + 32;
  if (decoded.length !== expectedLength) {
    throw new Error(
      `FAIL_CLOSED: PeerId Ed25519 inválido (esperados ${expectedLength} bytes, recebidos ${decoded.length}).`,
    );
  }
  for (let i = 0; i < LIBP2P_ED25519_PEER_ID_PREFIX.length; i += 1) {
    if (decoded[i] !== LIBP2P_ED25519_PEER_ID_PREFIX[i]) {
      throw new Error("FAIL_CLOSED: prefixo multihash/protobuf Ed25519 inválido no PeerId.");
    }
  }
  return decoded.slice(LIBP2P_ED25519_PEER_ID_PREFIX.length);
}

export function assertValidEd25519PeerId(peerId: string): Uint8Array {
  return decodeEd25519PeerId(peerId);
}

export function buildChallengeTranscript(input: {
  readonly relayPeerId: string;
  readonly relayPublicKeyHex: string;
  readonly clientDid: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}): Uint8Array {
  const canonical = [
    CHALLENGE_DOMAIN_SEPARATOR,
    `relayPeerId=${input.relayPeerId}`,
    `relayPublicKeyHex=${input.relayPublicKeyHex}`,
    `clientDid=${input.clientDid}`,
    `nonce=${input.nonce}`,
    `issuedAt=${input.issuedAt}`,
    `expiresAt=${input.expiresAt}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

export function buildHandshakeTranscript(input: {
  readonly relayUrl: string;
  readonly relayId: string;
  readonly did: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}): Uint8Array {
  const canonical = [
    HANDSHAKE_DOMAIN_SEPARATOR,
    `relayUrl=${input.relayUrl}`,
    `relayId=${input.relayId}`,
    `did=${input.did}`,
    `nonce=${input.nonce}`,
    `issuedAt=${input.issuedAt}`,
    `expiresAt=${input.expiresAt}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

export function buildReceiptTranscript(input: {
  readonly relayPeerId: string;
  readonly sessionId: string;
  readonly clientDid: string;
  readonly nonce: string;
  readonly activeTransport: string;
  readonly verifiedPeerIds: readonly string[];
  readonly verifiedPeerCount: number;
  readonly serverTime: string;
}): Uint8Array {
  const canonical = [
    RECEIPT_DOMAIN_SEPARATOR,
    `relayPeerId=${input.relayPeerId}`,
    `sessionId=${input.sessionId}`,
    `clientDid=${input.clientDid}`,
    `nonce=${input.nonce}`,
    `activeTransport=${input.activeTransport}`,
    `verifiedPeerIds=${input.verifiedPeerIds.join(",")}`,
    `verifiedPeerCount=${input.verifiedPeerCount}`,
    `serverTime=${input.serverTime}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

export function buildSignedSdpOutOfBandTranscript(input: {
  readonly version: typeof P2P_WEBRTC_OOB_SDP_VERSION;
  readonly kind: SdpOutOfBandKind;
  readonly sessionId: string;
  readonly did: string;
  readonly publicKeyHex: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly sdp: string;
}): Uint8Array {
  const canonical = [
    WEBRTC_OOB_SDP_DOMAIN_SEPARATOR,
    `version=${input.version}`,
    `kind=${input.kind}`,
    `sessionId=${input.sessionId}`,
    `did=${input.did}`,
    `publicKeyHex=${input.publicKeyHex.toLowerCase()}`,
    `nonce=${input.nonce}`,
    `issuedAt=${input.issuedAt}`,
    `expiresAt=${input.expiresAt}`,
    `sdp=${input.sdp}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(encoded: string): Uint8Array {
  if (typeof encoded !== "string" || encoded.length === 0 || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error("FAIL_CLOSED: payload Base64URL inválido no envelope SDP out-of-band.");
  }
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Serializa um envelope SDP out-of-band assinado em Ed25519 para payload compacto de QR code.
 */
export function encodeSignedSdpEnvelopeForQr(envelope: SignedSdpOutOfBandEnvelope): string {
  const json = JSON.stringify(envelope);
  const bytes = new TextEncoder().encode(json);
  return `${WEBRTC_OOB_SDP_QR_PREFIX}${encodeBase64Url(bytes)}`;
}

/**
 * Decodifica um payload QR (`arkhe-sdp1:...`) ou JSON de envelope SDP out-of-band em modo fail-closed.
 */
export function decodeSignedSdpEnvelopeFromQr(rawPayload: string): SignedSdpOutOfBandEnvelope {
  if (typeof rawPayload !== "string" || rawPayload.trim().length === 0) {
    throw new Error("FAIL_CLOSED: payload QR/SDP out-of-band vazio.");
  }
  const trimmed = rawPayload.trim();
  let jsonText: string;
  if (trimmed.startsWith(WEBRTC_OOB_SDP_QR_PREFIX)) {
    const encoded = trimmed.slice(WEBRTC_OOB_SDP_QR_PREFIX.length);
    jsonText = new TextDecoder().decode(decodeBase64Url(encoded));
  } else if (trimmed.startsWith("{")) {
    jsonText = trimmed;
  } else {
    throw new Error("FAIL_CLOSED: prefixo de envelope QR/SDP out-of-band inválido.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new Error("FAIL_CLOSED: JSON inválido no envelope SDP out-of-band.");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("FAIL_CLOSED: envelope SDP out-of-band deve ser um objeto JSON.");
  }
  return parsed as SignedSdpOutOfBandEnvelope;
}

/**
 * Decodifica e valida um `did:key` Ed25519 (`did:key:z6Mk...`), retornando os 32 bytes brutos da chave pública.
 */
export function decodeEd25519DidKey(did: string): Uint8Array {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) {
    throw new Error(`FAIL_CLOSED: DID:key Ed25519 inválido ("${String(did)}").`);
  }
  const decoded = decodeBase58Btc(did.slice("did:key:z".length));
  if (decoded.length !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) {
    throw new Error("FAIL_CLOSED: prefixo multicodec Ed25519 (0xed 0x01) inválido no DID:key.");
  }
  return decoded.slice(2);
}

function assertDecentralizedRelayOrigin(rawUrl: string): string {
  return normalizePortableConnectSrcEntry(rawUrl, { allowSelfKeyword: false });
}

/**
 * Fonte única de verdade para emissão da política CSP (`connect-src` e diretivas de segurança)
 * aplicável a builds estáticos descentralizados (IPFS/DNSLink, Arweave/ENS/ArNS) e gateways próprios.
 * Rejeita em modo fail-closed wildcards `*`, protocolos em plaintext e domínios Vercel/Cloudflare.
 */
export function buildDecentralizedCspPolicy(
  relays?: readonly (P2RelayEndpoint | string)[],
): DecentralizedCspPolicy {
  const sourceInputs: readonly (P2RelayEndpoint | string)[] =
    relays && relays.length > 0 ? relays : ALLOWED_P2_CONNECT_SRC_ORIGINS;

  const relayOriginSet = new Set<string>();
  for (const item of sourceInputs) {
    if (typeof item === "string") {
      relayOriginSet.add(assertDecentralizedRelayOrigin(item));
    } else if (typeof item === "object" && item !== null) {
      relayOriginSet.add(assertDecentralizedRelayOrigin(item.wssUrl));
      if (item.httpsUrl) {
        relayOriginSet.add(assertDecentralizedRelayOrigin(item.httpsUrl));
      }
    } else {
      throw new Error("FAIL_CLOSED: entrada de relay inválida para buildDecentralizedCspPolicy.");
    }
  }

  const relayOrigins = Object.freeze(Array.from(relayOriginSet));
  const connectSrcOrigins = Object.freeze([...PORTABLE_CSP_BASE_CONNECT_SRC_ORIGINS, ...relayOrigins]);
  const connectSrcDirective = buildPortableConnectSrcDirective({ relayOrigins });

  const coreDirectives = [
    "default-src 'self'",
    "script-src 'self'",
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    connectSrcDirective,
    "object-src 'none'",
    "base-uri 'none'",
  ];

  const metaDirectives = [
    ...coreDirectives,
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
  ];

  const staticHeaderDirectives = [
    ...coreDirectives,
    "frame-ancestors 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
    "upgrade-insecure-requests",
  ];

  const fullHeaderDirectives = [
    ...coreDirectives,
    "frame-ancestors 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
    "report-uri /api/csp-report",
    "report-to csp-endpoint",
    "upgrade-insecure-requests",
  ];

  return Object.freeze({
    connectSrcOrigins,
    relayOrigins,
    connectSrcDirective,
    headerValue: fullHeaderDirectives.join("; "),
    staticHeaderValue: staticHeaderDirectives.join("; "),
    metaContent: metaDirectives.join("; "),
    distributionTargets: DECENTRALIZED_DISTRIBUTION_TARGETS,
  });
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
export function assertAllowedRelayUrl(
  rawUrl: string,
  options?: { readonly allowInsecureLoopbackForTesting?: boolean },
): URL {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0 || rawUrl.includes("*")) {
    throw new Error(`FAIL_CLOSED: URL de relay inválida ou com wildcard: "${String(rawUrl)}".`);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`FAIL_CLOSED: URL de relay malformada: "${rawUrl}".`);
  }
  const isLoopbackTesting =
    options?.allowInsecureLoopbackForTesting === true &&
    (parsed.protocol === "ws:" || parsed.protocol === "http:") &&
    LOOPBACK_HOSTS.has(parsed.hostname);

  if (isLoopbackTesting) {
    return parsed;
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
 * Faz parsing fail-closed da allowlist de relays P2 configurada via variável de ambiente
 * (`VITE_ARKHE_P2_RELAYS` / `ARKHE_P2_RELAYS`).
 * Rejeita qualquer PeerID placeholder, chave Ed25519 inválida ou URL fora da allowlist CSP.
 */
export function parseConfiguredP2Relays(
  rawEnv: string | undefined,
  options?: { readonly allowInsecureLoopbackForTesting?: boolean },
): readonly P2RelayEndpoint[] {
  if (typeof rawEnv !== "string" || rawEnv.trim().length === 0) {
    return Object.freeze([]);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawEnv);
  } catch {
    throw new Error("FAIL_CLOSED: VITE_ARKHE_P2_RELAYS não contém JSON válido.");
  }
  if (!Array.isArray(parsed)) {
    throw new Error("FAIL_CLOSED: VITE_ARKHE_P2_RELAYS deve ser um array JSON de relays P2.");
  }

  const relays: P2RelayEndpoint[] = [];
  for (const item of parsed) {
    if (typeof item !== "object" || item === null) {
      throw new Error("FAIL_CLOSED: entrada de relay P2 malformada em VITE_ARKHE_P2_RELAYS.");
    }
    const candidate = item as Record<string, unknown>;
    const id = typeof candidate.id === "string" ? candidate.id.trim() : "";
    const label = typeof candidate.label === "string" ? candidate.label.trim() : "";
    const region = typeof candidate.region === "string" ? candidate.region.trim() : "";
    const wssUrl = typeof candidate.wssUrl === "string" ? candidate.wssUrl.trim() : "";
    const httpsUrl = typeof candidate.httpsUrl === "string" ? candidate.httpsUrl.trim() : "";
    const relayPeerId =
      typeof candidate.relayPeerId === "string" ? candidate.relayPeerId.trim() : "";
    const transportsRaw = candidate.transports;

    if (!id || !label || !region) {
      throw new Error("FAIL_CLOSED: relay P2 exige id, label e region não vazios.");
    }
    assertAllowedRelayUrl(wssUrl, options);
    if (httpsUrl) {
      assertAllowedRelayUrl(httpsUrl, options);
    }
    assertValidEd25519PeerId(relayPeerId);

    if (
      !Array.isArray(transportsRaw) ||
      transportsRaw.length === 0 ||
      !transportsRaw.every(
        (t): t is BrowserActiveTransport =>
          t === "webtransport" || t === "webrtc" || t === "circuit-relay-v2",
      )
    ) {
      throw new Error(`FAIL_CLOSED: transportes inválidos para relay P2 "${id}".`);
    }

    relays.push(
      Object.freeze({
        id,
        label,
        region,
        wssUrl,
        httpsUrl: httpsUrl || wssUrl.replace(/^wss:/, "https:").replace(/^ws:/, "http:"),
        relayPeerId,
        transports: Object.freeze([...transportsRaw]),
      }),
    );
  }
  return Object.freeze(relays);
}

function readConfiguredP2RelaysEnv(): string | undefined {
  const viteEnv = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  if (viteEnv && typeof viteEnv.VITE_ARKHE_P2_RELAYS === "string") {
    return viteEnv.VITE_ARKHE_P2_RELAYS;
  }
  if (typeof process !== "undefined" && process.env) {
    return process.env.VITE_ARKHE_P2_RELAYS ?? process.env.ARKHE_P2_RELAYS;
  }
  return undefined;
}

/**
 * Allowlist de relays P2 carregada exclusivamente de variável de ambiente (`VITE_ARKHE_P2_RELAYS`).
 * Quando não configurada, permanece vazia em modo fail-closed (zero PeerIDs placeholder).
 */
export const ALLOWED_P2_RELAYS: readonly P2RelayEndpoint[] = parseConfiguredP2Relays(
  readConfiguredP2RelaysEnv(),
);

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
  const presentLimitationCodes = new Set(snapshot.limitations.map((item) => item.code));
  if (
    snapshot.limitations.length < BROWSER_NODE_LIMITATIONS.length ||
    BROWSER_NODE_LIMITATIONS.some((required) => !presentLimitationCodes.has(required.code))
  ) {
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
