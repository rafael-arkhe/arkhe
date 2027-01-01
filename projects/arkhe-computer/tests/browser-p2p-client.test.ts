import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import type { Duplex } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  BrowserP2PClient,
  createSignedSdpOffer,
  verifyAndAcceptSignedSdpEnvelope,
  type BrowserNodeHandshakeSigner,
} from "../src/lib/browser-p2p-client.ts";
import {
  ALLOWED_P2_CONNECT_SRC_ORIGINS,
  ALLOWED_P2_RELAYS,
  BROWSER_NODE_LIMITATIONS,
  P2P_BROWSER_HANDSHAKE_PATH,
  PORTABLE_P2P_CONNECT_SRC_DIRECTIVE,
  SyntheticMetricForbiddenError,
  WEBRTC_OOB_SDP_QR_PREFIX,
  assertHonestConnectivitySnapshot,
  assertValidEd25519PeerId,
  buildChallengeTranscript,
  buildDecentralizedCspPolicy,
  buildHandshakeTranscript,
  buildPortableConnectSrcDirective,
  buildReceiptTranscript,
  createDisconnectedSnapshot,
  encodeEd25519DidKey,
  encodeEd25519PeerId,
  parseConfiguredP2Relays,
  type P2RelayEndpoint,
} from "../src/lib/p2p-contract.ts";

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function encodeWsTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

function decodeWsClientFrames(chunk: Buffer): string[] {
  const messages: string[] = [];
  let offset = 0;
  while (offset + 2 <= chunk.length) {
    const opcode = chunk[offset] & 0x0f;
    const masked = (chunk[offset + 1] & 0x80) !== 0;
    let payloadLen = chunk[offset + 1] & 0x7f;
    offset += 2;
    if (payloadLen === 126) {
      payloadLen = chunk.readUInt16BE(offset);
      offset += 2;
    } else if (payloadLen === 127) {
      payloadLen = Number(chunk.readBigUInt64BE(offset));
      offset += 8;
    }
    const maskKey = masked ? chunk.subarray(offset, offset + 4) : null;
    if (masked) offset += 4;
    const payload = Buffer.from(chunk.subarray(offset, offset + payloadLen));
    offset += payloadLen;
    if (maskKey) {
      for (let i = 0; i < payload.length; i += 1) {
        payload[i] = payload[i] ^ maskKey[i % 4];
      }
    }
    if (opcode === 0x1) {
      messages.push(payload.toString("utf8"));
    }
  }
  return messages;
}

async function generateEd25519Keypair(): Promise<{
  privateKey: CryptoKey;
  publicKeyRaw: Uint8Array;
  publicKeyHex: string;
  peerId: string;
  did: string;
}> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const { did } = encodeEd25519DidKey(publicKeyRaw);
  return {
    privateKey: kp.privateKey,
    publicKeyRaw,
    publicKeyHex: bytesToHex(publicKeyRaw),
    peerId: encodeEd25519PeerId(publicKeyRaw),
    did,
  };
}

async function startTestWsRelay(
  mode: "legacy-unsigned-ack" | "forged-receipt-sig" | "valid-mutual-ed25519",
): Promise<{
  relay: P2RelayEndpoint;
  verifiedPeerIds: string[];
  close: () => Promise<void>;
}> {
  const relayKp = await generateEd25519Keypair();
  const peerKp = await generateEd25519Keypair();
  const verifiedPeerIds = [peerKp.peerId];
  const sockets = new Set<Duplex>();

  const server = http.createServer((_req, res) => {
    res.writeHead(404);
    res.end("not found");
  });

  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string") {
      socket.destroy();
      return;
    }
    const accept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n"),
    );
    sockets.add(socket);

    let pendingDid = "";
    let pendingNonce = "";
    let pendingIssuedAt = "";
    let pendingExpiresAt = "";

    socket.on("data", (chunk: Buffer) => {
      for (const raw of decodeWsClientFrames(chunk)) {
        void (async () => {
          const msg = JSON.parse(raw) as Record<string, unknown>;
          if (mode === "legacy-unsigned-ack") {
            socket.write(
              encodeWsTextFrame(
                JSON.stringify({
                  type: "arkhe.relay.ack",
                  relayPeerId: relayKp.peerId,
                  activeTransport: "circuit-relay-v2",
                  verifiedPeerIds,
                }),
              ),
            );
            return;
          }

          if (msg.type === "hello") {
            pendingDid = String(msg.did ?? "");
            pendingNonce = randomBytes(32).toString("hex");
            pendingIssuedAt = new Date().toISOString();
            pendingExpiresAt = new Date(Date.now() + 30_000).toISOString();
            const challengeTranscript = buildChallengeTranscript({
              relayPeerId: relayKp.peerId,
              relayPublicKeyHex: relayKp.publicKeyHex,
              clientDid: pendingDid,
              nonce: pendingNonce,
              issuedAt: pendingIssuedAt,
              expiresAt: pendingExpiresAt,
            });
            const sig = new Uint8Array(
              await crypto.subtle.sign("Ed25519", relayKp.privateKey, challengeTranscript),
            );
            socket.write(
              encodeWsTextFrame(
                JSON.stringify({
                  type: "challenge",
                  relayId: relayKp.peerId,
                  relayPeerId: relayKp.peerId,
                  relayPublicKeyHex: relayKp.publicKeyHex,
                  nonce: pendingNonce,
                  issuedAt: pendingIssuedAt,
                  expiresAt: pendingExpiresAt,
                  challengeSignatureHex: bytesToHex(sig),
                }),
              ),
            );
            return;
          }

          if (msg.type === "authenticate") {
            const sessionId = `sess-${randomBytes(8).toString("hex")}`;
            const serverTime = new Date().toISOString();
            const receiptTranscript = buildReceiptTranscript({
              relayPeerId: relayKp.peerId,
              sessionId,
              clientDid: pendingDid,
              nonce: pendingNonce,
              activeTransport: "circuit-relay-v2",
              verifiedPeerIds,
              verifiedPeerCount: verifiedPeerIds.length,
              serverTime,
            });
            const receiptSig = new Uint8Array(
              await crypto.subtle.sign("Ed25519", relayKp.privateKey, receiptTranscript),
            );
            if (mode === "forged-receipt-sig") {
              receiptSig[0] ^= 0xff;
            }
            socket.write(
              encodeWsTextFrame(
                JSON.stringify({
                  type: "authenticated",
                  relayId: relayKp.peerId,
                  relayPeerId: relayKp.peerId,
                  relayPublicKeyHex: relayKp.publicKeyHex,
                  sessionId,
                  nonce: pendingNonce,
                  clientDid: pendingDid,
                  activeTransport: "circuit-relay-v2",
                  verifiedPeerIds,
                  verifiedPeerCount: verifiedPeerIds.length,
                  serverTime,
                  receiptSignatureHex: bytesToHex(receiptSig),
                }),
              ),
            );
          }
        })();
      }
    });

    socket.on("close", () => {
      sockets.delete(socket);
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  const relay: P2RelayEndpoint = {
    id: `relay-test-${mode}`,
    label: "Arkhe Test Relay",
    region: "loopback",
    wssUrl: `ws://127.0.0.1:${addr.port}${P2P_BROWSER_HANDSHAKE_PATH}`,
    httpsUrl: `http://127.0.0.1:${addr.port}${P2P_BROWSER_HANDSHAKE_PATH}`,
    relayPeerId: relayKp.peerId,
    transports: ["circuit-relay-v2"],
  };

  return {
    relay,
    verifiedPeerIds,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function createTestSigner(): Promise<BrowserNodeHandshakeSigner> {
  const clientKp = await generateEd25519Keypair();
  return {
    did: clientKp.did,
    publicKeyHex: clientKp.publicKeyHex,
    async sign(payload: Uint8Array): Promise<Uint8Array> {
      const sig = await crypto.subtle.sign("Ed25519", clientKp.privateKey, payload);
      return new Uint8Array(sig);
    },
  };
}

test("neg_rejects_unsigned_relay_ack_and_placeholder_peer_ids", async () => {
  // 1. Allowlist padrão sem env não pode conter PeerIDs placeholder.
  for (const relay of ALLOWED_P2_RELAYS) {
    assert.doesNotMatch(relay.relayPeerId, /ArkheRelayDomainBP2|placeholder/i);
    assertValidEd25519PeerId(relay.relayPeerId);
  }

  // 2. PeerIDs placeholder antigos devem falhar fechado em assertValidEd25519PeerId e parseConfiguredP2Relays.
  const placeholders = [
    "12D3KooWArkheRelayDomainBP2Primary000000000000000001",
    "12D3KooWArkheRelayDomainBP2Secondary0000000000000002",
  ];
  for (const placeholder of placeholders) {
    assert.throws(() => assertValidEd25519PeerId(placeholder), /FAIL_CLOSED/);
    assert.throws(
      () =>
        parseConfiguredP2Relays(
          JSON.stringify([
            {
              id: "relay-placeholder",
              label: "Placeholder",
              region: "eu-central",
              wssUrl: "wss://relay-1.arkhe.computer/p2p/browser-handshake",
              httpsUrl: "https://relay-1.arkhe.computer/p2p/browser-handshake",
              relayPeerId: placeholder,
              transports: ["circuit-relay-v2"],
            },
          ]),
        ),
      /FAIL_CLOSED/,
    );
    assert.throws(
      () =>
        new BrowserP2PClient({
          relays: [
            {
              id: "relay-placeholder",
              label: "Placeholder",
              region: "eu-central",
              wssUrl: "wss://relay-1.arkhe.computer/p2p/browser-handshake",
              httpsUrl: "https://relay-1.arkhe.computer/p2p/browser-handshake",
              relayPeerId: placeholder,
              transports: ["circuit-relay-v2"],
            },
          ],
        }),
      /FAIL_CLOSED/,
    );
  }

  const signer = await createTestSigner();

  // 3. Protocolo legado não assinado `arkhe.relay.ack` DEVE ser rejeitado fail-closed (0 peers).
  const legacyServer = await startTestWsRelay("legacy-unsigned-ack");
  try {
    const client = new BrowserP2PClient({
      relays: [legacyServer.relay],
      allowInsecureLoopbackForTesting: true,
      signer,
    });
    const snapshot = await client.connect(null);
    assert.equal(snapshot.connectionState, "disconnected");
    assert.equal(snapshot.origin, "offline-fail-closed");
    assert.equal(snapshot.verifiedPeers, 0);
    assert.deepEqual(snapshot.verifiedPeerIds, []);
  } finally {
    await legacyServer.close();
  }

  // 4. Recibo com assinatura Ed25519 adulterada DEVE ser rejeitado fail-closed (0 peers).
  const forgedServer = await startTestWsRelay("forged-receipt-sig");
  try {
    const client = new BrowserP2PClient({
      relays: [forgedServer.relay],
      allowInsecureLoopbackForTesting: true,
      signer,
    });
    const snapshot = await client.connect(null);
    assert.equal(snapshot.connectionState, "disconnected");
    assert.equal(snapshot.origin, "offline-fail-closed");
    assert.equal(snapshot.verifiedPeers, 0);
    assert.deepEqual(snapshot.verifiedPeerIds, []);
  } finally {
    await forgedServer.close();
  }

  // 5. Positivo: handshake Ed25519 mútuo válido estabelece sessão live-relay com peers verificados.
  const validServer = await startTestWsRelay("valid-mutual-ed25519");
  try {
    const client = new BrowserP2PClient({
      relays: [validServer.relay],
      allowInsecureLoopbackForTesting: true,
      signer,
    });
    const snapshot = await client.connect(null);
    assert.equal(snapshot.connectionState, "connected");
    assert.equal(snapshot.origin, "live-relay");
    assert.equal(snapshot.relayPeerId, validServer.relay.relayPeerId);
    assert.equal(snapshot.verifiedPeers, 1);
    assert.deepEqual(snapshot.verifiedPeerIds, validServer.verifiedPeerIds);
    client.disconnect();
  } finally {
    await validServer.close();
  }
});

test("neg_fail_closed_when_no_signed_relay_configured", async () => {
  assert.equal(
    ALLOWED_P2_RELAYS.length,
    0,
    "Allowlist padrão sem VITE_ARKHE_P2_RELAYS deve iniciar vazia (fail-closed)",
  );

  const client = new BrowserP2PClient();
  const initial = client.getSnapshot();
  assert.equal(initial.connectionState, "disconnected");
  assert.equal(initial.activeTransport, "disconnected");
  assert.equal(initial.origin, "offline-fail-closed");
  assert.equal(initial.relayPeerId, null);
  assert.equal(initial.verifiedPeers, 0);
  assert.deepEqual(initial.verifiedPeerIds, []);

  const afterConnect = await client.connect(null);
  assert.equal(afterConnect.connectionState, "disconnected");
  assert.equal(afterConnect.activeTransport, "disconnected");
  assert.equal(afterConnect.origin, "offline-fail-closed");
  assert.equal(afterConnect.relayPeerId, null);
  assert.equal(afterConnect.verifiedPeers, 0);
  assert.deepEqual(afterConnect.verifiedPeerIds, []);
  assert.ok(afterConnect.fallbackReason && afterConnect.fallbackReason.length > 0);
});

test("neg_csp_policy_forbids_cloudflare_and_vercel_relay_coupling", () => {
  const policy = buildDecentralizedCspPolicy();
  assert.equal(policy.connectSrcDirective, PORTABLE_P2P_CONNECT_SRC_DIRECTIVE);
  assert.ok(policy.connectSrcDirective.startsWith("connect-src 'self' "));
  assert.ok(!policy.connectSrcDirective.includes("*"), "connect-src não pode conter wildcards '*'");
  assert.ok(!policy.connectSrcDirective.includes("ws://"), "connect-src não pode permitir ws://");
  assert.ok(!policy.connectSrcDirective.includes("http://"), "connect-src não pode permitir http://");
  assert.doesNotMatch(
    policy.connectSrcDirective,
    /cloudflare|vercel|workers\.dev|pages\.dev|cf-ipfs/i,
    "connect-src não pode depender de domínios Cloudflare ou Vercel",
  );
  for (const origin of ALLOWED_P2_CONNECT_SRC_ORIGINS) {
    assert.ok(
      policy.connectSrcDirective.includes(origin),
      `Diretiva CSP descentralizada deve autorizar explicitamente ${origin}`,
    );
  }

  // Rejeita fail-closed wildcards, plaintext e relays em domínios Cloudflare/Vercel
  for (const forbiddenOrigin of [
    "wss://*.arkhe.computer",
    "ws://relay-1.arkhe.computer",
    "wss://relay.cloudflare.com",
    "https://relay.workers.dev",
    "https://arkhe.pages.dev",
    "https://arkhe-gateway.cf-ipfs.com",
    "wss://relay.vercel.app",
    "https://relay.vercel.com",
  ]) {
    assert.throws(
      () => buildDecentralizedCspPolicy([forbiddenOrigin]),
      /FAIL_CLOSED/,
      `buildDecentralizedCspPolicy deve rejeitar origem proibida: ${forbiddenOrigin}`,
    );
    assert.throws(
      () => buildPortableConnectSrcDirective({ relayOrigins: [forbiddenOrigin] }),
      /FAIL_CLOSED/,
      `buildPortableConnectSrcDirective deve rejeitar origem proibida: ${forbiddenOrigin}`,
    );
  }

  // Paridade entre buildDecentralizedCspPolicy(), vercel.json e o manifesto estático IPFS/Arweave
  const vercelConfig = JSON.parse(
    readFileSync(path.join(PROJECT_ROOT, "vercel.json"), "utf8"),
  ) as { headers: Array<{ source: string; headers: Array<{ key: string; value: string }> }> };
  const globalRule = vercelConfig.headers.find((rule) => rule.source === "/(.*)");
  const vercelCsp =
    globalRule?.headers.find((entry) => entry.key === "Content-Security-Policy")?.value ?? "";
  assert.equal(
    vercelCsp,
    policy.headerValue,
    "CSP em vercel.json deve manter paridade exata com buildDecentralizedCspPolicy().headerValue",
  );

  const staticManifest = JSON.parse(
    readFileSync(path.join(PROJECT_ROOT, "public", "decentralized-csp-manifest.json"), "utf8"),
  ) as {
    schema: string;
    connectSrcDirective: string;
    headers: Record<string, string>;
    metaContent: string;
  };
  assert.equal(staticManifest.schema, "arkhe.decentralized-csp.v1");
  assert.equal(staticManifest.connectSrcDirective, policy.connectSrcDirective);
  assert.equal(staticManifest.headers["Content-Security-Policy"], policy.staticHeaderValue);
  assert.equal(staticManifest.metaContent, policy.metaContent);
  assert.doesNotMatch(
    JSON.stringify(staticManifest),
    /cloudflare|vercel|workers\.dev|pages\.dev/i,
    "Manifesto estático descentralizado não pode acoplar Cloudflare/Vercel",
  );

  // UI /network não pode mais acoplar copy a vercel.json ou Cloudflare/Vercel
  const networkPageSource = readFileSync(
    path.join(PROJECT_ROOT, "src", "app", "network", "page.tsx"),
    "utf8",
  );
  assert.doesNotMatch(
    networkPageSource,
    /vercel\.json|vercel|cloudflare/i,
    "src/app/network/page.tsx não pode acoplar copy a vercel.json, Vercel ou Cloudflare",
  );
  assert.match(
    networkPageSource,
    /buildDecentralizedCspPolicy/,
    "src/app/network/page.tsx deve derivar o resumo CSP de buildDecentralizedCspPolicy",
  );
});

test("neg_webrtc_oob_sdp_rejects_unsigned_or_expired_envelope", async () => {
  const offerSigner = await createTestSigner();
  const otherSigner = await createTestSigner();
  const baseNow = Date.parse("2027-01-01T12:00:00.000Z");
  const sampleSdp = [
    "v=0",
    "o=- 4611731400430051336 2 IN IP4 127.0.0.1",
    "s=-",
    "t=0 0",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    "a=setup:actpass",
    "",
  ].join("\r\n");

  const validOffer = await createSignedSdpOffer({
    sdp: sampleSdp,
    signer: offerSigner,
    ttlMs: 60_000,
    nowMs: baseNow,
  });

  // 1. Sem assinatura Ed25519 deve falhar fechado
  await assert.rejects(
    () =>
      verifyAndAcceptSignedSdpEnvelope(
        { ...validOffer.envelope, signatureHex: "" },
        { nowMs: baseNow + 1_000 },
      ),
    /FAIL_CLOSED/,
  );

  // 2. Assinatura adulterada (1 byte invertido) deve falhar fechado
  const tamperedSig =
    (validOffer.envelope.signatureHex.startsWith("0") ? "f" : "0") +
    validOffer.envelope.signatureHex.slice(1);
  await assert.rejects(
    () =>
      verifyAndAcceptSignedSdpEnvelope(
        { ...validOffer.envelope, signatureHex: tamperedSig },
        { nowMs: baseNow + 1_000 },
      ),
    /FAIL_CLOSED/,
  );

  // 3. SDP adulterado após assinatura deve falhar fechado
  await assert.rejects(
    () =>
      verifyAndAcceptSignedSdpEnvelope(
        { ...validOffer.envelope, sdp: `${sampleSdp}a=mid:tampered\r\n` },
        { nowMs: baseNow + 1_000 },
      ),
    /FAIL_CLOSED/,
  );

  // 4. Envelope expirado (TTL vencido) deve falhar fechado
  await assert.rejects(
    () =>
      verifyAndAcceptSignedSdpEnvelope(validOffer.qrPayload, {
        nowMs: baseNow + 60_001,
      }),
    /FAIL_CLOSED.*expirado/i,
  );

  // 5. DID divergente da chave pública ou do expectedDid deve falhar fechado
  await assert.rejects(
    () =>
      verifyAndAcceptSignedSdpEnvelope(
        { ...validOffer.envelope, did: otherSigner.did },
        { nowMs: baseNow + 1_000 },
      ),
    /FAIL_CLOSED.*DID/i,
  );
  await assert.rejects(
    () =>
      verifyAndAcceptSignedSdpEnvelope(validOffer.qrPayload, {
        expectedDid: otherSigner.did,
        nowMs: baseNow + 1_000,
      }),
    /FAIL_CLOSED.*DID/i,
  );
});

test("pos_browser_limitations_include_symmetric_nat_and_oob_sdp_roundtrip", async () => {
  // 1. BROWSER_NODE_LIMITATIONS inclui explicitamente SYMMETRIC_NAT_HOLE_PUNCH_LIMIT
  const symmetricNatLimit = BROWSER_NODE_LIMITATIONS.find(
    (item) => item.code === "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT",
  );
  assert.ok(
    symmetricNatLimit,
    "BROWSER_NODE_LIMITATIONS deve declarar SYMMETRIC_NAT_HOLE_PUNCH_LIMIT",
  );
  assert.match(symmetricNatLimit.title, /DCUtR/i);
  assert.match(symmetricNatLimit.title, /NAT simétrico/i);
  assert.match(symmetricNatLimit.description, /hole punching/i);
  assert.match(symmetricNatLimit.description, /Circuit Relay v2/i);

  const disconnectedSnapshot = createDisconnectedSnapshot("Sem relays configurados.");
  assert.ok(
    disconnectedSnapshot.limitations.some(
      (item) => item.code === "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT",
    ),
    "ConnectivitySnapshot desconectado deve carregar SYMMETRIC_NAT_HOLE_PUNCH_LIMIT",
  );

  const withoutSymmetricNat = BROWSER_NODE_LIMITATIONS.filter(
    (item) => item.code !== "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT",
  );
  assert.throws(
    () =>
      assertHonestConnectivitySnapshot({
        ...disconnectedSnapshot,
        limitations: withoutSymmetricNat,
      }),
    SyntheticMetricForbiddenError,
    "Omitir SYMMETRIC_NAT_HOLE_PUNCH_LIMIT no snapshot deve lançar SyntheticMetricForbiddenError",
  );

  // 2. Round-trip completo de oferta -> verificação + resposta SDP assinada via QR payload
  const initiatorSigner = await createTestSigner();
  const responderSigner = await createTestSigner();
  const baseNow = Date.parse("2027-01-01T12:00:00.000Z");

  const offerSdp = [
    "v=0",
    "o=- 100001 2 IN IP4 127.0.0.1",
    "s=arkhe-oob-offer",
    "t=0 0",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    "a=setup:actpass",
    "",
  ].join("\r\n");

  const answerSdp = [
    "v=0",
    "o=- 100002 2 IN IP4 127.0.0.1",
    "s=arkhe-oob-answer",
    "t=0 0",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
    "a=setup:active",
    "",
  ].join("\r\n");

  const createdOffer = await createSignedSdpOffer({
    sdp: offerSdp,
    signer: initiatorSigner,
    ttlMs: 120_000,
    nowMs: baseNow,
  });
  assert.ok(createdOffer.qrPayload.startsWith(WEBRTC_OOB_SDP_QR_PREFIX));
  assert.equal(createdOffer.envelope.kind, "offer");
  assert.equal(createdOffer.envelope.did, initiatorSigner.did);

  const responderAcceptance = await verifyAndAcceptSignedSdpEnvelope(createdOffer.qrPayload, {
    expectedKind: "offer",
    expectedDid: initiatorSigner.did,
    nowMs: baseNow + 5_000,
    answerSigner: responderSigner,
    answerSdp,
    answerTtlMs: 120_000,
  });
  assert.equal(responderAcceptance.accepted, true);
  assert.equal(responderAcceptance.remoteDid, initiatorSigner.did);
  assert.ok(assertValidEd25519PeerId(responderAcceptance.remotePeerId).length === 32);
  assert.ok(responderAcceptance.answer, "aceite da oferta com answerSigner/answerSdp deve emitir resposta assinada");
  assert.equal(responderAcceptance.answer.envelope.kind, "answer");
  assert.equal(responderAcceptance.answer.envelope.sessionId, createdOffer.envelope.sessionId);
  assert.ok(responderAcceptance.answer.qrPayload.startsWith(WEBRTC_OOB_SDP_QR_PREFIX));

  const initiatorAcceptance = await verifyAndAcceptSignedSdpEnvelope(
    responderAcceptance.answer.qrPayload,
    {
      expectedKind: "answer",
      expectedDid: responderSigner.did,
      expectedSessionId: createdOffer.envelope.sessionId,
      nowMs: baseNow + 10_000,
    },
  );
  assert.equal(initiatorAcceptance.accepted, true);
  assert.equal(initiatorAcceptance.remoteDid, responderSigner.did);
  assert.equal(initiatorAcceptance.envelope.sdp, answerSdp);
  assert.equal(initiatorAcceptance.envelope.sessionId, createdOffer.envelope.sessionId);
});
