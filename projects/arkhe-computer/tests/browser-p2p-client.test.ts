import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import http from "node:http";
import type { Duplex } from "node:stream";
import test from "node:test";

import {
  BrowserP2PClient,
  type BrowserNodeHandshakeSigner,
} from "../src/lib/browser-p2p-client.ts";
import {
  ALLOWED_P2_RELAYS,
  P2P_BROWSER_HANDSHAKE_PATH,
  assertValidEd25519PeerId,
  buildChallengeTranscript,
  buildHandshakeTranscript,
  buildReceiptTranscript,
  encodeEd25519DidKey,
  encodeEd25519PeerId,
  parseConfiguredP2Relays,
  type P2RelayEndpoint,
} from "../src/lib/p2p-contract.ts";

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
