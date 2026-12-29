import assert from "node:assert/strict";
import test from "node:test";

import { BrowserP2PClient } from "../src/lib/browser-p2p-client.ts";
import {
  ALLOWED_P2_RELAYS,
  buildRelayReceiptTranscript,
  type P2RelayEndpoint,
} from "../src/lib/p2p-contract.ts";

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

type FakeWsHandler = (event: { data?: string }) => void;

function createMockWebSocketClass(
  onHello: (hello: Record<string, unknown>, emitMessage: (payload: unknown) => void) => void,
): typeof WebSocket {
  return class FakeWebSocket {
    private readonly listeners = new Map<string, Set<FakeWsHandler>>();
    readonly url: string;

    constructor(url: string) {
      this.url = url;
      queueMicrotask(() => {
        this.dispatch("open", {});
      });
    }

    addEventListener(type: string, listener: FakeWsHandler): void {
      const bucket = this.listeners.get(type) ?? new Set<FakeWsHandler>();
      bucket.add(listener);
      this.listeners.set(type, bucket);
    }

    send(raw: string): void {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      onHello(parsed, (payload) => {
        queueMicrotask(() => {
          this.dispatch("message", { data: JSON.stringify(payload) });
        });
      });
    }

    close(): void {
      this.dispatch("close", {});
    }

    private dispatch(type: string, event: { data?: string }): void {
      for (const listener of this.listeners.get(type) ?? []) {
        listener(event);
      }
    }
  } as unknown as typeof WebSocket;
}

test("neg_fail_closed_when_no_signed_relay_configured", async () => {
  // 1. Nenhum PeerID placeholder pode estar na allowlist padrão de relays P2.
  assert.equal(ALLOWED_P2_RELAYS.length, 0);
  assert.equal(
    JSON.stringify(ALLOWED_P2_RELAYS).includes("000000000000000001"),
    false,
    "PeerID placeholder primário não pode permanecer em ALLOWED_P2_RELAYS",
  );
  assert.equal(
    JSON.stringify(ALLOWED_P2_RELAYS).includes("000000000000000002"),
    false,
    "PeerID placeholder secundário não pode permanecer em ALLOWED_P2_RELAYS",
  );

  // 2. Cliente padrão sem relay configurado opera em modo offline fail-closed (0 peers).
  const defaultClient = new BrowserP2PClient();
  const initial = defaultClient.getSnapshot();
  assert.equal(initial.connectionState, "disconnected");
  assert.equal(initial.activeTransport, "disconnected");
  assert.equal(initial.verifiedPeers, 0);
  assert.deepEqual(initial.verifiedPeerIds, []);
  assert.equal(initial.relayPeerId, null);
  assert.equal(initial.origin, "offline-fail-closed");
  assert.match(initial.fallbackReason ?? "", /sem relay/i);

  const afterConnect = await defaultClient.connect(null);
  assert.equal(afterConnect.connectionState, "disconnected");
  assert.equal(afterConnect.activeTransport, "disconnected");
  assert.equal(afterConnect.verifiedPeers, 0);
  assert.deepEqual(afterConnect.verifiedPeerIds, []);
  assert.equal(afterConnect.relayPeerId, null);
  assert.equal(afterConnect.origin, "offline-fail-closed");
  assert.match(afterConnect.fallbackReason ?? "", /sem relay/i);

  // 3. Rejeita explicitamente qualquer relay com PeerID placeholder no construtor.
  const keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const relayPublicKeyHex = bytesToHex(rawPub);

  assert.throws(
    () =>
      new BrowserP2PClient({
        relays: [
          {
            id: "relay-placeholder",
            label: "Placeholder inválido",
            region: "eu-central",
            wssUrl: "wss://relay-1.arkhe.computer/p2p/v2",
            httpsUrl: "https://relay-1.arkhe.computer/p2p/v2",
            relayPeerId: "12D3KooWArkheRelayDomainBP2Primary000000000000000001",
            relayPublicKeyHex,
            transports: ["circuit-relay-v2"],
          },
        ],
      }),
    /FAIL_CLOSED/,
  );

  const signedRelay: P2RelayEndpoint = {
    id: "relay-signed-test",
    label: "Arkhe Relay P2 Assinado (Teste)",
    region: "eu-central",
    wssUrl: "wss://relay-1.arkhe.computer/p2p/v2",
    httpsUrl: "https://relay-1.arkhe.computer/p2p/v2",
    relayPeerId: "12D3KooWTestSignedRelayPeerId9x8y7z6w5v4u3t2s1r",
    relayPublicKeyHex,
    transports: ["circuit-relay-v2"],
  };

  const originalWebSocket = globalThis.WebSocket;
  try {
    // 4. Negativo: ack sem assinatura Ed25519 tentando injetar verifiedPeerIds deve falhar fechado.
    globalThis.WebSocket = createMockWebSocketClass((_hello, emitMessage) => {
      emitMessage({
        type: "arkhe.relay.ack",
        relayPeerId: signedRelay.relayPeerId,
        activeTransport: "circuit-relay-v2",
        verifiedPeerIds: ["peer-spoofed-1", "peer-spoofed-2"],
      });
    });

    const unsignedClient = new BrowserP2PClient({
      relays: [signedRelay],
      connectTimeoutMs: 500,
    });
    const unsignedResult = await unsignedClient.connect(null);
    assert.equal(unsignedResult.connectionState, "disconnected");
    assert.equal(unsignedResult.verifiedPeers, 0);
    assert.deepEqual(unsignedResult.verifiedPeerIds, []);
    assert.equal(unsignedResult.origin, "offline-fail-closed");

    // 5. Negativo: recibo com assinatura Ed25519 inválida/adulterada deve falhar fechado.
    globalThis.WebSocket = createMockWebSocketClass((hello, emitMessage) => {
      emitMessage({
        type: "arkhe.relay.ack",
        relayPeerId: signedRelay.relayPeerId,
        activeTransport: "circuit-relay-v2",
        verifiedPeerIds: ["peer-tampered-1"],
        issuedAt: new Date().toISOString(),
        nonce: String(hello.nonce ?? ""),
        signatureAlgorithm: "Ed25519",
        signatureHex: "aa".repeat(64),
      });
    });

    const tamperedClient = new BrowserP2PClient({
      relays: [signedRelay],
      connectTimeoutMs: 500,
    });
    const tamperedResult = await tamperedClient.connect(null);
    assert.equal(tamperedResult.connectionState, "disconnected");
    assert.equal(tamperedResult.verifiedPeers, 0);
    assert.deepEqual(tamperedResult.verifiedPeerIds, []);
    assert.equal(tamperedResult.origin, "offline-fail-closed");

    // 6. Positivo: recibo com assinatura Ed25519 válida sobre o transcrito é aceito.
    globalThis.WebSocket = createMockWebSocketClass((hello, emitMessage) => {
      void (async () => {
        const unsignedReceipt = {
          type: "arkhe.relay.ack" as const,
          relayPeerId: signedRelay.relayPeerId,
          activeTransport: "circuit-relay-v2" as const,
          verifiedPeerIds: ["peer-verified-1", "peer-verified-2"],
          issuedAt: new Date().toISOString(),
          nonce: String(hello.nonce ?? ""),
          signatureAlgorithm: "Ed25519" as const,
        };
        const transcript = buildRelayReceiptTranscript(unsignedReceipt);
        const signatureBuf = await crypto.subtle.sign(
          "Ed25519",
          keyPair.privateKey,
          new Uint8Array(transcript),
        );
        emitMessage({
          ...unsignedReceipt,
          signatureHex: bytesToHex(new Uint8Array(signatureBuf)),
        });
      })();
    });

    const validClient = new BrowserP2PClient({
      relays: [signedRelay],
      connectTimeoutMs: 500,
    });
    const validResult = await validClient.connect(null);
    assert.equal(validResult.connectionState, "connected");
    assert.equal(validResult.activeTransport, "circuit-relay-v2");
    assert.equal(validResult.verifiedPeers, 2);
    assert.deepEqual(validResult.verifiedPeerIds, ["peer-verified-1", "peer-verified-2"]);
    assert.equal(validResult.origin, "live-relay");
    validClient.disconnect("fim do teste");
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});
