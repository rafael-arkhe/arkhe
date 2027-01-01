import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import {
  ALLOWED_P2_CONNECT_SRC_ORIGINS,
  BROWSER_NODE_LIMITATIONS,
  SyntheticMetricForbiddenError,
  assertAllowedRelayUrl,
  assertHonestConnectivitySnapshot,
  encodeEd25519PeerId,
} from "../src/lib/p2p-contract";

interface CspViolationRecord {
  effectiveDirective: string;
  violatedDirective: string;
  blockedURI: string;
  disposition: string;
}

interface InstrumentedWindow extends Window {
  __arkheP2pCspViolations?: CspViolationRecord[];
}

function isLocalUrl(rawUrl: string): boolean {
  if (rawUrl.startsWith("data:") || rawUrl.startsWith("blob:")) {
    return true;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  } catch {
    return false;
  }
}

async function installCspCollector(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const win = window as InstrumentedWindow;
    const list: CspViolationRecord[] = [];
    const seen = new WeakSet<Event>();
    win.__arkheP2pCspViolations = list;

    const onViolation = (event: Event) => {
      if (seen.has(event)) return;
      seen.add(event);
      const csp = event as SecurityPolicyViolationEvent;
      list.push({
        effectiveDirective: csp.effectiveDirective ?? "",
        violatedDirective: csp.violatedDirective ?? "",
        blockedURI: csp.blockedURI ?? "",
        disposition: csp.disposition ?? "",
      });
    };

    document.addEventListener("securitypolicyviolation", onViolation, true);
    window.addEventListener("securitypolicyviolation", onViolation, true);
  });
}

test.describe("Browser Node P6 e Painel /network (I-01, I-11, I-13, P2P-AC01..AC30)", () => {
  test("test_browser_node_did_non_extractable_and_honest_network_panel", async ({ page }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await installCspCollector(page);

    // Mantém o teste hermético bloqueando tráfego externo (simula relays P2 inacessíveis/offline)
    await page.route("**/*", async (route) => {
      const url = route.request().url();
      if (!isLocalUrl(url)) {
        await route.abort("failed");
        return;
      }
      await route.continue();
    });

    const response = await page.goto("/network", { waitUntil: "domcontentloaded" });
    expect(response, "Resposta HTTP ausente para /network").not.toBeNull();
    expect(response?.status(), "Rota /network deve responder HTTP 200").toBe(200);

    // 1. Verifica CSP connect-src explícita sem wildcards '*' e contendo todos os relays P2
    const cspHeader = response?.headers()["content-security-policy"] ?? "";
    const connectSrcDirective = cspHeader
      .split(";")
      .map((part) => part.trim())
      .find((part) => part.startsWith("connect-src "));
    expect(connectSrcDirective, "Diretiva connect-src ausente na CSP").toBeTruthy();
    expect(connectSrcDirective, "connect-src não pode conter wildcard '*'").not.toContain("*");
    expect(connectSrcDirective, "connect-src não pode permitir ws:// em plaintext").not.toContain(
      "ws://",
    );
    for (const origin of ALLOWED_P2_CONNECT_SRC_ORIGINS) {
      expect(
        connectSrcDirective,
        `connect-src deve autorizar explicitamente o relay P2 ${origin}`,
      ).toContain(origin);
    }

    // 2. Verifica título e identidade DID:key Ed25519 gerada via WebCrypto + IndexedDB
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Rede e Conectividade");
    const didLocator = page.getByTestId("browser-node-did");
    await didLocator.waitFor({ state: "visible" });
    const initialDid = (await didLocator.textContent())?.trim() ?? "";
    expect(
      initialDid,
      "DID:key Ed25519 deve iniciar com prefixo multibase did:key:z6Mk",
    ).toMatch(/^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{40,}$/);

    // 3. Verifica diretamente no IndexedDB que a chave privada tem extractable === false
    //    e que tentar exportKey('pkcs8') ou exportKey('jwk') falha nativamente no WebCrypto
    const cryptoAudit = await page.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const req = indexedDB.open("arkhe-browser-node-p6", 1);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      try {
        const record = await new Promise<{
          privateKey: CryptoKey;
          publicKey: CryptoKey;
          did: string;
        } | null>((resolve, reject) => {
          const tx = db.transaction("identity", "readonly");
          const req = tx.objectStore("identity").get("ed25519-primary");
          req.onsuccess = () => resolve(req.result ?? null);
          req.onerror = () => reject(req.error);
        });

        if (!record) {
          return { found: false };
        }

        let pkcs8Rejected = false;
        let jwkRejected = false;
        try {
          await crypto.subtle.exportKey("pkcs8", record.privateKey);
        } catch {
          pkcs8Rejected = true;
        }
        try {
          await crypto.subtle.exportKey("jwk", record.privateKey);
        } catch {
          jwkRejected = true;
        }

        return {
          found: true,
          did: record.did,
          privateExtractable: record.privateKey.extractable,
          privateAlgorithm: record.privateKey.algorithm.name,
          publicExtractable: record.publicKey.extractable,
          pkcs8Rejected,
          jwkRejected,
        };
      } finally {
        db.close();
      }
    });

    expect(cryptoAudit.found, "Chave Ed25519 deve estar persistida em IndexedDB").toBe(true);
    expect(cryptoAudit.did).toBe(initialDid);
    expect(
      cryptoAudit.privateExtractable,
      "I-01 / P2P-AC01: privateKey.extractable deve ser estritamente false",
    ).toBe(false);
    expect(cryptoAudit.privateAlgorithm).toBe("Ed25519");
    expect(
      cryptoAudit.pkcs8Rejected,
      "exportKey('pkcs8', privateKey) deve falhar para chave não-extraível",
    ).toBe(true);
    expect(
      cryptoAudit.jwkRejected,
      "exportKey('jwk', privateKey) deve falhar para chave não-extraível",
    ).toBe(true);

    // 4. Verifica ausência de vazamento de segredos em localStorage, sessionStorage e DOM (I-11)
    const storageAudit = await page.evaluate(() => {
      const localEntries = Object.entries(window.localStorage);
      const sessionEntries = Object.entries(window.sessionStorage);
      const bodyText = document.body.innerText;
      return { localEntries, sessionEntries, bodyText };
    });

    for (const [key, value] of [...storageAudit.localEntries, ...storageAudit.sessionEntries]) {
      const combined = `${key}:${value}`.toLowerCase();
      expect(combined, "Segredos ou DID privado nunca podem ir para Web Storage").not.toMatch(
        /ed25519|private|pkcs8|did:key|secret|arkhe-browser-node/,
      );
    }
    expect(storageAudit.bodyText).not.toContain("BEGIN PRIVATE KEY");
    expect(storageAudit.bodyText).not.toContain('"d":');

    // 5. Verifica persistência real após reload (mesmo DID:key)
    await page.reload({ waitUntil: "domcontentloaded" });
    await didLocator.waitFor({ state: "visible" });
    const reloadedDid = (await didLocator.textContent())?.trim() ?? "";
    expect(reloadedDid, "DID:key deve persistir de forma estável em IndexedDB após reload").toBe(
      initialDid,
    );

    // 6. Executa autoteste de assinatura Ed25519 com a chave não-extraível
    await page.getByRole("button", { name: "Testar assinatura não-extraível" }).click();
    await expect(page.getByTestId("signature-selftest-result")).toContainText(
      "Assinatura verificada com sucesso",
    );

    // 7. Verifica estado honesto desconectado (0 peers, transporte desconectado, limitações fixas)
    await expect(page.getByTestId("verified-peers-count")).toHaveText("0");
    await expect(page.getByTestId("active-transport")).toHaveText("Desconectado");
    await expect(page.getByTestId("relay-peer-id")).toHaveText("nenhum");

    const limitationsSection = page.getByTestId("browser-node-limitations");
    await expect(limitationsSection).toBeVisible();
    await expect(limitationsSection).toContainText("Sem daemon Tor local");
    await expect(limitationsSection).toContainText("Sem túnel WireGuard local");
    await expect(limitationsSection).toContainText("Sem listening TCP direto");
    await expect(limitationsSection).toContainText("Hole punching (DCUtR) falha sob NAT simétrico");

    // 8. Tenta conectar aos relays P2 com rede hermética -> zero violação de CSP e fallback honesto (0 peers)
    const connectBtn = page.getByTestId("connect-p2-relays-btn");
    await connectBtn.click();
    await expect(connectBtn).toBeEnabled({ timeout: 10_000 });
    await expect(page.getByTestId("connection-state-badge")).toHaveText(
      "DESCONECTADO · FAIL-CLOSED",
    );
    await expect(page.getByTestId("verified-peers-count")).toHaveText("0");
    await expect(page.getByTestId("connectivity-fallback-reason")).toContainText(
      "0 peers verificados",
    );

    // 9. Fluxo WebRTC Direct Out-of-Band (SDP/QR): geração real, rejeição fail-closed e verificação positiva
    const generateOobBtn = page.getByTestId("generate-oob-sdp-offer-btn");
    await generateOobBtn.click();
    const offerPayloadLocator = page.getByTestId("oob-sdp-offer-payload");
    await offerPayloadLocator.waitFor({ state: "visible" });
    const generatedQrPayload = (await offerPayloadLocator.textContent())?.trim() ?? "";
    expect(
      generatedQrPayload,
      "Oferta SDP OOB deve iniciar com o prefixo canônico arkhe-sdp1:",
    ).toMatch(/^arkhe-sdp1:[A-Za-z0-9_-]+$/);
    await expect(page.getByTestId("oob-sdp-offer-did")).toHaveText(initialDid);
    const generatedSessionId =
      (await page.getByTestId("oob-sdp-offer-session-id").textContent())?.trim() ?? "";
    expect(generatedSessionId.length).toBeGreaterThanOrEqual(8);
    await expect(page.getByTestId("oob-sdp-offer-expires-at")).not.toBeEmpty();

    // 9a. Negativo (fail-closed): envelope com assinatura Ed25519 adulterada deve ser rejeitado mantendo 0 peers
    const tamperedPayload = await page.evaluate((payload: string) => {
      const prefix = "arkhe-sdp1:";
      const b64url = payload.slice(prefix.length);
      const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
      const envelope = JSON.parse(atob(padded)) as { signatureHex: string };
      const flippedFirstNibble = envelope.signatureHex.startsWith("0") ? "1" : "0";
      envelope.signatureHex = `${flippedFirstNibble}${envelope.signatureHex.slice(1)}`;
      const reEncoded = btoa(JSON.stringify(envelope))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
      return `${prefix}${reEncoded}`;
    }, generatedQrPayload);

    const remoteInput = page.getByTestId("oob-sdp-remote-input");
    const verifyOobBtn = page.getByTestId("verify-oob-sdp-btn");
    await remoteInput.fill(tamperedPayload);
    await verifyOobBtn.click();

    const oobErrorLocator = page.getByTestId("oob-sdp-error");
    await expect(oobErrorLocator).toBeVisible();
    await expect(oobErrorLocator).toHaveAttribute("role", "alert");
    await expect(oobErrorLocator).toContainText("FAIL_CLOSED");
    await expect(page.getByTestId("oob-sdp-verified-result")).toHaveCount(0);
    await expect(page.getByTestId("verified-peers-count")).toHaveText("0");

    // 9b. Positivo: payload arkhe-sdp1:... válido gerado localmente passa na verificação sem inflar verifiedPeers (I-11)
    await remoteInput.fill(generatedQrPayload);
    await verifyOobBtn.click();

    const oobVerifiedLocator = page.getByTestId("oob-sdp-verified-result");
    await expect(oobVerifiedLocator).toBeVisible();
    await expect(oobVerifiedLocator).toContainText(initialDid);
    await expect(oobVerifiedLocator).toContainText(generatedSessionId);
    await expect(oobErrorLocator).toHaveCount(0);
    await expect(page.getByTestId("verified-peers-count")).toHaveText("0");

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheP2pCspViolations ?? [],
    );
    expect(
      cspViolations,
      "CSP não pode bloquear os relays P2 configurados em vercel.json",
    ).toEqual([]);
    expect(pageErrors, "Nenhum erro não tratado de página é permitido em /network").toEqual([]);

    // 10. Auditoria de acessibilidade WCAG 2.2 AA
    const axeResults = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag22aa"])
      .analyze();
    expect(
      axeResults.violations,
      "Painel /network não deve apresentar violações WCAG 2.2 AA",
    ).toEqual([]);
  });

  test("test_synthetic_metric_forbidden_error_and_fail_closed_relay_allowlist", () => {
    // Negativo: peers > 0 enquanto desconectado deve lançar SyntheticMetricForbiddenError
    expect(() =>
      assertHonestConnectivitySnapshot({
        mode: "browser-node",
        connectionState: "disconnected",
        activeTransport: "disconnected",
        relayPeerId: null,
        relayEndpoint: null,
        verifiedPeers: 4,
        verifiedPeerIds: ["peer-1", "peer-2", "peer-3", "peer-4"],
        fallbackReason: "offline",
        limitations: BROWSER_NODE_LIMITATIONS,
        observedAt: new Date().toISOString(),
        origin: "offline-fail-closed",
      }),
    ).toThrow(SyntheticMetricForbiddenError);

    // Negativo: contagem divergente da lista real de peers deve lançar SyntheticMetricForbiddenError
    expect(() =>
      assertHonestConnectivitySnapshot({
        mode: "browser-node",
        connectionState: "connected",
        activeTransport: "circuit-relay-v2",
        relayPeerId: encodeEd25519PeerId(new Uint8Array(32).fill(7)),
        relayEndpoint: "wss://relay-1.arkhe.computer/p2p/browser-handshake",
        verifiedPeers: 3,
        verifiedPeerIds: ["peer-1"],
        fallbackReason: null,
        limitations: BROWSER_NODE_LIMITATIONS,
        observedAt: new Date().toISOString(),
        origin: "live-relay",
      }),
    ).toThrow(SyntheticMetricForbiddenError);

    // Negativo: URLs plaintext, wildcards ou fora da allowlist P2 devem falhar fechado
    expect(() => assertAllowedRelayUrl("ws://relay-1.arkhe.computer/p2p/v2")).toThrow();
    expect(() => assertAllowedRelayUrl("wss://*.arkhe.computer/p2p/v2")).toThrow();
    expect(() => assertAllowedRelayUrl("wss://evil.example.com/p2p/v2")).toThrow();
    expect(assertAllowedRelayUrl("wss://relay-1.arkhe.computer/p2p/v2").origin).toBe(
      "wss://relay-1.arkhe.computer",
    );
  });
});
