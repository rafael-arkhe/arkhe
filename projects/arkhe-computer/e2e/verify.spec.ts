import { expect, type Page, test } from "@playwright/test";

const BLAKE3_ABC_VECTOR =
  "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";
const BLAKE3_MISMATCH_VECTOR =
  "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
const BLAKE3_PLACEHOLDER_VECTOR = "0".repeat(64);

function isAllowedHermeticUrl(rawUrl: string): boolean {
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

interface CspViolationRecord {
  effectiveDirective: string;
  violatedDirective: string;
  blockedURI: string;
  disposition: string;
  sourceFile: string;
  lineNumber: number;
}

interface InstrumentedWindow extends Window {
  __arkheVerifyCspViolations?: CspViolationRecord[];
}

async function installCspViolationCollector(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const win = window as InstrumentedWindow;
    const violations: CspViolationRecord[] = [];
    const seen = new WeakSet<Event>();
    win.__arkheVerifyCspViolations = violations;

    const recordViolation = (event: Event) => {
      if (seen.has(event)) return;
      seen.add(event);
      const cspEvent = event as SecurityPolicyViolationEvent;
      violations.push({
        effectiveDirective: cspEvent.effectiveDirective ?? "",
        violatedDirective: cspEvent.violatedDirective ?? "",
        blockedURI: cspEvent.blockedURI ?? "",
        disposition: cspEvent.disposition ?? "",
        sourceFile: cspEvent.sourceFile ?? "",
        lineNumber: cspEvent.lineNumber ?? 0,
      });
    };

    document.addEventListener("securitypolicyviolation", recordViolation, true);
    window.addEventListener("securitypolicyviolation", recordViolation, true);
  });
}

test.describe("Arkhe Verify (/verify) — BLAKE3 local, camadas independentes, persistência pós-reload e guarda de schema", () => {
  test("upload real -> BLAKE3 MATCH e MISMATCH -> reload mantém recibo íntegro -> schema malformado falha fechado sem violar CSP", async ({
    page,
    browserName,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const externalRequests: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await page.emulateMedia({ colorScheme: "dark" });
    await installCspViolationCollector(page);
    await page.route("**/*", async (route) => {
      const url = route.request().url();
      if (!isAllowedHermeticUrl(url)) {
        externalRequests.push(url);
        await route.abort("blockedbyclient");
        return;
      }
      await route.continue();
    });

    const response = await page.goto("/verify", { waitUntil: "domcontentloaded" });
    expect(response, "Resposta HTTP ausente para /verify").not.toBeNull();
    expect(response?.status(), "Rota /verify deve retornar HTTP 200").toBe(200);

    const cspHeader = response?.headers()["content-security-policy"] ?? "";
    expect(cspHeader).toContain("trusted-types 'none'");
    expect(cspHeader).toContain("script-src 'self'");

    await expect(
      page.getByRole("heading", {
        level: 2,
        name: "Arkhe Verify: Hashing Local BLAKE3 e Recibos Persistentes",
      }),
    ).toBeVisible();

    // 1. Upload de fixture real ("abc") + digest BLAKE3 esperado em maiúsculas -> MATCH
    const fileInput = page.getByLabel("Arquivo local para hashing BLAKE3:");
    await fileInput.setInputFiles({
      name: "arkhe-fixture.txt",
      mimeType: "text/plain",
      buffer: Buffer.from("abc", "utf8"),
    });

    await page
      .getByLabel("Digest BLAKE3 esperado (opcional, 64 hex):")
      .fill(BLAKE3_ABC_VECTOR.toUpperCase());
    await page.getByRole("button", { name: "Calcular BLAKE3 e gerar recibo" }).click();

    const receiptCard = page.getByTestId("arkhe-verify-receipt");
    await expect(receiptCard).toBeVisible();
    await expect(page.getByTestId("verify-computed-blake3")).toHaveText(BLAKE3_ABC_VECTOR);
    await expect(page.getByTestId("verify-comparison-verdict")).toHaveText("MATCH");
    await expect(page.getByTestId("verify-epistemic-tau")).toContainText("CONFIRMADO");
    await expect(page.getByTestId("verify-epistemic-scope")).toContainText("LOCAL_BLAKE3_ONLY");

    // Verifica separação explícita das 5 camadas criptográficas (I-05, I-06)
    await expect(page.getByTestId("verify-layer-blake3_local")).toContainText("AVAILABLE");
    await expect(page.getByTestId("verify-layer-blake3_local")).toContainText("COMPUTED");
    await expect(page.getByTestId("verify-layer-digest_comparison")).toContainText("MATCH");
    await expect(page.getByTestId("verify-layer-solana_devnet_signature")).toContainText("AVAILABLE");
    await expect(page.getByTestId("verify-layer-c2pa_manifest")).toContainText("UNAVAILABLE");
    await expect(page.getByTestId("verify-layer-mmr_inclusion_proof")).toContainText("UNAVAILABLE");

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-verify-match.png", fullPage: true });
    }

    // 1b. Digest placeholder trivial ("0".repeat(64)) deve ser rejeitado em modo fail-closed
    await page
      .getByLabel("Digest BLAKE3 esperado (opcional, 64 hex):")
      .fill(BLAKE3_PLACEHOLDER_VECTOR);
    await page.getByRole("button", { name: "Calcular BLAKE3 e gerar recibo" }).click();
    await expect(
      page.locator('section[aria-labelledby="arkhe-verify-workbench-heading"] [role="alert"]'),
    ).toContainText(/placeholder/i);
    await expect(page.getByTestId("verify-comparison-verdict")).toHaveText("MATCH");

    // 2. Comparação determinística MISMATCH com digest real divergente
    await page
      .getByLabel("Digest BLAKE3 esperado (opcional, 64 hex):")
      .fill(BLAKE3_MISMATCH_VECTOR);
    await page.getByRole("button", { name: "Calcular BLAKE3 e gerar recibo" }).click();

    await expect(page.getByTestId("verify-comparison-verdict")).toHaveText("MISMATCH");
    await expect(page.getByTestId("verify-epistemic-tau")).toContainText("HIPÓTESE");
    await expect(page.getByTestId("verify-epistemic-scope")).toContainText("UNVERIFIED_HOLD");
    await expect(page.getByTestId("verify-layer-digest_comparison")).toContainText("MISMATCH");

    const mismatchHeadingText = await receiptCard.getByRole("heading", { level: 3 }).textContent();
    expect(mismatchHeadingText).toMatch(/ARK-VRF-/);

    // 3. Exportação JSON não viola CSP
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Exportar recibo JSON" }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/^arkhe-verify-ARK-VRF-.*\.json$/);

    // 4. Reload da página -> recibo continua visível e íntegro (I-03)
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(receiptCard).toBeVisible();
    await expect(receiptCard.getByRole("heading", { level: 3 })).toHaveText(
      mismatchHeadingText ?? "",
    );
    await expect(page.getByTestId("verify-computed-blake3")).toHaveText(BLAKE3_ABC_VECTOR);
    await expect(page.getByTestId("verify-comparison-verdict")).toHaveText("MISMATCH");
    await expect(page.getByTestId("verify-epistemic-tau")).toContainText("HIPÓTESE");
    await expect(page.getByTestId("verify-epistemic-scope")).toContainText("UNVERIFIED_HOLD");
    await expect(
      page.getByRole("heading", { level: 3, name: "Histórico Local de Recibos (2)" }),
    ).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-verify-reload.png", fullPage: true });
    }

    // 5. Limpeza explícita do histórico local
    await page.getByRole("button", { name: "Limpar histórico local (2)" }).click();
    await expect(receiptCard).toBeHidden();

    // 6. Validação de schema em runtime em /api/verify rejeita JSON malformado (DEGRADED)
    await page.route("**/api/verify", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json; charset=utf-8",
        body: JSON.stringify({ schema: "broken.v0", verified: "yes" }),
      });
    });

    const devnetSection = page.locator('section[aria-labelledby="devnet-verify-heading"]');
    await devnetSection
      .getByLabel("Assinatura da transação (Base58):")
      .fill("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
    await devnetSection
      .getByRole("button", { name: "Verificar recibo (POST /api/verify)" })
      .click();

    await expect(devnetSection.getByRole("alert")).toContainText("DEGRADED");
    await expect(devnetSection.locator("pre.code-panel")).toContainText('"verified": false');
    await expect(devnetSection.locator("pre.code-panel")).toContainText('"schemaCode": "SCHEMA_MISMATCH"');

    // 7. Garante 0 violações CSP, 0 erros de página/console e 0 requisições externas
    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheVerifyCspViolations ?? [],
    );
    expect(externalRequests).toEqual([]);
    expect(cspViolations).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
