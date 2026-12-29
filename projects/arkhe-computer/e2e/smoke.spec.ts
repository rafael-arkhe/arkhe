import { expect, type Page, test } from "@playwright/test";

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

async function enforceHermeticNetwork(page: Page): Promise<string[]> {
  const externalRequests: string[] = [];
  await page.route("**/*", async (route) => {
    const url = route.request().url();
    if (!isAllowedHermeticUrl(url)) {
      externalRequests.push(url);
      await route.abort("blockedbyclient");
      return;
    }
    await route.continue();
  });
  return externalRequests;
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
  __arkheComputerCspViolations?: CspViolationRecord[];
}

async function installCspViolationCollector(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const win = window as InstrumentedWindow;
    const violations: CspViolationRecord[] = [];
    const seen = new WeakSet<Event>();
    win.__arkheComputerCspViolations = violations;

    const recordViolation = (event: Event) => {
      if (seen.has(event)) {
        return;
      }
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

test.describe("Portal arkhe.computer — fumaça SPA, Explorador de API e integridade CSP", () => {
  test("renderiza /, interage com Explorador de API, navega para /usf e preserva integridade de CSP sem erros de console", async ({
    page,
    browserName,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await installCspViolationCollector(page);
    const externalRequests = await enforceHermeticNetwork(page);

    // 1. Carrega rota raiz / com cabeçalho CSP estrito
    const homeResponse = await page.goto("/", { waitUntil: "domcontentloaded" });
    expect(homeResponse, "Resposta HTTP ausente para /").not.toBeNull();
    expect(homeResponse?.status(), "Rota / retornou status HTTP de erro").toBe(200);

    const cspHeader = homeResponse?.headers()["content-security-policy"] ?? "";
    expect(cspHeader, "Header Content-Security-Policy deve conter default-src 'self'").toContain(
      "default-src 'self'",
    );
    expect(cspHeader, "Header Content-Security-Policy deve conter script-src 'self'").toContain(
      "script-src 'self'",
    );
    expect(cspHeader, "Header Content-Security-Policy deve conter object-src 'none'").toContain(
      "object-src 'none'",
    );
    expect(cspHeader, "Header Content-Security-Policy deve conter frame-ancestors 'none'").toContain(
      "frame-ancestors 'none'",
    );

    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Infraestrutura Constitucional de IA, Provas Formais e Blockchain",
      }),
    ).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Explorador Interativo de APIs" })).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-home.png", fullPage: true });
    }

    // 2. Interage com o Explorador Interativo de APIs (seleção e execução determinística)
    const explorerSection = page.locator('section[aria-labelledby="explorer-heading"]');
    const explorerGroup = explorerSection.getByRole("group", { name: "Selecionar endpoint da API" });
    await explorerGroup.getByRole("button", { name: /\/api\/spec/ }).click();
    await expect(explorerSection.getByRole("status")).toContainText("Contrato selecionado: /api/spec");
    await expect(explorerSection.locator("pre.code-panel")).toContainText('"schema": "arkhe.spec.v2"');

    await explorerGroup.getByRole("button", { name: /\/api\/chain-inspect/ }).click();
    await expect(page.getByLabel("Tipo de artefato (kind):")).toBeVisible();
    await page.getByRole("button", { name: "Executar requisição" }).click();
    await expect(explorerSection.locator("pre.code-panel")).toContainText('"schema": "arkhe.chain-inspect.v2"');

    // 3. Navegação SPA para /chain e verificação do Chain Workbench interativo
    await page.getByRole("navigation", { name: "Navegação principal" }).getByRole("link", { name: "Chain" }).click();
    await expect(page).toHaveURL(/\/chain$/);
    await expect(
      page.getByRole("heading", {
        level: 2,
        name: "Chain Workbench (Inspeção Estrita de Artefatos)",
      }),
    ).toBeVisible();
    await expect(
      page.locator('section[aria-labelledby="chain-workbench-heading"]'),
    ).toContainText("POST /api/chain-inspect");

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-chain.png", fullPage: true });
    }

    // 4. Navegação SPA para /usf
    await page.getByRole("navigation", { name: "Navegação principal" }).getByRole("link", { name: "USF P7" }).click();
    await expect(page).toHaveURL(/\/usf$/);
    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Universal Systems Foundry: Painel Verificável USF P7",
      }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", {
        level: 2,
        name: /FREEZE_GATE: NOT_AUTHORIZED · Sem autoridade de segurança/,
      }),
    ).toBeVisible();

    // Filtra portão AC-06 e laboratório LAB-06
    await page.getByLabel("Portão AC:").selectOption("AC-06");
    await page.getByLabel("Filtrar laboratório (ID ou domínio):").fill("LAB-06");
    await expect(
      page.getByRole("status").filter({
        hasText: "Exibindo 1 de 16 portões normativos e 1 de 25 laboratórios.",
      }),
    ).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-usf.png", fullPage: true });
    }

    // 4. Navegação direta para /usf via fallback SPA
    const directUsfResponse = await page.goto("/usf", { waitUntil: "domcontentloaded" });
    expect(directUsfResponse?.status(), "Fallback SPA de /usf deve retornar HTTP 200").toBe(200);
    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Universal Systems Foundry: Painel Verificável USF P7",
      }),
    ).toBeVisible();

    // 5. Garante 0 violações de CSP, 0 erros de console/página e 0 requisições externas
    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheComputerCspViolations ?? [],
    );

    expect(externalRequests, "Nenhuma requisição externa deve ser disparada no teste hermético").toEqual([]);
    expect(cspViolations, "Nenhuma violação de CSP deve ocorrer durante / e /usf").toEqual([]);
    expect(pageErrors, "Nenhum erro não tratado de página deve ocorrer").toEqual([]);
    expect(consoleErrors, "Nenhum erro de console deve ocorrer").toEqual([]);
  });

  test("valida Chain Workbench em /chain com fluxo positivo (VALID + digest RFC 8785) e fluxo negativo ({} -> INVALID + campos ausentes)", async ({
    page,
    browserName,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await installCspViolationCollector(page);
    const externalRequests = await enforceHermeticNetwork(page);

    const chainResponse = await page.goto("/chain", { waitUntil: "domcontentloaded" });
    expect(chainResponse?.status(), "Rota /chain deve retornar HTTP 200").toBe(200);

    const workbenchSection = page.locator('section[aria-labelledby="chain-workbench-heading"]');
    await expect(
      workbenchSection.getByRole("heading", {
        level: 2,
        name: "Chain Workbench (Inspeção Estrita de Artefatos)",
      }),
    ).toBeVisible();

    // Verifica que apenas os 6 kinds suportados pelo backend estão expostos
    const kindSelect = workbenchSection.getByLabel("Tipo de artefato (kind):");
    const optionValues = await kindSelect
      .locator("option")
      .evaluateAll((opts) => opts.map((opt) => (opt as HTMLOptionElement).value));
    expect(optionValues).toEqual(["genesis", "anchor", "bundle", "status", "packet", "lease"]);

    // Fluxo positivo: artefato genesis válido -> VALID + digest + OperationID
    await workbenchSection
      .getByRole("button", { name: "Inspecionar artefato (POST /api/chain-inspect)" })
      .click();

    await expect(workbenchSection.getByTestId("workbench-verdict")).toHaveText("VALID");
    await expect(workbenchSection.getByTestId("workbench-operation-id")).toContainText(
      /^chain-inspect-/,
    );
    await expect(workbenchSection.getByTestId("workbench-missing-keys")).toHaveText("nenhum");
    await expect(workbenchSection.getByTestId("workbench-present-keys")).toContainText("chainId");
    await expect(workbenchSection.getByTestId("workbench-digest")).not.toContainText("indisponível");

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-chain-valid.png", fullPage: true });
    }

    // Fluxo negativo: payload vazio {} -> INVALID + missingRequiredKeys explícitos
    await workbenchSection.getByRole("button", { name: "Carregar payload inválido ({})" }).click();
    await workbenchSection
      .getByRole("button", { name: "Inspecionar artefato (POST /api/chain-inspect)" })
      .click();

    await expect(workbenchSection.getByTestId("workbench-verdict")).toHaveText("INVALID");
    await expect(workbenchSection.getByTestId("workbench-missing-keys")).toContainText("chainId");
    await expect(workbenchSection.getByTestId("workbench-missing-keys")).toContainText(
      "genesisTime",
    );
    await expect(workbenchSection.getByTestId("workbench-missing-keys")).toContainText(
      "initialHeight",
    );
    await expect(workbenchSection.getByTestId("workbench-missing-keys")).toContainText(
      "validators",
    );
    await expect(workbenchSection.getByRole("alert")).toContainText("Campos obrigatórios ausentes");

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-chain-invalid.png", fullPage: true });
    }

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheComputerCspViolations ?? [],
    );

    expect(externalRequests, "Nenhuma requisição externa deve ser disparada em /chain").toEqual([]);
    expect(cspViolations, "Nenhuma violação de CSP deve ocorrer em /chain").toEqual([]);
    expect(pageErrors, "Nenhum erro não tratado de página deve ocorrer em /chain").toEqual([]);
  });

  test("renderiza /creator sem 404 exibindo estado explícito PROPOSED e sem erros de console ou CSP", async ({
    page,
    browserName,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await installCspViolationCollector(page);
    const externalRequests = await enforceHermeticNetwork(page);

    const creatorResponse = await page.goto("/creator", { waitUntil: "domcontentloaded" });
    expect(creatorResponse, "Resposta HTTP ausente para /creator").not.toBeNull();
    expect(creatorResponse?.status(), "Rota /creator deve retornar HTTP 200 sem 404").toBe(200);

    await expect(page.getByRole("heading", { level: 1, name: "Arkhe Creator" })).toBeVisible();
    await expect(page.getByRole("status").filter({ hasText: "PROPOSED" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 1, name: "Página não encontrada" })).toHaveCount(0);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-creator.png", fullPage: true });
    }

    // Verifica que a ação de navegação real para /status funciona sem controles mortos
    await page.getByRole("button", { name: "Ver Status e Capacidades" }).click();
    await expect(page).toHaveURL(/\/status$/);
    await expect(
      page.getByRole("heading", { level: 1, name: "Saúde da Plataforma e Gates Atuais" }),
    ).toBeVisible();

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheComputerCspViolations ?? [],
    );
    expect(externalRequests, "Nenhuma requisição externa deve ser disparada em /creator").toEqual([]);
    expect(cspViolations, "Nenhuma violação de CSP deve ocorrer em /creator").toEqual([]);
    expect(pageErrors, "Nenhum erro não tratado de página deve ocorrer em /creator").toEqual([]);
    expect(consoleErrors, "Nenhum erro de console deve ocorrer em /creator").toEqual([]);
  });
});
