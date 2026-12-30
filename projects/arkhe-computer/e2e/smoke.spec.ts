import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import { ROUTE_SEO_ENTRIES } from "../src/route-seo";

async function runWcag22AaAudit(page: Page, routeLabel: string): Promise<void> {
  const axeResults = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag22aa"])
    .analyze();
  expect(
    axeResults.violations,
    `Violações WCAG 2.2 AA detectadas por axe-core na rota ${routeLabel}`,
  ).toEqual([]);
}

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
    await runWcag22AaAudit(page, "/");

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
    await runWcag22AaAudit(page, "/usf");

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

    // 5. Rota 404 aplica noindex, nofollow e omite canonical; retorno para / restaura index, follow e canonical
    await page.goto("/rota-inexistente-404", { waitUntil: "domcontentloaded" });
    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Página não encontrada",
      }),
    ).toBeVisible();
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute("content", "noindex, nofollow");
    await expect(page.locator('link[rel="canonical"]')).toHaveCount(0);

    await page.getByRole("button", { name: "Voltar para o início" }).click();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute("content", "index, follow");
    await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
      "href",
      "https://arkhe.computer/",
    );

    // 6. Garante 0 violações de CSP, 0 erros de console/página e 0 requisições externas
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
    await runWcag22AaAudit(page, "/chain (veredito INVALID com erros estruturados)");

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

  test("preserva contraste WCAG 2.2 AA computado em prefers-color-scheme light e dark", async ({
    browser,
  }) => {
    for (const scheme of ["light", "dark"] as const) {
      const context = await browser.newContext({ colorScheme: scheme });
      const page = await context.newPage();
      await enforceHermeticNetwork(page);

      const response = await page.goto("/", { waitUntil: "domcontentloaded" });
      expect(response?.status()).toBe(200);
      await expect(page.locator("h1")).toBeVisible();

      if (process.env.ARKHE_E2E_SCREENSHOTS) {
        await page.screenshot({
          path: `/tmp/e2e-arkhe-computer-home-${scheme}.png`,
          fullPage: true,
        });
      }

      const contrastReport = await page.evaluate(() => {
        function parseRgb(color: string): [number, number, number] {
          const match = color.match(/rgba?\(\s*(\d+),\s*(\d+),\s*(\d+)/);
          if (!match) return [0, 0, 0];
          return [Number(match[1]), Number(match[2]), Number(match[3])];
        }
        function luminance([r, g, b]: [number, number, number]): number {
          const [sr, sg, sb] = [r, g, b].map((v) => {
            const c = v / 255;
            return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
          });
          return 0.2126 * sr + 0.7152 * sg + 0.0722 * sb;
        }
        function ratio(fg: string, bg: string): number {
          const l1 = luminance(parseRgb(fg));
          const l2 = luminance(parseRgb(bg));
          return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        }
        function effectiveBg(el: Element | null): string {
          let curr: Element | null = el;
          while (curr) {
            const bg = getComputedStyle(curr).backgroundColor;
            if (bg && bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent") {
              return bg;
            }
            curr = curr.parentElement;
          }
          return getComputedStyle(document.body).backgroundColor;
        }

        const targets = ["h1", ".hero p", ".kpi-value", ".nav-link", "body"];
        return targets.map((sel) => {
          const el = document.querySelector(sel);
          if (!el) return { sel, ratio: 0, fg: "", bg: "" };
          const fg = getComputedStyle(el).color;
          const bg = effectiveBg(el);
          return { sel, ratio: ratio(fg, bg), fg, bg };
        });
      });

      for (const item of contrastReport) {
        expect(
          item.ratio,
          `[${scheme}] Contraste insuficiente em ${item.sel}: ${item.fg} sobre ${item.bg} (${item.ratio.toFixed(2)}:1)`,
        ).toBeGreaterThanOrEqual(4.5);
      }

      await context.close();
    }
  });

  test("evita overflow horizontal em mobile 360x844 e 390x844 em / e /usf", async ({ browser }) => {
    for (const width of [360, 390]) {
      const context = await browser.newContext({ viewport: { width, height: 844 } });
      const page = await context.newPage();
      await enforceHermeticNetwork(page);

      for (const routePath of ["/", "/usf"]) {
        const res = await page.goto(routePath, { waitUntil: "domcontentloaded" });
        expect(res?.status()).toBe(200);
        await expect(page.locator("h1")).toBeVisible();

        const metrics = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));
        expect(
          metrics.scrollWidth,
          `Overflow horizontal em ${routePath} (${width}px): scrollWidth=${metrics.scrollWidth} > innerWidth=${metrics.innerWidth}`,
        ).toBeLessThanOrEqual(metrics.innerWidth);

        if (process.env.ARKHE_E2E_SCREENSHOTS && width === 360 && routePath === "/usf") {
          await page.screenshot({
            path: "/tmp/e2e-arkhe-computer-usf-mobile-360.png",
            fullPage: true,
          });
        }
      }

      await context.close();
    }
  });

  test("valida todos os 6 kind em /verify (positivo e negativo), audita WCAG 2.2 AA em todas as 13 rotas públicas de ROUTE_SEO_ENTRIES e valida 404", async ({
    page,
    browserName,
  }) => {
    const externalRequests = await enforceHermeticNetwork(page);

    // Rota /verify: inspetor estrutural de artefatos
    await page.goto("/verify", { waitUntil: "domcontentloaded" });
    await expect(page.locator("h1")).toBeVisible();
    const kindSelect = page.getByLabel("Tipo de artefato (/api/chain-inspect):");
    const payloadInput = page.getByLabel("Payload JSON do artefato:");
    const inspectBtn = page.getByRole("button", { name: "Inspecionar artefato (POST /api/chain-inspect)" });

    for (const kind of ["genesis", "anchor", "bundle", "status", "packet", "lease"]) {
      await kindSelect.selectOption(kind);
      await inspectBtn.click();
      await expect(page.locator("[data-testid='chain-inspect-result']")).toContainText('"valid": true');
    }

    // Negativo: payload incompleto
    await kindSelect.selectOption("anchor");
    await payloadInput.fill('{"unrelated": true}');
    await inspectBtn.click();
    await expect(page.locator("[data-testid='chain-inspect-result']")).toContainText(
      "MISSING_REQUIRED_FIELD",
    );
    await expect(page.locator("[data-testid='chain-inspect-errors']")).toBeVisible();

    // Exportação JSON segura
    await page.getByRole("button", { name: "Exportar relatório JSON" }).click();

    if (process.env.ARKHE_E2E_SCREENSHOTS) {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-verify.png", fullPage: true });
    }

    // Todas as 13 rotas públicas derivadas de ROUTE_SEO_ENTRIES com auditoria WCAG 2.2 AA (axe-core)
    const expectedHeadingsByRoute: Record<string, RegExp> = {
      "/": /Infraestrutura Constitucional/i,
      "/platform": /Camadas Arquiteturais/i,
      "/system": /Substrato Soberano/i,
      "/chain": /AGIEVM, PQC/i,
      "/usf": /Universal Systems Foundry/i,
      "/governance": /Governance & Assurance Workbench/i,
      "/lab": /Cognitive Runtime, Experiment Lab e Data Foundry/i,
      "/network": /Rede e Conectividade/i,
      "/verify": /Inspeção de Artefatos e Verificação Solana Devnet/i,
      "/creator": /Arkhe Creator/i,
      "/developers": /Catálogo de Endpoints/i,
      "/docs": /Limites de Confiança/i,
      "/status": /Saúde da Plataforma/i,
    };

    expect(
      ROUTE_SEO_ENTRIES.length,
      "ROUTE_SEO_ENTRIES deve declarar todas as 13 rotas públicas",
    ).toBe(13);

    for (const entry of ROUTE_SEO_ENTRIES) {
      const headingRe = expectedHeadingsByRoute[entry.path];
      expect(
        headingRe,
        `Mapeamento de <h1> ausente em e2e/smoke.spec.ts para a rota pública ${entry.path}`,
      ).toBeDefined();

      const res = await page.goto(entry.path, { waitUntil: "domcontentloaded" });
      expect(res?.status(), `Rota ${entry.path} deve responder HTTP 200`).toBe(200);
      await expect(page.locator("h1")).toContainText(headingRe);
      await runWcag22AaAudit(page, entry.path);

      if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium" && entry.path === "/network") {
        await page.screenshot({ path: "/tmp/e2e-arkhe-computer-network.png", fullPage: true });
      }
    }

    // Rota 404 com noindex e ações de recuperação
    await page.goto("/rota-desconhecida-teste", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1, name: "Página não encontrada" })).toBeVisible();
    const robotsContent = await page.locator('meta[name="robots"]').getAttribute("content");
    expect(robotsContent).toBe("noindex, nofollow");
    await expect(page.getByRole("button", { name: "Status" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Verificar" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Desenvolvedores" })).toBeVisible();

    expect(externalRequests).toEqual([]);
  });

  test("renderiza /creator sem 404 exibindo estado explícito fail-closed UNAVAILABLE em modo offline e sem erros de console ou CSP", async ({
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

    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Arkhe Creator: Preparação e Revisão Pré-Assinatura",
      }),
    ).toBeVisible();
    await expect(page.getByRole("status").filter({ hasText: "UNAVAILABLE" })).toBeVisible();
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

  test("renderiza /governance em pt-BR, executa inspeção real via POST /api/governance, cumpre WCAG 2.2 AA, zero overflow mobile (360px/390px), CSP e CLS <= 0.1", async ({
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
    await page.addInitScript(() => {
      const win = window as Window & { __arkheCls?: number };
      win.__arkheCls = 0;
      if (typeof PerformanceObserver !== "undefined") {
        try {
          const observer = new PerformanceObserver((list) => {
            for (const entry of list.getEntries()) {
              const shift = entry as PerformanceEntry & {
                hadRecentInput?: boolean;
                value?: number;
              };
              if (!shift.hadRecentInput && typeof shift.value === "number") {
                win.__arkheCls = (win.__arkheCls ?? 0) + shift.value;
              }
            }
          });
          observer.observe({ type: "layout-shift", buffered: true });
        } catch {
          // Ignore unsupported observer
        }
      }
    });

    const externalRequests = await enforceHermeticNetwork(page);

    // Conecta /api/governance ao handler real api/governance.js no runtime Node
    const { default: governanceHandler } = await import("../api/governance.js");
    await page.route("**/api/governance", async (route) => {
      const request = route.request();
      const headers: Record<string, string> = {};
      let statusCode = 200;
      let bodyText = "";
      const mockReq = {
        method: request.method(),
        url: "/api/governance",
        headers: {
          host: "127.0.0.1",
          ...request.headers(),
        },
        body: request.postData() ?? undefined,
      };
      const mockRes = {
        setHeader(name: string, value: string) {
          headers[name.toLowerCase()] = value;
        },
        getHeader(name: string) {
          return headers[name.toLowerCase()];
        },
        status(code: number) {
          statusCode = code;
          return mockRes;
        },
        json(payload: unknown) {
          headers["content-type"] = "application/json; charset=utf-8";
          bodyText = JSON.stringify(payload);
          return mockRes;
        },
      };
      await governanceHandler(mockReq, mockRes);
      await route.fulfill({
        status: statusCode,
        headers,
        body: bodyText,
      });
    });

    const govResponse = await page.goto("/governance", { waitUntil: "domcontentloaded" });
    expect(govResponse, "Resposta HTTP ausente para /governance").not.toBeNull();
    expect(govResponse?.status(), "Rota /governance deve retornar HTTP 200").toBe(200);

    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Governance & Assurance Workbench",
      }),
    ).toBeVisible();
    await expect(page.getByRole("tab", { name: "AACA & Claims" })).toBeVisible();
    await expect(page.getByRole("tab", { name: "RED-ARKHE P9–P12" })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Model Registry L2" })).toBeVisible();

    // Executa preset válido em AACA & Claims
    await page.getByRole("button", { name: "Executar inspeção fail-closed" }).click();
    await expect(page.locator("[data-governance-verdict]")).toHaveText("PASS");
    await expect(page.locator("[data-governance-tau]")).toHaveAttribute(
      "data-governance-tau",
      "DERIVADO",
    );
    await expect(page.getByRole("button", { name: /Copiar jcsSha256/i })).toBeVisible();

    // Executa preset adversarial em AACA & Claims -> HOLD com erros por campo
    await page.getByRole("button", { name: "Carregar preset adversarial" }).click();
    await page.getByRole("button", { name: "Executar inspeção fail-closed" }).click();
    await expect(page.locator("[data-governance-verdict]")).toHaveText("HOLD");
    await expect(page.locator("[data-governance-tau]")).toHaveAttribute(
      "data-governance-tau",
      "HIPÓTESE",
    );
    await expect(page.locator("[data-governance-errors]")).toContainText("proofArtifactUri");

    // Alterna para RED-ARKHE P9-P12 e valida preset adversarial -> REJECT
    await page.getByRole("tab", { name: "RED-ARKHE P9–P12" }).click();
    await page.getByRole("button", { name: "Carregar preset adversarial" }).click();
    await page.getByRole("button", { name: "Executar inspeção fail-closed" }).click();
    await expect(page.locator("[data-governance-verdict]")).toHaveText("REJECT");
    await expect(page.locator("[data-governance-tau]")).toHaveAttribute(
      "data-governance-tau",
      "HIPÓTESE",
    );
    await expect(page.locator("[data-governance-errors]")).toContainText("bypassDetected");

    // Alterna para Model Registry L2 e valida preset válido -> PASS (teto DERIVADO em stateless PROPOSED)
    await page.getByRole("tab", { name: "Model Registry L2" }).click();
    await page.getByRole("button", { name: "Carregar preset válido" }).click();
    await page.getByRole("button", { name: "Executar inspeção fail-closed" }).click();
    await expect(page.locator("[data-governance-verdict]")).toHaveText("PASS");
    await expect(page.locator("[data-governance-tau]")).toHaveAttribute(
      "data-governance-tau",
      "DERIVADO",
    );

    await runWcag22AaAudit(page, "/governance");

    const SECONDARY_NAV_LABELS = ["Creator", "Desenvolvedores", "Documentação", "Status"] as const;
    const expectedPrimaryLinkCount = ROUTE_SEO_ENTRIES.length - SECONDARY_NAV_LABELS.length;

    // Verifica barra de navegação desktop em linha única (links primários + menu disclosure para rotas secundárias)
    await page.setViewportSize({ width: 1280, height: 800 });
    const navLayout = await page.evaluate(() => {
      const brandRect = document.querySelector(".brand")?.getBoundingClientRect();
      const primaryLinkRects = Array.from(document.querySelectorAll(".nav-link")).map((el) => ({
        text: el.textContent?.trim() ?? "",
        top: Math.round(el.getBoundingClientRect().top),
        bottom: Math.round(el.getBoundingClientRect().bottom),
      }));
      const secondaryLinkCount = document.querySelectorAll(".nav-disclosure-link").length;
      const disclosureToggle = document.querySelector(".nav-disclosure-toggle");
      const toggleRect = disclosureToggle?.getBoundingClientRect();
      const allHeaderItems = [
        ...primaryLinkRects,
        ...(toggleRect
          ? [
              {
                text: disclosureToggle?.textContent?.trim() ?? "",
                top: Math.round(toggleRect.top),
                bottom: Math.round(toggleRect.bottom),
              },
            ]
          : []),
      ];
      const uniqueTops = [...new Set(allHeaderItems.map((item) => item.top))];
      return {
        brandBottom: brandRect ? Math.round(brandRect.bottom) : 0,
        uniqueTops,
        firstLinkTop: allHeaderItems[0]?.top ?? 0,
        primaryLinkCount: primaryLinkRects.length,
        secondaryLinkCount,
        totalLinkCount: primaryLinkRects.length + secondaryLinkCount,
        hasDisclosureToggle: Boolean(disclosureToggle),
        overflowPx: document.documentElement.scrollWidth - window.innerWidth,
      };
    });
    expect(
      navLayout.totalLinkCount,
      `Barra de navegação (primária + menu disclosure) deve conter os ${ROUTE_SEO_ENTRIES.length} links públicos`,
    ).toBe(ROUTE_SEO_ENTRIES.length);
    expect(
      navLayout.primaryLinkCount,
      `Barra de navegação deve exibir exatamente os ${expectedPrimaryLinkCount} links primários no header`,
    ).toBe(expectedPrimaryLinkCount);
    expect(
      navLayout.secondaryLinkCount,
      `Menu disclosure deve conter exatamente as ${SECONDARY_NAV_LABELS.length} rotas secundárias`,
    ).toBe(SECONDARY_NAV_LABELS.length);
    expect(
      navLayout.hasDisclosureToggle,
      "Barra de navegação deve expor botão disclosure para rotas secundárias",
    ).toBe(true);
    expect(
      navLayout.uniqueTops.length,
      `Itens da barra de navegação não devem quebrar linha no desktop 1280px (linhas: ${navLayout.uniqueTops.join(",")})`,
    ).toBe(1);
    expect(
      navLayout.firstLinkTop,
      `Navegação desktop não deve quebrar abaixo da marca (.brand bottom=${navLayout.brandBottom}, nav top=${navLayout.firstLinkTop})`,
    ).toBeLessThan(navLayout.brandBottom);
    expect(
      navLayout.overflowPx,
      `Overflow horizontal detectado em /governance no desktop 1280px (${navLayout.overflowPx}px)`,
    ).toBeLessThanOrEqual(0);

    // Verifica menu disclosure acessível (aria-expanded, rotas secundárias, WCAG 2.2 AA aberto e Escape)
    const primaryNav = page.getByRole("navigation", { name: "Navegação principal" });
    const moreToggle = primaryNav.getByRole("button", { name: "Mais" });
    await expect(moreToggle).toHaveAttribute("aria-expanded", "false");
    await expect(moreToggle).toHaveAttribute("aria-controls", "nav-secondary-menu");
    const secondaryMenu = primaryNav.locator("#nav-secondary-menu");
    await expect(secondaryMenu).toBeHidden();

    await moreToggle.click();
    await expect(moreToggle).toHaveAttribute("aria-expanded", "true");
    await expect(secondaryMenu).toBeVisible();
    for (const label of SECONDARY_NAV_LABELS) {
      await expect(secondaryMenu.getByRole("link", { name: label })).toBeVisible();
    }
    await runWcag22AaAudit(page, "/governance (menu disclosure aberto)");

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({
        path: "/tmp/e2e-arkhe-computer-governance-menu-open.png",
        fullPage: false,
      });
    }

    await page.keyboard.press("Escape");
    await expect(moreToggle).toHaveAttribute("aria-expanded", "false");
    await expect(secondaryMenu).toBeHidden();
    await expect(moreToggle).toBeFocused();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-governance.png", fullPage: true });
    }

    // Verifica CLS <= 0.1
    const cls = await page.evaluate(
      () => (window as Window & { __arkheCls?: number }).__arkheCls ?? 0,
    );
    expect(cls, `CLS em /governance excedeu 0.1 (valor medido: ${cls})`).toBeLessThanOrEqual(0.1);

    // Verifica zero overflow horizontal em viewports mobile (360px e 390px), fechado e com menu aberto
    for (const width of [360, 390]) {
      await page.setViewportSize({ width, height: 800 });
      const overflowClosed = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(
        overflowClosed,
        `Overflow horizontal detectado em /governance na largura ${width}px (${overflowClosed}px)`,
      ).toBeLessThanOrEqual(0);

      await moreToggle.click();
      await expect(secondaryMenu).toBeVisible();
      const overflowOpen = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(
        overflowOpen,
        `Overflow horizontal detectado em /governance com menu disclosure aberto na largura ${width}px (${overflowOpen}px)`,
      ).toBeLessThanOrEqual(0);
      await page.keyboard.press("Escape");
      await expect(secondaryMenu).toBeHidden();
    }

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({
        path: "/tmp/e2e-arkhe-computer-governance-mobile.png",
        fullPage: true,
      });
    }

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheComputerCspViolations ?? [],
    );
    expect(externalRequests, "Nenhuma requisição externa deve ser disparada em /governance").toEqual([]);
    expect(cspViolations, "Nenhuma violação de CSP deve ocorrer em /governance").toEqual([]);
    expect(pageErrors, "Nenhum erro não tratado de página deve ocorrer em /governance").toEqual([]);
    expect(consoleErrors, "Nenhum erro de console deve ocorrer em /governance").toEqual([]);
  });

  test("mantém CLS <= 0.1 em / durante hidratação fail-closed sem endpoints /api/*", async ({
    browser,
  }) => {
    const context = await browser.newContext({ viewport: { width: 1350, height: 940 } });
    const page = await context.newPage();

    await page.addInitScript(() => {
      const win = window as Window & { __arkheClsScore?: number };
      win.__arkheClsScore = 0;
      const observer = new PerformanceObserver((list) => {
        for (const entry of list.getEntries() as Array<
          PerformanceEntry & { hadRecentInput?: boolean; value?: number }
        >) {
          if (!entry.hadRecentInput && typeof entry.value === "number") {
            win.__arkheClsScore = (win.__arkheClsScore ?? 0) + entry.value;
          }
        }
      });
      observer.observe({ type: "layout-shift", buffered: true });
    });

    await page.route("**/api/**", async (route) => {
      await route.fulfill({
        status: 404,
        contentType: "text/html; charset=utf-8",
        body: "<!doctype html><title>404</title>",
      });
    });

    const response = await page.goto("/", { waitUntil: "domcontentloaded" });
    expect(response?.status()).toBe(200);
    await expect(page.locator("h1")).toBeVisible();
    await expect(page.getByRole("alert").first()).toBeVisible();

    const clsScore = await page.evaluate(
      () => (window as Window & { __arkheClsScore?: number }).__arkheClsScore ?? 0,
    );
    expect(
      clsScore,
      `CLS em / sob hidratação estática excedeu o orçamento de 0.1 (obtido: ${clsScore.toFixed(4)})`,
    ).toBeLessThanOrEqual(0.1);

    await context.close();
  });

  test("renderiza /lab em pt-BR, executa auditoria real via POST /api/lab, cumpre WCAG 2.2 AA, zero overflow em 360px/390px, CSP estrita e CLS <= 0.1", async ({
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

    // Conecta /api/lab diretamente ao handler serverless real api/lab.js (sem mocks)
    const { default: labHandler } = await import("../api/lab.js");
    const externalRequests: string[] = [];
    await page.route("**/*", async (route) => {
      const req = route.request();
      const url = req.url();
      if (!isAllowedHermeticUrl(url)) {
        externalRequests.push(url);
        await route.abort("blockedbyclient");
        return;
      }
      const parsedUrl = new URL(url);
      if (parsedUrl.pathname === "/api/lab") {
        const headers: Record<string, string> = {};
        let statusCode = 200;
        let bodyText = "";
        const mockRes = {
          setHeader(name: string, value: string) {
            headers[name.toLowerCase()] = String(value);
          },
          status(code: number) {
            statusCode = code;
            return mockRes;
          },
          json(payload: unknown) {
            headers["content-type"] = "application/json; charset=utf-8";
            bodyText = JSON.stringify(payload);
            return mockRes;
          },
        };
        await labHandler(
          {
            method: req.method(),
            url: parsedUrl.pathname + parsedUrl.search,
            headers: req.headers(),
            body: req.postData() ?? undefined,
          },
          mockRes,
        );
        await route.fulfill({
          status: statusCode,
          headers,
          body: bodyText,
        });
        return;
      }
      await route.continue();
    });

    await page.addInitScript(() => {
      let clsValue = 0;
      (window as Window & { __arkheLabCls?: number }).__arkheLabCls = 0;
      if (typeof PerformanceObserver !== "undefined") {
        try {
          const observer = new PerformanceObserver((list) => {
            for (const entry of list.getEntries() as Array<
              PerformanceEntry & { value?: number; hadRecentInput?: boolean }
            >) {
              if (!entry.hadRecentInput && typeof entry.value === "number") {
                clsValue += entry.value;
                (window as Window & { __arkheLabCls?: number }).__arkheLabCls = clsValue;
              }
            }
          });
          observer.observe({ type: "layout-shift", buffered: true });
        } catch {
          // Layout-shift unsupported in environment
        }
      }
    });

    const labResponse = await page.goto("/lab", { waitUntil: "domcontentloaded" });
    expect(labResponse, "Resposta HTTP ausente para /lab").not.toBeNull();
    expect(labResponse?.status(), "Rota /lab deve retornar HTTP 200").toBe(200);

    await expect(
      page.getByRole("heading", {
        level: 1,
        name: "Cognitive Runtime, Experiment Lab e Data Foundry",
      }),
    ).toBeVisible();
    await expect(page.getByText("AVAILABLE", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("UNAVAILABLE", { exact: true }).first()).toBeVisible();

    // Executa auditoria real com preset válido
    await page.getByRole("button", { name: "Auditar artefato" }).click();
    await expect(page.getByTestId("lab-verdict-badge")).toHaveText("VALIDATED_CONTRACT");
    await expect(page.getByRole("button", { name: /Copiar jcsSha256/i })).toBeVisible();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-arkhe-computer-lab.png", fullPage: true });
    }

    // Executa auditoria real com preset adversarial (fail-closed REJECT)
    await page.getByRole("button", { name: /Preset adversarial/i }).click();
    await page.getByRole("button", { name: "Auditar artefato" }).click();
    await expect(page.getByTestId("lab-verdict-badge")).toHaveText("REJECT");

    await runWcag22AaAudit(page, "/lab");

    // Verifica zero overflow horizontal em 360px e 390px
    for (const width of [360, 390]) {
      await page.setViewportSize({ width, height: 800 });
      const overflowPx = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(
        overflowPx,
        `Overflow horizontal detectado em /lab na largura ${width}px (${overflowPx}px)`,
      ).toBeLessThanOrEqual(0);
    }

    const cls = await page.evaluate(
      () => (window as Window & { __arkheLabCls?: number }).__arkheLabCls ?? 0,
    );
    expect(cls, "CLS em /lab deve ser <= 0.1").toBeLessThanOrEqual(0.1);

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheComputerCspViolations ?? [],
    );
    expect(externalRequests, "Nenhuma requisição externa deve ser disparada em /lab").toEqual([]);
    expect(cspViolations, "Nenhuma violação de CSP deve ocorrer em /lab").toEqual([]);
    expect(pageErrors, "Nenhum erro não tratado de página deve ocorrer em /lab").toEqual([]);
    expect(consoleErrors, "Nenhum erro de console deve ocorrer em /lab").toEqual([]);
  });

  test("audita WCAG 2.2 AA com axe-core em todas as 13 rotas públicas de ROUTE_SEO_ENTRIES (incluindo /network)", async ({
    page,
    browserName,
  }) => {
    expect(
      ROUTE_SEO_ENTRIES.length,
      "ROUTE_SEO_ENTRIES deve enumerar as 13 rotas públicas do portal",
    ).toBe(13);

    const externalRequests = await enforceHermeticNetwork(page);

    for (const entry of ROUTE_SEO_ENTRIES) {
      const response = await page.goto(entry.path, { waitUntil: "domcontentloaded" });
      expect(response, `Resposta HTTP ausente para ${entry.path}`).not.toBeNull();
      expect(response?.status(), `Rota ${entry.path} deve retornar HTTP 200`).toBe(200);
      await expect(page.locator("h1")).toBeVisible();
      if (entry.path === "/network") {
        await expect(page.getByRole("heading", { level: 1 })).toHaveText("Rede e Conectividade");
        if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
          await page.screenshot({ path: "/tmp/e2e-arkhe-computer-network.png", fullPage: true });
        }
      }
      await runWcag22AaAudit(page, entry.path);
    }

    expect(
      externalRequests,
      "Nenhuma requisição externa deve ser disparada durante a auditoria WCAG das 13 rotas",
    ).toEqual([]);
  });
});
