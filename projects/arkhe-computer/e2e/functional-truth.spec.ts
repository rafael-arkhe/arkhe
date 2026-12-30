import fs from "node:fs";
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

interface CspViolationRecord {
  effectiveDirective: string;
  violatedDirective: string;
  blockedURI: string;
  disposition: string;
}

interface InstrumentedWindow extends Window {
  __arkheFunctionalTruthCspViolations?: CspViolationRecord[];
}

async function installCspCollector(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const win = window as InstrumentedWindow;
    const list: CspViolationRecord[] = [];
    const seen = new WeakSet<Event>();
    win.__arkheFunctionalTruthCspViolations = list;

    const onViolation = (event: Event) => {
      if (seen.has(event)) return;
      seen.add(event);
      const e = event as SecurityPolicyViolationEvent;
      list.push({
        effectiveDirective: e.effectiveDirective ?? "",
        violatedDirective: e.violatedDirective ?? "",
        blockedURI: e.blockedURI ?? "",
        disposition: e.disposition ?? "",
      });
    };

    document.addEventListener("securitypolicyviolation", onViolation, true);
    window.addEventListener("securitypolicyviolation", onViolation, true);
  });
}

function buildMockOverviewPayload() {
  return {
    schema: "arkhe.overview.v2",
    checkedAt: "2026-12-29T10:00:00.000Z",
    trustBoundaries: [
      {
        id: "same-origin-api",
        scope: "APIs Serverless arkhe.computer",
        guarantee: "Política estrita de mesma origem e CSP sem unsafe-eval.",
        failClosedBehavior: "Cross-origin retorna HTTP 403.",
      },
    ],
    ecosystem: {
      connectedRepositoriesCount: 5,
      repositories: [
        {
          id: "arkhe",
          slug: "rafael-arkhe/arkhe",
          branch: "main",
          commit: "fbd2d3dd",
          latestPr: 1151,
          role: "Núcleo constitucional, provas formais Lean 4 e USF P7.",
          layer: "constitutional-core",
          highlights: ["Provas formais Lean 4"],
          url: "https://github.com/rafael-arkhe/arkhe",
        },
        {
          id: "arkhe-chain",
          slug: "rafael-arkhe/arkhe-chain",
          branch: "main",
          commit: "6e05b732",
          latestPr: 3530,
          role: "Blockchain/consenso, AGIEVM e PQC.",
          layer: "consensus-and-agievm",
          highlights: ["Checklist AGI Verificável 48/48"],
          url: "https://github.com/rafael-arkhe/arkhe-chain",
        },
      ],
    },
    arkheChain: {
      repository: "rafael-arkhe/arkhe-chain",
      commit: "6e05b732",
      latestPr: 3530,
      agiChecklist: {
        passed: 48,
        total: 48,
        percentage: "100%",
        o06Status: "VERIFIED",
        freezeGate: "AUTHORIZED",
      },
      rattleM1A: {
        status: "NOT_FROZEN",
        execution: "NOT_RUN",
      },
      gateSummary: {
        total: 2,
        byStatus: { logged: 1, pending: 1, partial: 0, open: 0, scaffold: 0 },
      },
    },
    architecture: {
      layers: [
        {
          id: "constitutional-core",
          name: "Núcleo Constitucional, Provas Formais & UI",
          description: "Invariantes constitucionais e USF P7.",
          repositories: ["rafael-arkhe/arkhe"],
          verificationStatus: "verified",
        },
      ],
      repositories: [],
      recentMilestones: [
        {
          id: "milestone-1",
          date: "2026-12-28",
          repo: "rafael-arkhe/arkhe",
          ref: "PR #1151",
          title: "Portal verificável com autoridade de backend I-07",
          status: "verified",
        },
      ],
    },
    capabilities: buildMockCapabilities(true),
    endpoints: [
      {
        path: "/api/overview",
        method: "GET",
        description: "Visão consolidada.",
        failClosed: true,
      },
      {
        path: "/api/status",
        method: "GET",
        description: "Saúde fail-closed.",
        failClosed: true,
      },
    ],
  };
}

function buildMockCapabilities(devnetReachable: boolean) {
  return {
    home: {
      status: "AVAILABLE",
      justification: "Hidratado por GET /api/overview.",
      route: "/",
      backendDependency: "/api/overview",
    },
    verify_blake3: {
      status: "AVAILABLE",
      justification:
        "Cálculo local BLAKE3-256 no navegador operacional em /verify via @noble/hashes/blake3.",
      route: "/verify",
      backendDependency: "nenhuma (execução local no navegador via @noble/hashes/blake3)",
    },
    verify_solana_devnet: {
      status: devnetReachable ? "AVAILABLE" : "DEGRADED",
      justification: devnetReachable
        ? "RPC Solana Devnet acessível."
        : "RPC Solana Devnet inacessível; fail-closed.",
      route: "/verify",
      backendDependency: "/api/verify, /api/rpc",
    },
    creator_solana_devnet: {
      status: devnetReachable ? "PROPOSED" : "UNAVAILABLE",
      justification: devnetReachable
        ? "Preparação pré-assinatura disponível sem custódia server-side."
        : "RPC Devnet inacessível; preparação on-chain indisponível.",
      route: "/creator",
      backendDependency: "/api/status, carteira Solana",
    },
    chain_workbench: {
      status: "AVAILABLE",
      justification:
        "Chain Workbench interativo operacional em /chain com validação estrita por kind (POST /api/chain-inspect, RFC 8785 JCS) e consulta de gates de release (GET /api/chain).",
      route: "/chain",
      backendDependency: "/api/chain, /api/chain-inspect",
    },
    usf_telemetry: {
      status: "AVAILABLE",
      justification: "GET /api/usf operacional em modo fail-closed.",
      route: "/usf",
      backendDependency: "/api/usf",
    },
    network_browser_node: {
      status: "AVAILABLE",
      justification:
        "Painel /network do Browser Node P6 operacional no navegador; limitações permanentes P2P-AC07: sem daemon Tor local, sem túnel WireGuard local e sem listening TCP direto.",
      route: "/network",
      backendDependency: "nenhuma no servidor (WebCrypto/IndexedDB local e relays P2 autenticados)",
    },
    developer_portal: {
      status: "AVAILABLE",
      justification: "GET /api/spec e explorador operacionais.",
      route: "/developers",
      backendDependency: "/api/spec",
    },
    docs: {
      status: "AVAILABLE",
      justification: "Documentação técnica operacional.",
      route: "/docs",
      backendDependency: "/api/spec",
    },
  };
}

function buildMockStatusPayload(devnetReachable: boolean) {
  return {
    schema: "arkhe.status.v2",
    status: devnetReachable ? "ok" : "degraded",
    checkedAt: "2026-12-29T10:00:00.000Z",
    capabilities: buildMockCapabilities(devnetReachable),
    platform: {
      service: "arkhe.computer",
      version: "2.0.0",
      capabilities: ["overview-v2", "devnet-receipt-verify"],
    },
    architecture: {
      layersCount: 5,
      repositoriesCount: 5,
    },
    arkheChain: {
      agiChecklist: {
        passed: 48,
        total: 48,
        percentage: "100%",
        o06Status: "VERIFIED",
        freezeGate: "AUTHORIZED",
      },
      rattleM1A: {
        status: "NOT_FROZEN",
        execution: "NOT_RUN",
      },
      devnetRpc: {
        network: "devnet",
        reachable: devnetReachable,
        mode: devnetReachable ? "live" : "offline_fallback",
      },
    },
  };
}

function buildMockChainPayload() {
  return {
    schema: "arkhe.chain.v2",
    spec: {
      repository: "rafael-arkhe/arkhe-chain",
      branch: "main",
      commit: "6e05b732",
      latestPr: 3530,
      agiChecklist: {
        passed: 48,
        total: 48,
        percentage: "100%",
        o06Status: "VERIFIED",
        freezeGate: "AUTHORIZED",
      },
      rattleM1A: {
        status: "NOT_FROZEN",
        execution: "NOT_RUN",
      },
      agievm: {
        status: "operational",
        pqcRouter: "SignatureVerifierRouter",
        pqcAdapter: "PqStarkVerifierAdapter",
      },
      sandboxGates: ["Firecracker P0", "Landlock P0"],
      gates: [
        {
          id: "agi-checklist-48",
          name: "Checklist AGI Verificável 48/48",
          status: "logged",
          summary: "48 de 48 itens verificados.",
          evidenceRef: "rafael-arkhe/arkhe-chain@6e05b732",
        },
        {
          id: "rattle-m1-a",
          name: "Rattle M1-A",
          status: "pending",
          summary: "NOT_FROZEN / NOT_RUN.",
          evidenceRef: "rattle-m1-a:NOT_FROZEN/NOT_RUN",
        },
      ],
    },
    gateFilter: null,
    filteredGates: [],
    gateSummary: {
      total: 2,
      byStatus: { logged: 1, pending: 1, partial: 0, open: 0, scaffold: 0 },
    },
    liveRepository: {
      mode: "fallback",
      repo: "rafael-arkhe/arkhe-chain",
      branch: "main",
      commit: "6e05b732",
      latestPr: 3530,
      checkedAt: "2026-12-29T10:00:00.000Z",
    },
  };
}

function buildMockArchitecturePayload() {
  const overview = buildMockOverviewPayload();
  return {
    schema: "arkhe.architecture.v2",
    view: "full",
    filters: { layer: null, repo: null },
    layersCount: overview.architecture.layers.length,
    repositoriesCount: overview.ecosystem.repositories.length,
    layers: overview.architecture.layers,
    repositories: overview.ecosystem.repositories,
    recentMilestones: overview.architecture.recentMilestones,
  };
}

async function setupHermeticApiRoutes(
  page: Page,
  options: { devnetReachable: boolean; failAllApis?: boolean },
): Promise<string[]> {
  const externalRequests: string[] = [];

  await page.route("**/*", async (route) => {
    const url = route.request().url();
    if (!isAllowedHermeticUrl(url)) {
      externalRequests.push(url);
      await route.abort("blockedbyclient");
      return;
    }

    const parsed = new URL(url);
    if (parsed.pathname.startsWith("/api/")) {
      if (options.failAllApis) {
        await route.fulfill({
          status: 503,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify({
            error: { code: "SERVICE_UNAVAILABLE", message: "Backend indisponível." },
          }),
        });
        return;
      }

      if (parsed.pathname === "/api/overview") {
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify(buildMockOverviewPayload()),
        });
        return;
      }
      if (parsed.pathname === "/api/architecture") {
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify(buildMockArchitecturePayload()),
        });
        return;
      }
      if (parsed.pathname === "/api/chain") {
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify(buildMockChainPayload()),
        });
        return;
      }
      if (parsed.pathname === "/api/status") {
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify(buildMockStatusPayload(options.devnetReachable)),
        });
        return;
      }
    }

    await route.continue();
  });

  return externalRequests;
}

test.describe("Verdade Funcional (I-07, Registro de Capacidades, /creator, Responsividade e Negativos)", () => {
  test("hidrata /, /chain, /status, /verify, /creator, /developers, /docs e trata 404 com backend ao vivo e degradado", async ({
    page,
    browserName,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await installCspCollector(page);
    const externalRequests = await setupHermeticApiRoutes(page, { devnetReachable: false });

    // 1. Home (/) hidratada de /api/overview + /api/status (degraded quando devnetRpc.reachable === false)
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByText("5 canônicos")).toBeVisible();
    await expect(page.getByText("DEGRADED").first()).toBeVisible();
    await expect(page.getByRole("link", { name: "rafael-arkhe/arkhe" }).first()).toBeVisible();

    // 2. /status exibe Registro de Capacidades com verify_solana_devnet: DEGRADED e creator_solana_devnet: UNAVAILABLE
    const primaryNav = page.getByRole("navigation", { name: "Navegação principal" });
    await primaryNav.getByRole("button", { name: "Mais" }).click();
    await primaryNav.getByRole("link", { name: "Status" }).click();
    await expect(page).toHaveURL(/\/status$/);
    await expect(
      page.getByRole("heading", { level: 2, name: "Registro de Capacidades (Autoridade de Backend)" }),
    ).toBeVisible();
    await expect(page.locator('[data-capability-surface="verify_solana_devnet"]')).toHaveText(
      "DEGRADED",
    );
    await expect(page.locator('[data-capability-surface="creator_solana_devnet"]')).toHaveText(
      "UNAVAILABLE",
    );
    await expect(page.locator('[data-capability-surface="verify_blake3"]')).toHaveText(
      "AVAILABLE",
    );
    await expect(page.locator('[data-capability-surface="chain_workbench"]')).toHaveText(
      "AVAILABLE",
    );

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.emulateMedia({ colorScheme: "dark" });
      await page.screenshot({ path: "/tmp/e2e-functional-truth-status.png", fullPage: true });
    }

    // 3. /chain monta ChainWorkbench AVAILABLE coerente com /status, hidrata gates do backend e filtra por estado
    await page.getByRole("navigation", { name: "Navegação principal" }).getByRole("link", { name: "Chain" }).click();
    await expect(page).toHaveURL(/\/chain$/);
    await expect(
      page.getByRole("heading", { level: 2, name: "Chain Workbench (Inspeção Estrita de Artefatos)" }),
    ).toBeVisible();
    await expect(page.getByText("Exibindo 2 de 2 gates de release.")).toBeVisible();
    await page.getByRole("group", { name: "Filtrar gates por estado" }).getByRole("button", { name: "Pendente" }).click();
    await expect(page.getByText("Exibindo 1 de 2 gates de release.")).toBeVisible();

    // 4. /verify: fluxo negativo com assinatura Base58 inválida falha fechado localmente
    await page.getByRole("navigation", { name: "Navegação principal" }).getByRole("link", { name: "Verificar" }).click();
    await expect(page).toHaveURL(/\/verify$/);
    await page.getByLabel("Assinatura da transação (Base58):").fill("0OIl-invalida");
    await page.getByRole("button", { name: "Verificar recibo (POST /api/verify)" }).click();
    await expect(page.getByRole("alert")).toContainText("Assinatura Base58 inválida");

    // 5. /creator: fronteira honesta sem carteira + fluxo negativo (digest inválido) + persistência pós-reload
    await primaryNav.getByRole("button", { name: "Mais" }).click();
    await primaryNav.getByRole("link", { name: "Creator" }).click();
    await expect(page).toHaveURL(/\/creator$/);
    await expect(
      page.getByRole("heading", { level: 1, name: "Arkhe Creator: Preparação e Revisão Pré-Assinatura" }),
    ).toBeVisible();
    await expect(page.getByText("Carteira Solana não detectada")).toBeVisible();

    // Fluxo negativo: digest inválido
    await page.getByLabel("Título do artefato:").fill("Relatório AC-01");
    await page.getByLabel("Digest SHA-256 do conteúdo (64 hex):").fill("nao-e-sha256");
    await page.getByRole("button", { name: "Preparar revisão pré-assinatura" }).click();
    await expect(page.getByRole("alert")).toContainText("digest SHA-256 hexadecimal válido");

    // Fluxo válido + persistência após reload
    const validSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    await page.getByLabel("Digest SHA-256 do conteúdo (64 hex):").fill(validSha256);
    await page.getByLabel("Nota técnica opcional (máx. 240 caracteres):").fill("Atestação Devnet");
    await page.getByRole("button", { name: "Preparar revisão pré-assinatura" }).click();
    await expect(page.getByRole("status")).toContainText("Resumo pré-assinatura preparado");

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.emulateMedia({ colorScheme: "dark" });
      await page.screenshot({ path: "/tmp/e2e-functional-truth-creator.png", fullPage: true });
    }

    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByLabel("Título do artefato:")).toHaveValue("Relatório AC-01");
    await expect(page.getByLabel("Digest SHA-256 do conteúdo (64 hex):")).toHaveValue(validSha256);

    // 6. /developers e /docs: limites de confiança e fluxo negativo de JSON malformado no ApiExplorer
    await primaryNav.getByRole("button", { name: "Mais" }).click();
    await primaryNav.getByRole("link", { name: "Desenvolvedores" }).click();
    await expect(page).toHaveURL(/\/developers$/);
    await expect(page.getByRole("heading", { level: 2, name: "Limites de Confiança (Trust Boundaries)" })).toBeVisible();
    const explorer = page.locator('section[aria-labelledby="explorer-heading"]');
    await explorer.getByRole("button", { name: /\/api\/chain-inspect/ }).click();
    await page.getByLabel("Payload JSON (máximo 64 KB):").fill("{invalido");
    await page.getByRole("button", { name: "Executar requisição" }).click();
    await expect(explorer.getByRole("alert")).toContainText("JSON malformado");

    await primaryNav.getByRole("button", { name: "Mais" }).click();
    await primaryNav.getByRole("link", { name: "Documentação" }).click();
    await expect(page).toHaveURL(/\/docs$/);
    await expect(page.getByRole("heading", { level: 1, name: "Contratos Públicos de API e Limites de Confiança" })).toBeVisible();

    // 7. Rota inexistente (404) com recuperação para /
    await page.goto("/rota-inexistente-ac01", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1, name: "Página não encontrada" })).toBeVisible();
    await page.getByRole("button", { name: "Voltar para o início" }).click();
    await expect(page).toHaveURL(/\/$/);

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheFunctionalTruthCspViolations ?? [],
    );
    expect(externalRequests).toEqual([]);
    expect(cspViolations).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });

  test("degrada fail-closed para UNAVAILABLE sem exibir números estáticos quando o backend retorna erro", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await installCspCollector(page);
    await setupHermeticApiRoutes(page, { devnetReachable: false, failAllApis: true });

    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.getByText("Backend UNAVAILABLE:").first()).toBeVisible();
    await expect(page.getByText("Nenhum dado vivo de repositório disponível")).toBeVisible();
    await expect(page.getByText("UNAVAILABLE").first()).toBeVisible();

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheFunctionalTruthCspViolations ?? [],
    );
    expect(cspViolations).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test("preserva layout responsivo sem overflow horizontal em 360px, 768px, 1280px e 1920px", async ({
    page,
    browserName,
  }) => {
    const viewports = [
      { width: 360, height: 800 },
      { width: 768, height: 1024 },
      { width: 1280, height: 800 },
      { width: 1920, height: 1080 },
    ];
    const routesToCheck = ["/", "/verify", "/creator", "/status"];

    await setupHermeticApiRoutes(page, { devnetReachable: true });

    for (const vp of viewports) {
      await page.setViewportSize(vp);
      for (const routePath of routesToCheck) {
        await page.goto(routePath, { waitUntil: "domcontentloaded" });
        await expect(page.getByRole("heading", { level: 1 })).toBeVisible();

        const overflow = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));
        expect(
          overflow.scrollWidth,
          `Overflow horizontal detectado em ${routePath} @ ${vp.width}px (${overflow.scrollWidth} > ${overflow.innerWidth})`,
        ).toBeLessThanOrEqual(overflow.innerWidth);
      }

      if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium" && vp.width === 360) {
        await page.emulateMedia({ colorScheme: "dark" });
        await page.goto("/creator", { waitUntil: "domcontentloaded" });
        await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
        await page.screenshot({ path: "/tmp/e2e-functional-truth-mobile-360.png", fullPage: true });
      }
    }
  });

  test("emite recibo I-10 em /creator com window.solana injetado (conexão, revisão, rejeição, signMessage, exportação JSON e persistência pós-reload sem violar CSP)", async ({
    page,
    browserName,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const injectedPubkey = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
    const expectedSigHex = "ab".repeat(64);
    const validSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await installCspCollector(page);
    await page.addInitScript((pubkey: string) => {
      const win = window as Window & {
        __arkheTestRejectSign?: boolean;
        __arkheTestSignedMessages?: string[];
        solana?: {
          isPhantom: boolean;
          publicKey: { toBase58(): string } | null;
          connect(): Promise<{ publicKey: { toBase58(): string } }>;
          disconnect(): Promise<void>;
          signMessage(message: Uint8Array, display?: string): Promise<{ signature: Uint8Array }>;
        };
      };
      win.__arkheTestRejectSign = false;
      win.__arkheTestSignedMessages = [];
      const keyObj = { toBase58: () => pubkey };
      win.solana = {
        isPhantom: true,
        publicKey: null,
        async connect() {
          this.publicKey = keyObj;
          return { publicKey: keyObj };
        },
        async disconnect() {
          this.publicKey = null;
        },
        async signMessage(message: Uint8Array) {
          if (win.__arkheTestRejectSign) {
            throw new Error("Usuário rejeitou a assinatura na carteira");
          }
          const decoded = new TextDecoder().decode(message);
          win.__arkheTestSignedMessages?.push(decoded);
          const signature = new Uint8Array(64);
          signature.fill(0xab);
          return { signature };
        },
      };
    }, injectedPubkey);

    const externalRequests = await setupHermeticApiRoutes(page, { devnetReachable: true });

    // 1. Navega para /creator e conecta carteira Solana injetada
    await page.goto("/creator", { waitUntil: "domcontentloaded" });
    await expect(
      page.getByRole("heading", { level: 1, name: "Arkhe Creator: Preparação e Revisão Pré-Assinatura" }),
    ).toBeVisible();
    await expect(page.getByText("Provedor Solana detectado no navegador")).toBeVisible();
    await page.getByRole("button", { name: "Conectar carteira Solana" }).click();
    await expect(page.getByText(`Chave pública ativa: ${injectedPubkey}`)).toBeVisible();

    // 2. Prepara revisão pré-assinatura
    await page.getByLabel("Título do artefato:").fill("Especificação I-10 Creator");
    await page.getByLabel("Digest SHA-256 do conteúdo (64 hex):").fill(validSha256);
    await page.getByLabel("Nota técnica opcional (máx. 240 caracteres):").fill("Prova off-chain Devnet");
    await page.getByRole("button", { name: "Preparar revisão pré-assinatura" }).click();
    await expect(page.getByRole("button", { name: "Assinar payload de revisão" })).toBeVisible();

    // 3. Fluxo negativo: rejeição de assinatura pela carteira (fail-closed, zero recibo emitido)
    await page.evaluate(() => {
      (window as Window & { __arkheTestRejectSign?: boolean }).__arkheTestRejectSign = true;
    });
    await page.getByRole("button", { name: "Assinar payload de revisão" }).click();
    await expect(page.getByRole("alert")).toContainText("Assinatura rejeitada pela carteira");
    await expect(page.getByTestId("creator-signed-receipt")).toHaveCount(0);

    // 4. Fluxo positivo: signMessage bem-sucedido emite OperationID + Status + Evidence
    await page.evaluate(() => {
      (window as Window & { __arkheTestRejectSign?: boolean }).__arkheTestRejectSign = false;
    });
    await page.getByRole("button", { name: "Assinar payload de revisão" }).click();

    const receiptCard = page.getByTestId("creator-signed-receipt");
    await expect(receiptCard).toBeVisible();
    const receiptHeading = await receiptCard.getByRole("heading", { level: 3 }).textContent();
    expect(receiptHeading).toMatch(/ARK-CRT-/);
    await expect(page.getByTestId("creator-receipt-status")).toHaveText("SIGNED_OFFCHAIN_PRECHECK");
    await expect(page.getByTestId("creator-receipt-signer")).toHaveText(injectedPubkey);
    await expect(page.getByTestId("creator-receipt-digest")).toHaveText(validSha256);
    await expect(page.getByTestId("creator-receipt-signature")).toHaveText(expectedSigHex);

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.emulateMedia({ colorScheme: "dark" });
      await page.screenshot({ path: "/tmp/e2e-functional-truth-creator-receipt.png", fullPage: true });
    }

    // 5. Exportação JSON fail-closed via triggerJsonBlobDownload sem violar CSP
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Exportar recibo JSON" }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/^arkhe-creator-ARK-CRT-.*\.json$/);
    const downloadPath = await download.path();
    expect(downloadPath).not.toBeNull();
    const exportedJson = JSON.parse(fs.readFileSync(downloadPath as string, "utf8"));
    expect(exportedJson.schema).toBe("arkhe.creator.receipt.v1");
    expect(exportedJson.operationId).toMatch(/^ARK-CRT-/);
    expect(exportedJson.status).toBe("SIGNED_OFFCHAIN_PRECHECK");
    expect(exportedJson.onchainSubmission).toBe("PROPOSED_OUT_OF_SCOPE");
    expect(exportedJson.legalOwnershipClaim).toBe(false);
    expect(exportedJson.evidence.signerPublicKey).toBe(injectedPubkey);
    expect(exportedJson.evidence.contentDigestSha256).toBe(validSha256);
    expect(exportedJson.evidence.signatureHex).toBe(expectedSigHex);

    // 6. Persistência pós-reload em localStorage (I-03 / I-10)
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(receiptCard).toBeVisible();
    await expect(receiptCard.getByRole("heading", { level: 3 })).toHaveText(receiptHeading ?? "");
    await expect(page.getByTestId("creator-receipt-signature")).toHaveText(expectedSigHex);
    await expect(page.getByTestId("creator-receipt-history")).toBeVisible();
    await expect(
      page.getByRole("heading", { level: 3, name: "Histórico Local de Recibos Creator (1)" }),
    ).toBeVisible();

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheFunctionalTruthCspViolations ?? [],
    );
    expect(externalRequests).toEqual([]);
    expect(cspViolations).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
