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
      status: devnetReachable ? "AVAILABLE" : "UNAVAILABLE",
      justification: devnetReachable
        ? "Fluxo Memo v2 em Solana Devnet operacional sem custódia server-side."
        : "RPC Devnet inacessível; envio on-chain indisponível em modo fail-closed.",
      route: "/creator",
      backendDependency: "/api/status, /api/rpc, /api/verify, carteira Solana",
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

    // Fluxo negativo (anti-placeholder fail-closed): 64 dígitos idênticos são rejeitados
    for (const placeholderDigest of ["0".repeat(64), "a".repeat(64)]) {
      await page.getByLabel("Digest SHA-256 do conteúdo (64 hex):").fill(placeholderDigest);
      await page.getByRole("button", { name: "Preparar revisão pré-assinatura" }).click();
      await expect(page.getByRole("alert")).toContainText("placeholder trivial");
    }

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

  test("executa fluxo real hermético /creator (Solana Devnet Memo v2): conexão -> revisão -> assinatura/envio -> /api/verify -> reload -> exportação JSON e rejeições fail-closed", async ({
    page,
    browserName,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const verifyPayloads: Array<Record<string, unknown>> = [];
    let rpcFailNext = false;

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));

    const testPubkey = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
    const testBlockhash = "EETubP5AKHgjPAhzPAFcb8BAY1hMH639CWCFTqi3hq1k";
    const testSignature =
      "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW";

    await installCspCollector(page);
    await page.addInitScript(
      ({ pubkey, signature }) => {
        const win = window as unknown as Record<string, unknown>;
        win.__arkheTestWalletRejectNext = false;
        win.__arkheTestSentTxs = [];
        win.solana = {
          isPhantom: true,
          publicKey: null,
          async connect() {
            const pk = { toBase58: () => pubkey };
            (win.solana as Record<string, unknown>).publicKey = pk;
            return { publicKey: pk };
          },
          async disconnect() {
            (win.solana as Record<string, unknown>).publicKey = null;
          },
          async signAndSendTransaction(tx: {
            recentBlockhash?: string;
            feePayer?: string;
            instructions?: Array<{ programId?: string }>;
            serialize?: () => Uint8Array;
          }) {
            if (win.__arkheTestWalletRejectNext) {
              win.__arkheTestWalletRejectNext = false;
              throw new Error("Assinatura recusada pelo usuário na carteira");
            }
            const serializedLength =
              typeof tx?.serialize === "function" ? tx.serialize().length : 0;
            (win.__arkheTestSentTxs as Array<unknown>).push({
              recentBlockhash: tx?.recentBlockhash,
              feePayer: tx?.feePayer,
              programId: tx?.instructions?.[0]?.programId,
              serializedLength,
            });
            return { signature };
          },
          async signMessage() {
            return { signature: new Uint8Array([1, 2, 3, 4]) };
          },
        };
      },
      { pubkey: testPubkey, signature: testSignature },
    );

    const externalRequests: string[] = [];
    await page.route("**/*", async (route) => {
      const url = route.request().url();
      if (!isAllowedHermeticUrl(url)) {
        externalRequests.push(url);
        await route.abort("blockedbyclient");
        return;
      }
      const parsed = new URL(url);
      if (parsed.pathname === "/api/overview") {
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify(buildMockOverviewPayload()),
        });
        return;
      }
      if (parsed.pathname === "/api/status") {
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify(buildMockStatusPayload(true)),
        });
        return;
      }
      if (parsed.pathname === "/api/rpc") {
        if (rpcFailNext) {
          rpcFailNext = false;
          await route.fulfill({
            status: 200,
            contentType: "application/json; charset=utf-8",
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              error: { code: -32002, message: "Solana Devnet RPC indisponível." },
            }),
          });
          return;
        }
        const rawBody = route.request().postData() ?? "{}";
        const body = JSON.parse(rawBody) as { id?: number; method?: string };
        expect(body.method).toBe("getLatestBlockhash");
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result: {
              context: { slot: 123456 },
              value: { blockhash: testBlockhash, lastValidBlockHeight: 999999 },
            },
          }),
        });
        return;
      }
      if (parsed.pathname === "/api/verify") {
        const rawBody = route.request().postData() ?? "{}";
        const body = JSON.parse(rawBody) as Record<string, unknown>;
        verifyPayloads.push(body);
        await route.fulfill({
          status: 200,
          contentType: "application/json; charset=utf-8",
          body: JSON.stringify({
            schema: "arkhe.verify.v2",
            network: "devnet",
            signature: String(body.signature ?? ""),
            verified: true,
            mode: "live",
            checkedAt: "2026-12-29T12:00:00.000Z",
            reason: "Recibo confirmado (confirmed) na Solana Devnet.",
          }),
        });
        return;
      }
      await route.continue();
    });

    await page.goto("/creator", { waitUntil: "domcontentloaded" });
    await expect(page.locator('[data-capability-status="AVAILABLE"]')).toBeVisible();

    // 1. Conectar carteira injetada apenas no teste
    await page.getByRole("button", { name: "Conectar carteira Solana" }).click();
    await expect(page.getByText(testPubkey, { exact: true })).toBeVisible();

    // 2. Preencher e revisar pré-assinatura
    const validSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    await page.getByLabel("Título do artefato:").fill("Atestação E2E Devnet");
    await page.getByLabel("Digest SHA-256 do conteúdo (64 hex):").fill(validSha256);
    await page.getByLabel("Nota técnica opcional (máx. 240 caracteres):").fill("Memo v2 hermético");
    await page.getByRole("button", { name: "Preparar revisão pré-assinatura" }).click();
    await expect(page.getByRole("status")).toContainText("Resumo pré-assinatura preparado");

    // 3. Fluxo negativo 1: carteira rejeita assinatura -> fail-closed sem chamar /api/verify
    await page.evaluate(() => {
      (window as unknown as Record<string, unknown>).__arkheTestWalletRejectNext = true;
    });
    await page.getByRole("button", { name: "Assinar e enviar Memo v2 (Solana Devnet)" }).click();
    await expect(page.getByRole("alert")).toContainText("Assinatura recusada pelo usuário");
    expect(verifyPayloads.length).toBe(0);

    // 4. Fluxo negativo 2: /api/rpc retorna erro JSON-RPC -> fail-closed sem chamar carteira nem /api/verify
    rpcFailNext = true;
    await page.getByRole("button", { name: "Assinar e enviar Memo v2 (Solana Devnet)" }).click();
    await expect(page.getByRole("alert")).toContainText("Solana Devnet RPC indisponível");
    expect(verifyPayloads.length).toBe(0);

    // 5. Fluxo positivo completo: getLatestBlockhash -> Memo v2 -> signAndSendTransaction -> POST /api/verify
    await page.getByRole("button", { name: "Assinar e enviar Memo v2 (Solana Devnet)" }).click();
    await expect(page.getByTestId("creator-receipt-status")).toHaveText("CONFIRMED_DEVNET");
    await expect(page.getByTestId("creator-receipt-tau")).toHaveText("disciplina tau: CONFIRMADO");
    await expect(page.getByTestId("creator-receipt-opid")).toContainText(/^OperationID: ARK-CRT-/);
    await expect(page.getByTestId("creator-latest-receipt")).toContainText(testSignature);
    expect(verifyPayloads.length).toBe(1);
    expect(verifyPayloads[0]).toEqual({ signature: testSignature, network: "devnet" });

    const sentTxs = await page.evaluate(
      () =>
        (window as unknown as {
          __arkheTestSentTxs: Array<{
            recentBlockhash: string;
            feePayer: string;
            programId: string;
            serializedLength: number;
          }>;
        }).__arkheTestSentTxs,
    );
    expect(sentTxs.length).toBe(1);
    expect(sentTxs[0].programId).toBe("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
    expect(sentTxs[0].recentBlockhash).toBe(testBlockhash);
    expect(sentTxs[0].feePayer).toBe(testPubkey);
    expect(sentTxs[0].serializedLength).toBeGreaterThan(100);

    const emittedOpId = await page.getByTestId("creator-receipt-opid").textContent();

    if (process.env.ARKHE_E2E_SCREENSHOTS && browserName === "chromium") {
      await page.screenshot({ path: "/tmp/e2e-functional-truth-creator-devnet.png", fullPage: true });
    }

    // 6. Persistência pós-reload em localStorage (arkhe.creator.receipts.v1)
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.getByTestId("creator-receipt-status")).toHaveText("CONFIRMED_DEVNET");
    await expect(page.getByTestId("creator-receipt-tau")).toHaveText("disciplina tau: CONFIRMADO");
    await expect(page.getByTestId("creator-receipt-opid")).toHaveText(emittedOpId ?? "");
    const storedRaw = await page.evaluate(() =>
      window.localStorage.getItem("arkhe.creator.receipts.v1"),
    );
    expect(storedRaw).not.toBeNull();
    expect(storedRaw).toContain(testSignature);
    expect(storedRaw).toContain('"epistemicTauLabelPtBr":"CONFIRMADO"');

    // 7. Exportação JSON via triggerJsonBlobDownload
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Exportar recibo JSON" }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/^arkhe-creator-receipt-ark-crt-.*\.json$/);

    const cspViolations = await page.evaluate(
      () => (window as InstrumentedWindow).__arkheFunctionalTruthCspViolations ?? [],
    );
    expect(externalRequests).toEqual([]);
    expect(cspViolations).toEqual([]);
    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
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
});
