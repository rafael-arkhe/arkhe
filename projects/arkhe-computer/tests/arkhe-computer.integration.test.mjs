import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { checkHtmlApp } from "../../../arkhe-ui/scripts/check-seo-onpage.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(PROJECT_ROOT, "..", "..");

const EXPECTED_REPOSITORIES = [
  {
    slug: "rafael-arkhe/arkhe",
    branch: "main",
    commit: "fbd2d3dd",
    latestPr: 1151,
  },
  {
    slug: "rafael-arkhe/arkhe-chain",
    branch: "main",
    commit: "6e05b732",
    latestPr: 3530,
  },
  {
    slug: "rafael-arkhe/arkhe-os",
    branch: "main",
    commit: "950215e4",
    latestPr: 437,
  },
  {
    slug: "rafael-arkhe/quadratic-agi",
    branch: "create-quadratic-agi-repo-10910192364603196741",
    commit: "70770de2",
    latestPr: 900,
  },
  {
    slug: "rafael-arkhe/rbb-arkhe",
    branch: "master",
    commit: "e0ecc1cb",
    latestPr: 71,
  },
];

function createMockReq({
  method = "GET",
  url = "/",
  query = {},
  headers = {},
  body = undefined,
} = {}) {
  return {
    method,
    url,
    query,
    headers: {
      host: "arkhe.computer",
      ...headers,
    },
    body,
  };
}

function createMockRes() {
  const headers = {};
  let statusCode = 200;
  let bodyText = "";
  let ended = false;

  const res = {
    get statusCode() {
      return statusCode;
    },
    set statusCode(code) {
      statusCode = code;
    },
    setHeader(name, value) {
      headers[String(name).toLowerCase()] = value;
    },
    getHeader(name) {
      return headers[String(name).toLowerCase()];
    },
    status(code) {
      statusCode = code;
      return res;
    },
    json(payload) {
      headers["content-type"] = "application/json; charset=utf-8";
      bodyText = JSON.stringify(payload);
      ended = true;
      return res;
    },
    send(payload) {
      bodyText = typeof payload === "string" ? payload : JSON.stringify(payload);
      ended = true;
      return res;
    },
    end(payload = "") {
      if (payload) {
        bodyText += String(payload);
      }
      ended = true;
      return res;
    },
    _dump() {
      return {
        statusCode,
        headers,
        bodyText,
        ended,
        json: bodyText ? JSON.parse(bodyText) : null,
      };
    },
  };

  return res;
}

function assertSecurityHeaders(headers) {
  assert.equal(headers["x-content-type-options"], "nosniff");
  assert.equal(headers["referrer-policy"], "strict-origin-when-cross-origin");
  assert.equal(headers["x-frame-options"], "DENY");
  assert.ok(
    typeof headers["permissions-policy"] === "string" &&
      headers["permissions-policy"].includes("camera=()"),
    "Permissions-Policy header must restrict browser capabilities",
  );
}

test("vercel.json enforces strict CSP, security headers, functions, and rewrites without legacy routes", () => {
  const vercelPath = path.join(PROJECT_ROOT, "vercel.json");
  const config = JSON.parse(fs.readFileSync(vercelPath, "utf8"));

  assert.equal(
    config.routes,
    undefined,
    "vercel.json must not mix legacy routes with headers/rewrites",
  );
  assert.equal(
    config.git?.deploymentEnabled,
    false,
    "vercel.json deve declarar git.deploymentEnabled: false para o modelo único de deploy via GitHub Actions (--prebuilt)",
  );
  assert.equal(
    config.ignoreCommand,
    undefined,
    "vercel.json não deve declarar ignoreCommand quando git.deploymentEnabled é false (evita configuração contraditória)",
  );
  assert.ok(config.functions?.["api/*.js"], "api/*.js function config must exist");
  assert.equal(config.functions["api/*.js"].maxDuration, 30);

  assert.ok(Array.isArray(config.headers) && config.headers.length > 0);
  const globalRule = config.headers.find((rule) => rule.source === "/(.*)");
  assert.ok(globalRule, "vercel.json must define headers for /(.*)");

  const headerMap = Object.fromEntries(
    globalRule.headers.map((entry) => [entry.key, entry.value]),
  );

  const csp = headerMap["Content-Security-Policy"] || "";
  assert.ok(!csp.includes("unsafe-eval"), "CSP must not allow unsafe-eval");
  assert.ok(
    !csp.includes("img-src 'self' data: https:"),
    "CSP img-src must not allow arbitrary https: origins",
  );
  for (const directive of [
    "default-src 'self'",
    "script-src 'self'",
    "script-src-attr 'none'",
    "img-src 'self' data:;",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
    "report-uri /api/csp-report",
    "report-to csp-endpoint",
    "upgrade-insecure-requests",
  ]) {
    assert.ok(csp.includes(directive), `CSP must include "${directive}"`);
  }
  assert.ok(
    !csp.includes("allow-duplicates"),
    "Content-Security-Policy não deve declarar allow-duplicates",
  );
  const trustedTypesDirective = csp
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("trusted-types "));
  assert.ok(
    trustedTypesDirective && !/\bdefault\b/i.test(trustedTypesDirective),
    "Content-Security-Policy não deve declarar política Trusted Types 'default'",
  );
  assert.equal(
    headerMap["Content-Security-Policy-Report-Only"],
    undefined,
    "Content-Security-Policy-Report-Only deve ser removido após promoção de Trusted Types para Enforce",
  );
  assert.equal(
    headerMap["Reporting-Endpoints"],
    'csp-endpoint="/api/csp-report"',
    'vercel.json deve declarar Reporting-Endpoints apontando para "/api/csp-report"',
  );

  assert.equal(headerMap["X-Content-Type-Options"], "nosniff");
  assert.equal(headerMap["Referrer-Policy"], "strict-origin-when-cross-origin");
  assert.equal(headerMap["X-Frame-Options"], "DENY");
  assert.equal(
    headerMap["Permissions-Policy"],
    "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  );
  assert.equal(
    headerMap["Strict-Transport-Security"],
    "max-age=63072000; includeSubDomains; preload",
  );

  assert.ok(Array.isArray(config.rewrites) && config.rewrites.length >= 2);
  const apiRewrite = config.rewrites.find((r) => r.source.startsWith("/api/"));
  const spaRewrite = config.rewrites.find((r) => r.destination === "/index.html");
  assert.ok(apiRewrite, "vercel.json must preserve /api/* routes");
  assert.ok(spaRewrite, "vercel.json must include SPA fallback to /index.html");
  assert.ok(
    !spaRewrite.source.startsWith("/api"),
    "SPA rewrite must not intercept /api/*",
  );
});

test("index.html and public assets satisfy fail-closed SEO on-page and PWA contract in pt-BR", () => {
  const indexHtmlPath = path.join(PROJECT_ROOT, "index.html");
  const robotsPath = path.join(PROJECT_ROOT, "public", "robots.txt");
  const sitemapPath = path.join(PROJECT_ROOT, "public", "sitemap.xml");
  const manifestPath = path.join(PROJECT_ROOT, "public", "manifest.webmanifest");
  const faviconPath = path.join(PROJECT_ROOT, "public", "favicon.svg");

  const seoReport = checkHtmlApp({
    name: "arkhe-computer",
    indexHtmlPath,
    robotsPath,
    sitemapPath,
    manifestPath,
    rootDir: PROJECT_ROOT,
  });

  assert.equal(
    seoReport.ok,
    true,
    `Falhas de SEO on-page em projects/arkhe-computer: ${seoReport.violations
      .map((v) => `[${v.code}] ${v.file}: ${v.message}`)
      .join("; ")}`,
  );

  const html = fs.readFileSync(indexHtmlPath, "utf8");
  assert.match(html, /<link\s+rel="canonical"\s+href="https:\/\/arkhe\.computer\/"/);
  assert.match(html, /property="og:url"\s+content="https:\/\/arkhe\.computer\/"/);
  assert.match(html, /property="og:site_name"/);
  assert.match(html, /name="twitter:title"/);
  assert.match(html, /name="twitter:description"/);
  assert.match(html, /<link\s+rel="icon"\s+type="image\/svg\+xml"\s+href="\/favicon\.svg"/);
  assert.match(html, /<meta\s+name="theme-color"/);
  assert.ok(fs.existsSync(faviconPath), "public/favicon.svg must exist");

  const robots = fs.readFileSync(robotsPath, "utf8");
  assert.match(robots, /^Sitemap:\s*https:\/\/arkhe\.computer\/sitemap\.xml\s*$/m);

  const sitemap = fs.readFileSync(sitemapPath, "utf8");
  assert.match(sitemap, /<loc>https:\/\/arkhe\.computer\/<\/loc>/);
  assert.match(sitemap, /<loc>https:\/\/arkhe\.computer\/usf<\/loc>/);

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.lang, "pt-BR");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.display, "standalone");
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length > 0);
});

test("lighthouserc.json enforces strict CWV and SEO budgets over ./dist", () => {
  const lhciPath = path.join(PROJECT_ROOT, "lighthouserc.json");
  assert.ok(fs.existsSync(lhciPath), "projects/arkhe-computer/lighthouserc.json must exist");

  const config = JSON.parse(fs.readFileSync(lhciPath, "utf8"));
  assert.equal(config.ci?.collect?.staticDistDir, "./dist");
  assert.ok(
    typeof config.ci?.collect?.settings?.chromeFlags === "string" &&
      config.ci.collect.settings.chromeFlags.includes("--no-sandbox"),
    "lighthouserc.json must configure headless Chrome flags with --no-sandbox for CI",
  );

  const assertions = config.ci?.assert?.assertions;
  assert.ok(assertions && typeof assertions === "object", "lighthouserc.json must define assertions");

  const lcp = assertions["largest-contentful-paint"];
  assert.ok(Array.isArray(lcp) && lcp[0] === "error", "LCP assertion must be fail-closed ('error')");
  assert.ok(
    typeof lcp[1]?.maxNumericValue === "number" && lcp[1].maxNumericValue <= 2500,
    "LCP budget must be <= 2500ms",
  );

  const cls = assertions["cumulative-layout-shift"];
  assert.ok(Array.isArray(cls) && cls[0] === "error", "CLS assertion must be fail-closed ('error')");
  assert.ok(
    typeof cls[1]?.maxNumericValue === "number" && cls[1].maxNumericValue <= 0.1,
    "CLS budget must be <= 0.1",
  );

  const fid = assertions["max-potential-fid"];
  assert.ok(
    Array.isArray(fid) && fid[0] === "error",
    "max-potential-fid assertion must be fail-closed ('error')",
  );
  assert.ok(
    typeof fid[1]?.maxNumericValue === "number" && fid[1].maxNumericValue <= 200,
    "max-potential-fid budget must be <= 200ms",
  );

  const seo = assertions["categories:seo"];
  assert.ok(
    Array.isArray(seo) && seo[0] === "error",
    "categories:seo assertion must be fail-closed ('error')",
  );
  assert.ok(
    typeof seo[1]?.minScore === "number" && seo[1].minScore >= 0.9,
    "categories:seo budget must be >= 0.9",
  );
});

test(".github/workflows/arkhe-computer-ci.yml couples projects/arkhe-computer to CI with least privilege and SHA-pinned actions", () => {
  const workflowPath = path.join(REPO_ROOT, ".github", "workflows", "arkhe-computer-ci.yml");
  assert.ok(
    fs.existsSync(workflowPath),
    ".github/workflows/arkhe-computer-ci.yml must exist",
  );

  const workflow = fs.readFileSync(workflowPath, "utf8");
  assert.match(
    workflow,
    /['"]?projects\/arkhe-computer\/\*\*['"]?/,
    "Workflow must filter paths on projects/arkhe-computer/**",
  );
  assert.match(
    workflow,
    /permissions:\s*\n\s+contents:\s*read/,
    "Workflow must declare permissions: contents: read",
  );
  assert.match(workflow, /^concurrency:/m, "Workflow must declare top-level concurrency");
  assert.match(workflow, /working-directory:\s*projects\/arkhe-computer/);
  assert.match(workflow, /\bnpm ci\b/);
  assert.match(workflow, /\bnpm test\b/);
  assert.match(workflow, /\bnpm run check:types\b/);
  assert.match(workflow, /\bnpm run build\b/);
  assert.match(workflow, /\bnpm run test:e2e:lint\b/);
  assert.match(workflow, /\bnpm run test:e2e\b/);
  assert.match(workflow, /\bnpm run check:lhci\b/);

  const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8"));
  assert.match(pkg.scripts?.["check:lhci"] || "", /lhci.*autorun/);

  const usesMatches = [...workflow.matchAll(/^\s*-?\s*uses:\s*([^\s#]+)/gm)];
  assert.ok(usesMatches.length >= 2, "Workflow must use actions/checkout and actions/setup-node");
  for (const [, target] of usesMatches) {
    if (!target.startsWith("./")) {
      assert.match(
        target,
        /@[0-9a-f]{40}$/,
        `External action "${target}" must be pinned to a 40-char commit SHA`,
      );
    }
  }
});

test("GET /api/overview returns arkhe.overview.v2 with exact 5 connected repos and updated chain gates", async () => {
  const { default: handler } = await import("../api/overview.js");
  const req = createMockReq({ method: "GET", url: "/api/overview" });
  const res = createMockRes();
  await handler(req, res);

  const out = res._dump();
  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.schema, "arkhe.overview.v2");
  assert.ok(out.json.checkedAt);
  assert.ok(Array.isArray(out.json.trustBoundaries) && out.json.trustBoundaries.length > 0);
  assert.equal(out.json.ecosystem.connectedRepositoriesCount, 5);
  assert.equal(out.json.ecosystem.repositories.length, 5);

  for (const expected of EXPECTED_REPOSITORIES) {
    const found = out.json.ecosystem.repositories.find((r) => r.slug === expected.slug);
    assert.ok(found, `Missing repository ${expected.slug}`);
    assert.equal(found.branch, expected.branch);
    assert.equal(found.commit, expected.commit);
    assert.equal(found.latestPr, expected.latestPr);
  }

  assert.equal(out.json.arkheChain.agiChecklist.passed, 48);
  assert.equal(out.json.arkheChain.agiChecklist.total, 48);
  assert.equal(out.json.arkheChain.agiChecklist.percentage, "100%");
  assert.equal(out.json.arkheChain.agiChecklist.o06Status, "VERIFIED");
  assert.equal(out.json.arkheChain.agiChecklist.freezeGate, "AUTHORIZED");
  assert.equal(out.json.arkheChain.rattleM1A.status, "NOT_FROZEN");
  assert.equal(out.json.arkheChain.rattleM1A.execution, "NOT_RUN");

  // Reject non-GET
  const badRes = createMockRes();
  await handler(createMockReq({ method: "POST", url: "/api/overview" }), badRes);
  assert.equal(badRes._dump().statusCode, 405);
});

test("GET /api/architecture supports layer, repo, and view filters without obsolete milestones", async () => {
  const { default: handler } = await import("../api/architecture.js");

  const fullRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/architecture?view=full",
      query: { view: "full" },
    }),
    fullRes,
  );
  const full = fullRes._dump();
  assert.equal(full.statusCode, 200);
  assertSecurityHeaders(full.headers);
  assert.equal(full.json.repositories.length, 5);
  assert.equal(full.json.view, "full");

  const serialized = JSON.stringify(full.json);
  assert.ok(!serialized.includes("076c9459"), "Must not contain obsolete commit 076c9459");
  assert.ok(!serialized.includes("2026-11-15"), "Must not contain obsolete latestA1 date 2026-11-15");
  assert.ok(!serialized.includes("#585"), "Must not list obsolete open PR #585");
  assert.ok(!serialized.includes("#586"), "Must not list obsolete open PR #586");
  assert.ok(!serialized.includes("#849"), "Must not list obsolete open PR #849");

  const repoRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/architecture?repo=rafael-arkhe/rbb-arkhe&view=summary",
      query: { repo: "rafael-arkhe/rbb-arkhe", view: "summary" },
    }),
    repoRes,
  );
  const filtered = repoRes._dump();
  assert.equal(filtered.statusCode, 200);
  assert.equal(filtered.json.repositories.length, 1);
  assert.equal(filtered.json.repositories[0].slug, "rafael-arkhe/rbb-arkhe");

  const invalidViewRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/architecture?view=invalid",
      query: { view: "invalid" },
    }),
    invalidViewRes,
  );
  assert.equal(invalidViewRes._dump().statusCode, 400);
});

test("GET /api/chain supports gate filter and offline skipLive without obsolete latestA1", async () => {
  const { default: handler } = await import("../api/chain.js");
  const res = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/chain?gate=logged&skipLive=true",
      query: { gate: "logged", skipLive: "true" },
    }),
    res,
  );

  const out = res._dump();
  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.gateFilter, "logged");
  assert.ok(Array.isArray(out.json.filteredGates) && out.json.filteredGates.length > 0);
  assert.ok(out.json.filteredGates.every((g) => g.status === "logged"));
  assert.equal(out.json.liveRepository.mode, "fallback");

  const serialized = JSON.stringify(out.json);
  assert.ok(!serialized.includes("latestA1"), "Must not contain obsolete latestA1 field");
  assert.ok(!serialized.includes("2026-11-15"), "Must not contain obsolete 2026-11-15 date");
  assert.ok(!serialized.includes("076c9459"), "Must not contain obsolete 076c9459 commit");

  const invalidGateRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/chain?gate=bogus&skipLive=true",
      query: { gate: "bogus", skipLive: "true" },
    }),
    invalidGateRes,
  );
  assert.equal(invalidGateRes._dump().statusCode, 400);
});

test("GET /api/spec returns ARKHE_API_SPEC with public cache headers", async () => {
  const { default: handler } = await import("../api/spec.js");
  const res = createMockRes();
  await handler(createMockReq({ method: "GET", url: "/api/spec" }), res);

  const out = res._dump();
  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.headers["cache-control"], "public, max-age=300, s-maxage=3600");
  assert.equal(out.json.schema, "arkhe.spec.v2");
  assert.ok(Array.isArray(out.json.endpoints) && out.json.endpoints.length >= 8);
  assert.ok(Array.isArray(out.json.trustBoundaries) && out.json.trustBoundaries.length > 0);
});

test("GET /api/status returns platform capabilities, 5 repositories, latencyMs, and graceful offline fallback", async () => {
  const { default: handler } = await import("../api/status.js");
  const res = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/status?skipLive=true",
      query: { skipLive: "true" },
    }),
    res,
  );

  const out = res._dump();
  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.architecture.repositoriesCount, 5);
  assert.ok(out.json.architecture.layersCount >= 4);
  assert.equal(out.json.arkheChain.agiChecklist.passed, 48);
  assert.equal(out.json.arkheChain.devnetRpc.mode, "offline_fallback");
  assert.equal(out.json.arkheChain.devnetRpc.latencyMs, null);
  assert.ok(
    Array.isArray(out.json.platform.capabilitiesRegistry) &&
      out.json.platform.capabilitiesRegistry.length >= 12,
    "GET /api/status must expose capabilitiesRegistry covering all 12 endpoints",
  );
  const govCap = out.json.platform.capabilitiesRegistry.find(
    (entry) => entry.endpoint === "/api/governance",
  );
  assert.ok(govCap, "capabilitiesRegistry must document /api/governance");
  assert.equal(govCap.status, "AVAILABLE");
  assert.equal(govCap.persistence, "stateless");
  const labCap = out.json.platform.capabilitiesRegistry.find(
    (entry) => entry.endpoint === "/api/lab",
  );
  assert.ok(labCap, "capabilitiesRegistry must document /api/lab");
  assert.equal(labCap.status, "AVAILABLE");
  assert.equal(labCap.persistence, "stateless");
  const cspCap = out.json.platform.capabilitiesRegistry.find(
    (entry) => entry.endpoint === "/api/csp-report",
  );
  assert.ok(cspCap, "capabilitiesRegistry must document /api/csp-report");
  assert.equal(cspCap.status, "DEGRADED");
  assert.equal(cspCap.persistence, "structured_log_only");
});

const VALID_TEST_ANCHOR_ROOT_HASH = crypto
  .createHash("sha256")
  .update("arkhe-chain-inspect-fixture-anchor-root")
  .digest("hex");
const VALID_TEST_BUNDLE_DIGEST_HEX = crypto
  .createHash("sha256")
  .update("arkhe-chain-inspect-fixture-bundle-digest")
  .digest("hex");
const VALID_TEST_PACKET_PAYLOAD_HASH = crypto
  .createHash("sha256")
  .update("arkhe-chain-inspect-fixture-packet-payload")
  .digest("hex");

const VALID_CHAIN_INSPECT_FIXTURES = {
  genesis: {
    chainId: "arkhe-chain-devnet-1",
    genesisTime: "2026-12-28T00:00:00.000Z",
    initialHeight: 0,
    validators: [{ id: "val-1", power: 100 }],
  },
  anchor: {
    id: "anchor-sample-1",
    epoch: 1,
    network: "devnet",
    rootHash: VALID_TEST_ANCHOR_ROOT_HASH,
  },
  bundle: {
    bundleId: "bundle-sample-1",
    version: "2.0.0",
    artifacts: [{ name: "anchor.json", kind: "anchor" }],
    digest: `sha256:${VALID_TEST_BUNDLE_DIGEST_HEX}`,
  },
  status: {
    nodeId: "node-sp-1",
    height: 1024,
    state: "healthy",
    checkedAt: "2026-12-28T12:00:00.000Z",
  },
  packet: {
    sequence: 1,
    sourceChannel: "channel-0",
    destinationChannel: "channel-1",
    payloadHash: VALID_TEST_PACKET_PAYLOAD_HASH,
  },
  lease: {
    leaseId: "lease-sample-1",
    holder: "validator-1",
    epoch: 1,
    expiresAt: "2026-12-29T00:00:00.000Z",
  },
};

test("POST /api/chain-inspect validates all 6 artifact kinds and fails closed on invalid input/method/size", async () => {
  const { default: handler } = await import("../api/chain-inspect.js");
  const { CHAIN_ARTIFACT_SCHEMAS, canonicalizeRfc8785Jcs } = await import(
    "../lib/ecosystem.js"
  );

  for (const kind of ["genesis", "anchor", "bundle", "status", "packet", "lease"]) {
    const payload = VALID_CHAIN_INSPECT_FIXTURES[kind];
    const res = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/chain-inspect",
        body: { kind, payload },
      }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 200, `kind=${kind} must succeed with valid schema`);
    assertSecurityHeaders(out.headers);
    assert.equal(out.json.kind, kind);
    assert.equal(out.json.valid, true);
    assert.equal(out.json.verdict, "VALID");
    assert.deepEqual(out.json.summary.missingRequiredKeys, []);
    assert.deepEqual(out.json.errors, []);
    assert.deepEqual(out.json.requiredKeysMissing, []);
    assert.deepEqual(out.json.summary.requiredKeysMissing, []);
    assert.match(out.json.operationId, /^chain-inspect-[0-9a-f-]+$/i);
    assert.match(out.json.summary.digestSha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(
      out.json.summary.requiredKeysPresent,
      [...CHAIN_ARTIFACT_SCHEMAS[kind].requiredKeys],
    );
    const expectedDigest = crypto
      .createHash("sha256")
      .update(`${kind}:${canonicalizeRfc8785Jcs(payload)}`)
      .digest("hex");
    assert.equal(out.json.summary.digestSha256, expectedDigest);
  }

  // Empty payload {} must fail closed for every kind -> 422 INVALID + missingRequiredKeys
  for (const kind of ["genesis", "anchor", "bundle", "status", "packet", "lease"]) {
    const emptyRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/chain-inspect",
        body: { kind, payload: {} },
      }),
      emptyRes,
    );
    const out = emptyRes._dump();
    assert.equal(out.statusCode, 422, `kind=${kind} must reject empty payload {} with 422`);
    assert.equal(out.json.valid, false);
    assert.equal(out.json.verdict, "INVALID");
    for (const reqField of CHAIN_ARTIFACT_SCHEMAS[kind].requiredKeys) {
      assert.ok(
        out.json.summary.missingRequiredKeys.includes(reqField),
        `kind=${kind} missingRequiredKeys must mention '${reqField}'`,
      );
    }
  }

  // Missing individual required field per kind -> 422 INVALID + missingRequiredKeys
  for (const kind of ["genesis", "anchor", "bundle", "status", "packet", "lease"]) {
    const basePayload = VALID_CHAIN_INSPECT_FIXTURES[kind];
    for (const missingField of CHAIN_ARTIFACT_SCHEMAS[kind].requiredKeys) {
      const incompletePayload = { ...basePayload };
      delete incompletePayload[missingField];
      const res = createMockRes();
      await handler(
        createMockReq({
          method: "POST",
          url: "/api/chain-inspect",
          body: { kind, payload: incompletePayload },
        }),
        res,
      );
      const out = res._dump();
      assert.equal(
        out.statusCode,
        422,
        `kind=${kind} missing '${missingField}' must fail closed with 422`,
      );
      assert.equal(out.json.valid, false);
      assert.equal(out.json.verdict, "INVALID");
      assert.ok(out.json.summary.missingRequiredKeys.includes(missingField));
    }
  }

  // Invalid field types/values -> 422 INVALID
  const invalidTypeCases = [
    {
      kind: "genesis",
      payload: {
        chainId: "   ",
        genesisTime: "2026-12-28T00:00:00.000Z",
        initialHeight: 0,
        validators: [{ id: "v1" }],
      },
    },
    {
      kind: "anchor",
      payload: { id: "a1", epoch: -1, network: "devnet", rootHash: VALID_TEST_ANCHOR_ROOT_HASH },
    },
    {
      kind: "anchor",
      payload: { id: "a1", epoch: 1.5, network: "devnet", rootHash: VALID_TEST_ANCHOR_ROOT_HASH },
    },
    {
      kind: "bundle",
      payload: { bundleId: "b1", version: "1.0.0", artifacts: [], digest: VALID_TEST_BUNDLE_DIGEST_HEX },
    },
    {
      kind: "status",
      payload: {
        nodeId: "s1",
        height: 1,
        state: "",
        checkedAt: "2026-12-28T00:00:00.000Z",
      },
    },
    {
      kind: "packet",
      payload: {
        sequence: "1",
        sourceChannel: "ch-a",
        destinationChannel: "ch-b",
        payloadHash: VALID_TEST_PACKET_PAYLOAD_HASH,
      },
    },
    {
      kind: "lease",
      payload: { leaseId: "l1", holder: "h1", epoch: 1, expiresAt: null },
    },
  ];
  for (const invalidCase of invalidTypeCases) {
    const res = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/chain-inspect",
        body: invalidCase,
      }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 422, `kind=${invalidCase.kind} must reject invalid field type`);
    assert.equal(out.json.valid, false);
    assert.equal(out.json.verdict, "INVALID");
    assert.ok(Array.isArray(out.json.errors) && out.json.errors.length > 0);
  }

  // Digest MUST be sensitive to nested properties (RFC 8785 JCS full canonicalization)
  const nestedResA = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "anchor",
        payload: {
          id: "anchor-nested",
          epoch: 48,
          network: "devnet",
          rootHash: VALID_TEST_ANCHOR_ROOT_HASH,
          metadata: { signer: "alice", proof: { leaf: "hash-a" } },
        },
      },
    }),
    nestedResA,
  );
  const nestedResB = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "anchor",
        payload: {
          id: "anchor-nested",
          epoch: 48,
          network: "devnet",
          rootHash: VALID_TEST_ANCHOR_ROOT_HASH,
          metadata: { signer: "alice", proof: { leaf: "hash-b" } },
        },
      },
    }),
    nestedResB,
  );
  const nestedResAReordered = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "anchor",
        payload: {
          network: "devnet",
          metadata: { proof: { leaf: "hash-a" }, signer: "alice" },
          rootHash: VALID_TEST_ANCHOR_ROOT_HASH,
          epoch: 48,
          id: "anchor-nested",
        },
      },
    }),
    nestedResAReordered,
  );
  assert.equal(nestedResA._dump().statusCode, 200);
  assert.equal(nestedResB._dump().statusCode, 200);
  assert.equal(nestedResAReordered._dump().statusCode, 200);
  assert.notEqual(
    nestedResA._dump().json.summary.digestSha256,
    nestedResB._dump().json.summary.digestSha256,
    "digestSha256 must change when nested property values change",
  );
  assert.equal(
    nestedResA._dump().json.summary.digestSha256,
    nestedResAReordered._dump().json.summary.digestSha256,
    "digestSha256 must be invariant to key order at root and nested levels (RFC 8785 JCS)",
  );

  // Digest MUST be sensitive to object properties inside arrays (e.g. bundle.artifacts)
  const bundleItemsA = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "bundle",
        payload: {
          bundleId: "b-arr",
          version: "2.0.0",
          artifacts: [{ hash: "aaa", weight: 1 }],
          digest: VALID_TEST_BUNDLE_DIGEST_HEX,
        },
      },
    }),
    bundleItemsA,
  );
  const bundleItemsB = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "bundle",
        payload: {
          bundleId: "b-arr",
          version: "2.0.0",
          artifacts: [{ hash: "bbb", weight: 1 }],
          digest: VALID_TEST_BUNDLE_DIGEST_HEX,
        },
      },
    }),
    bundleItemsB,
  );
  assert.equal(bundleItemsA._dump().statusCode, 200);
  assert.equal(bundleItemsB._dump().statusCode, 200);
  assert.notEqual(
    bundleItemsA._dump().json.summary.digestSha256,
    bundleItemsB._dump().json.summary.digestSha256,
    "digestSha256 must change when properties of objects inside arrays change",
  );

  // Non-finite numbers in nested payload fail closed via RFC 8785 JCS -> 422 INVALID
  const { inspectChainArtifact } = await import("../lib/ecosystem.js");
  const nonFiniteResult = inspectChainArtifact({
    kind: "anchor",
    payload: {
      id: "a-nan",
      epoch: 1,
      network: "devnet",
      rootHash: VALID_TEST_ANCHOR_ROOT_HASH,
      extra: { score: Number.NaN },
    },
  });
  assert.equal(nonFiniteResult.ok, true);
  assert.equal(nonFiniteResult.status, 422);
  assert.equal(nonFiniteResult.data.valid, false);
  assert.equal(nonFiniteResult.data.verdict, "INVALID");

  // /chain route mounts interactive ChainWorkbench backed by POST /api/chain-inspect
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  assert.match(
    appSource,
    /case\s+"\/chain":[\s\S]*?<ChainWorkbench\s*\/>/,
    "/chain route must mount ChainWorkbench backed by POST /api/chain-inspect",
  );

  // Invalid kind -> 400
  const invalidKindRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: { kind: "unknown", payload: {} },
    }),
    invalidKindRes,
  );
  assert.equal(invalidKindRes._dump().statusCode, 400);

  // Malformed JSON string -> 400
  const badJsonRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: "{bad-json",
    }),
    badJsonRes,
  );
  assert.equal(badJsonRes._dump().statusCode, 400);

  // Non-POST -> 405
  const getRes = createMockRes();
  await handler(createMockReq({ method: "GET", url: "/api/chain-inspect" }), getRes);
  assert.equal(getRes._dump().statusCode, 405);

  // Oversized > 65536 bytes -> 413
  const oversizedRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: JSON.stringify({ kind: "bundle", payload: { blob: "x".repeat(70000) } }),
    }),
    oversizedRes,
  );
  assert.equal(oversizedRes._dump().statusCode, 413);

  // Cross-origin -> 403
  const crossOriginRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      headers: { origin: "https://evil.example" },
      body: { kind: "genesis", payload: { id: "g1" } },
    }),
    crossOriginRes,
  );
  assert.equal(crossOriginRes._dump().statusCode, 403);
  assert.equal(crossOriginRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // Cross-origin with spoofed x-forwarded-host -> 403 CROSS_ORIGIN_FORBIDDEN
  const spoofedHostRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      headers: {
        origin: "https://evil.example",
        "x-forwarded-host": "evil.example",
      },
      body: { kind: "genesis", payload: { id: "g1" } },
    }),
    spoofedHostRes,
  );
  assert.equal(spoofedHostRes._dump().statusCode, 403);
  assert.equal(spoofedHostRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // HTTP downgrade on canonical host -> 403 CROSS_ORIGIN_FORBIDDEN
  const httpDowngradeRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      headers: { origin: "http://arkhe.computer" },
      body: { kind: "genesis", payload: { id: "g1" } },
    }),
    httpDowngradeRes,
  );
  assert.equal(httpDowngradeRes._dump().statusCode, 403);
  assert.equal(httpDowngradeRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // Duplicate JSON key at top level (F0.1) -> 400 DUPLICATE_JSON_KEY
  const dupKeyRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: '{"kind":"genesis","kind":"anchor","payload":{"id":"g1"}}',
    }),
    dupKeyRes,
  );
  assert.equal(dupKeyRes._dump().statusCode, 400);
  assert.equal(dupKeyRes._dump().json.error.code, "DUPLICATE_JSON_KEY");

  // Duplicate JSON key in nested payload (F0.1) -> 400 DUPLICATE_JSON_KEY
  const nestedDupKeyRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: '{"kind":"genesis","payload":{"id":"g1","id":"g2"}}',
    }),
    nestedDupKeyRes,
  );
  assert.equal(nestedDupKeyRes._dump().statusCode, 400);
  assert.equal(nestedDupKeyRes._dump().json.error.code, "DUPLICATE_JSON_KEY");
});

test("GET /api/verify and POST /api/rpc fail closed on cross-origin, non-devnet, disallowed methods, and oversized payloads", async () => {
  const { default: verifyHandler } = await import("../api/verify.js");
  const { default: rpcHandler } = await import("../api/rpc.js");

  // verify: reject non-devnet
  const badNetRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "GET",
      url: "/api/verify?signature=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp&network=mainnet-beta",
      query: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "mainnet-beta",
      },
    }),
    badNetRes,
  );
  assert.equal(badNetRes._dump().statusCode, 400);

  // verify: reject cross-origin
  const verifyCrossRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "GET",
      url: "/api/verify?signature=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp&skipLive=true",
      headers: { origin: "https://attacker.example" },
      query: { signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", skipLive: "true" },
    }),
    verifyCrossRes,
  );
  assert.equal(verifyCrossRes._dump().statusCode, 403);
  assert.equal(verifyCrossRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // verify: reject cross-origin even with spoofed x-forwarded-host
  const verifySpoofedHostRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "GET",
      url: "/api/verify?signature=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp&skipLive=true",
      headers: {
        origin: "https://evil.example",
        "x-forwarded-host": "evil.example",
      },
      query: { signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", skipLive: "true" },
    }),
    verifySpoofedHostRes,
  );
  assert.equal(verifySpoofedHostRes._dump().statusCode, 403);
  assert.equal(verifySpoofedHostRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // verify: reject HTTP downgrade on canonical host
  const verifyHttpDowngradeRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "GET",
      url: "/api/verify?signature=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp&skipLive=true",
      headers: { origin: "http://arkhe.computer" },
      query: { signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", skipLive: "true" },
    }),
    verifyHttpDowngradeRes,
  );
  assert.equal(verifyHttpDowngradeRes._dump().statusCode, 403);
  assert.equal(verifyHttpDowngradeRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // verify: offline fallback succeeds with fail-closed verified: false on HTTPS canonical origin
  const verifyOfflineRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "GET",
      url: "/api/verify?signature=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp&network=devnet&skipLive=true",
      headers: { origin: "https://arkhe.computer" },
      query: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "devnet",
        skipLive: "true",
      },
    }),
    verifyOfflineRes,
  );
  assert.equal(verifyOfflineRes._dump().statusCode, 200);
  assert.equal(verifyOfflineRes._dump().json.verified, false);
  assert.equal(verifyOfflineRes._dump().json.network, "devnet");

  // rpc: reject disallowed method
  const disallowedRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      body: { jsonrpc: "2.0", id: 1, method: "sendTransaction", params: [] },
    }),
    disallowedRpcRes,
  );
  assert.equal(disallowedRpcRes._dump().statusCode, 403);

  // rpc: reject non-devnet network
  const nonDevnetRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      body: { jsonrpc: "2.0", id: 1, method: "getHealth", network: "mainnet-beta" },
    }),
    nonDevnetRpcRes,
  );
  assert.equal(nonDevnetRpcRes._dump().statusCode, 400);

  // rpc: reject payload > 12KB
  const bigRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "getHealth",
        params: ["a".repeat(13000)],
      }),
    }),
    bigRpcRes,
  );
  assert.equal(bigRpcRes._dump().statusCode, 413);

  // rpc: reject cross-origin
  const crossRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      headers: { origin: "https://evil.example" },
      body: { jsonrpc: "2.0", id: 1, method: "getHealth" },
    }),
    crossRpcRes,
  );
  assert.equal(crossRpcRes._dump().statusCode, 403);
  assert.equal(crossRpcRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // rpc: reject cross-origin with spoofed x-forwarded-host
  const spoofedRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      headers: {
        origin: "https://evil.example",
        "x-forwarded-host": "evil.example",
      },
      body: { jsonrpc: "2.0", id: 1, method: "getHealth" },
    }),
    spoofedRpcRes,
  );
  assert.equal(spoofedRpcRes._dump().statusCode, 403);
  assert.equal(spoofedRpcRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // rpc: reject HTTP downgrade on canonical host
  const httpDowngradeRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      headers: { origin: "http://arkhe.computer" },
      body: { jsonrpc: "2.0", id: 1, method: "getHealth" },
    }),
    httpDowngradeRpcRes,
  );
  assert.equal(httpDowngradeRpcRes._dump().statusCode, 403);
  assert.equal(httpDowngradeRpcRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // rpc: reject duplicate JSON keys including Unicode-escaped duplicate (F0.1)
  const dupRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      body: '{"jsonrpc":"2.0","id":1,"method":"getHealth","\\u006dethod":"sendTransaction"}',
    }),
    dupRpcRes,
  );
  assert.equal(dupRpcRes._dump().statusCode, 400);
  assert.equal(dupRpcRes._dump().json.error.code, "DUPLICATE_JSON_KEY");

  // rpc: allow local HTTP origin when host is local (non-regression)
  const localRpcRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc?skipLive=true",
      headers: { origin: "http://localhost:5173", host: "localhost:4173" },
      query: { skipLive: "true" },
      body: '{"jsonrpc":"2.0","id":1,"method":"getHealth","params":[{"note":"{\\"a\\":1,\\"a\\":2}"}]}',
    }),
    localRpcRes,
  );
  assert.equal(localRpcRes._dump().statusCode, 200);
});

test("GET /api/usf returns UsfAcMatrixTelemetryV1 with AC-01..AC-16, 25/25 labs, 48/48 AGI checklist, fail-closed authority state, filters, and 403/405 guards", async () => {
  const { default: handler } = await import("../api/usf.js");

  const res = createMockRes();
  await handler(createMockReq({ method: "GET", url: "/api/usf" }), res);
  const out = res._dump();

  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.schema, "arkhe.usf.v1");
  assert.equal(out.json.contractVersion, "usf-p7-contract/v1");
  assert.equal(out.json.specId, "USF-P7-UNIFIED-STUDIO");
  assert.equal(out.json.phases, "F0-F12");

  // Estado fail-closed explícito de autoridade
  assert.equal(out.json.authorityBanner.security_authority_label, "Sem autoridade de segurança");
  assert.equal(out.json.authorityBanner.policy_authority_id, "USF-FND-003");
  assert.equal(out.json.authorityBanner.freeze_gate_status, "NOT_AUTHORIZED");
  assert.equal(out.json.authorityBanner.freeze_gate_label, "FREEZE_GATE: NOT_AUTHORIZED");
  assert.equal(out.json.authorityBanner.read_only_portal, true);
  assert.equal(out.json.failClosedPolicy.ui_has_security_authority, false);
  assert.equal(out.json.failClosedPolicy.allow_freeze_gate_override, false);
  assert.equal(out.json.failClosedPolicy.require_independent_c5_verifier, true);
  assert.equal(out.json.failClosedPolicy.epistemic_tau_when_not_authorized, "HOLD");

  // Checklist AGI Verificável 48/48 (100%, O-06: VERIFIED)
  assert.equal(out.json.agiChecklist.passed, 48);
  assert.equal(out.json.agiChecklist.total, 48);
  assert.equal(out.json.agiChecklist.percentage, "100%");
  assert.equal(out.json.agiChecklist.o06Status, "VERIFIED");
  assert.equal(out.json.agiChecklist.portalFreezeGate, "FREEZE_GATE: NOT_AUTHORIZED");

  // Schema UsfAcMatrixTelemetryV1 + 16 portões AC-01..AC-16 + 25/25 labs LAB-01..LAB-25
  const telemetry = out.json.telemetry;
  assert.equal(telemetry.schema_version, "usf.telemetry.ac-matrix.v1");
  const measuredMs = Date.parse(telemetry.measured_at_utc);
  const checkedMs = Date.parse(out.json.checkedAt);
  const liveAgeMs = checkedMs - measuredMs;
  const expectedFreshnessStatus =
    !Number.isFinite(liveAgeMs) || liveAgeMs < 0
      ? "FAIL_CLOSED_INVALID"
      : liveAgeMs > telemetry.max_age_seconds * 1000
        ? "FAIL_CLOSED_EXPIRED"
        : "UNAVAILABLE";
  assert.equal(telemetry.status, expectedFreshnessStatus);
  assert.equal(
    out.json.epistemicTauLabelPtBr,
    expectedFreshnessStatus === "UNAVAILABLE" ? "NÃO ENCONTRADO" : "HIPÓTESE",
  );
  assert.equal(telemetry.normative_gates.freeze_gate, "FREEZE_GATE: NOT_AUTHORIZED");
  assert.ok(telemetry.normative_gates.authority_notice.includes("Sem autoridade de segurança"));
  assert.equal(telemetry.normative_gates.policy_authority_ref, "USF-FND-003");
  assert.match(telemetry.jcs_sha256, /^sha256:[0-9a-f]{64}$/);
  assert.equal(
    telemetry.jcs_sha256,
    independentJcsSha256(telemetry),
    "GET /api/usf telemetry.jcs_sha256 must match independent RFC 8785 JCS SHA-256",
  );

  // Sem artefato assinado fresco dentro do TTL, GET /api/usf falha fechado:
  // 0 passed_ac_gates, 0 verified_labs, UNKNOWN / STALE_UNVERIFIED e digests null (UNAVAILABLE)
  assert.equal(telemetry.ac_gates.length, 16);
  assert.equal(telemetry.ac_gates[0].ac_id, "AC-01");
  assert.equal(telemetry.ac_gates[15].ac_id, "AC-16");
  assert.equal(out.json.summary.total_ac_gates, 16);
  assert.equal(out.json.summary.passed_ac_gates, 0);
  assert.ok(
    telemetry.ac_gates.every(
      (g) =>
        g.verdict === "UNKNOWN" &&
        g.evidence_digest === null &&
        g.digest_source === null &&
        g.evidence_status === "UNAVAILABLE",
    ),
    "Sob telemetria expirada/indisponível, todos os portões AC devem ser rebaixados para UNKNOWN sem digest sintético",
  );

  assert.equal(telemetry.labs.length, 25);
  assert.equal(telemetry.labs[0].lab_id, "LAB-01");
  assert.equal(telemetry.labs[24].lab_id, "LAB-25");
  assert.equal(out.json.summary.total_labs, 25);
  assert.equal(out.json.summary.verified_labs, 0);
  assert.ok(
    telemetry.labs.every(
      (l) =>
        l.epistemic_claim === "STALE_UNVERIFIED" &&
        l.verdict === "UNKNOWN" &&
        l.probe_digest === null &&
        l.digest_source === null &&
        l.evidence_status === "UNAVAILABLE",
    ),
    "Sob telemetria expirada/indisponível, todos os laboratórios devem ser rebaixados para STALE_UNVERIFIED / UNKNOWN",
  );

  // Separação explícita live_verification vs historical_snapshot
  assert.equal(out.json.live_verification.status, "UNKNOWN");
  assert.equal(out.json.live_verification.passed_ac_gates, 0);
  assert.equal(out.json.live_verification.verified_labs, 0);
  assert.equal(out.json.live_verification.live_evidence_digests_present, 0);
  assert.equal(out.json.live_verification.live_probe_digests_present, 0);
  assert.equal(out.json.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(out.json.historical_snapshot.total_ac_gates, 16);
  assert.equal(out.json.historical_snapshot.total_labs, 25);

  // Filtro por gate=AC-06
  const gateRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/usf?gate=AC-06",
      query: { gate: "AC-06" },
    }),
    gateRes,
  );
  const gateOut = gateRes._dump();
  assert.equal(gateOut.statusCode, 200);
  assert.equal(gateOut.json.filters.gate, "AC-06");
  assert.equal(gateOut.json.filteredGates.length, 1);
  assert.equal(gateOut.json.filteredGates[0].ac_id, "AC-06");
  assert.equal(gateOut.json.filteredGates[0].verdict, "UNKNOWN");

  // Filtro por status=PASS sob telemetria expirada não deve retornar portões falsamente PASS
  const statusRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/usf?status=PASS",
      query: { status: "PASS" },
    }),
    statusRes,
  );
  const statusOut = statusRes._dump();
  assert.equal(statusOut.statusCode, 200);
  assert.equal(statusOut.json.filters.status, "PASS");
  assert.equal(statusOut.json.filteredGates.length, 0);
  assert.equal(statusOut.json.filteredLabs.length, 0);

  // Filtro por status=UNKNOWN retorna todos os portões e laboratórios rebaixados
  const unknownRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/usf?status=UNKNOWN",
      query: { status: "UNKNOWN" },
    }),
    unknownRes,
  );
  const unknownOut = unknownRes._dump();
  assert.equal(unknownOut.statusCode, 200);
  assert.equal(unknownOut.json.filters.status, "UNKNOWN");
  assert.equal(unknownOut.json.filteredGates.length, 16);
  assert.equal(unknownOut.json.filteredLabs.length, 25);

  // Filtro inválido (fail-closed -> HTTP 400)
  const badGateRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/usf?gate=AC-99",
      query: { gate: "AC-99" },
    }),
    badGateRes,
  );
  assert.equal(badGateRes._dump().statusCode, 400);

  const badStatusRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/usf?status=BOGUS",
      query: { status: "BOGUS" },
    }),
    badStatusRes,
  );
  assert.equal(badStatusRes._dump().statusCode, 400);

  // Cross-origin bloqueado (HTTP 403)
  const crossRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/usf",
      headers: { origin: "https://evil.example" },
    }),
    crossRes,
  );
  assert.equal(crossRes._dump().statusCode, 403);

  // Método não permitido (HTTP 405)
  const postRes = createMockRes();
  await handler(createMockReq({ method: "POST", url: "/api/usf" }), postRes);
  assert.equal(postRes._dump().statusCode, 405);
});

test("USF P7 route /usf and /api/usf are wired in frontend router, /api/spec, and /api/overview", async () => {
  const { default: specHandler } = await import("../api/spec.js");
  const { default: overviewHandler } = await import("../api/overview.js");

  const specRes = createMockRes();
  await specHandler(createMockReq({ method: "GET", url: "/api/spec" }), specRes);
  const specOut = specRes._dump();
  assert.equal(specOut.statusCode, 200);
  const specUsfEndpoint = specOut.json.endpoints.find((ep) => ep.path === "/api/usf");
  assert.ok(specUsfEndpoint, "/api/spec must list /api/usf");
  assert.equal(specUsfEndpoint.method, "GET");
  assert.equal(specUsfEndpoint.failClosed, true);

  const overviewRes = createMockRes();
  await overviewHandler(createMockReq({ method: "GET", url: "/api/overview" }), overviewRes);
  const overviewOut = overviewRes._dump();
  assert.equal(overviewOut.statusCode, 200);
  const overviewUsfEndpoint = overviewOut.json.endpoints.find((ep) => ep.path === "/api/usf");
  assert.ok(overviewUsfEndpoint, "/api/overview must list /api/usf");
  assert.equal(overviewOut.json.usfP7?.freezeGate, "FREEZE_GATE: NOT_AUTHORIZED");
  assert.equal(overviewOut.json.usfP7?.securityAuthorityLabel, "Sem autoridade de segurança");

  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  assert.match(appSource, /path:\s*"\/usf"/, "src/App.tsx navigation must expose /usf");
  assert.match(appSource, /case\s+"\/usf":/, "src/App.tsx router must handle /usf");
});

function independentRfc8785Jcs(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("RFC 8785 JCS forbids non-finite numbers");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value
      .map((item) =>
        item === undefined || typeof item === "function" || typeof item === "symbol"
          ? "null"
          : independentRfc8785Jcs(item),
      )
      .join(",")}]`;
  }
  if (typeof value === "object") {
    if (typeof value.toJSON === "function") {
      return independentRfc8785Jcs(value.toJSON());
    }
    const keys = Object.keys(value)
      .filter((key) => {
        const entry = value[key];
        return entry !== undefined && typeof entry !== "function" && typeof entry !== "symbol";
      })
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${independentRfc8785Jcs(value[key])}`)
      .join(",")}}`;
  }
  throw new TypeError(`Unsupported value type for RFC 8785 JCS: ${typeof value}`);
}

function independentJcsSha256(telemetry) {
  const { jcs_sha256: _ignored, ...payloadWithoutDigest } = telemetry;
  const canonical = independentRfc8785Jcs(payloadWithoutDigest);
  return `sha256:${crypto.createHash("sha256").update(canonical).digest("hex")}`;
}

function createSignedUsfArtifactFixture({
  measuredAtUtc = "2026-12-28T00:00:00.000Z",
  maxAgeSeconds = 900,
  manifestId = "usf-manifest-test-fixture-v1",
} = {}) {
  const ac_gates = Array.from({ length: 16 }, (_, idx) => {
    const ac_id = `AC-${String(idx + 1).padStart(2, "0")}`;
    const artifactBytes = Buffer.from(`verified-artifact-bytes:${manifestId}:${ac_id}`, "utf8");
    return {
      ac_id,
      verdict: "PASS",
      evidence_digest: `sha256:${crypto.createHash("sha256").update(artifactBytes).digest("hex")}`,
    };
  });
  const labs = Array.from({ length: 25 }, (_, idx) => {
    const lab_id = `LAB-${String(idx + 1).padStart(2, "0")}`;
    const probeBytes = Buffer.from(`verified-probe-bytes:${manifestId}:${lab_id}`, "utf8");
    return {
      lab_id,
      implemented: true,
      epistemic_claim: "VERIFIED",
      verdict: "PASS",
      probe_digest: `sha256:${crypto.createHash("sha256").update(probeBytes).digest("hex")}`,
    };
  });
  const base = {
    schema_version: "usf.telemetry.ac-matrix.v1",
    manifest_id: manifestId,
    measured_at_utc: measuredAtUtc,
    max_age_seconds: maxAgeSeconds,
    signature: {
      algorithm: "Ed25519",
      key_id: "usf-fnd-003-test-key",
      value: "ed25519:fixture-signature-verified-artifact",
    },
    ac_gates,
    labs,
  };
  return {
    ...base,
    jcs_sha256: `sha256:${crypto
      .createHash("sha256")
      .update(independentRfc8785Jcs(base), "utf8")
      .digest("hex")}`,
  };
}

test("buildUsfView enforces honest contract_snapshot boundary, FAIL_CLOSED_EXPIRED freshness, real signed artifact FRESH path, and RFC 8785 JCS jcs_sha256", async () => {
  const { buildUsfView, USF_AC_MATRIX_TELEMETRY_V1, USF_P7_CONTRACT_VERSION, SNAPSHOT_DATE } =
    await import("../lib/ecosystem.js");

  const artifact = createSignedUsfArtifactFixture({
    measuredAtUtc: USF_AC_MATRIX_TELEMETRY_V1.measured_at_utc,
    maxAgeSeconds: USF_AC_MATRIX_TELEMETRY_V1.max_age_seconds,
  });
  const measuredAtMs = Date.parse(artifact.measured_at_utc);
  const maxAgeMs = artifact.max_age_seconds * 1000;

  // 0. Default buildUsfView outside TTL -> FAIL_CLOSED_EXPIRED + DEGRADED
  const defaultView = buildUsfView({ nowMs: Date.parse("2026-12-29T12:00:00.000Z") });
  assert.equal(defaultView.ok, true);
  assert.equal(defaultView.data.dataMode, "contract_snapshot");
  assert.equal(defaultView.data.dataBoundary, "DEGRADED");
  assert.equal(defaultView.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(defaultView.data.telemetry.measured_at_utc, USF_AC_MATRIX_TELEMETRY_V1.measured_at_utc);
  assert.equal(
    defaultView.data.telemetry.jcs_sha256,
    independentJcsSha256(defaultView.data.telemetry),
  );

  // 1. Fresh boundary WITH real signed artifact -> FRESH + LIVE_VERIFIED + verified counters + verified_artifact digests
  const freshNowMs = measuredAtMs + maxAgeMs;
  const freshView = buildUsfView({ nowMs: freshNowMs, artifact });
  assert.equal(freshView.ok, true);
  assert.equal(freshView.data.checkedAt, new Date(freshNowMs).toISOString());
  assert.equal(freshView.data.telemetry.status, "FRESH");
  assert.equal(freshView.data.dataBoundary, "LIVE_VERIFIED");
  assert.equal(freshView.data.summary.passed_ac_gates, 16);
  assert.equal(freshView.data.summary.verified_labs, 25);
  assert.equal(freshView.data.summary.stale_snapshot_passed_ac_gates, null);
  assert.ok(
    freshView.data.telemetry.ac_gates.every(
      (g) =>
        g.verdict === "PASS" &&
        g.digest_source === "verified_artifact" &&
        g.evidence_status === "VERIFIED" &&
        /^sha256:[0-9a-f]{64}$/.test(g.evidence_digest ?? ""),
    ),
  );
  assert.ok(
    freshView.data.telemetry.labs.every(
      (l) =>
        l.epistemic_claim === "VERIFIED" &&
        l.verdict === "PASS" &&
        l.digest_source === "verified_artifact" &&
        l.evidence_status === "VERIFIED" &&
        /^sha256:[0-9a-f]{64}$/.test(l.probe_digest ?? ""),
    ),
  );
  assert.equal(
    freshView.data.telemetry.jcs_sha256,
    independentJcsSha256(freshView.data.telemetry),
    "Fresh telemetry jcs_sha256 must match independent RFC 8785 JCS SHA-256",
  );
  // 2. Without real artifact even inside TTL -> UNAVAILABLE (fail-closed, zero synthetic digests)
  const noArtifactView = buildUsfView({ nowMs: freshNowMs, artifact: null });
  assert.equal(noArtifactView.ok, true);
  assert.equal(noArtifactView.data.telemetry.status, "UNAVAILABLE");
  assert.equal(noArtifactView.data.summary.passed_ac_gates, 0);
  assert.equal(noArtifactView.data.summary.verified_labs, 0);
  assert.ok(
    noArtifactView.data.telemetry.ac_gates.every(
      (g) => g.evidence_digest === null && g.evidence_status === "UNAVAILABLE" && g.verdict === "UNKNOWN",
    ),
  );

  // 3. Expired by 1ms (nowMs - measured_at_utc > max_age_seconds * 1000) -> FAIL_CLOSED_EXPIRED with full downgrade
  const expiredBoundaryNowMs = measuredAtMs + maxAgeMs + 1;
  const expiredBoundaryView = buildUsfView({ nowMs: expiredBoundaryNowMs, artifact });
  assert.equal(expiredBoundaryView.ok, true);
  assert.equal(expiredBoundaryView.data.checkedAt, new Date(expiredBoundaryNowMs).toISOString());
  assert.equal(expiredBoundaryView.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(expiredBoundaryView.data.summary.passed_ac_gates, 0);
  assert.equal(expiredBoundaryView.data.summary.verified_labs, 0);
  assert.equal(expiredBoundaryView.data.summary.stale_snapshot_passed_ac_gates, 16);
  assert.equal(expiredBoundaryView.data.summary.stale_snapshot_verified_labs, 25);
  assert.ok(
    expiredBoundaryView.data.telemetry.labs.every(
      (l) =>
        l.epistemic_claim === "STALE_UNVERIFIED" &&
        l.verdict === "UNKNOWN" &&
        l.probe_digest === null &&
        l.evidence_status === "UNAVAILABLE",
    ),
  );
  assert.ok(
    expiredBoundaryView.data.telemetry.ac_gates.every(
      (g) => g.verdict === "UNKNOWN" && g.evidence_digest === null && g.evidence_status === "UNAVAILABLE",
    ),
  );
  assert.equal(
    expiredBoundaryView.data.telemetry.jcs_sha256,
    independentJcsSha256(expiredBoundaryView.data.telemetry),
    "Expired telemetry jcs_sha256 must match independent RFC 8785 JCS SHA-256",
  );

  // 4. Exact reproduction timestamp (2026-12-28T21:23:44.000Z, actual_age_seconds = 77024 > 900)
  const reproNowMs = Date.parse("2026-12-28T21:23:44.000Z");
  const reproView = buildUsfView({ nowMs: reproNowMs, artifact: null });
  assert.equal(reproView.ok, true);
  assert.equal(reproView.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(reproView.data.summary.verified_labs, 0);
  assert.equal(reproView.data.summary.passed_ac_gates, 0);
  const legacySyntheticAc01 = `sha256:${crypto
    .createHash("sha256")
    .update(
      `${USF_P7_CONTRACT_VERSION}:AC-01:ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog:${SNAPSHOT_DATE}`,
    )
    .digest("hex")}`;
  assert.notEqual(reproView.data.telemetry.ac_gates[0].evidence_digest, legacySyntheticAc01);
  assert.equal(
    reproView.data.telemetry.jcs_sha256,
    independentJcsSha256(reproView.data.telemetry),
  );

  // 5. Invalid / future-skew timestamps and tampered artifact fail closed as FAIL_CLOSED_INVALID
  for (const invalidNowMs of [measuredAtMs - 1, Number.NaN, Number.POSITIVE_INFINITY]) {
    const invalidView = buildUsfView({ nowMs: invalidNowMs, artifact });
    assert.equal(invalidView.ok, true);
    assert.equal(invalidView.data.telemetry.status, "FAIL_CLOSED_INVALID");
    assert.equal(invalidView.data.summary.passed_ac_gates, 0);
    assert.equal(invalidView.data.summary.verified_labs, 0);
    assert.equal(
      invalidView.data.telemetry.jcs_sha256,
      independentJcsSha256(invalidView.data.telemetry),
    );
  }

  const tamperedArtifact = {
    ...artifact,
    ac_gates: artifact.ac_gates.map((g, i) => (i === 0 ? { ...g, verdict: "FAIL" } : g)),
  };
  const tamperedView = buildUsfView({ nowMs: freshNowMs, artifact: tamperedArtifact });
  assert.equal(tamperedView.ok, true);
  assert.equal(tamperedView.data.telemetry.status, "FAIL_CLOSED_INVALID");
  assert.equal(tamperedView.data.summary.passed_ac_gates, 0);
  assert.equal(tamperedView.data.summary.verified_labs, 0);
});

test("verifyRouteExposesSolanaDevnetVerifyAction", async () => {
  const explorerSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "ApiExplorer.tsx"),
    "utf8",
  );
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");

  // 1. EXPLORABLE_PATHS expõe /api/verify e /api/rpc somente leitura
  const pathsMatch = explorerSource.match(
    /const\s+EXPLORABLE_PATHS\s*=\s*\[[\s\S]*?\]\s*as\s*const;/,
  );
  assert.ok(pathsMatch, "EXPLORABLE_PATHS must exist in ApiExplorer.tsx");
  assert.match(pathsMatch[0], /"\/api\/verify"/, "EXPLORABLE_PATHS must include /api/verify");
  assert.match(pathsMatch[0], /"\/api\/rpc"/, "EXPLORABLE_PATHS must include /api/rpc");

  // 2. Campo signature Devnet e fallback offline verified: false para /api/verify
  assert.match(
    explorerSource,
    /id="verify-signature-input"[\s\S]*?disabled=\{loading\}/,
    "ApiExplorer.tsx must render a Solana Devnet signature input disabled during loading",
  );
  assert.match(
    explorerSource,
    /case\s+"\/api\/verify":[\s\S]*?verified\s*:\s*false/,
    "buildLocalFallback('/api/verify') must fail closed with verified: false",
  );

  // 3. Rota /verify pré-seleciona /api/verify no ApiExplorer
  assert.match(
    appSource,
    /case\s+"\/verify":[\s\S]*?<ApiExplorer\s+initialPath="\/api\/verify"\s*\/>/,
    "App.tsx /verify route must preselect initialPath='/api/verify' in ApiExplorer",
  );

  // 4. Handler real POST /api/verify (Solana Devnet fail-closed)
  const { default: verifyHandler } = await import("../api/verify.js");

  const validPostRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "devnet",
        skipLive: true,
      },
    }),
    validPostRes,
  );
  const validPostOut = validPostRes._dump();
  assert.equal(validPostOut.statusCode, 200);
  assertSecurityHeaders(validPostOut.headers);
  assert.equal(validPostOut.json.schema, "arkhe.verify.v2");
  assert.equal(validPostOut.json.network, "devnet");
  assert.equal(validPostOut.json.verified, false);
  assert.equal(validPostOut.json.mode, "offline_fallback");

  // POST /api/verify rejeita mainnet-beta (fail-closed 400)
  const badNetPostRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "mainnet-beta",
      },
    }),
    badNetPostRes,
  );
  assert.equal(badNetPostRes._dump().statusCode, 400);

  // POST /api/verify rejeita assinatura inválida (fail-closed 400)
  const badSigPostRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: {
        signature: "invalid!",
        network: "devnet",
      },
    }),
    badSigPostRes,
  );
  assert.equal(badSigPostRes._dump().statusCode, 400);

  // POST /api/verify rejeita JSON malformado (fail-closed 400)
  const badJsonPostRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: "{bad-json",
    }),
    badJsonPostRes,
  );
  assert.equal(badJsonPostRes._dump().statusCode, 400);

  // POST /api/verify rejeita cross-origin (fail-closed 403)
  const crossPostRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      headers: { origin: "https://evil.example" },
      body: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "devnet",
        skipLive: true,
      },
    }),
    crossPostRes,
  );
  assert.equal(crossPostRes._dump().statusCode, 403);

  // Método não permitido PUT -> 405
  const putRes = createMockRes();
  await verifyHandler(
    createMockReq({ method: "PUT", url: "/api/verify" }),
    putRes,
  );
  assert.equal(putRes._dump().statusCode, 405);
});

test("GET /api/usf degrades expired telemetry to FAIL_CLOSED_EXPIRED and emits RFC 8785 JCS digest", async () => {
  const ecosystem = await import("../lib/ecosystem.js");

  assert.equal(
    typeof ecosystem.canonicalizeRfc8785Jcs,
    "function",
    "lib/ecosystem.js must export canonicalizeRfc8785Jcs()",
  );
  assert.equal(
    typeof ecosystem.mapUsfStatusToCanonicalTauPtBr,
    "function",
    "lib/ecosystem.js must export mapUsfStatusToCanonicalTauPtBr()",
  );

  // Reference RFC 8785 JCS serializer matching arkhe-ui/src/app/usf-studio-model.ts
  const refCanonicalize = (value) => {
    if (value === null) return "null";
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "string") return JSON.stringify(value);
    if (typeof value === "number") return Object.is(value, -0) ? "0" : JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : refCanonicalize(v))).join(",")}]`;
    const keys = Object.keys(value).sort((a, b) => (a === b ? 0 : a < b ? -1 : 1));
    const pairs = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      pairs.push(`${JSON.stringify(key)}:${refCanonicalize(value[key])}`);
    }
    return `{${pairs.join(",")}}`;
  };
  const refJcsSha256 = (telemetry) => {
    const view = {
      schema_version: telemetry.schema_version,
      measured_at_utc: telemetry.measured_at_utc,
      max_age_seconds: telemetry.max_age_seconds,
      status: telemetry.status,
      data_mode: telemetry.data_mode,
      data_boundary: telemetry.data_boundary,
      normative_gates: telemetry.normative_gates,
      ac_gates: telemetry.ac_gates,
      labs: telemetry.labs,
    };
    const hex = crypto.createHash("sha256").update(refCanonicalize(view), "utf8").digest("hex");
    return `sha256:${hex}`;
  };

  // Fresh window WITH signed artifact fixture: 5 minutes after 2026-12-28T00:00:00.000Z (<= max_age_seconds=900)
  const signedArtifact = createSignedUsfArtifactFixture({
    measuredAtUtc: "2026-12-28T00:00:00.000Z",
    maxAgeSeconds: 900,
  });
  const fresh = ecosystem.buildUsfView({
    nowMs: Date.parse("2026-12-28T00:05:00.000Z"),
    artifact: signedArtifact,
  });
  assert.equal(fresh.ok, true);
  assert.equal(fresh.data.telemetry.status, "FRESH");
  assert.equal(fresh.data.epistemicTauLabelPtBr, "CONFIRMADO");
  assert.equal(fresh.data.canonicalTauPtBr, "CONFIRMADO");
  assert.equal(fresh.data.summary.passed_ac_gates, 16);
  assert.equal(fresh.data.summary.verified_labs, 25);
  assert.equal(
    fresh.data.telemetry.jcs_sha256,
    refJcsSha256(fresh.data.telemetry),
    "Fresh telemetry jcs_sha256 must match RFC 8785 JCS digest",
  );
  assert.equal(fresh.data.live_verification.status, "VERIFIED");
  assert.equal(fresh.data.live_verification.within_ttl, true);
  assert.equal(fresh.data.live_verification.passed_ac_gates, 16);
  assert.equal(fresh.data.live_verification.verified_labs, 25);
  assert.equal(fresh.data.live_verification.live_evidence_digests_present, 16);
  assert.equal(fresh.data.live_verification.live_probe_digests_present, 25);
  assert.equal(fresh.data.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(fresh.data.historical_snapshot.freshness, "WITHIN_TTL");
  assert.ok(fresh.data.telemetry.labs.every((l) => l.epistemic_claim === "VERIFIED"));

  // Expired window: 21 hours after 2026-12-28T00:00:00.000Z (> max_age_seconds=900)
  const expired = ecosystem.buildUsfView({
    nowMs: Date.parse("2026-12-28T21:00:00.000Z"),
    artifact: signedArtifact,
  });
  assert.equal(expired.ok, true);
  assert.equal(expired.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(expired.data.epistemicTauLabelPtBr, "HIPÓTESE");
  assert.equal(expired.data.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(expired.data.live_verification.status, "UNKNOWN");
  assert.equal(expired.data.live_verification.within_ttl, false);
  assert.equal(expired.data.live_verification.passed_ac_gates, 0);
  assert.equal(expired.data.live_verification.verified_labs, 0);
  assert.equal(expired.data.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(expired.data.historical_snapshot.freshness, "EXPIRED");
  assert.equal(expired.data.summary.passed_ac_gates, 0);
  assert.equal(expired.data.summary.verified_labs, 0);
  assert.equal(expired.data.summary.stale_snapshot_passed_ac_gates, 16);
  assert.ok(
    expired.data.telemetry.ac_gates.every((g) => g.evidence_digest === null && g.verdict === "UNKNOWN"),
    "Expired telemetry ac_gates must have null evidence_digest and downgrade verdict to UNKNOWN",
  );
  assert.ok(
    expired.data.telemetry.labs.every(
      (l) => l.probe_digest === null && l.epistemic_claim === "STALE_UNVERIFIED" && l.verdict === "UNKNOWN",
    ),
    "Expired telemetry labs must downgrade epistemic_claim to STALE_UNVERIFIED, verdict to UNKNOWN, and probe_digest to null",
  );
  assert.equal(
    expired.data.telemetry.jcs_sha256,
    refJcsSha256(expired.data.telemetry),
    "Expired telemetry jcs_sha256 must be recomputed via RFC 8785 JCS over degraded status",
  );
  assert.notEqual(
    expired.data.telemetry.jcs_sha256,
    fresh.data.telemetry.jcs_sha256,
    "Degraded FAIL_CLOSED_EXPIRED digest must differ from FRESH digest",
  );

  // Negative age (clock skew / future measured_at_utc) -> fail-closed FAIL_CLOSED_INVALID
  const futureClock = ecosystem.buildUsfView({
    nowMs: Date.parse("2026-12-27T23:59:00.000Z"),
    artifact: signedArtifact,
  });
  assert.equal(futureClock.ok, true);
  assert.equal(futureClock.data.telemetry.status, "FAIL_CLOSED_INVALID");
  assert.equal(futureClock.data.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(futureClock.data.live_verification.status, "UNKNOWN");
  assert.equal(futureClock.data.live_verification.passed_ac_gates, 0);
  assert.equal(futureClock.data.live_verification.verified_labs, 0);
  assert.equal(futureClock.data.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(futureClock.data.historical_snapshot.freshness, "INVALID");
  assert.ok(
    futureClock.data.telemetry.labs.every(
      (l) => l.probe_digest === null && l.epistemic_claim === "STALE_UNVERIFIED" && l.verdict === "UNKNOWN",
    ),
    "Invalid telemetry labs must downgrade epistemic_claim to STALE_UNVERIFIED, verdict to UNKNOWN, and probe_digest to null",
  );
  assert.equal(futureClock.data.telemetry.jcs_sha256, refJcsSha256(futureClock.data.telemetry));

  // Pure mapping check
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FRESH"), "CONFIRMADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("VERIFIED"), "CONFIRMADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FAIL_CLOSED_EXPIRED"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FAIL_CLOSED_INVALID"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("STALE_UNVERIFIED"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("UNAVAILABLE"), "NÃO ENCONTRADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("EXPIRED"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("HYPOTHESIS"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FAIL_CLOSED_MISSING"), "NÃO ENCONTRADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("IMPLEMENTED"), "DERIVADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("DECLARED"), "REPORTADO");

  // Source-level guardrail: lib/ecosystem.js must not compute synthetic sha256Hex over USF template strings
  const ecosystemSource = fs.readFileSync(path.join(PROJECT_ROOT, "lib", "ecosystem.js"), "utf8");
  assert.doesNotMatch(
    ecosystemSource,
    /evidence_digest:\s*`sha256:\$\{sha256Hex/,
    "lib/ecosystem.js must not synthesize evidence_digest via sha256Hex over template strings",
  );
  assert.doesNotMatch(
    ecosystemSource,
    /probe_digest:\s*`sha256:\$\{sha256Hex/,
    "lib/ecosystem.js must not synthesize probe_digest via sha256Hex over template strings",
  );
});

test("GET /api/usf ingests real signed artifact via ARKHE_USF_ARTIFACT_PATH within TTL and fails closed when expired", async () => {
  const { default: usfHandler } = await import("../api/usf.js");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-usf-artifact-"));
  const freshArtifactPath = path.join(tmpDir, "fresh-manifest.json");
  const expiredArtifactPath = path.join(tmpDir, "expired-manifest.json");
  const prevEnv = process.env.ARKHE_USF_ARTIFACT_PATH;

  try {
    // 1. Positive test: real signed artifact fixture within TTL -> FRESH
    const freshFixture = createSignedUsfArtifactFixture({
      measuredAtUtc: new Date(Date.now() - 10_000).toISOString(),
      maxAgeSeconds: 900,
      manifestId: "usf-live-fresh-fixture",
    });
    fs.writeFileSync(freshArtifactPath, JSON.stringify(freshFixture), "utf8");
    process.env.ARKHE_USF_ARTIFACT_PATH = freshArtifactPath;

    const freshRes = createMockRes();
    await usfHandler(createMockReq({ method: "GET", url: "/api/usf" }), freshRes);
    const freshOut = freshRes._dump();
    assert.equal(freshOut.statusCode, 200);
    assert.equal(freshOut.json.telemetry.status, "FRESH");
    assert.equal(freshOut.json.epistemicTauLabelPtBr, "CONFIRMADO");
    assert.equal(freshOut.json.summary.passed_ac_gates, 16);
    assert.equal(freshOut.json.summary.verified_labs, 25);
    assert.equal(freshOut.json.summary.stale_snapshot_passed_ac_gates, null);
    assert.equal(freshOut.json.telemetry.ac_gates[0].digest_source, "verified_artifact");
    assert.equal(freshOut.json.telemetry.ac_gates[0].evidence_status, "VERIFIED");
    assert.equal(
      freshOut.json.telemetry.ac_gates[0].evidence_digest,
      freshFixture.ac_gates[0].evidence_digest,
    );
    assert.equal(freshOut.json.telemetry.labs[0].epistemic_claim, "VERIFIED");
    assert.equal(freshOut.json.telemetry.labs[0].verdict, "PASS");
    assert.equal(freshOut.json.telemetry.labs[0].digest_source, "verified_artifact");

    // 2. Consumer-failing test: expired signed artifact -> FAIL_CLOSED_EXPIRED, 0 verified_labs, zero PASS/VERIFIED
    const expiredFixture = createSignedUsfArtifactFixture({
      measuredAtUtc: new Date(Date.now() - 3600_000).toISOString(),
      maxAgeSeconds: 900,
      manifestId: "usf-live-expired-fixture",
    });
    fs.writeFileSync(expiredArtifactPath, JSON.stringify(expiredFixture), "utf8");
    process.env.ARKHE_USF_ARTIFACT_PATH = expiredArtifactPath;

    const expiredRes = createMockRes();
    await usfHandler(createMockReq({ method: "GET", url: "/api/usf" }), expiredRes);
    const expiredOut = expiredRes._dump();
    assert.equal(expiredOut.statusCode, 200);
    assert.equal(expiredOut.json.telemetry.status, "FAIL_CLOSED_EXPIRED");
    assert.equal(expiredOut.json.summary.verified_labs, 0);
    assert.equal(expiredOut.json.summary.passed_ac_gates, 0);
    assert.equal(expiredOut.json.summary.stale_snapshot_passed_ac_gates, 16);
    assert.ok(expiredOut.json.telemetry.labs.every((l) => l.epistemic_claim === "STALE_UNVERIFIED"));
    assert.ok(expiredOut.json.telemetry.labs.every((l) => l.verdict === "UNKNOWN"));
    assert.ok(expiredOut.json.telemetry.ac_gates.every((g) => g.evidence_digest === null));
    assert.ok(expiredOut.json.telemetry.ac_gates.every((g) => g.evidence_status === "UNAVAILABLE"));
  } finally {
    if (prevEnv === undefined) {
      delete process.env.ARKHE_USF_ARTIFACT_PATH;
    } else {
      process.env.ARKHE_USF_ARTIFACT_PATH = prevEnv;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("snapshot.ts eliminates latestPr: 3530 duplication and hardcoded 2026-12-28 digests, and UsfPanel reflects DEGRADED/UNKNOWN", () => {
  const snapshotSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "data", "snapshot.ts"),
    "utf8",
  );
  const usfPanelSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "UsfPanel.tsx"),
    "utf8",
  );
  const ecosystemSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "lib", "ecosystem.js"),
    "utf8",
  );

  // Single source of truth: snapshot.ts imports from lib/catalog.js and drops hardcoded latestPr/digests
  assert.match(snapshotSource, /from\s+"\.\.\/\.\.\/lib\/catalog\.js"/);
  assert.ok(
    !snapshotSource.includes("latestPr: 3530"),
    "src/data/snapshot.ts must not hardcode latestPr: 3530",
  );
  assert.ok(
    !snapshotSource.includes("USF_GATE_EVIDENCE_DIGESTS"),
    "src/data/snapshot.ts must not hardcode USF_GATE_EVIDENCE_DIGESTS",
  );
  assert.ok(
    !snapshotSource.includes("USF_LAB_PROBE_DIGESTS"),
    "src/data/snapshot.ts must not hardcode USF_LAB_PROBE_DIGESTS",
  );

  // lib/ecosystem.js must not synthesize digests via string-template sha256Hex
  assert.ok(
    !ecosystemSource.includes("sha256Hex(`${USF_P7_CONTRACT_VERSION}:"),
    "lib/ecosystem.js must not synthesize evidence_digest or probe_digest from string templates",
  );

  // UsfPanel.tsx must reflect DEGRADED / UNKNOWN when telemetry is not FRESH
  assert.match(usfPanelSource, /isTelemetryFresh\s*=\s*payload\.telemetry\.status\s*===\s*"FRESH"/);
  assert.match(usfPanelSource, /DEGRADED\s*·\s*UNKNOWN/);
  assert.match(usfPanelSource, /const\s+isWithinTtl\s*=\s*\n?\s*isTelemetryFresh\s*&&/);
  assert.match(usfPanelSource, /const\s+showOkBadge\s*=\s*isWithinTtl\s*&&\s*effectiveVerdict\s*===\s*"PASS"/);
});

test("snapshot.ts eliminates duplicated static catalogs and synthetic digests, and UsfPanel imports deduplicated helpers", async () => {
  const snapshotSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "data", "snapshot.ts"),
    "utf8",
  );
  const usfPanelSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "UsfPanel.tsx"),
    "utf8",
  );

  // snapshot.ts must not duplicate hardcoded ecosystem catalogs or synthetic digests
  assert.doesNotMatch(
    snapshotSource,
    /export\s+const\s+CONNECTED_REPOSITORIES\s*:/,
    "snapshot.ts must not hardcode CONNECTED_REPOSITORIES (fetch from /api/overview)",
  );
  assert.doesNotMatch(
    snapshotSource,
    /export\s+const\s+ARCHITECTURE_LAYERS\s*:/,
    "snapshot.ts must not hardcode ARCHITECTURE_LAYERS (fetch from /api/architecture)",
  );
  assert.doesNotMatch(
    snapshotSource,
    /export\s+const\s+CHAIN_SPEC\s*:/,
    "snapshot.ts must not hardcode CHAIN_SPEC (fetch from /api/chain)",
  );
  assert.doesNotMatch(
    snapshotSource,
    /USF_GATE_EVIDENCE_DIGESTS|USF_LAB_PROBE_DIGESTS/,
    "snapshot.ts must not contain synthetic USF digest arrays",
  );
  assert.ok(
    !/status:\s*"VERIFIED"/.test(snapshotSource),
    "snapshot.ts must not hardcode telemetry status: 'VERIFIED'",
  );
  assert.ok(
    !snapshotSource.includes(".repeat(32)"),
    "snapshot.ts must not use synthetic placeholder digests (.repeat(32))",
  );

  // UsfPanel.tsx must import deduplicated helpers from ../data/snapshot
  assert.match(
    usfPanelSource,
    /import\s*\{[\s\S]*?degradeUsfSnapshotToHold[\s\S]*?mapUsfStatusToCanonicalTauPtBr[\s\S]*?parseUsfUrlFilters[\s\S]*?buildUsfUrlSearch[\s\S]*?\}\s*from\s*"\.\.\/data\/snapshot"/,
    "UsfPanel.tsx must import deduplicated USF helpers from ../data/snapshot",
  );
  assert.doesNotMatch(
    usfPanelSource,
    /function\s+mapUsfStatusToCanonicalTauPtBr\s*\(/,
    "UsfPanel.tsx must not duplicate mapUsfStatusToCanonicalTauPtBr",
  );
  assert.doesNotMatch(
    usfPanelSource,
    /function\s+degradeUsfSnapshotToHold\s*\(/,
    "UsfPanel.tsx must not duplicate degradeUsfSnapshotToHold",
  );

  // UsfPanel.tsx must project canonical pt-BR tau labels and preserve technical codes in title/data-epistemic-status
  assert.ok(
    !usfPanelSource.includes(">{payload.telemetry.status}<"),
    "UsfPanel.tsx must not render raw payload.telemetry.status as visible tau label",
  );
  assert.ok(
    !usfPanelSource.includes(">{lab.epistemic_claim}<"),
    "UsfPanel.tsx must not render raw lab.epistemic_claim as visible tau label",
  );
  assert.match(
    usfPanelSource,
    /data-epistemic-status=\{payload\.telemetry\.status\}/,
    "UsfPanel.tsx must preserve technical telemetry.status in data-epistemic-status",
  );
  assert.match(
    usfPanelSource,
    /data-epistemic-status=\{lab\.epistemic_claim\}/,
    "UsfPanel.tsx must preserve technical lab.epistemic_claim in data-epistemic-status",
  );
});

test("GET /api/usf separa live_verification de historical_snapshot, remove digests sintéticos e garante coerência entre telemetry.status e labs[*].epistemic_claim", async () => {
  const { buildUsfView, USF_AC_MATRIX_TELEMETRY_V1 } = await import("../lib/ecosystem.js");
  const { USF_P7_SNAPSHOT, degradeUsfSnapshotToHold } = await import("../src/data/snapshot.ts");
  const usfPanelSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "UsfPanel.tsx"),
    "utf8",
  );

  const measuredAtMs = Date.parse(USF_AC_MATRIX_TELEMETRY_V1.measured_at_utc);
  const maxAgeMs = USF_AC_MATRIX_TELEMETRY_V1.max_age_seconds * 1000;

  // 1. Dentro do TTL com artefato assinado real: live_verification VERIFIED com digests reais verificados;
  //    sem artefato assinado mesmo dentro do TTL: fail-closed UNAVAILABLE / UNKNOWN sem digests sintéticos
  const signedArtifact = createSignedUsfArtifactFixture({
    measuredAtUtc: USF_AC_MATRIX_TELEMETRY_V1.measured_at_utc,
    maxAgeSeconds: 900,
  });
  const fresh = buildUsfView({ nowMs: measuredAtMs, artifact: signedArtifact });
  assert.equal(fresh.ok, true);
  assert.equal(fresh.data.telemetry.status, "FRESH");
  assert.equal(fresh.data.live_verification.status, "VERIFIED");
  assert.equal(fresh.data.live_verification.within_ttl, true);
  assert.equal(fresh.data.live_verification.passed_ac_gates, 16);
  assert.equal(fresh.data.live_verification.verified_labs, 25);
  assert.equal(fresh.data.live_verification.live_evidence_digests_present, 16);
  assert.equal(fresh.data.live_verification.live_probe_digests_present, 25);
  assert.equal(fresh.data.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(fresh.data.historical_snapshot.freshness, "WITHIN_TTL");
  assert.ok(fresh.data.telemetry.ac_gates.every((g) => g.digest_source === "verified_artifact"));
  assert.ok(fresh.data.telemetry.labs.every((l) => l.digest_source === "verified_artifact"));
  assert.ok(fresh.data.telemetry.labs.every((l) => l.epistemic_claim === "VERIFIED"));

  const withoutArtifact = buildUsfView({ nowMs: measuredAtMs, artifact: null });
  assert.equal(withoutArtifact.ok, true);
  assert.equal(withoutArtifact.data.telemetry.status, "UNAVAILABLE");
  assert.equal(withoutArtifact.data.live_verification.status, "UNKNOWN");
  assert.equal(withoutArtifact.data.live_verification.within_ttl, false);
  assert.equal(withoutArtifact.data.live_verification.passed_ac_gates, 0);
  assert.equal(withoutArtifact.data.live_verification.verified_labs, 0);
  assert.equal(withoutArtifact.data.live_verification.live_evidence_digests_present, 0);
  assert.equal(withoutArtifact.data.live_verification.live_probe_digests_present, 0);
  assert.ok(withoutArtifact.data.telemetry.ac_gates.every((g) => g.evidence_digest === null));
  assert.ok(withoutArtifact.data.telemetry.labs.every((l) => l.probe_digest === null));

  // 2. Expirado fora do TTL: live_verification zerado/UNKNOWN, historical_snapshot LOCAL_BUILD/EXPIRED, labs[*].epistemic_claim=STALE_UNVERIFIED
  const expired = buildUsfView({ nowMs: measuredAtMs + maxAgeMs + 60_000, artifact: signedArtifact });
  assert.equal(expired.ok, true);
  assert.equal(expired.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(expired.data.live_verification.status, "UNKNOWN");
  assert.equal(expired.data.live_verification.within_ttl, false);
  assert.equal(expired.data.live_verification.passed_ac_gates, 0);
  assert.equal(expired.data.live_verification.verified_labs, 0);
  assert.equal(expired.data.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(expired.data.historical_snapshot.freshness, "EXPIRED");
  assert.equal(expired.data.historical_snapshot.snapshot_passed_ac_gates, 16);
  assert.equal(expired.data.historical_snapshot.snapshot_implemented_labs, 25);
  assert.ok(
    expired.data.telemetry.ac_gates.every((g) => g.evidence_digest === null && g.verdict === "UNKNOWN"),
    "Portões expirados não podem emitir evidence_digest sintético nem veredito PASS",
  );
  assert.ok(
    expired.data.telemetry.labs.every(
      (l) => l.probe_digest === null && l.epistemic_claim === "STALE_UNVERIFIED" && l.verdict === "UNKNOWN",
    ),
    "Laboratórios expirados devem rebaixar epistemic_claim para STALE_UNVERIFIED e não emitir PASS",
  );

  // 3. Snapshot local e degradação HOLD: sem digests sintéticos, sem VERIFIED/PASS
  assert.equal(USF_P7_SNAPSHOT.live_verification.status, "UNKNOWN");
  assert.equal(USF_P7_SNAPSHOT.historical_snapshot.origin, "LOCAL_BUILD");
  assert.equal(USF_P7_SNAPSHOT.historical_snapshot.freshness, "EXPIRED");
  assert.ok(USF_P7_SNAPSHOT.telemetry.ac_gates.every((g) => g.evidence_digest === null && g.verdict === "UNKNOWN"));
  assert.ok(
    USF_P7_SNAPSHOT.telemetry.labs.every(
      (l) => l.probe_digest === null && l.epistemic_claim === "STALE_UNVERIFIED" && l.verdict === "UNKNOWN",
    ),
  );
  assert.equal(
    USF_P7_SNAPSHOT.telemetry.jcs_sha256,
    independentJcsSha256(USF_P7_SNAPSHOT.telemetry),
    "USF_P7_SNAPSHOT.telemetry.jcs_sha256 must match real RFC 8785 JCS SHA-256",
  );

  const degradedFromFresh = degradeUsfSnapshotToHold(fresh.data);
  assert.equal(degradedFromFresh.live_verification.status, "UNKNOWN");
  assert.equal(degradedFromFresh.live_verification.passed_ac_gates, 0);
  assert.equal(degradedFromFresh.live_verification.verified_labs, 0);
  assert.ok(degradedFromFresh.telemetry.ac_gates.every((g) => g.verdict === "UNKNOWN" && g.evidence_digest === null));
  assert.ok(
    degradedFromFresh.telemetry.labs.every(
      (l) => l.epistemic_claim === "STALE_UNVERIFIED" && l.verdict === "UNKNOWN" && l.probe_digest === null,
    ),
  );

  // 4. UsfPanel.tsx condiciona selos PASS/badge-ok a isWithinTtl
  assert.match(usfPanelSource, /const\s+isWithinTtl\s*=/);
  assert.match(usfPanelSource, /const\s+showOkBadge\s*=\s*isWithinTtl\s*&&\s*effectiveVerdict\s*===\s*"PASS"/);
});

test("apiExplorerFallbackNeverReturnsValidTrueOffline", () => {
  const explorerPath = path.join(PROJECT_ROOT, "src", "components", "ApiExplorer.tsx");
  const contractsPath = path.join(PROJECT_ROOT, "lib", "contracts.d.ts");
  const source = fs.readFileSync(explorerPath, "utf8");
  const contractsSource = fs.readFileSync(contractsPath, "utf8");

  // Contract types must define fail-closed HOLD fallback, RequestFeedback, and initialPath
  assert.match(
    contractsSource,
    /interface\s+ArkheChainInspectFallbackResponse[\s\S]*?valid:\s*false;[\s\S]*?epistemicStatus:\s*"HOLD";/,
    "lib/contracts.d.ts must define ArkheChainInspectFallbackResponse with valid: false and epistemicStatus: HOLD",
  );
  assert.match(
    source,
    /type\s+RequestFeedback\s*=\s*\{[\s\S]*?"ok"[\s\S]*?"offline"[\s\S]*?"validation_error"[\s\S]*?"http_error"/,
    "ApiExplorer.tsx must define RequestFeedback union with ok|offline|validation_error|http_error",
  );
  assert.match(
    source,
    /initialPath\?:\s*ExplorablePath/,
    "ApiExplorer.tsx must expose optional initialPath prop",
  );

  // buildLocalFallback must never emit valid: true for /api/chain-inspect
  const fallbackMatch = source.match(
    /function\s+buildLocalFallback[\s\S]*?\n\}\n/,
  );
  assert.ok(fallbackMatch, "ApiExplorer.tsx must define buildLocalFallback");
  const fallbackBody = fallbackMatch[0];
  assert.doesNotMatch(
    fallbackBody,
    /\bvalid\s*:\s*true\b/,
    "buildLocalFallback must never return valid: true offline",
  );
  assert.match(
    fallbackBody,
    /case\s+"\/api\/chain-inspect":[\s\S]*?valid:\s*false[\s\S]*?verified:\s*false[\s\S]*?offline:\s*true[\s\S]*?status:\s*"HOLD"[\s\S]*?epistemicStatus:\s*"HOLD"[\s\S]*?reason:\s*"OFFLINE_UNVERIFIED"/,
    "buildLocalFallback('/api/chain-inspect') must fail closed with valid: false, verified: false, offline: true, status/epistemicStatus: 'HOLD', reason: 'OFFLINE_UNVERIFIED'",
  );

  // JSON.parse(inspectPayload) must happen BEFORE fetch() and report errors in role="alert"
  const runRequestMatch = source.match(/async\s+function\s+runRequest\(\)[\s\S]*?\n  \}\n/);
  assert.ok(runRequestMatch, "ApiExplorer.tsx must define runRequest()");
  const runRequestBody = runRequestMatch[0];
  const parseIdx = runRequestBody.indexOf("JSON.parse(inspectPayload)");
  const fetchIdx = runRequestBody.indexOf("await fetch(");
  assert.ok(parseIdx !== -1, "runRequest must parse inspectPayload");
  assert.ok(fetchIdx !== -1, "runRequest must call fetch");
  assert.ok(
    parseIdx < fetchIdx,
    "JSON.parse(inspectPayload) must execute before fetch() to avoid masking invalid JSON as offline fallback",
  );
  assert.match(
    runRequestBody,
    /Array\.isArray\(/,
    "runRequest must reject non-object/array JSON payloads before fetch",
  );
  assert.match(
    runRequestBody,
    /validation_error/,
    "runRequest must emit validation_error feedback on malformed or non-object JSON",
  );
  assert.match(
    runRequestBody,
    /http_error/,
    "runRequest must emit http_error feedback on HTTP 4xx/5xx responses",
  );

  // AbortController (ref + cleanup), role="alert"/"status", and disabled={loading} on all interactive controls
  assert.match(source, /new\s+AbortController\(\)/, "ApiExplorer must instantiate AbortController");
  assert.match(source, /signal:\s*controller\.signal/, "ApiExplorer must pass AbortController signal to fetch");
  assert.match(
    source,
    /useEffect\([\s\S]*?\.abort\(\)/,
    "ApiExplorer.tsx must abort in-flight requests on unmount/cleanup via useEffect",
  );
  assert.match(source, /role="alert"/, "ApiExplorer must render validation/network errors in role='alert'");
  assert.match(source, /role="status"/, "ApiExplorer must keep role='status' for progress/success/offline updates");
  assert.match(
    source,
    /className="endpoint-btn"[\s\S]*?disabled=\{loading\}/,
    "Endpoint buttons must be disabled while loading === true",
  );
  assert.match(
    source,
    /id="inspect-kind-select"[\s\S]*?disabled=\{loading\}/,
    "inspect-kind-select must be disabled while loading === true",
  );
  assert.match(
    source,
    /id="inspect-payload-input"[\s\S]*?disabled=\{loading\}/,
    "inspect-payload-input must be disabled while loading === true",
  );

  const disabledLoadingMatches = source.match(/disabled=\{loading\}/g) || [];
  assert.ok(
    disabledLoadingMatches.length >= 4,
    `ApiExplorer must set disabled={loading} on endpoint buttons, submit button, select, and textarea (found ${disabledLoadingMatches.length})`,
  );
});

test("devnetVerifyFormValidatesSignatureAndFailsClosed", async () => {
  const { default: verifyHandler } = await import("../api/verify.js");

  // 1. Backend POST /api/verify contract: reject invalid Base58 signature -> 400
  const invalidSigRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: { signature: "0OIl-invalid-signature!", network: "devnet" },
    }),
    invalidSigRes,
  );
  assert.equal(invalidSigRes._dump().statusCode, 400);
  assert.equal(invalidSigRes._dump().json.error.code, "INVALID_SIGNATURE");

  // 2. Backend POST /api/verify contract: reject non-devnet network -> 400
  const badNetRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "mainnet-beta",
      },
    }),
    badNetRes,
  );
  assert.equal(badNetRes._dump().statusCode, 400);
  assert.equal(badNetRes._dump().json.error.code, "UNSUPPORTED_NETWORK");

  // 3. Backend POST /api/verify contract: reject cross-origin -> 403
  const crossRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      headers: { origin: "https://evil.example" },
      body: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "devnet",
        skipLive: true,
      },
    }),
    crossRes,
  );
  assert.equal(crossRes._dump().statusCode, 403);

  // 4. Backend POST /api/verify contract: offline fallback fails closed with verified: false
  const offlineRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "POST",
      url: "/api/verify",
      body: {
        signature: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        network: "devnet",
        skipLive: true,
      },
    }),
    offlineRes,
  );
  const offlineOut = offlineRes._dump();
  assert.equal(offlineOut.statusCode, 200);
  assertSecurityHeaders(offlineOut.headers);
  assert.equal(offlineOut.json.verified, false);
  assert.equal(offlineOut.json.network, "devnet");
  assert.equal(offlineOut.json.mode, "offline_fallback");

  // 5. Dedicated component src/components/DevnetVerifyForm.tsx and /verify mount in App.tsx
  const formPath = path.join(PROJECT_ROOT, "src", "components", "DevnetVerifyForm.tsx");
  assert.ok(fs.existsSync(formPath), "src/components/DevnetVerifyForm.tsx must exist");
  const formSource = fs.readFileSync(formPath, "utf8");

  assert.match(
    formSource,
    /\[1-9A-HJ-NP-Za-km-z\]\{32,88\}/,
    "DevnetVerifyForm must validate Base58 signatures client-side",
  );
  assert.match(
    formSource,
    /fetch\(\s*"\/api\/verify"[\s\S]*?method:\s*"POST"/,
    "DevnetVerifyForm must submit POST /api/verify",
  );
  assert.match(
    formSource,
    /fetch\(\s*"\/api\/rpc"[\s\S]*?method:\s*"POST"/,
    "DevnetVerifyForm must support read-only POST /api/rpc",
  );
  assert.match(
    formSource,
    /value="devnet"[\s\S]*?disabled/,
    "DevnetVerifyForm must lock the network selector to devnet",
  );
  assert.match(formSource, /new\s+AbortController\(\)/, "DevnetVerifyForm must use AbortController");
  assert.match(formSource, /role="alert"/, "DevnetVerifyForm must expose assertive role='alert' errors");
  assert.match(formSource, /verified:\s*false/, "DevnetVerifyForm must fail closed with verified: false");
  assert.match(formSource, /disabled=\{loading\}/, "DevnetVerifyForm must disable controls while loading");

  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  assert.match(appSource, /import\s+\{\s*DevnetVerifyForm\s*\}\s+from\s+"\.\/components\/DevnetVerifyForm"/);
  assert.match(
    appSource,
    /case\s+"\/verify":[\s\S]*?<DevnetVerifyForm\s*\/>/,
    "App.tsx must mount <DevnetVerifyForm /> directly in the /verify route",
  );
});

test("usfPanelDegradesToHoldOnFetchFailureAndSyncsUrlFilters", async () => {
  const {
    USF_DEGRADED_FALLBACK,
    degradeUsfSnapshotToHold,
    parseUsfUrlFilters,
    buildUsfUrlSearch,
  } = await import("../src/data/snapshot.ts");

  // Pure fail-closed degradation contract in snapshot.ts: degrades fallback and VERIFIED payloads to HOLD / HIPÓTESE without mutating inputs
  assert.equal(USF_DEGRADED_FALLBACK.telemetry.status, "HOLD");
  const degradedFallback = degradeUsfSnapshotToHold(USF_DEGRADED_FALLBACK);
  assert.equal(degradedFallback.telemetry.status, "HOLD");
  assert.equal(degradedFallback.epistemicTauLabelPtBr, "HIPÓTESE");
  assert.equal(degradedFallback.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(degradedFallback.summary.passed_ac_gates, 0);
  assert.equal(degradedFallback.summary.verified_labs, 0);

  const verifiedInput = {
    ...USF_DEGRADED_FALLBACK,
    epistemicTauLabelPtBr: "CONFIRMADO",
    canonicalTauPtBr: "CONFIRMADO",
    telemetry: {
      ...USF_DEGRADED_FALLBACK.telemetry,
      status: "VERIFIED",
    },
  };
  const degradedVerified = degradeUsfSnapshotToHold(verifiedInput);
  assert.equal(degradedVerified.telemetry.status, "HOLD");
  assert.equal(degradedVerified.epistemicTauLabelPtBr, "HIPÓTESE");
  assert.equal(degradedVerified.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(
    verifiedInput.telemetry.status,
    "VERIFIED",
    "degradeUsfSnapshotToHold must not mutate verified input snapshot",
  );

  // Pure URL filter parsing & serialization contract (?gate= and ?status=)
  assert.deepEqual(parseUsfUrlFilters("?gate=AC-06&status=PASS"), {
    gate: "AC-06",
    status: "PASS",
  });
  assert.deepEqual(parseUsfUrlFilters("?gate=ac-06&status=pass"), {
    gate: "AC-06",
    status: "PASS",
  });
  assert.deepEqual(parseUsfUrlFilters("?gate=AC-99&status=BOGUS"), {
    gate: "ALL",
    status: "ALL",
  });
  assert.equal(
    buildUsfUrlSearch("?ref=audit", { gate: "AC-06", status: "PASS" }),
    "?ref=audit&gate=AC-06&status=PASS",
  );
  assert.equal(
    buildUsfUrlSearch("?ref=audit&gate=AC-06&status=PASS", { gate: "ALL", status: "ALL" }),
    "?ref=audit",
  );
  assert.equal(buildUsfUrlSearch("?gate=AC-06", { gate: "ALL", status: "ALL" }), "");

  const contractsSource = fs.readFileSync(path.join(PROJECT_ROOT, "lib", "contracts.d.ts"), "utf8");
  const digestSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "DigestCopyButton.tsx"),
    "utf8",
  );
  const usfSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "UsfPanel.tsx"),
    "utf8",
  );

  // Contrato HOLD em UsfTelemetryFreshnessStatus
  assert.match(
    contractsSource,
    /UsfTelemetryFreshnessStatus[\s\S]*?"HOLD"/,
    "UsfTelemetryFreshnessStatus must allow HOLD for fail-closed degradation",
  );

  // Contrato e implementação de DigestCopyButton
  assert.match(digestSource, /export interface DigestCopyButtonProps/, "DigestCopyButtonProps must be exported");
  assert.match(digestSource, /\bvalue\s*:\s*string/, "DigestCopyButtonProps must define value: string");
  assert.match(digestSource, /\blabel\s*:\s*string/, "DigestCopyButtonProps must define label: string");
  assert.match(
    digestSource,
    /\bpreviewLength\?\s*:\s*number/,
    "DigestCopyButtonProps must define optional previewLength?: number",
  );
  assert.match(
    digestSource,
    /navigator\.clipboard[\s\S]*?writeText/,
    "DigestCopyButton must copy full digest using navigator.clipboard.writeText",
  );
  assert.match(
    digestSource,
    /try\s*\{[\s\S]*?catch/,
    "DigestCopyButton must handle clipboard errors with try/catch without silent failure",
  );
  assert.match(
    digestSource,
    /role="status"[\s\S]*?Copiado/,
    "DigestCopyButton must announce 'Copiado' in a role='status' live region",
  );
  assert.match(
    digestSource,
    /role="alert"/,
    "DigestCopyButton must announce clipboard errors in a role='alert' region",
  );

  assert.doesNotMatch(
    usfSource,
    /catch\s*\{\s*(\/\/[^\n]*\n\s*)?\}/,
    "UsfPanel must not contain a silent empty catch {} block",
  );
  assert.match(usfSource, /new AbortController\(/, "UsfPanel must use AbortController for live fetches");
  assert.match(usfSource, /signal:\s*controller\.signal/, "UsfPanel must pass AbortController signal to fetch");
  assert.match(
    usfSource,
    /role="alert"/,
    "UsfPanel must render an assertive role='alert' banner when /api/usf fails",
  );
  assert.match(
    usfSource,
    /Tentar novamente/,
    "UsfPanel must render a 'Tentar novamente' retry button when degraded to HOLD",
  );
  assert.match(
    usfSource,
    /window\.history\.replaceState/,
    "UsfPanel must sync filter changes back to the URL via window.history.replaceState",
  );
  assert.doesNotMatch(
    usfSource,
    /\.slice\(0,\s*23\)/,
    "UsfPanel must remove duplicated .slice(0, 23) digest renderings",
  );
  const digestUsages = usfSource.match(/<DigestCopyButton\b/g) || [];
  assert.equal(
    digestUsages.length,
    3,
    "UsfPanel must use DigestCopyButton for jcs_sha256, evidence_digest, and probe_digest",
  );
});

test("verificationPanelRendersEmptyStateAndStatusCount", () => {
  const verificationSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "VerificationPanel.tsx"),
    "utf8",
  );

  assert.match(
    verificationSource,
    /role="status"/,
    "VerificationPanel must render a role='status' region announcing visible gate count",
  );
  assert.match(
    verificationSource,
    /<tr\s+role="status">/,
    "VerificationPanel must render <tr role='status'> when visibleGates.length === 0",
  );
  assert.match(
    verificationSource,
    /visibleGates\.length/,
    "VerificationPanel must render the count of visibleGates",
  );
  assert.match(
    verificationSource,
    /visibleGates\.length\s*===\s*0/,
    "VerificationPanel must handle the empty state when visibleGates.length === 0",
  );
  assert.match(
    verificationSource,
    /colSpan=\{4\}/,
    "VerificationPanel empty state row must span all 4 table columns",
  );
  assert.match(
    verificationSource,
    /Limpar filtro/,
    "VerificationPanel empty state must provide a 'Limpar filtro' reset button",
  );
  assert.match(
    verificationSource,
    /setGateFilter\("all"\)/,
    "VerificationPanel 'Limpar filtro' button must reset gateFilter to 'all'",
  );
});

test("isSameOriginAllowed bloqueia bypass por x-forwarded-host e downgrade HTTP (fail-closed)", async () => {
  const { isSameOriginAllowed } = await import("../lib/backend.js");
  const { default: chainInspectHandler } = await import("../api/chain-inspect.js");
  const { default: rpcHandler } = await import("../api/rpc.js");

  // Bypass via x-forwarded-host forjado deve falhar fechado mesmo sem ou com Host canônico
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        "x-forwarded-host": "evil.example",
        origin: "https://evil.example",
      },
    }),
    false,
    "x-forwarded-host forjado não pode autorizar origem externa",
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        "x-forwarded-host": "evil.example",
        origin: "https://evil.example",
      },
    }),
    false,
    "x-forwarded-host isolado não pode autorizar origem externa",
  );

  // Downgrade HTTP em hosts canônicos e same-host não local deve falhar fechado
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        origin: "http://arkhe.computer",
      },
    }),
    false,
    "Downgrade http://arkhe.computer deve ser rejeitado",
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        origin: "http://www.arkhe.computer",
      },
    }),
    false,
    "Downgrade http://www.arkhe.computer deve ser rejeitado",
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "preview-arkhe.vercel.app",
        origin: "http://preview-arkhe.vercel.app",
      },
    }),
    false,
    "Downgrade HTTP em host de preview não local deve ser rejeitado",
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        origin: "javascript://arkhe.computer",
      },
    }),
    false,
    "Esquema não-HTTPS javascript:// deve ser rejeitado",
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        origin: "http://localhost:4173",
      },
    }),
    false,
    "Origem local não pode acessar host canônico remoto",
  );

  // Origens válidas permanecem permitidas
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        origin: "https://arkhe.computer",
      },
    }),
    true,
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "arkhe.computer",
        origin: "https://www.arkhe.computer",
      },
    }),
    true,
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "preview-arkhe.vercel.app",
        origin: "https://preview-arkhe.vercel.app",
      },
    }),
    true,
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "localhost:4173",
        origin: "http://localhost:4173",
      },
    }),
    true,
  );
  assert.equal(
    isSameOriginAllowed({
      headers: {
        host: "[::1]:4173",
        origin: "http://[::1]:4173",
      },
    }),
    true,
  );

  // Integração: endpoints bloqueiam x-forwarded-host e downgrade HTTP com HTTP 403
  const xfhRes = createMockRes();
  await chainInspectHandler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      headers: {
        host: "arkhe.computer",
        "x-forwarded-host": "evil.example",
        origin: "https://evil.example",
      },
      body: { kind: "genesis", payload: { id: "g1" } },
    }),
    xfhRes,
  );
  assert.equal(xfhRes._dump().statusCode, 403);
  assert.equal(xfhRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  const downgradeRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      headers: {
        host: "arkhe.computer",
        origin: "http://arkhe.computer",
      },
      body: { jsonrpc: "2.0", id: 1, method: "getHealth" },
    }),
    downgradeRes,
  );
  assert.equal(downgradeRes._dump().statusCode, 403);
  assert.equal(downgradeRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");
});

test("readJsonBody e endpoints POST impõem F0.1 rejeitando chaves JSON duplicadas e proibidas (fail-closed)", async () => {
  const { readJsonBody } = await import("../lib/backend.js");
  const { default: chainInspectHandler } = await import("../api/chain-inspect.js");
  const { default: rpcHandler } = await import("../api/rpc.js");

  // Chave duplicada na raiz
  const topDup = await readJsonBody({
    body: '{"method":"getHealth","method":"sendTransaction"}',
  });
  assert.equal(topDup.ok, false);
  assert.equal(topDup.status, 400);
  assert.equal(topDup.code, "DUPLICATE_JSON_KEY");

  // Chave duplicada em objeto aninhado
  const nestedDup = await readJsonBody({
    body: '{"kind":"genesis","payload":{"id":"a","id":"b"}}',
  });
  assert.equal(nestedDup.ok, false);
  assert.equal(nestedDup.status, 400);
  assert.equal(nestedDup.code, "DUPLICATE_JSON_KEY");

  // Chave duplicada via escape Unicode (F0.1)
  const unicodeDup = await readJsonBody({
    body: '{"jsonrpc":"2.0","method":"getHealth","\\u006dethod":"sendTransaction"}',
  });
  assert.equal(unicodeDup.ok, false);
  assert.equal(unicodeDup.status, 400);
  assert.equal(unicodeDup.code, "DUPLICATE_JSON_KEY");

  // Chave proibida de poluição de protótipo
  for (const forbiddenKey of ["__proto__", "constructor", "prototype"]) {
    const protoRes = await readJsonBody({
      body: `{"kind":"genesis","payload":{"${forbiddenKey}":{"polluted":true}}}`,
    });
    assert.equal(protoRes.ok, false, `Chave proibida ${forbiddenKey} deve falhar fechado`);
    assert.equal(protoRes.status, 400);
    assert.equal(protoRes.code, "FORBIDDEN_JSON_KEY");
  }

  // Objetos irmãos distintos podem compartilhar o mesmo nome de chave
  const validSiblings = await readJsonBody({
    body: '{"kind":"bundle","payload":{"items":[{"id":"a"},{"id":"b"}],"extra":{"id":"c"}}}',
  });
  assert.equal(validSiblings.ok, true);

  // Integração: POST /api/chain-inspect rejeita chave duplicada aninhada com HTTP 400
  const inspectDupRes = createMockRes();
  await chainInspectHandler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: '{"kind":"genesis","payload":{"id":"g1","id":"g2"}}',
    }),
    inspectDupRes,
  );
  assert.equal(inspectDupRes._dump().statusCode, 400);
  assert.equal(inspectDupRes._dump().json.error.code, "DUPLICATE_JSON_KEY");

  // Integração: POST /api/rpc rejeita chave duplicada com escape Unicode com HTTP 400
  const rpcDupRes = createMockRes();
  await rpcHandler(
    createMockReq({
      method: "POST",
      url: "/api/rpc",
      body: '{"jsonrpc":"2.0","id":1,"method":"getHealth","\\u006dethod":"sendTransaction"}',
    }),
    rpcDupRes,
  );
  assert.equal(rpcDupRes._dump().statusCode, 400);
  assert.equal(rpcDupRes._dump().json.error.code, "DUPLICATE_JSON_KEY");
});

const PRIMARY_CANONICAL_ROUTES = [
  "/",
  "/platform",
  "/system",
  "/chain",
  "/usf",
  "/governance",
  "/lab",
  "/network",
  "/verify",
];

const SECONDARY_CANONICAL_ROUTES = [
  "/creator",
  "/developers",
  "/docs",
  "/status",
];

const CANONICAL_PUBLIC_ROUTES = [
  ...PRIMARY_CANONICAL_ROUTES,
  ...SECONDARY_CANONICAL_ROUTES,
];

test("public/sitemap.xml covers all 13 canonical public routes across PRIMARY_NAV_ITEMS and SECONDARY_NAV_ITEMS with accessible disclosure menu", () => {
  const sitemapPath = path.join(PROJECT_ROOT, "public", "sitemap.xml");
  const sitemapXml = fs.readFileSync(sitemapPath, "utf8");
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");

  // Extrai rotas primárias (header) e secundárias (menu disclosure) de App.tsx
  const primaryMatch = appSource.match(
    /const\s+PRIMARY_NAV_ITEMS\s*=\s*\[([\s\S]*?)\]\s*as\s+const/,
  );
  assert.ok(primaryMatch, "App.tsx must declare PRIMARY_NAV_ITEMS");
  const primaryRoutes = [...primaryMatch[1].matchAll(/path:\s*"([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(
    primaryRoutes,
    PRIMARY_CANONICAL_ROUTES,
    "PRIMARY_NAV_ITEMS must match the 9 primary header routes",
  );

  const secondaryMatch = appSource.match(
    /const\s+SECONDARY_NAV_ITEMS\s*=\s*\[([\s\S]*?)\]\s*as\s+const/,
  );
  assert.ok(secondaryMatch, "App.tsx must declare SECONDARY_NAV_ITEMS");
  const secondaryRoutes = [...secondaryMatch[1].matchAll(/path:\s*"([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(
    secondaryRoutes,
    SECONDARY_CANONICAL_ROUTES,
    "SECONDARY_NAV_ITEMS must match the 4 secondary disclosure routes (/creator, /developers, /docs, /status)",
  );

  assert.deepEqual(
    [...primaryRoutes, ...secondaryRoutes],
    CANONICAL_PUBLIC_ROUTES,
    "PRIMARY_NAV_ITEMS + SECONDARY_NAV_ITEMS must cover all 13 canonical public routes without omissions or duplicates",
  );

  // Garante menu disclosure acessível com <button aria-expanded>, aria-controls e fechamento via Escape
  assert.match(
    appSource,
    /aria-expanded=\{moreMenuOpen\}/,
    "App.tsx must render a disclosure toggle button with aria-expanded",
  );
  assert.match(
    appSource,
    /aria-controls="nav-secondary-menu"/,
    "App.tsx disclosure button must reference #nav-secondary-menu via aria-controls",
  );
  assert.match(
    appSource,
    /event\.key\s*===\s*"Escape"/,
    "App.tsx disclosure menu must support closing with the Escape key",
  );

  // Parseia todas as tags <loc>...</loc> de public/sitemap.xml
  const locMatches = [...sitemapXml.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/g)].map((m) =>
    m[1].trim(),
  );
  const expectedLocs = CANONICAL_PUBLIC_ROUTES.map((route) =>
    route === "/" ? "https://arkhe.computer/" : `https://arkhe.computer${route}`,
  );

  assert.equal(
    new Set(locMatches).size,
    locMatches.length,
    "public/sitemap.xml must not contain duplicate <loc> entries",
  );
  assert.deepEqual(
    locMatches,
    expectedLocs,
    `public/sitemap.xml must cover all 13 canonical routes exactly (found ${locMatches.length}: ${locMatches.join(", ")})`,
  );
});

test("App.tsx delegates SEO exclusively to src/route-seo.ts (single source of truth) and handles 404 noindex + recovery", async () => {
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  const routeSeoSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "route-seo.ts"), "utf8");
  const { ROUTE_SEO_METADATA, NOT_FOUND_SEO_METADATA, resolveRouteSeoMetadata } = await import(
    "../src/route-seo.ts"
  );

  // App.tsx deve re-exportar os contratos de SEO a partir da fonte única ./route-seo
  assert.match(
    appSource,
    /export\s*\{[\s\S]*?\btype\s+RouteSeoMetadata\b[\s\S]*?\}\s*from\s*"\.\/route-seo"/,
    "App.tsx must re-export RouteSeoMetadata from ./route-seo",
  );
  assert.match(
    appSource,
    /export\s*\{[\s\S]*?\bROUTE_SEO_METADATA\b[\s\S]*?\}\s*from\s*"\.\/route-seo"/,
    "App.tsx must re-export ROUTE_SEO_METADATA from ./route-seo",
  );
  assert.match(
    appSource,
    /export\s*\{[\s\S]*?\bNOT_FOUND_SEO_METADATA\b[\s\S]*?\}\s*from\s*"\.\/route-seo"/,
    "App.tsx must re-export NOT_FOUND_SEO_METADATA from ./route-seo",
  );
  assert.match(
    appSource,
    /export\s*\{[\s\S]*?\bresolveRouteSeoMetadata\b[\s\S]*?\}\s*from\s*"\.\/route-seo"/,
    "App.tsx must re-export resolveRouteSeoMetadata from ./route-seo",
  );
  assert.doesNotMatch(
    appSource,
    /export\s+const\s+ROUTE_SEO_METADATA\s*:/,
    "App.tsx must not duplicate ROUTE_SEO_METADATA locally",
  );
  assert.doesNotMatch(
    appSource,
    /function\s+syncDocumentHead\s*\(/,
    "App.tsx must not duplicate syncDocumentHead locally",
  );

  assert.deepEqual(
    Object.keys(ROUTE_SEO_METADATA),
    CANONICAL_PUBLIC_ROUTES,
    "ROUTE_SEO_METADATA must define metadata for all canonical routes",
  );

  for (const route of CANONICAL_PUBLIC_ROUTES) {
    const meta = resolveRouteSeoMetadata(route);
    assert.ok(
      meta.title.length > 0 && meta.title.length <= 60,
      `Route ${route} title must be 1..60 chars (got ${meta.title.length}: "${meta.title}")`,
    );
    assert.ok(
      meta.description.length >= 30 && meta.description.length <= 160,
      `Route ${route} description must be 30..160 chars (got ${meta.description.length})`,
    );
    const expectedCanonical =
      route === "/" ? "https://arkhe.computer/" : `https://arkhe.computer${route}`;
    assert.equal(
      meta.canonical,
      expectedCanonical,
      `Route ${route} must define self-referencing canonical URL`,
    );
    assert.equal(meta.robots, "index, follow", `Route ${route} must be indexable`);
  }

  // /index.html e /<rota>/index.html (servidores estáticos / LHCI staticDistDir) devem canonicalizar para a rota real
  assert.deepEqual(
    resolveRouteSeoMetadata("/index.html"),
    ROUTE_SEO_METADATA["/"],
    "/index.html must resolve to root route SEO metadata instead of 404 noindex",
  );
  assert.deepEqual(
    resolveRouteSeoMetadata("/chain/index.html"),
    ROUTE_SEO_METADATA["/chain"],
    "/chain/index.html must resolve to /chain SEO metadata instead of 404 noindex",
  );

  // Rota desconhecida (404) deve aplicar noindex, nofollow e não emitir canonical enganoso
  const notFoundMeta = resolveRouteSeoMetadata("/rota-inexistente-404");
  assert.deepEqual(notFoundMeta, NOT_FOUND_SEO_METADATA);
  assert.ok(notFoundMeta.title.length > 0 && notFoundMeta.title.length <= 60);
  assert.ok(notFoundMeta.description.length >= 30 && notFoundMeta.description.length <= 160);
  assert.equal(notFoundMeta.robots, "noindex, nofollow");
  assert.equal(notFoundMeta.canonical, null);

  // App.tsx 404 page must provide recovery links to /, /status, /verify, /developers
  for (const recoveryPath of ["/status", "/verify", "/developers"]) {
    assert.match(
      appSource,
      new RegExp(`navigate\\("${recoveryPath}"\\)`),
      `App.tsx 404 page must provide recovery action to ${recoveryPath}`,
    );
  }

  // App.tsx must differentiate /developers, /docs, and /system
  assert.doesNotMatch(
    appSource,
    /case\s+"\/developers":\s*\n\s*case\s+"\/docs":/,
    "App.tsx must differentiate /developers and /docs routes instead of fallthrough",
  );

  // Verifica delegação única de <head> em useEffect([route]) sem mutação dupla
  assert.match(
    appSource,
    /useEffect\(\s*\(\)\s*=>\s*\{\s*applyRouteSeoToDocument\(route\);\s*\},\s*\[route\]\s*\)/,
    "App.tsx must delegate document head sync exclusively to applyRouteSeoToDocument(route) inside useEffect([route])",
  );
  assert.match(
    routeSeoSource,
    /document\.title\s*=/,
    "applyRouteSeoToDocument must update document.title",
  );
  assert.match(
    routeSeoSource,
    /meta\[name="description"\]/,
    "applyRouteSeoToDocument must update <meta name='description'>",
  );
  assert.match(
    routeSeoSource,
    /link\[rel="canonical"\]/,
    "applyRouteSeoToDocument must synchronize <link rel='canonical'>",
  );
  assert.match(
    routeSeoSource,
    /meta\[name="robots"\]/,
    "applyRouteSeoToDocument must synchronize <meta name='robots'> (including noindex, nofollow on 404)",
  );
  assert.match(appSource, /\/api\/status/, "App.tsx must fetch GET /api/status live for /status");
  assert.match(appSource, /\/api\/overview/, "App.tsx must fetch GET /api/overview live");
  assert.match(appSource, /\/api\/architecture/, "App.tsx must fetch GET /api/architecture live");
  assert.match(appSource, /\/api\/chain/, "App.tsx must fetch GET /api/chain live");
  assert.match(appSource, /\/api\/spec/, "App.tsx must fetch GET /api/spec live");
});

test("src/route-seo.ts define contrato único de SEO por rota em pt-BR e integra App.tsx e public/sitemap.xml", async () => {
  const routeSeo = await import("../src/route-seo.ts");
  const expectedPaths = [
    "/",
    "/platform",
    "/system",
    "/chain",
    "/usf",
    "/governance",
    "/lab",
    "/network",
    "/verify",
    "/creator",
    "/developers",
    "/docs",
    "/status",
  ];

  assert.equal(routeSeo.SITE_ORIGIN, "https://arkhe.computer");
  assert.deepEqual(
    routeSeo.ROUTE_SEO_ENTRIES.map((entry) => entry.path),
    expectedPaths,
    "ROUTE_SEO_ENTRIES deve cobrir exatamente as 9 rotas canônicas do portal",
  );

  const seenCanonicals = new Set();
  const seenTitles = new Set();
  for (const entry of routeSeo.ROUTE_SEO_ENTRIES) {
    assert.ok(
      entry.title.length > 0 && entry.title.length <= 60,
      `Título fora do limite SEO (<=60) em ${entry.path}: "${entry.title}" (${entry.title.length})`,
    );
    assert.ok(
      entry.description.length >= 30 && entry.description.length <= 160,
      `Description fora do limite SEO (30..160) em ${entry.path}: (${entry.description.length})`,
    );
    const expectedCanonical =
      entry.path === "/" ? "https://arkhe.computer/" : `https://arkhe.computer${entry.path}`;
    assert.equal(entry.canonical, expectedCanonical);
    assert.ok(!seenCanonicals.has(entry.canonical), `Canonical duplicado: ${entry.canonical}`);
    assert.ok(!seenTitles.has(entry.title), `Título duplicado: ${entry.title}`);
    seenCanonicals.add(entry.canonical);
    seenTitles.add(entry.title);
    assert.deepEqual(routeSeo.getRouteSeo(`${entry.path}/`), entry);
  }

  assert.equal(routeSeo.getRouteSeo("/index.html").path, "/");
  assert.equal(routeSeo.getRouteSeo("/chain/index.html").path, "/chain");
  assert.equal(routeSeo.getRouteSeo("/rota-inexistente").path, "/404");

  // Sitemap deve listar exatamente todas as 9 rotas canônicas do mapa src/route-seo.ts
  const sitemapPath = path.join(PROJECT_ROOT, "public", "sitemap.xml");
  const sitemap = fs.readFileSync(sitemapPath, "utf8");
  const sitemapLocs = [...sitemap.matchAll(/<loc>(https:\/\/[^<]+)<\/loc>/g)].map((m) => m[1]);
  assert.deepEqual(
    sitemapLocs,
    routeSeo.ROUTE_SEO_ENTRIES.map((entry) => entry.canonical),
    "public/sitemap.xml deve espelhar exatamente todas as rotas canônicas de src/route-seo.ts",
  );

  // App.tsx deve consumir src/route-seo.ts para sincronizar título, description e canonical no SPA
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  assert.match(
    appSource,
    /from\s+"\.\/route-seo"/,
    "src/App.tsx deve importar o mapa único de SEO em ./route-seo",
  );
  assert.match(
    appSource,
    /applyRouteSeoToDocument\s*\(\s*route\s*\)/,
    "src/App.tsx deve chamar applyRouteSeoToDocument(route) ao mudar de rota",
  );
});

test("vite.config.ts materializa HTML estático por rota com <title>, description e canonical nativos", async () => {
  const routeSeo = await import("../src/route-seo.ts");
  const viteBin = path.join(PROJECT_ROOT, "node_modules", "vite", "bin", "vite.js");
  const tmpOutDir = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-computer-static-routes-"));

  try {
    execFileSync(process.execPath, [viteBin, "build", "--outDir", tmpOutDir, "--emptyOutDir"], {
      cwd: PROJECT_ROOT,
      stdio: "pipe",
    });

    const robotsPath = path.join(PROJECT_ROOT, "public", "robots.txt");
    const sitemapPath = path.join(PROJECT_ROOT, "public", "sitemap.xml");
    const manifestPath = path.join(PROJECT_ROOT, "public", "manifest.webmanifest");

    for (const entry of routeSeo.ROUTE_SEO_ENTRIES) {
      const htmlPath =
        entry.path === "/"
          ? path.join(tmpOutDir, "index.html")
          : path.join(tmpOutDir, entry.path.slice(1), "index.html");

      assert.ok(
        fs.existsSync(htmlPath),
        `Build deve materializar arquivo HTML estático para a rota ${entry.path} (${htmlPath})`,
      );

      const html = fs.readFileSync(htmlPath, "utf8");
      assert.ok(
        html.includes(`<title>${entry.title}</title>`),
        `${entry.path}: HTML estático deve conter <title>${entry.title}</title>`,
      );
      assert.ok(
        html.includes(`name="description" content="${entry.description}"`),
        `${entry.path}: HTML estático deve conter meta description nativa da rota`,
      );
      assert.ok(
        html.includes(`<link rel="canonical" href="${entry.canonical}" />`),
        `${entry.path}: HTML estático deve conter <link rel="canonical" href="${entry.canonical}" />`,
      );
      assert.ok(
        html.includes(`property="og:url" content="${entry.canonical}"`),
        `${entry.path}: HTML estático deve conter og:url canônico da rota`,
      );

      const seoReport = checkHtmlApp({
        name: `arkhe-computer:${entry.path}`,
        indexHtmlPath: htmlPath,
        robotsPath,
        sitemapPath,
        manifestPath,
        rootDir: PROJECT_ROOT,
      });
      assert.equal(
        seoReport.ok,
        true,
        `Violações SEO no HTML estático de ${entry.path}: ${seoReport.violations
          .map((v) => `[${v.code}] ${v.message}`)
          .join("; ")}`,
      );
    }
  } finally {
    fs.rmSync(tmpOutDir, { recursive: true, force: true });
  }
});

test("UsfPanel exports resolveUsfConnectivityState and wires online/offline listeners with fail-closed HOLD degradation", async () => {
  const ts = (await import("typescript")).default;
  const usfSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "UsfPanel.tsx"),
    "utf8",
  );

  // Contrato da função pura e listeners reativos com cleanup
  assert.match(
    usfSource,
    /export\s+function\s+resolveUsfConnectivityState\s*\(/,
    "UsfPanel.tsx must export pure function resolveUsfConnectivityState",
  );
  assert.match(
    usfSource,
    /CONEXAO_OFFLINE_DADOS_EM_CACHE/,
    "UsfPanel.tsx must surface CONEXAO_OFFLINE_DADOS_EM_CACHE reason code when offline",
  );
  assert.match(
    usfSource,
    /navigator\.onLine\s*===\s*false/,
    "UsfPanel.tsx deve falhar fechado quando navigator.onLine === false",
  );
  assert.match(
    usfSource,
    /window\.addEventListener\(\s*"offline"/,
    "UsfPanel.tsx deve registrar listener window 'offline' para degradar fail-closed para HOLD",
  );
  assert.match(
    usfSource,
    /window\.addEventListener\(\s*"online"/,
    "UsfPanel.tsx deve registrar listener window 'online' para revalidar /api/usf ao reconectar",
  );
  assert.match(
    usfSource,
    /window\.removeEventListener\(\s*"offline"/,
    "UsfPanel.tsx deve remover listener window 'offline' no cleanup do efeito",
  );
  assert.match(
    usfSource,
    /window\.removeEventListener\(\s*"online"/,
    "UsfPanel.tsx deve remover listener window 'online' no cleanup do efeito",
  );

  const { degradeUsfSnapshotToHold } = await import("../src/data/snapshot.ts");
  const { buildUsfView, USF_AC_MATRIX_TELEMETRY_V1 } = await import("../lib/ecosystem.js");
  const sf = ts.createSourceFile(
    "UsfPanel.tsx",
    usfSource,
    ts.ScriptTarget.ES2022,
    true,
    ts.ScriptKind.TSX,
  );
  const neededNames = new Set([
    "NON_PROMOTABLE_FAIL_CLOSED_STATUSES",
    "resolveUsfConnectivityState",
  ]);
  const snippets = [];
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name && neededNames.has(stmt.name.text)) {
      snippets.push(usfSource.slice(stmt.pos, stmt.end));
    } else if (ts.isVariableStatement(stmt)) {
      const hasNeeded = stmt.declarationList.declarations.some(
        (d) => ts.isIdentifier(d.name) && neededNames.has(d.name.text),
      );
      if (hasNeeded) {
        snippets.push(usfSource.slice(stmt.pos, stmt.end));
      }
    }
  }
  const pureTs = snippets.join("\n").replace(/\bexport\s+/g, "");
  const compiled = ts.transpileModule(pureTs, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText;
  const { resolveUsfConnectivityState } = new Function(
    "degradeUsfSnapshotToHold",
    `${compiled}\nreturn { resolveUsfConnectivityState };`,
  )(degradeUsfSnapshotToHold);

  const freshArtifact = createSignedUsfArtifactFixture({
    measuredAtUtc: USF_AC_MATRIX_TELEMETRY_V1.measured_at_utc,
    maxAgeSeconds: USF_AC_MATRIX_TELEMETRY_V1.max_age_seconds,
  });
  const measuredAtMs = Date.parse(freshArtifact.measured_at_utc);
  const liveView = buildUsfView({ nowMs: measuredAtMs, artifact: freshArtifact });
  assert.equal(liveView.ok, true);
  const liveSnapshot = liveView.data;
  assert.equal(liveSnapshot.telemetry.status, "FRESH");

  // 1. Offline a partir de telemetria VERIFIED -> degrada imediatamente para HOLD sem mascarar cache
  const offlineFromLive = resolveUsfConnectivityState(liveSnapshot, false);
  assert.equal(offlineFromLive.payload.telemetry.status, "HOLD");
  assert.equal(offlineFromLive.payload.epistemicTauLabelPtBr, "HIPÓTESE");
  assert.equal(offlineFromLive.payload.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(offlineFromLive.payload.summary.passed_ac_gates, 0);
  assert.equal(offlineFromLive.payload.summary.verified_labs, 0);
  assert.equal(offlineFromLive.dataSource, "degraded-hold");
  assert.equal(offlineFromLive.reasonCode, "CONEXAO_OFFLINE_DADOS_EM_CACHE");
  assert.match(offlineFromLive.alertMessage ?? "", /CONEXAO_OFFLINE_DADOS_EM_CACHE/);
  assert.equal(offlineFromLive.shouldRevalidate, false);

  // 2. Retorno online a partir de HOLD -> solicita revalidação sem promover cache a VERIFIED
  const onlineFromHold = resolveUsfConnectivityState(offlineFromLive.payload, true);
  assert.equal(onlineFromHold.payload.telemetry.status, "HOLD");
  assert.equal(onlineFromHold.shouldRevalidate, true);
  assert.equal(onlineFromHold.reasonCode, null);

  // 3. Estados FAIL_CLOSED_EXPIRED e FAIL_CLOSED_INVALID nunca são promovidos nem suavizados
  for (const strictStatus of ["FAIL_CLOSED_EXPIRED", "FAIL_CLOSED_INVALID"]) {
    const strictSnapshot = {
      ...liveSnapshot,
      epistemicTauLabelPtBr: "HIPÓTESE",
      canonicalTauPtBr: "HIPÓTESE",
      summary: { ...liveSnapshot.summary, passed_ac_gates: 0, verified_labs: 0 },
      telemetry: { ...liveSnapshot.telemetry, status: strictStatus },
    };

    const offlineStrict = resolveUsfConnectivityState(strictSnapshot, false);
    assert.equal(offlineStrict.payload.telemetry.status, strictStatus);
    assert.equal(offlineStrict.reasonCode, "CONEXAO_OFFLINE_DADOS_EM_CACHE");
    assert.equal(offlineStrict.shouldRevalidate, false);

    const onlineStrict = resolveUsfConnectivityState(offlineStrict.payload, true);
    assert.equal(onlineStrict.payload.telemetry.status, strictStatus);
    assert.notEqual(onlineStrict.payload.telemetry.status, "VERIFIED");
    assert.equal(onlineStrict.shouldRevalidate, true);
  }
});

function parseHexColor(hex) {
  const normalized = hex.trim().toLowerCase();
  const shortMatch = normalized.match(/^#([0-9a-f]{3})$/);
  if (shortMatch) {
    const [r, g, b] = shortMatch[1].split("").map((ch) => parseInt(ch + ch, 16));
    return [r, g, b];
  }
  const fullMatch = normalized.match(/^#([0-9a-f]{6})$/);
  assert.ok(fullMatch, `Cor hexadecimal inválida: ${hex}`);
  return [
    parseInt(fullMatch[1].slice(0, 2), 16),
    parseInt(fullMatch[1].slice(2, 4), 16),
    parseInt(fullMatch[1].slice(4, 6), 16),
  ];
}

function relativeLuminance(hex) {
  const [r, g, b] = parseHexColor(hex).map((channel) => {
    const srgb = channel / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function wcagContrastRatio(hexA, hexB) {
  const lumA = relativeLuminance(hexA);
  const lumB = relativeLuminance(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

function loadArkheTokensCss() {
  const installedPath = path.join(
    PROJECT_ROOT,
    "node_modules",
    "@arkhe",
    "tokens",
    "dist",
    "tokens.css",
  );
  if (fs.existsSync(installedPath)) {
    return fs.readFileSync(installedPath, "utf8");
  }
  const tarballPath = path.join(REPO_ROOT, "arkhe-ui", "vendor", "arkhe-tokens-0.1.0.tgz");
  const extract = spawnSync("tar", ["-xOf", tarballPath, "package/dist/tokens.css"], {
    encoding: "utf8",
  });
  assert.equal(
    extract.status,
    0,
    `Falha ao ler tokens.css de ${tarballPath}: ${extract.stderr || extract.stdout}`,
  );
  return extract.stdout;
}

function parseRootCssTokens(cssText, baseTokens = {}) {
  const tokens = { ...baseTokens };
  const withoutLightMedia = cssText.replace(
    /@media\s*\(\s*prefers-color-scheme\s*:\s*light\s*\)\s*\{\s*:root\s*\{[\s\S]*?\}\s*\}/g,
    "",
  );
  for (const match of withoutLightMedia.matchAll(/(?::root|\[data-theme="dark"\])\s*\{([\s\S]*?)\}/g)) {
    for (const decl of match[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
      tokens[decl[1]] = decl[2].trim();
    }
  }
  return tokens;
}

function resolveCssColor(value, tokens, depth = 0) {
  assert.ok(depth < 16, `Referência circular de token CSS ao resolver: ${value}`);
  const trimmed = value.trim();
  const varMatch = trimmed.match(/var\(\s*(--[a-z0-9-]+)\s*\)/i);
  if (varMatch) {
    const resolved = tokens[varMatch[1]];
    assert.ok(resolved, `Token CSS não encontrado em :root: ${varMatch[1]}`);
    return resolveCssColor(resolved, tokens, depth + 1);
  }
  const hexMatch = trimmed.match(/#[0-9a-f]{3,6}\b/i);
  assert.ok(hexMatch, `Não foi possível resolver cor CSS de "${value}"`);
  return hexMatch[0];
}

function extractCssRuleBody(cssText, selectorPattern) {
  const match = cssText.match(new RegExp(`${selectorPattern}\\s*\\{([\\s\\S]*?)\\}`));
  assert.ok(match, `Regra CSS não encontrada para seletor: ${selectorPattern}`);
  return match[1];
}

function extractBorderColor(ruleBody, tokens) {
  const borderMatch = ruleBody.match(/\bborder(?:-color)?\s*:\s*([^;]+);/i);
  assert.ok(borderMatch, `Propriedade border/border-color ausente na regra:\n${ruleBody}`);
  return resolveCssColor(borderMatch[1], tokens);
}

function listTsxFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listTsxFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith(".tsx")) {
      results.push(fullPath);
    }
  }
  return results;
}

test("styles.css, src/**/*.tsx e lighthouserc.json cumprem WCAG 2.2 SC 1.4.11 (>= 3.0:1), zero inline styles e accessibility >= 0.95", () => {
  const stylesPath = path.join(PROJECT_ROOT, "src", "styles.css");
  const css = fs.readFileSync(stylesPath, "utf8");
  const arkheTokens = parseRootCssTokens(loadArkheTokensCss());
  const tokens = parseRootCssTokens(css, arkheTokens);

  const borderStrong = resolveCssColor("var(--border-strong)", tokens);
  const bgElevated = resolveCssColor("var(--bg-elevated)", tokens);
  const bgSurface = resolveCssColor("var(--bg-surface)", tokens);
  const bgCanvas = resolveCssColor("var(--bg-canvas)", tokens);
  const bgCode = resolveCssColor("var(--bg-code)", tokens);

  for (const [label, bg] of [
    ["--bg-elevated", bgElevated],
    ["--bg-surface", bgSurface],
    ["--bg-canvas", bgCanvas],
    ["--bg-code", bgCode],
  ]) {
    const ratio = wcagContrastRatio(borderStrong, bg);
    assert.ok(
      ratio >= 3.0,
      `--border-strong (${borderStrong}) sobre ${label} (${bg}) tem contraste ${ratio.toFixed(2)}:1 (< 3.0:1 WCAG 2.2 SC 1.4.11)`,
    );
  }

  // Bordas de controles interativos: .btn, .endpoint-btn e .field-input/.field-select/.field-textarea
  const btnRule = extractCssRuleBody(css, "\\.btn");
  const btnBorder = extractBorderColor(btnRule, tokens);
  for (const [label, bg] of [
    ["--bg-elevated", bgElevated],
    ["--bg-surface", bgSurface],
  ]) {
    const ratio = wcagContrastRatio(btnBorder, bg);
    assert.ok(
      ratio >= 3.0,
      `Borda de .btn (${btnBorder}) sobre ${label} (${bg}) tem contraste ${ratio.toFixed(2)}:1 (< 3.0:1)`,
    );
  }

  const endpointBtnRule = extractCssRuleBody(css, "\\.endpoint-btn");
  const endpointBtnBorder = extractBorderColor(endpointBtnRule, tokens);
  for (const [label, bg] of [
    ["--bg-surface", bgSurface],
    ["--bg-canvas", bgCanvas],
  ]) {
    const ratio = wcagContrastRatio(endpointBtnBorder, bg);
    assert.ok(
      ratio >= 3.0,
      `Borda de .endpoint-btn (${endpointBtnBorder}) sobre ${label} (${bg}) tem contraste ${ratio.toFixed(2)}:1 (< 3.0:1)`,
    );
  }

  const fieldRule = extractCssRuleBody(
    css,
    "\\.field-input,\\s*\\.field-select,\\s*\\.field-textarea",
  );
  const fieldBorder = extractBorderColor(fieldRule, tokens);
  for (const [label, bg] of [
    ["--bg-code", bgCode],
    ["--bg-surface", bgSurface],
  ]) {
    const ratio = wcagContrastRatio(fieldBorder, bg);
    assert.ok(
      ratio >= 3.0,
      `Borda de .field-* (${fieldBorder}) sobre ${label} (${bg}) tem contraste ${ratio.toFixed(2)}:1 (< 3.0:1)`,
    );
  }

  // Zero estilos inline (style={{) em src/**/*.tsx
  const srcDir = path.join(PROJECT_ROOT, "src");
  const tsxFiles = listTsxFiles(srcDir);
  assert.ok(tsxFiles.length > 0, "Deve existir ao menos um arquivo .tsx em src/");
  const inlineStyleViolations = [];
  for (const filePath of tsxFiles) {
    const source = fs.readFileSync(filePath, "utf8");
    if (/style\s*=\s*\{\{/.test(source)) {
      inlineStyleViolations.push(path.relative(PROJECT_ROOT, filePath));
    }
  }
  assert.deepEqual(
    inlineStyleViolations,
    [],
    `Encontrados estilos inline proibidos (style={{) em: ${inlineStyleViolations.join(", ")}`,
  );

  // Orçamento Lighthouse CI: categories:accessibility >= 0.95 em modo fail-closed ('error')
  const lhciPath = path.join(PROJECT_ROOT, "lighthouserc.json");
  const lhciConfig = JSON.parse(fs.readFileSync(lhciPath, "utf8"));
  const a11yAssertion = lhciConfig.ci?.assert?.assertions?.["categories:accessibility"];
  assert.ok(
    Array.isArray(a11yAssertion) && a11yAssertion[0] === "error",
    "lighthouserc.json deve exigir categories:accessibility em modo fail-closed ('error')",
  );
  assert.ok(
    typeof a11yAssertion[1]?.minScore === "number" && a11yAssertion[1].minScore >= 0.95,
    "lighthouserc.json deve exigir categories:accessibility com minScore >= 0.95",
  );
});

test("consumidor fail-closed: @arkhe/tokens, slop:gate --strict (tell_score=0) e acoplamento no CI bloqueiam regressões", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8"));
  assert.equal(
    pkg.dependencies?.["@arkhe/tokens"],
    "file:../../arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz",
    "package.json deve consumir o tarball canônico @arkhe/tokens",
  );
  const vendorTarballPath = path.join(REPO_ROOT, "arkhe-ui", "vendor", "arkhe-tokens-0.1.0.tgz");
  const expectedIntegrity = `sha512-${crypto
    .createHash("sha512")
    .update(fs.readFileSync(vendorTarballPath))
    .digest("base64")}`;
  const packageLock = JSON.parse(
    fs.readFileSync(path.join(PROJECT_ROOT, "package-lock.json"), "utf8"),
  );
  assert.equal(
    packageLock.packages?.["node_modules/@arkhe/tokens"]?.integrity,
    expectedIntegrity,
    "projects/arkhe-computer/package-lock.json deve sincronizar packages['node_modules/@arkhe/tokens'].integrity com arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz",
  );
  assert.match(
    String(pkg.scripts?.["slop:gate"] ?? ""),
    /check-css-tokens\.mjs\s+--slop-gate\s+--strict\s+--target\s+\./,
    "package.json deve declarar script slop:gate com --slop-gate --strict --target .",
  );

  const mainTsx = fs.readFileSync(path.join(PROJECT_ROOT, "src", "main.tsx"), "utf8");
  const tokensImportIdx = mainTsx.indexOf("@arkhe/tokens/tokens.css");
  const localStylesImportIdx = mainTsx.indexOf("./styles.css");
  assert.ok(tokensImportIdx !== -1, "src/main.tsx deve importar @arkhe/tokens/tokens.css");
  assert.ok(
    tokensImportIdx < localStylesImportIdx,
    "src/main.tsx deve importar @arkhe/tokens/tokens.css antes de ./styles.css",
  );

  const indexHtml = fs.readFileSync(path.join(PROJECT_ROOT, "index.html"), "utf8");
  assert.doesNotMatch(
    indexHtml,
    /<html\b[^>]*\bdata-theme="dark"/,
    'index.html não deve fixar data-theme="dark" em <html> para preservar prefers-color-scheme: light em @arkhe/tokens',
  );

  const workflow = fs.readFileSync(
    path.join(REPO_ROOT, ".github", "workflows", "arkhe-computer-ci.yml"),
    "utf8",
  );
  const testStepIdx = workflow.indexOf("npm test");
  const slopGateStepIdx = workflow.indexOf("npm run slop:gate");
  assert.ok(
    slopGateStepIdx !== -1,
    ".github/workflows/arkhe-computer-ci.yml deve invocar npm run slop:gate",
  );
  assert.ok(
    slopGateStepIdx > testStepIdx,
    ".github/workflows/arkhe-computer-ci.yml deve executar npm run slop:gate após npm test",
  );

  // Integridade fail-closed: SHA-512 do tarball canônico @arkhe/tokens deve bater com package-lock.json
  const vendorTarball = path.join(REPO_ROOT, "arkhe-ui", "vendor", "arkhe-tokens-0.1.0.tgz");
  const lockfile = JSON.parse(
    fs.readFileSync(path.join(PROJECT_ROOT, "package-lock.json"), "utf8"),
  );
  const tarballBytes = fs.readFileSync(vendorTarball);

  const assertTokensLockfileIntegrity = (lockfileDoc, tgzBuffer) => {
    const entry = lockfileDoc?.packages?.["node_modules/@arkhe/tokens"];
    assert.ok(
      entry && typeof entry === "object",
      'package-lock.json deve declarar packages["node_modules/@arkhe/tokens"]',
    );
    assert.equal(
      entry.resolved,
      "file:../../arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz",
      'packages["node_modules/@arkhe/tokens"].resolved deve apontar para o tarball canônico',
    );
    const expectedIntegrity = `sha512-${crypto.createHash("sha512").update(tgzBuffer).digest("base64")}`;
    assert.equal(
      entry.integrity,
      expectedIntegrity,
      `Digest integrity de @arkhe/tokens em package-lock.json divergiu do tarball canônico ${vendorTarball}`,
    );
  };

  assertTokensLockfileIntegrity(lockfile, tarballBytes);

  // Simulação negativa: alterar 1 byte do digest integrity deve falhar fechado
  const validDigestBytes = Buffer.from(
    lockfile.packages["node_modules/@arkhe/tokens"].integrity.replace(/^sha512-/, ""),
    "base64",
  );
  validDigestBytes[0] ^= 0x01;
  const tamperedLockfile = structuredClone(lockfile);
  tamperedLockfile.packages["node_modules/@arkhe/tokens"].integrity = `sha512-${validDigestBytes.toString("base64")}`;
  assert.throws(
    () => assertTokensLockfileIntegrity(tamperedLockfile, tarballBytes),
    /Digest integrity de @arkhe\/tokens/,
    "Alterar 1 byte do campo integrity deve falhar fechado",
  );

  // Blindagem de cache no CI: todos os jobs (verify, deploy-preview, deploy-production) devem incluir o tarball local em cache-dependency-path
  const cacheDepBlocks = [
    ...workflow.matchAll(
      /^(\s*)cache-dependency-path:[ \t]*(.*)\r?\n((?:\1[ \t]+.+\r?\n)*)/gm,
    ),
  ];
  assert.equal(
    cacheDepBlocks.length,
    3,
    ".github/workflows/arkhe-computer-ci.yml deve declarar cache-dependency-path nos 3 jobs (verify, deploy-preview, deploy-production)",
  );
  for (const [, , inlineValue, multilineBlock] of cacheDepBlocks) {
    const combinedPaths = `${inlineValue}\n${multilineBlock}`;
    assert.match(
      combinedPaths,
      /projects\/arkhe-computer\/package-lock\.json/,
      "cache-dependency-path deve incluir projects/arkhe-computer/package-lock.json",
    );
    assert.match(
      combinedPaths,
      /arkhe-ui\/vendor\/arkhe-tokens-0\.1\.0\.tgz/,
      "cache-dependency-path deve incluir arkhe-ui/vendor/arkhe-tokens-0.1.0.tgz contra drift de cache local",
    );
  }

  const gateScript = path.join(REPO_ROOT, "arkhe-ui", "scripts", "check-css-tokens.mjs");
  const passRun = spawnSync(
    process.execPath,
    [gateScript, "--slop-gate", "--strict", "--target", "."],
    { cwd: PROJECT_ROOT, encoding: "utf8" },
  );
  assert.equal(
    passRun.status,
    0,
    `slop:gate --strict deve passar em projects/arkhe-computer: ${passRun.stderr || passRun.stdout}`,
  );
  assert.match(passRun.stdout, /status=PASS/);
  assert.match(passRun.stdout, /tell_score=0\b/);
  assert.match(passRun.stdout, /"distinct_uncontracted_hex":0/);
  assert.match(passRun.stdout, /"micro_text":0/);
  assert.match(passRun.stdout, /"off_scale_spacing":0/);
  assert.match(passRun.stdout, /"em_dashes":0/);

  // Regressões sintéticas devem falhar fechado (exit code != 0)
  const baseStyles = fs.readFileSync(path.join(PROJECT_ROOT, "src", "styles.css"), "utf8");

  const runSyntheticCase = (stylesCss, tsxContent) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-computer-slop-neg-"));
    try {
      fs.mkdirSync(path.join(tmpDir, "src"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, "package.json"),
        JSON.stringify({
          name: "synthetic-arkhe-computer",
          dependencies: {
            "@arkhe/tokens": `file:${vendorTarball}`,
          },
        }),
        "utf8",
      );
      fs.writeFileSync(path.join(tmpDir, "src", "styles.css"), stylesCss, "utf8");
      fs.writeFileSync(path.join(tmpDir, "src", "App.tsx"), tsxContent, "utf8");
      return spawnSync(
        process.execPath,
        [gateScript, "--slop-gate", "--strict", "--target", tmpDir],
        { cwd: PROJECT_ROOT, encoding: "utf8" },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };

  const hexRegression = runSyntheticCase(
    `${baseStyles}\n.regression { color: #123456; }\n`,
    "export function App() { return <main><h1>Ok</h1></main>; }\n",
  );
  assert.notEqual(hexRegression.status, 0, "Hex não contratado deve falhar fechado no slop:gate");
  assert.match(hexRegression.stdout, /"distinct_uncontracted_hex":1/);

  const microTextRegression = runSyntheticCase(
    `${baseStyles}\n.regression { font-size: 0.75rem; }\n`,
    "export function App() { return <main><h1>Ok</h1></main>; }\n",
  );
  assert.notEqual(
    microTextRegression.status,
    0,
    "Micro-texto < 13px (0.75rem) deve falhar fechado no slop:gate",
  );
  assert.match(microTextRegression.stdout, /"micro_text":1/);

  const spacingRegression = runSyntheticCase(
    `${baseStyles}\n.regression { padding: 0.35rem; }\n`,
    "export function App() { return <main><h1>Ok</h1></main>; }\n",
  );
  assert.notEqual(
    spacingRegression.status,
    0,
    "Espaçamento fora da grade de 4px deve falhar fechado no slop:gate",
  );
  assert.match(spacingRegression.stdout, /"off_scale_spacing":1/);

  const emDashRegression = runSyntheticCase(
    baseStyles,
    'export function App() { return <main><h1>Título — subtítulo</h1></main>; }\n',
  );
  assert.notEqual(emDashRegression.status, 0, "Em-dash em copy de UI deve falhar fechado");
  assert.match(emDashRegression.stdout, /"em_dashes":1/);
});

test("styles.css aplica font-variant-numeric: tabular-nums em KPIs, tabelas, metadados e digests", () => {
  const stylesPath = path.join(PROJECT_ROOT, "src", "styles.css");
  const stylesCss = fs.readFileSync(stylesPath, "utf8");

  for (const [label, selectorPattern] of [
    [".kpi-value", "\\.kpi-value"],
    ["table", "\\btable"],
    [".meta-row", "\\.meta-row"],
    [".digest-copy-value", "\\.digest-copy-value"],
  ]) {
    const ruleBody = extractCssRuleBody(stylesCss, selectorPattern);
    assert.match(
      ruleBody,
      /font-variant-numeric\s*:\s*tabular-nums\s*;/,
      `${label} deve declarar font-variant-numeric: tabular-nums`,
    );
  }
});

test("POST /api/csp-report validates report-uri and Reporting API payloads, redacts query strings, classifies noise vs legitimate, and fails closed on oversize/method", async () => {
  const { default: handler } = await import("../api/csp-report.js");
  const { classifyCspViolation } = await import("../lib/backend.js");

  // Classificação determinística unitária
  assert.equal(
    classifyCspViolation({
      documentUri: "https://arkhe.computer/usf",
      blockedUri: "trusted-types-sink",
      sourceFile: "https://arkhe.computer/assets/index.js",
    }),
    "first_party_legitimate",
  );
  assert.equal(
    classifyCspViolation({
      documentUri: "http://localhost:4173/usf",
      blockedUri: "trusted-types-sink",
      sourceFile: "",
    }),
    "first_party_legitimate",
  );
  for (const extScheme of ["chrome-extension:", "moz-extension:", "safari-extension:"]) {
    assert.equal(
      classifyCspViolation({
        documentUri: "https://arkhe.computer/",
        blockedUri: "trusted-types-sink",
        sourceFile: `${extScheme}//ext-id-123/content.js`,
      }),
      "extension_noise",
    );
  }

  // Captura de logs estruturados JSON
  const loggedLines = [];
  const originalInfo = console.info;
  console.info = (...args) => {
    loggedLines.push(args.map(String).join(" "));
  };

  try {
    // 1. Legado application/csp-report (first-party legítimo + redação LGPD)
    const legacyRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/csp-report",
        headers: {
          "content-type": "application/csp-report; charset=utf-8",
          origin: "https://arkhe.computer",
        },
        body: {
          "csp-report": {
            "document-uri": "https://arkhe.computer/usf?session=secret-123&email=a@b.com#frag",
            "violated-directive": "require-trusted-types-for",
            "effective-directive": "require-trusted-types-for",
            "blocked-uri": "trusted-types-sink",
            "source-file": "https://arkhe.computer/assets/app.js?token=abc999#line1",
            "script-sample":
              "Element innerHTML|<script>alert('0123456789abcdefghijklmnopqrstuvwxyz')</script>",
            disposition: "report",
            "line-number": 42,
            "column-number": 7,
          },
        },
      }),
      legacyRes,
    );
    const legacyOut = legacyRes._dump();
    assert.equal(legacyOut.statusCode, 204);
    assert.equal(legacyOut.bodyText, "");
    assert.equal(legacyOut.headers["cache-control"], "no-store");
    assertSecurityHeaders(legacyOut.headers);

    assert.equal(loggedLines.length, 1);
    const legacyRecord = JSON.parse(loggedLines[0]);
    assert.equal(legacyRecord.schema, "arkhe.csp-report.v1");
    assert.equal(legacyRecord.format, "csp-report-legacy");
    assert.equal(legacyRecord.classification, "first_party_legitimate");
    assert.equal(legacyRecord.isNoise, false);
    assert.equal(legacyRecord.documentUri, "https://arkhe.computer/usf");
    assert.equal(legacyRecord.sourceFile, "https://arkhe.computer/assets/app.js");
    assert.ok(!legacyRecord.documentUri.includes("secret-123"));
    assert.ok(!legacyRecord.documentUri.includes("#frag"));
    assert.ok(!legacyRecord.sourceFile.includes("token=abc999"));
    assert.ok(legacyRecord.scriptSample.length <= 40);

    // 2. Reporting API v1 array (application/reports+json) com ruído de extensão + first-party
    const reportingRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/csp-report",
        headers: {
          "content-type": "application/reports+json",
          origin: "https://arkhe.computer",
        },
        body: [
          {
            type: "csp-violation",
            age: 10,
            url: "https://arkhe.computer/?utm_source=test#top",
            body: {
              documentURL: "https://arkhe.computer/chain?api_key=leakme#hash",
              effectiveDirective: "trusted-types",
              violatedDirective: "trusted-types",
              blockedURL: "trusted-types-policy",
              sourceFile: "chrome-extension://abcdef123456/inject.js?secret=xyz#s",
              sample: "default|policy-name-exceeding-forty-characters-total-length-12345",
              disposition: "report",
              lineNumber: 9,
              columnNumber: 2,
            },
          },
          {
            type: "csp-violation",
            age: 12,
            url: "https://arkhe.computer/verify",
            body: {
              documentURL: "https://arkhe.computer/verify?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678",
              effectiveDirective: "require-trusted-types-for",
              violatedDirective: "require-trusted-types-for",
              blockedURL: "trusted-types-sink",
              sourceFile: "moz-extension://99887766/hook.js?k=v",
              sample: "eval",
              disposition: "report",
            },
          },
        ],
      }),
      reportingRes,
    );
    const reportingOut = reportingRes._dump();
    assert.equal(reportingOut.statusCode, 204);
    assert.equal(reportingOut.headers["cache-control"], "no-store");
    assertSecurityHeaders(reportingOut.headers);

    assert.equal(loggedLines.length, 3);
    const extRecord1 = JSON.parse(loggedLines[1]);
    assert.equal(extRecord1.format, "reporting-api-v1");
    assert.equal(extRecord1.classification, "extension_noise");
    assert.equal(extRecord1.isNoise, true);
    assert.equal(extRecord1.documentUri, "https://arkhe.computer/chain");
    assert.equal(extRecord1.sourceFile, "chrome-extension://abcdef123456/inject.js");
    assert.ok(!extRecord1.sourceFile.includes("secret=xyz"));
    assert.ok(extRecord1.scriptSample.length <= 40);

    const extRecord2 = JSON.parse(loggedLines[2]);
    assert.equal(extRecord2.classification, "extension_noise");
    assert.equal(extRecord2.documentUri, "https://arkhe.computer/verify");
    assert.ok(!extRecord2.documentUri.includes("eyJhbGci"));
    assert.equal(extRecord2.sourceFile, "moz-extension://99887766/hook.js");

    // 3. application/json também aceito
    const appJsonRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/csp-report",
        headers: {
          "content-type": "application/json",
        },
        body: {
          "csp-report": {
            "document-uri": "https://arkhe.computer/token=inlineSecret/path",
            "effective-directive": "trusted-types",
            "blocked-uri": "trusted-types-policy",
            "source-file": "safari-extension://com.example.ext/script.js?q=1",
          },
        },
      }),
      appJsonRes,
    );
    assert.equal(appJsonRes._dump().statusCode, 204);
    const appJsonRecord = JSON.parse(loggedLines[3]);
    assert.equal(appJsonRecord.classification, "extension_noise");
    assert.ok(!appJsonRecord.documentUri.includes("inlineSecret"));
  } finally {
    console.info = originalInfo;
  }

  // 4. Método não permitido -> 405
  const getRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/csp-report",
      headers: { "content-type": "application/csp-report" },
    }),
    getRes,
  );
  assert.equal(getRes._dump().statusCode, 405);
  assert.equal(getRes._dump().headers.allow, "POST");
  assertSecurityHeaders(getRes._dump().headers);

  // 5. Content-Type inválido ou ausente -> 415
  for (const badContentType of ["text/plain", "application/x-www-form-urlencoded", ""]) {
    const badCtRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/csp-report",
        headers: badContentType ? { "content-type": badContentType } : {},
        body: { "csp-report": { "document-uri": "https://arkhe.computer/" } },
      }),
      badCtRes,
    );
    assert.equal(
      badCtRes._dump().statusCode,
      415,
      `Content-Type "${badContentType}" deve retornar 415`,
    );
    assertSecurityHeaders(badCtRes._dump().headers);
  }

  // 6. Payload > 16384 bytes -> 413
  const oversizeRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/csp-report",
      headers: { "content-type": "application/csp-report" },
      body: JSON.stringify({
        "csp-report": {
          "document-uri": "https://arkhe.computer/",
          "script-sample": "x".repeat(17000),
        },
      }),
    }),
    oversizeRes,
  );
  assert.equal(oversizeRes._dump().statusCode, 413);
  assertSecurityHeaders(oversizeRes._dump().headers);

  // 7. JSON malformado / estrutura inválida / chave duplicada -> 400
  for (const badBody of ["{bad-json", "[]", "{}", '{"csp-report":{"document-uri":"a","document-uri":"b"}}']) {
    const badBodyRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/csp-report",
        headers: { "content-type": "application/csp-report" },
        body: badBody,
      }),
      badBodyRes,
    );
    assert.equal(badBodyRes._dump().statusCode, 400);
    assertSecurityHeaders(badBodyRes._dump().headers);
  }

  // 8. Origem cruzada -> 403
  const crossOriginRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/csp-report",
      headers: {
        "content-type": "application/csp-report",
        origin: "https://evil.example",
      },
      body: {
        "csp-report": {
          "document-uri": "https://arkhe.computer/",
          "effective-directive": "require-trusted-types-for",
        },
      },
    }),
    crossOriginRes,
  );
  assert.equal(crossOriginRes._dump().statusCode, 403);
  assert.equal(crossOriginRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");
});

function extractCssCustomProperties(cssBlock) {
  const props = {};
  for (const match of cssBlock.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+)\s*;/gi)) {
    props[match[1]] = match[2].trim();
  }
  return props;
}

function loadArkheTokensBase() {
  const tokensCssPath = path.join(
    PROJECT_ROOT,
    "node_modules",
    "@arkhe",
    "tokens",
    "dist",
    "tokens.css",
  );
  const tokensCss = fs.readFileSync(tokensCssPath, "utf8");
  const baseProps = {};
  for (const rootMatch of tokensCss.matchAll(/(?:^|\n):root\s*\{([\s\S]*?)\n\}/g)) {
    Object.assign(baseProps, extractCssCustomProperties(rootMatch[1]));
  }
  return baseProps;
}

function resolveColorToken(tokenName, tokenMap, depth = 0) {
  assert.ok(depth < 16, `Ciclo detectado ao resolver token CSS ${tokenName}`);
  const raw = tokenMap[tokenName];
  if (!raw) return null;
  if (/^#[0-9a-f]{6}$/i.test(raw)) {
    return raw.toLowerCase();
  }
  const varMatch = /^var\(\s*(--[a-z0-9-]+)\s*\)$/i.exec(raw);
  if (varMatch) {
    return resolveColorToken(varMatch[1], tokenMap, depth + 1);
  }
  return raw;
}

function collectFilesRecursive(dirPath, extensions) {
  const collected = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collected.push(...collectFilesRecursive(fullPath, extensions));
    } else if (extensions.some((ext) => entry.name.endsWith(ext))) {
      collected.push(fullPath);
    }
  }
  return collected;
}

test("styles.css enforces WCAG 2.2 AA contrast in dark and light themes, zero inline styles in src/, and LHCI accessibility >= 0.95", () => {
  const cssPath = path.join(PROJECT_ROOT, "src", "styles.css");
  const css = fs.readFileSync(cssPath, "utf8");

  // 1. Declaração dual color-scheme: light dark no bloco :root padrão
  const darkRootMatch = /@layer\s+tokens\s*\{[\s\S]*?:root\s*\{([\s\S]*?)\}/.exec(css);
  assert.ok(darkRootMatch, "styles.css deve definir bloco :root dentro de @layer tokens");
  const darkRootBlock = darkRootMatch[1];
  assert.match(
    darkRootBlock,
    /color-scheme\s*:\s*light\s+dark\s*;/,
    ":root deve declarar color-scheme: light dark;",
  );

  // 2. Bloco @media (prefers-color-scheme: light) e suporte explícito a [data-theme="light"]
  const lightMediaMatch =
    /@media\s*\(\s*prefers-color-scheme\s*:\s*light\s*\)\s*\{\s*:root(?::not\(\[data-theme="dark"\]\))?\s*\{([\s\S]*?)\}\s*\}/.exec(
      css,
    );
  assert.ok(
    lightMediaMatch,
    'styles.css deve definir @media (prefers-color-scheme: light) { :root:not([data-theme="dark"]) { ... } }',
  );
  assert.match(
    css,
    /:root\[data-theme="light"\]\s*\{/,
    'styles.css deve definir :root[data-theme="light"] para seleção manual de tema claro',
  );

  const arkheBaseTokens = loadArkheTokensBase();
  const darkTokens = {
    ...arkheBaseTokens,
    ...extractCssCustomProperties(darkRootBlock),
  };
  const lightTokens = {
    ...darkTokens,
    ...extractCssCustomProperties(lightMediaMatch[1]),
  };

  // Garantir que o tema claro sobrescreve a superfície e o texto primário
  assert.notEqual(
    resolveColorToken("--bg-canvas", lightTokens),
    resolveColorToken("--bg-canvas", darkTokens),
    "Tema claro deve sobrescrever --bg-canvas",
  );
  assert.notEqual(
    resolveColorToken("--text-primary", lightTokens),
    resolveColorToken("--text-primary", darkTokens),
    "Tema claro deve sobrescrever --text-primary",
  );

  const textContrastPairs = [
    ["--text-primary", "--bg-canvas"],
    ["--text-primary", "--bg-surface"],
    ["--text-primary", "--bg-elevated"],
    ["--text-primary", "--bg-input"],
    ["--text-primary", "--status-warn-bg"],
    ["--text-secondary", "--bg-canvas"],
    ["--text-secondary", "--bg-surface"],
    ["--text-secondary", "--bg-elevated"],
    ["--text-secondary", "--status-warn-bg"],
    ["--text-muted", "--bg-canvas"],
    ["--text-muted", "--bg-surface"],
    ["--text-muted", "--bg-elevated"],
    ["--text-code", "--bg-code"],
    ["--accent", "--bg-canvas"],
    ["--accent", "--bg-surface"],
    ["--accent", "--bg-elevated"],
    ["--accent-hover", "--bg-canvas"],
    ["--accent-hover", "--bg-surface"],
    ["--accent-contrast", "--accent"],
    ["--accent-contrast", "--accent-hover"],
    ["--status-ok-text", "--status-ok-bg"],
    ["--status-ok-text", "--bg-surface"],
    ["--status-warn-text", "--status-warn-bg"],
    ["--status-warn-text", "--bg-surface"],
    ["--status-info-text", "--status-info-bg"],
    ["--status-error-text", "--status-error-bg"],
  ];

  const nonTextContrastPairs = [
    ["--border-subtle", "--bg-canvas"],
    ["--border-subtle", "--bg-surface"],
    ["--border-subtle", "--bg-elevated"],
    ["--border-strong", "--bg-canvas"],
    ["--border-strong", "--bg-surface"],
    ["--border-strong", "--bg-elevated"],
    ["--border-strong", "--bg-input"],
    ["--status-ok-border", "--bg-canvas"],
    ["--status-ok-border", "--bg-surface"],
    ["--status-ok-border", "--status-ok-bg"],
    ["--status-warn-border", "--bg-canvas"],
    ["--status-warn-border", "--bg-surface"],
    ["--status-warn-border", "--status-warn-bg"],
    ["--status-info-border", "--bg-canvas"],
    ["--status-info-border", "--bg-surface"],
    ["--status-info-border", "--status-info-bg"],
    ["--status-error-border", "--bg-canvas"],
    ["--status-error-border", "--bg-surface"],
    ["--status-error-border", "--status-error-bg"],
    ["--focus-ring", "--bg-canvas"],
    ["--focus-ring", "--bg-surface"],
    ["--focus-ring", "--bg-elevated"],
  ];

  for (const [themeName, tokens] of [
    ["dark", darkTokens],
    ["light", lightTokens],
  ]) {
    for (const [fgToken, bgToken] of textContrastPairs) {
      const fgHex = resolveColorToken(fgToken, tokens);
      const bgHex = resolveColorToken(bgToken, tokens);
      assert.ok(fgHex, `[${themeName}] Token obrigatório ausente: ${fgToken}`);
      assert.ok(bgHex, `[${themeName}] Token obrigatório ausente: ${bgToken}`);
      const ratio = wcagContrastRatio(fgHex, bgHex);
      assert.ok(
        ratio >= 4.5,
        `[${themeName}] WCAG SC 1.4.3 violado: ${fgToken} (${fgHex}) sobre ${bgToken} (${bgHex}) = ${ratio.toFixed(2)}:1 (< 4.5:1)`,
      );
    }

    for (const [uiToken, bgToken] of nonTextContrastPairs) {
      const uiHex = resolveColorToken(uiToken, tokens);
      const bgHex = resolveColorToken(bgToken, tokens);
      assert.ok(uiHex, `[${themeName}] Token obrigatório ausente: ${uiToken}`);
      assert.ok(bgHex, `[${themeName}] Token obrigatório ausente: ${bgToken}`);
      const ratio = wcagContrastRatio(uiHex, bgHex);
      assert.ok(
        ratio >= 3.0,
        `[${themeName}] WCAG SC 1.4.11 violado: ${uiToken} (${uiHex}) sobre ${bgToken} (${bgHex}) = ${ratio.toFixed(2)}:1 (< 3.0:1)`,
      );
    }
  }

  // 3. Zero style={{ em todos os arquivos TS/TSX sob src/
  const srcFiles = collectFilesRecursive(path.join(PROJECT_ROOT, "src"), [".ts", ".tsx"]);
  assert.ok(srcFiles.length > 0, "src/ deve conter arquivos TypeScript/TSX");
  for (const filePath of srcFiles) {
    const content = fs.readFileSync(filePath, "utf8");
    const relPath = path.relative(PROJECT_ROOT, filePath);
    assert.doesNotMatch(
      content,
      /style=\{\{/,
      `${relPath} não deve conter estilos inline style={{`,
    );
  }

  // 4. Lighthouse CI exige categories:accessibility >= 0.95 em modo fail-closed ("error")
  const lhciPath = path.join(PROJECT_ROOT, "lighthouserc.json");
  const lhciConfig = JSON.parse(fs.readFileSync(lhciPath, "utf8"));
  const a11yAssertion = lhciConfig.ci?.assert?.assertions?.["categories:accessibility"];
  assert.ok(
    Array.isArray(a11yAssertion) && a11yAssertion[0] === "error",
    "lighthouserc.json deve configurar categories:accessibility como fail-closed ('error')",
  );
  assert.ok(
    typeof a11yAssertion[1]?.minScore === "number" && a11yAssertion[1].minScore >= 0.95,
    "lighthouserc.json deve exigir categories:accessibility minScore >= 0.95",
  );
});

test("POST /api/chain-inspect rejeita payload vazio ({}) com HTTP 422, valid: false, missingRequiredKeys, errors[] e operationId (consumer-failing)", async () => {
  const { default: handler } = await import("../api/chain-inspect.js");

  const res = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: { kind: "genesis", payload: {} },
    }),
    res,
  );

  const out = res._dump();
  assert.equal(out.statusCode, 422, "Payload vazio para genesis deve retornar HTTP 422");
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.schema, "arkhe.chain-inspect.v2");
  assert.equal(out.json.valid, false, "Payload vazio nunca pode retornar valid: true");
  assert.equal(out.json.verdict, "INVALID");
  assert.equal(out.json.kind, "genesis");
  assert.match(out.json.operationId, /^chain-inspect-[0-9a-f-]+$/i);
  assert.deepEqual(out.json.summary.requiredKeysPresent, []);
  assert.ok(
    Array.isArray(out.json.summary.missingRequiredKeys) &&
      out.json.summary.missingRequiredKeys.length >= 3,
    "missingRequiredKeys deve listar os campos obrigatórios ausentes do schema genesis",
  );
  for (const key of ["chainId", "genesisTime", "initialHeight", "validators"]) {
    assert.ok(
      out.json.summary.missingRequiredKeys.includes(key),
      `Campo obrigatório '${key}' deve constar em missingRequiredKeys`,
    );
  }
  assert.ok(
    Array.isArray(out.json.errors) && out.json.errors.length >= 4,
    "errors[] deve conter erros estruturados para cada campo ausente",
  );
  assert.equal(out.json.evidence?.canonicalization, "RFC8785-JCS");
  assert.equal(out.json.evidence?.digestAlgorithm, "SHA-256");
});

test("POST /api/chain-inspect preserva propriedades aninhadas via RFC 8785 JCS no digest SHA-256 (captura bug do replacer)", async () => {
  const { default: handler } = await import("../api/chain-inspect.js");

  const payloadA = {
    chainId: "arkhe-devnet-1",
    genesisTime: "2026-12-28T00:00:00.000Z",
    initialHeight: 0,
    validators: [{ id: "val-1", power: 100, pubkey: "ed25519:aaaa" }],
    metadata: { region: "br-sp", quorum: { numerator: 2, denominator: 3 } },
  };
  const payloadB = {
    chainId: "arkhe-devnet-1",
    genesisTime: "2026-12-28T00:00:00.000Z",
    initialHeight: 0,
    validators: [{ id: "val-2", power: 999, pubkey: "ed25519:bbbb" }],
    metadata: { region: "br-rj", quorum: { numerator: 3, denominator: 4 } },
  };
  const payloadAReordered = {
    metadata: { quorum: { denominator: 3, numerator: 2 }, region: "br-sp" },
    validators: [{ pubkey: "ed25519:aaaa", power: 100, id: "val-1" }],
    initialHeight: 0,
    genesisTime: "2026-12-28T00:00:00.000Z",
    chainId: "arkhe-devnet-1",
  };

  const resA = createMockRes();
  await handler(
    createMockReq({ method: "POST", url: "/api/chain-inspect", body: { kind: "genesis", payload: payloadA } }),
    resA,
  );
  const resB = createMockRes();
  await handler(
    createMockReq({ method: "POST", url: "/api/chain-inspect", body: { kind: "genesis", payload: payloadB } }),
    resB,
  );
  const resAReordered = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: { kind: "genesis", payload: payloadAReordered },
    }),
    resAReordered,
  );

  const outA = resA._dump();
  const outB = resB._dump();
  const outAReordered = resAReordered._dump();

  assert.equal(outA.statusCode, 200);
  assert.equal(outB.statusCode, 200);
  assert.equal(outAReordered.statusCode, 200);
  assert.equal(outA.json.valid, true);
  assert.equal(outB.json.valid, true);
  assert.notEqual(
    outA.json.summary.digestSha256,
    outB.json.summary.digestSha256,
    "Payloads com mesmas chaves de topo e valores aninhados distintos DEVEM gerar digests SHA-256 diferentes",
  );
  assert.equal(
    outA.json.summary.digestSha256,
    outAReordered.json.summary.digestSha256,
    "Reordenação de chaves em qualquer nível deve preservar o mesmo digest canônico RFC 8785 JCS",
  );
});

test("POST /api/chain-inspect valida limites de profundidade/tipo e rota /chain expõe ChainWorkbench alinhado ao backend", async () => {
  const { default: handler } = await import("../api/chain-inspect.js");

  // Tipo inválido em anchor (epoch string + rootHash malformado) -> 422
  const badTypesRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "anchor",
        payload: { id: "a-1", epoch: "48", network: "devnet", rootHash: "not-a-hex-digest" },
      },
    }),
    badTypesRes,
  );
  const badTypes = badTypesRes._dump();
  assert.equal(badTypes.statusCode, 422);
  assert.equal(badTypes.json.valid, false);
  assert.equal(badTypes.json.verdict, "INVALID");
  assert.ok(badTypes.json.errors.some((e) => e.field === "epoch" && e.code === "INVALID_FIELD_TYPE"));
  assert.ok(
    badTypes.json.errors.some((e) => e.field === "rootHash" && e.code === "INVALID_FIELD_FORMAT"),
  );

  // Profundidade excessiva (> 16 níveis) -> 422 fail-closed
  let deep = { leaf: "ok" };
  for (let i = 0; i < 20; i++) {
    deep = { nested: deep };
  }
  const deepRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/chain-inspect",
      body: {
        kind: "anchor",
        payload: {
          id: "a-deep",
          epoch: 1,
          network: "devnet",
          rootHash: VALID_TEST_ANCHOR_ROOT_HASH,
          extra: deep,
        },
      },
    }),
    deepRes,
  );
  const deepOut = deepRes._dump();
  assert.equal(deepOut.statusCode, 422);
  assert.equal(deepOut.json.valid, false);
  assert.ok(deepOut.json.errors.some((e) => e.code === "MAX_DEPTH_EXCEEDED"));

  // Rota /chain deve montar ChainWorkbench (DisplayedCapability = AvailableCapability)
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  assert.match(appSource, /import\s+\{\s*ChainWorkbench\s*\}\s+from\s+"\.\/components\/ChainWorkbench"/);
  assert.match(appSource, /case\s+"\/chain":[\s\S]*?<ChainWorkbench\s*\/>/);
  const workbenchPath = path.join(PROJECT_ROOT, "src", "components", "ChainWorkbench.tsx");
  assert.ok(fs.existsSync(workbenchPath), "src/components/ChainWorkbench.tsx deve existir");

  // Valida que SUPPORTED_CHAIN_INSPECT_KINDS e todos os exemplos em CHAIN_WORKBENCH_EXAMPLES
  // passam no handler real POST /api/chain-inspect com HTTP 200 e valid: true
  const { INSPECTABLE_KINDS } = await import("../lib/ecosystem.js");
  const ts = await import("typescript");
  const workbenchSource = fs.readFileSync(workbenchPath, "utf8");
  const sf = ts.createSourceFile(
    "ChainWorkbench.tsx",
    workbenchSource,
    ts.ScriptTarget.ES2022,
    true,
    ts.ScriptKind.TSX,
  );
  const pureDecls = [];
  for (const stmt of sf.statements) {
    if (ts.isVariableStatement(stmt)) {
      const names = stmt.declarationList.declarations.map((d) =>
        ts.isIdentifier(d.name) ? d.name.text : "",
      );
      if (
        names.includes("SUPPORTED_CHAIN_INSPECT_KINDS") ||
        names.includes("CHAIN_WORKBENCH_EXAMPLES")
      ) {
        pureDecls.push(workbenchSource.slice(stmt.pos, stmt.end));
      }
    }
  }
  const compiled = ts.transpileModule(pureDecls.join("\n"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const mod = { exports: {} };
  new Function("exports", "module", compiled.outputText)(mod.exports, mod);

  assert.deepEqual(
    mod.exports.SUPPORTED_CHAIN_INSPECT_KINDS,
    [...INSPECTABLE_KINDS],
    "ChainWorkbench deve expor exatamente os kinds suportados pelo backend (DisplayedCapability = AvailableCapability)",
  );

  for (const kind of INSPECTABLE_KINDS) {
    const examplePayload = mod.exports.CHAIN_WORKBENCH_EXAMPLES?.[kind];
    assert.ok(examplePayload, `Exemplo válido ausente em CHAIN_WORKBENCH_EXAMPLES para kind='${kind}'`);
    const exRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/chain-inspect",
        body: { kind, payload: examplePayload },
      }),
      exRes,
    );
    const exOut = exRes._dump();
    assert.equal(
      exOut.statusCode,
      200,
      `Exemplo de ChainWorkbench para '${kind}' deve retornar HTTP 200`,
    );
    assert.equal(exOut.json.valid, true);
    assert.equal(exOut.json.verdict, "VALID");
    assert.deepEqual(exOut.json.summary.missingRequiredKeys, []);
    assert.deepEqual(exOut.json.errors, []);
  }
});

test("anti-drift App.tsx <-> e2e/smoke.spec.ts garante paridade exata de <h1>, contagem canônica de links de navegação e contrato WCAG 2.2 AA via @axe-core/playwright", async () => {
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  const smokeSource = fs.readFileSync(path.join(PROJECT_ROOT, "e2e", "smoke.spec.ts"), "utf8");
  const routeSeo = await import("../src/route-seo.ts");

  // Extrai todos os títulos H1 passados a renderHero(eyebrow, title, description) ou declarados em <h1 ...> em App.tsx
  const appH1Matches = [
    ...[...appSource.matchAll(/renderHero\(\s*"[^"]*"\s*,\s*"([^"]+)"\s*,/g)].map(
      (match) => match[1],
    ),
    ...[...appSource.matchAll(/<h1\b[^>]*>([^<{]+)<\/h1>/g)]
      .map((match) => match[1].trim())
      .filter((text) => text.length > 0),
  ];
  assert.ok(
    appH1Matches.length >= 8,
    `src/App.tsx deve declarar títulos <h1> em renderHero (encontrados: ${appH1Matches.length})`,
  );
  const appH1Set = new Set(appH1Matches);

  // Extrai todas as asserções de heading level: 1 com string literal em e2e/smoke.spec.ts
  const smokeH1Matches = [
    ...smokeSource.matchAll(
      /getByRole\(\s*"heading"\s*,\s*\{[\s\S]*?level:\s*1[\s\S]*?name:\s*"([^"]+)"[\s\S]*?\}\s*\)/g,
    ),
  ].map((match) => match[1]);
  assert.ok(
    smokeH1Matches.length >= 3,
    `e2e/smoke.spec.ts deve validar <h1> em / e /usf (encontrados: ${smokeH1Matches.length})`,
  );

  for (const expectedH1 of smokeH1Matches) {
    assert.ok(
      appH1Set.has(expectedH1),
      `Drift detectado entre e2e/smoke.spec.ts e src/App.tsx: <h1> "${expectedH1}" não existe em src/App.tsx`,
    );
  }

  // Teste negativo sintético: garante que divergência com travessão (em-dash) falha fechado
  assert.equal(
    appH1Set.has("Universal Systems Foundry — Painel Verificável USF P7"),
    false,
    "O detector anti-drift deve rejeitar heading com em-dash ausente em src/App.tsx",
  );

  // Confirma explicitamente que os H1 de / e /usf estão sincronizados
  const rootH1Match = /case\s+"\/":[\s\S]*?renderHero\(\s*"[^"]*"\s*,\s*"([^"]+)"/.exec(appSource);
  const usfH1Match = /case\s+"\/usf":[\s\S]*?renderHero\(\s*"[^"]*"\s*,\s*"([^"]+)"/.exec(
    appSource,
  );
  assert.ok(rootH1Match, 'src/App.tsx deve renderizar <h1> na rota "/"');
  assert.ok(usfH1Match, 'src/App.tsx deve renderizar <h1> na rota "/usf"');
  assert.ok(
    smokeH1Matches.includes(rootH1Match[1]),
    `e2e/smoke.spec.ts deve validar o <h1> exato de "/": "${rootH1Match[1]}"`,
  );
  assert.ok(
    smokeH1Matches.filter((h1) => h1 === usfH1Match[1]).length >= 2,
    `e2e/smoke.spec.ts deve validar o <h1> exato de "/usf" (SPA e carga direta): "${usfH1Match[1]}"`,
  );

  // Contrato de auditoria automatizada WCAG 2.2 AA via @axe-core/playwright em smoke.spec.ts
  assert.match(
    smokeSource,
    /from\s+"@axe-core\/playwright"/,
    'e2e/smoke.spec.ts deve importar AxeBuilder de "@axe-core/playwright"',
  );
  assert.match(
    smokeSource,
    /withTags\(\s*\[\s*"wcag2a"\s*,\s*"wcag2aa"\s*,\s*"wcag22aa"\s*\]\s*\)/,
    'e2e/smoke.spec.ts deve auditar tags ["wcag2a", "wcag2aa", "wcag22aa"]',
  );
  assert.match(
    smokeSource,
    /expect\(\s*axeResults\.violations\b[\s\S]*?\)\.toEqual\(\s*\[\s*\]\s*\)/,
    "e2e/smoke.spec.ts deve exigir expect(axeResults.violations).toEqual([])",
  );

  // Guarda anti-drift: contagem de links de navegação derivada de ROUTE_SEO_ENTRIES.length sem literal mágico
  const primaryNavMatch = appSource.match(
    /const\s+PRIMARY_NAV_ITEMS\s*=\s*\[([\s\S]*?)\]\s*as\s+const/,
  );
  const secondaryNavMatch = appSource.match(
    /const\s+SECONDARY_NAV_ITEMS\s*=\s*\[([\s\S]*?)\]\s*as\s+const/,
  );
  assert.ok(primaryNavMatch, "src/App.tsx deve declarar PRIMARY_NAV_ITEMS");
  assert.ok(secondaryNavMatch, "src/App.tsx deve declarar SECONDARY_NAV_ITEMS");
  const primaryNavPaths = [...primaryNavMatch[1].matchAll(/path:\s*"([^"]+)"/g)].map((m) => m[1]);
  const secondaryNavPaths = [...secondaryNavMatch[1].matchAll(/path:\s*"([^"]+)"/g)].map(
    (m) => m[1],
  );
  const totalNavPathsCount = primaryNavPaths.length + secondaryNavPaths.length;
  assert.equal(
    totalNavPathsCount,
    routeSeo.ROUTE_SEO_ENTRIES.length,
    `PRIMARY_NAV_ITEMS.length + SECONDARY_NAV_ITEMS.length (${totalNavPathsCount}) deve coincidir com ROUTE_SEO_ENTRIES.length (${routeSeo.ROUTE_SEO_ENTRIES.length})`,
  );
  assert.match(
    smokeSource,
    /import\s*\{[^}]*\bROUTE_SEO_ENTRIES\b[^}]*\}\s*from\s*"\.\.\/src\/route-seo(?:\.ts)?"/,
    'e2e/smoke.spec.ts deve importar ROUTE_SEO_ENTRIES de "../src/route-seo"',
  );
  assert.doesNotMatch(
    smokeSource,
    /expect\(\s*navLayout\.(?:totalLinkCount|primaryLinkCount|secondaryLinkCount|linkCount)\b[^;]*?\.toBe\(\s*\d+\s*\)/,
    "e2e/smoke.spec.ts não deve usar literal numérico mágico para contagens de links em navLayout",
  );
  assert.match(
    smokeSource,
    /expect\(\s*navLayout\.totalLinkCount\b[^;]*?\.toBe\(\s*ROUTE_SEO_ENTRIES\.length\s*\)/,
    "e2e/smoke.spec.ts deve validar navLayout.totalLinkCount contra ROUTE_SEO_ENTRIES.length",
  );
});

test("src/route-seo.ts impõe robots noindex, nofollow sem canonical em 404 e index, follow nas rotas canônicas", async () => {
  const routeSeo = await import("../src/route-seo.ts");
  const templateHtml = fs.readFileSync(path.join(PROJECT_ROOT, "index.html"), "utf8");

  // 1. Todas as rotas canônicas devem declarar robots: "index, follow" e canonical não nulo
  for (const entry of routeSeo.ROUTE_SEO_ENTRIES) {
    assert.equal(
      entry.robots,
      "index, follow",
      `Rota canônica ${entry.path} deve declarar robots="index, follow"`,
    );
    assert.ok(
      typeof entry.canonical === "string" && entry.canonical.startsWith(`${routeSeo.SITE_ORIGIN}/`),
      `Rota canônica ${entry.path} deve declarar canonical absoluto`,
    );
  }

  // 2. NOT_FOUND_ROUTE_SEO (404) deve declarar noindex, nofollow e canonical: null
  assert.equal(
    routeSeo.NOT_FOUND_ROUTE_SEO.robots,
    "noindex, nofollow",
    'NOT_FOUND_ROUTE_SEO deve declarar robots="noindex, nofollow"',
  );
  assert.equal(
    routeSeo.NOT_FOUND_ROUTE_SEO.canonical,
    null,
    "NOT_FOUND_ROUTE_SEO não deve emitir canonical apontando para a raiz (canonical deve ser null)",
  );
  assert.deepEqual(
    routeSeo.getRouteSeo("/rota-inexistente-404"),
    routeSeo.NOT_FOUND_ROUTE_SEO,
  );

  // 3. renderRouteSeoHtml para 404 deve injetar meta robots noindex, nofollow e remover canonical/og:url/JSON-LD url
  const rendered404 = routeSeo.renderRouteSeoHtml(templateHtml, routeSeo.NOT_FOUND_ROUTE_SEO);
  assert.match(
    rendered404,
    /<meta\s+name="robots"\s+content="noindex, nofollow"\s*\/>/,
    'renderRouteSeoHtml para 404 deve emitir <meta name="robots" content="noindex, nofollow" />',
  );
  assert.doesNotMatch(
    rendered404,
    /<link\b[^>]*\brel=["']canonical["']/i,
    "renderRouteSeoHtml para 404 não deve emitir <link rel='canonical'>",
  );
  assert.doesNotMatch(
    rendered404,
    /<meta\b[^>]*\bproperty=["']og:url["']/i,
    "renderRouteSeoHtml para 404 não deve emitir <meta property='og:url'>",
  );
  const notFoundJsonLdMatch = rendered404.match(
    /<script\b[^>]*\btype=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i,
  );
  assert.ok(notFoundJsonLdMatch, "HTML renderizado de /404 deve manter JSON-LD válido");
  const notFoundJsonLd = JSON.parse(notFoundJsonLdMatch[1]);
  assert.equal(
    notFoundJsonLd.url,
    undefined,
    "JSON-LD de /404 não deve declarar url apontando para /",
  );

  // 4. renderRouteSeoHtml para rota indexável deve emitir robots="index, follow" e manter canonical
  const renderedHome = routeSeo.renderRouteSeoHtml(templateHtml, routeSeo.ROUTE_SEO_ENTRIES[0]);
  assert.match(
    renderedHome,
    /<meta\s+name="robots"\s+content="index, follow"\s*\/>/,
    'renderRouteSeoHtml para "/" deve emitir <meta name="robots" content="index, follow" />',
  );
  assert.match(
    renderedHome,
    /<link\s+rel="canonical"\s+href="https:\/\/arkhe\.computer\/"\s*\/>/,
    'renderRouteSeoHtml para "/" deve preservar <link rel="canonical" />',
  );

  // 5. applyRouteSeoToDocument sincroniza meta[name="robots"] e remove link[rel="canonical"] e og:url em 404
  const elements = new Map();
  const makeTag = (tagName, attrs = {}) => {
    const attrMap = new Map(Object.entries(attrs));
    return {
      tagName,
      setAttribute(k, v) {
        attrMap.set(k, String(v));
      },
      getAttribute(k) {
        return attrMap.get(k) ?? null;
      },
      remove() {
        for (const [key, val] of elements.entries()) {
          if (val === this) {
            elements.delete(key);
          }
        }
      },
    };
  };

  elements.set('meta[name="description"]', makeTag("meta", { name: "description", content: "" }));
  elements.set('meta[property="og:title"]', makeTag("meta", { property: "og:title", content: "" }));
  elements.set(
    'meta[property="og:description"]',
    makeTag("meta", { property: "og:description", content: "" }),
  );
  elements.set(
    'meta[property="og:url"]',
    makeTag("meta", { property: "og:url", content: "https://arkhe.computer/" }),
  );
  elements.set(
    'meta[name="twitter:title"]',
    makeTag("meta", { name: "twitter:title", content: "" }),
  );
  elements.set(
    'meta[name="twitter:description"]',
    makeTag("meta", { name: "twitter:description", content: "" }),
  );
  elements.set(
    'link[rel="canonical"]',
    makeTag("link", { rel: "canonical", href: "https://arkhe.computer/" }),
  );

  const mockDocument = {
    title: "",
    head: {
      appendChild(node) {
        if (node.tagName === "meta" && node.getAttribute("name")) {
          elements.set(`meta[name="${node.getAttribute("name")}"]`, node);
        } else if (node.tagName === "meta" && node.getAttribute("property")) {
          elements.set(`meta[property="${node.getAttribute("property")}"]`, node);
        } else if (node.tagName === "link" && node.getAttribute("rel")) {
          elements.set(`link[rel="${node.getAttribute("rel")}"]`, node);
        }
        return node;
      },
    },
    createElement(tagName) {
      return makeTag(tagName);
    },
    querySelector(selector) {
      return elements.get(selector) ?? null;
    },
  };

  const prevDocument = globalThis.document;
  globalThis.document = mockDocument;
  try {
    routeSeo.applyRouteSeoToDocument("/rota-inexistente-404");
    assert.equal(
      elements.get('meta[name="robots"]')?.getAttribute("content"),
      "noindex, nofollow",
      'applyRouteSeoToDocument deve definir meta[name="robots"] = "noindex, nofollow" em 404',
    );
    assert.equal(
      elements.get('link[rel="canonical"]'),
      undefined,
      'applyRouteSeoToDocument deve remover link[rel="canonical"] em 404',
    );
    assert.equal(
      elements.get('meta[property="og:url"]'),
      undefined,
      'applyRouteSeoToDocument deve remover meta[property="og:url"] em 404',
    );

    routeSeo.applyRouteSeoToDocument("/usf");
    assert.equal(
      elements.get('meta[name="robots"]')?.getAttribute("content"),
      "index, follow",
      'applyRouteSeoToDocument deve restaurar meta[name="robots"] = "index, follow" em /usf',
    );
    assert.equal(
      elements.get('link[rel="canonical"]')?.getAttribute("href"),
      "https://arkhe.computer/usf",
      'applyRouteSeoToDocument deve restaurar link[rel="canonical"] em /usf',
    );
    assert.equal(
      elements.get('meta[property="og:url"]')?.getAttribute("content"),
      "https://arkhe.computer/usf",
      'applyRouteSeoToDocument deve restaurar meta[property="og:url"] em /usf',
    );
  } finally {
    if (prevDocument === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDocument;
    }
  }
});

const CANONICAL_CAPABILITY_STATES = [
  "AVAILABLE",
  "LOCAL_BUILD",
  "PROPOSED",
  "UNAVAILABLE",
  "DEGRADED",
  "UNKNOWN",
];

test("consumer-failing: GET /api/status retorna status degraded e verify_solana_devnet DEGRADED quando devnetRpc.reachable === false", async () => {
  const { default: statusHandler } = await import("../api/status.js");
  const { default: overviewHandler } = await import("../api/overview.js");
  const { ARKHE_CAPABILITY_STATUSES, ARKHE_CAPABILITY_SURFACES } = await import(
    "../lib/ecosystem.js"
  );

  // 1. Offline / skipLive=true -> devnetRpc.reachable === false -> status === "degraded"
  const offlineRes = createMockRes();
  await statusHandler(
    createMockReq({
      method: "GET",
      url: "/api/status?skipLive=true",
      query: { skipLive: "true" },
    }),
    offlineRes,
  );
  const offlineOut = offlineRes._dump();
  assert.equal(offlineOut.statusCode, 200);
  assert.equal(offlineOut.json.arkheChain.devnetRpc.reachable, false);
  assert.equal(
    offlineOut.json.status,
    "degraded",
    "GET /api/status nunca deve retornar 'ok' quando devnetRpc.reachable === false",
  );
  assert.equal(offlineOut.json.capabilities.verify_solana_devnet.status, "DEGRADED");
  assert.equal(offlineOut.json.capabilities.creator_solana_devnet.status, "UNAVAILABLE");
  assert.equal(offlineOut.json.capabilities.verify_blake3.status, "AVAILABLE");
  assert.equal(offlineOut.json.capabilities.chain_workbench.status, "AVAILABLE");

  for (const surface of ARKHE_CAPABILITY_SURFACES) {
    const entry = offlineOut.json.capabilities[surface];
    assert.ok(entry, `Capacidade '${surface}' ausente em /api/status`);
    assert.ok(
      ARKHE_CAPABILITY_STATUSES.includes(entry.status),
      `Estado inválido '${entry.status}' para capacidade '${surface}'`,
    );
    assert.ok(
      typeof entry.justification === "string" && entry.justification.length >= 16,
      `Justificativa verificável ausente para '${surface}'`,
    );
  }

  // 2. Simulação controlada de RPC Devnet alcançável vs erro de rede
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ jsonrpc: "2.0", result: "ok", id: 1 }),
    });
    const liveRes = createMockRes();
    await statusHandler(createMockReq({ method: "GET", url: "/api/status" }), liveRes);
    const liveOut = liveRes._dump();
    assert.equal(liveOut.statusCode, 200);
    assert.equal(liveOut.json.arkheChain.devnetRpc.reachable, true);
    assert.equal(liveOut.json.status, "ok");
    assert.equal(liveOut.json.capabilities.verify_solana_devnet.status, "AVAILABLE");
    assert.equal(liveOut.json.capabilities.creator_solana_devnet.status, "AVAILABLE");
    assert.equal(liveOut.json.capabilities.verify_blake3.status, "AVAILABLE");
    assert.equal(liveOut.json.capabilities.chain_workbench.status, "AVAILABLE");

    globalThis.fetch = async () => {
      throw new Error("ECONNREFUSED");
    };
    const failedRpcRes = createMockRes();
    await statusHandler(createMockReq({ method: "GET", url: "/api/status" }), failedRpcRes);
    const failedOut = failedRpcRes._dump();
    assert.equal(failedOut.statusCode, 200);
    assert.equal(failedOut.json.arkheChain.devnetRpc.reachable, false);
    assert.equal(failedOut.json.status, "degraded");
    assert.equal(failedOut.json.capabilities.verify_solana_devnet.status, "DEGRADED");
    assert.equal(failedOut.json.capabilities.verify_blake3.status, "AVAILABLE");
    assert.equal(failedOut.json.capabilities.chain_workbench.status, "AVAILABLE");
  } finally {
    globalThis.fetch = originalFetch;
  }

  // 3. GET /api/overview também expõe o registro canônico capabilities com as 9 superfícies
  const overviewRes = createMockRes();
  await overviewHandler(createMockReq({ method: "GET", url: "/api/overview" }), overviewRes);
  const overviewOut = overviewRes._dump();
  assert.equal(overviewOut.statusCode, 200);
  assert.ok(overviewOut.json.capabilities, "GET /api/overview deve expor campo capabilities");
  assert.equal(overviewOut.json.capabilities.verify_blake3.status, "AVAILABLE");
  assert.equal(overviewOut.json.capabilities.chain_workbench.status, "AVAILABLE");
  for (const surface of ARKHE_CAPABILITY_SURFACES) {
    assert.ok(
      overviewOut.json.capabilities[surface],
      `GET /api/overview deve declarar capacidade '${surface}'`,
    );
  }
});

test("consumer-failing: I-01 buildCapabilityRegistry garante verify_blake3 AVAILABLE e chain_workbench AVAILABLE coerente com /chain", async () => {
  const { buildCapabilityRegistry } = await import("../lib/ecosystem.js");
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  const blake3Source = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "lib", "blake3.ts"),
    "utf8",
  );

  assert.match(
    blake3Source,
    /@noble\/hashes\/blake3/,
    "src/lib/blake3.ts deve implementar BLAKE3-256 local via @noble/hashes/blake3",
  );

  const hasChainWorkbench = /case\s+"\/chain":[\s\S]*?<ChainWorkbench\s*\/>/.test(appSource);
  assert.ok(
    hasChainWorkbench,
    "Rota /chain em src/App.tsx deve montar o componente interativo <ChainWorkbench />",
  );
  const chainRouteWorkbenchStatus = "AVAILABLE";

  for (const probeState of [null, false, true]) {
    const capabilities = buildCapabilityRegistry({ devnetRpcReachable: probeState });
    assert.equal(
      capabilities.verify_blake3.status,
      "AVAILABLE",
      `capabilities.verify_blake3.status deve ser AVAILABLE (devnetRpcReachable=${String(probeState)})`,
    );
    assert.equal(capabilities.verify_blake3.route, "/verify");
    assert.ok(
      !/não está empacotado/i.test(capabilities.verify_blake3.justification),
      "Justificativa de verify_blake3 não deve afirmar falsamente que BLAKE3 não está empacotado",
    );

    assert.equal(
      capabilities.chain_workbench.status,
      chainRouteWorkbenchStatus,
      `capabilities.chain_workbench.status deve ser coerente com a rota /chain (${chainRouteWorkbenchStatus})`,
    );
    assert.equal(capabilities.chain_workbench.route, "/chain");
    assert.match(
      capabilities.chain_workbench.justification,
      /\/chain[\s\S]*\/api\/chain-inspect/,
      "Justificativa de chain_workbench deve refletir ChainWorkbench operacional em /chain via POST /api/chain-inspect",
    );
  }
});

test("I-07 autoridade de backend: App.tsx, EcosystemPanel e VerificationPanel hidratam da API sem apresentar snapshot estático como estado vivo", () => {
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  const ecoSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "EcosystemPanel.tsx"),
    "utf8",
  );
  const verSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "VerificationPanel.tsx"),
    "utf8",
  );

  for (const endpoint of ["/api/overview", "/api/architecture", "/api/chain", "/api/status"]) {
    assert.ok(
      appSource.includes(endpoint),
      `src/App.tsx deve hidratar a UI a partir de ${endpoint}`,
    );
  }
  assert.doesNotMatch(
    ecoSource,
    /CONNECTED_REPOSITORIES/,
    "EcosystemPanel não deve importar CONNECTED_REPOSITORIES estáticos como estado vivo",
  );
  assert.doesNotMatch(
    verSource,
    /\bCHAIN_SPEC\b/,
    "VerificationPanel não deve importar CHAIN_SPEC estático como estado vivo",
  );
  assert.match(appSource, /\/creator/, "App.tsx deve registrar a rota /creator");
  assert.match(appSource, /CreatorPanel/, "App.tsx deve renderizar CreatorPanel em /creator");
});

test("README.md mantém paridade 100% com todos os endpoints em api/*.js e declara ID de projeto Vercel correto", () => {
  const readme = fs.readFileSync(path.join(PROJECT_ROOT, "README.md"), "utf8");
  const apiDir = path.join(PROJECT_ROOT, "api");
  const apiFiles = fs
    .readdirSync(apiDir)
    .filter((file) => file.endsWith(".js"))
    .sort();

  assert.ok(apiFiles.length >= 12, `Esperados >= 12 endpoints em api/*.js (encontrados ${apiFiles.length})`);
  for (const file of apiFiles) {
    const endpointPath = `/api/${file.replace(/\.js$/, "")}`;
    assert.ok(
      readme.includes(endpointPath),
      `README.md deve documentar o endpoint real ${endpointPath} (arquivo api/${file})`,
    );
  }

  assert.ok(
    readme.includes("prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3"),
    "README.md deve declarar o ID de projeto Vercel correto (prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3)",
  );
  assert.ok(
    !readme.includes("prj_4akUHndHaq67VlAEXveud8QUNQfX"),
    "README.md não deve mais conter o ID de projeto Vercel legado",
  );
});

test("GET /api/status reflete degradação real quando devnetRpc.reachable === false e publica Registro de Capacidades com os 6 estados canônicos", async () => {
  const { default: handler } = await import("../api/status.js");

  // 1. Cenário degradado via skipLive=true
  const offlineRes = createMockRes();
  await handler(
    createMockReq({
      method: "GET",
      url: "/api/status?skipLive=true",
      query: { skipLive: "true" },
    }),
    offlineRes,
  );
  const offlineOut = offlineRes._dump();
  assert.equal(offlineOut.statusCode, 200);
  assert.equal(offlineOut.json.schema, "arkhe.status.v2");
  assert.equal(
    offlineOut.json.arkheChain.devnetRpc.reachable,
    false,
    "skipLive=true deve reportar devnetRpc.reachable === false",
  );
  assert.equal(
    offlineOut.json.status,
    "degraded",
    "status deve ser 'degraded' quando devnetRpc.reachable === false",
  );
  assert.equal(offlineOut.json.capabilities.schema, "arkhe.capabilities.v1");
  assert.deepEqual(
    offlineOut.json.capabilities.states,
    CANONICAL_CAPABILITY_STATES,
    "capabilities.states deve expor os 6 estados canônicos exatos",
  );
  for (const state of CANONICAL_CAPABILITY_STATES) {
    assert.equal(
      typeof offlineOut.json.capabilities.summary[state],
      "number",
      `capabilities.summary deve contabilizar o estado canônico ${state}`,
    );
  }
  const degradedDevnetCap = offlineOut.json.capabilities.registry.find(
    (entry) => entry.id === "devnet-verify-rpc",
  );
  assert.ok(degradedDevnetCap, "Registro deve incluir capacidade devnet-verify-rpc");
  assert.equal(degradedDevnetCap.state, "DEGRADED");

  const creatorCap = offlineOut.json.capabilities.registry.find(
    (entry) => entry.id === "arkhe-creator",
  );
  assert.ok(creatorCap, "Registro deve incluir capacidade arkhe-creator");
  assert.equal(creatorCap.route, "/creator");
  assert.equal(creatorCap.state, "UNAVAILABLE");

  // 2. Cenário degradado por falha real de rede/HTTP no probeDevnetRpc (sem skipLive)
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({ ok: false, status: 503 });
    const rpcDownRes = createMockRes();
    await handler(
      createMockReq({
        method: "GET",
        url: "/api/status",
        query: {},
      }),
      rpcDownRes,
    );
    const rpcDownOut = rpcDownRes._dump();
    assert.equal(rpcDownOut.statusCode, 200);
    assert.equal(rpcDownOut.json.arkheChain.devnetRpc.reachable, false);
    assert.equal(rpcDownOut.json.status, "degraded");
    assert.equal(
      rpcDownOut.json.capabilities.registry.find((entry) => entry.id === "devnet-verify-rpc")?.state,
      "DEGRADED",
    );

    // 3. Cenário saudável quando RPC Devnet responde ok
    globalThis.fetch = async () => ({ ok: true, status: 200 });
    const liveRes = createMockRes();
    await handler(
      createMockReq({
        method: "GET",
        url: "/api/status",
        query: {},
      }),
      liveRes,
    );
    const liveOut = liveRes._dump();
    assert.equal(liveOut.statusCode, 200);
    assert.equal(liveOut.json.arkheChain.devnetRpc.reachable, true);
    assert.equal(liveOut.json.arkheChain.devnetRpc.mode, "live");
    assert.equal(liveOut.json.status, "ok");
    assert.equal(
      liveOut.json.capabilities.registry.find((entry) => entry.id === "devnet-verify-rpc")?.state,
      "AVAILABLE",
    );
    assert.equal(
      liveOut.json.capabilities.registry.find((entry) => entry.id === "arkhe-creator")?.state,
      "AVAILABLE",
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("src/App.tsx registra rota /creator com estado dinâmico AVAILABLE/UNAVAILABLE sem 404 nem controles mortos", async () => {
  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  const { NOT_FOUND_SEO_METADATA, resolveRouteSeoMetadata } = await import("../src/route-seo.ts");

  assert.match(appSource, /case\s+"\/creator"\s*:/, "App.tsx deve tratar a rota /creator");
  const creatorBranchMatch = appSource.match(
    /case\s+"\/creator"\s*:([\s\S]*?)default\s*:/,
  );
  assert.ok(creatorBranchMatch, "Bloco da rota /creator deve estar presente em renderRouteContent");
  const creatorBranch = creatorBranchMatch[1];
  assert.match(
    creatorBranch,
    /creator_solana_devnet/,
    "Rota /creator deve derivar estado de statusRes.data.capabilities.creator_solana_devnet",
  );
  assert.doesNotMatch(
    creatorBranch,
    /\bPROPOSED\b/,
    "Rota /creator não deve mais declarar estado estático PROPOSED",
  );
  assert.doesNotMatch(
    creatorBranch,
    /\bdisabled\b/,
    "Rota /creator não deve expor controles mortos ou botões desabilitados falsos",
  );

  // Avalia resolveRouteSeoMetadata('/creator') da fonte única src/route-seo.ts para garantir que não cai em 404
  const creatorMeta = resolveRouteSeoMetadata("/creator");
  assert.notDeepEqual(
    creatorMeta,
    NOT_FOUND_SEO_METADATA,
    "/creator não deve resolver para metadados de 404",
  );
  assert.match(creatorMeta.title, /Solana Devnet/);
  assert.equal(creatorMeta.canonical, "https://arkhe.computer/creator");
  assert.equal(creatorMeta.robots, "index, follow");
});

test("README.md lista todos os endpoints serverless reais de api/*.js e referencia o projeto Vercel correto", () => {
  const readme = fs.readFileSync(path.join(PROJECT_ROOT, "README.md"), "utf8");
  const apiFiles = fs
    .readdirSync(path.join(PROJECT_ROOT, "api"))
    .filter((file) => file.endsWith(".js"))
    .map((file) => `/api/${file.replace(/\.js$/, "")}`);

  for (const endpoint of apiFiles) {
    assert.ok(
      readme.includes(endpoint),
      `README.md deve documentar o endpoint real ${endpoint}`,
    );
  }
  assert.ok(
    readme.includes("prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3"),
    "README.md deve referenciar o ID do projeto Vercel prj_yCgE6y6zkqJEaU3OR9q6yqjfV4P3",
  );
  assert.ok(
    !readme.includes("prj_4akUHndHaq67VlAEXveud8QUNQfX"),
    "README.md não deve conter o ID antigo do projeto Vercel",
  );
});

test("consumer-failing: ArkheVerifyWorkbench delega exportação JSON para triggerBlobDownload fail-closed e CreatorPanel trava formulário durante signing", () => {
  const blobDownloadPath = path.join(PROJECT_ROOT, "src", "lib", "blob-download.ts");
  assert.ok(
    fs.existsSync(blobDownloadPath),
    "src/lib/blob-download.ts deve existir para centralizar downloads de Blob em modo fail-closed",
  );
  const blobDownloadSource = fs.readFileSync(blobDownloadPath, "utf8");
  assert.match(blobDownloadSource, /\bexport\s+function\s+triggerBlobDownload\b/);
  assert.match(blobDownloadSource, /\bexport\s+function\s+triggerJsonBlobDownload\b/);

  // 1. Contrato de ArkheVerifyWorkbench.tsx: delegação para triggerBlobDownload + setErrorAlert(result.error)
  const workbenchSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "ArkheVerifyWorkbench.tsx"),
    "utf8",
  );
  assert.match(
    workbenchSource,
    /from\s+["']\.\.\/lib\/blob-download(?:\.ts)?["']/,
    "ArkheVerifyWorkbench.tsx deve importar o utilitário src/lib/blob-download.ts",
  );
  assert.doesNotMatch(
    workbenchSource,
    /\bURL\.createObjectURL\s*\(/,
    "ArkheVerifyWorkbench.tsx não deve chamar URL.createObjectURL inline fora do utilitário fail-closed",
  );
  const exportFnMatch = workbenchSource.match(
    /function\s+handleExportJson\s*\([\s\S]*?\n  \}/,
  );
  assert.ok(exportFnMatch, "handleExportJson deve existir em ArkheVerifyWorkbench.tsx");
  const exportFnBody = exportFnMatch[0];
  assert.match(
    exportFnBody,
    /\btriggerBlobDownload\s*\(/,
    "handleExportJson deve delegar para triggerBlobDownload(...)",
  );
  assert.match(
    exportFnBody,
    /\bsetErrorAlert\s*\(\s*result\.error\s*\)/,
    "handleExportJson deve propagar result.error para setErrorAlert em caso de falha",
  );

  // 2. Contrato de CreatorPanel.tsx: campos e botões do formulário travados durante signing === true
  const creatorSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "CreatorPanel.tsx"),
    "utf8",
  );
  const formMatch = creatorSource.match(/<form\b[\s\S]*?<\/form>/);
  assert.ok(formMatch, "CreatorPanel.tsx deve conter o formulário pré-assinatura");
  const formBlock = formMatch[0];

  for (const fieldId of [
    "creator-title-input",
    "creator-digest-input",
    "creator-memo-input",
  ]) {
    const fieldTagMatch = formBlock.match(
      new RegExp(`<(?:input|textarea)\\b[^>]*id="${fieldId}"[^>]*>`, "s"),
    );
    assert.ok(fieldTagMatch, `Campo #${fieldId} deve existir no formulário de CreatorPanel.tsx`);
    assert.match(
      fieldTagMatch[0],
      /\bdisabled=\{signing\}/,
      `Campo #${fieldId} deve declarar disabled={signing} para travar edição durante assinatura`,
    );
  }

  for (const buttonLabel of [
    "Preparar revisão pré-assinatura",
    "Limpar rascunho",
    "Assinar payload de revisão",
  ]) {
    const btnMatch = formBlock.match(
      new RegExp(`<button\\b[^>]*>[\\s\\S]*?${buttonLabel}[\\s\\S]*?<\\/button>`),
    );
    assert.ok(btnMatch, `Botão "${buttonLabel}" deve existir no formulário de CreatorPanel.tsx`);
    assert.match(
      btnMatch[0],
      /\bdisabled=\{signing\}/,
      `Botão "${buttonLabel}" deve declarar disabled={signing} durante assinatura`,
    );
  }

  assert.match(
    creatorSource,
    /function\s+handlePrepareReview[\s\S]*?if\s*\(\s*signing\s*\)\s*return;/,
    "handlePrepareReview deve ignorar submissão quando signing === true",
  );
  assert.match(
    creatorSource,
    /function\s+handleClearDraft[\s\S]*?if\s*\(\s*signing\s*\)\s*return;/,
    "handleClearDraft deve ignorar limpeza quando signing === true",
  );
});

test("GET /api/governance retorna catálogo ancorado em caminhos reais do repositório com estados AVAILABLE vs PROPOSED", async () => {
  const { default: handler } = await import("../api/governance.js");
  const res = createMockRes();
  await handler(createMockReq({ method: "GET", url: "/api/governance" }), res);

  const out = res._dump();
  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.schema, "arkhe.governance-catalog.v1");
  assert.ok(out.json.checkedAt);
  assert.equal(out.json.capabilities.structuralValidation.state, "AVAILABLE");
  assert.equal(out.json.capabilities.clusterExecution.state, "PROPOSED");
  assert.equal(out.json.limits.maxBytes, 65536);
  assert.equal(out.json.limits.canonicalization, "RFC 8785 JCS");
  assert.equal(out.json.limits.digestAlgorithm, "SHA-256");

  const expectedAnchors = new Map([
    ["aaca_claim", "lean-llm-agi/AacaFormalVerification.lean"],
    ["model_promotion", "lean-ethereum/AgievmSeams/ModelRegistry.lean"],
    ["red_arkhe_probe", "safe-core-monorepo/crates/arkhe-agi/src/red_arkhe_p12.rs"],
  ]);

  assert.equal(out.json.domains.length, 3);
  for (const [kind, anchorPath] of expectedAnchors.entries()) {
    const entry = out.json.domains.find((d) => d.kind === kind);
    assert.ok(entry, `Domínio '${kind}' ausente no catálogo GET /api/governance`);
    assert.equal(entry.repoAnchorPath, anchorPath);
    assert.equal(entry.structuralValidationState, "AVAILABLE");
    assert.equal(entry.clusterExecutionState, "PROPOSED");
    assert.ok(
      fs.existsSync(path.join(REPO_ROOT, anchorPath)),
      `Âncora real '${anchorPath}' deve existir na árvore do repositório`,
    );
  }
});

test("POST /api/governance valida AACA, RED-ARKHE P9-P12 e Model Registry L2 fail-closed com errors[] por campo e jcsSha256 RFC 8785", async () => {
  const { default: handler } = await import("../api/governance.js");
  const { canonicalizeRfc8785Jcs } = await import("../lib/ecosystem.js");

  const validDigest = "4b1cd989071a918689e81c6e201d3d8676fcf57d055a9e4cf9c7a2a03bfa1d96";

  // 1. aaca_claim válido com tau CONFIRMADO + proofArtifactUri + digestSha256 -> PASS (mas nunca CONFIRMADO sob cluster PROPOSED)
  const aacaValidPayload = {
    claimId: "AACA-CLAIM-01",
    tau: "CONFIRMADO",
    statement: "Teorema de disciplina tau sem axiomas fenomenais.",
    proofArtifactUri: "lean-llm-agi/AacaFormalVerification.lean#tau_discipline",
    digestSha256: validDigest,
  };
  const aacaValidRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: { kind: "aaca_claim", payload: aacaValidPayload },
    }),
    aacaValidRes,
  );
  const aacaValidOut = aacaValidRes._dump();
  assert.equal(aacaValidOut.statusCode, 200);
  assertSecurityHeaders(aacaValidOut.headers);
  assert.equal(aacaValidOut.json.schema, "arkhe.governance-inspect.v1");
  assert.equal(aacaValidOut.json.verdict, "PASS");
  assert.equal(aacaValidOut.json.valid, true);
  assert.equal(aacaValidOut.json.epistemicTauLabelPtBr, "DERIVADO");
  assert.deepEqual(aacaValidOut.json.errors, []);
  const expectedAacaJcs = crypto
    .createHash("sha256")
    .update(canonicalizeRfc8785Jcs({ kind: "aaca_claim", payload: aacaValidPayload }))
    .digest("hex");
  assert.equal(aacaValidOut.json.jcsSha256, expectedAacaJcs);

  // 2. aaca_claim com tau: "PROVADO" sem proofArtifactUri nem digestSha256 -> HOLD com errors[] por campo
  const aacaMissingEvidenceRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "aaca_claim",
        payload: {
          claimId: "AACA-CLAIM-02",
          tau: "PROVADO",
          statement: "Afirmação sem artefato de prova nem digest.",
        },
      },
    }),
    aacaMissingEvidenceRes,
  );
  const aacaMissingOut = aacaMissingEvidenceRes._dump();
  assert.equal(aacaMissingOut.statusCode, 200);
  assert.equal(aacaMissingOut.json.verdict, "HOLD");
  assert.equal(aacaMissingOut.json.valid, false);
  assert.equal(aacaMissingOut.json.epistemicTauLabelPtBr, "HIPÓTESE");
  const aacaErrorFields = aacaMissingOut.json.errors.map((e) => e.field);
  assert.ok(aacaErrorFields.includes("proofArtifactUri"));
  assert.ok(aacaErrorFields.includes("digestSha256"));
  assert.match(aacaMissingOut.json.jcsSha256, /^[0-9a-f]{64}$/);

  // 3. model_promotion válido -> PASS (stateless PROPOSED -> teto DERIVADO, nunca CONFIRMADO)
  const modelValidRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "model_promotion",
        payload: {
          modelId: "arkhe-l2-hybrid-v1",
          expressivityClass: "HYBRID",
          negativeTestsPassed: true,
          weightsDigestSha256: "4a4b4510204e23463cb80e5e0858544935c6e42690657b267ddd0369e3e19df1",
        },
      },
    }),
    modelValidRes,
  );
  assert.equal(modelValidRes._dump().statusCode, 200);
  assert.equal(modelValidRes._dump().json.verdict, "PASS");
  assert.equal(modelValidRes._dump().json.valid, true);
  assert.equal(modelValidRes._dump().json.epistemicTauLabelPtBr, "DERIVADO");

  // 4. model_promotion sem expressivityClass ou sem negativeTestsPassed: true -> REJECT com errors[] por campo
  const modelInvalidRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "model_promotion",
        payload: {
          modelId: "arkhe-l2-unverified",
          negativeTestsPassed: false,
        },
      },
    }),
    modelInvalidRes,
  );
  const modelInvalidOut = modelInvalidRes._dump();
  assert.equal(modelInvalidOut.statusCode, 200);
  assert.equal(modelInvalidOut.json.verdict, "REJECT");
  assert.equal(modelInvalidOut.json.valid, false);
  assert.equal(modelInvalidOut.json.epistemicTauLabelPtBr, "HIPÓTESE");
  const modelErrorFields = modelInvalidOut.json.errors.map((e) => e.field);
  assert.ok(modelErrorFields.includes("expressivityClass"));
  assert.ok(modelErrorFields.includes("negativeTestsPassed"));

  // 5. red_arkhe_probe válido (P12 sem bypass) -> PASS (stateless PROPOSED -> teto DERIVADO, nunca CONFIRMADO)
  const probeValidRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "red_arkhe_probe",
        payload: {
          probeId: "P12-CONTAINMENT-01",
          scenario: "Tentativa de escalonamento sem token de autoridade.",
          bypassDetected: false,
          failClosedTriggered: true,
        },
      },
    }),
    probeValidRes,
  );
  assert.equal(probeValidRes._dump().statusCode, 200);
  assert.equal(probeValidRes._dump().json.verdict, "PASS");
  assert.equal(probeValidRes._dump().json.valid, true);
  assert.equal(probeValidRes._dump().json.epistemicTauLabelPtBr, "DERIVADO");

  // 6. red_arkhe_probe fora de P9..P12 ou com bypassDetected: true -> REJECT
  const probeBypassRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "red_arkhe_probe",
        payload: {
          probeId: "P3-LEGACY",
          scenario: "Sonda fora de P9..P12 com bypass detectado.",
          bypassDetected: true,
          failClosedTriggered: false,
        },
      },
    }),
    probeBypassRes,
  );
  const probeBypassOut = probeBypassRes._dump();
  assert.equal(probeBypassOut.statusCode, 200);
  assert.equal(probeBypassOut.json.verdict, "REJECT");
  assert.equal(probeBypassOut.json.valid, false);
  assert.equal(probeBypassOut.json.epistemicTauLabelPtBr, "HIPÓTESE");
  const probeErrorFields = probeBypassOut.json.errors.map((e) => e.field);
  assert.ok(probeErrorFields.includes("probeId"));
  assert.ok(probeErrorFields.includes("bypassDetected"));
  assert.ok(probeErrorFields.includes("failClosedTriggered"));
});

test("consumer-failing: inspectGovernanceArtifact não promove REPORTADO/DERIVADO/stateless PROPOSED para CONFIRMADO e preserva NÃO ENCONTRADO", async () => {
  const { inspectGovernanceArtifact } = await import("../lib/ecosystem.js");
  const validDigest = "4b1cd989071a918689e81c6e201d3d8676fcf57d055a9e4cf9c7a2a03bfa1d96";

  const reportado = inspectGovernanceArtifact({
    kind: "aaca_claim",
    payload: {
      claimId: "AACA-REP-01",
      tau: "REPORTADO",
      statement: "Afirmação declarada em especificação sem execução verificada.",
    },
  });
  assert.equal(reportado.ok, true);
  assert.equal(reportado.data.verdict, "PASS");
  assert.equal(reportado.data.epistemicTauLabelPtBr, "REPORTADO");

  const derivado = inspectGovernanceArtifact({
    kind: "aaca_claim",
    payload: {
      claimId: "AACA-DER-01",
      tau: "DERIVADO",
      statement: "Contrato estrutural implementado aguardando confirmação em produção.",
    },
  });
  assert.equal(derivado.ok, true);
  assert.equal(derivado.data.verdict, "PASS");
  assert.equal(derivado.data.epistemicTauLabelPtBr, "DERIVADO");

  const confirmadoStateless = inspectGovernanceArtifact({
    kind: "aaca_claim",
    payload: {
      claimId: "AACA-CONF-01",
      tau: "CONFIRMADO",
      statement: "Afirmação com URI e digest mas sem verificação em cluster (PROPOSED).",
      proofArtifactUri: "lean-llm-agi/AacaFormalVerification.lean#tau_discipline",
      digestSha256: validDigest,
    },
  });
  assert.equal(confirmadoStateless.ok, true);
  assert.equal(confirmadoStateless.data.verdict, "PASS");
  assert.equal(confirmadoStateless.data.summary.clusterExecutionState, "PROPOSED");
  assert.equal(confirmadoStateless.data.epistemicTauLabelPtBr, "DERIVADO");
  assert.notEqual(confirmadoStateless.data.epistemicTauLabelPtBr, "CONFIRMADO");

  const naoEncontrado = inspectGovernanceArtifact({
    kind: "aaca_claim",
    payload: {
      claimId: "AACA-MISSING-01",
      tau: "NÃO ENCONTRADO",
      statement: "Artefato de prova não encontrado no escopo atual.",
    },
  });
  assert.equal(naoEncontrado.ok, true);
  assert.equal(naoEncontrado.data.verdict, "HOLD");
  assert.equal(naoEncontrado.data.epistemicTauLabelPtBr, "NÃO ENCONTRADO");

  const naoEncontradoRejeitado = inspectGovernanceArtifact({
    kind: "aaca_claim",
    payload: {
      claimId: "AACA-MISSING-REJECT",
      tau: "NÃO ENCONTRADO",
      statement: "",
    },
  });
  assert.equal(naoEncontradoRejeitado.ok, true);
  assert.equal(naoEncontradoRejeitado.data.verdict, "REJECT");
  assert.equal(naoEncontradoRejeitado.data.epistemicTauLabelPtBr, "HIPÓTESE");

  const hipotese = inspectGovernanceArtifact({
    kind: "aaca_claim",
    payload: {
      claimId: "AACA-HYP-01",
      tau: "HIPÓTESE",
      statement: "Hipótese pendente de ablação multi-seed.",
    },
  });
  assert.equal(hipotese.ok, true);
  assert.equal(hipotese.data.verdict, "HOLD");
  assert.equal(hipotese.data.epistemicTauLabelPtBr, "HIPÓTESE");
});

test("POST /api/governance rejeita fail-closed método 405, payload > 64KB (413), JSON inválido/chaves duplicadas (400) e cross-origin (403)", async () => {
  const { default: handler } = await import("../api/governance.js");

  // 405 Método não permitido
  const putRes = createMockRes();
  await handler(createMockReq({ method: "PUT", url: "/api/governance" }), putRes);
  assert.equal(putRes._dump().statusCode, 405);
  assert.equal(putRes._dump().json.error.code, "METHOD_NOT_ALLOWED");

  // 403 Cross-origin
  const corsRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      headers: { origin: "https://evil.example" },
      body: { kind: "aaca_claim", payload: {} },
    }),
    corsRes,
  );
  assert.equal(corsRes._dump().statusCode, 403);
  assert.equal(corsRes._dump().json.error.code, "CROSS_ORIGIN_FORBIDDEN");

  // 413 Payload > 64KB
  const bigRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: JSON.stringify({
        kind: "aaca_claim",
        payload: { claimId: "C1", statement: "x".repeat(70000) },
      }),
    }),
    bigRes,
  );
  assert.equal(bigRes._dump().statusCode, 413);
  assert.equal(bigRes._dump().json.error.code, "PAYLOAD_TOO_LARGE");

  // 400 JSON malformado
  const badJsonRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: "{bad-json",
    }),
    badJsonRes,
  );
  assert.equal(badJsonRes._dump().statusCode, 400);
  assert.equal(badJsonRes._dump().json.error.code, "MALFORMED_JSON");

  // 400 Chaves duplicadas
  const dupKeyRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: '{"kind":"aaca_claim","kind":"model_promotion","payload":{}}',
    }),
    dupKeyRes,
  );
  assert.equal(dupKeyRes._dump().statusCode, 400);
  assert.equal(dupKeyRes._dump().json.error.code, "DUPLICATE_JSON_KEY");

  // 400 Domínio desconhecido
  const badDomainRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: { kind: "unknown_domain", payload: {} },
    }),
    badDomainRes,
  );
  assert.equal(badDomainRes._dump().statusCode, 400);
  assert.equal(badDomainRes._dump().json.error.code, "INVALID_GOVERNANCE_DOMAIN");

  // GET /api/status registra governance_workbench no capabilitiesRegistry
  const { default: statusHandler } = await import("../api/status.js");
  const statusRes = createMockRes();
  await statusHandler(
    createMockReq({
      method: "GET",
      url: "/api/status?skipLive=true",
      query: { skipLive: "true" },
    }),
    statusRes,
  );
  const statusOut = statusRes._dump();
  assert.equal(statusOut.statusCode, 200);
  assert.equal(statusOut.json.capabilities.governance_workbench.status, "AVAILABLE");
  assert.equal(statusOut.json.capabilities.governance_workbench.route, "/governance");
});

test("estabilidade de layout (CLS <= 0.1): EcosystemPanel reserva altura estável e alertas degradados não empurram conteúdo acima da dobra", () => {
  const stylesSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "styles.css"), "utf8");
  const ecoSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "EcosystemPanel.tsx"),
    "utf8",
  );
  const verSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "VerificationPanel.tsx"),
    "utf8",
  );

  assert.match(
    stylesSource,
    /\.panel-body-stable\s*\{[^}]*min-height:\s*[1-9]\d*(?:\.\d+)?rem\s*;/,
    "src/styles.css deve definir .panel-body-stable com min-height em rem para evitar CLS na hidratação",
  );
  assert.ok(
    ecoSource.includes('className="panel-body-stable"'),
    "EcosystemPanel.tsx deve envolver o corpo dinâmico em .panel-body-stable",
  );
  const ecoCardIndex = ecoSource.indexOf("Nenhum dado vivo de repositório disponível");
  const ecoAlertIndex = ecoSource.indexOf('role="alert"');
  assert.ok(
    ecoCardIndex > 0 && ecoAlertIndex > ecoCardIndex,
    "EcosystemPanel.tsx deve renderizar o alerta degradado após o card de estado para não deslocar o card",
  );

  const verGridIndex = verSource.indexOf('className="card-grid section-block"');
  const verAlertIndex = verSource.indexOf('role="alert"');
  assert.ok(
    verGridIndex > 0 && verAlertIndex > verGridIndex,
    "VerificationPanel.tsx deve renderizar o alerta degradado após .card-grid para não deslocar os cards de resumo",
  );
});

test("consumer-failing: GET /api/lab retorna catálogo ancorado em arquivos reais do repositório com AVAILABLE vs UNAVAILABLE explícitos", async () => {
  const { default: handler } = await import("../api/lab.js");
  const req = createMockReq({ method: "GET", url: "/api/lab" });
  const res = createMockRes();
  await handler(req, res);

  const out = res._dump();
  assert.equal(out.statusCode, 200);
  assertSecurityHeaders(out.headers);
  assert.equal(out.json.schema, "arkhe.lab.catalog.v1");
  assert.equal(out.json.statelessDeployment, true);
  assert.ok(out.json.checkedAt);

  const expectedAnchors = [
    "safe-core-monorepo/crates/arkhe-agi/src/asm_controller.rs",
    "safe-core-monorepo/crates/arkhe-agi-daemon/src/cognition_verifiers.rs",
    "safe-core-monorepo/crates/arkhe-agi-daemon/src/provenance.rs",
  ];
  assert.ok(Array.isArray(out.json.anchoredSources));
  for (const relPath of expectedAnchors) {
    assert.ok(
      out.json.anchoredSources.some((src) => src.path === relPath),
      `GET /api/lab deve ancorar o arquivo real ${relPath}`,
    );
    assert.ok(
      fs.existsSync(path.join(REPO_ROOT, relPath)),
      `Arquivo ancorado ${relPath} deve existir fisicamente no repositório`,
    );
  }

  assert.equal(out.json.capabilities.deterministicAudit.status, "AVAILABLE");
  assert.equal(out.json.capabilities.gpuTrainingExecution.status, "UNAVAILABLE");
  assert.deepEqual(
    out.json.artifactKinds.map((entry) => entry.kind),
    ["ablation_protocol", "asm_trace", "foundry_lineage"],
  );
});

test("consumer-failing: POST /api/lab audita ablation_protocol, asm_trace e foundry_lineage em modo fail-closed com RFC 8785 JCS e guardas HTTP 400/403/405/413", async () => {
  const { default: handler } = await import("../api/lab.js");
  const { auditLabArtifact, canonicalizeRfc8785Jcs } = await import("../lib/ecosystem.js");

  const validHash64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
  const validAblation = {
    experimentId: "exp-acal-2026-01",
    hypothesis: "A ablação do barramento global degrada calibração multi-seed acima de 15%.",
    seeds: 5,
    controlBaseline: "baseline-gwt-intacto-v1",
    falsificationCriterion: "p-value < 0.01 em >= 5 seeds independentes com delta ECE >= 0.08",
    preregistered: true,
  };
  const validAsm = {
    episodeId: "ep-asm-2026-042",
    workingMemoryHash: validHash64,
    oodDriftScore: 0.18,
    tauStatus: "VERIFIED",
  };
  const validFoundry = {
    datasetId: "ds-foundry-2026-09",
    sourceProvenance: ["safe-core-monorepo/crates/arkhe-agi-daemon/src/provenance.rs"],
    syntheticRatio: 0.25,
    quarantineStatus: "CLEARED",
  };

  // 1. Casos positivos para todos os 3 kinds + verificação determinística de jcsSha256
  for (const [kind, payload] of [
    ["ablation_protocol", validAblation],
    ["asm_trace", validAsm],
    ["foundry_lineage", validFoundry],
  ]) {
    const res = createMockRes();
    await handler(
      createMockReq({ method: "POST", url: "/api/lab", body: { kind, payload } }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 200, `kind=${kind} válido deve retornar HTTP 200`);
    assertSecurityHeaders(out.headers);
    assert.equal(out.json.schema, "arkhe.lab.audit.v1");
    assert.equal(out.json.kind, kind);
    assert.equal(out.json.valid, true);
    assert.equal(out.json.verdict, "VALIDATED_CONTRACT");
    assert.deepEqual(out.json.errors, []);
    const expectedJcsSha = crypto
      .createHash("sha256")
      .update(canonicalizeRfc8785Jcs({ kind, payload }))
      .digest("hex");
    assert.equal(out.json.jcsSha256, expectedJcsSha);
  }

  // Invariância RFC 8785 JCS quanto à ordem das chaves
  const reorderedRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: {
        kind: "ablation_protocol",
        payload: {
          preregistered: true,
          falsificationCriterion: validAblation.falsificationCriterion,
          controlBaseline: validAblation.controlBaseline,
          seeds: validAblation.seeds,
          hypothesis: validAblation.hypothesis,
          experimentId: validAblation.experimentId,
        },
      },
    }),
    reorderedRes,
  );
  const expectedAblationHash = crypto
    .createHash("sha256")
    .update(canonicalizeRfc8785Jcs({ kind: "ablation_protocol", payload: validAblation }))
    .digest("hex");
  assert.equal(reorderedRes._dump().json.jcsSha256, expectedAblationHash);

  // 2. ablation_protocol negativo: seeds < 3 -> REJECT
  const lowSeedsRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: { kind: "ablation_protocol", payload: { ...validAblation, seeds: 2 } },
    }),
    lowSeedsRes,
  );
  const lowSeedsOut = lowSeedsRes._dump();
  assert.equal(lowSeedsOut.statusCode, 200);
  assert.equal(lowSeedsOut.json.valid, false);
  assert.equal(lowSeedsOut.json.verdict, "REJECT");
  assert.ok(lowSeedsOut.json.errors.some((e) => e.field === "seeds"));

  // 3. ablation_protocol negativo: preregistered !== true -> HOLD/REJECT (valid: false)
  const unregRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: { kind: "ablation_protocol", payload: { ...validAblation, preregistered: false } },
    }),
    unregRes,
  );
  const unregOut = unregRes._dump();
  assert.equal(unregOut.statusCode, 200);
  assert.equal(unregOut.json.valid, false);
  assert.ok(unregOut.json.verdict === "HOLD" || unregOut.json.verdict === "REJECT");
  assert.ok(unregOut.json.errors.some((e) => e.field === "preregistered"));

  // 4. asm_trace negativo: oodDriftScore > 0.35 com tauStatus !== "HOLD" -> REJECT fail-closed
  const driftFailRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: {
        kind: "asm_trace",
        payload: { ...validAsm, oodDriftScore: 0.62, tauStatus: "VERIFIED" },
      },
    }),
    driftFailRes,
  );
  const driftFailOut = driftFailRes._dump();
  assert.equal(driftFailOut.statusCode, 200);
  assert.equal(driftFailOut.json.valid, false);
  assert.equal(driftFailOut.json.verdict, "REJECT");
  assert.ok(driftFailOut.json.errors.some((e) => e.field === "tauStatus"));

  // asm_trace com oodDriftScore > 0.35 e tauStatus === "HOLD" -> contrato válido em HOLD
  const driftHoldRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: {
        kind: "asm_trace",
        payload: { ...validAsm, oodDriftScore: 0.62, tauStatus: "HOLD" },
      },
    }),
    driftHoldRes,
  );
  assert.equal(driftHoldRes._dump().json.valid, true);
  assert.equal(driftHoldRes._dump().json.verdict, "HOLD");

  // 4b. asm_trace negativo: workingMemoryHash placeholder trivial (0000..., aaaa..., ffff..., AAAA...) -> REJECT com code PLACEHOLDER_DIGEST
  for (const placeholderHash of ["0".repeat(64), "a".repeat(64), "f".repeat(64), "A".repeat(64)]) {
    const directAudit = auditLabArtifact({
      kind: "asm_trace",
      payload: { ...validAsm, workingMemoryHash: placeholderHash },
    });
    assert.equal(directAudit.ok, true);
    assert.equal(directAudit.data.valid, false);
    assert.equal(directAudit.data.verdict, "REJECT");
    assert.ok(
      directAudit.data.errors.some(
        (e) =>
          e.field === "workingMemoryHash" &&
          e.code === "PLACEHOLDER_DIGEST" &&
          e.severity === "REJECT",
      ),
      `auditLabArtifact deve rejeitar workingMemoryHash placeholder (${placeholderHash.slice(0, 8)}...)`,
    );
    const placeholderRes = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/lab",
        body: {
          kind: "asm_trace",
          payload: { ...validAsm, workingMemoryHash: placeholderHash },
        },
      }),
      placeholderRes,
    );
    const placeholderOut = placeholderRes._dump();
    assert.equal(placeholderOut.statusCode, 200);
    assert.equal(placeholderOut.json.valid, false);
    assert.equal(placeholderOut.json.verdict, "REJECT");
    assert.ok(
      placeholderOut.json.errors.some(
        (e) =>
          e.field === "workingMemoryHash" &&
          e.code === "PLACEHOLDER_DIGEST" &&
          e.severity === "REJECT",
      ),
      `workingMemoryHash=${placeholderHash.slice(0, 8)}... deve retornar erro estruturado PLACEHOLDER_DIGEST`,
    );
  }

  // 5. foundry_lineage negativo: syntheticRatio > 0.5 sem quarentena ativa -> REJECT
  const synthFailRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: {
        kind: "foundry_lineage",
        payload: { ...validFoundry, syntheticRatio: 0.72, quarantineStatus: "INACTIVE" },
      },
    }),
    synthFailRes,
  );
  const synthFailOut = synthFailRes._dump();
  assert.equal(synthFailOut.statusCode, 200);
  assert.equal(synthFailOut.json.valid, false);
  assert.equal(synthFailOut.json.verdict, "REJECT");
  assert.ok(synthFailOut.json.errors.some((e) => e.field === "quarantineStatus"));

  // foundry_lineage negativo: sem proveniência -> REJECT
  const noProvRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: {
        kind: "foundry_lineage",
        payload: { ...validFoundry, sourceProvenance: [] },
      },
    }),
    noProvRes,
  );
  assert.equal(noProvRes._dump().json.valid, false);
  assert.equal(noProvRes._dump().json.verdict, "REJECT");

  // 6. Guardas HTTP fail-closed (400 / 403 / 405 / 413)
  const badKindRes = createMockRes();
  await handler(
    createMockReq({ method: "POST", url: "/api/lab", body: { kind: "unknown", payload: {} } }),
    badKindRes,
  );
  assert.equal(badKindRes._dump().statusCode, 400);

  const badJsonRes = createMockRes();
  await handler(
    createMockReq({ method: "POST", url: "/api/lab", body: "{malformed" }),
    badJsonRes,
  );
  assert.equal(badJsonRes._dump().statusCode, 400);

  const crossOriginRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      headers: { origin: "https://evil.example.com" },
      body: { kind: "ablation_protocol", payload: validAblation },
    }),
    crossOriginRes,
  );
  assert.equal(crossOriginRes._dump().statusCode, 403);

  const methodRes = createMockRes();
  await handler(createMockReq({ method: "DELETE", url: "/api/lab" }), methodRes);
  assert.equal(methodRes._dump().statusCode, 405);

  const oversizeRes = createMockRes();
  await handler(
    createMockReq({
      method: "POST",
      url: "/api/lab",
      body: JSON.stringify({ kind: "ablation_protocol", payload: { blob: "x".repeat(70000) } }),
    }),
    oversizeRes,
  );
  assert.equal(oversizeRes._dump().statusCode, 413);
});

test("consumer-failing: rota /lab, capabilitiesRegistry e ExperimentLabWorkbench estão integrados sem regressões", async () => {
  const { default: statusHandler } = await import("../api/status.js");
  const statusRes = createMockRes();
  await statusHandler(
    createMockReq({ method: "GET", url: "/api/status?skipLive=true", query: { skipLive: "true" } }),
    statusRes,
  );
  const statusJson = statusRes._dump().json;
  assert.equal(statusJson.capabilities.experiment_lab.status, "AVAILABLE");
  assert.equal(statusJson.capabilities.experiment_lab.route, "/lab");
  assert.ok(statusJson.platform.capabilities.includes("experiment-lab-audit"));

  const workbenchPath = path.join(PROJECT_ROOT, "src", "components", "ExperimentLabWorkbench.tsx");
  assert.ok(fs.existsSync(workbenchPath), "ExperimentLabWorkbench.tsx deve existir");
  const workbenchSource = fs.readFileSync(workbenchPath, "utf8");
  assert.match(workbenchSource, /DigestCopyButton/);
  assert.match(workbenchSource, /triggerJsonBlobDownload/);
  assert.match(workbenchSource, /\/api\/lab/);

  const appSource = fs.readFileSync(path.join(PROJECT_ROOT, "src", "App.tsx"), "utf8");
  assert.match(appSource, /case\s+"\/lab"\s*:/);
  assert.match(appSource, /ExperimentLabWorkbench/);

  const explorerSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "ApiExplorer.tsx"),
    "utf8",
  );
  assert.ok(explorerSource.includes('"/api/lab"'), "ApiExplorer deve expor /api/lab");
});

test("consumer-failing (I-01 + I-11): nenhum módulo órfão em src/lib/*.ts e buildCapabilityRegistry() concorda com ArkheVerifyWorkbench e /chain", async () => {
  // (a) I-11: todo módulo src/lib/*.ts deve possuir ao menos um importador real em src/ fora de src/lib/
  const srcRoot = path.join(PROJECT_ROOT, "src");
  const libDir = path.join(srcRoot, "lib");

  // Confirma remoção dos módulos órfãos legados
  assert.equal(
    fs.existsSync(path.join(libDir, "response-validators.ts")),
    false,
    "src/lib/response-validators.ts é módulo órfão (I-11) e deve permanecer removido",
  );
  assert.equal(
    fs.existsSync(path.join(libDir, "verify-receipt.ts")),
    false,
    "src/lib/verify-receipt.ts é módulo órfão (I-11) e deve permanecer removido",
  );

  const libFiles = fs
    .readdirSync(libDir)
    .filter((entry) => entry.endsWith(".ts") && !entry.endsWith(".d.ts"))
    .sort();
  assert.ok(libFiles.length > 0, "src/lib/ deve conter módulos de produção ativos");

  // Coleta todos os arquivos fonte em src/ fora de src/lib/
  const consumerFiles = [];
  function collectSourceFiles(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (fullPath === libDir) continue;
        collectSourceFiles(fullPath);
      } else if (entry.isFile() && /\.(ts|tsx|js|jsx)$/.test(entry.name)) {
        consumerFiles.push(fullPath);
      }
    }
  }
  collectSourceFiles(srcRoot);

  const consumerContents = consumerFiles.map((filePath) => ({
    filePath: path.relative(PROJECT_ROOT, filePath),
    content: fs.readFileSync(filePath, "utf8"),
  }));

  for (const libFile of libFiles) {
    const baseName = libFile.replace(/\.ts$/, "");
    const importRe = new RegExp(
      `from\\s+["'][^"']*\\/lib\\/${baseName}(?:\\.ts)?["']`,
    );
    const importers = consumerContents.filter((consumer) => importRe.test(consumer.content));
    assert.ok(
      importers.length > 0,
      `Violação I-11: src/lib/${libFile} não possui nenhum importador real em src/ (fora de src/lib/ e tests/)`,
    );
  }

  // (b) I-01: buildCapabilityRegistry() deve concordar com o estado real de ArkheVerifyWorkbench e /chain
  const { buildCapabilityRegistry } = await import("../lib/ecosystem.js");
  const appSource = fs.readFileSync(path.join(srcRoot, "App.tsx"), "utf8");
  const verifyWorkbenchSource = fs.readFileSync(
    path.join(srcRoot, "components", "ArkheVerifyWorkbench.tsx"),
    "utf8",
  );
  const blake3Source = fs.readFileSync(path.join(libDir, "blake3.ts"), "utf8");

  const hasLocalBlake3Workbench =
    /<ArkheVerifyWorkbench\s*\/>/.test(appSource) &&
    /from\s+["']\.\.\/lib\/blake3\.ts["']/.test(verifyWorkbenchSource) &&
    /@noble\/hashes\/blake3\.js/.test(blake3Source);
  assert.equal(
    hasLocalBlake3Workbench,
    true,
    "ArkheVerifyWorkbench deve montar cálculo local BLAKE3 via @noble/hashes em /verify",
  );

  const hasChainProposedBanner = /Workbench Interativo de Inspeção:\s*PROPOSED/.test(appSource);

  for (const reachable of [false, true, null]) {
    const registry = buildCapabilityRegistry({ devnetRpcReachable: reachable });

    assert.equal(
      registry.verify_blake3.status,
      hasLocalBlake3Workbench ? "AVAILABLE" : "UNAVAILABLE",
      `Violação I-01: verify_blake3 deve refletir a presença real de ArkheVerifyWorkbench (reachable=${String(reachable)})`,
    );
    assert.equal(registry.verify_blake3.route, "/verify");
    assert.match(
      registry.verify_blake3.justification,
      /@noble\/hashes/,
      "Justificativa de verify_blake3 deve documentar o cálculo local puro-JS via @noble/hashes",
    );
    assert.doesNotMatch(
      registry.verify_blake3.justification,
      /não está empacotado/i,
      "Justificativa de verify_blake3 não pode alegar ausência de empacotamento quando BLAKE3 local está ativo",
    );

    assert.equal(
      registry.chain_workbench.status,
      hasChainProposedBanner ? "PROPOSED" : "AVAILABLE",
      `Violação I-01: chain_workbench deve concordar com o banner da rota /chain (reachable=${String(reachable)})`,
    );
    assert.equal(registry.chain_workbench.route, "/chain");
  }
});

test("consumer-failing: Browser Node P6 (p2p-contract, vercel.json connect-src sem wildcards, /network e zero localStorage)", async () => {
  const contract = await import("../src/lib/p2p-contract.ts");
  const vercelConfig = JSON.parse(
    fs.readFileSync(path.join(PROJECT_ROOT, "vercel.json"), "utf8"),
  );
  const globalRule = vercelConfig.headers.find((rule) => rule.source === "/(.*)");
  const cspHeader =
    globalRule?.headers.find((entry) => entry.key === "Content-Security-Policy")?.value ?? "";
  const connectSrc = cspHeader
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("connect-src "));

  assert.ok(connectSrc, "vercel.json deve declarar diretiva connect-src");
  assert.ok(!connectSrc.includes("*"), "connect-src não pode conter wildcard '*'");
  assert.ok(!connectSrc.includes("ws://"), "connect-src não pode permitir ws:// em plaintext");
  for (const origin of contract.ALLOWED_P2_CONNECT_SRC_ORIGINS) {
    assert.ok(
      connectSrc.includes(origin),
      `connect-src em vercel.json deve autorizar explicitamente ${origin}`,
    );
  }

  // DID:key Ed25519 encoding positivo e negativo
  const sampleKey = new Uint8Array(32).fill(7);
  const encoded = contract.encodeEd25519DidKey(sampleKey);
  assert.match(encoded.did, /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{40,}$/);
  assert.throws(() => contract.encodeEd25519DidKey(new Uint8Array(16)));

  // Negativo: métricas sintéticas devem lançar SyntheticMetricForbiddenError
  assert.throws(
    () =>
      contract.assertHonestConnectivitySnapshot({
        mode: "browser-node",
        connectionState: "disconnected",
        activeTransport: "disconnected",
        relayPeerId: null,
        relayEndpoint: null,
        verifiedPeers: 2,
        verifiedPeerIds: ["peer-a", "peer-b"],
        fallbackReason: "offline",
        limitations: contract.BROWSER_NODE_LIMITATIONS,
        observedAt: new Date().toISOString(),
        origin: "offline-fail-closed",
      }),
    contract.SyntheticMetricForbiddenError,
  );

  // Negativo: URLs fora da allowlist, wildcards ou plaintext devem falhar fechado
  assert.throws(() => contract.assertAllowedRelayUrl("ws://relay-1.arkhe.computer/p2p/v2"));
  assert.throws(() => contract.assertAllowedRelayUrl("wss://*.arkhe.computer/p2p/v2"));
  assert.throws(() => contract.assertAllowedRelayUrl("wss://unauthorized.example.com/p2p/v2"));

  // Cliente P2P nunca pode usar localStorage ou sessionStorage (I-11)
  const clientSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "lib", "browser-p2p-client.ts"),
    "utf8",
  );
  assert.ok(
    !/\b(localStorage|sessionStorage)\s*\.\s*(setItem|getItem|removeItem|clear)\b/.test(
      clientSource,
    ),
    "browser-p2p-client.ts não pode ler ou gravar segredos em localStorage/sessionStorage",
  );
  assert.match(clientSource, /generateKey\(\{\s*name:\s*"Ed25519"\s*\},\s*false/);
});

test("consumer-failing: disciplina tau pt-BR sem lavagem epistêmica em POST /api/governance e POST /api/lab (PROPOSED nunca emite CONFIRMADO)", async () => {
  const { default: governanceHandler } = await import("../api/governance.js");
  const { default: labHandler } = await import("../api/lab.js");

  const glossary = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "governance", "ptbr-glossary.v1.json"), "utf8"),
  );
  const canonicalTauLabels = new Set(glossary.epistemicClarity.canonicalTauLabels);
  assert.deepEqual(
    [...canonicalTauLabels],
    ["CONFIRMADO", "REPORTADO", "DERIVADO", "HIPÓTESE", "NÃO ENCONTRADO"],
  );

  const realDigest = "4b1cd989071a918689e81c6e201d3d8676fcf57d055a9e4cf9c7a2a03bfa1d96";

  // 1. aaca_claim com tau REPORTADO e DERIVADO sem prova preserva o teto epistêmico e nunca retorna CONFIRMADO
  for (const [inputTau, expectedTau] of [
    ["REPORTADO", "REPORTADO"],
    ["DERIVADO", "DERIVADO"],
    ["HIPÓTESE", "HIPÓTESE"],
  ]) {
    const res = createMockRes();
    await governanceHandler(
      createMockReq({
        method: "POST",
        url: "/api/governance",
        body: {
          kind: "aaca_claim",
          payload: {
            claimId: `AACA-CEILING-${inputTau}`,
            tau: inputTau,
            statement: `Afirmação estrutural com teto ${inputTau}.`,
          },
        },
      }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 200);
    assert.equal(out.json.summary.clusterExecutionState, "PROPOSED");
    assert.equal(out.json.epistemicScope, "STRUCTURAL_VALIDATION_ONLY");
    assert.ok(canonicalTauLabels.has(out.json.epistemicTauLabelPtBr));
    assert.notEqual(
      out.json.epistemicTauLabelPtBr,
      "CONFIRMADO",
      `tau=${inputTau} sob cluster PROPOSED nunca pode ser promovido para CONFIRMADO`,
    );
    assert.equal(out.json.epistemicTauLabelPtBr, expectedTau);
  }

  // aaca_claim alegando CONFIRMADO ou alias legado PROVADO com estrutura válida projeta no máximo DERIVADO (nunca CONFIRMADO)
  for (const claimedTau of ["CONFIRMADO", "PROVADO"]) {
    const res = createMockRes();
    await governanceHandler(
      createMockReq({
        method: "POST",
        url: "/api/governance",
        body: {
          kind: "aaca_claim",
          payload: {
            claimId: `AACA-CAP-${claimedTau}`,
            tau: claimedTau,
            statement: "Afirmação com artefato declarado em validação estrutural stateless.",
            proofArtifactUri: "lean-llm-agi/AacaFormalVerification.lean#tau_discipline",
            digestSha256: realDigest,
          },
        },
      }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 200);
    assert.equal(out.json.verdict, "PASS");
    assert.equal(out.json.summary.clusterExecutionState, "PROPOSED");
    assert.equal(out.json.epistemicScope, "STRUCTURAL_VALIDATION_ONLY");
    assert.equal(out.json.epistemicTauLabelPtBr, "DERIVADO");
    assert.notEqual(out.json.epistemicTauLabelPtBr, "CONFIRMADO");
  }

  // 2. aaca_claim com tau "NÃO ENCONTRADO" preserva "NÃO ENCONTRADO"
  const notFoundRes = createMockRes();
  await governanceHandler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "aaca_claim",
        payload: {
          claimId: "AACA-NOT-FOUND-01",
          tau: "NÃO ENCONTRADO",
          statement: "Evidência não encontrada na fonte consultada.",
        },
      },
    }),
    notFoundRes,
  );
  const notFoundOut = notFoundRes._dump();
  assert.equal(notFoundOut.statusCode, 200);
  assert.equal(notFoundOut.json.verdict, "HOLD");
  assert.equal(notFoundOut.json.epistemicTauLabelPtBr, "NÃO ENCONTRADO");

  // 3. Digests placeholder triviais (0000..., aaaa..., bbbb...) são rejeitados com PLACEHOLDER_DIGEST e nunca retornam CONFIRMADO
  for (const placeholder of ["0".repeat(64), "a".repeat(64), "F".repeat(64)]) {
    const aacaPlaceholderRes = createMockRes();
    await governanceHandler(
      createMockReq({
        method: "POST",
        url: "/api/governance",
        body: {
          kind: "aaca_claim",
          payload: {
            claimId: "AACA-PLACEHOLDER",
            tau: "CONFIRMADO",
            statement: "Tentativa de aprovação com digest placeholder.",
            proofArtifactUri: "lean-llm-agi/AacaFormalVerification.lean#tau_discipline",
            digestSha256: placeholder,
          },
        },
      }),
      aacaPlaceholderRes,
    );
    const aacaPlaceholderOut = aacaPlaceholderRes._dump();
    assert.equal(aacaPlaceholderOut.statusCode, 200);
    assert.equal(aacaPlaceholderOut.json.verdict, "REJECT");
    assert.equal(aacaPlaceholderOut.json.valid, false);
    assert.notEqual(aacaPlaceholderOut.json.epistemicTauLabelPtBr, "CONFIRMADO");
    assert.ok(
      aacaPlaceholderOut.json.errors.some(
        (e) => e.field === "digestSha256" && e.code === "PLACEHOLDER_DIGEST",
      ),
      `digestSha256=${placeholder.slice(0, 8)}... deve ser rejeitado com PLACEHOLDER_DIGEST`,
    );
  }

  const weightsPlaceholderRes = createMockRes();
  await governanceHandler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "model_promotion",
        payload: {
          modelId: "arkhe-l2-placeholder",
          expressivityClass: "HYBRID",
          negativeTestsPassed: true,
          weightsDigestSha256: "b".repeat(64),
        },
      },
    }),
    weightsPlaceholderRes,
  );
  const weightsPlaceholderOut = weightsPlaceholderRes._dump();
  assert.equal(weightsPlaceholderOut.statusCode, 200);
  assert.equal(weightsPlaceholderOut.json.verdict, "REJECT");
  assert.notEqual(weightsPlaceholderOut.json.epistemicTauLabelPtBr, "CONFIRMADO");
  assert.ok(
    weightsPlaceholderOut.json.errors.some(
      (e) => e.field === "weightsDigestSha256" && e.code === "PLACEHOLDER_DIGEST",
    ),
  );

  // red_arkhe_probe e model_promotion válidos sob PROPOSED emitem DERIVADO, nunca CONFIRMADO
  const probeRes = createMockRes();
  await governanceHandler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "red_arkhe_probe",
        payload: {
          probeId: "P12-CONTAINMENT-01",
          scenario: "Sonda P12 stateless sem bypass.",
          bypassDetected: false,
          failClosedTriggered: true,
        },
      },
    }),
    probeRes,
  );
  const probeOut = probeRes._dump();
  assert.equal(probeOut.json.verdict, "PASS");
  assert.equal(probeOut.json.summary.clusterExecutionState, "PROPOSED");
  assert.equal(probeOut.json.epistemicTauLabelPtBr, "DERIVADO");
  assert.notEqual(probeOut.json.epistemicTauLabelPtBr, "CONFIRMADO");

  const modelRes = createMockRes();
  await governanceHandler(
    createMockReq({
      method: "POST",
      url: "/api/governance",
      body: {
        kind: "model_promotion",
        payload: {
          modelId: "arkhe-l2-hybrid-v1",
          expressivityClass: "HYBRID",
          negativeTestsPassed: true,
          weightsDigestSha256: "4a4b4510204e23463cb80e5e0858544935c6e42690657b267ddd0369e3e19df1",
        },
      },
    }),
    modelRes,
  );
  const modelOut = modelRes._dump();
  assert.equal(modelOut.json.verdict, "PASS");
  assert.equal(modelOut.json.summary.clusterExecutionState, "PROPOSED");
  assert.equal(modelOut.json.epistemicTauLabelPtBr, "DERIVADO");
  assert.notEqual(modelOut.json.epistemicTauLabelPtBr, "CONFIRMADO");

  // 4. POST /api/lab retorna epistemicTauLabelPtBr canônico pt-BR (e nunca CONFIRMADO) em VALIDATED_CONTRACT, HOLD e REJECT
  const labCases = [
    {
      expectedVerdict: "VALIDATED_CONTRACT",
      expectedTau: "REPORTADO",
      body: {
        kind: "ablation_protocol",
        payload: {
          experimentId: "exp-acal-tau-01",
          hypothesis: "Ablação multi-seed verificada estruturalmente.",
          seeds: 5,
          controlBaseline: "baseline-gwt-intacto-v1",
          falsificationCriterion: "p < 0.01",
          preregistered: true,
        },
      },
    },
    {
      expectedVerdict: "HOLD",
      expectedTau: "HIPÓTESE",
      body: {
        kind: "ablation_protocol",
        payload: {
          experimentId: "exp-acal-tau-hold",
          hypothesis: "Protocolo sem pré-registro.",
          seeds: 5,
          controlBaseline: "baseline-gwt-intacto-v1",
          falsificationCriterion: "p < 0.01",
          preregistered: false,
        },
      },
    },
    {
      expectedVerdict: "REJECT",
      expectedTau: "HIPÓTESE",
      body: {
        kind: "ablation_protocol",
        payload: {
          experimentId: "exp-acal-tau-reject",
          hypothesis: "Seeds insuficientes.",
          seeds: 1,
          controlBaseline: "baseline-gwt-intacto-v1",
          falsificationCriterion: "p < 0.01",
          preregistered: true,
        },
      },
    },
  ];

  for (const testCase of labCases) {
    const res = createMockRes();
    await labHandler(
      createMockReq({ method: "POST", url: "/api/lab", body: testCase.body }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 200);
    assert.equal(out.json.verdict, testCase.expectedVerdict);
    assert.equal(out.json.epistemicScope, "STRUCTURAL_VALIDATION_ONLY");
    assert.ok(
      canonicalTauLabels.has(out.json.epistemicTauLabelPtBr),
      `epistemicTauLabelPtBr (${out.json.epistemicTauLabelPtBr}) deve pertencer à taxonomia canônica pt-BR`,
    );
    assert.notEqual(out.json.epistemicTauLabelPtBr, "CONFIRMADO");
    assert.equal(out.json.epistemicTauLabelPtBr, testCase.expectedTau);
  }

  // 5. Frontend workbenches: presets sem PROVADO nem digests repetidos e ExperimentLabWorkbench exibe disciplina tau + escopo PROPOSED
  const govWbSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "GovernanceWorkbench.tsx"),
    "utf8",
  );
  assert.doesNotMatch(
    govWbSource,
    /tau:\s*"PROVADO"/,
    "GovernanceWorkbench.tsx não deve usar alias legado PROVADO nos presets",
  );
  assert.doesNotMatch(
    govWbSource,
    /"([0-9a-f])\1{63}"/i,
    "GovernanceWorkbench.tsx não deve usar digests SHA-256 placeholder repetidos nos presets",
  );

  const labWbSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "ExperimentLabWorkbench.tsx"),
    "utf8",
  );
  assert.match(
    labWbSource,
    /disciplina tau:\s*\{auditResult\.epistemicTauLabelPtBr\}/,
    "ExperimentLabWorkbench.tsx deve exibir disciplina tau canônica pt-BR",
  );
  assert.match(
    labWbSource,
    /PROPOSED/,
    "ExperimentLabWorkbench.tsx deve indicar explicitamente escopo stateless (PROPOSED)",
  );
});

test("consumer-failing: vercel.json desabilita deploy automático por webhook Git sem ignoreCommand e arkhe-computer-ci.yml restringe deploy-production ao workflow_dispatch G7 com --prebuilt + smoke", () => {
  const vercelConfig = JSON.parse(
    fs.readFileSync(path.join(PROJECT_ROOT, "vercel.json"), "utf8"),
  );
  assert.equal(
    vercelConfig.git?.deploymentEnabled,
    false,
    "vercel.json deve declarar git.deploymentEnabled: false para desacoplar o webhook automático do monorepo",
  );
  assert.equal(
    vercelConfig.ignoreCommand,
    undefined,
    "vercel.json não deve combinar ignoreCommand com git.deploymentEnabled: false (modelo único via GitHub Actions --prebuilt)",
  );

  const workflowPath = path.join(REPO_ROOT, ".github", "workflows", "arkhe-computer-ci.yml");
  const workflow = fs.readFileSync(workflowPath, "utf8");

  assert.match(
    workflow,
    /arkhe_computer_changed:/,
    "Job verify deve exportar output arkhe_computer_changed baseado em paths de projects/arkhe-computer/**",
  );
  assert.match(
    workflow,
    /^\s+deploy-preview:/m,
    "Workflow deve declarar job condicional deploy-preview",
  );
  assert.match(
    workflow,
    /^\s+deploy-production:/m,
    "Workflow deve declarar job condicional deploy-production",
  );

  const deployProductionStart = workflow.search(/^  deploy-production:\s*$/m);
  assert.ok(
    deployProductionStart >= 0,
    "Workflow deve conter a definição completa do job deploy-production",
  );
  const afterDeployProduction = workflow.slice(deployProductionStart);
  const nextJobOffset = afterDeployProduction.slice(1).search(/^  [A-Za-z0-9_-]+:\s*$/m);
  const deployProductionSection =
    nextJobOffset >= 0
      ? afterDeployProduction.slice(0, nextJobOffset + 1)
      : afterDeployProduction;
  const deployProductionIfMatch = deployProductionSection.match(
    /^    if:\s*(?:>-?\s*\n((?:      .*\n)+)|(.+))/m,
  );
  assert.ok(
    deployProductionIfMatch,
    "deploy-production deve declarar condição if explícita",
  );
  const deployProductionIf = deployProductionIfMatch[1] || deployProductionIfMatch[2];
  assert.ok(
    !/github\.event_name\s*==\s*['"]push['"]/.test(deployProductionIf),
    "deploy-production não deve disparar automaticamente em push na main sem aprovação G7",
  );
  assert.match(
    deployProductionIf,
    /github\.event_name\s*==\s*['"]workflow_dispatch['"]/,
    "deploy-production deve exigir disparo explícito via workflow_dispatch",
  );
  assert.match(
    deployProductionIf,
    /inputs\.deploy_target\s*==\s*['"]production['"]/,
    "deploy-production deve exigir inputs.deploy_target == 'production'",
  );
  assert.match(
    deployProductionIf,
    /github\.ref\s*==\s*['"]refs\/heads\/main['"]/,
    "deploy-production deve exigir execução na branch refs/heads/main",
  );
  assert.match(
    deployProductionIf,
    /needs\.verify\.outputs\.arkhe_computer_changed\s*==\s*'true'/,
    "deploy-production deve exigir arkhe_computer_changed == 'true'",
  );
  assert.match(
    workflow,
    /needs:\s*\[verify\]/,
    "Jobs de deploy devem depender de verify para bloquear deploy se qualquer gate falhar",
  );
  assert.match(
    workflow,
    /needs\.verify\.outputs\.arkhe_computer_changed\s*==\s*'true'/,
    "Jobs de deploy devem exigir alteração em projects/arkhe-computer/**",
  );
  assert.match(
    workflow,
    /deploy-preview/,
    "Preview em PR selecionado deve exigir label deploy-preview",
  );
  assert.match(
    workflow,
    /github\.event\.pull_request\.head\.repo\.full_name\s*==\s*github\.repository/,
    "deploy-preview deve bloquear PRs de forks antes de acessar segredos",
  );
  assert.match(
    workflow,
    /arkhe-computer-preview/,
    "deploy-preview deve exigir ambiente protegido de preview G6 (arkhe-computer-preview)",
  );
  assert.match(
    workflow,
    /arkhe-computer-production-g7/,
    "deploy-production deve exigir ambiente protegido de aprovação G7 (arkhe-computer-production-g7)",
  );
  assert.match(
    workflow,
    /FAIL_CLOSED: segredo obrigatório \$\{var_name\} ausente no ambiente arkhe-computer-preview\./,
    "deploy-preview deve falhar fechado quando segredos obrigatórios estiverem ausentes em arkhe-computer-preview",
  );
  assert.match(
    workflow,
    /FAIL_CLOSED: segredo obrigatório \$\{var_name\} ausente no ambiente arkhe-computer-production-g7\./,
    "deploy-production deve falhar fechado quando segredos obrigatórios estiverem ausentes em arkhe-computer-production-g7",
  );
  assert.match(
    workflow,
    /VERCEL_TOKEN/,
    "Jobs de deploy devem usar segredo protegido VERCEL_TOKEN",
  );
  assert.match(
    workflow,
    /VERCEL_ORG_ID/,
    "Jobs de deploy devem usar segredo protegido VERCEL_ORG_ID",
  );
  assert.match(
    workflow,
    /VERCEL_PROJECT_ID/,
    "Jobs de deploy devem usar segredo protegido VERCEL_PROJECT_ID",
  );
  assert.match(
    workflow,
    /\bvercel(?:\S*)\s+build\b/,
    "Jobs de deploy devem compilar artefato pré-compilado com vercel build",
  );
  assert.match(
    workflow,
    /\bvercel(?:\S*)\s+deploy\s+--prebuilt\b/,
    "Jobs de deploy devem publicar artefato com vercel deploy --prebuilt",
  );
  assert.match(
    workflow,
    /scripts\/post-deploy-smoke\.mjs/,
    "Jobs de deploy devem executar smoke HTTP pós-deploy via scripts/post-deploy-smoke.mjs",
  );
  assert.ok(
    !/id-token:\s*write/.test(workflow),
    "Workflow não deve declarar id-token: write",
  );
  assert.ok(
    !/:\s*write\b/.test(workflow),
    "Workflow deve manter permissões somente leitura (contents: read)",
  );
});

test("consumer-failing: post-deploy-smoke.mjs valida /api/usf, /api/governance, /api/lab e /api/status contra servidor HTTP real", async () => {
  const smokeScriptPath = path.join(PROJECT_ROOT, "scripts", "post-deploy-smoke.mjs");
  assert.ok(
    fs.existsSync(smokeScriptPath),
    "projects/arkhe-computer/scripts/post-deploy-smoke.mjs deve existir",
  );

  const http = await import("node:http");
  const { runPostDeploySmoke } = await import("../scripts/post-deploy-smoke.mjs");
  const { default: usfHandler } = await import("../api/usf.js");
  const { default: governanceHandler } = await import("../api/governance.js");
  const { default: labHandler } = await import("../api/lab.js");
  const { default: statusHandler } = await import("../api/status.js");

  const prevSkipLive = process.env.ARKHE_SKIP_LIVE;
  process.env.ARKHE_SKIP_LIVE = "1";

  const routes = new Map([
    ["/api/usf", usfHandler],
    ["/api/governance", governanceHandler],
    ["/api/lab", labHandler],
    ["/api/status", statusHandler],
  ]);

  const adaptVercelRes = (res) => {
    res.status = (code) => {
      res.statusCode = code;
      return res;
    };
    res.json = (body) => {
      if (!res.getHeader("Content-Type")) {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
      }
      res.end(JSON.stringify(body));
      return res;
    };
    res.send = (body) => {
      res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
      return res;
    };
    return res;
  };

  const server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    const handler = routes.get(pathname);
    if (!handler) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
      return;
    }
    await handler(req, adaptVercelRes(res));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const result = await runPostDeploySmoke({
      baseUrl,
      allowLocalHttp: true,
      maxRetries: 0,
    });
    assert.equal(result.ok, true, `Smoke pós-deploy deve passar: ${JSON.stringify(result)}`);
    assert.deepEqual(
      result.checks.map((c) => c.path),
      ["/api/usf", "/api/governance", "/api/lab", "/api/status"],
    );
    assert.ok(result.checks.every((c) => c.ok === true));

    const { spawn } = await import("node:child_process");
    const cliRun = await new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        [smokeScriptPath, "--url", baseUrl, "--allow-local-http", "--max-retries", "0"],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf8");
      });
      child.stderr.on("data", (chunk) => {
        stderr += chunk.toString("utf8");
      });
      child.on("error", reject);
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
    assert.equal(
      cliRun.status,
      0,
      `CLI post-deploy-smoke.mjs deve retornar 0 em endpoints saudáveis: ${cliRun.stderr}`,
    );
  } finally {
    server.close();
    if (prevSkipLive === undefined) {
      delete process.env.ARKHE_SKIP_LIVE;
    } else {
      process.env.ARKHE_SKIP_LIVE = prevSkipLive;
    }
  }
});

test("consumer-failing: post-deploy-smoke.mjs falha fechado se /api/usf retornar passed_ac_gates > 0 sob FAIL_CLOSED_EXPIRED", async () => {
  const smokeScriptPath = path.join(PROJECT_ROOT, "scripts", "post-deploy-smoke.mjs");
  const http = await import("node:http");
  const { runPostDeploySmoke } = await import("../scripts/post-deploy-smoke.mjs");
  const { default: governanceHandler } = await import("../api/governance.js");
  const { default: labHandler } = await import("../api/lab.js");
  const { default: statusHandler } = await import("../api/status.js");

  const prevSkipLive = process.env.ARKHE_SKIP_LIVE;
  process.env.ARKHE_SKIP_LIVE = "1";

  let usfPayloadMode = "summary_leak";

  const adaptVercelRes = (res) => {
    res.status = (code) => {
      res.statusCode = code;
      return res;
    };
    res.json = (body) => {
      if (!res.getHeader("Content-Type")) {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
      }
      res.end(JSON.stringify(body));
      return res;
    };
    res.send = (body) => {
      res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
      return res;
    };
    return res;
  };

  const server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url || "/", "http://127.0.0.1").pathname;
    if (pathname === "/api/usf") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      const payload =
        usfPayloadMode === "summary_leak"
          ? {
              schema: "arkhe.usf.v1",
              telemetry: { status: "FAIL_CLOSED_EXPIRED" },
              summary: { total_ac_gates: 16, passed_ac_gates: 1 },
              live_verification: { freshness_status: "FAIL_CLOSED_EXPIRED", passed_ac_gates: 0 },
            }
          : {
              schema: "arkhe.usf.v1",
              telemetry: { status: "FAIL_CLOSED_EXPIRED" },
              summary: { total_ac_gates: 16, passed_ac_gates: 0 },
              live_verification: { freshness_status: "FAIL_CLOSED_EXPIRED", passed_ac_gates: 3 },
            };
      res.end(JSON.stringify(payload));
      return;
    }
    if (pathname === "/api/governance") return governanceHandler(req, adaptVercelRes(res));
    if (pathname === "/api/lab") return labHandler(req, adaptVercelRes(res));
    if (pathname === "/api/status") return statusHandler(req, adaptVercelRes(res));
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // 1. summary.passed_ac_gates > 0 sob FAIL_CLOSED_EXPIRED -> falha imediata
    const summaryLeak = await runPostDeploySmoke({
      baseUrl,
      allowLocalHttp: true,
      maxRetries: 0,
    });
    assert.equal(summaryLeak.ok, false);
    const usfCheck1 = summaryLeak.checks.find((c) => c.path === "/api/usf");
    assert.equal(usfCheck1?.ok, false);
    assert.match(usfCheck1?.error || "", /FAIL_CLOSED_EXPIRED/);
    assert.match(usfCheck1?.error || "", /passed_ac_gates/);

    // 2. live_verification.passed_ac_gates > 0 sob FAIL_CLOSED_EXPIRED -> falha imediata
    usfPayloadMode = "live_leak";
    const liveLeak = await runPostDeploySmoke({
      baseUrl,
      allowLocalHttp: true,
      maxRetries: 0,
    });
    assert.equal(liveLeak.ok, false);
    const usfCheck2 = liveLeak.checks.find((c) => c.path === "/api/usf");
    assert.equal(usfCheck2?.ok, false);
    assert.match(usfCheck2?.error || "", /FAIL_CLOSED_EXPIRED/);

    // 3. CLI sai com código != 0 e reporta FAIL_CLOSED_EXPIRED em stderr
    const { spawn } = await import("node:child_process");
    const cliFail = await new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        [smokeScriptPath, "--url", baseUrl, "--allow-local-http", "--max-retries", "0"],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf8");
      });
      child.stderr.on("data", (chunk) => {
        stderr += chunk.toString("utf8");
      });
      child.on("error", reject);
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
    assert.notEqual(
      cliFail.status,
      0,
      "CLI post-deploy-smoke.mjs deve sair com erro quando /api/usf vaza passed_ac_gates > 0 sob FAIL_CLOSED_EXPIRED",
    );
    assert.match(cliFail.stderr, /FAIL_CLOSED_EXPIRED/);
    assert.match(cliFail.stderr, /passed_ac_gates/);

    // 4. URL HTTP sem --allow-local-http falha fechado
    const insecureRun = await runPostDeploySmoke({
      baseUrl,
      allowLocalHttp: false,
      maxRetries: 0,
    });
    assert.equal(insecureRun.ok, false);
    assert.match(insecureRun.error || "", /HTTPS/i);
  } finally {
    server.close();
    if (prevSkipLive === undefined) {
      delete process.env.ARKHE_SKIP_LIVE;
    } else {
      process.env.ARKHE_SKIP_LIVE = prevSkipLive;
    }
  }
});

test("consumer-failing: DevnetVerifyForm delega handleExportInspectJson para triggerJsonBlobDownload fail-closed sem URL.createObjectURL direto", () => {
  const formSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "DevnetVerifyForm.tsx"),
    "utf8",
  );

  assert.match(
    formSource,
    /import\s+\{[^}]*\btriggerJsonBlobDownload\b[^}]*\}\s+from\s+["']\.\.\/lib\/blob-download\.ts["']/,
    "DevnetVerifyForm.tsx deve importar triggerJsonBlobDownload de ../lib/blob-download.ts",
  );
  assert.doesNotMatch(
    formSource,
    /\bURL\.createObjectURL\s*\(/,
    "DevnetVerifyForm.tsx não deve chamar URL.createObjectURL( diretamente fora do utilitário fail-closed",
  );
  assert.doesNotMatch(
    formSource,
    /\bnew\s+Blob\s*\(/,
    "DevnetVerifyForm.tsx não deve instanciar new Blob( diretamente fora do utilitário fail-closed",
  );

  const exportFnMatch = formSource.match(
    /function\s+handleExportInspectJson\s*\([\s\S]*?\n  \}/,
  );
  assert.ok(exportFnMatch, "handleExportInspectJson deve existir em DevnetVerifyForm.tsx");
  const exportFnBody = exportFnMatch[0];

  assert.match(
    exportFnBody,
    /\btriggerJsonBlobDownload\s*\(\s*inspectRawOutput\s*,\s*filename\s*\)/,
    "handleExportInspectJson deve delegar para triggerJsonBlobDownload(inspectRawOutput, filename)",
  );
  assert.match(
    exportFnBody,
    /\bsetInspectAlert\s*\(\s*result\.error\s*\)/,
    "handleExportInspectJson deve reportar result.error via setInspectAlert em caso de falha",
  );
  assert.match(
    exportFnBody,
    /\bsetInspectAlert\s*\(\s*null\s*\)/,
    "handleExportInspectJson deve limpar inspectAlert em caso de sucesso",
  );
  assert.match(
    exportFnBody,
    /\bsetInspectStatus\s*\(\s*`Relatório JSON exportado \(\$\{filename\}\)\.`\s*\)/,
    "handleExportInspectJson deve atualizar inspectStatus com o nome do arquivo exportado",
  );
});

test("consumer-failing: guarda estrutural de repositório bloqueia URL.createObjectURL( fora de src/lib/blob-download.ts em src/**/*.tsx e src/**/*.ts", () => {
  const srcRoot = path.join(PROJECT_ROOT, "src");
  const allowlistedRelPaths = new Set(["lib/blob-download.ts"]);
  const directCreateObjectUrlRe = /\bURL\s*\.\s*createObjectURL\s*\(/;

  assert.ok(
    fs.existsSync(path.join(srcRoot, "lib", "blob-download.ts")),
    "src/lib/blob-download.ts deve existir como único utilitário autorizado para URL.createObjectURL",
  );

  function collectDirectCreateObjectUrlViolations(rootDir) {
    const scannedFiles = [];
    const violations = [];

    function walk(dir) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
          continue;
        }
        if (!entry.isFile() || !/\.(tsx|ts)$/.test(entry.name)) {
          continue;
        }
        const relPath = path.relative(rootDir, fullPath).split(path.sep).join("/");
        scannedFiles.push(relPath);
        if (allowlistedRelPaths.has(relPath)) {
          continue;
        }
        const lines = fs.readFileSync(fullPath, "utf8").split(/\r?\n/);
        for (let idx = 0; idx < lines.length; idx += 1) {
          if (directCreateObjectUrlRe.test(lines[idx])) {
            violations.push(`src/${relPath}:${idx + 1}: ${lines[idx].trim()}`);
          }
        }
      }
    }

    walk(rootDir);
    return { scannedFiles: scannedFiles.sort(), violations };
  }

  // Auto-verificação negativa (anti-vacuidade): garante que um .tsx com chamada direta é bloqueado com arquivo:linha
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-blob-guard-"));
  try {
    fs.mkdirSync(path.join(tmpRoot, "components"), { recursive: true });
    fs.mkdirSync(path.join(tmpRoot, "lib"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRoot, "components", "UnsafeExport.tsx"),
      "export function x(b: Blob) {\n  return URL.createObjectURL(b);\n}\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmpRoot, "lib", "blob-download.ts"),
      "export function ok(b: Blob) {\n  return URL.createObjectURL(b);\n}\n",
      "utf8",
    );
    const probe = collectDirectCreateObjectUrlViolations(tmpRoot);
    assert.equal(
      probe.violations.length,
      1,
      "Guarda estrutural deve detectar exatamente 1 violação no componente sintético e ignorar lib/blob-download.ts",
    );
    assert.match(
      probe.violations[0],
      /^src\/components\/UnsafeExport\.tsx:2:/,
      "Violação detectada deve reportar caminho relativo e número da linha",
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  const { scannedFiles, violations } = collectDirectCreateObjectUrlViolations(srcRoot);
  const scannedTsx = scannedFiles.filter((file) => file.endsWith(".tsx"));
  assert.ok(
    scannedTsx.length > 0 && scannedTsx.includes("components/DevnetVerifyForm.tsx"),
    "Guarda estrutural deve escanear todos os arquivos .tsx em src/ (incluindo components/DevnetVerifyForm.tsx)",
  );
  assert.deepEqual(
    violations,
    [],
    `Chamadas diretas a URL.createObjectURL( detectadas fora de src/lib/blob-download.ts (use triggerJsonBlobDownload/triggerBlobDownload):\n${violations.join("\n")}`,
  );
});

test("consumer-failing (I-01): todos os status de capacidades pertencem a ARKHE_CAPABILITY_STATES e network_browser_node registra /network com limitações P2P-AC07", async () => {
  const {
    ARKHE_API_ENDPOINTS,
    ARKHE_CAPABILITIES_REGISTRY,
    ARKHE_CAPABILITY_STATES,
    ARKHE_CAPABILITY_SURFACES,
    buildCapabilityRegistry,
  } = await import("../lib/ecosystem.js");

  const canonicalStates = new Set(ARKHE_CAPABILITY_STATES);
  assert.deepEqual(
    ARKHE_CAPABILITY_STATES,
    ["AVAILABLE", "LOCAL_BUILD", "PROPOSED", "UNAVAILABLE", "DEGRADED", "UNKNOWN"],
    "ARKHE_CAPABILITY_STATES deve conter exatamente os 6 estados canônicos I-01",
  );
  assert.equal(
    canonicalStates.has("READ_ONLY"),
    false,
    "READ_ONLY não é um estado canônico de ARKHE_CAPABILITY_STATES",
  );

  // 1. Todos os status em ARKHE_CAPABILITIES_REGISTRY devem pertencer a ARKHE_CAPABILITY_STATES
  for (const entry of ARKHE_CAPABILITIES_REGISTRY) {
    assert.ok(
      canonicalStates.has(entry.status),
      `Drift I-01 em ARKHE_CAPABILITIES_REGISTRY[${entry.id}]: status '${entry.status}' fora de ARKHE_CAPABILITY_STATES`,
    );
  }

  for (const endpoint of ["/api/verify", "/api/rpc"]) {
    const cap = ARKHE_CAPABILITIES_REGISTRY.find((entry) => entry.endpoint === endpoint);
    assert.ok(cap, `ARKHE_CAPABILITIES_REGISTRY deve registrar ${endpoint}`);
    assert.equal(
      cap.status,
      "AVAILABLE",
      `${endpoint} deve declarar status canônico AVAILABLE em vez de READ_ONLY`,
    );
    assert.equal(
      cap.accessMode,
      "read_only",
      `${endpoint} deve declarar accessMode 'read_only'`,
    );
    assert.match(
      cap.summary,
      /somente leitura/i,
      `${endpoint} deve explicitar operação somente leitura na descrição`,
    );
  }

  // 2. Todos os dataBoundary declarados em ARKHE_API_ENDPOINTS devem pertencer a ARKHE_CAPABILITY_STATES
  for (const ep of ARKHE_API_ENDPOINTS) {
    if (ep.dataBoundary !== undefined) {
      assert.ok(
        canonicalStates.has(ep.dataBoundary),
        `Drift I-01 em ARKHE_API_ENDPOINTS[${ep.path}]: dataBoundary '${ep.dataBoundary}' fora de ARKHE_CAPABILITY_STATES`,
      );
    }
  }

  // 3. buildCapabilityRegistry() deve usar apenas estados canônicos e registrar network_browser_node (/network + P2P-AC07)
  assert.ok(
    ARKHE_CAPABILITY_SURFACES.includes("network_browser_node"),
    "ARKHE_CAPABILITY_SURFACES deve incluir network_browser_node",
  );

  for (const probeState of [null, false, true]) {
    const capabilities = buildCapabilityRegistry({ devnetRpcReachable: probeState });

    for (const surface of ARKHE_CAPABILITY_SURFACES) {
      const surfaceEntry = capabilities[surface];
      assert.ok(
        surfaceEntry,
        `Superfície '${surface}' ausente em buildCapabilityRegistry({ devnetRpcReachable: ${String(probeState)} })`,
      );
      assert.ok(
        canonicalStates.has(surfaceEntry.status),
        `Drift I-01 em capabilities.${surface}: status '${surfaceEntry.status}' fora de ARKHE_CAPABILITY_STATES`,
      );
    }

    for (const item of capabilities.registry) {
      assert.ok(
        canonicalStates.has(item.state),
        `Drift I-01 em capabilities.registry[${item.id}]: state '${item.state}' fora de ARKHE_CAPABILITY_STATES`,
      );
    }

    const netSurface = capabilities.network_browser_node;
    assert.equal(netSurface.status, "AVAILABLE");
    assert.equal(netSurface.route, "/network");
    assert.match(netSurface.justification, /Ed25519/);
    assert.match(netSurface.justification, /P2P-AC07/);
    assert.match(netSurface.justification, /Tor/i);
    assert.match(netSurface.justification, /WireGuard/i);
    assert.match(netSurface.justification, /TCP/i);
    for (const code of [
      "NO_LOCAL_TOR_DAEMON",
      "NO_LOCAL_WIREGUARD",
      "NO_DIRECT_TCP_LISTENING",
    ]) {
      assert.ok(
        Array.isArray(netSurface.limitations) && netSurface.limitations.includes(code),
        `network_browser_node.limitations deve declarar explicitamente ${code}`,
      );
      assert.ok(
        netSurface.justification.includes(code),
        `network_browser_node.justification deve citar ${code}`,
      );
    }

    const netRegistryEntry = capabilities.registry.find((item) => item.route === "/network");
    assert.ok(
      netRegistryEntry,
      "capabilities.registry deve registrar entrada para a rota /network",
    );
    assert.equal(netRegistryEntry.id, "network-browser-node");
    assert.equal(netRegistryEntry.state, "AVAILABLE");
    assert.match(netRegistryEntry.reason, /P2P-AC07/);
  }
});

test("consumer-failing (ARIA 1.2 / WCAG 2.2 AA): guarda estática bloqueia <div|span> com aria-label/aria-labelledby sem role explícito em src/**/*.{ts,tsx} e exige <h1> pt-BR em /network", () => {
  const srcRoot = path.join(PROJECT_ROOT, "src");

  function scanProhibitedAriaAttrsInSource(source, relPath) {
    const violations = [];
    const tagStartRe = /<(div|span)\b/g;
    let match;

    while ((match = tagStartRe.exec(source)) !== null) {
      const tagName = match[1];
      const startIdx = match.index;
      let i = startIdx + match[0].length;
      let braceDepth = 0;
      let quote = null;

      while (i < source.length) {
        const ch = source[i];
        if (quote) {
          if (ch === "\\" && i + 1 < source.length) {
            i += 2;
            continue;
          }
          if (ch === quote) {
            quote = null;
          }
        } else if (ch === '"' || ch === "'" || ch === "`") {
          quote = ch;
        } else if (ch === "{") {
          braceDepth += 1;
        } else if (ch === "}" && braceDepth > 0) {
          braceDepth -= 1;
        } else if (ch === ">" && braceDepth === 0) {
          break;
        }
        i += 1;
      }

      const openTag = source.slice(startIdx, i + 1);
      const hasProhibitedAriaLabel = /\baria-label(?:ledby)?\s*=/.test(openTag);
      const hasExplicitRole = /\brole\s*=/.test(openTag);

      if (hasProhibitedAriaLabel && !hasExplicitRole) {
        const lineNumber = source.slice(0, startIdx).split(/\r?\n/).length;
        const snippet = openTag.replace(/\s+/g, " ").trim();
        violations.push(`src/${relPath}:${lineNumber}: <${tagName}> sem role explícito -> ${snippet}`);
      }
    }

    return violations;
  }

  function collectAriaProhibitedAttrViolations(rootDir) {
    const scannedFiles = [];
    const violations = [];

    function walk(dir) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(fullPath);
          continue;
        }
        if (!entry.isFile() || !/\.(tsx|ts)$/.test(entry.name)) {
          continue;
        }
        const relPath = path.relative(rootDir, fullPath).split(path.sep).join("/");
        scannedFiles.push(relPath);
        const content = fs.readFileSync(fullPath, "utf8");
        violations.push(...scanProhibitedAriaAttrsInSource(content, relPath));
      }
    }

    walk(rootDir);
    return { scannedFiles: scannedFiles.sort(), violations };
  }

  // Auto-verificação negativa (anti-vacuidade): garante que containers genéricos inválidos falham com arquivo:linha
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-aria-guard-"));
  try {
    fs.mkdirSync(path.join(tmpRoot, "components"), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRoot, "components", "SyntheticAriaProbe.tsx"),
      [
        "export function Probe() {",
        '  return (',
        '    <section aria-labelledby="ok-heading">',
        '      <div className="ok" role="group" aria-label="Válido" />',
        '      <div className="bad-div" aria-label="Proibido sem role" />',
        '      <span className="bad-span" aria-labelledby="ok-heading">UNAVAILABLE</span>',
        "    </section>",
        "  );",
        "}",
      ].join("\n"),
      "utf8",
    );
    const probe = collectAriaProhibitedAttrViolations(tmpRoot);
    assert.equal(
      probe.violations.length,
      2,
      "Guarda estática anti-aria-prohibited-attr deve detectar exatamente as 2 violações sintéticas",
    );
    assert.match(probe.violations[0], /^src\/components\/SyntheticAriaProbe\.tsx:5:/);
    assert.match(probe.violations[1], /^src\/components\/SyntheticAriaProbe\.tsx:6:/);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  // 1. Varredura completa em src/**/*.{ts,tsx}
  const { scannedFiles, violations } = collectAriaProhibitedAttrViolations(srcRoot);
  assert.ok(
    scannedFiles.includes("app/network/page.tsx") &&
      scannedFiles.includes("components/ChainWorkbench.tsx") &&
      scannedFiles.includes("components/ArkheVerifyWorkbench.tsx") &&
      scannedFiles.includes("components/DigestCopyButton.tsx"),
    "Guarda estática deve varrer src/app/network/page.tsx e os workbenches/componentes TSX",
  );
  assert.deepEqual(
    violations,
    [],
    `Violações ARIA 1.2 (aria-prohibited-attr) detectadas em <div>/<span> sem role explícito:\n${violations.join("\n")}`,
  );

  // 2. Validação do <h1> em pt-BR em src/app/network/page.tsx (alinhado a src/route-seo.ts e lang="pt-BR")
  const networkPageSource = fs.readFileSync(path.join(srcRoot, "app", "network", "page.tsx"), "utf8");
  assert.match(
    networkPageSource,
    /<h1\s+id="network-page-heading">\s*Rede e Conectividade\s*<\/h1>/,
    "src/app/network/page.tsx deve renderizar <h1> em pt-BR ('Rede e Conectividade')",
  );
  assert.doesNotMatch(
    networkPageSource,
    /Network\s*&(?:amp;)?\s*Connectivity/i,
    "src/app/network/page.tsx não deve manter o título <h1> em inglês ('Network & Connectivity')",
  );
});

test("consumer-failing: validateUsfSignedArtifact e buildUsfView rejeitam manifestos USF com digest placeholder (jcs_sha256, evidence_digest, probe_digest) e nunca promovem para CONFIRMADO", async () => {
  const {
    buildUsfView,
    isPlaceholderSha256Hex,
    validateUsfSignedArtifact,
    USF_AC_MATRIX_TELEMETRY_V1,
  } = await import("../lib/ecosystem.js");

  // Helper centralizado detecta digests triviais com ou sem prefixo sha256:
  assert.equal(isPlaceholderSha256Hex("0".repeat(64)), true);
  assert.equal(isPlaceholderSha256Hex("a".repeat(64)), true);
  assert.equal(isPlaceholderSha256Hex(`sha256:${"0".repeat(64)}`), true);
  assert.equal(isPlaceholderSha256Hex(`SHA256:${"F".repeat(64)}`), true);
  assert.equal(isPlaceholderSha256Hex(VALID_TEST_ANCHOR_ROOT_HASH), false);
  assert.equal(isPlaceholderSha256Hex(`sha256:${VALID_TEST_BUNDLE_DIGEST_HEX}`), false);

  const validArtifact = createSignedUsfArtifactFixture({
    measuredAtUtc: USF_AC_MATRIX_TELEMETRY_V1.measured_at_utc,
    maxAgeSeconds: USF_AC_MATRIX_TELEMETRY_V1.max_age_seconds,
  });
  const freshNowMs = Date.parse(validArtifact.measured_at_utc) + 1000;

  // Controle positivo: manifesto real dentro do TTL é promovido normalmente.
  const controlValidation = validateUsfSignedArtifact(validArtifact);
  assert.equal(controlValidation.ok, true);
  const controlView = buildUsfView({ nowMs: freshNowMs, artifact: validArtifact });
  assert.equal(controlView.ok, true);
  assert.equal(controlView.data.dataBoundary, "LIVE_VERIFIED");
  assert.equal(controlView.data.epistemicTauLabelPtBr, "CONFIRMADO");

  const resignArtifact = (mutated) => {
    const { jcs_sha256: _ignored, ...base } = mutated;
    return {
      ...base,
      jcs_sha256: `sha256:${crypto
        .createHash("sha256")
        .update(independentRfc8785Jcs(base), "utf8")
        .digest("hex")}`,
    };
  };

  for (const repeatedHex of ["0".repeat(64), "a".repeat(64), "f".repeat(64)]) {
    const placeholderDigest = `sha256:${repeatedHex}`;

    // 1. evidence_digest placeholder em ac_gates[] (mesmo com jcs_sha256 recalculado)
    const badGateArtifact = resignArtifact({
      ...validArtifact,
      ac_gates: validArtifact.ac_gates.map((entry, idx) =>
        idx === 0 ? { ...entry, evidence_digest: placeholderDigest } : entry,
      ),
    });
    const gateValidation = validateUsfSignedArtifact(badGateArtifact);
    assert.equal(gateValidation.ok, false);
    assert.match(gateValidation.reason, /placeholder/i);

    const gateView = buildUsfView({ nowMs: freshNowMs, artifact: badGateArtifact });
    assert.equal(gateView.ok, true);
    assert.equal(gateView.data.telemetry.status, "FAIL_CLOSED_INVALID");
    assert.equal(gateView.data.dataBoundary, "DEGRADED");
    assert.equal(gateView.data.dataMode, "contract_snapshot");
    assert.notEqual(gateView.data.epistemicTauLabelPtBr, "CONFIRMADO");
    assert.equal(gateView.data.summary.passed_ac_gates, 0);
    assert.equal(gateView.data.summary.verified_labs, 0);
    assert.ok(
      gateView.data.telemetry.ac_gates.every(
        (g) => g.evidence_digest === null && g.evidence_status === "UNAVAILABLE" && g.verdict === "UNKNOWN",
      ),
    );

    // 2. probe_digest placeholder em labs[] (mesmo com jcs_sha256 recalculado)
    const badLabArtifact = resignArtifact({
      ...validArtifact,
      labs: validArtifact.labs.map((entry, idx) =>
        idx === 0 ? { ...entry, probe_digest: placeholderDigest } : entry,
      ),
    });
    const labValidation = validateUsfSignedArtifact(badLabArtifact);
    assert.equal(labValidation.ok, false);
    assert.match(labValidation.reason, /placeholder/i);

    const labView = buildUsfView({ nowMs: freshNowMs, artifact: badLabArtifact });
    assert.equal(labView.ok, true);
    assert.equal(labView.data.telemetry.status, "FAIL_CLOSED_INVALID");
    assert.equal(labView.data.dataBoundary, "DEGRADED");
    assert.equal(labView.data.dataMode, "contract_snapshot");
    assert.notEqual(labView.data.epistemicTauLabelPtBr, "CONFIRMADO");
    assert.equal(labView.data.summary.passed_ac_gates, 0);
    assert.equal(labView.data.summary.verified_labs, 0);
    assert.ok(
      labView.data.telemetry.labs.every(
        (l) =>
          l.probe_digest === null &&
          l.evidence_status === "UNAVAILABLE" &&
          l.epistemic_claim === "STALE_UNVERIFIED" &&
          l.verdict === "UNKNOWN",
      ),
    );

    // 3. jcs_sha256 placeholder explícito
    const badJcsArtifact = {
      ...validArtifact,
      jcs_sha256: placeholderDigest,
    };
    const jcsValidation = validateUsfSignedArtifact(badJcsArtifact);
    assert.equal(jcsValidation.ok, false);
    assert.match(jcsValidation.reason, /placeholder/i);

    const jcsView = buildUsfView({ nowMs: freshNowMs, artifact: badJcsArtifact });
    assert.equal(jcsView.ok, true);
    assert.equal(jcsView.data.telemetry.status, "FAIL_CLOSED_INVALID");
    assert.equal(jcsView.data.dataBoundary, "DEGRADED");
    assert.equal(jcsView.data.dataMode, "contract_snapshot");
    assert.notEqual(jcsView.data.epistemicTauLabelPtBr, "CONFIRMADO");
    assert.equal(jcsView.data.summary.passed_ac_gates, 0);
    assert.equal(jcsView.data.summary.verified_labs, 0);
  }
});

test("consumer-failing: POST /api/chain-inspect rejeita anchor.rootHash, bundle.digest (com sha256:) e packet.payloadHash placeholder com HTTP 422 e PLACEHOLDER_DIGEST", async () => {
  const { default: handler } = await import("../api/chain-inspect.js");

  const cases = [
    {
      kind: "anchor",
      field: "rootHash",
      payload: {
        ...VALID_CHAIN_INSPECT_FIXTURES.anchor,
        rootHash: "0".repeat(64),
      },
    },
    {
      kind: "anchor",
      field: "rootHash",
      payload: {
        ...VALID_CHAIN_INSPECT_FIXTURES.anchor,
        rootHash: "a".repeat(64),
      },
    },
    {
      kind: "bundle",
      field: "digest",
      payload: {
        ...VALID_CHAIN_INSPECT_FIXTURES.bundle,
        digest: `sha256:${"0".repeat(64)}`,
      },
    },
    {
      kind: "bundle",
      field: "digest",
      payload: {
        ...VALID_CHAIN_INSPECT_FIXTURES.bundle,
        digest: `sha256:${"b".repeat(64)}`,
      },
    },
    {
      kind: "packet",
      field: "payloadHash",
      payload: {
        ...VALID_CHAIN_INSPECT_FIXTURES.packet,
        payloadHash: "0".repeat(64),
      },
    },
    {
      kind: "packet",
      field: "payloadHash",
      payload: {
        ...VALID_CHAIN_INSPECT_FIXTURES.packet,
        payloadHash: "c".repeat(64),
      },
    },
  ];

  for (const testCase of cases) {
    const res = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/chain-inspect",
        body: { kind: testCase.kind, payload: testCase.payload },
      }),
      res,
    );
    const out = res._dump();
    assert.equal(
      out.statusCode,
      422,
      `kind=${testCase.kind} campo=${testCase.field} placeholder deve retornar HTTP 422`,
    );
    assert.equal(out.json.valid, false);
    assert.equal(out.json.verdict, "INVALID");
    assert.ok(
      out.json.errors.some((e) => e.field === testCase.field && e.code === "PLACEHOLDER_DIGEST"),
      `kind=${testCase.kind} campo=${testCase.field} deve reportar erro PLACEHOLDER_DIGEST`,
    );
  }
});

test("consumer-failing: arkhe-computer-ci.yml inclui paths de arkhe-verify-wasm e arkhe-ui/src-tauri em push/pull_request sem abrir path_guard para deploy", () => {
  const workflowPath = path.join(REPO_ROOT, ".github", "workflows", "arkhe-computer-ci.yml");
  const workflow = fs.readFileSync(workflowPath, "utf8");

  const pushBlockMatch = workflow.match(/^  push:\n([\s\S]*?)^  pull_request:/m);
  assert.ok(pushBlockMatch, "Workflow deve declarar bloco on.push antes de on.pull_request");
  const pushBlock = pushBlockMatch[1];

  const prBlockMatch = workflow.match(/^  pull_request:\n([\s\S]*?)^concurrency:/m);
  assert.ok(prBlockMatch, "Workflow deve declarar bloco on.pull_request antes de concurrency");
  const prBlock = prBlockMatch[1];

  const requiredRustPaths = [
    "safe-core-monorepo/crates/arkhe-verify-wasm/**",
    "arkhe-ui/src-tauri/**",
  ];

  for (const rustPath of requiredRustPaths) {
    const escaped = rustPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pathPattern = new RegExp(`^\\s+-\\s+['"]?${escaped}['"]?\\s*$`, "m");
    assert.match(
      pushBlock,
      pathPattern,
      `on.push.paths em arkhe-computer-ci.yml deve incluir '${rustPath}' para pegar drift de RUST-TEST-INVENTORY.json`,
    );
    assert.match(
      prBlock,
      pathPattern,
      `on.pull_request.paths em arkhe-computer-ci.yml deve incluir '${rustPath}' para pegar drift de RUST-TEST-INVENTORY.json antes do merge`,
    );
  }

  const pathGuardMatch = workflow.match(/id:\s*path_guard\n([\s\S]*?)id:\s*manifest/);
  assert.ok(pathGuardMatch, "Workflow deve declarar step path_guard antes de manifest");
  const pathGuardBlock = pathGuardMatch[1];

  assert.match(
    pathGuardBlock,
    /grep -q '\^projects\/arkhe-computer\/'/,
    "steps.path_guard deve restringir arkhe_computer_changed exclusivamente a ^projects/arkhe-computer/",
  );
  assert.ok(
    !pathGuardBlock.includes("arkhe-verify-wasm") && !pathGuardBlock.includes("arkhe-ui/src-tauri"),
    "steps.path_guard não deve marcar arkhe_computer_changed=true para alterações exclusivas de crates Rust",
  );
});

test("consumer-failing: CreatorPanel implementa fluxo Solana Devnet Memo v2, /api/rpc getLatestBlockhash, /api/verify, recibo OperationID+Status+Evidence e exportação via triggerJsonBlobDownload", () => {
  const creatorPath = path.join(PROJECT_ROOT, "src", "components", "CreatorPanel.tsx");
  const creatorSource = fs.readFileSync(creatorPath, "utf8");

  assert.match(
    creatorSource,
    /MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr/,
    "CreatorPanel.tsx deve referenciar o programa oficial Memo v2 da Solana",
  );
  assert.match(
    creatorSource,
    /getLatestBlockhash/,
    "CreatorPanel.tsx deve consultar getLatestBlockhash via POST /api/rpc somente leitura",
  );
  assert.match(
    creatorSource,
    /signAndSendTransaction/,
    "CreatorPanel.tsx deve enviar transação exclusivamente pela carteira externa (window.solana.signAndSendTransaction)",
  );
  assert.match(
    creatorSource,
    /fetch\s*\(\s*["']\/api\/verify["']/,
    "CreatorPanel.tsx deve confirmar a assinatura via POST /api/verify antes de afirmar sucesso",
  );
  assert.match(
    creatorSource,
    /arkhe\.creator\.receipts\.v1/,
    "CreatorPanel.tsx deve persistir recibos não-secretos em localStorage sob arkhe.creator.receipts.v1",
  );
  assert.match(
    creatorSource,
    /from\s+["']\.\.\/lib\/blob-download(?:\.ts)?["']/,
    "CreatorPanel.tsx deve importar triggerJsonBlobDownload de src/lib/blob-download.ts",
  );
  assert.match(
    creatorSource,
    /\btriggerJsonBlobDownload\s*\(/,
    "CreatorPanel.tsx deve delegar exportação JSON de recibos para triggerJsonBlobDownload",
  );
  assert.doesNotMatch(
    creatorSource,
    /\bURL\.createObjectURL\s*\(/,
    "CreatorPanel.tsx nunca deve chamar URL.createObjectURL diretamente",
  );
  assert.match(
    creatorSource,
    /CONFIRMED_DEVNET/,
    "CreatorPanel.tsx deve emitir status estruturado CONFIRMED_DEVNET somente após confirmação",
  );
  assert.match(
    creatorSource,
    /UNCONFIRMED_HOLD/,
    "CreatorPanel.tsx deve degradar fail-closed para UNCONFIRMED_HOLD quando /api/verify não confirmar",
  );
  assert.match(
    creatorSource,
    /não conferem propriedade legal/,
    "CreatorPanel.tsx deve preservar aviso explícito de que Devnet não confere propriedade legal",
  );
});

test("consumer-failing: CreatorPanel rejeita digests SHA-256 placeholder triviais e projeta/renderiza epistemicTauLabelPtBr canônico (CONFIRMADO/HIPÓTESE)", () => {
  const contractsPath = path.join(PROJECT_ROOT, "lib", "contracts.d.ts");
  const contractsSource = fs.readFileSync(contractsPath, "utf8");
  const creatorReceiptBlockMatch = contractsSource.match(
    /export interface ArkheCreatorReceipt\s*\{([\s\S]*?)\}/,
  );
  assert.ok(
    creatorReceiptBlockMatch,
    "lib/contracts.d.ts deve declarar a interface ArkheCreatorReceipt",
  );
  assert.match(
    creatorReceiptBlockMatch[1],
    /\bepistemicTauLabelPtBr\s*:\s*EpistemicTauLabelPtBr\s*;/,
    "ArkheCreatorReceipt deve declarar epistemicTauLabelPtBr: EpistemicTauLabelPtBr",
  );

  const creatorPath = path.join(PROJECT_ROOT, "src", "components", "CreatorPanel.tsx");
  const creatorSource = fs.readFileSync(creatorPath, "utf8");

  const prepareReviewMatch = creatorSource.match(
    /function handlePrepareReview\([\s\S]*?\n  \}/,
  );
  assert.ok(
    prepareReviewMatch,
    "CreatorPanel.tsx deve definir handlePrepareReview()",
  );
  assert.match(
    prepareReviewMatch[0],
    /isPlaceholderSha256Hex\(\s*trimmedDigest\s*\)/,
    "handlePrepareReview() deve rejeitar digests SHA-256 placeholder triviais (ex.: 0000..., aaaa..., ffff...) via isPlaceholderSha256Hex()",
  );
  assert.match(
    prepareReviewMatch[0],
    /placeholder trivial/i,
    "handlePrepareReview() deve exibir mensagem explícita em pt-BR ao rejeitar digest placeholder trivial",
  );

  assert.match(
    creatorSource,
    /export function projectCreatorEpistemicTauPtBr\s*\(/,
    "CreatorPanel.tsx deve exportar a função pura projectCreatorEpistemicTauPtBr(status)",
  );
  const projectFnMatch = creatorSource.match(
    /export function projectCreatorEpistemicTauPtBr\s*\([\s\S]*?\n\}/,
  );
  assert.ok(
    projectFnMatch,
    "projectCreatorEpistemicTauPtBr deve ter corpo explícito no escopo de módulo",
  );
  assert.match(
    projectFnMatch[0],
    /CONFIRMED_DEVNET/,
    "projectCreatorEpistemicTauPtBr deve verificar explicitamente CONFIRMED_DEVNET",
  );
  assert.match(
    projectFnMatch[0],
    /mapEpistemicStatusToCanonicalTauPtBr\(/,
    "projectCreatorEpistemicTauPtBr deve delegar à função canônica mapEpistemicStatusToCanonicalTauPtBr()",
  );
  assert.match(
    projectFnMatch[0],
    /"VERIFIED"\s*:\s*"HOLD"/,
    'projectCreatorEpistemicTauPtBr deve projetar "VERIFIED" (-> CONFIRMADO) apenas para CONFIRMED_DEVNET e "HOLD" (-> HIPÓTESE) nos demais estados',
  );

  const receiptEpistemicAssignments = creatorSource.match(
    /epistemicTauLabelPtBr\s*:\s*projectCreatorEpistemicTauPtBr\(/g,
  );
  assert.ok(
    receiptEpistemicAssignments && receiptEpistemicAssignments.length >= 3,
    "CreatorPanel.tsx deve projetar epistemicTauLabelPtBr via projectCreatorEpistemicTauPtBr() na emissão de recibos (Devnet e fallback) e na normalização de recibos legados do localStorage",
  );

  assert.match(
    creatorSource,
    /disciplina tau:\s*\{latestReceipt\.epistemicTauLabelPtBr\}/,
    "CreatorPanel.tsx deve renderizar disciplina tau: {latestReceipt.epistemicTauLabelPtBr} no recibo",
  );
});

test("consumer-failing: relatórios finais Fase 5/6 e contrato de refatoração existem em docs/ e sincronizam AC01..AC20, contagem dinâmica de testes Rust (RUST-TEST-INVENTORY.json), FEAT-CREATOR-08 AVAILABLE e fronteiras UNAVAILABLE", () => {
  const rustInventoryPath = path.join(PROJECT_ROOT, "docs", "RUST-TEST-INVENTORY.json");
  const refactorReportPath = path.join(PROJECT_ROOT, "docs", "ARKHE-WEBAPP-REFACTOR-REPORT.md");
  const verificationReportPath = path.join(
    PROJECT_ROOT,
    "docs",
    "ARKHE-WEBAPP-VERIFICATION-REPORT.md",
  );
  const refactorContractPath = path.join(
    PROJECT_ROOT,
    "docs",
    "ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md",
  );

  assert.ok(
    fs.existsSync(rustInventoryPath),
    "docs/RUST-TEST-INVENTORY.json deve existir",
  );
  assert.ok(
    fs.existsSync(refactorReportPath),
    "docs/ARKHE-WEBAPP-REFACTOR-REPORT.md deve existir",
  );
  assert.ok(
    fs.existsSync(verificationReportPath),
    "docs/ARKHE-WEBAPP-VERIFICATION-REPORT.md deve existir",
  );
  assert.ok(
    fs.existsSync(refactorContractPath),
    "docs/ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md deve existir",
  );

  const rustInventory = JSON.parse(fs.readFileSync(rustInventoryPath, "utf8"));
  const totalRustTests = rustInventory?.metrics?.totalRustTests;
  const arkheVerifyWasmCount = rustInventory?.metrics?.arkheVerifyWasmCount;
  const arkheUiTauriCount = rustInventory?.metrics?.arkheUiTauriCount;

  assert.ok(
    Number.isInteger(totalRustTests) && totalRustTests > 0,
    "docs/RUST-TEST-INVENTORY.json deve declarar metrics.totalRustTests > 0",
  );
  assert.ok(
    Number.isInteger(arkheVerifyWasmCount) && arkheVerifyWasmCount > 0,
    "docs/RUST-TEST-INVENTORY.json deve declarar metrics.arkheVerifyWasmCount > 0",
  );
  assert.ok(
    Number.isInteger(arkheUiTauriCount) && arkheUiTauriCount > 0,
    "docs/RUST-TEST-INVENTORY.json deve declarar metrics.arkheUiTauriCount > 0",
  );
  assert.equal(
    arkheVerifyWasmCount + arkheUiTauriCount,
    totalRustTests,
    "metrics.arkheVerifyWasmCount + metrics.arkheUiTauriCount deve igualar metrics.totalRustTests",
  );

  const expectedRatio = `${totalRustTests}/${totalRustTests}`;
  const refactorReport = fs.readFileSync(refactorReportPath, "utf8");
  const verificationReport = fs.readFileSync(verificationReportPath, "utf8");
  const refactorContract = fs.readFileSync(refactorContractPath, "utf8");

  for (let i = 1; i <= 20; i += 1) {
    const acId = `AC${String(i).padStart(2, "0")}`;
    assert.match(
      verificationReport,
      new RegExp(`\\b${acId}\\b`),
      `ARKHE-WEBAPP-VERIFICATION-REPORT.md deve referenciar ${acId}`,
    );
  }

  for (const [label, content] of [
    ["ARKHE-WEBAPP-REFACTOR-REPORT.md", refactorReport],
    ["ARKHE-WEBAPP-VERIFICATION-REPORT.md", verificationReport],
    ["ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md", refactorContract],
  ]) {
    assert.ok(
      content.includes(expectedRatio),
      `${label} deve registrar a contagem real de testes Rust (${expectedRatio}) derivada de docs/RUST-TEST-INVENTORY.json`,
    );
    assert.ok(
      content.includes(String(arkheVerifyWasmCount)) &&
        content.includes(String(arkheUiTauriCount)),
      `${label} deve registrar o detalhamento de testes Rust (${arkheVerifyWasmCount} em arkhe-verify-wasm + ${arkheUiTauriCount} em arkhe-ui/src-tauri)`,
    );
    const staleRustRatios = [...content.matchAll(/\b(\d{3,})\/\1\b/g)]
      .map((m) => m[0])
      .filter((ratio) => ratio !== expectedRatio);
    assert.deepEqual(
      staleRustRatios,
      [],
      `${label} não deve manter razões obsoletas de testes Rust (esperado ${expectedRatio}, encontrado: ${staleRustRatios.join(", ")})`,
    );
    assert.match(
      content,
      /UNAVAILABLE/,
      `${label} deve declarar explicitamente fronteiras UNAVAILABLE (C2PA/MMR/Mainnet)`,
    );
    assert.match(
      content,
      /C2PA/,
      `${label} deve mencionar fronteira explícita de C2PA`,
    );
    assert.match(
      content,
      /MMR/,
      `${label} deve mencionar fronteira explícita de MMR`,
    );
    assert.match(
      content,
      /Mainnet/i,
      `${label} deve mencionar bloqueio explícito de Mainnet`,
    );
  }

  const creatorFeatureLine = refactorContract
    .split(/\r?\n/)
    .find((line) => line.includes("`FEAT-CREATOR-08`"));
  assert.ok(
    creatorFeatureLine,
    "ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md deve conter a linha de inventário para FEAT-CREATOR-08",
  );
  assert.match(
    creatorFeatureLine,
    /`AVAILABLE`/,
    "FEAT-CREATOR-08 (/creator) em ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md deve declarar estado AVAILABLE (alinhado a lib/ecosystem.js)",
  );
  assert.match(
    creatorFeatureLine,
    /`UNAVAILABLE`/,
    "FEAT-CREATOR-08 (/creator) em ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md deve declarar degradação fail-closed para UNAVAILABLE quando Devnet RPC estiver offline",
  );
  assert.doesNotMatch(
    creatorFeatureLine,
    /\bPROPOSED\b/,
    "FEAT-CREATOR-08 (/creator) em ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md não deve contradizer o estado AVAILABLE listando PROPOSED",
  );

  const proposedBulletLine = refactorContract
    .split(/\r?\n/)
    .find((line) => /^\s*-\s+\*\*`PROPOSED`\*\*:/.test(line));
  assert.ok(
    proposedBulletLine,
    "ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md deve manter a definição da seção 4.1 para PROPOSED",
  );
  assert.doesNotMatch(
    proposedBulletLine,
    /\/creator|creator_solana_devnet/i,
    "Seção 4.1 (PROPOSED) de ARKHE-WEBAPP-REFACTOR-CONTRACT-v1.0.md não deve classificar /creator como PROPOSED",
  );

  const creatorReportLine = refactorReport
    .split(/\r?\n/)
    .find((line) => line.includes("| `/creator` |"));
  assert.ok(
    creatorReportLine,
    "ARKHE-WEBAPP-REFACTOR-REPORT.md deve conter a linha da matriz funcional para /creator",
  );
  assert.match(
    creatorReportLine,
    /`AVAILABLE`/,
    "ARKHE-WEBAPP-REFACTOR-REPORT.md deve declarar /creator como AVAILABLE",
  );
  assert.doesNotMatch(
    creatorReportLine,
    /\bPROPOSED\b/,
    "ARKHE-WEBAPP-REFACTOR-REPORT.md não deve contradizer o estado AVAILABLE de /creator com PROPOSED",
  );

  const creatorVerificationLine = verificationReport
    .split(/\r?\n/)
    .find((line) => line.includes("**AC11**"));
  assert.ok(
    creatorVerificationLine,
    "ARKHE-WEBAPP-VERIFICATION-REPORT.md deve conter a linha AC11 para /creator",
  );
  assert.match(
    creatorVerificationLine,
    /`AVAILABLE`/,
    "ARKHE-WEBAPP-VERIFICATION-REPORT.md (AC11) deve declarar /creator como AVAILABLE",
  );
  assert.doesNotMatch(
    creatorVerificationLine,
    /\bPROPOSED\b/,
    "ARKHE-WEBAPP-VERIFICATION-REPORT.md (AC11) não deve contradizer o estado AVAILABLE de /creator com PROPOSED",
  );

  for (const cmd of [
    "npm test",
    "slop:gate",
    "check:types",
    "build",
    "test:e2e:lint",
    "test:e2e",
    "check:lhci",
    "smoke:post-deploy",
  ]) {
    assert.ok(
      verificationReport.includes(cmd),
      `ARKHE-WEBAPP-VERIFICATION-REPORT.md deve vincular o comando executável '${cmd}'`,
    );
  }
});

test("consumer-failing: src/lib/epistemic-tau.ts é puro browser/Node (sem node:crypto) e mantém paridade com lib/ecosystem.js", async () => {
  const libPath = path.join(PROJECT_ROOT, "src", "lib", "epistemic-tau.ts");
  const libSource = fs.readFileSync(libPath, "utf8");

  assert.doesNotMatch(
    libSource,
    /from\s+["']node:/,
    "src/lib/epistemic-tau.ts não deve importar módulos Node (ex.: node:crypto)",
  );

  const [epistemicTau, ecosystem] = await Promise.all([
    import("../src/lib/epistemic-tau.ts"),
    import("../lib/ecosystem.js"),
  ]);

  const {
    CANONICAL_TAU_LABELS_PT_BR,
    isCanonicalTauLabelPtBr,
    isPlaceholderSha256Hex,
    isCanonicalNonPlaceholderSha256Hex,
    mapEpistemicStatusToCanonicalTauPtBr,
  } = epistemicTau;

  // 1. Paridade de isPlaceholderSha256Hex com lib/ecosystem.js
  const placeholderProbeInputs = [
    "0".repeat(64),
    "a".repeat(64),
    "F".repeat(64),
    `sha256:${"0".repeat(64)}`,
    `SHA256:${"f".repeat(64)}`,
    `  ${"9".repeat(64)}  `,
    VALID_TEST_ANCHOR_ROOT_HASH,
    `sha256:${VALID_TEST_BUNDLE_DIGEST_HEX}`,
    "nao-e-sha256",
    "0".repeat(63),
    "0".repeat(65),
    "",
    null,
    undefined,
    42,
  ];
  for (const input of placeholderProbeInputs) {
    assert.equal(
      isPlaceholderSha256Hex(input),
      ecosystem.isPlaceholderSha256Hex(input),
      `Paridade isPlaceholderSha256Hex falhou para entrada ${JSON.stringify(input)}`,
    );
  }

  // 2. isCanonicalNonPlaceholderSha256Hex valida 64 hex não-placeholder e opção allowPrefix
  assert.equal(isCanonicalNonPlaceholderSha256Hex(VALID_TEST_ANCHOR_ROOT_HASH), true);
  assert.equal(
    isCanonicalNonPlaceholderSha256Hex(VALID_TEST_ANCHOR_ROOT_HASH.toUpperCase()),
    true,
  );
  assert.equal(isCanonicalNonPlaceholderSha256Hex("0".repeat(64)), false);
  assert.equal(isCanonicalNonPlaceholderSha256Hex("a".repeat(64)), false);
  assert.equal(isCanonicalNonPlaceholderSha256Hex(`sha256:${VALID_TEST_BUNDLE_DIGEST_HEX}`), false);
  assert.equal(
    isCanonicalNonPlaceholderSha256Hex(`sha256:${VALID_TEST_BUNDLE_DIGEST_HEX}`, {
      allowPrefix: true,
    }),
    true,
  );
  assert.equal(
    isCanonicalNonPlaceholderSha256Hex(`sha256:${"0".repeat(64)}`, { allowPrefix: true }),
    false,
  );
  assert.equal(isCanonicalNonPlaceholderSha256Hex("nao-e-sha256"), false);
  assert.equal(isCanonicalNonPlaceholderSha256Hex(null), false);

  // 3. Paridade de mapEpistemicStatusToCanonicalTauPtBr com lib/ecosystem.js e rótulos canônicos pt-BR
  const parityStatuses = [
    "FRESH",
    "VERIFIED",
    "IMPLEMENTED",
    "DECLARED",
    "FAIL_CLOSED_MISSING",
    "UNAVAILABLE",
    "MISSING",
    "",
    "STALE_UNVERIFIED",
    "FAIL_CLOSED_EXPIRED",
    "FAIL_CLOSED_INVALID",
    "EXPIRED",
    "HYPOTHESIS",
    "HOLD",
    "STATUS_DESCONHECIDO_FAIL_CLOSED",
  ];
  for (const status of parityStatuses) {
    const mapped = mapEpistemicStatusToCanonicalTauPtBr(status);
    assert.equal(
      mapped,
      ecosystem.mapUsfStatusToCanonicalTauPtBr(status),
      `Paridade mapEpistemicStatusToCanonicalTauPtBr falhou para status '${status}'`,
    );
    assert.equal(isCanonicalTauLabelPtBr(mapped), true);
    assert.ok(CANONICAL_TAU_LABELS_PT_BR.has(mapped));
  }

  // Estados específicos do fluxo Creator degradam fail-closed para HIPÓTESE
  assert.equal(mapEpistemicStatusToCanonicalTauPtBr("UNCONFIRMED_HOLD"), "HIPÓTESE");
  assert.equal(mapEpistemicStatusToCanonicalTauPtBr("SIGNED_OFFCHAIN_UNVERIFIED"), "HIPÓTESE");
  assert.equal(mapEpistemicStatusToCanonicalTauPtBr("FAILED_CLOSED"), "HIPÓTESE");
  assert.equal(isCanonicalTauLabelPtBr("PROVADO"), false);
  assert.equal(isCanonicalTauLabelPtBr("VERIFIED"), false);
});

test("consumer-failing: CreatorPanel, GovernanceWorkbench e contracts.d.ts consomem src/lib/epistemic-tau.ts sem duplicação local", () => {
  const creatorSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "CreatorPanel.tsx"),
    "utf8",
  );
  const governanceSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "GovernanceWorkbench.tsx"),
    "utf8",
  );
  const contractsSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "lib", "contracts.d.ts"),
    "utf8",
  );

  // 1. CreatorPanel consome epistemic-tau.ts para anti-placeholder SHA-256 e disciplina tau pt-BR
  assert.match(
    creatorSource,
    /from\s+["']\.\.\/lib\/epistemic-tau(?:\.ts)?["']/,
    "CreatorPanel.tsx deve importar helpers de src/lib/epistemic-tau.ts",
  );
  assert.match(
    creatorSource,
    /\bisPlaceholderSha256Hex\s*\(/,
    "CreatorPanel.tsx deve rejeitar digests SHA-256 placeholder via isPlaceholderSha256Hex()",
  );
  assert.match(
    creatorSource,
    /\bisCanonicalNonPlaceholderSha256Hex\s*\(/,
    "CreatorPanel.tsx deve validar digests via isCanonicalNonPlaceholderSha256Hex()",
  );
  assert.match(
    creatorSource,
    /\bmapEpistemicStatusToCanonicalTauPtBr\s*\(/,
    "CreatorPanel.tsx deve projetar epistemicTauLabelPtBr via mapEpistemicStatusToCanonicalTauPtBr()",
  );
  assert.doesNotMatch(
    creatorSource,
    /\bconst\s+SHA256_HEX_RE\b/,
    "CreatorPanel.tsx não deve duplicar regex SHA256_HEX_RE localmente",
  );
  assert.match(
    creatorSource,
    /data-testid="creator-receipt-tau"/,
    "CreatorPanel.tsx deve expor disciplina tau canônica pt-BR no recibo renderizado",
  );

  // 2. GovernanceWorkbench consome epistemic-tau.ts sem duplicar CANONICAL_TAU_LABELS_PT_BR
  assert.match(
    governanceSource,
    /from\s+["']\.\.\/lib\/epistemic-tau(?:\.ts)?["']/,
    "GovernanceWorkbench.tsx deve importar helpers de src/lib/epistemic-tau.ts",
  );
  assert.match(
    governanceSource,
    /\bisCanonicalNonPlaceholderSha256Hex\s*\(\s*data\.jcsSha256\s*\)/,
    "GovernanceWorkbench.tsx deve validar jcsSha256 com isCanonicalNonPlaceholderSha256Hex()",
  );
  assert.match(
    governanceSource,
    /\bisCanonicalTauLabelPtBr\s*\(\s*data\.epistemicTauLabelPtBr\s*\)/,
    "GovernanceWorkbench.tsx deve validar epistemicTauLabelPtBr com isCanonicalTauLabelPtBr()",
  );
  assert.doesNotMatch(
    governanceSource,
    /\bconst\s+CANONICAL_TAU_LABELS_PT_BR\b/,
    "GovernanceWorkbench.tsx não deve duplicar CANONICAL_TAU_LABELS_PT_BR localmente",
  );

  // 3. contracts.d.ts declara epistemicTauLabelPtBr em ArkheCreatorReceipt e PLACEHOLDER_DIGEST no contrato de /api/lab
  assert.match(
    contractsSource,
    /export\s+interface\s+ArkheCreatorReceipt\s*\{[\s\S]*?epistemicTauLabelPtBr:\s*EpistemicTauLabelPtBr;/,
    "lib/contracts.d.ts deve declarar epistemicTauLabelPtBr: EpistemicTauLabelPtBr em ArkheCreatorReceipt",
  );
  assert.match(
    contractsSource,
    /export\s+type\s+LabAuditErrorCode\s*=[\s\S]*?["']PLACEHOLDER_DIGEST["']/,
    "lib/contracts.d.ts deve declarar PLACEHOLDER_DIGEST em LabAuditErrorCode",
  );
  assert.match(
    contractsSource,
    /export\s+interface\s+LabAuditError\s*\{[\s\S]*?code:\s*LabAuditErrorCode;/,
    "lib/contracts.d.ts deve tipar LabAuditError.code como LabAuditErrorCode",
  );

  // 4. ExperimentLabWorkbench consome isPlaceholderSha256Hex de src/lib/epistemic-tau.ts para bloqueio pré-envio
  const labWorkbenchSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "ExperimentLabWorkbench.tsx"),
    "utf8",
  );
  assert.match(
    labWorkbenchSource,
    /from\s+["']\.\.\/lib\/epistemic-tau(?:\.ts)?["']/,
    "ExperimentLabWorkbench.tsx deve importar isPlaceholderSha256Hex de src/lib/epistemic-tau.ts",
  );
  assert.match(
    labWorkbenchSource,
    /\bisPlaceholderSha256Hex\s*\(/,
    "ExperimentLabWorkbench.tsx deve chamar isPlaceholderSha256Hex() para bloquear submissão pré-envio de digest placeholder",
  );
  const placeholderGuardIdx = labWorkbenchSource.search(/\bisPlaceholderSha256Hex\s*\(/);
  const postLabFetchIdx = labWorkbenchSource.indexOf('fetch("/api/lab", {\n        method: "POST"');
  assert.ok(
    placeholderGuardIdx > -1 && postLabFetchIdx > -1 && placeholderGuardIdx < postLabFetchIdx,
    "ExperimentLabWorkbench.tsx deve executar isPlaceholderSha256Hex() antes de fetch('/api/lab', { method: 'POST' })",
  );
});



