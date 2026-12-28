import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");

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
  for (const directive of [
    "default-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "upgrade-insecure-requests",
  ]) {
    assert.ok(csp.includes(directive), `CSP must include "${directive}"`);
  }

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

test("index.html and public PWA assets provide complete SEO/PWA metadata in pt-BR", () => {
  const html = fs.readFileSync(path.join(PROJECT_ROOT, "index.html"), "utf8");
  assert.match(html, /<html\s+lang="pt-BR"/);
  assert.match(html, /<meta\s+name="viewport"/);
  assert.match(html, /<meta\s+name="description"/);
  assert.match(html, /<link\s+rel="canonical"\s+href="https:\/\/arkhe\.computer\/"/);
  assert.match(html, /property="og:title"/);
  assert.match(html, /property="og:description"/);
  assert.match(html, /property="og:type"/);
  assert.match(html, /property="og:url"/);
  assert.match(html, /property="og:site_name"/);
  assert.match(html, /name="twitter:card"/);
  assert.match(html, /name="twitter:title"/);
  assert.match(html, /name="twitter:description"/);
  assert.match(html, /<link\s+rel="manifest"\s+href="\/manifest\.webmanifest"/);
  assert.match(html, /<link\s+rel="icon"\s+type="image\/svg\+xml"\s+href="\/favicon\.svg"/);
  assert.match(html, /<meta\s+name="theme-color"/);

  const manifestPath = path.join(PROJECT_ROOT, "public", "manifest.webmanifest");
  const faviconPath = path.join(PROJECT_ROOT, "public", "favicon.svg");
  assert.ok(fs.existsSync(manifestPath), "public/manifest.webmanifest must exist");
  assert.ok(fs.existsSync(faviconPath), "public/favicon.svg must exist");

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.lang, "pt-BR");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.display, "standalone");
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length > 0);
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

test("GET /api/status returns platform capabilities, 5 repositories, and graceful offline fallback", async () => {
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
});

test("POST /api/chain-inspect validates all 6 artifact kinds and fails closed on invalid input/method/size", async () => {
  const { default: handler } = await import("../api/chain-inspect.js");

  for (const kind of ["genesis", "anchor", "bundle", "status", "packet", "lease"]) {
    const res = createMockRes();
    await handler(
      createMockReq({
        method: "POST",
        url: "/api/chain-inspect",
        body: { kind, payload: { id: `sample-${kind}`, epoch: 1 } },
      }),
      res,
    );
    const out = res._dump();
    assert.equal(out.statusCode, 200, `kind=${kind} must succeed`);
    assertSecurityHeaders(out.headers);
    assert.equal(out.json.kind, kind);
    assert.equal(out.json.valid, true);
    assert.match(out.json.summary.digestSha256, /^[0-9a-f]{64}$/);
  }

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

  // verify: offline fallback succeeds with fail-closed verified: false
  const verifyOfflineRes = createMockRes();
  await verifyHandler(
    createMockReq({
      method: "GET",
      url: "/api/verify?signature=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp&network=devnet&skipLive=true",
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
});
