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
  const liveAgeSeconds = (Date.now() - Date.parse(telemetry.measured_at_utc)) / 1000;
  const expectedLiveStatus =
    liveAgeSeconds > telemetry.max_age_seconds || liveAgeSeconds < 0
      ? "FAIL_CLOSED_EXPIRED"
      : "VERIFIED";
  assert.equal(telemetry.status, expectedLiveStatus);
  assert.equal(telemetry.normative_gates.freeze_gate, "FREEZE_GATE: NOT_AUTHORIZED");
  assert.ok(telemetry.normative_gates.authority_notice.includes("Sem autoridade de segurança"));
  assert.equal(telemetry.normative_gates.policy_authority_ref, "USF-FND-003");
  assert.match(telemetry.jcs_sha256, /^sha256:[0-9a-f]{64}$/);

  assert.equal(telemetry.ac_gates.length, 16);
  assert.equal(telemetry.ac_gates[0].ac_id, "AC-01");
  assert.equal(telemetry.ac_gates[15].ac_id, "AC-16");
  assert.equal(out.json.summary.total_ac_gates, 16);
  assert.equal(out.json.summary.passed_ac_gates, 16);

  assert.equal(telemetry.labs.length, 25);
  assert.equal(telemetry.labs[0].lab_id, "LAB-01");
  assert.equal(telemetry.labs[24].lab_id, "LAB-25");
  assert.equal(out.json.summary.total_labs, 25);
  assert.equal(out.json.summary.verified_labs, 25);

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

  // Filtro por status=PASS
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
  assert.equal(statusOut.json.filteredGates.length, 16);
  assert.ok(statusOut.json.filteredGates.every((g) => g.verdict === "PASS"));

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

test("GET /api/usf degrades expired telemetry to FAIL_CLOSED_EXPIRED and emits RFC 8785 JCS digest", async () => {
  const crypto = await import("node:crypto");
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
      normative_gates: telemetry.normative_gates,
      ac_gates: telemetry.ac_gates,
      labs: telemetry.labs,
    };
    const hex = crypto.createHash("sha256").update(refCanonicalize(view), "utf8").digest("hex");
    return `sha256:${hex}`;
  };

  // Fresh window: 5 minutes after 2026-12-28T00:00:00.000Z (<= max_age_seconds=900)
  const fresh = ecosystem.buildUsfView({ nowMs: Date.parse("2026-12-28T00:05:00.000Z") });
  assert.equal(fresh.ok, true);
  assert.equal(fresh.data.telemetry.status, "VERIFIED");
  assert.equal(fresh.data.epistemicTauLabelPtBr, "CONFIRMADO");
  assert.equal(fresh.data.canonicalTauPtBr, "CONFIRMADO");
  assert.equal(
    fresh.data.telemetry.jcs_sha256,
    refJcsSha256(fresh.data.telemetry),
    "Fresh telemetry jcs_sha256 must match RFC 8785 JCS digest",
  );
  assert.equal(
    fresh.data.telemetry.jcs_sha256,
    "sha256:8e417ead794811a3aba18ac61eac49fdee436da8542c618cff4badf35b2a0ddd",
    "Fresh telemetry jcs_sha256 must match arkhe-ui RFC 8785 JCS canonical digest",
  );

  // Expired window: 21 hours after 2026-12-28T00:00:00.000Z (> max_age_seconds=900)
  const expired = ecosystem.buildUsfView({ nowMs: Date.parse("2026-12-28T21:00:00.000Z") });
  assert.equal(expired.ok, true);
  assert.equal(expired.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(expired.data.epistemicTauLabelPtBr, "HIPÓTESE");
  assert.equal(expired.data.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(
    expired.data.telemetry.jcs_sha256,
    refJcsSha256(expired.data.telemetry),
    "Expired telemetry jcs_sha256 must be recomputed via RFC 8785 JCS over degraded status",
  );
  assert.notEqual(
    expired.data.telemetry.jcs_sha256,
    fresh.data.telemetry.jcs_sha256,
    "Degraded FAIL_CLOSED_EXPIRED digest must differ from VERIFIED digest",
  );

  // Negative age (clock skew / future measured_at_utc) -> fail-closed FAIL_CLOSED_EXPIRED
  const futureClock = ecosystem.buildUsfView({ nowMs: Date.parse("2026-12-27T23:59:00.000Z") });
  assert.equal(futureClock.ok, true);
  assert.equal(futureClock.data.telemetry.status, "FAIL_CLOSED_EXPIRED");
  assert.equal(futureClock.data.canonicalTauPtBr, "HIPÓTESE");
  assert.equal(futureClock.data.telemetry.jcs_sha256, refJcsSha256(futureClock.data.telemetry));

  // Pure mapping check
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("VERIFIED"), "CONFIRMADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FAIL_CLOSED_EXPIRED"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FAIL_CLOSED_INVALID"), "HIPÓTESE");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("FAIL_CLOSED_MISSING"), "NÃO ENCONTRADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("IMPLEMENTED"), "DERIVADO");
  assert.equal(ecosystem.mapUsfStatusToCanonicalTauPtBr("DECLARED"), "REPORTADO");
});

test("USF_P7_SNAPSHOT and UsfPanel project canonical pt-BR tau labels without synthetic VERIFIED placeholders", async () => {
  const snapshotSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "data", "snapshot.ts"),
    "utf8",
  );
  const usfPanelSource = fs.readFileSync(
    path.join(PROJECT_ROOT, "src", "components", "UsfPanel.tsx"),
    "utf8",
  );

  // snapshot.ts must not contain hardcoded VERIFIED telemetry status or synthetic .repeat(32) digests
  const usfSnapshotSection = snapshotSource.slice(snapshotSource.indexOf("const USF_SNAPSHOT_GATES"));
  assert.ok(
    !/status:\s*"VERIFIED"/.test(usfSnapshotSection),
    "USF_P7_SNAPSHOT must not hardcode telemetry status: 'VERIFIED'",
  );
  assert.ok(
    !/epistemic_claim:\s*"VERIFIED"/.test(usfSnapshotSection),
    "USF_P7_SNAPSHOT must not hardcode synthetic lab epistemic_claim: 'VERIFIED'",
  );
  assert.ok(
    !usfSnapshotSection.includes(".repeat(32)"),
    "USF_P7_SNAPSHOT must not use synthetic placeholder digests (.repeat(32))",
  );
  assert.match(
    usfSnapshotSection,
    /status:\s*"FAIL_CLOSED_(EXPIRED|MISSING)"/,
    "USF_P7_SNAPSHOT must declare explicit fail-closed fallback status",
  );
  assert.match(
    usfSnapshotSection,
    /epistemicTauLabelPtBr:\s*"(HIPÓTESE|NÃO ENCONTRADO)"/,
    "USF_P7_SNAPSHOT must declare canonical pt-BR tau label for fallback state",
  );

  // Verify USF_P7_SNAPSHOT jcs_sha256 is a real 64-hex RFC 8785 digest (not a7a7...)
  const jcsMatch = usfSnapshotSection.match(/jcs_sha256:\s*"(sha256:[0-9a-f]{64})"/);
  assert.ok(jcsMatch, "USF_P7_SNAPSHOT must declare a literal 64-hex sha256 jcs_sha256 digest");
  assert.notEqual(
    jcsMatch[1],
    `sha256:${"a7".repeat(32)}`,
    "USF_P7_SNAPSHOT jcs_sha256 must not be synthetic a7a7... placeholder",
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
  assert.ok(
    !/O-06:\s*\{payload\.agiChecklist\.o06Status\}/.test(usfPanelSource),
    "UsfPanel.tsx must not render raw payload.agiChecklist.o06Status as visible tau label",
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
  assert.match(
    usfPanelSource,
    /CONFIRMADO/,
    "UsfPanel.tsx must map VERIFIED to canonical pt-BR CONFIRMADO",
  );
  assert.match(
    usfPanelSource,
    /HIPÓTESE/,
    "UsfPanel.tsx must map degraded fail-closed status to canonical pt-BR HIPÓTESE",
  );
  assert.match(
    usfPanelSource,
    /NÃO ENCONTRADO/,
    "UsfPanel.tsx must map missing status to canonical pt-BR NÃO ENCONTRADO",
  );
});

test("apiExplorerFallbackNeverReturnsValidTrueOffline", () => {
  const explorerPath = path.join(PROJECT_ROOT, "src", "components", "ApiExplorer.tsx");
  const contractsPath = path.join(PROJECT_ROOT, "lib", "contracts.d.ts");
  const source = fs.readFileSync(explorerPath, "utf8");
  const contractsSource = fs.readFileSync(contractsPath, "utf8");

  // Contract types must define fail-closed HOLD fallback
  assert.match(
    contractsSource,
    /interface\s+ArkheChainInspectFallbackResponse[\s\S]*?valid:\s*false;[\s\S]*?epistemicStatus:\s*"HOLD";/,
    "lib/contracts.d.ts must define ArkheChainInspectFallbackResponse with valid: false and epistemicStatus: HOLD",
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
    /case\s+"\/api\/chain-inspect":[\s\S]*?valid:\s*false[\s\S]*?epistemicStatus:\s*"HOLD"/,
    "buildLocalFallback('/api/chain-inspect') must fail closed with valid: false and epistemicStatus: 'HOLD'",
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

  // AbortController, role="alert", and disabled={loading} on all interactive controls
  assert.match(source, /new\s+AbortController\(\)/, "ApiExplorer must instantiate AbortController");
  assert.match(source, /signal:\s*controller\.signal/, "ApiExplorer must pass AbortController signal to fetch");
  assert.match(source, /role="alert"/, "ApiExplorer must render validation/network errors in role='alert'");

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
