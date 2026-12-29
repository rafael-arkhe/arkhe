import { getQueryParams, prepareResponse, sendJson } from "../lib/backend.js";
import {
  ARKHE_ARCHITECTURE_LAYERS,
  ARKHE_CAPABILITIES_REGISTRY,
  ARKHE_CHAIN_SPEC,
  ARKHE_REPOSITORIES,
  buildCapabilityRegistry,
} from "../lib/ecosystem.js";

const SOLANA_DEVNET_RPC = "https://api.devnet.solana.com";

async function probeDevnetRpc(skipLive) {
  if (skipLive) {
    return {
      network: "devnet",
      reachable: false,
      mode: "offline_fallback",
      latencyMs: null,
    };
  }
  const startedAt = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    const response = await fetch(SOLANA_DEVNET_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getHealth" }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (response.ok) {
      return {
        network: "devnet",
        reachable: true,
        mode: "live",
        latencyMs: Math.max(0, Date.now() - startedAt),
      };
    }
  } catch {
    // Graceful fallback when RPC Devnet is unavailable
  }
  return {
    network: "devnet",
    reachable: false,
    mode: "offline_fallback",
    latencyMs: null,
  };
}

export default async function handler(req, res) {
  const prep = prepareResponse(req, res, { allowedMethods: ["GET"] });
  if (!prep.ok) return;

  const query = getQueryParams(req);
  const skipLive =
    String(query.skipLive || "").toLowerCase() === "true" ||
    process.env.ARKHE_SKIP_LIVE === "1";

  const devnetRpc = await probeDevnetRpc(skipLive);
  const capabilities = buildCapabilityRegistry({
    devnetRpcReachable: devnetRpc.reachable,
    devnetReachable: devnetRpc.reachable,
  });

  sendJson(res, 200, {
    schema: "arkhe.status.v2",
    status: devnetRpc.reachable ? "ok" : "degraded",
    checkedAt: new Date().toISOString(),
    capabilities,
    platform: {
      service: "arkhe.computer",
      version: "2.0.0",
      capabilities: ARKHE_CAPABILITIES_REGISTRY.map((entry) => entry.id),
      capabilitiesRegistry: ARKHE_CAPABILITIES_REGISTRY,
    },
    architecture: {
      layersCount: ARKHE_ARCHITECTURE_LAYERS.length,
      repositoriesCount: ARKHE_REPOSITORIES.length,
    },
    arkheChain: {
      agiChecklist: ARKHE_CHAIN_SPEC.agiChecklist,
      rattleM1A: ARKHE_CHAIN_SPEC.rattleM1A,
      devnetRpc,
    },
  });
}
