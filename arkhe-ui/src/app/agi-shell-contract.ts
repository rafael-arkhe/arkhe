/**
 * Contratos TypeScript puros e canônicos do Standalone App AGI (Camadas 1 & 6):
 * - Estado epistêmico persistente da Top Bar (`tau`, `Freeze Gate`, `OperationalProfile`,
 *   saúde local-first, selo `Simulação ≠ Autoridade ≠ AGI Demonstrada` e modo de nó
 *   Browser vs. Native Daemon);
 * - Os 5 Perfis Operacionais canônicos (`LOCAL_ONLINE`, `LOCAL_OFFLINE`,
 *   `DISTRIBUTED_CONNECTED`, `DEGRADED`, `RECOVERY`) com paridade JCS entre
 *   `arkhe-ui`, `arkhe-intra`, `arkhe-cli-tui` e `quadratic-agi`;
 * - Command Palette Global (`Cmd/Ctrl + K`) cobrindo sessões, `ActionGate`, `WormGraph`,
 *   `ModelRegistry`, comandos de contenção e navegação unificada `9 + 4`;
 * - Isolamento explícito Multi-Workspace;
 * - Sonda fail-closed do BitLLM local (`probe_bitllm_local`, registrada em
 *   `src-tauri/src/lib.rs:198,812`) e ponte de notificações nativas OS
 *   (`tauri_plugin_notification::init()`, registrada em `src-tauri/src/lib.rs:908`).
 *
 * Princípio fail-closed: qualquer estado `tau !== 'VERIFIED'` ou perfil `DEGRADED`/`RECOVERY`
 * bloqueia controles mutantes e exige banner persistente na interface.
 */

import { isLocalhostHostname } from '../surfaces/index';
import type { UsfAgiModalId } from './usf-agi-model';
import type { UsfViewId } from './usf-studio-model';

const AGI_UNIFIED_VIEWS: ReadonlyArray<{
  readonly id: UsfViewId;
  readonly shortLabel: string;
  readonly label: string;
}> = Object.freeze([
  { id: 'workspace', shortLabel: '01', label: 'Workspace & Catálogo' },
  { id: 'dependency-graph', shortLabel: '02', label: 'Grafo de Dependências' },
  { id: 'execution-debugger', shortLabel: '03', label: 'Depurador de Execução' },
  { id: 'policy-mount', shortLabel: '04', label: 'Políticas & Montagem' },
  { id: 'artifacts-worm', shortLabel: '05', label: 'Artefatos & WORM' },
  { id: 'conformance', shortLabel: '06', label: 'Conformidade & Vetores NEG' },
  { id: 'xcf-review', shortLabel: '07', label: 'Revisão Cruzada XCF' },
  { id: 'trust-identity', shortLabel: '08', label: 'Confiança & Identidade' },
  { id: 'ipc-rpc', shortLabel: '09', label: 'Envelopes IPC / RPC' },
  { id: 'agi-cognition', shortLabel: 'AGI-1', label: 'Cognição & Memória (L0–L3)' },
  { id: 'agi-execution', shortLabel: 'AGI-2', label: 'Execução & Contenção (L4–L6)' },
  { id: 'agi-evaluation', shortLabel: 'AGI-3', label: 'Avaliação, Calibração & Provas' },
  { id: 'agi-governance', shortLabel: 'AGI-4', label: 'Governança ASI & Frota (L7–L10)' },
]);

export const AGI_SHELL_FRESHNESS_STATES = Object.freeze([
  'VERIFIED',
  'HOLD',
  'EXPIRED',
  'MISSING',
  'INVALID',
] as const);

export type AgiShellTauState = (typeof AGI_SHELL_FRESHNESS_STATES)[number];

export type EpistemicTopBarTauStatus = AgiShellTauState;

/**
 * Os 5 Perfis Operacionais canônicos do Standalone App AGI (`SA-I10`),
 * com serialização JSON/JCS idêntica em `arkhe`, `arkhe-chain`, `arkhe-os` e `quadratic-agi`.
 */
export const AGI_OPERATIONAL_PROFILES = Object.freeze([
  'LOCAL_ONLINE',
  'LOCAL_OFFLINE',
  'DISTRIBUTED_CONNECTED',
  'DEGRADED',
  'RECOVERY',
] as const);

export type AgiOperationalProfile = (typeof AGI_OPERATIONAL_PROFILES)[number];

export const OPERATIONAL_PROFILES = Object.freeze([
  ...AGI_OPERATIONAL_PROFILES,
]) as typeof AGI_OPERATIONAL_PROFILES;

export type OperationalProfile = AgiOperationalProfile;

export interface OperationalProfileDescriptor {
  readonly id: OperationalProfile;
  readonly labelPtBr: string;
  readonly allowsMutations: boolean;
  readonly summaryPtBr: string;
}

export const OPERATIONAL_PROFILE_DESCRIPTORS: Readonly<
  Record<OperationalProfile, OperationalProfileDescriptor>
> = Object.freeze({
  LOCAL_ONLINE: Object.freeze({
    id: 'LOCAL_ONLINE',
    labelPtBr: 'Local Online',
    allowsMutations: true,
    summaryPtBr: 'BitLLM local (127.0.0.1:7778) + daemon/web local + acesso de rede controlado.',
  }),
  LOCAL_OFFLINE: Object.freeze({
    id: 'LOCAL_OFFLINE',
    labelPtBr: 'Local Offline',
    allowsMutations: true,
    summaryPtBr: 'Operação air-gapped / local-first; provas e recibos verificados localmente.',
  }),
  DISTRIBUTED_CONNECTED: Object.freeze({
    id: 'DISTRIBUTED_CONNECTED',
    labelPtBr: 'Distribuído Conectado',
    allowsMutations: true,
    summaryPtBr: 'Malha P2P P0–P8 ativa com Native Full Node / Daemon ou Browser Node.',
  }),
  DEGRADED: Object.freeze({
    id: 'DEGRADED',
    labelPtBr: 'Degradado (Fail-Closed)',
    allowsMutations: false,
    summaryPtBr:
      'τ != VERIFIED ou limite operacional (ex.: SYMMETRIC_NAT_HOLE_PUNCH_LIMIT); mutações bloqueadas.',
  }),
  RECOVERY: Object.freeze({
    id: 'RECOVERY',
    labelPtBr: 'Recuperação / Quarentena',
    allowsMutations: false,
    summaryPtBr:
      'Quarentena ativa (agi-containment-control), KillHook / Graduated Response e reconciliação de ledger.',
  }),
});

export function isOperationalProfile(value: unknown): value is OperationalProfile {
  return typeof value === 'string' && (OPERATIONAL_PROFILES as readonly string[]).includes(value);
}

export function resolveOperationalProfile(input: {
  readonly tau: AgiShellTauState;
  readonly quarantineActive?: boolean;
  readonly p2pConnected?: boolean;
  readonly offline?: boolean;
  readonly degraded?: boolean;
}): OperationalProfile {
  if (input.quarantineActive) {
    return 'RECOVERY';
  }
  if (input.tau !== 'VERIFIED' || input.degraded) {
    return 'DEGRADED';
  }
  if (input.p2pConnected) {
    return 'DISTRIBUTED_CONNECTED';
  }
  if (input.offline) {
    return 'LOCAL_OFFLINE';
  }
  return 'LOCAL_ONLINE';
}

/**
 * Enum canônico único de saúde do runtime local BitLLM (`127.0.0.1:7778`),
 * alinhado ao comando IPC Tauri `probe_bitllm_local` (`src-tauri/src/lib.rs`).
 */
export const BITLLM_HEALTH_STATUSES = Object.freeze(['ONLINE', 'OFFLINE', 'DEGRADED'] as const);

export type BitllmHealthStatus = (typeof BITLLM_HEALTH_STATUSES)[number];

export type BitLlmRuntimeStatus = BitllmHealthStatus;

export const DEFAULT_BITLLM_HEALTH_STATUS: BitllmHealthStatus = 'OFFLINE';

export const AGI_AUTHORITY_BOUNDARY_SEAL = 'Simulação ≠ Autoridade ≠ AGI Demonstrada' as const;

export type AgiFreezeGateStatus = 'NOT_AUTHORIZED' | 'FROZEN' | 'ARMED_READ_ONLY' | 'AUTHORIZED';

export type EpistemicFreezeGateStatus = 'NOT_AUTHORIZED' | 'AUTHORIZED' | 'FROZEN';

export interface DeriveOperationalProfileInput {
  readonly bitllmHealth: BitllmHealthStatus;
  readonly p2pConnected: boolean;
  readonly tau: AgiShellTauState;
  readonly freezeGate: AgiFreezeGateStatus;
  readonly recoveryMode: boolean;
}

/**
 * Máquina de estados pura e determinística dos 5 Perfis Operacionais do Standalone App AGI:
 * 1. `RECOVERY`: quarentena/contenção ativa (precedência máxima, bloqueia mutações);
 * 2. `DEGRADED`: `tau !== 'VERIFIED'`, `freezeGate === 'FROZEN'`, `bitllmHealth === 'DEGRADED'`
 *    ou valor desconhecido (fail-closed);
 * 3. `DISTRIBUTED_CONNECTED`: `tau === 'VERIFIED'` e malha P2P conectada;
 * 4. `LOCAL_ONLINE`: `tau === 'VERIFIED'`, sem P2P e BitLLM local `ONLINE`;
 * 5. `LOCAL_OFFLINE`: `tau === 'VERIFIED'`, sem P2P e BitLLM local `OFFLINE` (air-gapped).
 */
export function deriveOperationalProfile(
  input: DeriveOperationalProfileInput,
): AgiOperationalProfile {
  if (input.recoveryMode) {
    return 'RECOVERY';
  }
  if (
    input.tau !== 'VERIFIED' ||
    input.freezeGate === 'FROZEN' ||
    input.bitllmHealth === 'DEGRADED'
  ) {
    return 'DEGRADED';
  }
  if (input.bitllmHealth !== 'ONLINE' && input.bitllmHealth !== 'OFFLINE') {
    return 'DEGRADED';
  }
  if (input.p2pConnected) {
    return 'DISTRIBUTED_CONNECTED';
  }
  return input.bitllmHealth === 'ONLINE' ? 'LOCAL_ONLINE' : 'LOCAL_OFFLINE';
}

export function isOperationalProfileMutatingBlocked(profile: AgiOperationalProfile): boolean {
  return profile === 'DEGRADED' || profile === 'RECOVERY';
}

export function formatOperationalProfileBadge(profile: AgiOperationalProfile): string {
  return `Perfil: ${profile}`;
}

export type AgiNodeMode = 'browser-outbound' | 'native-daemon';

export interface AgiNodeModeDescriptor {
  readonly id: AgiNodeMode;
  readonly labelPtBr: string;
  readonly shortLabelPtBr: string;
  readonly boundaryNoticePtBr: string;
  readonly allowsNativeDaemonControls: boolean;
}

export const AGI_NODE_MODES: Readonly<Record<AgiNodeMode, AgiNodeModeDescriptor>> = Object.freeze({
  'browser-outbound': Object.freeze({
    id: 'browser-outbound',
    labelPtBr: 'Browser Node · Somente Saída',
    shortLabelPtBr: 'Browser Node',
    boundaryNoticePtBr:
      'Cliente WebRTC/WebTransport somente saída; controles Tor/Onion e WireGuard ficam ocultos.',
    allowsNativeDaemonControls: false,
  }),
  'native-daemon': Object.freeze({
    id: 'native-daemon',
    labelPtBr: 'Native Full Node / Daemon',
    shortLabelPtBr: 'Native Daemon',
    boundaryNoticePtBr:
      'Daemon local (omninode / arkhe-cathedral-p2p) com ponte de notificações nativas OS.',
    allowsNativeDaemonControls: true,
  }),
});

export type AgiLocalEndpointId = 'bitllm' | 'arkhe-os' | 'agievm';

export type AgiLocalEndpointHealth = BitllmHealthStatus;

export interface AgiLocalRuntimeEndpoint {
  readonly id: AgiLocalEndpointId;
  readonly label: string;
  readonly address: string;
  readonly status: AgiLocalEndpointHealth;
}

export const DEFAULT_AGI_LOCAL_ENDPOINTS: readonly AgiLocalRuntimeEndpoint[] = Object.freeze([
  Object.freeze({
    id: 'bitllm',
    label: 'BitLLM',
    address: '127.0.0.1:7778',
    status: DEFAULT_BITLLM_HEALTH_STATUS,
  }),
  Object.freeze({
    id: 'arkhe-os',
    label: 'arkhe-os',
    address: 'ipc://arkhe-os/local',
    status: 'ONLINE',
  }),
  Object.freeze({
    id: 'agievm',
    label: 'agievm',
    address: '127.0.0.1:8545',
    status: 'ONLINE',
  }),
]);

export type AgiWorkspaceId = 'ws-local-studio' | 'ws-audit-sandbox' | 'ws-gov-l10';

export const SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR =
  'RFC 6761 / SA-I13: browsers resolvem *.localhost nativamente em loopback com Secure Context; ferramentas CLI/OS em Linux/Docker (curl, Node, Rust, Python) dependem do resolver do sistema operacional (systemd-resolved ou /etc/hosts).' as const;

export const AGI_LOCALHOST_RESOLVER_NOTE_PT_BR =
  'RFC 6761 / SA-I13: browsers resolvem *.localhost nativamente em loopback com Secure Context; ferramentas CLI/OS em Linux/Docker (curl, Node, Rust, Python) dependem do resolver do sistema operacional (systemd-resolved ou /etc/hosts).' as const;

export const FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES: readonly string[] = Object.freeze([
  '/vscode',
  '/code-server',
  '/ide-proxy',
  '/proxy',
  '/_proxy',
]);

export const FORBIDDEN_SAME_ORIGIN_THIRD_PARTY_PROXY_PREFIXES = Object.freeze([
  '/vscode',
  '/code-server',
  '/ide-proxy',
  '/jupyter',
  '/rstudio',
  '/ide',
  '/third-party',
  '/proxy',
  '/_proxy',
] as const);

const LOOPBACK_DIRECT_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const RFC1123_DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_DNS_HOSTNAME_LENGTH = 253;

/**
 * Predicado canônico fail-closed para hosts de loopback (RFC 6761 + W3C Secure Contexts).
 * Aceita `127.0.0.1`, `::1`, `[::1]`, `localhost` e subdomínios válidos `*.localhost`
 * (ex.: `bitllm.localhost`, `node1.p2p.localhost`, `studio.localhost`).
 * Rejeita spoofing (`localhost.evil.com`, `localhost.attacker.tld`), trailing dot
 * (`*.localhost.`), rótulos inválidos e IPs externos (`192.168.1.1`, `0.0.0.0`).
 */
export function isAllowedLoopbackHost(host: string): boolean {
  if (typeof host !== 'string' || host.length === 0 || host !== host.trim()) {
    return false;
  }
  const normalized = host.toLowerCase();
  if (LOOPBACK_DIRECT_HOSTS.has(normalized)) {
    return true;
  }
  if (!normalized.endsWith('.localhost') || normalized.length > MAX_DNS_HOSTNAME_LENGTH) {
    return false;
  }
  const subdomainPrefix = normalized.slice(0, -'.localhost'.length);
  if (subdomainPrefix.length === 0) {
    return false;
  }
  return subdomainPrefix.split('.').every((label) => RFC1123_DNS_LABEL_RE.test(label));
}

/**
 * Detecta rotas/proxies de superfícies terceiras (ex.: `/vscode`, `/code-server`, `/proxy`)
 * montadas na mesma origem do Canvas (`SA-I13` / `OpenHands#16492`).
 */
export function isForbiddenCanvasProxyPath(pathname: string): boolean {
  if (typeof pathname !== 'string' || pathname.trim().length === 0) {
    return false;
  }
  let decoded = pathname.trim();
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    return true;
  }
  const normalized = `/${decoded.replace(/^\/+/, '').replace(/\/+/g, '/').toLowerCase()}`;
  return FORBIDDEN_SAME_ORIGIN_THIRD_PARTY_PROXY_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}

export interface AgiWorkspaceProfile {
  readonly id: AgiWorkspaceId;
  readonly labelPtBr: string;
  readonly scopeTag: string;
  /** Subdomínio *.localhost dedicado ao workspace (RFC 6761 + W3C Secure Contexts / SA-I13). */
  readonly originHost: `${string}.localhost`;
  /** Nota operacional sobre resolução *.localhost em browsers vs. CLI/OS em Linux/Docker. */
  readonly resolverNotePtBr: string;
  /** Chave lógica de partição de armazenamento por workspace (jamais compartilhada com proxies terceiros). */
  readonly storagePartitionKey: string;
  /** Proíbe estritamente proxy de superfícies terceiras (ex.: IDE/code-server) na mesma origem do Canvas (OpenHands#16492). */
  readonly forbidsSameOriginThirdPartyProxy: true;
  readonly isolationBoundaryPtBr: string;
  readonly defaultUsfView: UsfViewId;
}

export const AGI_WORKSPACES: readonly AgiWorkspaceProfile[] = Object.freeze([
  Object.freeze({
    id: 'ws-local-studio',
    labelPtBr: 'Workspace Local · studio.localhost (127.0.0.1:7778)',
    scopeTag: 'local-first',
    originHost: 'studio.localhost',
    resolverNotePtBr: AGI_LOCALHOST_RESOLVER_NOTE_PT_BR,
    storagePartitionKey: 'arkhe:ws:ws-local-studio',
    forbidsSameOriginThirdPartyProxy: true,
    isolationBoundaryPtBr:
      'Sessão local-first isolada em studio.localhost (SA-I13), sem telemetria externa e sem proxy same-origin.',
    defaultUsfView: 'workspace',
  }),
  Object.freeze({
    id: 'ws-audit-sandbox',
    labelPtBr: 'Workspace Auditoria · audit.localhost (Sandbox OVB)',
    scopeTag: 'audit-isolated',
    originHost: 'audit.localhost',
    resolverNotePtBr: AGI_LOCALHOST_RESOLVER_NOTE_PT_BR,
    storagePartitionKey: 'arkhe:ws:ws-audit-sandbox',
    forbidsSameOriginThirdPartyProxy: true,
    isolationBoundaryPtBr:
      'Partição somente leitura em audit.localhost (SA-I13) para auditoria de recibos e WormGraph.',
    defaultUsfView: 'agi-evaluation',
  }),
  Object.freeze({
    id: 'ws-gov-l10',
    labelPtBr: 'Workspace Governança · gov-l10.localhost (Quórum L10)',
    scopeTag: 'governance-l10',
    originHost: 'gov-l10.localhost',
    resolverNotePtBr: AGI_LOCALHOST_RESOLVER_NOTE_PT_BR,
    storagePartitionKey: 'arkhe:ws:ws-gov-l10',
    forbidsSameOriginThirdPartyProxy: true,
    isolationBoundaryPtBr:
      'Escopo isolado em gov-l10.localhost (SA-I13) para decisões de quórum L10 e contenção de frota.',
    defaultUsfView: 'agi-governance',
  }),
]);

export interface WorkspaceOriginAssertionInput {
  readonly workspaces?: readonly { readonly id: string; readonly originHost: string }[];
  readonly canvasOrigin?: string;
  readonly mountedProxyPaths?: readonly string[];
  readonly thirdPartyOrigins?: readonly string[];
}

export interface IsolatedWorkspaceOriginReport {
  readonly isolated: true;
  readonly workspaceOrigins: Readonly<Record<string, string>>;
  readonly resolverNotePtBr: string;
}

/**
 * Valida em modo fail-closed o isolamento multi-origem `*.localhost` entre workspaces
 * e bloqueia qualquer montagem de proxy de superfície terceira na mesma origem do Canvas
 * (`SA-I13` / `OpenHands#16492`).
 */
export function assertIsolatedWorkspaceOrigin(
  input: WorkspaceOriginAssertionInput = {},
): IsolatedWorkspaceOriginReport {
  const workspaces = input.workspaces ?? AGI_WORKSPACES;
  if (workspaces.length === 0) {
    throw new Error(
      'Violação fail-closed SA-I13: lista de workspaces vazia para verificação de isolamento *.localhost.',
    );
  }

  const seenOriginToWorkspace = new Map<string, string>();
  const workspaceOrigins: Record<string, string> = {};

  for (const ws of workspaces) {
    if (typeof ws.originHost !== 'string' || !isAllowedLoopbackHost(ws.originHost)) {
      throw new Error(
        `Violação fail-closed SA-I13: workspace "${ws.id}" possui originHost inválido ("${String(ws.originHost)}"). Exigido subdomínio *.localhost (RFC 6761).`,
      );
    }
    const normalizedHost = ws.originHost.toLowerCase();
    if (!normalizedHost.endsWith('.localhost')) {
      throw new Error(
        `Violação fail-closed SA-I13: workspace "${ws.id}" deve usar subdomínio dedicado *.localhost (recebido: "${normalizedHost}").`,
      );
    }
    const existingWorkspaceId = seenOriginToWorkspace.get(normalizedHost);
    if (existingWorkspaceId !== undefined) {
      throw new Error(
        `Violação fail-closed SA-I13: workspaces "${existingWorkspaceId}" e "${ws.id}" não podem compartilhar a mesma origem "${normalizedHost}".`,
      );
    }
    seenOriginToWorkspace.set(normalizedHost, ws.id);
    workspaceOrigins[ws.id] = normalizedHost;
  }

  if (input.mountedProxyPaths) {
    for (const rawPath of input.mountedProxyPaths) {
      const trimmed = typeof rawPath === 'string' ? rawPath.trim() : '';
      if (!trimmed) continue;
      if (isForbiddenCanvasProxyPath(trimmed) || trimmed.startsWith('/')) {
        throw new Error(
          `Violação fail-closed SA-I13 (OpenHands#16492): proxy de superfície terceira "${trimmed}" proibido na mesma origem do Canvas.`,
        );
      }
    }
  }

  if (input.canvasOrigin !== undefined) {
    let parsedCanvas: URL;
    try {
      parsedCanvas = new URL(input.canvasOrigin);
    } catch {
      throw new Error(
        `Violação fail-closed SA-I13: canvasOrigin malformado ("${String(input.canvasOrigin)}").`,
      );
    }
    if (!isAllowedLoopbackHost(parsedCanvas.hostname)) {
      throw new Error(
        `Violação fail-closed SA-I13: canvasOrigin deve usar loopback/subdomínio *.localhost (recebido: "${parsedCanvas.hostname}").`,
      );
    }
    if (isForbiddenCanvasProxyPath(parsedCanvas.pathname)) {
      throw new Error(
        `Violação fail-closed SA-I13 (OpenHands#16492): rota de proxy terceiro "${parsedCanvas.pathname}" proibida na origem do Canvas.`,
      );
    }
    if (input.thirdPartyOrigins) {
      for (const rawThirdParty of input.thirdPartyOrigins) {
        let parsedThirdParty: URL;
        try {
          parsedThirdParty = new URL(rawThirdParty);
        } catch {
          throw new Error(
            `Violação fail-closed SA-I13: thirdPartyOrigin malformado ("${String(rawThirdParty)}").`,
          );
        }
        if (parsedThirdParty.origin.toLowerCase() === parsedCanvas.origin.toLowerCase()) {
          throw new Error(
            `Violação fail-closed SA-I13 (OpenHands#16492): superfície terceira não pode compartilhar a mesma origem do Canvas ("${parsedCanvas.origin}").`,
          );
        }
      }
    }
  }

  return Object.freeze({
    isolated: true,
    workspaceOrigins: Object.freeze(workspaceOrigins),
    resolverNotePtBr: AGI_LOCALHOST_RESOLVER_NOTE_PT_BR,
  });
}

const WORKSPACE_SUBDOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+localhost$/;

export type AgiSurfaceOriginKind = 'canvas' | 'auxiliary-third-party' | 'local-runtime';

export type AgiWorkspaceOriginIsolationCode =
  | 'ALLOWED_ISOLATED_ORIGIN'
  | 'FAIL_CLOSED_INVALID_ORIGIN'
  | 'FAIL_CLOSED_SAME_ORIGIN_PROXY_BLOCKED'
  | 'FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH'
  | 'FAIL_CLOSED_FORBIDDEN_PROXY_PATH';

export interface AgiWorkspaceOriginIsolationDecision {
  readonly allowed: boolean;
  readonly code: AgiWorkspaceOriginIsolationCode;
  readonly reasonPtBr: string;
  readonly osCliResolverNotePtBr: typeof SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR;
}

export interface AgiWorkspaceLocalStorageDecision {
  readonly allowed: boolean;
  readonly code:
    | 'ALLOWED_WORKSPACE_STORAGE'
    | 'FAIL_CLOSED_SHARED_STORAGE_BLOCKED'
    | 'FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH'
    | 'FAIL_CLOSED_INVALID_ORIGIN';
  readonly partitionKey: string | null;
  readonly reasonPtBr: string;
}

/**
 * Valida se o hostname é um subdomínio `*.localhost` válido conforme RFC 6761
 * (excluindo o apex `localhost` e IPs literais, que não separam origens por workspace).
 */
export function isWorkspaceSubdomainHost(hostname: string | undefined): boolean {
  if (!hostname) return false;
  const normalized = hostname.trim().toLowerCase();
  return WORKSPACE_SUBDOMAIN_RE.test(normalized);
}

/**
 * Verifica se o pathname corresponde a um prefixo de proxy same-origin proibido
 * (vetor OpenHands#16492: montar IDE/code-server sob `/vscode` na mesma origem do Canvas).
 */
export function isForbiddenSameOriginProxyPath(pathname: string | undefined): boolean {
  if (!pathname) return false;
  const normalized = pathname.trim().toLowerCase();
  return FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}

function parseOriginUrl(raw: string): URL | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Resolve o perfil de workspace proprietário de uma origem ou URL `*.localhost`.
 */
export function resolveWorkspaceByOrigin(originOrUrl: string): AgiWorkspaceProfile | null {
  const parsed = parseOriginUrl(originOrUrl);
  if (!parsed) return null;
  const host = parsed.hostname.toLowerCase();
  return AGI_WORKSPACES.find((ws) => ws.originHost === host) ?? null;
}

/**
 * Guarda fail-closed de isolamento multi-origem por workspace (SA-I13 / OpenHands#16492):
 * - Bloqueia superfícies auxiliares/terceiras (IDE, code-server, extensões) na mesma origem do Canvas;
 * - Bloqueia caminhos de proxy same-origin proibidos (`/vscode`, `/code-server`, `/proxy`, etc.);
 * - Garante que um workspace declarado opere exclusivamente em sua origem `*.localhost` designada.
 */
export function evaluateWorkspaceOriginIsolation(params: {
  readonly canvasOrigin: string;
  readonly targetOrigin: string;
  readonly targetPath?: string;
  readonly surfaceKind: AgiSurfaceOriginKind;
  readonly workspaceId?: AgiWorkspaceId;
}): AgiWorkspaceOriginIsolationDecision {
  const canvasUrl = parseOriginUrl(params.canvasOrigin);
  const targetUrl = parseOriginUrl(params.targetOrigin);

  if (
    !canvasUrl ||
    !targetUrl ||
    !isLocalhostHostname(canvasUrl.hostname) ||
    !isLocalhostHostname(targetUrl.hostname)
  ) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_INVALID_ORIGIN',
      reasonPtBr:
        'Origem inválida ou fora de loopback local RFC 6761 (*.localhost / 127.0.0.1 / localhost).',
      osCliResolverNotePtBr: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
    };
  }

  if (params.workspaceId) {
    const expectedProfile = AGI_WORKSPACES.find((ws) => ws.id === params.workspaceId);
    if (!expectedProfile || canvasUrl.hostname.toLowerCase() !== expectedProfile.originHost) {
      return {
        allowed: false,
        code: 'FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH',
        reasonPtBr: `Isolamento SA-I13 violado: workspace "${params.workspaceId}" exige origem "${expectedProfile?.originHost ?? 'desconhecida'}", recebido "${canvasUrl.hostname}".`,
        osCliResolverNotePtBr: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
      };
    }
  }

  const sameOrigin = canvasUrl.origin === targetUrl.origin;
  const effectivePath = params.targetPath ?? targetUrl.pathname;

  if (sameOrigin && isForbiddenSameOriginProxyPath(effectivePath)) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_FORBIDDEN_PROXY_PATH',
      reasonPtBr: `Proxy same-origin proibido (SA-I13 / OpenHands#16492): caminho "${effectivePath}" não pode compartilhar a origem ${canvasUrl.origin} do Canvas.`,
      osCliResolverNotePtBr: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
    };
  }

  if (params.surfaceKind === 'auxiliary-third-party' && sameOrigin) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_SAME_ORIGIN_PROXY_BLOCKED',
      reasonPtBr: `Superfície auxiliar/terceira bloqueada na mesma origem ${canvasUrl.origin} (SA-I13 / OpenHands#16492): risco de leitura de localStorage/chaves de sessão do Canvas.`,
      osCliResolverNotePtBr: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
    };
  }

  if (params.surfaceKind === 'auxiliary-third-party') {
    const targetWorkspace = resolveWorkspaceByOrigin(targetUrl.origin);
    if (targetWorkspace) {
      return {
        allowed: false,
        code: 'FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH',
        reasonPtBr: `Superfície auxiliar não pode reutilizar a origem reservada "${targetWorkspace.originHost}" do workspace "${targetWorkspace.id}".`,
        osCliResolverNotePtBr: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
      };
    }
  }

  return {
    allowed: true,
    code: 'ALLOWED_ISOLATED_ORIGIN',
    reasonPtBr: `Origem isolada autorizada (${canvasUrl.origin} -> ${targetUrl.origin}) sob SA-I13.`,
    osCliResolverNotePtBr: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
  };
}

/**
 * Bloqueia acesso compartilhado a `localStorage` entre Canvas e superfícies auxiliares
 * e exige correspondência estrita com o `originHost` (`*.localhost`) do workspace ativo.
 */
export function evaluateWorkspaceLocalStorageAccess(params: {
  readonly workspaceId: AgiWorkspaceId;
  readonly activeOrigin: string;
  readonly surfaceKind: 'canvas' | 'auxiliary-third-party';
}): AgiWorkspaceLocalStorageDecision {
  const parsed = parseOriginUrl(params.activeOrigin);
  if (!parsed || !isLocalhostHostname(parsed.hostname)) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_INVALID_ORIGIN',
      partitionKey: null,
      reasonPtBr:
        'Acesso a localStorage bloqueado: origem ativa inválida ou fora de loopback local.',
    };
  }

  if (params.surfaceKind !== 'canvas') {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_SHARED_STORAGE_BLOCKED',
      partitionKey: null,
      reasonPtBr:
        'Acesso a localStorage bloqueado (SA-I13): superfícies auxiliares não podem compartilhar armazenamento com o Canvas.',
    };
  }

  const profile = AGI_WORKSPACES.find((ws) => ws.id === params.workspaceId);
  if (!profile || parsed.hostname.toLowerCase() !== profile.originHost) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH',
      partitionKey: null,
      reasonPtBr: `Acesso a localStorage bloqueado (SA-I13): workspace "${params.workspaceId}" exige "${profile?.originHost ?? 'desconhecida'}", recebido "${parsed.hostname}".`,
    };
  }

  return {
    allowed: true,
    code: 'ALLOWED_WORKSPACE_STORAGE',
    partitionKey: profile.storagePartitionKey,
    reasonPtBr: `Partição localStorage "${profile.storagePartitionKey}" autorizada exclusivamente para ${profile.originHost}.`,
  };
}

export interface AgiShellEpistemicState {
  readonly tau: AgiShellTauState;
  readonly freezeGate: AgiFreezeGateStatus;
  readonly authoritySeal: typeof AGI_AUTHORITY_BOUNDARY_SEAL;
  readonly nodeMode: AgiNodeMode;
  readonly workspaceId: AgiWorkspaceId;
  readonly endpoints: readonly AgiLocalRuntimeEndpoint[];
  readonly p2pConnected: boolean;
  readonly recoveryMode: boolean;
  readonly operationalProfile: AgiOperationalProfile;
  readonly reasonPtBr: string;
}

export type AgiShellNavigationTab =
  'ovb' | 'legacy-json' | 'gguf' | 'trust-roots' | 'updates' | 'usf-studio';

export type AgiCommandCategory =
  'session' | 'action-gate' | 'wormgraph' | 'model-registry' | 'containment' | 'navigation';

export const AGI_COMMAND_CATEGORY_LABELS_PT_BR: Readonly<Record<AgiCommandCategory, string>> =
  Object.freeze({
    session: 'Sessões & Workspaces',
    'action-gate': 'ActionGate (G0–G5)',
    wormgraph: 'WormGraph & Evidências',
    'model-registry': 'ModelRegistry',
    containment: 'Contenção & Quórum L10',
    navigation: 'Navegação 9 + 4',
  });

export type AgiNativeNotificationKind = 'quorum_l10' | 'tau_expired' | 'containment_trigger';

export interface AgiNativeNotificationPayload {
  readonly id: string;
  readonly kind: AgiNativeNotificationKind;
  readonly severity: 'critical' | 'warning';
  readonly title: string;
  readonly body: string;
  readonly workspaceId: AgiWorkspaceId;
  readonly tau: AgiShellTauState;
  readonly timestampIso: string;
}

export interface AgiNativeNotificationResult {
  readonly deliveredVia: 'tauri-native' | 'web-notification' | 'in-app-fallback';
  readonly payload: AgiNativeNotificationPayload;
}

export interface AgiNativeNotificationDependencies {
  readonly isTauriRuntime?: () => boolean;
  readonly tauriInvoke?: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
  readonly webNotificationFactory?: (title: string, options: { body: string }) => unknown;
  readonly webNotificationPermission?: () => NotificationPermission | 'unsupported';
}

export interface AgiCommandItem {
  readonly id: string;
  readonly category: AgiCommandCategory;
  readonly title: string;
  readonly description: string;
  readonly keywords: readonly string[];
  readonly shortcutHint?: string;
  readonly mutating: boolean;
  readonly requiresNativeDaemon?: boolean;
  readonly targetTab?: AgiShellNavigationTab;
  readonly targetUsfView?: UsfViewId;
  readonly targetWorkspaceId?: AgiWorkspaceId;
  readonly notificationEvent?: AgiNativeNotificationKind;
}

export interface AgiCommandExecutionDecision {
  readonly allowed: boolean;
  readonly code:
    | 'ALLOWED'
    | 'FAIL_CLOSED_TAU_BLOCKED'
    | 'FAIL_CLOSED_RECOVERY_BLOCKED'
    | 'FAIL_CLOSED_BROWSER_NODE_BOUNDARY';
  readonly reasonPtBr: string;
}

export interface AgiWorkspaceIsolatedState {
  readonly workspaceId: AgiWorkspaceId;
  readonly recentCommandIds: readonly string[];
  readonly notifications: readonly AgiNativeNotificationResult[];
  readonly lastFeedbackPtBr: string | null;
}

export type AgiWorkspaceStateMap = Readonly<Record<AgiWorkspaceId, AgiWorkspaceIsolatedState>>;

/**
 * Regra fail-closed canônica do shell epistêmico: apenas `tau === 'VERIFIED'`
 * libera controles mutantes. `HOLD`, `EXPIRED`, `MISSING` e `INVALID` mantêm bloqueio.
 */
export function isAgiShellFailClosed(tau: AgiShellTauState): boolean {
  return tau !== 'VERIFIED';
}

/**
 * Contrato de live-region ARIA para o banner fail-closed da `AgiEpistemicTopBar`:
 * - `VERIFIED`: sem banner (`null`);
 * - `HOLD`: estado passivo/montagem inicial usa `role="status"` (`aria-live="polite"`)
 *   para não colidir com `[role="alert"]` de erros ativos dentro de `<main>`;
 * - `EXPIRED` | `MISSING` | `INVALID`: erro epistêmico ativo escala para `role="alert"`.
 */
export function resolveAgiFailClosedBannerRole(tau: AgiShellTauState): 'alert' | 'status' | null {
  switch (tau) {
    case 'VERIFIED':
      return null;
    case 'HOLD':
      return 'status';
    case 'EXPIRED':
    case 'MISSING':
    case 'INVALID':
      return 'alert';
  }
}

export function resolveAgiShellTauSummaryPtBr(tau: AgiShellTauState): string {
  switch (tau) {
    case 'VERIFIED':
      return 'Frescor criptográfico τ verificado dentro do envelope operacional local-first.';
    case 'HOLD':
      return 'Estado τ em HOLD: promoção e despacho mutante bloqueados em modo fail-closed.';
    case 'EXPIRED':
      return 'Estado τ EXPIRADO: recibo fora do TTL operacional; controles mutantes travados.';
    case 'MISSING':
      return 'Estado τ AUSENTE: sem prova criptográfica recente; operando em modo fail-closed.';
    case 'INVALID':
      return 'Estado τ INVÁLIDO: divergência de assinatura ou integridade; controles mutantes bloqueados.';
  }
}

export function createInitialAgiShellState(
  overrides: Partial<AgiShellEpistemicState> = {},
): AgiShellEpistemicState {
  const tau: AgiShellTauState = overrides.tau ?? 'HOLD';
  const freezeGate: AgiFreezeGateStatus = overrides.freezeGate ?? 'NOT_AUTHORIZED';
  const endpoints = overrides.endpoints ?? DEFAULT_AGI_LOCAL_ENDPOINTS;
  const p2pConnected = overrides.p2pConnected ?? false;
  const recoveryMode = overrides.recoveryMode ?? false;
  const bitllmHealth: BitllmHealthStatus =
    endpoints.find((ep) => ep.id === 'bitllm')?.status ?? DEFAULT_BITLLM_HEALTH_STATUS;
  const operationalProfile =
    overrides.operationalProfile ??
    deriveOperationalProfile({
      bitllmHealth,
      p2pConnected,
      tau,
      freezeGate,
      recoveryMode,
    });
  return {
    tau,
    freezeGate,
    authoritySeal: AGI_AUTHORITY_BOUNDARY_SEAL,
    nodeMode: overrides.nodeMode ?? 'browser-outbound',
    workspaceId: overrides.workspaceId ?? 'ws-local-studio',
    endpoints,
    p2pConnected,
    recoveryMode,
    operationalProfile,
    reasonPtBr: overrides.reasonPtBr ?? resolveAgiShellTauSummaryPtBr(tau),
  };
}

export function createIsolatedWorkspaceStateMap(): AgiWorkspaceStateMap {
  return {
    'ws-local-studio': {
      workspaceId: 'ws-local-studio',
      recentCommandIds: [],
      notifications: [],
      lastFeedbackPtBr: null,
    },
    'ws-audit-sandbox': {
      workspaceId: 'ws-audit-sandbox',
      recentCommandIds: [],
      notifications: [],
      lastFeedbackPtBr: null,
    },
    'ws-gov-l10': {
      workspaceId: 'ws-gov-l10',
      recentCommandIds: [],
      notifications: [],
      lastFeedbackPtBr: null,
    },
  };
}

/**
 * Constrói o catálogo unificado do Command Palette (`Cmd/Ctrl + K`), preservando
 * todas as 9 visões de Foundry + 4 visões AGI (`L0–L10`), sessões/workspaces,
 * `ActionGate`, `WormGraph`, `ModelRegistry` e comandos de contenção.
 */
export function buildAgiCommandCatalog(
  options: { readonly includeUpdatesTab?: boolean } = {},
): readonly AgiCommandItem[] {
  const { includeUpdatesTab = true } = options;

  const sessionCommands: AgiCommandItem[] = [
    ...AGI_WORKSPACES.map((ws) => ({
      id: `session:workspace:${ws.id}`,
      category: 'session' as const,
      title: `Alternar para ${ws.labelPtBr}`,
      description: ws.isolationBoundaryPtBr,
      keywords: ['workspace', 'sessao', 'isolamento', ws.id, ws.scopeTag],
      mutating: false,
      targetWorkspaceId: ws.id,
      targetTab: 'usf-studio' as const,
      targetUsfView: ws.defaultUsfView,
    })),
    {
      id: 'session:ovb',
      category: 'session',
      title: 'Sessão Verificador OVB offline',
      description: 'Inspecionar pacotes .ovb (ML-DSA-65 / BLAKE3 / MMR) localmente.',
      keywords: ['ovb', 'sessao', 'verificador', 'offline', 'pqc'],
      mutating: false,
      targetTab: 'ovb',
    },
    {
      id: 'session:gguf',
      category: 'session',
      title: 'Sessão Workbench GGUF',
      description: 'Validar metadados e atestações criptográficas de modelos GGUF locais.',
      keywords: ['gguf', 'modelo', 'sessao', 'local'],
      mutating: false,
      targetTab: 'gguf',
    },
    ...(includeUpdatesTab
      ? [
          {
            id: 'session:updates',
            category: 'session' as const,
            title: 'Sessão Atualizações Verificadas (Desktop)',
            description: 'Verificar pacotes assinados via Hashtree no runtime Desktop.',
            keywords: ['updates', 'atualizacoes', 'desktop', 'tauri'],
            mutating: false,
            requiresNativeDaemon: true,
            targetTab: 'updates' as const,
          },
        ]
      : []),
  ];

  const actionGateCommands: AgiCommandItem[] = [
    {
      id: 'action-gate:dispatch',
      category: 'action-gate',
      title: 'Despachar ação no ActionGate (G0–G5)',
      description:
        'Submeter ação controlada pelo funil ActionGate + SafetyPlane (exige τ VERIFIED).',
      keywords: [
        'actiongate',
        'dispatch',
        'g0',
        'g1',
        'g2',
        'g3',
        'g4',
        'g5',
        'safetyplane',
        'mutante',
      ],
      mutating: true,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-execution',
    },
    {
      id: 'action-gate:inspect-funnel',
      category: 'action-gate',
      title: 'Inspecionar funil ActionGate e fila HOLD',
      description: 'Abrir visão Execução & Contenção para auditar estágios G0–G5 em modo leitura.',
      keywords: ['actiongate', 'hold', 'auditoria', 'execucao', 'safety'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-execution',
    },
  ];

  const wormGraphCommands: AgiCommandItem[] = [
    {
      id: 'wormgraph:artifacts-worm',
      category: 'wormgraph',
      title: 'Navegar nós do WormGraph & Artefatos WORM',
      description: 'Abrir trilha causal WORM_PROTECTED e registros imutáveis JCS.',
      keywords: ['wormgraph', 'worm', 'nos', 'artefatos', 'jcs', 'causal'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'artifacts-worm',
    },
    {
      id: 'wormgraph:neg-filter',
      category: 'wormgraph',
      title: 'WormGraph · Filtrar vetores negativos (NEG)',
      description: 'Consultar vetores negativos e provas de rejeição na conformidade USF.',
      keywords: ['wormgraph', 'neg', 'vetores', 'negativos', 'conformidade'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'conformance',
    },
    {
      id: 'wormgraph:cognition-memory',
      category: 'wormgraph',
      title: 'WormGraph · Cognição, ASM & Dream-RSI',
      description: 'Inspecionar invariantes B1–B7, ciclos Dream-RSI e evidências ACAL.',
      keywords: ['wormgraph', 'cognicao', 'asm', 'dream-rsi', 'acal', 'memoria'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-cognition',
    },
  ];

  const modelRegistryCommands: AgiCommandItem[] = [
    {
      id: 'model-registry:promote',
      category: 'model-registry',
      title: 'Promover modelo no ModelRegistry (pin / promote)',
      description: 'Promover modelo auditado sob portão O-06 e Freeze Gate (exige τ VERIFIED).',
      keywords: ['modelregistry', 'promover', 'pin', 'modelo', 'governanca', 'mutante'],
      mutating: true,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-governance',
    },
    {
      id: 'model-registry:inspect',
      category: 'model-registry',
      title: 'Consultar catálogo ModelRegistry e expressividade',
      description: 'Auditar entradas TC0/NC1/Hybrid e digests fixados em modo somente leitura.',
      keywords: ['modelregistry', 'expressividade', 'tc0', 'nc1', 'hybrid', 'digest'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-governance',
    },
  ];

  const containmentCommands: AgiCommandItem[] = [
    {
      id: 'containment:kill-switch',
      category: 'containment',
      title: 'Acionar Contenção / InterruptAuthority (Kill-Switch)',
      description: 'Abrir controles de contenção graduada e emitir alerta nativo de contenção.',
      keywords: ['contencao', 'kill-switch', 'interruptauthority', 'containmentgate', 'quarentena'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-execution',
      notificationEvent: 'containment_trigger',
    },
    {
      id: 'containment:quorum-l10',
      category: 'containment',
      title: 'Solicitar Quórum L10 (4/7) e Quarentena de Frota',
      description:
        'Abrir Governança ASI (L7–L10) e emitir notificação nativa de pedido de quórum L10.',
      keywords: ['quorum', 'l10', 'frota', 'quarentena', 'guardian', 'asi'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-governance',
      notificationEvent: 'quorum_l10',
    },
    {
      id: 'containment:tau-expired-alert',
      category: 'containment',
      title: 'Sinalizar expiração de τ (alerta fail-closed OS)',
      description: 'Registrar expiração de frescor criptográfico τ e disparar notificação nativa.',
      keywords: ['tau', 'expiracao', 'expired', 'alerta', 'notificacao', 'fail-closed'],
      mutating: false,
      targetTab: 'usf-studio',
      targetUsfView: 'agi-evaluation',
      notificationEvent: 'tau_expired',
    },
  ];

  const navigationCommands: AgiCommandItem[] = AGI_UNIFIED_VIEWS.map((view) => ({
    id: `nav:usf:${view.id}`,
    category: 'navigation',
    title: `Visão ${view.shortLabel} · ${view.label}`,
    description: `Navegação unificada 9 + 4 — abrir ${view.label} (${view.id}).`,
    keywords: ['navegacao', '9+4', 'foundry', 'agi', view.id, view.shortLabel, view.label],
    mutating: false,
    targetTab: 'usf-studio',
    targetUsfView: view.id,
  }));

  return Object.freeze([
    ...actionGateCommands,
    ...wormGraphCommands,
    ...modelRegistryCommands,
    ...containmentCommands,
    ...sessionCommands,
    ...navigationCommands,
  ]);
}

function normalizeSearchText(value: string): string {
  return value
    .normalize('NFD')
    .replace(/\p{Diacritic}/gu, '')
    .toLowerCase()
    .trim();
}

export function filterAgiCommands(
  items: readonly AgiCommandItem[],
  query: string,
): readonly AgiCommandItem[] {
  const normalized = normalizeSearchText(query);
  if (normalized.length === 0) {
    return items;
  }
  const tokens = normalized.split(/\s+/).filter(Boolean);
  return items.filter((item) => {
    const haystack = normalizeSearchText(
      [
        item.title,
        item.description,
        AGI_COMMAND_CATEGORY_LABELS_PT_BR[item.category],
        ...item.keywords,
      ].join(' '),
    );
    return tokens.every((token) => haystack.includes(token));
  });
}

/**
 * Avalia em modo fail-closed se um comando do Command Palette pode ser executado
 * sob o estado epistêmico `tau`, o perfil operacional (`RECOVERY`/`DEGRADED`)
 * e a fronteira de nó (`Browser Node` vs. `Native Daemon`).
 */
export function evaluateCommandExecution(
  item: AgiCommandItem,
  state: Pick<AgiShellEpistemicState, 'tau' | 'nodeMode'> &
    Partial<Pick<AgiShellEpistemicState, 'operationalProfile' | 'recoveryMode'>>,
): AgiCommandExecutionDecision {
  if (item.mutating && (state.recoveryMode || state.operationalProfile === 'RECOVERY')) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_RECOVERY_BLOCKED',
      reasonPtBr: `Bloqueio fail-closed (RECOVERY): comando mutante "${item.title}" permanece travado durante quarentena/reconciliação.`,
    };
  }
  if (
    item.mutating &&
    (isAgiShellFailClosed(state.tau) || state.operationalProfile === 'DEGRADED')
  ) {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_TAU_BLOCKED',
      reasonPtBr: `Bloqueio fail-closed: comando mutante "${item.title}" exige τ = VERIFIED (estado atual: ${state.tau}).`,
    };
  }
  if (item.requiresNativeDaemon && state.nodeMode === 'browser-outbound') {
    return {
      allowed: false,
      code: 'FAIL_CLOSED_BROWSER_NODE_BOUNDARY',
      reasonPtBr: `Fronteira de nó híbrida: "${item.title}" exige Native Full Node / Daemon (modo atual: Browser Node · Somente Saída).`,
    };
  }
  return {
    allowed: true,
    code: 'ALLOWED',
    reasonPtBr: `Comando autorizado: ${item.title}.`,
  };
}

export function buildAgiNativeNotificationPayload(params: {
  readonly kind: AgiNativeNotificationKind;
  readonly workspaceId: AgiWorkspaceId;
  readonly tau: AgiShellTauState;
  readonly detailPtBr?: string;
  readonly nowIso?: string;
}): AgiNativeNotificationPayload {
  const timestampIso = params.nowIso ?? new Date().toISOString();
  const id = `notif-${params.kind}-${params.workspaceId}-${timestampIso}`;

  switch (params.kind) {
    case 'quorum_l10':
      return {
        id,
        kind: 'quorum_l10',
        severity: 'critical',
        title: 'Arkhe AGI · Pedido de Quórum L10 (4/7)',
        body:
          params.detailPtBr ??
          `Workspace ${params.workspaceId}: aprovação de quórum L10 requerida (τ = ${params.tau}).`,
        workspaceId: params.workspaceId,
        tau: params.tau,
        timestampIso,
      };
    case 'tau_expired':
      return {
        id,
        kind: 'tau_expired',
        severity: 'warning',
        title: 'Arkhe AGI · Expiração de Frescor Criptográfico τ',
        body:
          params.detailPtBr ??
          `Workspace ${params.workspaceId}: estado τ degradado para ${params.tau}; controles mutantes bloqueados fail-closed.`,
        workspaceId: params.workspaceId,
        tau: params.tau,
        timestampIso,
      };
    case 'containment_trigger':
      return {
        id,
        kind: 'containment_trigger',
        severity: 'critical',
        title: 'Arkhe AGI · Gatilho de Contenção Acionado',
        body:
          params.detailPtBr ??
          `Workspace ${params.workspaceId}: contenção graduada / InterruptAuthority sinalizada (τ = ${params.tau}).`,
        workspaceId: params.workspaceId,
        tau: params.tau,
        timestampIso,
      };
  }
}

/**
 * Ponte de notificações nativas OS (Desktop/Tauri) com degradação graciosa e
 * registro auditável no workspace isolado.
 */
export async function dispatchAgiNativeNotification(
  payload: AgiNativeNotificationPayload,
  nodeMode: AgiNodeMode,
  deps: AgiNativeNotificationDependencies = {},
): Promise<AgiNativeNotificationResult> {
  const isTauriEnv =
    deps.isTauriRuntime?.() ??
    (typeof globalThis !== 'undefined' &&
      Boolean((globalThis as Record<string, unknown>).__TAURI_INTERNALS__));

  if (nodeMode === 'native-daemon' && isTauriEnv) {
    try {
      if (deps.tauriInvoke) {
        await deps.tauriInvoke('plugin:notification|notify', {
          title: payload.title,
          body: payload.body,
        });
        return { deliveredVia: 'tauri-native', payload };
      }
      const tauriCore = await import('@tauri-apps/api/core');
      await tauriCore.invoke('plugin:notification|notify', {
        title: payload.title,
        body: payload.body,
      });
      return { deliveredVia: 'tauri-native', payload };
    } catch {
      // Fall through to Web Notification API or auditable in-app fallback.
    }
  }

  const permission =
    deps.webNotificationPermission?.() ??
    (typeof Notification !== 'undefined' ? Notification.permission : 'unsupported');

  if (permission === 'granted') {
    try {
      if (deps.webNotificationFactory) {
        deps.webNotificationFactory(payload.title, { body: payload.body });
      } else if (typeof Notification !== 'undefined') {
        new Notification(payload.title, { body: payload.body });
      }
      return { deliveredVia: 'web-notification', payload };
    } catch {
      // Fall through to auditable in-app fallback.
    }
  }

  return { deliveredVia: 'in-app-fallback', payload };
}

/* ============================================================================
 * Contratos consolidados de EpistemicTopBar, CommandPalette e sonda Tauri
 * `probe_bitllm_local` (anteriormente fragmentados em epistemic-top-bar.ts e
 * epistemic-topbar.ts).
 * ============================================================================ */

export type EpistemicLayer =
  'L0' | 'L1' | 'L2' | 'L3' | 'L4' | 'L5' | 'L6' | 'L7' | 'L8' | 'L9' | 'L10';

export type CommandPaletteTarget =
  | { readonly kind: 'usf-view'; readonly viewId: UsfViewId }
  | { readonly kind: 'workspace'; readonly workspaceId: string }
  | { readonly kind: 'agi-modal'; readonly modalId: UsfAgiModalId; readonly viewId: UsfViewId };

export interface EpistemicCommandPaletteAction {
  readonly id: string;
  readonly label: string;
  readonly layer: EpistemicLayer;
  readonly shortcut: string;
  readonly requiresAuthority: false;
  readonly target?: CommandPaletteTarget;
  readonly keywords?: readonly string[];
}

export interface EpistemicWorkspacePreset {
  readonly id: string;
  readonly label: string;
  readonly layer: EpistemicLayer;
  readonly shortcut: string;
}

export interface BitllmLocalProbeResult {
  readonly status: BitllmHealthStatus;
  readonly endpoint: typeof BITLLM_LOCAL_HEALTH_URL;
  readonly http_status: number | null;
  readonly detail: string;
}

export const BITLLM_LOCAL_HEALTH_URL = 'http://127.0.0.1:7778/health' as const;
export const PROBE_BITLLM_LOCAL_IPC_COMMAND = 'probe_bitllm_local' as const;
export const DEFAULT_WORKSPACE_ID = 'ws-local-default' as const;
export const EPISTEMIC_WORKSPACES: readonly EpistemicWorkspacePreset[] = Object.freeze([
  {
    id: 'ws-local-default',
    label: 'Workspace · Local Padrão',
    layer: 'L0',
    shortcut: 'W 1',
  },
  {
    id: 'ws-audit-sandbox',
    label: 'Workspace · Auditoria Isolada',
    layer: 'L4',
    shortcut: 'W 2',
  },
  {
    id: 'ws-agi-containment',
    label: 'Workspace · Contenção AGI',
    layer: 'L8',
    shortcut: 'W 3',
  },
]);

export function buildDefaultCommandPaletteActions(): readonly EpistemicCommandPaletteAction[] {
  return Object.freeze([
    {
      id: 'view:workspace',
      label: '1. Unified Studio Workspace (25 Labs)',
      layer: 'L0',
      shortcut: 'G 1',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'workspace' },
      keywords: ['workspace', 'labs', 'foundry', 'usf'],
    },
    {
      id: 'view:dependency-graph',
      label: '2. Grafo de Dependências (DAG I5)',
      layer: 'L1',
      shortcut: 'G 2',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'dependency-graph' },
      keywords: ['dag', 'grafo', 'dependencias', 'i5'],
    },
    {
      id: 'view:execution-debugger',
      label: '3. Inspeção de Execução e Debugger',
      layer: 'L2',
      shortcut: 'G 3',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'execution-debugger' },
      keywords: ['execucao', 'debugger', 'syscalls', 'exec-002'],
    },
    {
      id: 'view:policy-mount',
      label: '4. Policy & Mount Manager',
      layer: 'L2',
      shortcut: 'G 4',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'policy-mount' },
      keywords: ['policy', 'mount', 'fhs', 'leases'],
    },
    {
      id: 'view:artifacts-worm',
      label: '5. Artefatos e Evidências WORM',
      layer: 'L3',
      shortcut: 'G 5',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'artifacts-worm' },
      keywords: ['artefatos', 'worm', 'quarentena'],
    },
    {
      id: 'view:conformance',
      label: '6. Executor de Conformidade (14+35)',
      layer: 'L4',
      shortcut: 'G 6',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'conformance' },
      keywords: ['conformidade', 'ucc', 'neg'],
    },
    {
      id: 'view:xcf-review',
      label: '7. Revisão de Consistência Cruzada (XCF)',
      layer: 'L4',
      shortcut: 'G 7',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'xcf-review' },
      keywords: ['xcf', 'freeze', 'revisao'],
    },
    {
      id: 'view:trust-identity',
      label: '8. Auditoria de Trust & Identidade',
      layer: 'L5',
      shortcut: 'G 8',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'trust-identity' },
      keywords: ['trust', 'identidade', 'delegation'],
    },
    {
      id: 'view:ipc-rpc',
      label: '9. Protocolo IPC/RPC (USF-RPC/1)',
      layer: 'L5',
      shortcut: 'G 9',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'ipc-rpc' },
      keywords: ['ipc', 'rpc', 'idempotencia'],
    },
    {
      id: 'view:agi-cognition',
      label: '10. AGI · Cognição & Memória',
      layer: 'L6',
      shortcut: 'A 1',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'agi-cognition' },
      keywords: ['agi', 'cognicao', 'memoria', 'asm', 'dream-rsi'],
    },
    {
      id: 'view:agi-execution',
      label: '11. AGI · Execução & Contenção Fail-Closed',
      layer: 'L7',
      shortcut: 'A 2',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'agi-execution' },
      keywords: ['agi', 'execucao', 'contencao', 'actiongate', 'kill-switch'],
    },
    {
      id: 'view:agi-evaluation',
      label: '12. AGI · Avaliação F1–F6 & Provas Formais',
      layer: 'L8',
      shortcut: 'A 3',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'agi-evaluation' },
      keywords: ['agi', 'avaliacao', 'provas', 'lean', 'acal'],
    },
    {
      id: 'view:agi-governance',
      label: '13. AGI · Governança ASI L7–L10 & Federação',
      layer: 'L10',
      shortcut: 'A 4',
      requiresAuthority: false,
      target: { kind: 'usf-view', viewId: 'agi-governance' },
      keywords: ['agi', 'asi', 'governanca', 'modelregistry', 'juno'],
    },
    {
      id: 'modal:agi-dispatch-action',
      label: 'Portão Fail-Closed · Despachar Ação AGI',
      layer: 'L7',
      shortcut: 'M 1',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-dispatch-action', viewId: 'agi-execution' },
      keywords: ['modal', 'dispatch', 'actiongate', 'despachar'],
    },
    {
      id: 'modal:agi-containment-control',
      label: 'Portão Fail-Closed · Controle de Contenção',
      layer: 'L8',
      shortcut: 'M 2',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-containment-control', viewId: 'agi-execution' },
      keywords: ['modal', 'contencao', 'quarentena', 'kill-switch'],
    },
    {
      id: 'modal:agi-evidence-inspector',
      label: 'Portão Fail-Closed · Inspetor de Evidência JCS',
      layer: 'L9',
      shortcut: 'M 3',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-evidence-inspector', viewId: 'agi-evaluation' },
      keywords: ['modal', 'evidencia', 'jcs', 'recibo'],
    },
    {
      id: 'modal:agi-model-promotion',
      label: 'Portão Fail-Closed · Promoção no ModelRegistry',
      layer: 'L10',
      shortcut: 'M 4',
      requiresAuthority: false,
      target: { kind: 'agi-modal', modalId: 'agi-model-promotion', viewId: 'agi-governance' },
      keywords: ['modal', 'modelregistry', 'promocao', 'freeze'],
    },
    ...EPISTEMIC_WORKSPACES.map(
      (workspace): EpistemicCommandPaletteAction => ({
        id: `workspace:${workspace.id}`,
        label: workspace.label,
        layer: workspace.layer,
        shortcut: workspace.shortcut,
        requiresAuthority: false,
        target: { kind: 'workspace', workspaceId: workspace.id },
        keywords: ['workspace', 'isolado', workspace.id],
      }),
    ),
  ]);
}

export function filterEpistemicCommandPaletteActions(
  actions: readonly EpistemicCommandPaletteAction[],
  query: string,
): readonly EpistemicCommandPaletteAction[] {
  const normalized = query.trim().toLowerCase();
  if (!normalized) {
    return actions;
  }
  return actions.filter((action) => {
    if (action.label.toLowerCase().includes(normalized)) return true;
    if (action.layer.toLowerCase().includes(normalized)) return true;
    if (action.id.toLowerCase().includes(normalized)) return true;
    if (action.shortcut.toLowerCase().includes(normalized)) return true;
    return (action.keywords ?? []).some((kw) => kw.toLowerCase().includes(normalized));
  });
}

interface TauriInternalsLike {
  invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

/**
 * Sonda fail-closed do BitLLM local via comando IPC Tauri `probe_bitllm_local`
 * (registrado em `src-tauri/src/lib.rs:198,812`), restrito exclusivamente a
 * `http://127.0.0.1:7778/health` (zero exfiltração).
 * Fora do runtime Tauri (ou em qualquer erro), retorna `OFFLINE`.
 */
export async function probeBitllmLocalSafe(): Promise<BitllmLocalProbeResult> {
  const fallback: BitllmLocalProbeResult = {
    status: 'OFFLINE',
    endpoint: BITLLM_LOCAL_HEALTH_URL,
    http_status: null,
    detail: 'Runtime nativo Tauri indisponível; estado fail-closed OFFLINE.',
  };

  if (typeof window === 'undefined') {
    return fallback;
  }

  const internals = (window as unknown as { __TAURI_INTERNALS__?: TauriInternalsLike })
    .__TAURI_INTERNALS__;
  if (typeof internals?.invoke !== 'function') {
    return fallback;
  }

  try {
    const raw = await internals.invoke<Partial<BitllmLocalProbeResult>>(
      PROBE_BITLLM_LOCAL_IPC_COMMAND,
    );
    const status: BitllmHealthStatus =
      raw?.status === 'ONLINE' || raw?.status === 'DEGRADED' || raw?.status === 'OFFLINE'
        ? raw.status
        : 'OFFLINE';
    return {
      status,
      endpoint: BITLLM_LOCAL_HEALTH_URL,
      http_status: typeof raw?.http_status === 'number' ? raw.http_status : null,
      detail:
        typeof raw?.detail === 'string' && raw.detail.length > 0 ? raw.detail : fallback.detail,
    };
  } catch {
    return fallback;
  }
}
export type CommandPaletteActionCategory =
  'navigation' | 'verification' | 'epistemic' | 'governance';

export const DEFAULT_FREEZE_GATE_STATUS: EpistemicFreezeGateStatus = 'NOT_AUTHORIZED';
export const DEFAULT_AUTHORITY_NOTICE = 'Sem autoridade de segurança';

export interface EpistemicTopBarState {
  readonly tau: EpistemicTopBarTauStatus;
  readonly freezeGate: EpistemicFreezeGateStatus;
  readonly bitLlmStatus: BitLlmRuntimeStatus;
  readonly p2pConnected: boolean;
  readonly recoveryMode: boolean;
  readonly operationalProfile: AgiOperationalProfile;
  readonly authorityNotice: string;
  readonly activeSurface: string;
  readonly mutatingActionsLocked: boolean;
}

export interface CommandPaletteAction {
  readonly id: string;
  readonly label: string;
  readonly description?: string;
  readonly category: CommandPaletteActionCategory;
  readonly shortcutHint?: string;
  readonly keywords?: readonly string[];
  readonly disabled?: boolean;
  readonly requiresVerifiedTau?: boolean;
  readonly onSelect: () => void;
}

/**
 * Cria o estado epistêmico da Top Bar com disciplina fail-closed:
 * qualquer ausência de `tau === 'VERIFIED'`, `freezeGate === 'AUTHORIZED'`
 * ou `bitLlmStatus === 'ONLINE'`, bem como `recoveryMode === true` ou perfil
 * `DEGRADED`/`RECOVERY`, mantém `mutatingActionsLocked = true`.
 */
export function createFailClosedEpistemicTopBarState(
  overrides: Partial<
    Omit<EpistemicTopBarState, 'mutatingActionsLocked' | 'operationalProfile'>
  > = {},
): EpistemicTopBarState {
  const tau = overrides.tau ?? 'HOLD';
  const freezeGate = overrides.freezeGate ?? DEFAULT_FREEZE_GATE_STATUS;
  const bitLlmStatus = overrides.bitLlmStatus ?? DEFAULT_BITLLM_HEALTH_STATUS;
  const p2pConnected = overrides.p2pConnected ?? false;
  const recoveryMode = overrides.recoveryMode ?? false;
  const operationalProfile = deriveOperationalProfile({
    bitllmHealth: bitLlmStatus,
    p2pConnected,
    tau,
    freezeGate,
    recoveryMode,
  });
  const authorityNotice = overrides.authorityNotice?.trim() || DEFAULT_AUTHORITY_NOTICE;
  const activeSurface = overrides.activeSurface?.trim() || 'VerifierShell';
  const mutatingActionsLocked =
    tau !== 'VERIFIED' ||
    freezeGate !== 'AUTHORIZED' ||
    bitLlmStatus !== 'ONLINE' ||
    recoveryMode ||
    isOperationalProfileMutatingBlocked(operationalProfile);

  return Object.freeze({
    tau,
    freezeGate,
    bitLlmStatus,
    p2pConnected,
    recoveryMode,
    operationalProfile,
    authorityNotice,
    activeSurface,
    mutatingActionsLocked,
  });
}

/**
 * Avalia em modo fail-closed se uma ação da paleta pode ser executada no estado atual.
 */
export function canExecuteCommandPaletteAction(
  action: Pick<CommandPaletteAction, 'disabled' | 'requiresVerifiedTau'>,
  state: EpistemicTopBarState,
): boolean {
  if (action.disabled) return false;
  if (
    action.requiresVerifiedTau &&
    (state.mutatingActionsLocked || isOperationalProfileMutatingBlocked(state.operationalProfile))
  ) {
    return false;
  }
  return true;
}

/**
 * Filtra ações da paleta por rótulo, descrição, categoria ou palavras-chave.
 */
export function filterCommandPaletteActions(
  actions: readonly CommandPaletteAction[],
  rawQuery: string,
): readonly CommandPaletteAction[] {
  const normalized = rawQuery.trim().toLocaleLowerCase('pt-BR');
  if (!normalized) return actions;

  return actions.filter((action) => {
    const haystack = [
      action.label,
      action.description ?? '',
      action.category,
      ...(action.keywords ?? []),
    ]
      .join(' ')
      .toLocaleLowerCase('pt-BR');
    return haystack.includes(normalized);
  });
}

export function formatBitLlmStatusBadge(status: BitllmHealthStatus): string {
  return `BitLLM: ${status}`;
}

export function formatFreezeGateBadge(status: AgiFreezeGateStatus): string {
  return `Freeze Gate: ${status}`;
}
