import { describe, expect, it } from 'vitest';
import {
  AGI_LOCALHOST_RESOLVER_NOTE_PT_BR,
  AGI_WORKSPACES,
  assertIsolatedWorkspaceOrigin,
  evaluateWorkspaceLocalStorageAccess,
  evaluateWorkspaceOriginIsolation,
  FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES,
  isAllowedLoopbackHost,
  isForbiddenCanvasProxyPath,
  isForbiddenSameOriginProxyPath,
  isWorkspaceSubdomainHost,
  resolveWorkspaceByOrigin,
  SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
} from './agi-shell-contract';

describe('agi-shell-contract — isolamento *.localhost (RFC 6761) e guarda SA-I13 (OpenHands#16492)', () => {
  it('vincula cada perfil de AGI_WORKSPACES a um subdomínio *.localhost distinto com resolverNotePtBr', () => {
    const originsById = Object.fromEntries(AGI_WORKSPACES.map((ws) => [ws.id, ws.originHost]));
    expect(originsById).toEqual({
      'ws-local-studio': 'studio.localhost',
      'ws-audit-sandbox': 'audit.localhost',
      'ws-gov-l10': 'gov-l10.localhost',
    });

    for (const ws of AGI_WORKSPACES) {
      expect(ws.resolverNotePtBr).toBe(AGI_LOCALHOST_RESOLVER_NOTE_PT_BR);
      expect(ws.resolverNotePtBr).toMatch(/browser/i);
      expect(ws.resolverNotePtBr).toMatch(/Linux\/Docker/i);
    }

    const report = assertIsolatedWorkspaceOrigin({
      canvasOrigin: 'http://studio.localhost:5173',
      thirdPartyOrigins: ['http://vscode.localhost:8080'],
    });
    expect(report.isolated).toBe(true);
    expect(report.workspaceOrigins).toEqual(originsById);
  });

  it('aceita loopback direto e subdomínios *.localhost válidos, rejeitando spoofing, trailing dot e IPs externos', () => {
    expect(isAllowedLoopbackHost('127.0.0.1')).toBe(true);
    expect(isAllowedLoopbackHost('::1')).toBe(true);
    expect(isAllowedLoopbackHost('[::1]')).toBe(true);
    expect(isAllowedLoopbackHost('localhost')).toBe(true);
    expect(isAllowedLoopbackHost('bitllm.localhost')).toBe(true);
    expect(isAllowedLoopbackHost('node1.p2p.localhost')).toBe(true);
    expect(isAllowedLoopbackHost('studio.localhost')).toBe(true);

    // Spoofing e formatos inválidos
    expect(isAllowedLoopbackHost('localhost.evil.com')).toBe(false);
    expect(isAllowedLoopbackHost('localhost.attacker.tld')).toBe(false);
    expect(isAllowedLoopbackHost('bitllm.localhost.')).toBe(false);
    expect(isAllowedLoopbackHost('localhost.')).toBe(false);
    expect(isAllowedLoopbackHost('.localhost')).toBe(false);
    expect(isAllowedLoopbackHost('a..localhost')).toBe(false);
    expect(isAllowedLoopbackHost('-bad.localhost')).toBe(false);
    expect(isAllowedLoopbackHost('bad-.localhost')).toBe(false);
    expect(isAllowedLoopbackHost('192.168.1.1')).toBe(false);
    expect(isAllowedLoopbackHost('0.0.0.0')).toBe(false);
    expect(isAllowedLoopbackHost('10.0.0.5')).toBe(false);
    expect(isAllowedLoopbackHost(' bitllm.localhost ')).toBe(false);
    expect(isAllowedLoopbackHost('')).toBe(false);
  });

  it('falha em modo fail-closed quando dois workspaces compartilham a mesma origem', () => {
    expect(() =>
      assertIsolatedWorkspaceOrigin({
        workspaces: [
          { id: 'ws-local-studio', originHost: 'studio.localhost' },
          { id: 'ws-audit-sandbox', originHost: 'STUDIO.LOCALHOST' },
        ],
      }),
    ).toThrow(/fail-closed|SA-I13/i);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        workspaces: [{ id: 'ws-local-studio', originHost: 'localhost' }],
      }),
    ).toThrow(/fail-closed|SA-I13/i);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        workspaces: [{ id: 'ws-local-studio', originHost: 'localhost.attacker.tld' }],
      }),
    ).toThrow(/fail-closed|SA-I13/i);
  });

  it('falha em modo fail-closed ao montar proxy /vscode ou superfície terceira na mesma origem do Canvas', () => {
    expect(isForbiddenCanvasProxyPath('/vscode')).toBe(true);
    expect(isForbiddenCanvasProxyPath('/vscode/proxy/static')).toBe(true);
    expect(isForbiddenCanvasProxyPath('/code-server/')).toBe(true);
    expect(isForbiddenCanvasProxyPath('/v1/cognitive/stream')).toBe(false);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        canvasOrigin: 'http://studio.localhost:5173',
        mountedProxyPaths: ['/vscode'],
      }),
    ).toThrow(/OpenHands#16492|SA-I13/i);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        canvasOrigin: 'http://studio.localhost:5173/vscode',
      }),
    ).toThrow(/OpenHands#16492|SA-I13/i);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        canvasOrigin: 'http://studio.localhost:5173',
        thirdPartyOrigins: ['http://studio.localhost:5173'],
      }),
    ).toThrow(/OpenHands#16492|SA-I13/i);
  });
});

describe('SA-I13: Isolamento multi-origem por workspace (*.localhost) e bloqueio de proxy same-origin', () => {
  it('atribui originHost *.localhost único, storagePartitionKey distinto e forbidsSameOriginThirdPartyProxy=true a cada workspace', () => {
    const hosts = new Set<string>();
    const partitions = new Set<string>();

    for (const ws of AGI_WORKSPACES) {
      expect(isWorkspaceSubdomainHost(ws.originHost)).toBe(true);
      expect(ws.forbidsSameOriginThirdPartyProxy).toBe(true);
      expect(hosts.has(ws.originHost)).toBe(false);
      expect(partitions.has(ws.storagePartitionKey)).toBe(false);
      hosts.add(ws.originHost);
      partitions.add(ws.storagePartitionKey);

      const resolved = resolveWorkspaceByOrigin(`http://${ws.originHost}:3003/usf`);
      expect(resolved?.id).toBe(ws.id);
    }

    expect(resolveWorkspaceByOrigin('http://localhost:3003/usf')).toBeNull();
    expect(resolveWorkspaceByOrigin('http://evil.example/usf')).toBeNull();
  });

  it('valida subdomínios *.localhost conforme RFC 6761 e rejeita apex ou labels inválidos', () => {
    expect(isWorkspaceSubdomainHost('studio.localhost')).toBe(true);
    expect(isWorkspaceSubdomainHost('node1.p2p.localhost')).toBe(true);
    expect(isWorkspaceSubdomainHost('localhost')).toBe(false);
    expect(isWorkspaceSubdomainHost('127.0.0.1')).toBe(false);
    expect(isWorkspaceSubdomainHost('.localhost')).toBe(false);
    expect(isWorkspaceSubdomainHost('a..localhost')).toBe(false);
    expect(isWorkspaceSubdomainHost('studio.localhost.evil.com')).toBe(false);
  });

  it('bloqueia fail-closed proxy same-origin de superfícies terceiras (vetor OpenHands#16492)', () => {
    for (const prefix of FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES) {
      expect(isForbiddenSameOriginProxyPath(prefix)).toBe(true);
      expect(isForbiddenSameOriginProxyPath(`${prefix}/session`)).toBe(true);

      const proxyDecision = evaluateWorkspaceOriginIsolation({
        canvasOrigin: 'http://studio.localhost:3003',
        targetOrigin: `http://studio.localhost:3003${prefix}`,
        surfaceKind: 'canvas',
        workspaceId: 'ws-local-studio',
      });
      expect(proxyDecision.allowed).toBe(false);
      expect(proxyDecision.code).toBe('FAIL_CLOSED_FORBIDDEN_PROXY_PATH');
      expect(proxyDecision.osCliResolverNotePtBr).toBe(SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR);
    }

    const sameOriginAux = evaluateWorkspaceOriginIsolation({
      canvasOrigin: 'http://studio.localhost:3003',
      targetOrigin: 'http://studio.localhost:3003/extension-host',
      surfaceKind: 'auxiliary-third-party',
      workspaceId: 'ws-local-studio',
    });
    expect(sameOriginAux.allowed).toBe(false);
    expect(sameOriginAux.code).toBe('FAIL_CLOSED_SAME_ORIGIN_PROXY_BLOCKED');
  });

  it('permite superfície auxiliar somente em subdomínio *.localhost distinto não reservado a outro workspace', () => {
    const isolatedAux = evaluateWorkspaceOriginIsolation({
      canvasOrigin: 'http://studio.localhost:3003',
      targetOrigin: 'http://ide-aux.localhost:8080',
      surfaceKind: 'auxiliary-third-party',
      workspaceId: 'ws-local-studio',
    });
    expect(isolatedAux.allowed).toBe(true);
    expect(isolatedAux.code).toBe('ALLOWED_ISOLATED_ORIGIN');

    const hijackedOtherWs = evaluateWorkspaceOriginIsolation({
      canvasOrigin: 'http://studio.localhost:3003',
      targetOrigin: 'http://gov-l10.localhost:3003',
      surfaceKind: 'auxiliary-third-party',
      workspaceId: 'ws-local-studio',
    });
    expect(hijackedOtherWs.allowed).toBe(false);
    expect(hijackedOtherWs.code).toBe('FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH');

    const wrongCanvasWs = evaluateWorkspaceOriginIsolation({
      canvasOrigin: 'http://audit.localhost:3003',
      targetOrigin: 'http://bitllm.localhost:7778',
      surfaceKind: 'local-runtime',
      workspaceId: 'ws-local-studio',
    });
    expect(wrongCanvasWs.allowed).toBe(false);
    expect(wrongCanvasWs.code).toBe('FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH');
  });

  it('bloqueia localStorage compartilhado entre Canvas e superfícies auxiliares e exige correspondência com originHost do workspace', () => {
    const canvasOk = evaluateWorkspaceLocalStorageAccess({
      workspaceId: 'ws-local-studio',
      activeOrigin: 'http://studio.localhost:3003',
      surfaceKind: 'canvas',
    });
    expect(canvasOk.allowed).toBe(true);
    expect(canvasOk.code).toBe('ALLOWED_WORKSPACE_STORAGE');
    expect(canvasOk.partitionKey).toBe('arkhe:ws:ws-local-studio');

    const auxBlocked = evaluateWorkspaceLocalStorageAccess({
      workspaceId: 'ws-local-studio',
      activeOrigin: 'http://studio.localhost:3003',
      surfaceKind: 'auxiliary-third-party',
    });
    expect(auxBlocked.allowed).toBe(false);
    expect(auxBlocked.code).toBe('FAIL_CLOSED_SHARED_STORAGE_BLOCKED');
    expect(auxBlocked.partitionKey).toBeNull();

    const crossWsBlocked = evaluateWorkspaceLocalStorageAccess({
      workspaceId: 'ws-gov-l10',
      activeOrigin: 'http://studio.localhost:3003',
      surfaceKind: 'canvas',
    });
    expect(crossWsBlocked.allowed).toBe(false);
    expect(crossWsBlocked.code).toBe('FAIL_CLOSED_WORKSPACE_ORIGIN_MISMATCH');
    expect(crossWsBlocked.partitionKey).toBeNull();
  });
});
