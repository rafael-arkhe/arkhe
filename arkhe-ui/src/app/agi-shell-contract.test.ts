import { describe, expect, it } from 'vitest';
import {
  AGI_LOCALHOST_RESOLVER_NOTE_PT_BR,
  AGI_WORKSPACES,
  assertIsolatedWorkspaceOrigin,
  isAllowedLoopbackHost,
  isForbiddenCanvasProxyPath,
} from './agi-shell-contract';

describe('agi-shell-contract — isolamento *.localhost (RFC 6761) e guarda SA-I13 (OpenHands#16492)', () => {
  it('vincula cada perfil de AGI_WORKSPACES a um subdomínio *.localhost distinto com resolverNotePtBr', () => {
    const originsById = Object.fromEntries(AGI_WORKSPACES.map((ws) => [ws.id, ws.originHost]));
    expect(originsById).toEqual({
      'ws-local-studio': 'ws-local.localhost',
      'ws-audit-sandbox': 'ws-audit.localhost',
      'ws-gov-l10': 'ws-gov.localhost',
    });

    for (const ws of AGI_WORKSPACES) {
      expect(ws.resolverNotePtBr).toBe(AGI_LOCALHOST_RESOLVER_NOTE_PT_BR);
      expect(ws.resolverNotePtBr).toMatch(/browser/i);
      expect(ws.resolverNotePtBr).toMatch(/Linux\/Docker/i);
    }

    const report = assertIsolatedWorkspaceOrigin({
      canvasOrigin: 'http://ws-local.localhost:5173',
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
    expect(isAllowedLoopbackHost('ws-local.localhost')).toBe(true);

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
          { id: 'ws-local-studio', originHost: 'ws-local.localhost' },
          { id: 'ws-audit-sandbox', originHost: 'WS-LOCAL.LOCALHOST' },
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
        canvasOrigin: 'http://ws-local.localhost:5173',
        mountedProxyPaths: ['/vscode'],
      }),
    ).toThrow(/OpenHands#16492|SA-I13/i);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        canvasOrigin: 'http://ws-local.localhost:5173/vscode',
      }),
    ).toThrow(/OpenHands#16492|SA-I13/i);

    expect(() =>
      assertIsolatedWorkspaceOrigin({
        canvasOrigin: 'http://ws-local.localhost:5173',
        thirdPartyOrigins: ['http://ws-local.localhost:5173'],
      }),
    ).toThrow(/OpenHands#16492|SA-I13/i);
  });
});
