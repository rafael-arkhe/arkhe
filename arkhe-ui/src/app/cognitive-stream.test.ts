import { describe, expect, it } from 'vitest';
import { assertLocalLoopbackUrl, isLocalLoopbackUrl } from './cognitive-stream';

describe('cognitive-stream — validação *.localhost (RFC 6761) e bloqueio SA-I13', () => {
  it('aceita loopback direto e subdomínios *.localhost válidos nas portas autorizadas', () => {
    expect(isLocalLoopbackUrl('http://127.0.0.1:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://localhost:11434/api/chat')).toBe(true);
    expect(isLocalLoopbackUrl('http://[::1]:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://bitllm.localhost:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://node1.p2p.localhost:11434/api/chat')).toBe(true);
    expect(assertLocalLoopbackUrl('http://bitllm.localhost:7778/health')).toBe(
      'http://bitllm.localhost:7778/health',
    );
  });

  it('rejeita spoofing, trailing dot, IPs externos e rotas proxy /vscode na mesma origem do Canvas', () => {
    expect(isLocalLoopbackUrl('http://localhost.attacker.tld:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://localhost.evil.com:11434/api/chat')).toBe(false);
    expect(isLocalLoopbackUrl('http://192.168.1.1:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://0.0.0.0:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://bitllm.localhost.:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://ws-local.localhost:7778/vscode')).toBe(false);
    expect(isLocalLoopbackUrl('http://ws-local.localhost:7778/vscode/proxy')).toBe(false);

    expect(() => assertLocalLoopbackUrl('http://localhost.attacker.tld:7778/health')).toThrow(
      /fail-closed/i,
    );
    expect(() => assertLocalLoopbackUrl('http://192.168.1.1:7778/health')).toThrow(/fail-closed/i);
    expect(() => assertLocalLoopbackUrl('http://ws-local.localhost:7778/vscode')).toThrow(
      /fail-closed/i,
    );
  });
});
