import { describe, expect, it } from 'vitest';
import { assertLocalLoopbackUrl, isLocalLoopbackUrl } from './cognitive-stream';

describe('cognitive-stream — validação *.localhost (RFC 6761) e bloqueio SA-I13', () => {
  it('aceita loopback direto e subdomínios *.localhost válidos nas portas autorizadas', () => {
    expect(isLocalLoopbackUrl('http://127.0.0.1:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://127.0.0.1:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://localhost:11434/api/chat')).toBe(true);
    expect(isLocalLoopbackUrl('http://[::1]:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://bitllm.localhost:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://node1.p2p.localhost:11434/api/chat')).toBe(true);
    expect(isLocalLoopbackUrl('http://studio.localhost:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://audit.localhost:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://gov-l10.localhost:11434/api/tags')).toBe(true);
    expect(isLocalLoopbackUrl('http://bitllm.studio.localhost:7778/health')).toBe(true);
    expect(assertLocalLoopbackUrl('http://bitllm.localhost:7778/health')).toBe(
      'http://bitllm.localhost:7778/health',
    );
    expect(assertLocalLoopbackUrl('http://studio.localhost:7778/v1/cognitive/stream')).toBe(
      'http://studio.localhost:7778/v1/cognitive/stream',
    );
  });

  it('rejeita fail-closed spoofing, trailing dot, credenciais, IPs externos, portas não autorizadas e rotas proxy /vscode na mesma origem do Canvas', () => {
    expect(isLocalLoopbackUrl('https://studio.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://studio.localhost:3003/vscode')).toBe(false);
    expect(isLocalLoopbackUrl('http://localhost.attacker.tld:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://localhost.evil.com:11434/api/chat')).toBe(false);
    expect(isLocalLoopbackUrl('http://studio.localhost.evil.com:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://user:pass@studio.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://192.168.1.1:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://0.0.0.0:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://bitllm.localhost.:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://a..localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://studio.localhost:7778/vscode')).toBe(false);
    expect(isLocalLoopbackUrl('http://studio.localhost:7778/vscode/proxy')).toBe(false);

    expect(() => assertLocalLoopbackUrl('http://localhost.attacker.tld:7778/health')).toThrow(
      /fail-closed/i,
    );
    expect(() => assertLocalLoopbackUrl('http://studio.localhost.evil.com:7778/health')).toThrow(
      /fail-closed/i,
    );
    expect(() => assertLocalLoopbackUrl('http://192.168.1.1:7778/health')).toThrow(/fail-closed/i);
    expect(() => assertLocalLoopbackUrl('http://studio.localhost:7778/vscode')).toThrow(
      /fail-closed/i,
    );
  });
});
