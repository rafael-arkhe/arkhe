import { describe, expect, it } from 'vitest';
import { assertLocalLoopbackUrl, isLocalLoopbackUrl } from './cognitive-stream';

describe('SA-I13: isLocalLoopbackUrl unificado com RFC 6761 (*.localhost)', () => {
  it('aceita loopback literal e subdomínios *.localhost por workspace nas portas autorizadas', () => {
    expect(isLocalLoopbackUrl('http://127.0.0.1:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://localhost:11434/api/chat')).toBe(true);
    expect(isLocalLoopbackUrl('http://studio.localhost:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://audit.localhost:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://gov-l10.localhost:11434/api/tags')).toBe(true);
    expect(isLocalLoopbackUrl('http://bitllm.studio.localhost:7778/health')).toBe(true);
    expect(isLocalLoopbackUrl('http://[::1]:7778/health')).toBe(true);
    expect(assertLocalLoopbackUrl('http://studio.localhost:7778/v1/cognitive/stream')).toBe(
      'http://studio.localhost:7778/v1/cognitive/stream',
    );
  });

  it('rejeita fail-closed hosts externos, subdomínios malformados, credenciais e portas não autorizadas', () => {
    expect(isLocalLoopbackUrl('https://studio.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://studio.localhost:3003/vscode')).toBe(false);
    expect(isLocalLoopbackUrl('http://.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://a..localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://studio.localhost.evil.com:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://user:pass@studio.localhost:7778/health')).toBe(false);
    expect(isLocalLoopbackUrl('http://0.0.0.0:7778/health')).toBe(false);
    expect(() => assertLocalLoopbackUrl('http://studio.localhost.evil.com:7778/health')).toThrow(
      /fail-closed/i,
    );
  });
});
