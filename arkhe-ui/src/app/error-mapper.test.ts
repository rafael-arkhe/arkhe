import { describe, expect, it } from 'vitest';

import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import {
  mapGgufError,
  mapUpdateError,
  mapVerificationError,
  mapWasmLoadError,
} from './error-mapper';

describe('mapWasmLoadError', () => {
  it('classifica falhas de rede/transferência do módulo', () => {
    const mapped = mapWasmLoadError(
      new Error('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)'),
    );
    expect(mapped.category).toBe('wasm-fetch-failed');
    expect(mapped.summary).toBe(PT_BR.errors.wasm.fetchFailed.summary);
    expect(mapped.hint).toBe(PT_BR.errors.wasm.fetchFailed.hint);
    expect(mapped.rawDetail).toBe('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)');

    const mappedEn = mapWasmLoadError(new Error('HTTP 404'), EN);
    expect(mappedEn.summary).toBe(EN.errors.wasm.fetchFailed.summary);
  });

  it('classifica falhas de compilação ou suporte WebAssembly', () => {
    const mapped = mapWasmLoadError(
      new Error('WebAssembly.instantiate failed: invalid magic word'),
    );
    expect(mapped.category).toBe('wasm-unsupported');
    expect(mapped.summary).toBe(PT_BR.errors.wasm.unsupported.summary);
    expect(mapped.hint).toBe(PT_BR.errors.wasm.unsupported.hint);
  });

  it('usa fallback legível para erros vazios ou desconhecidos', () => {
    const empty = mapWasmLoadError(new Error('   '));
    expect(empty.category).toBe('wasm-unknown');
    expect(empty.rawDetail).toBe(PT_BR.errors.fallbackDetail);

    const nonError = mapWasmLoadError('falha arbitrária');
    expect(nonError.category).toBe('wasm-unknown');
    expect(nonError.rawDetail).toBe('falha arbitrária');
  });
});

describe('mapVerificationError', () => {
  it('classifica JSON malformado', () => {
    const mapped = mapVerificationError('EOF while parsing JSON at line 1');
    expect(mapped.category).toBe('verify-malformed-json');
    expect(mapped.summary).toBe(PT_BR.errors.verification.malformedJson.summary);
    expect(mapped.rawDetail).toBe('EOF while parsing JSON at line 1');
  });

  it('classifica divergência SHA-256', () => {
    const mapped = mapVerificationError('payload sha256 digest mismatch');
    expect(mapped.category).toBe('verify-sha256-mismatch');
    expect(mapped.summary).toBe(PT_BR.errors.verification.sha256Mismatch.summary);
  });

  it('classifica assinatura Ed25519 ou raiz de confiança inválida', () => {
    const mapped = mapVerificationError('Ed25519 signature invalid for untrusted signer');
    expect(mapped.category).toBe('verify-invalid-signature');
    expect(mapped.summary).toBe(PT_BR.errors.verification.invalidSignature.summary);
  });

  it('classifica falha na prova de inclusão Merkle', () => {
    const mapped = mapVerificationError('merkle inclusion proof invalid');
    expect(mapped.category).toBe('verify-invalid-inclusion');
    expect(mapped.summary).toBe(PT_BR.errors.verification.invalidInclusion.summary);
  });

  it('classifica quórum de testemunhas insuficiente', () => {
    const mapped = mapVerificationError('witness quorum not satisfied (1 < 2)');
    expect(mapped.category).toBe('verify-insufficient-quorum');
    expect(mapped.summary).toBe(PT_BR.errors.verification.insufficientQuorum.summary);
  });

  it('usa fallback para erros desconhecidos preservando o detalhe técnico', () => {
    const mapped = mapVerificationError('unexpected verifier state');
    expect(mapped.category).toBe('verify-unknown');
    expect(mapped.summary).toBe(PT_BR.errors.verification.unknown.summary);
    expect(mapped.rawDetail).toBe('unexpected verifier state');
  });
});

describe('mapGgufError', () => {
  it('classifica códigos estáveis [ARKHE_GGUF_*] em qualquer idioma', () => {
    expect(
      mapGgufError('[ARKHE_GGUF_FILE_NOT_FOUND] não foi possível ler /x.gguf', EN),
    ).toMatchObject({
      category: 'gguf-file-not-found',
      summary: EN.errors.gguf.fileNotFound.summary,
    });

    expect(
      mapGgufError('[ARKHE_GGUF_NOT_REGULAR_FILE] não foi possível ler /tmp', PT_PT),
    ).toMatchObject({
      category: 'gguf-not-regular-file',
      summary: PT_PT.errors.gguf.notRegularFile.summary,
    });

    expect(
      mapGgufError('[ARKHE_GGUF_FILE_TOO_LARGE] o arquivo excede o limite', PT_BR),
    ).toMatchObject({
      category: 'gguf-file-too-large',
      summary: PT_BR.errors.gguf.fileTooLarge.summary,
    });

    expect(
      mapGgufError('[ARKHE_GGUF_INVALID_TRUST_ROOT] raiz de confiança inválida: EOF', EN),
    ).toMatchObject({
      category: 'gguf-invalid-trust-root',
      summary: EN.errors.gguf.invalidTrustRoot.summary,
    });
  });

  it('classifica arquivo não encontrado (ENOENT / PT / EN)', () => {
    const ptMapped = mapGgufError(
      'não foi possível ler C:/modelos/arkhe.gguf: o sistema não consegue encontrar o arquivo',
    );
    expect(ptMapped.category).toBe('gguf-file-not-found');
    expect(ptMapped.summary).toBe(PT_BR.errors.gguf.fileNotFound.summary);

    const enoentMapped = mapGgufError('ENOENT: no such file or directory');
    expect(enoentMapped.category).toBe('gguf-file-not-found');
  });

  it('classifica permissão negada', () => {
    const mapped = mapGgufError('Permission denied (os error 13)');
    expect(mapped.category).toBe('gguf-permission-denied');
    expect(mapped.summary).toBe(PT_BR.errors.gguf.permissionDenied.summary);
  });

  it('classifica cabeçalho GGUF inválido ou truncado', () => {
    const mapped = mapGgufError('magic inválido: esperado "GGUF"');
    expect(mapped.category).toBe('gguf-invalid-header');
    expect(mapped.summary).toBe(PT_BR.errors.gguf.invalidHeader.summary);
  });

  it('classifica forma inesperada de resposta', () => {
    const mapped = mapGgufError(PT_BR.errors.adapter.ggufUnexpectedShape);
    expect(mapped.category).toBe('gguf-unexpected-shape');
    expect(mapped.summary).toBe(PT_BR.errors.gguf.unexpectedShape.summary);
  });

  it('usa fallback para erros desconhecidos de inspeção', () => {
    const mapped = mapGgufError('disk I/O interrupted');
    expect(mapped.category).toBe('gguf-unknown');
    expect(mapped.summary).toBe(PT_BR.errors.gguf.unknown.summary);
    expect(mapped.rawDetail).toBe('disk I/O interrupted');
  });
});

describe('mapUpdateError', () => {
  it('classifica timeout de rede e relays sem mencionar indisponibilidade permanente', () => {
    const relayError =
      'hashtree resolver: Failed to get events from configured relays: ' +
      'wss://relay.primal.net: recv message response timeout';
    const mapped = mapUpdateError(relayError);
    expect(mapped.category).toBe('updater-network-timeout');
    expect(mapped.summary).toBe(PT_BR.errors.updater.networkTimeout.summary);
    expect(mapped.hint).toBe(PT_BR.errors.updater.networkTimeout.hint);
    expect(mapped.rawDetail).toBe(relayError);
  });

  it('classifica AssetNotFound / plataforma sem pacote distinto de erro de rede', () => {
    const mapped = mapUpdateError('no update asset matched target linux-x86_64');
    expect(mapped.category).toBe('updater-unsupported-platform');
    expect(mapped.summary).toBe(PT_BR.errors.updater.unsupportedPlatform.summary);
    expect(mapped.summary).not.toBe(PT_BR.errors.updater.networkTimeout.summary);
  });

  it('classifica manifesto inválido', () => {
    const mapped = mapUpdateError('invalid manifest signature');
    expect(mapped.category).toBe('updater-invalid-manifest');
    expect(mapped.summary).toBe(PT_BR.errors.updater.invalidManifest.summary);
  });

  it('classifica forma inesperada da resposta do serviço de atualizações', () => {
    const mapped = mapUpdateError(PT_BR.errors.adapter.updaterUnexpectedShape);
    expect(mapped.category).toBe('updater-unexpected-shape');
    expect(mapped.summary).toBe(PT_BR.errors.updater.unexpectedShape.summary);
  });

  it('usa fallback para erros desconhecidos preservando detalhe original', () => {
    const mapped = mapUpdateError('IPC fora do ar');
    expect(mapped.category).toBe('updater-unknown');
    expect(mapped.summary).toBe(PT_BR.errors.updater.unknown.summary);
    expect(mapped.rawDetail).toBe('IPC fora do ar');
  });
});
