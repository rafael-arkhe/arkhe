import { describe, expect, it } from 'vitest';

import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { ARKHE_REPO_URL, DOCS_URLS, ERROR_CATEGORY_DOCS_URLS, getErrorDocsUrl } from './docs-links';
import {
  mapGgufError,
  mapOvbError,
  mapUpdateError,
  mapVerificationError,
  mapWasmLoadError,
} from './error-mapper';
import { VerifyWorkerError } from './verify-protocol';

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

describe('mapOvbError', () => {
  it('classifica arquivo .ovb vazio', () => {
    const mapped = mapOvbError(new Error('Empty file: empty.ovb (0 bytes)'));
    expect(mapped.category).toBe('ovb-file-empty');
    expect(mapped.summary).toBe(PT_BR.errors.ovb.fileEmpty.summary);
    expect(mapped.hint).toBe(PT_BR.errors.ovb.fileEmpty.hint);
    expect(mapped.rawDetail).toBe('Empty file: empty.ovb (0 bytes)');

    const mappedEn = mapOvbError('0 bytes', EN);
    expect(mappedEn.category).toBe('ovb-file-empty');
    expect(mappedEn.summary).toBe(EN.errors.ovb.fileEmpty.summary);
  });

  it('classifica arquivo .ovb acima de 32 MB', () => {
    const mapped = mapOvbError(new Error('File too large: huge.ovb (40.0 MB, max 32 MB)'));
    expect(mapped.category).toBe('ovb-file-too-large');
    expect(mapped.summary).toBe(PT_BR.errors.ovb.fileTooLarge.summary);
    expect(mapped.hint).toBe(PT_BR.errors.ovb.fileTooLarge.hint);
  });

  it('classifica pacote ZIP/CBOR/.ovb inválido ou corrompido em todos os idiomas', () => {
    const raw = 'Invalid ZIP central directory signature at byte 0';
    const mapped = mapOvbError(new Error(raw), EN);
    expect(mapped.category).toBe('ovb-invalid-archive');
    expect(mapped.summary).toBe(EN.errors.ovb.invalidArchive.summary);
    expect(mapped.hint).toBe(EN.errors.ovb.invalidArchive.hint);
    expect(mapped.rawDetail).toBe(raw);

    const mappedPtPt = mapOvbError('corrupted manifest cbor', PT_PT);
    expect(mappedPtPt.category).toBe('ovb-invalid-archive');
    expect(mappedPtPt.summary).toBe(PT_PT.errors.ovb.invalidArchive.summary);
  });

  it('classifica falha de leitura do arquivo .ovb', () => {
    const mapped = mapOvbError(new Error('NotReadableError: failed to read file'));
    expect(mapped.category).toBe('ovb-read-failed');
    expect(mapped.summary).toBe(PT_BR.errors.ovb.readFailed.summary);
    expect(mapped.hint).toBe(PT_BR.errors.ovb.readFailed.hint);
  });

  it('classifica falha na simulação de adulteração .ovb', () => {
    const mapped = mapOvbError(PT_BR.app.ovb.tamperFailedError);
    expect(mapped.category).toBe('ovb-tamper-failed');
    expect(mapped.summary).toBe(PT_BR.errors.ovb.tamperFailed.summary);
    expect(mapped.hint).toBe(PT_BR.errors.ovb.tamperFailed.hint);
  });

  it('classifica crash do worker isolado em pt-BR, pt-PT e en', () => {
    const raw = '[ERR_WORKER_CRASH] RuntimeError: unreachable';
    const br = mapOvbError(new Error(raw), PT_BR);
    expect(br.category).toBe('ovb-worker-crash');
    expect(br.summary).toBe(PT_BR.errors.ovb.workerCrash.summary);
    expect(br.hint).toBe(PT_BR.errors.ovb.workerCrash.hint);
    expect(br.rawDetail).toBe(raw);

    const pt = mapOvbError(new Error('Erro inesperado no Web Worker de verificação WASM.'), PT_PT);
    expect(pt.category).toBe('ovb-worker-crash');
    expect(pt.summary).toBe(PT_PT.errors.ovb.workerCrash.summary);
    expect(pt.hint).toBe(PT_PT.errors.ovb.workerCrash.hint);

    const en = mapOvbError(new Error('WebAssembly out of memory'), EN);
    expect(en.category).toBe('ovb-worker-crash');
    expect(en.summary).toBe(EN.errors.ovb.workerCrash.summary);
    expect(en.hint).toBe(EN.errors.ovb.workerCrash.hint);
  });

  it('classifica timeout do worker isolado em pt-BR, pt-PT e en', () => {
    const raw =
      '[ERR_WORKER_TIMEOUT] Isolated verification worker exceeded the 15000ms time limit.';
    const br = mapOvbError(new Error(raw), PT_BR);
    expect(br.category).toBe('ovb-worker-timeout');
    expect(br.summary).toBe(PT_BR.errors.ovb.workerTimeout.summary);
    expect(br.hint).toBe(PT_BR.errors.ovb.workerTimeout.hint);
    expect(br.rawDetail).toBe(raw);

    const pt = mapOvbError('tempo limite excedido', PT_PT);
    expect(pt.category).toBe('ovb-worker-timeout');
    expect(pt.summary).toBe(PT_PT.errors.ovb.workerTimeout.summary);

    const en = mapOvbError(new Error('Verification timed out'), EN);
    expect(en.category).toBe('ovb-worker-timeout');
    expect(en.summary).toBe(EN.errors.ovb.workerTimeout.summary);
    expect(en.hint).toBe(EN.errors.ovb.workerTimeout.hint);
  });

  it('classifica cancelamento pelo usuário em pt-BR, pt-PT e en', () => {
    const abortErr = new Error('[ERR_WORKER_ABORTED] Verificação cancelada pelo usuário.');
    abortErr.name = 'AbortError';

    const br = mapOvbError(abortErr, PT_BR);
    expect(br.category).toBe('ovb-cancelled');
    expect(br.summary).toBe(PT_BR.errors.ovb.cancelled.summary);
    expect(br.hint).toBe(PT_BR.errors.ovb.cancelled.hint);

    const pt = mapOvbError(abortErr, PT_PT);
    expect(pt.category).toBe('ovb-cancelled');
    expect(pt.summary).toBe(PT_PT.errors.ovb.cancelled.summary);

    const en = mapOvbError(new Error('Verification cancelled by the user.'), EN);
    expect(en.category).toBe('ovb-cancelled');
    expect(en.summary).toBe(EN.errors.ovb.cancelled.summary);
    expect(en.hint).toBe(EN.errors.ovb.cancelled.hint);
  });

  it('usa fallbackDetail para valores vazios ou não-Error em mapOvbError', () => {
    const empty = mapOvbError(new Error('   '));
    expect(empty.category).toBe('ovb-unknown');
    expect(empty.summary).toBe(PT_BR.errors.ovb.unknown.summary);
    expect(empty.hint).toBe(PT_BR.errors.ovb.unknown.hint);
    expect(empty.rawDetail).toBe(PT_BR.errors.fallbackDetail);

    const nullVal = mapOvbError(null, EN);
    expect(nullVal.category).toBe('ovb-unknown');
    expect(nullVal.rawDetail).toBe(EN.errors.fallbackDetail);

    const nonError = mapOvbError(42);
    expect(nonError.category).toBe('ovb-unknown');
    expect(nonError.rawDetail).toBe('42');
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
    expect(mapped.docsUrl).toBe(ERROR_CATEGORY_DOCS_URLS['updater-unknown']);
  });
});

describe('docsUrl resolution for mapped errors', () => {
  it('anexa docsUrl ancorado ao repositório em todos os mapeadores de erro', () => {
    const samples = [
      mapWasmLoadError(new Error('HTTP 404')),
      mapVerificationError('Ed25519 signature invalid'),
      mapOvbError(new Error('Invalid ZIP central directory')),
      mapGgufError('[ARKHE_GGUF_INVALID_HEADER] magic inválido'),
      mapUpdateError('relay timeout'),
    ];

    for (const mapped of samples) {
      expect(mapped.docsUrl).toBe(ERROR_CATEGORY_DOCS_URLS[mapped.category]);
      expect(mapped.docsUrl?.startsWith(`${ARKHE_REPO_URL}/blob/main/docs/`)).toBe(true);
    }
  });

  it('mapeia categorias OVB para docs/specs/ovb-spec.md e usa docs/INDEX.md como fallback seguro', () => {
    expect(mapOvbError('Invalid ZIP archive').docsUrl?.startsWith(DOCS_URLS.ovbSpec)).toBe(true);
    expect(mapOvbError('Verification timed out').docsUrl?.startsWith(DOCS_URLS.ovbSpec)).toBe(true);
    expect(getErrorDocsUrl('unknown-future-category')).toBe(DOCS_URLS.index);
    expect(getErrorDocsUrl(undefined)).toBe(DOCS_URLS.index);
    expect(getErrorDocsUrl(null)).toBe(DOCS_URLS.index);
  });
});
