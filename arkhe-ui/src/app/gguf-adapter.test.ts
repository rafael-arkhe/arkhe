/**
 * A fiação do IPC — o teste que prova que o `src/app/` chama mesmo
 * `inspect_gguf_model`, e que se porta bem quando **não** há Tauri.
 *
 * # O que um mock prova, e o que não prova
 *
 * Isto prova a **fiação**: que o nome do comando, a forma dos argumentos e a
 * leitura da resposta são os que o `src-tauri/src/lib.rs` declara; que o
 * `invoke` é chamado quando há runtime e **não** é chamado quando não há; e que
 * a degradação fora do Tauri é um caminho próprio, e não um `catch` genérico.
 *
 * Isto **não** prova que o IPC real funciona. Um mock substitui precisamente a
 * peça que só existe dentro de um webview — `window.__TAURI_INTERNALS__` — e
 * portanto não diz nada sobre o runtime. Essa parte exige `npm run tauri:dev`
 * numa sessão gráfica; nenhum teste deste ficheiro a substitui.
 *
 * Os valores esperados vêm das constantes conhecidas do NIST (`SHA-256("")`),
 * como no lado Rust, para que o teste não seja a implementação a concordar
 * consigo mesma.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

// `vi.hoisted` e não `const` no escopo do ficheiro: as fábricas do `vi.mock` são
// içadas para cima dos `import`, e os `import` são avaliados antes de qualquer
// `const` deste ficheiro — referenciar um `const` de fora daria
// "Cannot access before initialization".
const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  isTauri: vi.fn(),
  open: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({
  invoke: mocks.invoke,
  isTauri: mocks.isTauri,
}));

vi.mock('@tauri-apps/plugin-dialog', () => ({
  open: mocks.open,
}));

import {
  inspectGgufModel,
  nativeInspectionAvailable,
  parseInspection,
  parseModelAttestation,
  parseModelAttestationReport,
  pickGgufModelFile,
  verifyGgufAttestation,
  verifyModelAttestation,
} from './gguf-adapter';

const CAMINHO = 'C:/modelos/arkhe.gguf';

/** `SHA-256("")`, do NIST — a mesma constante que o teste de `src-tauri`. */
const SHA256_VAZIO = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/** Uma resposta com a forma que `ModelInspection` (Rust) serializa. */
const RESPOSTA_VALIDA = {
  path: CAMINHO,
  bytes: 217204,
  digest_hex: SHA256_VAZIO,
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 217204,
    version: 3,
    tensor_count: 0,
    metadata_kv_count: 0,
    error: null,
  },
};

beforeEach(() => {
  mocks.invoke.mockReset();
  mocks.isTauri.mockReset();
  mocks.open.mockReset();
});

describe('inspectGgufModel — dentro do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(true);
  });

  it('chama `inspect_gguf_model` com o caminho e devolve a inspecção', async () => {
    mocks.invoke.mockResolvedValue(RESPOSTA_VALIDA);

    const resultado = await inspectGgufModel(CAMINHO);

    // O nome do comando e a chave do argumento têm de ser exactamente os que o
    // `#[tauri::command] fn inspect_gguf_model(path: String)` espera: um `path`
    // mal escrito não é um erro de tipo, é uma rejeição em tempo de execução.
    expect(mocks.invoke).toHaveBeenCalledTimes(1);
    expect(mocks.invoke).toHaveBeenCalledWith('inspect_gguf_model', { path: CAMINHO });

    expect(resultado).toEqual({
      kind: 'inspected',
      inspection: {
        path: CAMINHO,
        bytes: 217204,
        digest_hex: SHA256_VAZIO,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 217204,
          version: 3,
          tensor_count: 0,
          metadata_kv_count: 0,
          error: null,
        },
      },
    });
  });

  it('o eco do `path` é o que foi pedido — a correlação de respostas é possível', async () => {
    mocks.invoke.mockResolvedValue({ ...RESPOSTA_VALIDA, path: CAMINHO });

    const resultado = await inspectGgufModel(CAMINHO);
    expect(resultado.kind === 'inspected' && resultado.inspection.path).toBe(CAMINHO);
  });

  it('conteúdo inválido é um RESULTADO, não uma falha — digest e cabeçalho separados', async () => {
    // O caso do ficheiro truncado: digest calculável, cabeçalho recusado. O
    // comando só devolve `Err` quando a leitura falha; isso tem de sobreviver à
    // fronteira do IPC em vez de colapsar num erro genérico.
    mocks.invoke.mockResolvedValue({
      path: CAMINHO,
      bytes: 16,
      digest_hex: SHA256_VAZIO,
      header: {
        ok: false,
        magic_ok: false,
        available_bytes: 16,
        version: null,
        tensor_count: null,
        metadata_kv_count: null,
        error: 'magic inválido: esperado "GGUF"',
      },
    });

    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado.kind).toBe('inspected');
    if (resultado.kind !== 'inspected') throw new Error('esperava `inspected`');

    expect(resultado.inspection.header.ok).toBe(false);
    // O digest existe e é mostrado apesar de o cabeçalho ter falhado.
    expect(resultado.inspection.digest_hex).toBe(SHA256_VAZIO);
    expect(resultado.inspection.header.error).toContain('magic');
    // `null` é "ausente", não zero.
    expect(resultado.inspection.header.version).toBeNull();
    expect(resultado.inspection.header.tensor_count).toBeNull();
  });

  it('o `Err` do comando chega como STRING e vira `failed`, não uma excepção', async () => {
    // É o que o Rust produz numa falha de leitura:
    // `Err(format!("não foi possível ler {path}: {err}"))`.
    mocks.invoke.mockRejectedValue(
      `não foi possível ler ${CAMINHO}: o sistema não consegue encontrar o ficheiro`,
    );

    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('não foi possível ler');
  });

  it('uma resposta com forma inesperada é `failed` — nada é adivinhado', async () => {
    mocks.invoke.mockResolvedValue({ path: CAMINHO, header: {} });

    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado.kind).toBe('failed');
    // O ponto: não devolve `bytes: 0` nem um digest vazio como se fossem medidos.
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('forma declarada');
    expect(resultado.message).not.toContain('`');
    expect(resultado.message).not.toContain('inspect_gguf_model');
  });
});

describe('inspectGgufModel — fora do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(false);
  });

  it('devolve `unavailable` e NÃO chama o `invoke`', async () => {
    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado).toEqual({ kind: 'unavailable' });
    // A asserção que importa: o `invoke` desreferencia
    // `window.__TAURI_INTERNALS__` e lançaria no navegador. A guarda é o que
    // impede que a app quebre fora do Tauri — e é isso que aqui se mede.
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('não lança: o caminho de degradação é um valor, não uma excepção', async () => {
    await expect(inspectGgufModel(CAMINHO)).resolves.toEqual({ kind: 'unavailable' });
  });

  it('`unavailable` não é `failed` — não há erro nenhum a reportar', async () => {
    const resultado = await inspectGgufModel(CAMINHO);
    expect(resultado.kind).not.toBe('failed');
  });

  it('`nativeInspectionAvailable()` reflecte o runtime, sem cache', () => {
    expect(nativeInspectionAvailable()).toBe(false);

    mocks.isTauri.mockReturnValue(true);
    // Lido em tempo de chamada: se fosse capturado numa constante de módulo,
    // isto continuaria `false`.
    expect(nativeInspectionAvailable()).toBe(true);
  });
});

describe('parseInspection', () => {
  it('interpreta a forma declarada', () => {
    expect(parseInspection(RESPOSTA_VALIDA)).toEqual(RESPOSTA_VALIDA);
  });

  it('recusa o que não é objecto', () => {
    for (const entrada of [null, undefined, 42, 'texto', [], true]) {
      expect(parseInspection(entrada)).toBeNull();
    }
  });

  it('recusa campos obrigatórios em falta ou com o tipo errado', () => {
    expect(parseInspection({ ...RESPOSTA_VALIDA, bytes: '217204' })).toBeNull();
    expect(parseInspection({ ...RESPOSTA_VALIDA, digest_hex: undefined })).toBeNull();
    expect(parseInspection({ ...RESPOSTA_VALIDA, path: null })).toBeNull();
    expect(parseInspection({ ...RESPOSTA_VALIDA, header: null })).toBeNull();
    expect(
      parseInspection({ ...RESPOSTA_VALIDA, header: { ...RESPOSTA_VALIDA.header, ok: 'true' } }),
    ).toBeNull();
  });

  it('recusa uma `error` presente mas ilegível, em vez de engolir a causa', () => {
    expect(
      parseInspection({ ...RESPOSTA_VALIDA, header: { ...RESPOSTA_VALIDA.header, error: 7 } }),
    ).toBeNull();
  });

  it('`null` e ausente são a mesma coisa nos campos opcionais — e não zero', () => {
    const interpretado = parseInspection({
      ...RESPOSTA_VALIDA,
      header: { ...RESPOSTA_VALIDA.header, version: null, tensor_count: null },
    });

    expect(interpretado).not.toBeNull();
    expect(interpretado?.header.version).toBeNull();
    expect(interpretado?.header.tensor_count).toBeNull();
  });
});

const ATESTACAO_JSON = '{"payload_b64":"R0dVRg=="}';
const TRUST_ROOT_JSON = '["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]';

const RESPOSTA_ATESTACAO_VALIDA = {
  path: CAMINHO,
  bytes: 28,
  ok: true,
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 28,
    version: 3,
    tensor_count: 1,
    metadata_kv_count: 2,
    error: null,
  },
  model_digest_hex: SHA256_VAZIO,
  declared_payload_digest_hex: SHA256_VAZIO,
  link: {
    ok: true,
    expected_hex: SHA256_VAZIO,
    computed_hex: SHA256_VAZIO,
    error: null,
  },
  payload_is_model: true,
  attestation: {
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  },
  error: null,
};

const RELATORIO_LIGADO_VALIDO = {
  ok: true,
  header: RESPOSTA_VALIDA.header,
  model_digest_hex: SHA256_VAZIO,
  declared_payload_digest_hex: SHA256_VAZIO,
  link: {
    ok: true,
    expected_hex: SHA256_VAZIO,
    computed_hex: SHA256_VAZIO,
    error: null,
  },
  payload_is_model: true,
  attestation: {
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  },
  error: null,
};

describe('verifyGgufAttestation — dentro do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(true);
  });

  it('chama `verify_gguf_attestation` com argumentos camelCase e devolve `verified`', async () => {
    mocks.invoke.mockResolvedValue(RESPOSTA_ATESTACAO_VALIDA);

    const resultado = await verifyGgufAttestation(CAMINHO, ATESTACAO_JSON, TRUST_ROOT_JSON);

    expect(mocks.invoke).toHaveBeenCalledTimes(1);
    expect(mocks.invoke).toHaveBeenCalledWith('verify_gguf_attestation', {
      path: CAMINHO,
      attestationJson: ATESTACAO_JSON,
      trustRootJson: TRUST_ROOT_JSON,
    });
    expect(resultado).toEqual({
      kind: 'verified',
      report: RESPOSTA_ATESTACAO_VALIDA,
    });
  });

  it('devolve `verified` com `ok: false` quando a atestação é recusada ou `link` é `null`', async () => {
    const recusada = {
      ...RESPOSTA_ATESTACAO_VALIDA,
      ok: false,
      declared_payload_digest_hex: null,
      link: null,
      payload_is_model: false,
      attestation: {
        ok: false,
        sha256: false,
        signature: false,
        inclusion: false,
        quorum: false,
        error: 'entrada: JSON inválido',
      },
      error: 'entrada: JSON inválido',
    };
    mocks.invoke.mockResolvedValue(recusada);

    const resultado = await verifyGgufAttestation(CAMINHO, '{invalido', TRUST_ROOT_JSON);
    expect(resultado).toEqual({ kind: 'verified', report: recusada });
  });

  it('converte `Err` do Rust em `failed` sem lançar excepção', async () => {
    mocks.invoke.mockRejectedValue(
      'não foi possível verificar /grande.gguf: o ficheiro excede o limite de 67108864 bytes',
    );

    const resultado = await verifyGgufAttestation('/grande.gguf', ATESTACAO_JSON, TRUST_ROOT_JSON);
    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('excede o limite');
  });

  it('devolve `failed` para payload IPC malformado em vez de adivinhar', async () => {
    mocks.invoke.mockResolvedValue({ path: CAMINHO, ok: true });

    const resultado = await verifyGgufAttestation(CAMINHO, ATESTACAO_JSON, TRUST_ROOT_JSON);
    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('verify_gguf_attestation');
    expect(resultado.message).toContain('forma declarada');
  });
});

describe('verifyGgufAttestation — fora do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(false);
  });

  it('devolve `unavailable` sem chamar `invoke` e sem lançar', async () => {
    const resultado = await verifyGgufAttestation(CAMINHO, ATESTACAO_JSON, TRUST_ROOT_JSON);
    expect(resultado).toEqual({ kind: 'unavailable' });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });
});

describe('parseModelAttestation', () => {
  it('aceita o contrato completo', () => {
    expect(parseModelAttestation(RESPOSTA_ATESTACAO_VALIDA)).toEqual(RESPOSTA_ATESTACAO_VALIDA);
  });

  it('recusa valores que não são objecto ou têm campos em falta / tipo errado', () => {
    for (const entrada of [null, undefined, 123, 'str', [], false]) {
      expect(parseModelAttestation(entrada)).toBeNull();
    }
    expect(parseModelAttestation({ ...RESPOSTA_ATESTACAO_VALIDA, ok: 'true' })).toBeNull();
    expect(parseModelAttestation({ ...RESPOSTA_ATESTACAO_VALIDA, payload_is_model: 1 })).toBeNull();
    expect(
      parseModelAttestation({ ...RESPOSTA_ATESTACAO_VALIDA, declared_payload_digest_hex: 42 }),
    ).toBeNull();
    expect(parseModelAttestation({ ...RESPOSTA_ATESTACAO_VALIDA, error: 99 })).toBeNull();
    expect(parseModelAttestation({ ...RESPOSTA_ATESTACAO_VALIDA, link: { ok: true } })).toBeNull();
    expect(
      parseModelAttestation({
        ...RESPOSTA_ATESTACAO_VALIDA,
        link: { ...RESPOSTA_ATESTACAO_VALIDA.link, error: 7 },
      }),
    ).toBeNull();
    expect(
      parseModelAttestation({ ...RESPOSTA_ATESTACAO_VALIDA, attestation: { ok: true } }),
    ).toBeNull();
    expect(
      parseModelAttestation({
        ...RESPOSTA_ATESTACAO_VALIDA,
        attestation: { ...RESPOSTA_ATESTACAO_VALIDA.attestation, error: 7 },
      }),
    ).toBeNull();
  });
});

describe('pickGgufModelFile', () => {
  it('devolve `unavailable` fora do Tauri sem chamar o plugin de diálogo', async () => {
    mocks.isTauri.mockReturnValue(false);
    await expect(pickGgufModelFile()).resolves.toEqual({ kind: 'unavailable' });
    expect(mocks.open).not.toHaveBeenCalled();
  });

  it('abre diálogo filtrado para .gguf e devolve o caminho seleccionado', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockResolvedValue('/modelos/arkhe.gguf');

    const resultado = await pickGgufModelFile();
    expect(mocks.open).toHaveBeenCalledWith({
      multiple: false,
      directory: false,
      filters: [{ name: 'Modelo GGUF', extensions: ['gguf'] }],
    });
    expect(resultado).toEqual({ kind: 'selected', path: '/modelos/arkhe.gguf' });
  });

  it('devolve `cancelled` quando o diálogo é cancelado', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockResolvedValue(null);
    await expect(pickGgufModelFile()).resolves.toEqual({ kind: 'cancelled' });
  });

  it('devolve `failed` quando o plugin rejeita', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockRejectedValue(new Error('dialog blocked'));
    await expect(pickGgufModelFile()).resolves.toEqual({
      kind: 'failed',
      message: 'dialog blocked',
    });
  });
});

describe('verifyModelAttestation', () => {
  it('devolve `unavailable` fora do Tauri sem chamar `invoke`', async () => {
    mocks.isTauri.mockReturnValue(false);
    await expect(verifyModelAttestation(CAMINHO, '{}', '[]')).resolves.toEqual({
      kind: 'unavailable',
    });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('invoca `verify_model_attestation` com argumentos camelCase e devolve `verified`', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockResolvedValue(RELATORIO_LIGADO_VALIDO);

    const resultado = await verifyModelAttestation(CAMINHO, '{"a":1}', '["ff"]');
    expect(mocks.invoke).toHaveBeenCalledWith('verify_model_attestation', {
      path: CAMINHO,
      attestationJson: '{"a":1}',
      trustRootJson: '["ff"]',
    });
    expect(resultado).toEqual({ kind: 'verified', report: RELATORIO_LIGADO_VALIDO });
  });

  it('devolve `failed` quando o comando rejeita ou a forma diverge', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockRejectedValueOnce('ficheiro excede o limite');
    await expect(verifyModelAttestation(CAMINHO, '{}', '[]')).resolves.toEqual({
      kind: 'failed',
      message: 'ficheiro excede o limite',
    });

    mocks.invoke.mockResolvedValueOnce({ ok: true });
    const malformado = await verifyModelAttestation(CAMINHO, '{}', '[]');
    expect(malformado.kind).toBe('failed');
    if (malformado.kind === 'failed') {
      expect(malformado.message).toContain('forma declarada');
    }
  });
});

describe('parseModelAttestationReport', () => {
  it('aceita link=null e declared_payload_digest_hex=null quando atestação não interpretou', () => {
    const parsed = parseModelAttestationReport({
      ...RELATORIO_LIGADO_VALIDO,
      ok: false,
      declared_payload_digest_hex: null,
      link: null,
      payload_is_model: false,
      error: 'entrada: JSON inválido',
    });
    expect(parsed).not.toBeNull();
    expect(parsed?.link).toBeNull();
    expect(parsed?.declared_payload_digest_hex).toBeNull();
  });

  it('recusa objectos com tipos inválidos', () => {
    expect(parseModelAttestationReport(null)).toBeNull();
    expect(
      parseModelAttestationReport({ ...RELATORIO_LIGADO_VALIDO, link: { ok: 'yes' } }),
    ).toBeNull();
    expect(
      parseModelAttestationReport({ ...RELATORIO_LIGADO_VALIDO, attestation: null }),
    ).toBeNull();
  });
});
