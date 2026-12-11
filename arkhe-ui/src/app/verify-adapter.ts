/**
 * A fronteira com o WASM — **o único módulo da app que sabe que existe um
 * WebAssembly** (`crates/arkhe-verify-wasm`, alvo `web`) e o único que sabe
 * onde ele vive no disco. O resto da app fala só com `VerifyApi`.
 *
 * O artefacto consumido é o `pkg-web` (wasm-bindgen `--target web`), não o
 * `pkg/` (`--target nodejs`): o glue `web` é o que um navegador carrega — tem
 * `init`/`initSync` e resolve o `.wasm` por `import.meta.url`, que é o que faz
 * o Vite emitir o binário como asset no build de app.
 *
 * Como (re)gerar o artefacto, a partir da raiz de `safe-core-monorepo`:
 *
 *     cargo build --release --target wasm32-unknown-unknown -p arkhe-verify-wasm
 *     wasm-bindgen --target web --out-dir crates/arkhe-verify-wasm/pkg-web \
 *       target/wasm32-unknown-unknown/release/arkhe_verify_wasm.wasm
 *
 * (`pkg-web/` é artefacto de build e não entra no git.)
 *
 * # Esta fronteira é uma de duas
 *
 * A outra é o [`gguf-adapter`](./gguf-adapter.ts), que fala com o **processo
 * Rust** (o comando `inspect_gguf_model` do casco Tauri) e não com o WASM. São
 * módulos separados e não um só porque as duas fronteiras têm disponibilidade
 * diferente — esta funciona no navegador **e** dentro do Tauri; a outra só
 * dentro do Tauri — e porque o contrato desta ("o único módulo que sabe que
 * existe um WebAssembly") deixaria de ser verdade se aqui se soubesse também de
 * um processo nativo opcional. O cabeçalho do `gguf-adapter` detalha os quatro
 * eixos em que divergem.
 *
 * O que é comum aos dois: nenhum deles reimplementa verificação. Ambos delegam
 * no mesmo core (`arkhe-verify`), por cascas diferentes — "um core, duas
 * cascas".
 */
import initVerifyGlue, {
  initSync,
  validate_trust_root,
  verify_attestation,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js';

/** O relatório que `verify_attestation` devolve, já interpretado. */
export interface AttestationReport {
  ok: boolean;
  sha256: boolean;
  signature: boolean;
  inclusion: boolean;
  quorum: boolean;
  error: string | null;
}

/** O resultado da validação de um trust root delegada ao `TrustRoot::parse` em WASM. */
export interface TrustRootValidation {
  ok: boolean;
  keyCount: number;
  fingerprints: string[];
  error: string | null;
}

/** O que a app pode pedir ao verificador. */
export interface VerifyApi {
  /**
   * Confere uma atestação completa contra um trust root.
   *
   * Não lança sobre entradas não confiáveis: uma atestação (ou um trust root)
   * malformada devolve um relatório com `ok: false` e a causa em `error`.
   */
  verifyAttestation(attestationJson: string, trustRootJson: string): AttestationReport;

  /**
   * Valida um trust root JSON através de `TrustRoot::parse` no módulo WASM.
   *
   * Não lança sobre entradas malformadas: devolve `ok: false` com a causa em
   * `error` e `keyCount: 0`.
   */
  validateTrustRoot(trustRootJson: string): TrustRootValidation;
}

/**
 * Interpreta o relatório JSON.
 *
 * O crate garante a forma do relatório, mas isto é uma fronteira com um
 * módulo compilado: os campos são estreitados em vez de assumidos, para que
 * uma divergência apareça como campo `false` — e não como um objecto com
 * campos `undefined` a propagar-se pela UI.
 */
export function parseReport(reportJson: string): AttestationReport {
  const value = JSON.parse(reportJson) as Partial<Record<keyof AttestationReport, unknown>>;
  return {
    ok: value.ok === true,
    sha256: value.sha256 === true,
    signature: value.signature === true,
    inclusion: value.inclusion === true,
    quorum: value.quorum === true,
    error: typeof value.error === 'string' ? value.error : null,
  };
}

/** Interpreta o relatório JSON devolvido por `validate_trust_root`. */
export function parseTrustRootValidation(validationJson: string): TrustRootValidation {
  const value = JSON.parse(validationJson) as Partial<{
    ok: unknown;
    key_count: unknown;
    fingerprints: unknown;
    error: unknown;
  }>;
  return {
    ok: value.ok === true,
    keyCount:
      typeof value.key_count === 'number' && Number.isFinite(value.key_count) ? value.key_count : 0,
    fingerprints: Array.isArray(value.fingerprints)
      ? value.fingerprints.filter((item): item is string => typeof item === 'string')
      : [],
    error: typeof value.error === 'string' ? value.error : null,
  };
}

function api(): VerifyApi {
  return {
    verifyAttestation: (attestationJson, trustRootJson) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    validateTrustRoot: (trustRootJson) =>
      parseTrustRootValidation(validate_trust_root(trustRootJson)),
  };
}

/**
 * Inicializa o verificador a partir dos bytes do módulo.
 *
 * Síncrono e sem `fetch`: é o caminho que os testes usam (o `.wasm` lido do
 * disco) e o que um embed sem bundler usaria. Passa pelo **mesmo** glue e
 * devolve o **mesmo** `VerifyApi` que o [`loadVerify`] — não é um mock nem
 * uma segunda implementação.
 */
export function initVerifyFromBytes(bytes: BufferSource | WebAssembly.Module): VerifyApi {
  initSync({ module: bytes });
  return api();
}

let pendingVerify: Promise<VerifyApi> | null = null;

/**
 * Inicializa o verificador pelo caminho do navegador: o `init` assíncrono do
 * glue, que resolve o `.wasm` a partir de `import.meta.url` — o Vite
 * transforma isso num asset do build. É esta a entrada que a app usa.
 *
 * Partilha a mesma `Promise` em voo entre todos os chamadores concorrentes ou
 * repetidos (por exemplo, chamada antecipada em `main.tsx` e `useEffect` sob
 * `<StrictMode>`), evitando múltiplos fetches e compilações. Em caso de falha,
 * limpa a cache para permitir novas tentativas.
 */
export function loadVerify(): Promise<VerifyApi> {
  if (pendingVerify === null) {
    const promise = (async () => {
      await initVerifyGlue();
      return api();
    })().catch((error: unknown) => {
      if (pendingVerify === promise) {
        pendingVerify = null;
      }
      throw error;
    });
    pendingVerify = promise;
  }
  return pendingVerify;
}
