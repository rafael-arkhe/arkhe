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
  verify_attestation,
  verify_consistency,
  verify_mmr_consistency,
  verify_rekor_set,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js';

/** Suíte criptográfica suportada pelo verificador WASM. */
export type CryptoSuite = 'v1-classic' | 'v2-pqc';

/** O relatório que `verify_attestation` devolve, já interpretado. */
export interface AttestationReport {
  suite: CryptoSuite;
  ok: boolean;
  sha256: boolean;
  signature: boolean;
  inclusion: boolean;
  quorum: boolean;
  consistency: boolean | null;
  set: boolean | null;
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
  /** Confere uma prova de consistência RFC 6962 entre dois tamanhos de árvore. */
  verifyConsistency?(
    firstSize: bigint,
    secondSize: bigint,
    firstRootHex: string,
    secondRootHex: string,
    proofHex: string,
  ): boolean;
  /** Confere uma prova de consistência MMR (BLAKE3) em JSON. */
  verifyMmrConsistency?(
    firstSize: bigint,
    secondSize: bigint,
    firstRootHex: string,
    secondRootHex: string,
    proofJson: string,
  ): boolean;
  /** Confere um Rekor `signedEntryTimestamp` (SET) em JSON contra o trust root. */
  verifyRekorSet?(setJson: string, trustRootJson: string): boolean;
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
  const suiteValid = value.suite === 'v1-classic' || value.suite === 'v2-pqc';
  const suite: CryptoSuite = value.suite === 'v2-pqc' ? 'v2-pqc' : 'v1-classic';
  const consistency = typeof value.consistency === 'boolean' ? value.consistency : null;
  const set = typeof value.set === 'boolean' ? value.set : null;
  return {
    suite,
    ok: suiteValid && value.ok === true,
    sha256: value.sha256 === true,
    signature: value.signature === true,
    inclusion: value.inclusion === true,
    quorum: value.quorum === true,
    consistency,
    set,
    error: typeof value.error === 'string' ? value.error : null,
  };
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    return new Uint8Array([0xff]); // non-multiple of 32 bytes -> fails closed in WASM
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function api(): VerifyApi {
  return {
    verifyAttestation: (attestationJson, trustRootJson) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    verifyConsistency: (firstSize, secondSize, firstRootHex, secondRootHex, proofHex) =>
      verify_consistency(firstSize, secondSize, firstRootHex, secondRootHex, hexToBytes(proofHex)),
    verifyMmrConsistency: (firstSize, secondSize, firstRootHex, secondRootHex, proofJson) =>
      verify_mmr_consistency(firstSize, secondSize, firstRootHex, secondRootHex, proofJson),
    verifyRekorSet: (setJson, trustRootJson) => verify_rekor_set(setJson, trustRootJson),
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
