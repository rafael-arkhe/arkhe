/**
 * Pacote demo.ovb v2 real assinado com ML-DSA-65 (FIPS 204), BLAKE3, CBOR
 * determinístico (RFC 8949) e MMR, gerado por arkhe-cli export-ovb --receipts 12 --seed 2026.
 * Empacotado como ativo binário estático (`?url`) para verificação 100% offline
 * sem inflar o bundle JS inicial com base64.
 */
import demoOvbUrl from './assets/demo.ovb?url';

export const DEMO_OVB_FILENAME = 'demo.ovb';

let cachedBytesPromise: Promise<Uint8Array> | null = null;

/**
 * Carrega os bytes brutos do pacote `demo.ovb` de forma assíncrona.
 * - Em navegador e Tauri desktop: busca o ativo local empacotado pelo Vite (`fetch` + `arrayBuffer`).
 * - Em testes Vitest (jsdom): lê diretamente do disco via `node:fs` (eliminado do bundle de produção).
 */
export async function loadDemoOvbBytes(): Promise<Uint8Array> {
  if (cachedBytesPromise === null) {
    cachedBytesPromise = (async () => {
      if (import.meta.env.VITEST) {
        const [{ readFileSync }, { resolve }] = await Promise.all([
          import('node:fs'),
          import('node:path'),
        ]);
        const assetPath = resolve(import.meta.dirname, 'assets/demo.ovb');
        return new Uint8Array(readFileSync(assetPath));
      }

      const response = await fetch(demoOvbUrl);
      if (!response.ok) {
        throw new Error(`Falha ao carregar ${DEMO_OVB_FILENAME} (HTTP ${response.status})`);
      }
      return new Uint8Array(await response.arrayBuffer());
    })().catch((error: unknown) => {
      cachedBytesPromise = null;
      throw error;
    });
  }

  const bytes = await cachedBytesPromise;
  return bytes.slice();
}
