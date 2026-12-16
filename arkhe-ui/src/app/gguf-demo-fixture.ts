/**
 * Modelo GGUF v3 embutido de demonstração (374 bytes) com atestação Ed25519
 * assinada, prova de inclusão Merkle RFC 6962 e quórum de 2 testemunhas.
 *
 * Permite testar todo o pipeline de inspeção em streaming e verificação
 * criptográfica GGUF no navegador com um clique, 100% offline.
 */

export const DEMO_GGUF_FILENAME = 'arkhe-demo-tiny-1m.gguf';

export const DEMO_GGUF_MODEL_BASE64 =
  'R0dVRgMAAAAEAAAAAAAAAAYAAAAAAAAAFAAAAAAAAABnZW5lcmFsLmFyY2hpdGVjdHVyZQgAAAAFAAAAAAAAAGxsYW1hDAAAAAAAAABnZW5lcmFsLm5hbWUIAAAAGQAAAAAAAABBcmtoZSBEZW1vIFRpbnktMU0gUTRfS19NEQAAAAAAAABnZW5lcmFsLmZpbGVfdHlwZQQAAAAPAAAAFAAAAAAAAABsbGFtYS5jb250ZXh0X2xlbmd0aAQAAAAAEAAAEQAAAAAAAABnZW5lcmFsLnF1YW50aXplZAcAAAABDAAAAAAAAABnZW5lcmFsLnRhZ3MJAAAACAAAAAMAAAAAAAAABQAAAAAAAABhcmtoZQQAAAAAAAAAZGVtbxAAAAAAAAAAb2ZmbGluZS12ZXJpZmllZFpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=';

export const DEMO_GGUF_DIGEST_HEX =
  '1335f19a7066b35d3622ea4e1acb14695733a5ff8637a539b2d60b2b61cb22d3';

export const DEMO_GGUF_ATTESTATION_JSON = JSON.stringify(
  {
    payload_b64: DEMO_GGUF_MODEL_BASE64,
    payload_sha256_hex: DEMO_GGUF_DIGEST_HEX,
    merkle_leaf_index: 0,
    merkle_tree_size: 1,
    merkle_proof_hex: '',
    merkle_root_hex: 'a3fa766b44fe7a9c09b0b7eb0b56d0da84f480172ff745b93bf9c4036a85efcd',
    signer_public_key_hex: 'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737',
    signature_hex:
      '97640ce3c80fe94af30c45a247cfdba9d9ef0d27c5bbc19300612a5651ae24341870d4d23af947d2df4201303a5b7c3c4007a443a844f293e0cd7a177082270e',
    witnesses: [
      {
        public_key_hex: 'a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0',
        signature_hex:
          '4cd3385eb4bdf3a0a35319c3acaf619a473558085d394dc0b230c07082f5da0b1316cde4e1fea029fde0cedc0117fc330c3f977e625965aab6a564690231c60d',
      },
      {
        public_key_hex: '17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce',
        signature_hex:
          '20bc6e6e0dd7bf0440bb11216bc7a981f94db2579d539d4a68ab3c92d5c484a7275db18074a47f112858dce5dbf0531f99648c9a499692665890819a22302e02',
      },
    ],
    quorum_threshold: 2,
  },
  null,
  2,
);

export const DEMO_GGUF_TRUST_ROOT_JSON = JSON.stringify(
  [
    'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737',
    'a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0',
    '17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce',
  ],
  null,
  2,
);

function decodeBase64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Devolve os bytes crus do modelo GGUF v3 de demonstração. */
export function getDemoGgufBytes(): Uint8Array<ArrayBuffer> {
  return decodeBase64ToBytes(DEMO_GGUF_MODEL_BASE64);
}

/** Cria um objeto `File` (ou `Blob` em ambientes sem `File`) para streaming no navegador. */
export function createDemoGgufFile(): File | Blob {
  const bytes = getDemoGgufBytes();
  if (typeof File !== 'undefined') {
    return new File([bytes], DEMO_GGUF_FILENAME, { type: 'application/octet-stream' });
  }
  return new Blob([bytes], { type: 'application/octet-stream' });
}
