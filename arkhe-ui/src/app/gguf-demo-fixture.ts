/**
 * Fixture estática (100% local e segura para o navegador) de um arquivo GGUF v3
 * válido (`arkhe-sample-tiny-v3.gguf`, 190 bytes) acompanhado de sua atestação
 * Ed25519 + árvore Merkle RFC 6962 com quórum 2-de-3 assinada pelas mesmas
 * chaves determinísticas (sementes 1, 2 e 3) de `VALID_SAMPLE_TRUST_ROOT_JSON`.
 */
import { VALID_SAMPLE_TRUST_ROOT_JSON } from './sample-fixtures';

export const SAMPLE_GGUF_FILENAME = 'arkhe-sample-tiny-v3.gguf';

export const SAMPLE_GGUF_BASE64 =
  'R0dVRgMAAAAAAAAAAAAAAAQAAAAAAAAAFAAAAAAAAABnZW5lcmFsLmFyY2hpdGVjdHVyZQgAAAAFAAAAAAAAAGxsYW1hDAAAAAAAAABnZW5lcmFsLm5hbWUIAAAAFAAAAAAAAABhcmtoZS1zYW1wbGUtdGlueS12MxQAAAAAAAAAbGxhbWEuY29udGV4dF9sZW5ndGgEAAAAABAAABEAAAAAAAAAZ2VuZXJhbC5maWxlX3R5cGUEAAAAAgAAAA==';

export const SAMPLE_GGUF_TRUST_ROOT_JSON = VALID_SAMPLE_TRUST_ROOT_JSON;

export const SAMPLE_GGUF_ATTESTATION_JSON =
  '{"payload_b64":"R0dVRgMAAAAAAAAAAAAAAAQAAAAAAAAAFAAAAAAAAABnZW5lcmFsLmFyY2hpdGVjdHVyZQgAAAAFAAAAAAAAAGxsYW1hDAAAAAAAAABnZW5lcmFsLm5hbWUIAAAAFAAAAAAAAABhcmtoZS1zYW1wbGUtdGlueS12MxQAAAAAAAAAbGxhbWEuY29udGV4dF9sZW5ndGgEAAAAABAAABEAAAAAAAAAZ2VuZXJhbC5maWxlX3R5cGUEAAAAAgAAAA==","payload_sha256_hex":"ad8b14728a8432b46013525ef47e1a0bae27859eff1ae46208f9ebe61b518327","merkle_leaf_index":0,"merkle_tree_size":1,"merkle_proof_hex":"","merkle_root_hex":"ea103b2d7485c97f9fc97845e353aeeb96845d0bef4fb67b87589c719153c0f9","signer_public_key_hex":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","signature_hex":"b5a3e4cc319de5eff6f9d56d6267b25da870eaa591b3ebb3f50d2591a8b91007584074190377670a28b8ded613b9ea28b105e81e02d5691e6b8e57efc44e1e0e","witnesses":[{"public_key_hex":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394","signature_hex":"3aac18dad3eaeb2eb7571818acc7161054a8c7a61130aa3e0432dcf6fcff516b7d7770560c1fc682d4441c8fe33855ebd9fbeda0b527f829c70bceae7ecfb207"},{"public_key_hex":"ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1","signature_hex":"586b2cd4335c35784d5632cac35ac6e1d084fd73e35557fcb85271962d429fcb3e0c852dc0f6854d7cac4033fc6df46948de9d088e314e2a10db13788ae2f903"}],"quorum_threshold":2}';

/**
 * Decodifica os bytes do modelo GGUF v3 de exemplo em um novo `Uint8Array`.
 */
export function getSampleGgufBytes(): Uint8Array {
  const binary = globalThis.atob(SAMPLE_GGUF_BASE64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Cria um objeto `File` local para o modelo GGUF v3 de exemplo (zero chamadas de rede).
 */
export function createSampleGgufFile(): File {
  const bytes = getSampleGgufBytes();
  const buffer = bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
  return new File([buffer], SAMPLE_GGUF_FILENAME, {
    type: 'application/octet-stream',
  });
}
