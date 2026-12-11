/**
 * Exemplos estáticos (seguros para o navegador) de uma atestação Ed25519 +
 * árvore Merkle RFC 6962 válida e do respectivo trust root.
 *
 * Os valores correspondem exactamente à fixture determinística em
 * `verify-adapter.test.ts` (sementes 1, 2 e 3; 5 folhas `artifact-0..4`,
 * índice 2, limiar de quórum 2), mas sem importar `node:crypto`, mantendo o
 * bundle Vite do navegador autónomo.
 */
export const VALID_SAMPLE_TRUST_ROOT_JSON =
  '["8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394","ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1"]';

export const VALID_SAMPLE_ATTESTATION_JSON =
  '{"payload_b64":"YXJ0aWZhY3QtMg==","payload_sha256_hex":"65b52ff3986b5ad33bd0ebdb49a989113e42ea761a96a4558f6644f86c8b582f","merkle_leaf_index":2,"merkle_tree_size":5,"merkle_proof_hex":"becfbcf8a704367cbcb73dd76b3ac105e40835e91a691bbf8299bdfd5bc73049f32a603bcb58c6dbb9975c8e98e99a2e756f51bdc6a66ac5b77f8d943a4b63e2599175f66b821592b5c6ab769fb78b42524f0a9403273b2de637d1dba391f294","merkle_root_hex":"11af27c06275b78daa373a061fb32d480d7a3f58cdc18d32fdea7de04ebf8a42","signer_public_key_hex":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","signature_hex":"df9eb015e5bc165a07ac366e4959b9d412a03d02f842f626adc44d1c809835b41e6762bc24d7cddab44c73cc11b27f14c4c0a87698a8e3ade2cf598847e1f60f","witnesses":[{"public_key_hex":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394","signature_hex":"1abf9c1f0a7da29d152c2732c3b4473e664548bce831611d9df07a244a1ea39725575ead5a3823b46dda097beda10d719220537c6a71b737c52c79c30621320b"},{"public_key_hex":"ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1","signature_hex":"6b89f6e614213edf681f6d57a09d9ead445dcf73983a89ba2a8dc7f9492e2375f966144de257219525524f6ad7e17f091e9fecc024487bd46c06cce061022b0f"}],"quorum_threshold":2}';

const HEX_RE = /^[0-9a-fA-F]+$/;

function flipFirstHexByte(value: unknown): string | null {
  if (
    typeof value !== 'string' ||
    value.length < 2 ||
    value.length % 2 !== 0 ||
    !HEX_RE.test(value)
  ) {
    return null;
  }
  const firstByte = Number.parseInt(value.slice(0, 2), 16) ^ 0x01;
  return firstByte.toString(16).padStart(2, '0') + value.slice(2);
}

function parseAttestationRecord(attestationJson: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(attestationJson);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Indica se o JSON fornecido é um objecto de atestação com `merkle_proof_hex`
 * ou `signature_hex` em hexadecimal válido que possa ser adulterado no local.
 */
export function canTamperAttestationJson(attestationJson: string): boolean {
  const record = parseAttestationRecord(attestationJson);
  if (record === null) return false;
  return (
    flipFirstHexByte(record.merkle_proof_hex) !== null ||
    flipFirstHexByte(record.signature_hex) !== null
  );
}

/**
 * Inverte um bit no primeiro byte de `merkle_proof_hex` (para falhar apenas o
 * estágio de inclusão Merkle) ou, na sua ausência, no primeiro byte de
 * `signature_hex`. Se o JSON de entrada estiver malformado ou não tiver nenhum
 * dos dois campos em hex válido, recorre ao exemplo válido embutido.
 */
export function tamperAttestationJson(attestationJson: string): string {
  const record = parseAttestationRecord(attestationJson);
  if (record !== null) {
    const tamperedProof = flipFirstHexByte(record.merkle_proof_hex);
    if (tamperedProof !== null) {
      return JSON.stringify({ ...record, merkle_proof_hex: tamperedProof });
    }
    const tamperedSignature = flipFirstHexByte(record.signature_hex);
    if (tamperedSignature !== null) {
      return JSON.stringify({ ...record, signature_hex: tamperedSignature });
    }
  }
  return tamperAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
}
