/**
 * Fixture determinística e criptograficamente válida para o botão
 * "Carregar exemplo" da interface de verificação de atestações.
 *
 * Construída com chaves Ed25519 determinísticas (sementes 11, 12, 13), árvore
 * Merkle RFC 6962 de 5 folhas (índice 2) e quórum de 2 testemunhas distintas.
 * Não contém segredos reais — serve para exercitar o pipeline WASM de ponta a
 * ponta sem obrigar o utilizador a colar JSON manualmente na primeira visita.
 */
export const SAMPLE_ATTESTATION_JSON = JSON.stringify(
  {
    payload_b64: 'YXJraGUtc2FtcGxlLWFydGlmYWN0LTI=',
    payload_sha256_hex: 'ffc604fe0e36387eeb64a2726c42265345d04de9eb4eabccad7386c6228e1cf4',
    merkle_leaf_index: 2,
    merkle_tree_size: 5,
    merkle_proof_hex:
      '4a2234b2fabb87dcfeab13a77f7d37ea382ed797c5983560867e60195fc1cd3988bef39d565974a8197c130f254b35d0a8d28a78ff3e8ec51ceb3595619bf91402d33c36a0118ee87ae138f3a1c40d361bab99a405bb936a446c6957cefee334',
    merkle_root_hex: '5c2d62eaf416c6eae7cc3eb92ee99e1ceca7a51a7d1780781658ce7af917f79f',
    signer_public_key_hex: '66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a',
    signature_hex:
      '46ba7f706563a1b4fd813a7aacbe28092e839fe8d2588edd22e2d7b38840b0fe9c1d91c373897ef1a3cd235105d3f37592ba5767abe052ff7a26a5ee6d33a401',
    witnesses: [
      {
        public_key_hex: '0b513ad9b4924015ca0902ed079044d3ac5dbec2306f06948c10da8eb6e39f2d',
        signature_hex:
          '74da2262ef9f0da4f6b9d545e4975b02df5199a0eaefe66c97e86c1f367dbcbcda1544f49894e0a63269c0cf5e7b2cc4a1789cf0dfb49cf78e0f81c6b47afb0b',
      },
      {
        public_key_hex: '91a28a0b74381593a4d9469579208926afc8ad82c8839b7644359b9eba9a4b3a',
        signature_hex:
          '63e82d399a723bed1a1e778c687c4c3edc6a49e022178d3d115bed6146eef123bc47a1328b9eff37a936f04ec15acee1305a3d48b1860f0784cdeb597789ca04',
      },
    ],
    quorum_threshold: 2,
  },
  null,
  2,
);

export const SAMPLE_TRUST_ROOT_JSON = JSON.stringify(
  [
    '66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a',
    '0b513ad9b4924015ca0902ed079044d3ac5dbec2306f06948c10da8eb6e39f2d',
    '91a28a0b74381593a4d9469579208926afc8ad82c8839b7644359b9eba9a4b3a',
  ],
  null,
  2,
);
