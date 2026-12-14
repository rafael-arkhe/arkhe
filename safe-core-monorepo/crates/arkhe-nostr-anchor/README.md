# arkhe-nostr-anchor

FI-032 — Raízes de identidade Nostr: cálculo real de `event-id` canônico NIP-01 e assinatura real Schnorr BIP-340 (`k256`), ancorando um `arkhe_identity::Gdid` em um evento de raiz de identidade no formato Nostr.

## Status

7/7 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

`NostrIdentity::sign_event`/`verify_event` (uso geral, qualquer `kind` — `root_identity`/`verify_root_event` são invólucros finos sobre eles) foram adicionados para dar suporte aos eventos de autorização BUD-01 de `arkhe-blossom` (`kind 24242`), que exigem assinatura Nostr real, mas não são eventos de raiz de identidade.

## O que realmente existe aqui

- **`NostrIdentity`** — um par de chaves real secp256k1/BIP-340 (`k256::schnorr`). Separado das chaves híbridas de identidade Ed25519 + ML-DSA-65 deste workspace (`arkhe-crypto-pqc`) — o formato wire do Nostr exige especificamente chaves secp256k1 x-only; não existe conversão válida a partir de uma curva/esquema não relacionado.
- **`compute_event_id`** — a regra real do NIP-01: `sha256(canonical_json([0, pubkey, created_at, kind, tags, content]))`. Usa o serializador compacto (não formatado) do `serde_json`, que não produz espaços entre tokens nem escapa bytes não ASCII — atendendo aos requisitos de serialização da especificação sem escape JSON manual.
- **`root_identity`/`verify_root_event`** — constrói um `NostrEvent` cujo `content` contém os bytes do `Gdid` em hexadecimal (um compromisso real de dados, não uma descrição dele) e cujo `sig` é uma assinatura BIP-340 genuína de 64 bytes sobre `id`. `verify_root_event` recalcula `id` primeiro a partir dos demais campos do evento (capturando adulteração em qualquer campo, inclusive `id`) e depois valida `sig` contra ele.

### Um stub anterior real, para contraste

Um protótipo anterior não relacionado em outro ponto desta árvore (`arkhe-os/libs/nostr`) calculava IDs de evento via SHA3-256 (a especificação NIP-01 exige SHA-256) e fixava `sig: "0".repeat(128)` — nunca uma assinatura real — e `NostrRelay::connect`/`publish` nunca abria um socket, apenas marcava um booleano e imprimia. Este crate é uma implementação do zero, fiel à especificação da camada de eventos/assinaturas, não um porte daquele código, e não inclui cliente de relay — veja abaixo.

## O que explicitamente não está aqui

- **Sem cliente de relay.** Sem conexão WebSocket, sem métodos `connect`/`publish`. Este crate produz e verifica eventos NIP-01 reais e conformes à especificação; enviá-los a um relay é uma preocupação de transporte distinta, deliberadamente fora de escopo — seguindo o precedente de `arkhe-network` de não abrir sockets reais (veja o README daquele crate).
- **Não é um cliente Nostr de propósito geral.** Sem assinaturas de relay, sem outros tipos de eventos NIP-01 além do tipo de raiz de identidade definido aqui, e sem suporte a NIP-05/NIP-19 (codificação bech32 `npub`/`nsec`).
