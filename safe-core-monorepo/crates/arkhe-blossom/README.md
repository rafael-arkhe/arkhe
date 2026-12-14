# arkhe-blossom

Suporte ao protocolo Blossom (BUD-01): armazenamento de blobs endereçados por SHA-256 e autorização baseada em eventos Nostr (`kind 24242`), construído sobre `arkhe-storage::ChunkStore` e `arkhe-nostr-anchor`.

## Status

9/9 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## Proveniência

Nada semelhante a uma implementação real de Blossom existia neste monorepo antes deste crate — confirmado por uma pesquisa dedicada antes de escrever qualquer código: zero ocorrências de "Blossom" em código, documentação ou catálogo em toda a árvore. Trata-se de trabalho novo construído diretamente sobre o modelo de dados da especificação BUD-01, não um porte de código anterior.

## O que realmente existe aqui

- **`BlossomStore<S: ChunkStore>`** — armazenamento simples de blobs endereçados por SHA-256. Deliberadamente **não** construído sobre a codificação convergente CHK de `arkhe_storage::chk`: blobs Blossom são endereçados pelo hash de seus próprios bytes em texto claro, sem camada de criptografia — é isso que os torna recuperáveis por qualquer pessoa que conheça o hash, conforme o modelo de hospedagem pública do BUD-01. A validação existente de endereço/hash em `ChunkStore::put` (`sha256(bytes) == address`) já garante exatamente esse invariante, portanto `BlossomStore` é um invólucro fino, não uma nova lógica de armazenamento — confirmado por `blossom_store_address_is_the_real_sha256_of_the_blob`.
- **`build_authorization` / `verify_authorization`** — eventos Nostr reais de tipo `24242`: IDs de evento NIP-01 reais e assinaturas BIP-340 reais (via `arkhe-nostr-anchor`, sem placeholders), carregando tags `t` (verbo), `expiration` e opcionalmente `x` (escopo de hash de blob) conforme BUD-01. `verify_authorization` verifica, em ordem: validade da assinatura/ID (`arkhe_nostr_anchor::verify_event`), tipo do evento, correspondência do verbo, expiração e — caso a autorização restrinja blobs específicos via tags `x` — se o blob solicitado está coberto. Uma autorização sem tags `x` não tem escopo restrito e cobre qualquer blob para seu verbo (modelo do BUD-01 para operações de conta inteira como `list`), confirmado por `unscoped_authorization_covers_any_blob`.

Construir isso exigiu uma adição pequena e real em `arkhe-nostr-anchor`: aquele crate antes expunha apenas assinatura de eventos de raiz de identidade (`root_identity`, específica de GDID); eventos de autorização Blossom precisavam de assinatura genérica de eventos sob a mesma identidade, então foi adicionado `NostrIdentity::sign_event(created_at, kind, tags, content)` e `root_identity` foi refatorado como um invólucro fino ao redor dele (sem lógica de assinatura duplicada). `arkhe_nostr_anchor::verify_root_event` já era totalmente genérico — nada nele assumia o formato de um evento de raiz de identidade — portanto é reutilizado diretamente (por meio do alias `verify_event`, adicionado para clareza nos pontos de chamada fora do contexto de raiz de identidade).

## O que explicitamente não está aqui

- **Sem servidor ou cliente HTTP.** BUD-01 é fundamentalmente uma API HTTP (`GET`/`HEAD`/`PUT`/`DELETE` em um servidor Blossom, com o evento de autorização transportado no cabeçalho `Authorization`). Este crate implementa a camada de protocolo/modelo de dados subjacente a tal servidor ou cliente — não o transporte em si — seguindo o precedente estabelecido (`arkhe-network` também não abre sockets; veja seu README).
- **Sem descoberta/espelhamento de blobs em relays** (redundância multisservidor no estilo BUD-03/BUD-04) — escopo de armazenamento único.
- **Sem integração com a criptografia CHK ou encapsulamento de chaves ML-KEM de `arkhe-storage`.** O modelo de endereçamento do Blossom (texto claro, recuperável publicamente por hash) e o do CHK (criptografado de forma convergente, exigindo chave para decifrar) são dois modelos deliberadamente separados neste workspace — combiná-los (ex.: enviar texto cifrado CHK a um servidor Blossom e compartilhar a chave via `arkhe-storage::encapsulation`) é um próximo passo plausível, não tentado aqui.
