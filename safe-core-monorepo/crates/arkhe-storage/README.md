# arkhe-storage

FI-032 — armazenamento endereçado por conteúdo para artefatos produzidos por agentes: criptografia convergente CHK, objetos fragmentados verificados por Merkle e encapsulamento ML-KEM-1024 de uma `ChkKey` para compartilhar um objeto armazenado com um agente destinatário específico.

## Status

16/16 testes aprovados (`chk`: 12, `encapsulation`: 4). Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## Proveniência

`chk.rs` foi portado de `arkhe-workspace-v5/arkhe/crates/arkhe-storage` — um workspace Cargo irmão, não relacionado, com sua própria implementação real e testada (12/12). Esta é a primeira vez que esse código é verificado por tipos e testado como parte de `safe-core-monorepo`. Seu `Cargo.toml` declarava `arkhe-core`/`arkhe-identity` como dependências que o código nunca usava (confirmado pela leitura completa do fonte) — removidas aqui em vez de carregadas como peso morto.

`encapsulation.rs` é novo.

## O que realmente existe aqui

- **`chk.rs`** — `chk_encode`/`chk_decode` (CHK convergente: a chave é `hash(plaintext)`, de modo que conteúdo idêntico deduplica naturalmente), `ChunkStore`/`InMemoryStore` (rejeita escrita cujo endereço declarado não coincida com o hash do texto cifrado), `merkle_root` (determinístico, sensível à ordem e ao valor), `store_object`/`load_object` (fragmenta, cifra, armazena e — ao carregar — reverifica a raiz Merkle antes de retornar qualquer byte).
- **`encapsulation.rs`** (FI-032, novo) — `encapsulate_chk_key`/`decapsulate_chk_key`: envolve uma `ChkKey` de 32 bytes em um texto cifrado AEAD ChaCha20-Poly1305, cifrado com chave simétrica derivada via HKDF a partir de um segredo compartilhado ML-KEM-1024 (FIPS 203) encapsulado para a chave pública de um destinatário específico (módulo `kem` de `arkhe-crypto-pqc`). Apenas o detentor da chave de desencapsulamento correspondente consegue recuperar a `ChkKey`. O nonce AEAD é derivado (via SHA-256) do texto cifrado KEM em vez de adicionar uma nova dependência de CSPRNG — seguro porque `try_encaps` sorteia aleatoriedade interna nova a cada chamada, tornando o texto cifrado KEM (e, portanto, o nonce derivado) único por encapsulamento; `two_encapsulations_of_the_same_key_use_different_kem_ciphertexts_and_nonces` confirma isso diretamente em vez de apenas afirmá-lo em comentário.

Construir isso exigiu uma peça real que antes faltava em `arkhe-crypto-pqc`: `KemKeypair::encaps_key_bytes` permitia serializar *sua própria* chave pública para enviar a outra parte, mas não havia como reconstruir a chave pública de um *destinatário* a partir dos bytes recebidos — todos os chamadores anteriores já possuíam um `KemKeypair` em memória. Foi adicionada `arkhe_crypto_pqc::kem::encaps_key_from_bytes` (com teste próprio de ida e volta) para fechar essa lacuna.

## Limites criptográficos (declarados, não ocultos)

- O fluxo de chaves de `chk.rs` é determinístico (modo contador SHA-256) — **não é AEAD**. Não há verificação de integridade baseada em MAC para armazenamento local em repouso usando apenas `chk.rs`; `ChunkStore::put` rejeita apenas divergência entre endereço e texto cifrado, e `load_object` rejeita apenas uma raiz Merkle adulterada. `encapsulation.rs` adiciona AEAD real, mas apenas no caminho de compartilhamento de chave entre agentes — não altera retroativamente o armazenamento/leitura local de chunks via `chk.rs`.
- A `ChkKey` convergente *deve* ser derivável por qualquer um que já possua o texto claro — é isso que viabiliza a deduplicação. Ela não é um segredo em relação ao texto claro; `encapsulation.rs` a protege apenas *em trânsito* para um destinatário que ainda não possui o texto claro.

## O que explicitamente não está aqui

- **Sem transporte P2P, sem E/S de rede.** Este crate trata apenas de modelo de dados e criptografia. Veja o módulo `chunk_share` de `arkhe-network` para o protocolo de troca em nível de mensagem construído sobre isso — que tampouco é uma camada de sockets/transporte ativa (veja o README daquele crate).
- **Sem armazenamento persistente em disco.** `InMemoryStore` é a única implementação de `ChunkStore` aqui; uma implantação real precisaria de uma implementação em disco ou banco de dados para o mesmo trait.
