# arkhe-evidence

FI-011/FI-017 — log de evidências encadeado por hash e resistente a adulteração.

Cada `EvidenceRecord` carrega **dois** hashes BLAKE3 (via `arkhe-core::hash`):

| campo | fórmula | o que é |
|:---|:---|:---|
| `hash` | `hash(prev_hash ∥ len(payload) ∥ payload)` | fórmula exata do catálogo (FI-011/FI-017) |
| `record_hash` | `BLAKE3(domain ∥ index ∥ timestamp ∥ prev_hash ∥ len(payload) ∥ payload)` | vinculação aditiva sobre todo o registro, tag de domínio `arkhe-evidence/record-hash/v1` |

## Status

17/17 testes aprovados. Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## Por que dois hashes e por que não são apenas um

A fórmula do catálogo é *especificada e registrada*: é exatamente o que FI-011/FI-017 exige e não pode ser reescrita sem deixar de implementar esses itens. Porém, ela cobre apenas `(prev_hash, payload)` — `index` e `timestamp` ficam fora de seu escopo, de modo que um registro cujo timestamp (ou índice) foi editado posteriormente ainda teria o mesmo `hash` de catálogo.

Essa lacuna é fechada **de forma aditiva**, seguindo a mesma prática documentada em outras partes do catálogo ("construído aditivamente"): um segundo hash, `record_hash`, cobre os quatro campos do registro. O primeiro hash permanece byte a byte como especificado; o segundo é adicionado ao lado dele. Os dois vivem sob tags de domínio distintas, de modo que nenhum `record_hash` pode jamais coincidir com um `hash` de catálogo e as duas verificações nunca se confundem.

**Uma cadeia só está íntegra quando ambos conferem.** `EvidenceChain::verify_chain` executa ambas as verificações e informa exatamente qual falhou:

- divergência no `hash` de catálogo → `ChainError::HashMismatch` (payload editado);
- `prev_hash` diverge do predecessor real → `ChainError::LinkBroken` (registros trocados de posição ou removidos do meio);
- divergência no `record_hash` → `ChainError::RecordHashMismatch` (`index` ou `timestamp` editados, ou o próprio `record_hash` armazenado).

`EvidenceChain::verify_catalog_chain` executa **apenas** a verificação de catálogo — para validar uma cadeia contra o contrato FI-011/FI-017 exatamente como registrado, sem a vinculação de metadados. Expor isso separadamente é proposital: o chamador escolhe qual das duas verificações deseja.

## Como isso difere do EvidenceBus existente

`arkhe-web3-security::agents::evidence_bus::EvidenceBus` já existe e é real — ele registra `AuditEvidence { invariant_id, verdict }` para verificações de invariantes FI-W## e FI-A##. Trata-se de um `Vec` plano, sem encadeamento entre entradas: nada detecta se um registro foi removido silenciosamente, reordenado ou editado depois. Isso é adequado para seu propósito (uma trilha de auditoria ativa sendo gravada e lida), mas não é o que FI-011/FI-017 pede.

`EvidenceChain` aqui é a estrutura resistente a adulteração: cada `chain::EvidenceRecord` carrega `prev_hash` mais seus próprios `hash` e `record_hash`, permitindo que `chain::EvidenceChain::verify_chain` detecte:
- edição posterior do `payload` de um registro (divergência do hash de catálogo);
- troca ou reordenação de dois registros (um bug real capturado durante o desenvolvimento — veja abaixo);
- remoção de um registro no meio da cadeia (o `prev_hash` do registro seguinte deixa de conferir);
- edição posterior de `timestamp` ou `index` de um registro (divergência de `record_hash`).

`chain::EvidenceChain::verify_at` verifica apenas um prefixo (ambas as checagens dentro dele), satisfazendo o requisito de FI-017 ("hash chain é verificável em qualquer ponto") sem precisar que toda a cadeia esteja presente ou válida ainda.

## Um bug real capturado pelos testes

A primeira versão da verificação de prefixo reportava qual registro estava quebrado usando `record.index` — o campo autodeclarado do próprio registro, definido uma vez no `append`. Após um ataque de reordenação (dois registros trocados), o registro agora na posição 0 ainda carregava seu campo `index` *original* (`1`), fazendo o erro apontar o local errado — exatamente ao contrário, já que um índice autodeclarado incorreto é justamente o tipo de adulteração que a função existe para detectar, não algo em que confiar para indicar o ponto de ruptura. Corrigido usando `.enumerate()` sobre a posição real na fatia. Veja `swapping_two_records_breaks_the_link` nos testes de `chain.rs`.
