# `arkhe-event-bus`

Publicação/assinatura tipada para a Infraestrutura de Confiança Arkhe — **Fase 1: em memória**.

Este crate implementa a linha `arkhe-event-bus` da Tabela 1 do artigo canônico da Arkhe, *"Arkhe: A Verifiable Trust Infrastructure and Engineering Roadmap for Artificial General Intelligence"* (**DOI 10.5281/zenodo.21383201**, registro publicado em 2026-07-15, arquivo `AGI.pdf`), e nada além disso.

O contrato, citado literalmente da §5.2 ("The shape of the contracts"):

> `EventBus / Publisher / Subscriber` — tópicos tipados (atestação concluída/falha, armazenamento gravado, emendas propostas/aplicadas, kill switch ativado, credenciais verificadas/rejeitadas, alertas); `EventMeta` obrigatório com identificadores e versão de esquema em todo evento; eventos malformados não são publicáveis.

Sua invariante de uma linha, citada da Tabela 1:

> **Plataforma · `arkhe-event-bus`** — Nenhum crate conhece outro diretamente; toda comunicação de domínio é pub/sub tipado.

E sua fase, citada da §4.5:

> Fase 1 (2026–2027) entrega armazenamento, identidade, barramento de eventos e observabilidade com IPFS local e **pub/sub em memória**.

Este crate *é* esse "pub/sub em memória". O artigo foi baixado e lido durante a escrita deste crate; ele não é copiado para o repositório.

## Este é um workspace independente

`Cargo.toml` declara sua própria tabela `[workspace]`, seguindo o precedente existente em `safe-core-monorepo/crates/arkhe-tee` e `arkhe-monorepo/packages/arkhe-core`. Ele deliberadamente **não** está listado em `members` de `safe-core-monorepo/Cargo.toml`, porque esse workspace não resolve hoje: sua lista de membros comitada cita crates ausentes em disco (`arkhe-geometric-verifier`, `arkhe-security`, `arkhe-buzz-relay`, `arkhe-web-gateway`, `arkhe-mcp-server`, `arkhe-orcid`, `arkhe-change`), então `cargo metadata` falha na raiz. O workspace hospedeiro quebrado **não** foi reparado e nada fora deste diretório foi modificado — veja "Evidências" abaixo.

## O que está aqui

| Módulo | Propósito |
|---|---|
| `topic` | `Topic`: tópicos tipados validados. Os nove tópicos da §5.2 são constantes; tópicos desconhecidos são aceitos (`T-E3`). |
| `meta` | `EventMeta` com os quatro identificadores `T-E2`, `IdGenerator`, `SchemaVersion`. |
| `event` | `Event`: metadados + payload JSON + assinatura opcional, além dos bytes canônicos cobertos por uma assinatura. |
| `signature` | `SignatureVerifier` (**plugável; sem backend criptográfico aqui**), `EventSignature`, `SignaturePolicy`. |
| `log` | `EventLog`: append-only, `SequenceNumber`s monotônicos, raiz Merkle, cercamento (`Checkpoint` fencing). |
| `bus` | `EventBus`: `publish` fail-closed, `subscribe` tipado, entrega. |
| `invariant` | As invariantes `T-E1`, `T-E2`, `T-E3` (IDs do artigo) e `EB-01`, `EB-02` (locais ao crate), com verificações executáveis quando existentes. |
| `error` | `BusError`, com `is_rejection()` separando recusas de eventos de falhas de transporte. |

## Os três portões de publicação

`publish` é a única entrada no log, e falha de forma fechada (fail-closed). Nenhuma mutação acontece até que todos os portões sejam aprovados:

1. **Estrutural** — `EventMeta` obrigatório, identificadores não vazios, um tópico válido, `schema_version.major >= 1`, e valores derivados (payload canônico, bytes de assinatura, digest) consistentes com os campos.
2. **Assinatura** — o portão de política `T-12` (abaixo).
3. **Unicidade e anexação** — sob o lock do log, de modo que a verificação e a anexação não possam se intercalar.

Uma recusa retorna um `BusError` tipado para o qual `is_rejection()` é `true`, e deixa o comprimento do log, a raiz Merkle e todos os assinantes exatamente como estavam. Os testes validam explicitamente a metade "não deixa rastro", e não apenas o retorno de `Err`.

## Cobertura do modelo de ameaças

Da §6.2 do artigo:

| Ameaça | Mitigação citada pelo artigo | Status aqui |
|---|---|---|
| **T-12** — man-in-the-middle entre crates | "mTLS com certificados de 24 horas mais assinaturas Ed25519 por evento verificadas pelo barramento" | A **metade de assinatura está implementada** (`bus` + `signature`). A metade mTLS **não** está — é transporte, fora de escopo. |
| **T-13** — replay contra o log de eventos | "números de sequência monotônicos, raízes Merkle, eventos assinados, cercamento de checkpoint" | **Todos os quatro presentes**: `EventLog` atribui números de sequência estritamente crescentes; `current_root()` é uma raiz Merkle sobre digests de eventos; eventos assinados estão no módulo `signature`; `Checkpoint` + `EventLog::admits_as_new` é a cerca. |

### Nenhum backend criptográfico está embutido, propositalmente

O barramento é dono de *onde* a verificação ocorre e de *quais* bytes são cobertos. Ele não mantém material de chave e não distribui implementação Ed25519. `SignatureVerifier` é uma trait que a aplicação hospedeira implementa com a pilha criptográfica que ela já audita, e a mensagem recebida é `Event::signing_bytes()`:

```text
"ARKHE-EVENT-BUS/v1/event" ‖ u64-le(meta length) ‖ canonical meta ‖ canonical payload
```

JSON canônico significa `serde_json::to_value` → `serde_json::to_vec`, isto é, JSON compacto com chaves de objeto ordenadas (o `Map` padrão do `serde_json` é um `BTreeMap`). Duas consequências, ambas comprovadas por testes:

* a ordem dos campos da struct não importa, de modo que uma reordenação futura de `EventMeta` não pode invalidar silenciosamente assinaturas existentes;
* `to_json` → `from_json` preserva `signing_bytes()` e o digest **byte a byte**, de modo que um evento recebido como JSON verifica de forma idêntica ao assinado pelo publicador.

Adicionar `ed25519-dalek` (ou qualquer backend) colocaria no grafo de dependências deste crate uma implementação cujo modo de falha é falsificação silenciosa. A Fase 1 mantém essa decisão com o chamador, a quem pertencem as chaves.

## Por que `tokio::sync::broadcast`

Registrado como decisão, com as alternativas superadas:

* **Fan-out é o requisito.** O `Subscriber` da §5.2 é plural — atestação, armazenamento, governança, segurança e observabilidade consomem todos o mesmo fluxo. `mpsc` fornece um consumidor por canal e exigiria um canal por assinante por tópico, implementado manualmente.
* **Buffer limitado com relato explícito de atraso.** `broadcast` nunca bloqueia `publish` e nunca descarta silenciosamente: um assinante lento recebe `BusError::SubscriberLagged { skipped }`, e o log continua guardando os eventos para replay. `watch` mantém apenas o valor mais recente, perdendo exatamente o histórico que a §4.2 promete reproduzir.
* **`send` é síncrono**, de modo que `publish` mantém a assinatura `publish(event) -> Result<SequenceNumber, _>` da §5.2 e não precisa de runtime; apenas o lado consumidor é `async`.
* **Todo assinante vê todos os eventos na ordem do log** para eventos publicados por uma única thread, o que garante que uma cadeia causal `A → B → C` chegue como uma cadeia.

Semântica de entrega, declarada em vez de implícita:

* **Sem histórico para assinantes tardios.** `broadcast` entrega a partir do momento da assinatura em diante. A recuperação é via `replay(seq)`; deduplicação via `event_id`. Não há garantia at-least-once ou exactly-once na Fase 1 — há "entregue enquanto assinado, e sempre no log".
* **A ordenação é a do log, não a do canal, quando publicadores disputam.** Publicadores concorrentes podem ser anexados em uma ordem e entregues em outra. Cada entrega carrega seu `SequenceNumber`, permitindo que o consumidor ordene por ele; o log nunca discorda de si mesmo. Isso é testado com oito threads.

## Dependências

| Dependência direta | Motivo |
|---|---|
| `serde` (derive) | serialização de metadados, identificadores, tópicos, versões de esquema |
| `serde_json` | payload, envelope de transmissão e canonização |
| `tokio` (apenas `sync`) | `broadcast` para entrega em fan-out |
| `thiserror` | `BusError` |
| `blake3` | digests de eventos e árvore Merkle |
| `hex` | renderização hexadecimal de digests, raízes e assinaturas |

### `blake3` está fixado na implementação Rust pura

As features padrão do `blake3` fazem seu **script de build compilar C e assembly** para os kernels SIMD através do crate `cc`. Isso foi observado aqui, não presumido: um `target/` limpo gerou `blake3_avx2_x86-64_windows_msvc.o`, `blake3_avx512_x86-64_windows_msvc.o`, `blake3_sse2_x86-64_windows_msvc.o`, `blake3_sse41_x86-64_windows_msvc.o`, `blake3_avx512_assembly.lib` e `blake3_sse2_sse41_avx2_assembly.lib`. Uma biblioteca não deveria exigir uma toolchain C de todo consumidor e de todo runner de CI por causa disso.

Portanto, este crate fixa `default-features = false, features = ["std", "pure"]`, selecionando a implementação Rust portável do `blake3`. O algoritmo e os digests permanecem inalterados — apenas a implementação muda — e os testes de digest e raiz Merkle falhariam se isso não fosse verdade. Verificado após a troca em um `target/` limpo: nenhum objeto assembly e nenhum `.lib` são produzidos, e o script de build segue o caminho de intrínsecos Rust (anotado com *"No C code to compile here"* no código-fonte).

Duas notas honestas:

* O script de build do `blake3` ainda **sonda** a existência de um compilador C mesmo no modo `pure` — ele escreve e tenta compilar `flag_check.c`, que é o `flag_check.obj` restante em `target/debug/build/blake3-*/out`. Seu código trata a ausência de compilador (`NoCompiler` → caminho Rust), **mas esse caminho não foi exercitado aqui**: este host tem um compilador funcional, então o ramo de degradação graciosa foi lido, não testado.
* Isso espelha o backend `rustcrypto` fixado no `arkhe-tee` em vez de `ring`, pelo mesmo motivo. Para recuperar o assembly, remova `default-features = false, features = ["pure"]` e aceite a dependência `cc`.

O `Cargo.lock` dentro deste diretório fixa o conjunto exato; `cargo tree --depth 1` não mostra nada além das seis dependências diretas acima.

## Invariantes

| ID | Origem | Enunciado |
|---|---|---|
| `T-E1` | artigo §4.2 | Crates de domínio nunca importam uns aos outros; toda comunicação entre domínios flui pelo `arkhe-event-bus` como pub/sub tipado. Uma importação direta falha na compilação e bloqueia o CI. |
| `T-E2` | artigo §4.2 | Todo evento carrega `event_id`, `trace_id`, `causation_id` e `correlation_id`, e eles sobrevivem à publicação, entrega, gravação no log e round-trip JSON. |
| `T-E3` | artigo §4.2 | Tópicos desconhecidos, membros de payload desconhecidos e versões futuras de esquema nunca causam pânico em um consumidor; cada caso produz um valor ou um erro tipado. |
| `EB-01` | este crate | Regra da §5.2 ("eventos malformados não são publicáveis"): uma publicação recusada deixa o log, sua raiz e todos os assinantes intactos. |
| `EB-02` | este crate | Números de sequência são monotônicos a partir de 1; o replay reproduz exatamente a ordem gravada; a raiz é estável para o mesmo log e muda quando os bytes de um evento mudam; o cercamento de checkpoint recusa histórico já cercado. |

Os espaços canônicos de IDs governados do repositório (`I6xx`, `I-xx`) deliberadamente **não** são reutilizados. `T-E1`/`T-E2`/`T-E3` mantêm os identificadores próprios do artigo, e as duas invariantes locais ao crate usam o prefixo próprio `EB-`.

### `T-E1` não pode ser verificada de dentro deste crate

`T-E1` é uma propriedade **entre crates**, imposta pelo compilador e pelo CI pela ausência de uma aresta de importação. Nada executando dentro do `arkhe-event-bus` consegue observar se `arkhe-attestation` importa `arkhe-storage`. Por isso, ela é declarada com `check: None` e uma string `verification` que nomeia o mecanismo real; `tests/invariants.rs::t_e1_is_declared_with_the_papers_identifier_and_not_faked` garante que nenhuma verificação em tempo de execução seja alegada para ela. Um autoteste fabricado não seria evidência de nada. **Este crate não alega `T-E1` como verificada.**

## O que os testes realmente provam

```console
$ cargo test                          # exit 0
    unittests src/lib.rs               88 passed
    tests/audit.rs                     11 passed
    tests/contract.rs                  10 passed
    tests/invariants.rs                 7 passed
    tests/signature.rs                 10 passed
    Doc-tests arkhe_event_bus           3 passed
```

* **`tests/contract.rs`** — `T-E2` de ponta a ponta (uma cadeia de três eventos `A → B → C`: `causation_id` aponta para o evento anterior, `trace_id` e `correlation_id` permanecem constantes, todos os quatro identificadores sobrevivem à entrega, ao log e a um round-trip JSON); `T-E3` com `catch_unwind` sobre tópicos desconhecidos, uma versão *major* futura desconhecida de esquema (que deve produzir um erro tipado `UnsupportedSchemaVersion` nomeando a sequência, sem pânico) e membros de payload desconhecidos; a regra de "não publicável" sobre doze envelopes malformados distintos, garantindo após cada um que o tamanho do log e a raiz Merkle não mudaram e que o assinante nada recebeu; recusa de `event_id` duplicado; todos os nove tópicos canônicos.
* **`tests/audit.rs`** — números de sequência monotônicos, inclusive sob oito threads publicadoras concorrentes (cada sequência `1..=200` emitida exatamente uma vez); replay exato a partir de uma sequência arbitrária; estabilidade da raiz Merkle para o mesmo log e alteração quando um payload muda, quando dois eventos são trocados e quando o log é truncado; cada raiz de prefixo distinta; reconstrução apenas a partir do fluxo de eventos (alegação da §4.2 "auditado apenas a partir do fluxo de eventos"); verificação de checkpoint; e cercamento — histórico igual ou anterior a um checkpoint é recusado como "novo", um prefixo reescrito é detectado com `CheckpointMismatch` citando ambas as raízes, e um fluxo que não alcança a cerca é recusado em vez de confiável.
* **`tests/signature.rs`** — `SignaturePolicy::Required` sem verificador recusa tanto eventos assinados quanto não assinados; assinatura ausente sob `Required` é recusada; assinatura sobre bytes diferentes é recusada; o verificador recebe exatamente `Event::signing_bytes()`, inclusive após um round-trip JSON; um verificador que retorna `false` é respeitado.
* **`tests/invariants.rs`** — as invariantes declaradas passam; `T-E1` é declarada com o identificador do artigo e explicitamente não falsificada; IDs locais ao crate evitam os namespaces governados; a semântica de entrega documentada (assinantes tardios não recebem histórico, o log é a forma de recuperação, um barramento descartado reporta `SubscriptionClosed` em vez de silenciar).

### O que os testes de assinatura *não* provam

O verificador substituto em `tests/signature.rs` aceita uma assinatura igual a `BLAKE3(message)`. Isso **não é um esquema de assinatura** e é falsificável por qualquer pessoa que leia a mensagem. Ele é o instrumento adequado para testar o encanamento do barramento (recusa quando não verificável, bytes exatos entregues, estabilidade da canonização), e nada prova sobre Ed25519.

## Não verificado / fora de escopo

Explicitamente **não** implementado aqui, e **não** alegado como funcional:

* **Persistência de qualquer tipo.** Sem disco, sem `arkhe-storage`, sem IPFS, sem pinning. O encerramento do processo perde o log. (A §4.5 pareia este barramento com "IPFS local" na Fase 1; essa metade não pertence a este crate.)
* **Backend criptográfico de assinatura.** Sem Ed25519, sem gerenciamento de chaves, sem rotação. Apenas a trait plugável e o encanamento necessário são testados (veja acima). Portanto, `T-12` está *meio* mitigada aqui.
* **mTLS, certificados de 24 horas, segurança de transporte** — a outra metade de `T-12`.
* **Unicidade global / entre processos de `event_id`.** A unicidade é imposta por instância de `EventBus`, em memória. Dois processos podem emitir o mesmo ID; nada neste crate detecta isso. Torná-la global requer os crates de identidade/armazenamento.
* **`IdGenerator` não é um provedor de identidade.** Seu sal é o ID do processo mais o instante do primeiro uso; é uma conveniência para manter significativa a verificação de unicidade por barramento, não uma identidade infalsificável nem um CSPRNG.
* **Plausibilidade de timestamps.** `EventMeta::timestamp_unix_us` é transportado, nunca validado (monotonicidade, desvio, ordenação). A Fase 1 não tem política de relógio.
* **Provas Merkle de inclusão.** A raiz é calculada e exposta; *caminhos* Merkle não são, então um terceiro não pode receber uma prova compacta de que um dado evento está em um dado log — apenas a comparação da raiz.
* **Semântica Merkle para eventos idênticos byte a byte.** A raiz vincula conteúdo. A troca de dois eventos cujos bytes são idênticos não é uma mudança distinguível, pois não há o que distinguir. A reordenação de eventos *distintos* é detectada.
* **Entrega at-least-once ou exactly-once.** Veja "Semântica de entrega".
* **Contrapressão além do canal limitado.** Um assinante atrasado é reportado, não desacelerado; o publicador nunca é bloqueado.
* **Tratamento de esquema no consumidor.** O portão `T-E3` da §4.2 está implementado (`SchemaVersion::is_readable_by`, `Subscription::recv_understanding`), e *membros* desconhecidos são preservados em vez de descartados. Nada aqui garante que o próprio tratamento de payload de um consumidor seja compatível com versões futuras.
* **Carga, latência e comportamento multinó.** Sem benchmark, sem teste de resistência, sem rede, sem consenso. O cercamento de checkpoint de `T-13` aqui é um mecanismo local, não distribuído.
* **Builds sem C, apenas parcialmente.** `blake3` com a feature `pure` não compila C nem assembly para seus kernels, mas seu script de build ainda sonda um compilador C e o fallback sem compilador não foi exercitado neste host (veja "Dependências").
* **Endurecimento de produção do runtime tokio.** A API assíncrona exige um runtime; nenhum runtime é criado ou mantido por este crate.

### Divergências declaradas em relação ao artigo e ao plano

* **A sintaxe de string dos tópicos foi inventada aqui.** A §5.2 nomeia os tópicos em prosa e não fixa uma forma em string. Este crate os codifica como segmentos `lower_snake` unidos por `.`, e fixa o mapeamento em `topic::CANONICAL_TOPICS`. A prosa é a autoridade; a grafia é escolha deste crate, documentada para poder ser emendada em vez de adivinhada.
* **`causation_id` é `Option<EventId>`.** A §4.2 diz que todo evento *carrega* todos os quatro identificadores. O campo está sempre presente na struct e no formato de transmissão, e `None` significa explicitamente "esta é a raiz de uma cadeia" — uma decisão de modelagem declarada aqui em vez de oculta.
* **`blake3` está fixado em `pure`**, onde o plano citava apenas "blake3". Motivo e evidência estão em "Dependências": as features padrão compilam C/assembly e impõem uma toolchain C a todo consumidor.
* **`src/event.rs` existe** além dos módulos citados no plano, para que identidade/versionamento (`meta.rs`) e a mensagem em si (`event.rs`) permaneçam separados.
* **Quatro binários de teste de integração** em vez de um único `tests/integration.rs` (seguindo o precedente de `arkhe-tee`), para que cada teste mapeie para uma propriedade.
* **`EventBus::log()` retorna um clone**, não um lock guard: um snapshot mantém o mutex privado e não pode ser mantido através de um `await`. O custo é copiar a lista de entradas (os eventos em si são `Arc`s compartilhados).
* **Recuperação deliberada de lock poisoning.** Toda seção crítica é uma operação de `Vec`/`HashMap` sem código de usuário interno — verificação de assinatura, canonização e validação acontecem fora dos locks — de modo que um guard envenenado não pode descrever uma estrutura corrompida. O raciocínio está registrado no helper `lock` em vez de deixado como um `unwrap_or_else` sem explicação.
* **A reverificação estrutural em `publish` é defesa em profundidade.** Os construtores do crate tornam um `Event` inválido irrepresentável, então o portão 1 não pode disparar pela API pública hoje. As recusas *alcançáveis* são o caminho de transmissão (`Event::from_json`) e os portões 2 e 3. Declarado abertamente em vez de apresentado como três portões igualmente alcançáveis.

## Uso

```rust,no_run
use arkhe_event_bus::bus::{BusConfig, EventBus};
use arkhe_event_bus::event::Event;
use arkhe_event_bus::meta::{CorrelationId, EventId, EventMeta, SchemaVersion, TraceId};
use arkhe_event_bus::topic::{ATTESTATION_COMPLETED, KILL_SWITCH_ACTIVATED};

# fn main() -> Result<(), arkhe_event_bus::error::BusError> {
let bus = EventBus::new(BusConfig::default());
let mut attestations = bus.subscribe(ATTESTATION_COMPLETED);

// Uma raiz de cadeia: um trace, uma correlação.
let root = EventMeta::root(
    ATTESTATION_COMPLETED,
    SchemaVersion::V1,
    bus.new_event_id()?,
    TraceId::new("trc_settlement_7")?,
    CorrelationId::new("cor_settlement_7")?,
    arkhe_event_bus::now_unix_us(),
);
let root_sequence = bus.publish(Event::new(root.clone(), serde_json::json!({
    "stage": "requested",
    "graph": "dg_01H",
}))?)?;

// Um evento causado: mesmo trace, mesma correlação, causation_id = o evento acima.
let child = root.caused_by(bus.new_event_id()?, arkhe_event_bus::now_unix_us());
bus.publish(Event::new(child, serde_json::json!({
    "stage": "verified",
    "proof": "0x…",
}))?)?;

if let Some(delivery) = attestations.try_recv()? {
    println!("seq {} {:?}", delivery.sequence().get(), delivery.event_id());
}

// O log é a autoridade; os canais são uma conveniência.
println!("events = {}", bus.log_len());
println!("root   = {}", bus.current_root().to_hex());
println!("replay = {}", bus.replay(root_sequence)?.len());

// Um checkpoint cerca o que foi registrado até agora.
let checkpoint = bus.checkpoint();
assert!(bus.verify_against(&checkpoint).is_ok());

// Um tópico diferente, mesmo barramento.
bus.publish(Event::new(
    EventMeta::root(
        KILL_SWITCH_ACTIVATED,
        SchemaVersion::V1,
        bus.new_event_id()?,
        TraceId::new("trc_kill")?,
        CorrelationId::new("cor_kill")?,
        arkhe_event_bus::now_unix_us(),
    ),
    serde_json::json!({ "shards": 4, "threshold": 4 }),
)?)?;
# Ok(())
# }
```

Usar um esquema de assinatura real significa implementar uma trait e habilitar a política:

```rust,no_run
use std::sync::Arc;
use arkhe_event_bus::bus::{BusConfig, EventBus};
use arkhe_event_bus::signature::{SignaturePolicy, SignatureVerifier};

/// Seu verificador Ed25519 auditado vive no seu crate, com suas chaves.
struct Ed25519Verifier { /* seu material de chave */ }

impl SignatureVerifier for Ed25519Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        // `message` é `Event::signing_bytes()` — sempre. `false` falha de forma fechada.
        # let _ = (message, signature); false
    }
}

let bus = EventBus::with_verifier(
    BusConfig::default().with_signature_policy(SignaturePolicy::Required),
    Arc::new(Ed25519Verifier { /* … */ }),
);
```

## Evidências

Produzidas de dentro deste diretório no host que escreveu o crate (Windows, x86_64, `cargo 1.94.0` / `rustc 1.94.0`):

```console
$ cargo check --all-targets                          # exit 0, no warnings
$ cargo clippy --all-targets -- -D warnings          # exit 0, no warnings
$ cargo test                                         # exit 0, 129 tests (see above)
$ cargo doc --no-deps                                # exit 0, no warnings

# A biblioteca não tem caminhos de pânico: mesmo conjunto estrito de lints apenas no código de produção.
$ cargo clippy --lib -- -D warnings -D clippy::unwrap_used -D clippy::expect_used \
      -D clippy::panic -D clippy::todo -D clippy::unreachable -D clippy::indexing_slicing
                                                     # exit 0
# Controle: os mesmos lints sobre o código de teste falham (exit 101, 24 errors), provando que
# o instrumento acima realmente está medindo algo.
$ cargo clippy --all-targets -- -D clippy::panic -D clippy::unwrap_used
                                                     # exit 101, 24 errors, all in #[cfg(test)] / tests/
```

Uma auditoria independente das linhas da biblioteca (módulos de teste excluídos) não encontrou nenhum `panic!`, nenhum `unwrap()`, nenhum `expect(`, nenhum `unreachable!`, nenhum `todo!` e nenhum `unimplemented!`; a única indexação é um slice de intervalo completo (`&self.signing_bytes[..]`), que não pode entrar em pânico. O único `unwrap_or_else` em um lock é o caminho documentado de recuperação de poison, não um caminho de pânico.

`#![forbid(unsafe_code)]` está declarado em `src/lib.rs` e `unsafe_code = "forbid"` em `Cargo.toml`.

### Nada fora deste diretório foi tocado

* Todos os arquivos gravados durante a sessão residem sob `safe-core-monorepo/crates/arkhe-event-bus/`: 2111 arquivos sob `safe-core-monorepo/` são mais novos que o `Cargo.toml` deste crate (criado no início do trabalho), e **0** deles estão fora do crate (os 2111 são os fontes do crate, `Cargo.lock` e seu próprio `target/`).
* `git status --short --untracked-files=no` reporta as 51 modificações rastreadas que já estavam na árvore de trabalho antes do início deste trabalho — nenhuma delas sob este crate. Este crate é o único caminho novo (`?? safe-core-monorepo/crates/arkhe-event-bus/`).
* `safe-core-monorepo/Cargo.toml` **não** foi editado e este crate **não** foi adicionado aos seus `members`; o workspace hospedeiro foi deixado exatamente tão quebrado quanto foi encontrado. Nenhum comando `cargo` foi executado a partir dele.

## Licença

`MIT OR Apache-2.0`, acompanhando o restante da árvore.
