# arkhe-network

FI-071 (mensagens autenticadas) / FI-075 (nonces únicos) / FI-077 (nenhuma mensagem causa panic) / FI-078 (TLS 1.3+) — uma fatia deliberadamente **mínima**, não uma pilha completa de P2P/transporte.

## Status

21/21 testes aprovados (acima dos 14 anteriores — `chunk_share.rs`/FI-032 adicionado nesta etapa). Verificado em: `../docs/verification/README.md` (executado a partir de `safe-core-monorepo/`).

## O que realmente existe aqui

- **`message.rs`** (FI-071 + FI-077, nível de parsing) — `Message`/`SignedMessage`, assinadas com as assinaturas híbridas de `arkhe-crypto-pqc`. `Message::decode` nunca entra em panic com entrada malformada — toda operação de fatiamento é precedida por verificação explícita de limites, confirmada (não apenas afirmada) por `decode_never_panics_on_arbitrary_bytes`, que executa 8 sequências malformadas dentro de `std::panic::catch_unwind`.
- **`handler.rs`** (FI-077, nível de despacho) — trait `MessageHandler` + `dispatch()`, que executa um handler dentro de `catch_unwind` e converte qualquer panic em `Err(DispatchError::Panic)` em vez de deixá-lo propagar. `message.rs` já cobre segurança contra panic no *parsing*; isso cobre o que um handler efetivamente *faz* com uma mensagem já decodificada — código arbitrário do chamador, que pode entrar em panic por motivos que o endurecimento de parsing não evita (um `unwrap()` interno, índice fora dos limites em lógica específica do handler etc.). `panicking_handler_does_not_abort_dispatch` confirma isso diretamente: envolve toda a chamada `dispatch()` em seu próprio `catch_unwind` e afirma que ela tampouco entra em panic.
- **`nonce.rs`** (FI-075) — `MessageNonceTracker`, o mesmo padrão estritamente monotônico por remetente de FI-007 (`arkhe-web3-security::wallets::signature::NonceTracker`, provado formalmente em Lean), reimplementado localmente em vez de depender de `arkhe-web3-security` — uma primitiva genérica de rede depender de um crate específico de invariantes Web3 inverteria as camadas por ~15 linhas de lógica.
- **`tls.rs`** (FI-078) — `tls_1_3_only_client_config`, um `rustls::ClientConfig` real construído via `ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])` — TLS 1.2 e anteriores são recusados no nível de negociação do protocolo, não apenas despriorizados.
- **`chunk_share.rs`** (FI-032, novo) — protocolo de compartilhamento de chunks entre agentes, construído inteiramente sobre o que já existe neste crate em vez de inventar um novo subsistema: `ChunkRequest`/`ChunkResponse` trafegam como payload de `Message` (autenticadas via `sign_message`/`verify_message` de FI-071), e `ChunkShareHandler` (servindo a partir de um `arkhe_storage::ChunkStore`) é despachado via `dispatch()` de FI-077 — um `ChunkStore::get` que entra em panic é contido exatamente como qualquer outro panic de handler (`a_panicking_store_does_not_abort_dispatch` prova isso diretamente, não apenas por inspeção). "FIPS P2P" aqui significa que as mensagens de requisição/resposta são autenticadas com as assinaturas híbridas padronizadas FIPS deste workspace (ML-DSA-65 é FIPS 204, ML-KEM-1024 é FIPS 203) — não um significado novo e separado do termo.

## O que explicitamente não está aqui

- **Sem código de socket/conexão.** Este crate constrói tipos de mensagem e uma *configuração* TLS, não um listener ou dialer. Nenhum byte real atravessa uma rede aqui.
- **Sem configuração TLS do lado servidor.** `rustls::ServerConfig::with_single_cert` requer material real de certificado/chave, que esta etapa não fabrica. Integrar isso exige um fluxo de provisionamento de certificados (por exemplo, `rcgen` para certificados de dev/teste e certificado emitido por CA real para produção) — um trabalho distinto.
- **Sem descoberta de pares, sem transporte, sem enxame P2P.** "arkhe-network" é um nome sugestivo para o que pode crescer aqui, não uma afirmação de que já existe uma camada de rede.

Se uma camada real de transporte/P2P for desejada, trata-se de uma frente substancialmente maior e separada desta etapa.
