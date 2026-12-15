---
version: "1.0.0"
date: "2026-12-14"
status: "non-normative"
canonical_reference: "rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md"
---

# Notas Não Normativas de Implementação — Persistência SQLite de Nonces e Compatibilidade com `CapabilityBroker`

> **Aviso:** Este documento é estritamente **não normativo**. As invariantes normativas da arquitetura humanóide Arkhe estão definidas exclusivamente em [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md).

## 1. Arquitetura Híbrida de Nonces em SQLite

Notas operacionais sobre o substrato de persistência de nonces em SQLite usado no caminho de autorização sem `fsync` bloqueante por operação:

1. **Tabela Concorrente em Memória**: 64 shards independentes (`Mutex<HashSet<Digest32>>`), indexados pelo primeiro byte do `nonce` (`nonce.0[0] & 63`). A inserção é O(1) e atômica, eliminando contenção global no caminho crítico.
2. **Hidratação na Inicialização**: Ao abrir `nonce_db_path`, o executor executa `PRAGMA quick_check`, valida a tabela singleton `broker_global_kill_switch` sem reinserção silenciosa caso a linha tenha sido removida, e carrega todos os nonces de `aae_consumed_nonces` para a tabela em memória.
3. **Persistência WAL em Modo Exclusivo**: Uma thread dedicada mantém a conexão SQLite configurada com:
   - `PRAGMA locking_mode = EXCLUSIVE;`
   - `PRAGMA journal_mode = WAL;`
   - `PRAGMA synchronous = NORMAL;`
   - Agrupamento em lote (*batching*) de comandos pendentes na fila em uma única transação `BEGIN IMMEDIATE ... COMMIT`.
4. **Checkpoint Assíncrono Controlado e Encerramento**:
   - A cada `checkpoint_interval` registros persistidos (padrão: 1024), a thread de WAL executa `PRAGMA wal_checkpoint(PASSIVE)`.
   - No encerramento controlado (`shutdown()` ou `Drop`), todos os nonces pendentes são drenados e persistidos, seguidos de `PRAGMA wal_checkpoint(TRUNCATE)` para consolidar e sincronizar o WAL em disco.
5. **Semântica Explícita de Durabilidade**: O caminho rápido sem `fsync` por operação protege contra replay entre reinicializações de processo via cache de páginas do sistema operacional e WAL, assumindo checkpoint periódico e `fsync` no encerramento controlado. Falhas de I/O na thread de WAL imediatamente comutam o watchdog para estado não saudável (`BLOCKED_DEPENDENCY_UNAVAILABLE`).

## 2. Compatibilidade com `CapabilityBroker`

- O `CapabilityBroker` existente (pagamentos AP2 e governança de texto) permanece inalterado e mantém sua semântica de idempotência (`Reservation::Replay`) e os testes existentes em `authenticated_dispatch`.
- O `AuthorizedActionExecutor` substitui a semântica de `Reservation::Replay` por rejeição explícita `BLOCKED_REPLAY_NONCE`, pois atuadores físicos não devem receber confirmação sintética de replay em laço de controle.
