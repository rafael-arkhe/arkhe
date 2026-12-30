use std::time::{Duration, Instant};

use libp2p::kad::store::RecordStore;
use libp2p::kad::{ProviderRecord, Record, RecordKey};
use libp2p::Multiaddr;
use rusqlite::{params, Connection};
use tempfile::TempDir;

use arkhe_cathedral_p2p::{Identity, Network, NetworkConfig, PersistentKadStoreConfig};

#[tokio::test]
async fn pos_full_node_reloads_kad_records_after_restart() {
    let data_dir = TempDir::new().expect("diretório temporário deve ser criado");
    let db_path = data_dir.path().join("full-node-kad.sqlite");

    let node_identity = Identity::generate_ed25519();
    let verified_peer_identity = Identity::generate_ed25519();
    let verified_peer_id = verified_peer_identity.peer_id();

    let key = b"arkhe/p2p-ac06/state-root/bloco-1056".to_vec();
    let value = b"raiz-de-estado-verificada-blake3".to_vec();
    let provider_key = RecordKey::new(&b"arkhe/p2p-ac06/provider-key".to_vec());
    let provider_addr: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().expect("multiaddr válido");

    // 1) Primeira instância do Full Node grava registros DHT em SQLite WAL e encerra.
    {
        let config = NetworkConfig::new(
            node_identity.clone(),
            vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        )
        .with_kad_store_path(&db_path);
        let mut node = Network::new(config).expect("Full Node deve inicializar com SQLite WAL");

        assert_eq!(
            node.behaviour_mut()
                .kad
                .store_mut()
                .journal_mode()
                .expect("journal_mode legível")
                .to_lowercase(),
            "wal",
            "banco Kademlia deve operar estritamente em modo WAL"
        );

        node.promote_verified_peer(verified_peer_id, verified_peer_identity.keypair().public())
            .expect("peer verificado deve ser promovido");
        node.put_record_from_peer(&verified_peer_id, key.clone(), value.clone())
            .expect("escrita DHT de peer verificado deve persistir em disco");

        let local_peer = node.local_peer_id();
        node.behaviour_mut()
            .kad
            .store_mut()
            .add_provider(ProviderRecord::new(
                provider_key.clone(),
                local_peer,
                vec![provider_addr.clone()],
            ))
            .expect("registro de provedor deve persistir em disco");

        node.behaviour_mut()
            .kad
            .store_mut()
            .flush_wal()
            .expect("checkpoint WAL deve concluir sem erro");
    }

    // 2) Segunda instância (após reinicialização) abre o mesmo caminho em disco e recarrega tudo.
    {
        let config = NetworkConfig::new(
            node_identity.clone(),
            vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        )
        .with_kad_store_path(&db_path);
        let mut restarted_node =
            Network::new(config).expect("Full Node reiniciado deve reabrir SQLite WAL");

        let reloaded = restarted_node
            .behaviour_mut()
            .kad
            .store_mut()
            .get(&RecordKey::new(&key))
            .expect("registro DHT deve sobreviver à reinicialização do Full Node");
        assert_eq!(reloaded.value, value);

        let all_records: Vec<_> = restarted_node
            .behaviour_mut()
            .kad
            .store_mut()
            .records()
            .collect();
        assert!(
            all_records
                .iter()
                .any(|r| r.key == RecordKey::new(&key) && r.value == value),
            "iterador records() deve expor registro recarregado do disco"
        );

        let providers = restarted_node
            .behaviour_mut()
            .kad
            .store_mut()
            .providers(&provider_key);
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].provider, node_identity.peer_id());
        assert_eq!(providers[0].addresses, vec![provider_addr]);
    }
}

#[tokio::test]
async fn neg_corrupted_or_expired_dht_record_rejected_fail_closed() {
    let data_dir = TempDir::new().expect("diretório temporário deve ser criado");
    let db_path = data_dir.path().join("fail-closed-kad.sqlite");

    let node_identity = Identity::generate_ed25519();
    let valid_key = RecordKey::new(&b"arkhe/p2p-ac06/valid".to_vec());
    let valid_val = b"valor-integro-valido".to_vec();
    let tampered_key = RecordKey::new(&b"arkhe/p2p-ac06/tampered".to_vec());
    let tampered_val = b"valor-original-antes-da-adulteracao".to_vec();
    let expired_key = RecordKey::new(&b"arkhe/p2p-ac06/expired".to_vec());
    let expired_val = b"valor-expirado".to_vec();
    let immediate_expired_key = RecordKey::new(&b"arkhe/p2p-ac06/already-expired".to_vec());

    // 1) Grava registros válidos e tenta gravar um registro já expirado.
    {
        let config = NetworkConfig::new(
            node_identity.clone(),
            vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        )
        .with_kad_store_path(&db_path)
        .with_kad_store_config(PersistentKadStoreConfig {
            default_ttl: Duration::from_secs(3600),
            max_ttl: Duration::from_secs(7200),
            ..PersistentKadStoreConfig::default()
        });
        let mut node = Network::new(config).expect("Full Node deve inicializar");
        let store = node.behaviour_mut().kad.store_mut();

        store
            .put(Record::new(valid_key.clone(), valid_val.clone()))
            .expect("registro válido gravado");
        store
            .put(Record::new(tampered_key.clone(), tampered_val.clone()))
            .expect("registro alvo de adulteração gravado");
        store
            .put(Record::new(expired_key.clone(), expired_val.clone()))
            .expect("registro alvo de expiração gravado");

        // Registro já expirado na chegada deve ser descartado fail-closed.
        let past_instant = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        let already_expired = Record {
            key: immediate_expired_key.clone(),
            value: b"expirado-na-origem".to_vec(),
            publisher: None,
            expires: Some(past_instant),
        };
        store
            .put(already_expired)
            .expect("put de registro expirado não deve causar pânico");
        assert!(
            store.get(&immediate_expired_key).is_none(),
            "registro já expirado nunca deve ser retornado"
        );
        store.flush_wal().expect("flush WAL");
    }

    // 2) Simula adulteração direta em disco (corrupção de payload) e expiração por TTL.
    {
        let conn = Connection::open(&db_path).expect("reabre SQLite para injeção de falhas");
        // Adultera o valor sem recalcular o checksum BLAKE3.
        let updated_tampered = conn
            .execute(
                "UPDATE kad_records SET value = ?1 WHERE key = ?2",
                params![
                    b"payload-forjado-por-atacante".as_slice(),
                    tampered_key.as_ref()
                ],
            )
            .expect("UPDATE de adulteração deve executar");
        assert_eq!(updated_tampered, 1);

        // Retrodata o TTL de expired_key para 1ms pós-epoch com checksum BLAKE3 consistente,
        // isolando especificamente a rejeição por expiração de TTL.
        let expired_ts_ms: i64 = 1;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-p2p:kad-record:v1");
        hasher.update(&(expired_key.as_ref().len() as u32).to_le_bytes());
        hasher.update(expired_key.as_ref());
        hasher.update(&(expired_val.len() as u32).to_le_bytes());
        hasher.update(&expired_val);
        hasher.update(&[0u8]); // publisher = None
        hasher.update(&expired_ts_ms.to_le_bytes());
        let valid_expired_checksum = hasher.finalize();

        let updated_expired = conn
            .execute(
                "UPDATE kad_records SET expires_at_ms = ?1, checksum = ?2 WHERE key = ?3",
                params![
                    expired_ts_ms,
                    valid_expired_checksum.as_bytes().as_slice(),
                    expired_key.as_ref()
                ],
            )
            .expect("UPDATE de expiração deve executar");
        assert_eq!(updated_expired, 1);
    }

    // 3) Reinicia o Full Node e valida rejeição fail-closed para ambos os casos.
    {
        let config = NetworkConfig::new(node_identity, vec!["/ip4/127.0.0.1/tcp/0".to_string()])
            .with_kad_store_path(&db_path);
        let mut restarted_node = Network::new(config).expect("Full Node deve reabrir SQLite WAL");
        let store = restarted_node.behaviour_mut().kad.store_mut();

        assert!(
            store.get(&tampered_key).is_none(),
            "registro com checksum BLAKE3 corrompido deve ser rejeitado fail-closed"
        );
        assert!(
            store.rejected_corrupted_reads() >= 1,
            "contador de leituras corrompidas deve registrar a rejeição"
        );

        assert!(
            store.get(&expired_key).is_none(),
            "registro com TTL expirado deve ser rejeitado fail-closed"
        );
        assert!(
            store.rejected_expired_reads() >= 1,
            "contador de leituras expiradas deve registrar a rejeição"
        );

        // Iteração completa também deve filtrar corrompidos e expirados, preservando apenas íntegros.
        let surviving: Vec<_> = store.records().collect();
        assert_eq!(surviving.len(), 1);
        assert_eq!(surviving[0].key, valid_key);
        assert_eq!(surviving[0].value, valid_val);
    }
}
