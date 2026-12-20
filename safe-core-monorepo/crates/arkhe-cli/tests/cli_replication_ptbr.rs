//! Teste de integração do consumidor verificando que a saída humana do binário
//! `arkhe` para empacotamento, inspeção e verificação de pacotes de replicação
//! usa chaves canônicas em `pt-BR` sob `LANG=pt_BR.UTF-8` (sem vazamento de
//! rótulos em inglês como `Bundle ID:`), preservando `en-US` quando solicitado.

use std::fs;
use std::process::Command;

use arkhe_verify::encoding::encode_hex;
use arkhe_verify::{LocalMlDsa65Signer, OvbSigner};
use arkhe_verify_wasm::pqc::deterministic_mldsa65_secret_key_bytes;

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

#[test]
fn outputs_replication_verification_summary_in_ptbr() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exported_ovb = dir.path().join("replication-export.ovb");
    let packed_ovb = dir.path().join("replication-packed.ovb");
    let artifact = dir.path().join("replication-state.bin");
    let key_path = dir.path().join("replication.key");
    let trust_root_path = dir.path().join("trust-root.json");

    fs::write(&artifact, b"estado-deterministico-replicacao-v1").expect("write artifact");
    let sk_bytes = deterministic_mldsa65_secret_key_bytes(2026);
    fs::write(&key_path, sk_bytes).expect("write signing key");
    let demo_pk = LocalMlDsa65Signer::from_demo_seed(2026).public_key_bytes();
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&demo_pk)))
        .expect("write trust root");

    // 1. export-ovb em pt-BR (via LANG=pt_BR.UTF-8, sem ARKHE_LANG)
    let export = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--output",
            exported_ovb.to_str().unwrap(),
            "--receipts",
            "3",
            "--seed",
            "2026",
        ])
        .env_remove("ARKHE_LANG")
        .env("LANG", "pt_BR.UTF-8")
        .output()
        .expect("run export-ovb in pt-BR");
    assert_eq!(
        export.status.code(),
        Some(0),
        "export-ovb falhou: {}",
        String::from_utf8_lossy(&export.stderr)
    );
    let export_stdout = String::from_utf8_lossy(&export.stdout);
    assert!(
        export_stdout.contains("ID do pacote: blake3:"),
        "esperado 'ID do pacote: blake3:' em export-ovb pt-BR:\n{export_stdout}"
    );
    assert!(
        export_stdout.contains("Raiz MMR:  mmr:"),
        "esperado 'Raiz MMR:  mmr:' em export-ovb pt-BR:\n{export_stdout}"
    );
    assert!(
        !export_stdout.contains("Bundle ID:"),
        "rótulo em inglês 'Bundle ID:' não deve aparecer na saída pt-BR de export-ovb:\n{export_stdout}"
    );

    // 2. pack-ovb em pt-BR
    let pack = Command::new(arkhe_bin())
        .args([
            "pack-ovb",
            "--artifact",
            artifact.to_str().unwrap(),
            "--signing-key",
            key_path.to_str().unwrap(),
            "--output",
            packed_ovb.to_str().unwrap(),
        ])
        .env_remove("ARKHE_LANG")
        .env("LANG", "pt_BR.UTF-8")
        .output()
        .expect("run pack-ovb in pt-BR");
    assert_eq!(
        pack.status.code(),
        Some(0),
        "pack-ovb falhou: {}",
        String::from_utf8_lossy(&pack.stderr)
    );
    let pack_stdout = String::from_utf8_lossy(&pack.stdout);
    assert!(
        pack_stdout.contains("Pacote .ovb empacotado:"),
        "esperado 'Pacote .ovb empacotado:' em pack-ovb pt-BR:\n{pack_stdout}"
    );
    assert!(
        pack_stdout.contains("ID do pacote: blake3:"),
        "esperado 'ID do pacote: blake3:' em pack-ovb pt-BR:\n{pack_stdout}"
    );
    assert!(
        !pack_stdout.contains("Bundle ID:"),
        "rótulo em inglês 'Bundle ID:' não deve aparecer na saída pt-BR de pack-ovb:\n{pack_stdout}"
    );

    // 3. inspect-ovb em pt-BR
    let inspect = Command::new(arkhe_bin())
        .args([
            "inspect-ovb",
            exported_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
        ])
        .env_remove("ARKHE_LANG")
        .env("LANG", "pt_BR.UTF-8")
        .output()
        .expect("run inspect-ovb in pt-BR");
    assert_eq!(
        inspect.status.code(),
        Some(0),
        "inspect-ovb falhou: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let inspect_stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(
        inspect_stdout.contains("ID do pacote: blake3:"),
        "esperado 'ID do pacote: blake3:' em inspect-ovb pt-BR:\n{inspect_stdout}"
    );
    assert!(
        !inspect_stdout.contains("Bundle ID:"),
        "rótulo em inglês 'Bundle ID:' não deve aparecer na saída pt-BR de inspect-ovb:\n{inspect_stdout}"
    );

    // 4. verify-ovb em pt-BR — verifica pacote de replicação completo e resumo pt-BR
    let verify = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            exported_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
        ])
        .env_remove("ARKHE_LANG")
        .env("LANG", "pt_BR.UTF-8")
        .output()
        .expect("run verify-ovb in pt-BR");
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify-ovb falhou: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&verify.stdout);
    for expected in [
        "ID do pacote: blake3:",
        "Raiz MMR:  mmr:",
        "4. Identificador do pacote (BLAKE3)",
        "5. Integridade de arquivos",
        "9. Prova de consistência MMR",
        "10. Veredito final",
        "Resumo da verificação de replicação",
        "Hashes verificados:",
        "Recibos/seeds verificados: 3",
        "Custo computacional:",
        "Veredito: PASS",
    ] {
        assert!(
            verify_stdout.contains(expected),
            "saída pt-BR de verify-ovb não contém `{expected}`:\n{verify_stdout}"
        );
    }
    for forbidden in [
        "Bundle ID:",
        "MMR Root:",
        "File integrity",
        "Final verdict",
        "Replication verification summary",
        "Verified hashes:",
        "Verified receipts/seeds:",
        "Computational cost:",
    ] {
        assert!(
            !verify_stdout.contains(forbidden),
            "rótulo em inglês `{forbidden}` vazou na saída pt-BR de verify-ovb:\n{verify_stdout}"
        );
    }

    // 5. Paridade em en-US quando ARKHE_LANG=en-US é especificado explicitamente
    let verify_en = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            exported_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
        ])
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run verify-ovb in en-US");
    assert_eq!(verify_en.status.code(), Some(0));
    let verify_en_stdout = String::from_utf8_lossy(&verify_en.stdout);
    for expected_en in [
        "Bundle ID: blake3:",
        "MMR Root:  mmr:",
        "Replication verification summary",
        "Verified hashes:",
        "Verified receipts/seeds: 3",
        "Computational cost:",
    ] {
        assert!(
            verify_en_stdout.contains(expected_en),
            "saída en-US de verify-ovb não contém `{expected_en}`:\n{verify_en_stdout}"
        );
    }
}
