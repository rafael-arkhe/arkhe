//! Chaves de localização específicas de `arkhe-cli` introduzidas em PR #535
//! após a fixação do commit canônico de `arkhe-l10n` em `rafael-arkhe/arkhe-chain`.
//!
//! Delega primeiro para `arkhe_l10n::lookup_generated`; assim que o catálogo
//! canônico em `arkhe-chain` incorporar estas chaves e o SHA for atualizado,
//! este fallback torna-se inerte e pode ser removido.

use arkhe_l10n::Locale;

pub fn t_for(locale: Locale, key: &str) -> &str {
    if let Some(val) = lookup_cli_override(locale, key) {
        return val;
    }
    if let Some(val) = arkhe_l10n::lookup_generated(locale, key) {
        return val;
    }
    if let Some(val) = lookup_cli_fallback(locale, key) {
        return val;
    }
    arkhe_l10n::t_for(locale, key)
}

fn lookup_cli_override(locale: Locale, key: &str) -> Option<&'static str> {
    let (pt_br, pt_pt, en_us) = match key {
        "cli.out.bundle_id" => (
            "ID do pacote: blake3:{id}",
            "ID do pacote: blake3:{id}",
            "Bundle ID: blake3:{id}",
        ),
        _ => return None,
    };

    Some(match locale {
        Locale::PtBr => pt_br,
        Locale::PtPt => pt_pt,
        Locale::EnUs => en_us,
    })
}

pub fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut rendered = t_for(locale, key).to_string();
    for (name, value) in args {
        let placeholder = format!("{{{name}}}");
        rendered = rendered.replace(&placeholder, value);
    }
    rendered
}

fn lookup_cli_fallback(locale: Locale, key: &str) -> Option<&'static str> {
    let (pt_br, pt_pt, en_us) = match key {
        "cli.examples" => (
            "Exemplos:\n  arkhe init --public-key <chave.pub>\n  arkhe verify ovb release.ovb\n  arkhe trust-root inspect\n  arkhe completion bash > ~/.local/share/bash-completion/completions/arkhe",
            "Exemplos:\n  arkhe init --public-key <chave.pub>\n  arkhe verify ovb release.ovb\n  arkhe trust-root inspect\n  arkhe completion bash > ~/.local/share/bash-completion/completions/arkhe",
            "Examples:\n  arkhe init --public-key <pubkey.pub>\n  arkhe verify ovb release.ovb\n  arkhe trust-root inspect\n  arkhe completion bash > ~/.local/share/bash-completion/completions/arkhe",
        ),
        "cli.ns.verify.examples" => (
            "Exemplos:\n  arkhe verify ovb release.ovb --trust-root trusted_root.json\n  arkhe verify ovb ./pacotes/ --format sarif -o relatorio.sarif\n  arkhe verify gguf modelo.gguf --trust-root trusted_root.json\n  arkhe verify info",
            "Exemplos:\n  arkhe verify ovb release.ovb --trust-root trusted_root.json\n  arkhe verify ovb ./pacotes/ --format sarif -o relatorio.sarif\n  arkhe verify gguf modelo.gguf --trust-root trusted_root.json\n  arkhe verify info",
            "Examples:\n  arkhe verify ovb release.ovb --trust-root trusted_root.json\n  arkhe verify ovb ./bundles/ --format sarif -o report.sarif\n  arkhe verify gguf model.gguf --trust-root trusted_root.json\n  arkhe verify info",
        ),
        "cli.ns.release.examples" => (
            "Exemplos:\n  arkhe release capture-trust ./dir-confianca\n  arkhe release capture-trust-cosign /usr/bin/cosign ./dir-confianca\n  arkhe release verify-run policy.wasm bundle.json ./dir-confianca <identidade> <hash> vectors.json report.json",
            "Exemplos:\n  arkhe release capture-trust ./dir-confianca\n  arkhe release capture-trust-cosign /usr/bin/cosign ./dir-confianca\n  arkhe release verify-run policy.wasm bundle.json ./dir-confianca <identidade> <hash> vectors.json report.json",
            "Examples:\n  arkhe release capture-trust ./trust-dir\n  arkhe release capture-trust-cosign /usr/bin/cosign ./trust-dir\n  arkhe release verify-run policy.wasm bundle.json ./trust-dir <identity> <hash> vectors.json report.json",
        ),
        "cli.init.examples" => (
            "Exemplos:\n  arkhe init --trust-root ./trusted_root.json\n  arkhe init --public-key ./release.pub\n  arkhe init --public-key ./chave1.pub --public-key ./chave2.pub --force",
            "Exemplos:\n  arkhe init --trust-root ./trusted_root.json\n  arkhe init --public-key ./release.pub\n  arkhe init --public-key ./chave1.pub --public-key ./chave2.pub --force",
            "Examples:\n  arkhe init --trust-root ./trusted_root.json\n  arkhe init --public-key ./release.pub\n  arkhe init --public-key ./key1.pub --public-key ./key2.pub --force",
        ),
        "cli.completion.about" => (
            "Gera scripts de autocompletar para bash, zsh, fish, powershell ou elvish",
            "Gera scripts de autocompletar para bash, zsh, fish, powershell ou elvish",
            "Generate shell completion scripts for bash, zsh, fish, powershell, or elvish",
        ),
        "cli.completion.arg.shell" => (
            "Shell alvo para geração do script de autocompletar",
            "Shell alvo para geração do script de autocompletar",
            "Target shell to generate completions for",
        ),
        "cli.completion.examples" => (
            "Exemplos:\n  arkhe completion bash > ~/.local/share/bash-completion/completions/arkhe\n  arkhe completion zsh > ~/.zfunc/_arkhe\n  arkhe completion fish > ~/.config/fish/completions/arkhe.fish\n  arkhe completion powershell > arkhe.ps1",
            "Exemplos:\n  arkhe completion bash > ~/.local/share/bash-completion/completions/arkhe\n  arkhe completion zsh > ~/.zfunc/_arkhe\n  arkhe completion fish > ~/.config/fish/completions/arkhe.fish\n  arkhe completion powershell > arkhe.ps1",
            "Examples:\n  arkhe completion bash > ~/.local/share/bash-completion/completions/arkhe\n  arkhe completion zsh > ~/.zfunc/_arkhe\n  arkhe completion fish > ~/.config/fish/completions/arkhe.fish\n  arkhe completion powershell > arkhe.ps1",
        ),
        "cli.trust_root.about" => (
            "Inspeciona, lista perfis, ativa perfis e gerencia chaves no trust root local",
            "Inspeciona, lista perfis, ativa perfis e gere chaves no trust root local",
            "Inspect, list profiles, switch profiles, and manage keys in the local trust root",
        ),
        "cli.trust_root.examples" => (
            "Exemplos:\n  arkhe trust-root inspect\n  arkhe trust-root inspect --json\n  arkhe trust-root list\n  arkhe trust-root add --public-key ./assinante.pub\n  arkhe trust-root remove --fingerprint ab12…cd34\n  arkhe trust-root use prod",
            "Exemplos:\n  arkhe trust-root inspect\n  arkhe trust-root inspect --json\n  arkhe trust-root list\n  arkhe trust-root add --public-key ./assinante.pub\n  arkhe trust-root remove --fingerprint ab12…cd34\n  arkhe trust-root use prod",
            "Examples:\n  arkhe trust-root inspect\n  arkhe trust-root inspect --json\n  arkhe trust-root list\n  arkhe trust-root add --public-key ./signer.pub\n  arkhe trust-root remove --fingerprint ab12…cd34\n  arkhe trust-root use prod",
        ),
        "cli.trust_root.inspect.about" => (
            "Inspeciona o trust root ativo (caminho, contagem de chaves e impressões digitais)",
            "Inspeciona o trust root ativo (caminho, contagem de chaves e impressões digitais)",
            "Inspect the active trust root (path, key count, and short fingerprints)",
        ),
        "cli.trust_root.inspect.flag.trust_root" => (
            "Caminho para um arquivo JSON de trust root específico (padrão: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)",
            "Caminho para um ficheiro JSON de trust root específico (predefinição: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)",
            "Path to a specific trust root JSON file (default: $ARKHE_HOME/trusted_root.json or ~/.arkhe/trusted_root.json)",
        ),
        "cli.trust_root.inspect.flag.json" => (
            "Emite saída estruturada em JSON",
            "Emite saída estruturada em JSON",
            "Emit structured JSON output",
        ),
        "cli.trust_root.list.about" => (
            "Lista perfis de trust root em $ARKHE_HOME/trust-roots/ e o trust root ativo",
            "Lista perfis de trust root em $ARKHE_HOME/trust-roots/ e o trust root ativo",
            "List trust root profiles in $ARKHE_HOME/trust-roots/ and the active trust root",
        ),
        "cli.trust_root.list.flag.json" => (
            "Emite saída estruturada em JSON",
            "Emite saída estruturada em JSON",
            "Emit structured JSON output",
        ),
        "cli.trust_root.add.about" => (
            "Adiciona uma ou mais chaves públicas (hex ou arquivo .pub) ao trust root local",
            "Adiciona uma ou mais chaves públicas (hex ou ficheiro .pub) ao trust root local",
            "Add one or more public keys (hex or .pub file) to the local trust root",
        ),
        "cli.trust_root.add.flag.public_key" => (
            "Chave pública em hex ou caminho para um arquivo .pub (pode ser repetido)",
            "Chave pública em hex ou caminho para um ficheiro .pub (pode ser repetido)",
            "Public key in hex or path to a .pub file (repeatable)",
        ),
        "cli.trust_root.add.flag.keys" => (
            "Chaves públicas posicionais em hex ou caminhos para arquivos .pub",
            "Chaves públicas posicionais em hex ou caminhos para ficheiros .pub",
            "Positional public keys in hex or paths to .pub files",
        ),
        "cli.trust_root.add.flag.trust_root" => (
            "Arquivo JSON de trust root alvo (padrão: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)",
            "Ficheiro JSON de trust root alvo (predefinição: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)",
            "Target trust root JSON file (default: $ARKHE_HOME/trusted_root.json or ~/.arkhe/trusted_root.json)",
        ),
        "cli.trust_root.remove.about" => (
            "Remove uma ou mais chaves públicas (hex, arquivo .pub ou impressão digital curta) do trust root local",
            "Remove uma ou mais chaves públicas (hex, ficheiro .pub ou impressão digital curta) do trust root local",
            "Remove one or more public keys (hex, .pub file, or short fingerprint) from the local trust root",
        ),
        "cli.trust_root.remove.flag.public_key" => (
            "Chave pública em hex ou caminho para um arquivo .pub a remover (pode ser repetido)",
            "Chave pública em hex ou caminho para um ficheiro .pub a remover (pode ser repetido)",
            "Public key in hex or path to a .pub file to remove (repeatable)",
        ),
        "cli.trust_root.remove.flag.keys" => (
            "Chaves públicas posicionais em hex ou caminhos para arquivos .pub a remover",
            "Chaves públicas posicionais em hex ou caminhos para ficheiros .pub a remover",
            "Positional public keys in hex or paths to .pub files to remove",
        ),
        "cli.trust_root.remove.flag.fingerprint" => (
            "Impressão digital curta (xxxx…yyyy ou xxxx...yyyy) da chave a remover (pode ser repetido)",
            "Impressão digital curta (xxxx…yyyy ou xxxx...yyyy) da chave a remover (pode ser repetido)",
            "Short fingerprint (xxxx…yyyy or xxxx...yyyy) of the key to remove (repeatable)",
        ),
        "cli.trust_root.remove.flag.allow_empty" => (
            "Permite remover a última chave restante, deixando o trust root vazio ([])",
            "Permite remover a última chave restante, deixando o trust root vazio ([])",
            "Allow removing the last remaining key, leaving an empty trust root ([])",
        ),
        "cli.trust_root.remove.flag.trust_root" => (
            "Arquivo JSON de trust root alvo (padrão: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)",
            "Ficheiro JSON de trust root alvo (predefinição: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)",
            "Target trust root JSON file (default: $ARKHE_HOME/trusted_root.json or ~/.arkhe/trusted_root.json)",
        ),
        "cli.trust_root.use.about" => (
            "Ativa um perfil nomeado de $ARKHE_HOME/trust-roots/<PROFILE>.json como trust root ativo",
            "Ativa um perfil nomeado de $ARKHE_HOME/trust-roots/<PROFILE>.json como trust root ativo",
            "Activate a named profile from $ARKHE_HOME/trust-roots/<PROFILE>.json as the active trust root",
        ),
        "cli.trust_root.use.arg.profile" => (
            "Nome do perfil em $ARKHE_HOME/trust-roots/ (sem extensão .json)",
            "Nome do perfil em $ARKHE_HOME/trust-roots/ (sem extensão .json)",
            "Profile name in $ARKHE_HOME/trust-roots/ (without .json extension)",
        ),
        "cli.trust_root.err.home_unavailable" => (
            "não foi possível determinar o diretório local do Arkhe (defina ARKHE_HOME ou HOME)",
            "não foi possível determinar o diretório local do Arkhe (defina ARKHE_HOME ou HOME)",
            "could not determine local Arkhe directory (set ARKHE_HOME or HOME)",
        ),
        "cli.trust_root.err.not_found" => (
            "nenhum trust root encontrado em `{path}` (execute `arkhe init --public-key <chave>` ou `arkhe trust-root add --public-key <chave>`)",
            "nenhum trust root encontrado em `{path}` (execute `arkhe init --public-key <chave>` ou `arkhe trust-root add --public-key <chave>`)",
            "no trust root found at `{path}` (run `arkhe init --public-key <key>` or `arkhe trust-root add --public-key <key>`)",
        ),
        "cli.trust_root.err.no_keys" => (
            "informe ao menos uma chave pública via --public-key <chave> ou argumento posicional",
            "indique pelo menos uma chave pública via --public-key <chave> ou argumento posicional",
            "provide at least one public key via --public-key <key> or positional argument",
        ),
        "cli.trust_root.err.no_remove_targets" => (
            "informe ao menos uma chave pública (--public-key / posicional) ou impressão digital (--fingerprint)",
            "indique pelo menos uma chave pública (--public-key / posicional) ou impressão digital (--fingerprint)",
            "provide at least one public key (--public-key / positional) or short fingerprint (--fingerprint)",
        ),
        "cli.trust_root.err.invalid_fingerprint" => (
            "impressão digital curta inválida `{fingerprint}` (formato esperado: `xxxx…yyyy` ou `xxxx...yyyy` em hex)",
            "impressão digital curta inválida `{fingerprint}` (formato esperado: `xxxx…yyyy` ou `xxxx...yyyy` em hex)",
            "invalid short fingerprint `{fingerprint}` (expected hex format `xxxx…yyyy` or `xxxx...yyyy`)",
        ),
        "cli.trust_root.err.key_not_found" => (
            "chave pública não encontrada no trust root `{path}`",
            "chave pública não encontrada no trust root `{path}`",
            "public key not found in trust root `{path}`",
        ),
        "cli.trust_root.err.fingerprint_not_found" => (
            "nenhuma chave com impressão digital `{fingerprint}` encontrada em `{path}`",
            "nenhuma chave com impressão digital `{fingerprint}` encontrada em `{path}`",
            "no key with short fingerprint `{fingerprint}` found in `{path}`",
        ),
        "cli.trust_root.err.ambiguous_fingerprint" => (
            "impressão digital curta `{fingerprint}` corresponde a {count} chaves distintas em `{path}`; informe a chave completa em hex ou o caminho para um arquivo `.pub`",
            "impressão digital curta `{fingerprint}` corresponde a {count} chaves distintas em `{path}`; indique a chave completa em hex ou o caminho para um ficheiro `.pub`",
            "short fingerprint `{fingerprint}` matches {count} distinct keys in `{path}`; provide the full hex key or path to a `.pub` file",
        ),
        "cli.trust_root.err.cannot_empty" => (
            "a remoção deixaria o trust root `{path}` vazio (0 chaves); passe `--allow-empty` para confirmar",
            "a remoção deixaria o trust root `{path}` vazio (0 chaves); passe `--allow-empty` para confirmar",
            "removing the matched key(s) would leave trust root `{path}` empty (0 keys); pass `--allow-empty` to confirm",
        ),
        "cli.trust_root.err.invalid_profile_name" => (
            "nome de perfil inválido `{profile}` (não pode ser vazio nem conter separadores de caminho ou `..`)",
            "nome de perfil inválido `{profile}` (não pode ser vazio nem conter separadores de caminho ou `..`)",
            "invalid profile name `{profile}` (must not be empty or contain path separators or `..`)",
        ),
        "cli.trust_root.err.profile_not_found" => (
            "perfil `{profile}` não encontrado em `{path}` (execute `arkhe trust-root list` para ver os perfis disponíveis)",
            "perfil `{profile}` não encontrado em `{path}` (execute `arkhe trust-root list` para ver os perfis disponíveis)",
            "profile `{profile}` not found at `{path}` (run `arkhe trust-root list` to see available profiles)",
        ),
        "cli.trust_root.out.inspect_path" => (
            "Trust root:         {path}",
            "Trust root:         {path}",
            "Trust root:   {path}",
        ),
        "cli.trust_root.out.inspect_keys" => (
            "Chaves confiáveis:  {count}",
            "Chaves confiáveis:  {count}",
            "Trusted keys: {count}",
        ),
        "cli.trust_root.out.inspect_fingerprints" => (
            "Impressões digitais: {fingerprints}",
            "Impressões digitais: {fingerprints}",
            "Fingerprints: {fingerprints}",
        ),
        "cli.trust_root.out.inspect_empty" => (
            "Impressões digitais: (nenhuma)",
            "Impressões digitais: (nenhuma)",
            "Fingerprints: (none)",
        ),
        "cli.trust_root.out.list_active" => (
            "Trust root ativo: {path} ({count} chave(s))",
            "Trust root ativo: {path} ({count} chave(s))",
            "Active trust root: {path} ({count} key(s))",
        ),
        "cli.trust_root.out.list_active_missing" => (
            "Trust root ativo: não inicializado em {path} (execute `arkhe init` ou `arkhe trust-root add`)",
            "Trust root ativo: não inicializado em {path} (execute `arkhe init` ou `arkhe trust-root add`)",
            "Active trust root: not initialized at {path} (run `arkhe init` or `arkhe trust-root add`)",
        ),
        "cli.trust_root.out.list_active_invalid" => (
            "Trust root ativo: {path} (inválido: {error})",
            "Trust root ativo: {path} (inválido: {error})",
            "Active trust root: {path} (invalid: {error})",
        ),
        "cli.trust_root.out.list_profiles_header" => (
            "Perfis em {dir}:",
            "Perfis em {dir}:",
            "Profiles in {dir}:",
        ),
        "cli.trust_root.out.list_profiles_empty" => (
            "Perfis em {dir}: nenhum encontrado",
            "Perfis em {dir}: nenhum encontrado",
            "Profiles in {dir}: none found",
        ),
        "cli.trust_root.out.list_profile_entry" => (
            "  - {name}: {count} chave(s) [{fingerprints}] ({path})",
            "  - {name}: {count} chave(s) [{fingerprints}] ({path})",
            "  - {name}: {count} key(s) [{fingerprints}] ({path})",
        ),
        "cli.trust_root.out.list_profile_invalid" => (
            "  - {name}: inválido ({error}) ({path})",
            "  - {name}: inválido ({error}) ({path})",
            "  - {name}: invalid ({error}) ({path})",
        ),
        "cli.trust_root.out.add_success" => (
            "Trust root atualizado em {path}: {added} chave(s) adicionada(s) ({total} no total)",
            "Trust root atualizado em {path}: {added} chave(s) adicionada(s) ({total} no total)",
            "Updated trust root at {path}: added {added} key(s) ({total} total)",
        ),
        "cli.trust_root.out.add_unchanged" => (
            "Trust root em {path} já contém todas as chaves informadas ({total} no total)",
            "Trust root em {path} já contém todas as chaves indicadas ({total} no total)",
            "Trust root at {path} already contains all provided key(s) ({total} total)",
        ),
        "cli.trust_root.out.remove_success" => (
            "Trust root atualizado em {path}: {removed} chave(s) removida(s) ({remaining} restante(s))",
            "Trust root atualizado em {path}: {removed} chave(s) removida(s) ({remaining} restante(s))",
            "Updated trust root at {path}: removed {removed} key(s) ({remaining} remaining)",
        ),
        "cli.trust_root.out.use_success" => (
            "Perfil `{profile}` ativado em {path} ({count} chave(s))",
            "Perfil `{profile}` ativado em {path} ({count} chave(s))",
            "Activated profile `{profile}` at {path} ({count} key(s))",
        ),
        "cli.out.ovb_packed" => (
            "Pacote .ovb empacotado: {path} ({bytes} bytes, {receipts} recibos, {passed}/{total} passos verificados)",
            "Pacote .ovb empacotado: {path} ({bytes} bytes, {receipts} recibos, {passed}/{total} passos verificados)",
            "Packed .ovb bundle: {path} ({bytes} bytes, {receipts} receipts, {passed}/{total} checks passed)",
        ),
        "cli.out.file_label" => (
            "Arquivo:   {path}",
            "Arquivo:   {path}",
            "File:      {path}",
        ),
        "cli.out.verdict_fail_io" => (
            "Veredito: FAIL (erro de leitura: {error})",
            "Veredito: FAIL (erro de leitura: {error})",
            "Verdict: FAIL (I/O error: {error})",
        ),
        "cli.out.batch_summary" => (
            "Resumo do lote: {status} · {passed}/{total} pacotes aprovados ({failed} falhas)",
            "Resumo do lote: {status} · {passed}/{total} pacotes aprovados ({failed} falhas)",
            "Batch summary: {status} · {passed}/{total} bundles passed ({failed} failed)",
        ),
        "cli.out.replication.summary_title" => (
            "Resumo da verificação de replicação",
            "Resumo da verificação de replicação",
            "Replication verification summary",
        ),
        "cli.out.replication.hashes" => (
            "Hashes verificados: {passed}/{total} passos ({algorithm})",
            "Hashes verificados: {passed}/{total} passos ({algorithm})",
            "Verified hashes: {passed}/{total} checks ({algorithm})",
        ),
        "cli.out.replication.seeds" => (
            "Recibos/seeds verificados: {receipts} (raiz MMR: mmr:{mmr_root})",
            "Recibos/seeds verificados: {receipts} (raiz MMR: mmr:{mmr_root})",
            "Verified receipts/seeds: {receipts} (MMR root: mmr:{mmr_root})",
        ),
        "cli.out.replication.compute_cost" => (
            "Custo computacional: {total_checks} passos em {total_phases} fases ({bytes} bytes)",
            "Custo computacional: {total_checks} passos em {total_phases} fases ({bytes} bytes)",
            "Computational cost: {total_checks} checks across {total_phases} phases ({bytes} bytes)",
        ),
        "cli.verify_replication.about" => (
            "Verifica pacotes de replicação independente em modo fail-closed (hashes SHA-256, seeds, selo de protocolo e custo)",
            "Verifica pacotes de replicação independente em modo fail-closed (hashes SHA-256, seeds, selo de protocolo e custo)",
            "Verify independent replication bundles fail-closed (SHA-256 hashes, seeds, protocol seal, and cost accounting)",
        ),
        "cli.verify_replication.examples" => (
            "Exemplos:\n  arkhe verify-replication ./pacote-replicacao/\n  arkhe verify-replication ./pacote/replication_manifest.json --json\n  arkhe verify replication ./pacote/ --expected-protocol-seal <sha256> --max-cost 50.0",
            "Exemplos:\n  arkhe verify-replication ./pacote-replicacao/\n  arkhe verify-replication ./pacote/replication_manifest.json --json\n  arkhe verify replication ./pacote/ --expected-protocol-seal <sha256> --max-cost 50.0",
            "Examples:\n  arkhe verify-replication ./replication-bundle/\n  arkhe verify-replication ./bundle/replication_manifest.json --json\n  arkhe verify replication ./bundle/ --expected-protocol-seal <sha256> --max-cost 50.0",
        ),
        "cli.err.invalid_filename" => (
            "caminho sem nome de arquivo válido: `{path}`",
            "caminho sem nome de ficheiro válido: `{path}`",
            "path has no valid filename: `{path}`",
        ),
        "cli.err.invalid_manifest" => (
            "manifesto OVB inválido em `{path}`",
            "manifesto OVB inválido em `{path}`",
            "invalid OVB manifest at `{path}`",
        ),
        "cli.err.invalid_receipt_blake3" => (
            "hash BLAKE3 inválido para o recibo `{id}`: {error}",
            "hash BLAKE3 inválido para o recibo `{id}`: {error}",
            "invalid BLAKE3 hash for receipt `{id}`: {error}",
        ),
        "cli.err.keygen_generate" => (
            "falha ao gerar par de chaves ML-DSA-65: {error}",
            "falha ao gerar par de chaves ML-DSA-65: {error}",
            "failed to generate ML-DSA-65 keypair: {error}",
        ),
        "cli.err.keygen_save" => (
            "falha ao salvar par de chaves: {error}",
            "falha ao guardar par de chaves: {error}",
            "failed to save keypair: {error}",
        ),
        "cli.err.list_dir" => (
            "falha ao listar diretório `{path}`",
            "falha ao listar diretório `{path}`",
            "failed to list directory `{path}`",
        ),
        "cli.err.no_ovb_found" => (
            "nenhum arquivo .ovb encontrado nas entradas informadas",
            "nenhum ficheiro .ovb encontrado nas entradas indicadas",
            "no .ovb files found in the provided inputs",
        ),
        "cli.err.no_receipts_or_artifacts" => (
            "nenhum recibo ou artefato informado para empacotar no .ovb",
            "nenhum recibo ou artefacto indicado para empacotar no .ovb",
            "no receipts or artifacts provided to pack into .ovb",
        ),
        "cli.err.parallel_collect" => (
            "falha interna ao coletar resultados paralelos da verificação",
            "falha interna ao recolher resultados paralelos da verificação",
            "internal error collecting parallel verification results",
        ),
        "cli.err.read_artifact" => (
            "falha ao ler artefato `{path}`",
            "falha ao ler artefacto `{path}`",
            "failed to read artifact `{path}`",
        ),
        "cli.err.read_dir_entries" => (
            "falha ao ler entradas do diretório `{path}`",
            "falha ao ler entradas do diretório `{path}`",
            "failed to read directory entries in `{path}`",
        ),
        "cli.err.read_manifest" => (
            "falha ao ler manifesto `{path}`",
            "falha ao ler manifesto `{path}`",
            "failed to read manifest `{path}`",
        ),
        "cli.err.read_receipt_artifact" => (
            "falha ao ler artefato `{path}` do recibo `{id}`",
            "falha ao ler artefacto `{path}` do recibo `{id}`",
            "failed to read artifact `{path}` for receipt `{id}`",
        ),
        "cli.err.read_wasm" => (
            "falha ao ler módulo WASM `{path}`",
            "falha ao ler módulo WASM `{path}`",
            "failed to read WASM module `{path}`",
        ),
        "cli.err.signer_env_invalid" => (
            "chave do assinante inválida na variável de ambiente `{var}`: {error}",
            "chave do assinante inválida na variável de ambiente `{var}`: {error}",
            "invalid signer key in environment variable `{var}`: {error}",
        ),
        "cli.err.signer_env_missing" => (
            "variável de ambiente do assinante ausente: `{var}`",
            "variável de ambiente do assinante ausente: `{var}`",
            "missing signer environment variable: `{var}`",
        ),
        "cli.err.signer_external" => (
            "assinante externo ainda não suportado neste comando: `{spec}`",
            "assinante externo ainda não suportado neste comando: `{spec}`",
            "external signer not yet supported in this command: `{spec}`",
        ),
        "cli.err.signer_key_file" => (
            "falha ao carregar arquivo de chave do assinante `{spec}`: {error}",
            "falha ao carregar ficheiro de chave do assinante `{spec}`: {error}",
            "failed to load signer key file `{spec}`: {error}",
        ),
        "cli.err.signer_load" => (
            "falha ao carregar assinante `{spec}`: {error}",
            "falha ao carregar assinante `{spec}`: {error}",
            "failed to load signer `{spec}`: {error}",
        ),
        "cli.err.signer_seed_invalid" => (
            "semente de demonstração inválida em `{spec}`",
            "semente de demonstração inválida em `{spec}`",
            "invalid demo seed in `{spec}`",
        ),
        "cli.err.write_bundle" => (
            "falha ao gravar pacote .ovb em `{path}`",
            "falha ao gravar pacote .ovb em `{path}`",
            "failed to write .ovb bundle to `{path}`",
        ),
        "cli.out.keygen_fp" => (
            "Impressão digital: {fp}",
            "Impressão digital: {fp}",
            "Fingerprint:       {fp}",
        ),
        "cli.out.keygen_priv" => (
            "Chave privada:     {path}",
            "Chave privada:     {path}",
            "Private key:       {path}",
        ),
        "cli.out.keygen_pub" => (
            "Chave pública:     {path}",
            "Chave pública:     {path}",
            "Public key:        {path}",
        ),
        "cli.out.keygen_title" => (
            "Par de chaves ML-DSA-65 gerado com sucesso:",
            "Par de chaves ML-DSA-65 gerado com sucesso:",
            "Generated ML-DSA-65 keypair successfully:",
        ),
        _ => return None,
    };

    Some(match locale {
        Locale::PtBr => pt_br,
        Locale::PtPt => pt_pt,
        Locale::EnUs => en_us,
    })
}
