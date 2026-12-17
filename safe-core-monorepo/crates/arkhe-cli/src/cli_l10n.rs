//! Chaves de localização específicas de `arkhe-cli` introduzidas em PR #535
//! após a fixação do commit canônico de `arkhe-l10n` em `rafael-arkhe/arkhe-chain`.
//!
//! Delega primeiro para `arkhe_l10n::lookup_generated`; assim que o catálogo
//! canônico em `arkhe-chain` incorporar estas chaves e o SHA for atualizado,
//! este fallback torna-se inerte e pode ser removido.

use arkhe_l10n::Locale;

pub fn t_for(locale: Locale, key: &str) -> &str {
    if let Some(val) = arkhe_l10n::lookup_generated(locale, key) {
        return val;
    }
    if let Some(val) = lookup_cli_fallback(locale, key) {
        return val;
    }
    arkhe_l10n::t_for(locale, key)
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
            "Inspeciona, lista perfis e adiciona chaves ao trust root local",
            "Inspeciona, lista perfis e adiciona chaves ao trust root local",
            "Inspect, list profiles, and add keys to the local trust root",
        ),
        "cli.trust_root.examples" => (
            "Exemplos:\n  arkhe trust-root inspect\n  arkhe trust-root inspect --json\n  arkhe trust-root list\n  arkhe trust-root add --public-key ./assinante.pub",
            "Exemplos:\n  arkhe trust-root inspect\n  arkhe trust-root inspect --json\n  arkhe trust-root list\n  arkhe trust-root add --public-key ./assinante.pub",
            "Examples:\n  arkhe trust-root inspect\n  arkhe trust-root inspect --json\n  arkhe trust-root list\n  arkhe trust-root add --public-key ./signer.pub",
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
        _ => return None,
    };

    Some(match locale {
        Locale::PtBr => pt_br,
        Locale::PtPt => pt_pt,
        Locale::EnUs => en_us,
    })
}
