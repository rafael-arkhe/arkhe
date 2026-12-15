# Kernels C Arquivados (`archive/c-kernels/`)

Este diretório preserva os kernels C auxiliares anteriormente mantidos na raiz do repositório (`arpa_randcast.c`, `cluster_client.c`, `no_cloning.c`, `likelihood_kernel.c` e `thermodynamics_kernel.c`), separados dos kernels de segurança ativos integrados via FFI em [`crates/arkhe-safety-kernels-sys/`](../../crates/arkhe-safety-kernels-sys/).

- Os kernels ativos de segurança (`zeno_veto.c`, `observador_primordial.c`, `metatron_unitary_kernel.c`, `coherence.h` e `zeno_params.h`) vivem em `crates/arkhe-safety-kernels-sys/csrc/` e são compilados via `build.rs` com `cc`.
- Os arquivos preservados aqui continuam referenciados pela matriz de governança Lean quando aplicável (`tools/scripts/governance_c_kernels_manifest.json`).
