//! Rotina endurecida e fail-closed para abertura (bind) de Unix domain sockets (UDS).
//!
//! Garante, sem código `unsafe` e sem depender de `umask` global do processo:
//! 1. Diretório pai existente com permissão exata `0o700`, que **não** seja symlink
//!    (`symlink_metadata`) e pertença ao UID efetivo atual (`metadata.uid() == euid`);
//! 2. Inspeção prévia de `socket_path` via `symlink_metadata`: rejeita fail-closed se for
//!    symlink, arquivo regular, diretório ou qualquer tipo que não seja socket Unix;
//!    remove apenas quando `file_type().is_socket()` e `metadata.uid() == euid`;
//! 3. Validação do modo solicitado (`0o600` ou `0o660`, sem bits para "outros", execução ou
//!    bits especiais), `bind` atômico dentro do diretório pai `0o700`, aplicação de
//!    permissões e validação pós-bind via `symlink_metadata` antes de expor o listener.

use std::fs::{DirBuilder, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Erros fail-closed retornados ao abrir um Unix domain socket endurecido.
#[derive(Debug, Error)]
pub enum HardenedUnixBindError {
    /// Modo POSIX solicitado para o socket viola a política restritiva (`0o600` ou `0o660`).
    #[error("modo de socket Unix inválido {mode:04o}: apenas 0600 ou 0660 são permitidos")]
    InvalidSocketMode {
        /// Modo octal rejeitado.
        mode: u32,
    },

    /// Caminho do socket não possui nome de arquivo ou diretório pai explícito.
    #[error("caminho de socket Unix inválido '{}': diretório pai explícito é obrigatório", path.display())]
    MissingParentDir {
        /// Caminho rejeitado.
        path: PathBuf,
    },

    /// Diretório pai do socket é um symlink (rejeitado para evitar redirecionamento TOCTOU).
    #[error("diretório pai '{}' do socket Unix é um symlink e foi rejeitado", path.display())]
    ParentIsSymlink {
        /// Caminho do diretório pai rejeitado.
        path: PathBuf,
    },

    /// Caminho do diretório pai existe, mas não é um diretório.
    #[error("caminho pai '{}' do socket Unix não é um diretório", path.display())]
    ParentNotDirectory {
        /// Caminho pai rejeitado.
        path: PathBuf,
    },

    /// Diretório pai não pertence ao UID efetivo atual do processo.
    #[error(
        "diretório pai '{}' pertence ao UID {actual_uid}, esperado UID efetivo {expected_uid}",
        path.display()
    )]
    ParentOwnershipMismatch {
        /// Caminho do diretório pai.
        path: PathBuf,
        /// UID efetivo esperado.
        expected_uid: u32,
        /// UID encontrado nos metadados do diretório.
        actual_uid: u32,
    },

    /// Diretório pai já existe com permissões diferentes de `0o700`.
    #[error(
        "diretório pai '{}' possui permissões inseguras {actual_mode:04o} (exigido 0700)",
        path.display()
    )]
    ParentInsecurePermissions {
        /// Caminho do diretório pai.
        path: PathBuf,
        /// Modo POSIX observado (incluindo bits especiais).
        actual_mode: u32,
    },

    /// O caminho do socket já existe e é um symlink, arquivo regular, diretório ou outro tipo não-socket.
    #[error(
        "caminho do socket '{}' já existe como {kind} e não pode ser removido ou sobrescrito",
        path.display()
    )]
    SocketPathRejected {
        /// Caminho do socket rejeitado.
        path: PathBuf,
        /// Tipo de entrada encontrado no sistema de arquivos.
        kind: &'static str,
    },

    /// O socket pré-existente (ou recém-vinculado) não pertence ao UID efetivo atual.
    #[error(
        "socket Unix '{}' pertence ao UID {actual_uid}, esperado UID efetivo {expected_uid}",
        path.display()
    )]
    SocketOwnershipMismatch {
        /// Caminho do socket.
        path: PathBuf,
        /// UID efetivo esperado.
        expected_uid: u32,
        /// UID encontrado no socket.
        actual_uid: u32,
    },

    /// As permissões observadas no socket após o `bind` divergem do modo exigido.
    #[error(
        "socket Unix '{}' ficou com permissões {actual_mode:04o}, esperado {expected_mode:04o}",
        path.display()
    )]
    SocketModeMismatch {
        /// Caminho do socket.
        path: PathBuf,
        /// Modo esperado.
        expected_mode: u32,
        /// Modo efetivamente observado após `set_permissions`.
        actual_mode: u32,
    },

    /// Falha de E/S do sistema operacional durante criação, remoção ou `bind`.
    #[error("falha de E/S ao preparar socket Unix '{}': {source}", path.display())]
    Io {
        /// Caminho associado à operação que falhou.
        path: PathBuf,
        /// Erro subjacente de E/S.
        #[source]
        source: std::io::Error,
    },
}

/// Obtém o UID efetivo do processo atual sem código `unsafe`.
pub fn current_effective_uid() -> Result<u32, std::io::Error> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(effective) = parts.next() {
                    if let Ok(uid) = effective.parse::<u32>() {
                        return Ok(uid);
                    }
                }
            }
        }
    }
    let meta = std::fs::metadata("/proc/self")?;
    Ok(meta.uid())
}

fn describe_file_type(ft: std::fs::FileType) -> &'static str {
    if ft.is_symlink() {
        "symlink"
    } else if ft.is_file() {
        "arquivo regular"
    } else if ft.is_dir() {
        "diretório"
    } else if ft.is_fifo() {
        "FIFO"
    } else if ft.is_block_device() {
        "dispositivo de bloco"
    } else if ft.is_char_device() {
        "dispositivo de caractere"
    } else {
        "entrada não-socket"
    }
}

fn cleanup_owned_socket_best_effort(path: &Path, euid: u32) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if !ft.is_symlink() && ft.is_socket() && meta.uid() == euid {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Abre um [`std::os::unix::net::UnixListener`] endurecido e fail-closed em `path` com
/// permissões `mode` (`0o600` ou `0o660`).
///
/// Rejeita fail-closed se:
/// - `mode` não for `0o600` nem `0o660`;
/// - `path` não tiver diretório pai explícito ou nome de arquivo;
/// - o diretório pai for symlink, não for diretório, não pertencer ao UID efetivo atual
///   ou já existir com permissões diferentes de `0o700`;
/// - `path` já existir como symlink, arquivo regular, diretório ou socket pertencente a outro UID;
/// - a validação pós-bind via `symlink_metadata` não confirmar socket pertencente ao UID efetivo
///   com o modo exato solicitado.
pub fn bind_hardened_unix_listener(
    path: impl AsRef<Path>,
    mode: u32,
) -> Result<UnixListener, HardenedUnixBindError> {
    let path = path.as_ref();

    // 1. Valida modo solicitado (apenas 0o600 ou 0o660; sem bits world, exec ou especiais).
    if mode != 0o600 && mode != 0o660 {
        return Err(HardenedUnixBindError::InvalidSocketMode { mode });
    }

    // 2. Exige nome de arquivo e diretório pai explícito.
    if path.file_name().is_none() {
        return Err(HardenedUnixBindError::MissingParentDir {
            path: path.to_path_buf(),
        });
    }
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(HardenedUnixBindError::MissingParentDir {
            path: path.to_path_buf(),
        });
    };

    let euid = current_effective_uid().map_err(|source| HardenedUnixBindError::Io {
        path: PathBuf::from("/proc/self"),
        source,
    })?;

    // 3. Garante que o diretório pai exista com modo 0o700, não seja symlink e pertença ao euid.
    let parent_meta = match std::fs::symlink_metadata(parent) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(parent)
                .map_err(|source| HardenedUnixBindError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            std::fs::set_permissions(parent, Permissions::from_mode(0o700)).map_err(|source| {
                HardenedUnixBindError::Io {
                    path: parent.to_path_buf(),
                    source,
                }
            })?;
            std::fs::symlink_metadata(parent).map_err(|source| HardenedUnixBindError::Io {
                path: parent.to_path_buf(),
                source,
            })?
        }
        Err(source) => {
            return Err(HardenedUnixBindError::Io {
                path: parent.to_path_buf(),
                source,
            });
        }
    };

    if parent_meta.file_type().is_symlink() {
        return Err(HardenedUnixBindError::ParentIsSymlink {
            path: parent.to_path_buf(),
        });
    }
    if !parent_meta.file_type().is_dir() {
        return Err(HardenedUnixBindError::ParentNotDirectory {
            path: parent.to_path_buf(),
        });
    }
    if parent_meta.uid() != euid {
        return Err(HardenedUnixBindError::ParentOwnershipMismatch {
            path: parent.to_path_buf(),
            expected_uid: euid,
            actual_uid: parent_meta.uid(),
        });
    }
    let parent_mode = parent_meta.permissions().mode() & 0o7777;
    // Diretórios graváveis por grupo/outros ou com bits especiais (setuid/setgid/sticky)
    // permitem plantio de symlinks por terceiros e são rejeitados fail-closed.
    if (parent_mode & 0o7022) != 0 {
        return Err(HardenedUnixBindError::ParentInsecurePermissions {
            path: parent.to_path_buf(),
            actual_mode: parent_mode,
        });
    }
    if parent_mode != 0o700 {
        std::fs::set_permissions(parent, Permissions::from_mode(0o700)).map_err(|source| {
            HardenedUnixBindError::Io {
                path: parent.to_path_buf(),
                source,
            }
        })?;
        let recheck_meta =
            std::fs::symlink_metadata(parent).map_err(|source| HardenedUnixBindError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        if recheck_meta.file_type().is_symlink() {
            return Err(HardenedUnixBindError::ParentIsSymlink {
                path: parent.to_path_buf(),
            });
        }
        if !recheck_meta.file_type().is_dir() {
            return Err(HardenedUnixBindError::ParentNotDirectory {
                path: parent.to_path_buf(),
            });
        }
        if recheck_meta.uid() != euid {
            return Err(HardenedUnixBindError::ParentOwnershipMismatch {
                path: parent.to_path_buf(),
                expected_uid: euid,
                actual_uid: recheck_meta.uid(),
            });
        }
        let recheck_mode = recheck_meta.permissions().mode() & 0o7777;
        if recheck_mode != 0o700 {
            return Err(HardenedUnixBindError::ParentInsecurePermissions {
                path: parent.to_path_buf(),
                actual_mode: recheck_mode,
            });
        }
    }

    // 4. Inspeciona `path` com `symlink_metadata` antes de qualquer remoção.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() || !ft.is_socket() {
                return Err(HardenedUnixBindError::SocketPathRejected {
                    path: path.to_path_buf(),
                    kind: describe_file_type(ft),
                });
            }
            if meta.uid() != euid {
                return Err(HardenedUnixBindError::SocketOwnershipMismatch {
                    path: path.to_path_buf(),
                    expected_uid: euid,
                    actual_uid: meta.uid(),
                });
            }
            std::fs::remove_file(path).map_err(|source| HardenedUnixBindError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(HardenedUnixBindError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    // 5. Realiza o `bind` dentro do diretório pai `0o700` privado e aplica permissões.
    let listener = UnixListener::bind(path).map_err(|source| HardenedUnixBindError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if let Err(source) = std::fs::set_permissions(path, Permissions::from_mode(mode)) {
        drop(listener);
        cleanup_owned_socket_best_effort(path, euid);
        return Err(HardenedUnixBindError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    // 6. Valida pós-bind via `symlink_metadata` antes de expor o listener.
    let post_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(source) => {
            drop(listener);
            cleanup_owned_socket_best_effort(path, euid);
            return Err(HardenedUnixBindError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let post_ft = post_meta.file_type();
    if post_ft.is_symlink() || !post_ft.is_socket() {
        drop(listener);
        return Err(HardenedUnixBindError::SocketPathRejected {
            path: path.to_path_buf(),
            kind: describe_file_type(post_ft),
        });
    }
    if post_meta.uid() != euid {
        drop(listener);
        return Err(HardenedUnixBindError::SocketOwnershipMismatch {
            path: path.to_path_buf(),
            expected_uid: euid,
            actual_uid: post_meta.uid(),
        });
    }
    let actual_mode = post_meta.permissions().mode() & 0o7777;
    if actual_mode != mode {
        drop(listener);
        cleanup_owned_socket_best_effort(path, euid);
        return Err(HardenedUnixBindError::SocketModeMismatch {
            path: path.to_path_buf(),
            expected_mode: mode,
            actual_mode,
        });
    }

    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "arkhe-uds-hardened-{}-{}-{seq}",
                label,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(&path).expect("criar diretório temporário");
            std::fs::set_permissions(&path, Permissions::from_mode(0o700))
                .expect("definir 0o700 no diretório temporário");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn rejects_symlink_at_socket_path_without_deleting_target() {
        let dir = TestDir::new("symlink");
        let target = dir.path().join("protected.txt");
        std::fs::write(&target, b"conteudo-protegido").expect("gravar alvo");
        let sock_link = dir.path().join("service.sock");
        symlink(&target, &sock_link).expect("criar symlink");

        let err = bind_hardened_unix_listener(&sock_link, 0o600)
            .expect_err("symlink em socket_path deve falhar fechado");
        assert!(
            matches!(
                err,
                HardenedUnixBindError::SocketPathRejected {
                    kind: "symlink",
                    ..
                }
            ),
            "erro inesperado: {err:?}"
        );
        assert!(
            std::fs::symlink_metadata(&sock_link)
                .expect("symlink preservado")
                .file_type()
                .is_symlink(),
            "symlink não deve ser removido"
        );
        assert_eq!(
            std::fs::read(&target).expect("alvo intacto"),
            b"conteudo-protegido"
        );
    }

    #[test]
    fn rejects_dangling_symlink_at_socket_path() {
        let dir = TestDir::new("dangling-symlink");
        let missing_target = dir.path().join("nonexistent-target");
        let sock_link = dir.path().join("dangling.sock");
        symlink(&missing_target, &sock_link).expect("criar symlink pendente");

        let err = bind_hardened_unix_listener(&sock_link, 0o600)
            .expect_err("symlink pendente em socket_path deve falhar fechado");
        assert!(
            matches!(
                err,
                HardenedUnixBindError::SocketPathRejected {
                    kind: "symlink",
                    ..
                }
            ),
            "erro inesperado: {err:?}"
        );
    }

    #[test]
    fn rejects_regular_file_and_directory_at_socket_path() {
        let dir = TestDir::new("regular-and-dir");
        let reg_file = dir.path().join("regular.sock");
        std::fs::write(&reg_file, b"nao-apagar").expect("gravar arquivo regular");

        let err_file = bind_hardened_unix_listener(&reg_file, 0o600)
            .expect_err("arquivo regular em socket_path deve falhar fechado");
        assert!(
            matches!(
                err_file,
                HardenedUnixBindError::SocketPathRejected {
                    kind: "arquivo regular",
                    ..
                }
            ),
            "erro inesperado: {err_file:?}"
        );
        assert_eq!(
            std::fs::read(&reg_file).expect("arquivo preservado"),
            b"nao-apagar"
        );

        let sub_dir = dir.path().join("dir.sock");
        std::fs::create_dir(&sub_dir).expect("criar diretório");
        let err_dir = bind_hardened_unix_listener(&sub_dir, 0o600)
            .expect_err("diretório em socket_path deve falhar fechado");
        assert!(
            matches!(
                err_dir,
                HardenedUnixBindError::SocketPathRejected {
                    kind: "diretório",
                    ..
                }
            ),
            "erro inesperado: {err_dir:?}"
        );
        assert!(sub_dir.is_dir(), "diretório não deve ser removido");
    }

    #[test]
    fn rejects_symlink_and_permissive_parent_directory() {
        let dir = TestDir::new("parent-checks");

        // 1. Diretório pai como symlink -> rejeitado.
        let real_parent = dir.path().join("real-parent");
        DirBuilder::new()
            .mode(0o700)
            .create(&real_parent)
            .expect("criar real-parent");
        let link_parent = dir.path().join("link-parent");
        symlink(&real_parent, &link_parent).expect("criar symlink pai");
        let err_link = bind_hardened_unix_listener(link_parent.join("app.sock"), 0o600)
            .expect_err("diretório pai symlink deve falhar fechado");
        assert!(
            matches!(err_link, HardenedUnixBindError::ParentIsSymlink { .. }),
            "erro inesperado: {err_link:?}"
        );

        // 2. Diretório pai gravável por grupo/outros (0o770 / 0o777) -> rejeitado fail-closed.
        let loose_parent = dir.path().join("loose-parent");
        std::fs::create_dir(&loose_parent).expect("criar loose-parent");
        for insecure_mode in [0o770, 0o777] {
            std::fs::set_permissions(&loose_parent, Permissions::from_mode(insecure_mode))
                .expect("definir permissão insegura");
            let err_mode = bind_hardened_unix_listener(loose_parent.join("app.sock"), 0o600)
                .expect_err("diretório pai gravável por grupo/outros deve falhar fechado");
            assert!(
                matches!(
                    err_mode,
                    HardenedUnixBindError::ParentInsecurePermissions { actual_mode, .. }
                        if actual_mode == insecure_mode
                ),
                "erro inesperado para {insecure_mode:04o}: {err_mode:?}"
            );
        }

        // 3. Diretório pai próprio com 0o755 (somente dono grava) é endurecido para 0o700 antes do bind.
        let owned_755 = dir.path().join("owned-755");
        std::fs::create_dir(&owned_755).expect("criar owned-755");
        std::fs::set_permissions(&owned_755, Permissions::from_mode(0o755)).expect("definir 0o755");
        let listener =
            bind_hardened_unix_listener(owned_755.join("app.sock"), 0o600).expect("bind em 0o755");
        assert_eq!(
            std::fs::symlink_metadata(&owned_755)
                .expect("meta owned-755")
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        drop(listener);
    }

    #[test]
    fn rejects_insecure_socket_modes() {
        let dir = TestDir::new("bad-modes");
        for bad_mode in [0o000, 0o644, 0o666, 0o700, 0o777, 0o4600] {
            let err = bind_hardened_unix_listener(dir.path().join("bad.sock"), bad_mode)
                .expect_err("modo inseguro deve ser rejeitado");
            assert!(
                matches!(err, HardenedUnixBindError::InvalidSocketMode { mode } if mode == bad_mode),
                "esperado InvalidSocketMode para {bad_mode:04o}, obtido {err:?}"
            );
        }
    }

    #[test]
    fn creates_0700_parent_binds_0600_socket_and_replaces_owned_stale_socket() {
        let dir = TestDir::new("valid-bind");
        let nested_parent = dir.path().join("nested-private");
        let sock_path = nested_parent.join("daemon.sock");

        let listener1 =
            bind_hardened_unix_listener(&sock_path, 0o600).expect("primeiro bind endurecido");
        let parent_meta = std::fs::symlink_metadata(&nested_parent).expect("parent meta");
        assert_eq!(parent_meta.permissions().mode() & 0o7777, 0o700);
        assert_eq!(parent_meta.uid(), current_effective_uid().expect("euid"));

        let sock_meta = std::fs::symlink_metadata(&sock_path).expect("sock meta");
        assert!(sock_meta.file_type().is_socket());
        assert_eq!(sock_meta.permissions().mode() & 0o7777, 0o600);

        // Fecha o listener mantendo o socket obsoleto em disco; o próximo bind deve substituí-lo.
        drop(listener1);
        assert!(std::fs::symlink_metadata(&sock_path)
            .expect("socket obsoleto ainda existe")
            .file_type()
            .is_socket());

        let listener2 = bind_hardened_unix_listener(&sock_path, 0o600)
            .expect("segundo bind deve substituir socket obsoleto do mesmo UID");
        let sock_meta2 = std::fs::symlink_metadata(&sock_path).expect("sock meta 2");
        assert!(sock_meta2.file_type().is_socket());
        assert_eq!(sock_meta2.permissions().mode() & 0o7777, 0o600);
        drop(listener2);
    }
}
