//! Hardware Intel TDX quote generation via Linux TSM configfs or `/dev/tdx-guest`.
//!
//! Two Linux backends are probed, in order:
//!
//! 1. Linux TSM configfs report interface (`/sys/kernel/config/tsm/report`):
//!    creates a temporary report directory, writes the 64-byte `report_data` to
//!    `inblob`, reads the raw DCAP quote bytes from `outblob`, and removes the
//!    temporary directory.
//! 2. The legacy TDX guest device (`/dev/tdx-guest`) via `TDX_CMD_GET_QUOTE`
//!    ioctl, using an ioctl request number derived from `size_of::<TdxGetQuoteReq>()`.
//!
//! Off a TDX host or off Linux, every hardware quote request fails closed with
//! a typed [`TeeError::QuoteGenerationUnsupported`] or
//! [`TeeError::QuoteGenerationFailed`] error.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{TeeError, TeeResult};
use crate::report_data::REPORT_DATA_LEN;
use crate::rtmr::{
    IOC_DIRSHIFT, IOC_NRSHIFT, IOC_SIZEBITS, IOC_SIZESHIFT, IOC_TYPESHIFT, IOC_WRITE,
    TDX_GUEST_DEVICE,
};

/// Default Linux TSM configfs report directory (probed first).
pub const TSM_REPORT_CONFIGFS_DIR: &str = "/sys/kernel/config/tsm/report";

/// Maximum quote buffer size accepted by the `/dev/tdx-guest` ioctl backend (16 KiB).
pub const MAX_TDX_QUOTE_BYTES: usize = 16 * 1024;

/// `_IOC_READ` — kernel writes to userspace.
pub const IOC_READ: u32 = 2;

/// `_IOWR(type, nr, size)`, computed from `size_of` rather than hand-transcribed.
pub const fn iowr(type_: u8, nr: u8, size: usize) -> u64 {
    let size_bits = (size as u32) & ((1 << IOC_SIZEBITS) - 1);
    (((IOC_READ | IOC_WRITE) << IOC_DIRSHIFT)
        | (size_bits << IOC_SIZESHIFT)
        | ((type_ as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)) as u64
}

/// Request payload for `TDX_CMD_GET_QUOTE` on `/dev/tdx-guest`.
///
/// Mirrors the Linux kernel `struct tdx_quote_req` (`buf` pointer + `len`),
/// where `buf` holds the 64-byte `report_data` input on entry and receives the
/// raw DCAP quote bytes on return.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdxGetQuoteReq {
    /// Userspace buffer pointer containing `report_data` (input) and quote bytes (output).
    pub buf: u64,
    /// Buffer length in bytes (input capacity; updated with quote length on return).
    pub len: u64,
}

/// `TDX_CMD_GET_QUOTE` ioctl request number derived from `size_of::<TdxGetQuoteReq>()`.
pub const TDX_GET_QUOTE_IOCTL: u64 = iowr(b'T', 2, core::mem::size_of::<TdxGetQuoteReq>());

/// Which hardware quote-generation backend the host exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TdxQuoteBackend {
    /// `/sys/kernel/config/tsm/report` — Linux TSM configfs report interface.
    ConfigfsTsm,
    /// `/dev/tdx-guest` — Linux TDX guest character device.
    TdxGuestDevice,
}

impl TdxQuoteBackend {
    /// Stable lowercase identifier for logs and JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            TdxQuoteBackend::ConfigfsTsm => "configfs-tsm",
            TdxQuoteBackend::TdxGuestDevice => "tdx-guest-device",
        }
    }
}

/// Counter for unique temporary TSM configfs report directory names.
static TSM_ENTRY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Lê os bytes brutos do `outblob` TSM respeitando o limite máximo
/// [`MAX_TDX_QUOTE_BYTES`] e rejeitando respostas vazias (fail-closed).
pub fn read_tsm_outblob(outblob_path: &Path) -> TeeResult<Vec<u8>> {
    let file = File::open(outblob_path).map_err(|e| TeeError::QuoteGenerationFailed {
        backend: TdxQuoteBackend::ConfigfsTsm.as_str().to_string(),
        reason: format!("open {}: {e}", outblob_path.display()),
    })?;

    let mut quote = Vec::new();
    let limit = (MAX_TDX_QUOTE_BYTES as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut quote)
        .map_err(|e| TeeError::QuoteGenerationFailed {
            backend: TdxQuoteBackend::ConfigfsTsm.as_str().to_string(),
            reason: format!("read {}: {e}", outblob_path.display()),
        })?;

    if quote.is_empty() {
        return Err(TeeError::QuoteGenerationFailed {
            backend: TdxQuoteBackend::ConfigfsTsm.as_str().to_string(),
            reason: format!("{} returned empty quote", outblob_path.display()),
        });
    }

    if quote.len() > MAX_TDX_QUOTE_BYTES {
        return Err(TeeError::QuoteGenerationFailed {
            backend: TdxQuoteBackend::ConfigfsTsm.as_str().to_string(),
            reason: format!(
                "{} exceeds maximum allowed quote size of {MAX_TDX_QUOTE_BYTES} bytes",
                outblob_path.display()
            ),
        });
    }

    Ok(quote)
}

/// Generate a raw TDX DCAP quote using a custom TSM configfs root directory.
///
/// Exposed so unit tests can exercise the TSM `inblob` -> `outblob` protocol
/// against a temporary directory without requiring kernel configfs privileges.
pub fn generate_tdx_quote_via_tsm_dir(
    tsm_root: &Path,
    report_data: &[u8; REPORT_DATA_LEN],
) -> TeeResult<Vec<u8>> {
    if !tsm_root.is_dir() {
        return Err(TeeError::QuoteGenerationUnsupported {
            tried: tsm_root.display().to_string(),
        });
    }

    let seq = TSM_ENTRY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let entry_dir = tsm_root.join(format!("arkhe-tdx-{}-{seq}", std::process::id()));
    std::fs::create_dir(&entry_dir).map_err(|e| TeeError::QuoteGenerationFailed {
        backend: TdxQuoteBackend::ConfigfsTsm.as_str().to_string(),
        reason: format!("mkdir {}: {e}", entry_dir.display()),
    })?;

    let result = (|| -> TeeResult<Vec<u8>> {
        let inblob_path = entry_dir.join("inblob");
        std::fs::write(&inblob_path, report_data).map_err(|e| TeeError::QuoteGenerationFailed {
            backend: TdxQuoteBackend::ConfigfsTsm.as_str().to_string(),
            reason: format!("write {}: {e}", inblob_path.display()),
        })?;

        let outblob_path = entry_dir.join("outblob");
        read_tsm_outblob(&outblob_path)
    })();

    let _ = std::fs::remove_dir_all(&entry_dir);
    result
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    /// Always `None`: no TDX quote backend exists off Linux.
    pub fn detect_quote_backend() -> Option<TdxQuoteBackend> {
        None
    }

    /// Fails closed with [`TeeError::QuoteGenerationUnsupported`].
    pub fn generate_tdx_quote(_report_data: &[u8; REPORT_DATA_LEN]) -> TeeResult<Vec<u8>> {
        Err(TeeError::QuoteGenerationUnsupported {
            tried: format!("{TSM_REPORT_CONFIGFS_DIR} and {TDX_GUEST_DEVICE} (non-Linux platform)"),
        })
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::os::unix::io::AsRawFd;

    use super::*;

    /// Probe order: Linux TSM configfs first, then `/dev/tdx-guest`.
    pub fn detect_quote_backend() -> Option<TdxQuoteBackend> {
        if Path::new(TSM_REPORT_CONFIGFS_DIR).is_dir() {
            Some(TdxQuoteBackend::ConfigfsTsm)
        } else if Path::new(TDX_GUEST_DEVICE).exists() {
            Some(TdxQuoteBackend::TdxGuestDevice)
        } else {
            None
        }
    }

    /// Obtain a raw DCAP quote via `TDX_CMD_GET_QUOTE` on `/dev/tdx-guest`.
    fn generate_via_tdx_guest_device(report_data: &[u8; REPORT_DATA_LEN]) -> TeeResult<Vec<u8>> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(TDX_GUEST_DEVICE)
            .map_err(|e| TeeError::QuoteGenerationFailed {
                backend: TdxQuoteBackend::TdxGuestDevice.as_str().to_string(),
                reason: format!("open {TDX_GUEST_DEVICE}: {e}"),
            })?;

        let mut buf = vec![0u8; MAX_TDX_QUOTE_BYTES];
        buf[..REPORT_DATA_LEN].copy_from_slice(report_data);

        let mut req = TdxGetQuoteReq {
            buf: buf.as_mut_ptr() as u64,
            len: buf.len() as u64,
        };

        // SAFETY: `file` is a valid open descriptor for the duration of the ioctl;
        // `req` is a live `#[repr(C)]` struct whose `buf` points to a live, uniquely
        // owned `Vec<u8>` of length `req.len`. The ioctl number is derived from
        // `size_of::<TdxGetQuoteReq>()`.
        #[allow(unsafe_code)]
        let ret = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                TDX_GET_QUOTE_IOCTL as libc::c_ulong,
                &mut req as *mut TdxGetQuoteReq,
            )
        };

        if ret != 0 {
            let err = std::io::Error::last_os_error();
            return Err(TeeError::QuoteGenerationFailed {
                backend: TdxQuoteBackend::TdxGuestDevice.as_str().to_string(),
                reason: format!(
                    "ioctl(TDX_CMD_GET_QUOTE): {err} (errno {:?})",
                    err.raw_os_error()
                ),
            });
        }

        let out_len = req.len as usize;
        if out_len == 0 || out_len > buf.len() {
            return Err(TeeError::QuoteGenerationFailed {
                backend: TdxQuoteBackend::TdxGuestDevice.as_str().to_string(),
                reason: format!("invalid quote length returned by kernel: {out_len}"),
            });
        }

        buf.truncate(out_len);
        Ok(buf)
    }

    /// Generate a hardware TDX DCAP quote binding `report_data` (64 bytes).
    ///
    /// Probes Linux TSM configfs (`/sys/kernel/config/tsm/report`) first and
    /// falls back to `/dev/tdx-guest`. Fails closed off TDX hardware.
    pub fn generate_tdx_quote(report_data: &[u8; REPORT_DATA_LEN]) -> TeeResult<Vec<u8>> {
        match detect_quote_backend() {
            Some(TdxQuoteBackend::ConfigfsTsm) => {
                generate_tdx_quote_via_tsm_dir(Path::new(TSM_REPORT_CONFIGFS_DIR), report_data)
            }
            Some(TdxQuoteBackend::TdxGuestDevice) => generate_via_tdx_guest_device(report_data),
            None => Err(TeeError::QuoteGenerationUnsupported {
                tried: format!("{TSM_REPORT_CONFIGFS_DIR} and {TDX_GUEST_DEVICE}"),
            }),
        }
    }
}

pub use platform::{detect_quote_backend, generate_tdx_quote};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_number_matches_tdx_get_quote_struct_size() {
        assert_eq!(core::mem::size_of::<TdxGetQuoteReq>(), 16);
        assert_eq!(TDX_GET_QUOTE_IOCTL, iowr(b'T', 2, 16));
        assert_eq!((TDX_GET_QUOTE_IOCTL >> IOC_TYPESHIFT) & 0xff, b'T' as u64);
        assert_eq!(TDX_GET_QUOTE_IOCTL & 0xff, 2);
        // Direction bits must be Read | Write (0xC000_0000).
        assert_eq!(TDX_GET_QUOTE_IOCTL & 0xC000_0000, 0xC000_0000);
    }

    #[test]
    fn missing_tsm_dir_fails_closed() {
        let missing = Path::new("/nonexistent/arkhe-tsm-report-dir");
        match generate_tdx_quote_via_tsm_dir(missing, &[0x11u8; REPORT_DATA_LEN]) {
            Err(TeeError::QuoteGenerationUnsupported { tried }) => {
                assert!(tried.contains("arkhe-tsm-report-dir"));
            }
            other => panic!("expected QuoteGenerationUnsupported, got {other:?}"),
        }
    }

    #[test]
    fn backend_names_are_stable() {
        assert_eq!(TdxQuoteBackend::ConfigfsTsm.as_str(), "configfs-tsm");
        assert_eq!(TdxQuoteBackend::TdxGuestDevice.as_str(), "tdx-guest-device");
    }

    #[test]
    fn read_tsm_outblob_rejects_oversized_and_accepts_max_bound() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-tee-quote-gen-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let exact_path = dir.join("outblob-exact");
        std::fs::write(&exact_path, vec![0x7au8; MAX_TDX_QUOTE_BYTES]).unwrap();
        let exact = read_tsm_outblob(&exact_path).expect("quote no limite exato deve ser aceita");
        assert_eq!(exact.len(), MAX_TDX_QUOTE_BYTES);

        let oversized_path = dir.join("outblob-oversized");
        std::fs::write(&oversized_path, vec![0x7bu8; MAX_TDX_QUOTE_BYTES + 1]).unwrap();
        match read_tsm_outblob(&oversized_path) {
            Err(TeeError::QuoteGenerationFailed { backend, reason }) => {
                assert_eq!(backend, "configfs-tsm");
                assert!(reason.contains("exceeds maximum allowed quote size"));
            }
            other => panic!(
                "esperava QuoteGenerationFailed para outblob acima do limite, obtido {other:?}"
            ),
        }

        let empty_path = dir.join("outblob-empty");
        std::fs::write(&empty_path, []).unwrap();
        assert!(matches!(
            read_tsm_outblob(&empty_path),
            Err(TeeError::QuoteGenerationFailed { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
