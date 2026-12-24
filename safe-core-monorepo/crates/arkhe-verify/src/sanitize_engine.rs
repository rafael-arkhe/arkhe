//! Motor interno de sanitização streaming GGUF do Gate 0.
//!
//! Este submódulo concentra as abstrações de leitura sequencial e o percurso
//! fail-closed sobre os bytes crus (`SanitizeError`, `ByteSource`,
//! `SliceSource`, `ReaderSource`, `Sanitizer` e `scalar_width`), preservando a
//! API pública e os re-exports congelados em [`super`] (`sanitize.rs`) e
//! `lib.rs`.
