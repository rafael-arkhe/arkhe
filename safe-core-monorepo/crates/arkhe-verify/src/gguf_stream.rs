//! Motor interno de leitura em streaming com controle de orçamento para
//! metadados KV GGUF.
//!
//! Este submódulo concentra as abstrações de leitura sequencial em passagem
//! única e o parser limitado de metadados (`HashingReader`, `KvStep`,
//! `RawValue`, `MAX_GGUF_ARRAY_DEPTH`, `consume_budget`, `read_u32_le_budget`,
//! `read_u64_le_budget`, `read_bounded_gguf_string`, `gguf_type_name`,
//! `read_gguf_value` e `read_kv_entry`), preservando 100% da API pública e dos
//! re-exports congelados em [`super`] (`gguf.rs`) e `lib.rs`.
