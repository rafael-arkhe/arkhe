//! Adaptadores de ferramentas embutidas (`CodeInterpreterTool` e `FetchUrlTool`)
//! e controles determinísticos de sandbox WASI e anti-SSRF/HTTP.

pub use crate::executor::{
    CodeInterpreterLimits, CodeInterpreterOutput, CodeInterpreterRequest, CodeInterpreterTool,
    FetchUrlTool, CODE_INTERPRETER_CAPABILITY, DEFAULT_CODE_INTERPRETER_MAX_FUEL,
    DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES, DEFAULT_CODE_INTERPRETER_TIMEOUT_MS,
    DEFAULT_FETCH_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, MAX_CODE_INTERPRETER_FUEL,
    MAX_CODE_INTERPRETER_MEMORY_BYTES, MAX_CODE_INTERPRETER_TIMEOUT_MS,
    WASM_LINEAR_MEMORY_PAGE_BYTES,
};
