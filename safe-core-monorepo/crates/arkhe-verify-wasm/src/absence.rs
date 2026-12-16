//! Verificação offline fail-closed de registros de ausência (`arkhe-absence@1`).
//!
//! Absorvido de `arkhe-chain/verification/crates/arkhe-verify-core/src/absence.rs`
//! sem acoplamento a `arkhe-core`, usando BLAKE3 com separação de domínio canônica.

use serde::{Deserialize, Serialize};

/// Perfil canônico de verificação de registro de ausência.
pub const ABSENCE_PROFILE: &str = "arkhe-absence@1";

/// Versão suportada do registro de ausência.
pub const ABSENCE_VERSION: u64 = 1;

const EXPECTATION_DOMAIN: &[u8] = b"AKG:EXPECTATION:v1\0";
const ABSENCE_RECORD_DOMAIN: &[u8] = b"AKG:ABSENCE:RECORD:v1\0";

/// Especificação JSON de uma expectativa periódica de execução.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectationSpec {
    /// Versão do esquema da expectativa (deve ser `1`).
    pub version: u64,
    /// Identificador único da expectativa.
    pub expectation_id: String,
    /// Identificador do módulo esperado.
    pub module_id: String,
    /// Timestamp Unix âncora (início da janela 0).
    pub anchor_unix: u64,
    /// Duração de cada janela em segundos (deve ser `> 0`).
    pub period_secs: u64,
    /// Janela de tolerância em segundos antes do fechamento.
    pub grace_secs: u64,
    /// Digest BLAKE3 da política em 64 caracteres hexadecimais minúsculos.
    pub policy_digest: String,
}

/// Veredito estruturado da verificação de registro de ausência.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbsenceVerdict {
    /// Perfil normativo (`arkhe-absence@1`).
    pub profile: String,
    /// Estado da verificação (`VERIFIED` ou `REJECTED`).
    pub status: String,
    /// Digest canônico da expectativa em hex minúsculo.
    pub expectation_digest: String,
    /// Digest canônico do registro de ausência em hex minúsculo.
    pub record_hash: String,
    /// Identificador do módulo associado.
    pub module_id: String,
    /// Índice da janela verificada.
    pub window_index: u64,
    /// Início da janela em segundos Unix.
    pub window_start_unix: u64,
    /// Fim da janela em segundos Unix.
    pub window_end_unix: u64,
    /// Sempre `false`: o silêncio operacional é atestado pelo auditor, não re-derivado offline.
    pub silence_reverified: bool,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn parse_digest64(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("digest deve conter exatamente 64 caracteres hexadecimais minúsculos".into());
    }
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| "digest deve possuir exatamente 32 bytes".into())
}

impl ExpectationSpec {
    /// Valida invariantes estruturais da expectativa de execução.
    pub fn validate(&self) -> Result<[u8; 32], String> {
        if self.version != ABSENCE_VERSION {
            return Err(format!(
                "versão de expectativa não suportada: {}",
                self.version
            ));
        }
        if self.expectation_id.trim().is_empty() {
            return Err("expectation_id não pode ser vazio".into());
        }
        if self.module_id.trim().is_empty() {
            return Err("module_id não pode ser vazio".into());
        }
        if self.period_secs == 0 {
            return Err("period_secs deve ser maior que zero".into());
        }
        parse_digest64(&self.policy_digest)
    }

    /// Calcula o digest BLAKE3 canônico da expectativa.
    pub fn expectation_digest(&self) -> Result<[u8; 32], String> {
        let policy_digest = self.validate()?;
        let mut buf = EXPECTATION_DOMAIN.to_vec();
        buf.extend_from_slice(&self.version.to_be_bytes());
        push_len_prefixed(&mut buf, self.expectation_id.as_bytes());
        push_len_prefixed(&mut buf, self.module_id.as_bytes());
        buf.extend_from_slice(&self.anchor_unix.to_be_bytes());
        buf.extend_from_slice(&self.period_secs.to_be_bytes());
        buf.extend_from_slice(&self.grace_secs.to_be_bytes());
        buf.extend_from_slice(&policy_digest);
        Ok(*blake3::hash(&buf).as_bytes())
    }

    /// Retorna `(window_start_unix, window_end_unix)` para `window_index`.
    pub fn window_bounds(&self, window_index: u64) -> Result<(u64, u64), String> {
        let offset = window_index
            .checked_mul(self.period_secs)
            .ok_or_else(|| "overflow ao calcular início da janela".to_string())?;
        let start = self
            .anchor_unix
            .checked_add(offset)
            .ok_or_else(|| "overflow no timestamp inicial da janela".to_string())?;
        let end = start
            .checked_add(self.period_secs)
            .ok_or_else(|| "overflow no timestamp final da janela".to_string())?;
        Ok((start, end))
    }

    /// Quantidade de janelas completamente encerradas em `now_unix` (incluindo `grace_secs`).
    pub fn closed_windows(&self, now_unix: u64) -> Result<u64, String> {
        self.validate()?;
        let threshold = self
            .anchor_unix
            .checked_add(self.grace_secs)
            .ok_or_else(|| "overflow ao somar anchor_unix e grace_secs".to_string())?;
        if now_unix < threshold {
            return Ok(0);
        }
        Ok((now_unix - threshold) / self.period_secs)
    }
}

/// Calcula o digest BLAKE3 canônico do registro de ausência para `(spec, window_index)`.
pub fn compute_absence_record_hash(
    spec: &ExpectationSpec,
    window_index: u64,
) -> Result<[u8; 32], String> {
    let expectation_digest = spec.expectation_digest()?;
    let (start, end) = spec.window_bounds(window_index)?;
    let mut buf = ABSENCE_RECORD_DOMAIN.to_vec();
    buf.extend_from_slice(&ABSENCE_VERSION.to_be_bytes());
    buf.extend_from_slice(&expectation_digest);
    push_len_prefixed(&mut buf, spec.module_id.as_bytes());
    buf.extend_from_slice(&window_index.to_be_bytes());
    buf.extend_from_slice(&start.to_be_bytes());
    buf.extend_from_slice(&end.to_be_bytes());
    Ok(*blake3::hash(&buf).as_bytes())
}

/// Verifica um registro de ausência de forma estritamente fail-closed.
pub fn verify_absence_inner(
    spec: &ExpectationSpec,
    window_index: u64,
    record_hash: &str,
    now_unix: u64,
) -> Result<AbsenceVerdict, String> {
    let expectation_digest = spec.expectation_digest()?;
    let claimed = parse_digest64(record_hash)?;
    let closed = spec.closed_windows(now_unix)?;
    if window_index >= closed {
        return Err("janela ainda não foi encerrada no instante informado".into());
    }
    let (start, end) = spec.window_bounds(window_index)?;
    let computed = compute_absence_record_hash(spec, window_index)?;
    if !crate::hash::ct_eq_digest(&computed, &claimed) {
        return Err(
            "record_hash não corresponde ao registro de ausência desta expectativa e janela".into(),
        );
    }
    Ok(AbsenceVerdict {
        profile: ABSENCE_PROFILE.to_string(),
        status: "VERIFIED".to_string(),
        expectation_digest: hex::encode(expectation_digest),
        record_hash: hex::encode(claimed),
        module_id: spec.module_id.clone(),
        window_index,
        window_start_unix: start,
        window_end_unix: end,
        silence_reverified: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> ExpectationSpec {
        ExpectationSpec {
            version: 1,
            expectation_id: "exp-heartbeat-01".into(),
            module_id: "arkhe-safety-monitor".into(),
            anchor_unix: 1_700_000_000,
            period_secs: 60,
            grace_secs: 10,
            policy_digest: "ab".repeat(32),
        }
    }

    #[test]
    fn verifies_closed_window_absence_record() {
        let spec = sample_spec();
        let hash = hex::encode(compute_absence_record_hash(&spec, 2).unwrap());
        let verdict = verify_absence_inner(&spec, 2, &hash, 1_700_000_250).unwrap();
        assert_eq!(verdict.profile, ABSENCE_PROFILE);
        assert_eq!(verdict.status, "VERIFIED");
        assert!(!verdict.silence_reverified);
        assert_eq!(verdict.window_start_unix, 1_700_000_120);
        assert_eq!(verdict.window_end_unix, 1_700_000_180);
    }

    #[test]
    fn rejects_unclosed_window_and_tampered_hash() {
        let spec = sample_spec();
        let hash = hex::encode(compute_absence_record_hash(&spec, 2).unwrap());
        // Antes de fechar janela 2 (precisa anchor + grace + 3*period = 1_700_000_190)
        assert!(verify_absence_inner(&spec, 2, &hash, 1_700_000_150).is_err());
        // Hash adulterado
        let bad_hash = "00".repeat(32);
        assert!(verify_absence_inner(&spec, 2, &bad_hash, 1_700_000_250).is_err());
    }
}
