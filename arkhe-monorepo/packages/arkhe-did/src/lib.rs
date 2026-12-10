//! Validação de identidade descentralizada (#14).
//!
//! Suporte a **SIWE (EIP-4361)**: parse e verificação da assinatura (recuperação
//! de endereço via ECDSA-secp256k1 + Keccak); e **EIP-712**: hash tipado EIP-712
//! para dados estruturados ({parameter} struct verificação de assinatura).
//! A verificação é pura, determinística e não se conecta a rede (minimização de dados).

use hex::ToHex;
use k256::ecdsa::{Signature, VerifyingKey};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Erros de validação de identidade.
#[derive(Debug, thiserror::Error)]
pub enum DidError {
    #[error("mensagem SIWE malformada: {0}")]
    Malformed(String),
    #[error("endereço Ethereum não bate (assinatura inválida)")]
    AddressMismatch,
    #[error("não na janela de expiração: {0}")]
    Expired(String),
    #[error("domínio EIP-712 inválido")]
    InvalidDomain,
}

/// Mensagem SIWE (EIP-4361) após parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiweMessage {
    pub domain: String,
    pub address: String,
    pub uri: String,
    pub version: String,
    pub chain_id: u64,
    pub nonce: String,
    pub issued_at: String,
    pub expiration_time: Option<String>,
}

/// Assinatura e metadados para validação.
#[derive(Debug, Clone)]
pub struct SignatureEnvelope {
    pub raw: Vec<u8>,
    pub signer_address: String,
}

impl SiweMessage {
    /// Faz o parse do texto SIWE (formato EIP-4361).
    pub fn parse(message: &str) -> Result<Self, DidError> {
        let mut lines = message.lines();
        let header = lines
            .next()
            .ok_or_else(|| DidError::Malformed("vazio".into()))?;
        // O cabeçalho: "<domain> wants you to sign in with your Ethereum account:"
        let domain = header
            .strip_suffix(" wants you to sign in with your Ethereum account:")
            .ok_or_else(|| DidError::Malformed("cabeçalho inválido".into()))?;
        // A linha seguinte traz o endereço Ethereum.
        let address = lines
            .next()
            .ok_or_else(|| DidError::Malformed("endereço ausente".into()))?;
        let mut chain_id = None;
        let mut uri = None;
        let mut version = None;
        let mut nonce = None;
        let mut issued_at = None;
        let mut expiration_time = None;
        for line in message.lines().skip(1) {
            if let Some(rest) = line.strip_prefix("Chain ID:") {
                chain_id = rest.trim().parse::<u64>().ok();
            } else if let Some(rest) = line.strip_prefix("URI:") {
                uri = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("Version:") {
                version = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("Nonce:") {
                nonce = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("Issued At:") {
                issued_at = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("Expiration Time:") {
                expiration_time = Some(rest.trim().to_string());
            }
        }
        let chain_id =
            chain_id.ok_or_else(|| DidError::Malformed("sem Chain ID".into()))?;
        let uri = uri.ok_or_else(|| DidError::Malformed("sem URI".into()))?;
        let version = version.ok_or_else(|| DidError::Malformed("sem Version".into()))?;
        let nonce = nonce.ok_or_else(|| DidError::Malformed("sem Nonce".into()))?;
        let issued_at =
            issued_at.ok_or_else(|| DidError::Malformed("sem Issued At".into()))?;
        let domain = domain.trim();
        if domain.is_empty() {
            return Err(DidError::Malformed("domínio vazio".into()));
        }
        Ok(Self {
            domain: domain.to_string(),
            address: normalize_address(address.trim())?,
            uri,
            version,
            chain_id,
            nonce,
            issued_at,
            expiration_time,
        })
    }

    /// Verifica a assinatura contra a mensagem SIWE e a identidade declarada.
    pub fn verify(&self, message: &str, env: &SignatureEnvelope) -> Result<(), DidError> {
        if env.raw.len() != 65 {
            return Err(DidError::Malformed(format!(
                "assinatura deve ter 65 bytes (recebido {})",
                env.raw.len()
            )));
        }
        let self_address = normalize_address(&self.address)?;
        let env_address = normalize_address(&env.signer_address)?;
        let parsed = Self::parse(message)?;
        if !parsed.address.eq_ignore_ascii_case(&self_address) {
            return Err(DidError::AddressMismatch);
        }
        if parsed.domain != self.domain
            || parsed.uri != self.uri
            || parsed.version != self.version
            || parsed.chain_id != self.chain_id
            || parsed.nonce != self.nonce
            || parsed.issued_at != self.issued_at
            || parsed.expiration_time != self.expiration_time
        {
            return Err(DidError::Malformed(
                "mensagem bruta não corresponde ao SiweMessage".into(),
            ));
        }
        if let Some(ref exp) = self.expiration_time {
            validate_not_expired(exp)?;
        }
        let digest: [u8; 32] = Keccak256::digest(message.as_bytes()).into();
        let recovered = recover_signer(&digest, env)?;
        if !recovered.eq_ignore_ascii_case(&env_address)
            || !recovered.eq_ignore_ascii_case(&self_address)
        {
            return Err(DidError::AddressMismatch);
        }
        Ok(())
    }

    /// Verifica a assinatura SIWE exigindo também que `self.domain` corresponda
    /// ao domínio esperado (case-insensitive).
    pub fn verify_for_domain(
        &self,
        message: &str,
        env: &SignatureEnvelope,
        expected_domain: &str,
    ) -> Result<(), DidError> {
        let expected = expected_domain.trim();
        if expected.is_empty() || !self.domain.eq_ignore_ascii_case(expected) {
            return Err(DidError::InvalidDomain);
        }
        self.verify(message, env)
    }
}

fn validate_not_expired(expiration_time: &str) -> Result<(), DidError> {
    let (exp_secs, exp_nanos) = parse_rfc3339_utc(expiration_time.trim()).ok_or_else(|| {
        DidError::Expired(format!("timestamp de expiração inválido: {expiration_time}"))
    })?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DidError::Expired("relógio do sistema anterior à época Unix".into()))?;
    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| DidError::Expired("relógio do sistema fora do intervalo".into()))?;
    let now_nanos = now.subsec_nanos();
    if (now_secs, now_nanos) >= (exp_secs, exp_nanos) {
        return Err(DidError::Expired(format!(
            "mensagem expirada em {expiration_time}"
        )));
    }
    Ok(())
}

/// Faz o parse estrito de um timestamp RFC 3339 para `(epoch_secs, subsec_nanos)` em UTC.
fn parse_rfc3339_utc(s: &str) -> Option<(i64, u32)> {
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut idx = 19;
    let mut nanos: u32 = 0;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        let mut scale: u32 = 100_000_000;
        while idx < b.len() && b[idx].is_ascii_digit() {
            if scale > 0 {
                nanos += u32::from(b[idx] - b'0') * scale;
                scale /= 10;
            }
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }

    if idx >= b.len() {
        return None;
    }

    let tz_offset_secs: i64 = match b[idx] {
        b'Z' | b'z' => {
            if idx + 1 != b.len() {
                return None;
            }
            0
        }
        b'+' | b'-' => {
            let sign: i64 = if b[idx] == b'+' { 1 } else { -1 };
            if idx + 6 != b.len() || b[idx + 3] != b':' {
                return None;
            }
            let tz_h: u32 = s[idx + 1..idx + 3].parse().ok()?;
            let tz_m: u32 = s[idx + 4..idx + 6].parse().ok()?;
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            sign * (i64::from(tz_h) * 3600 + i64::from(tz_m) * 60)
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(tz_offset_secs)?;
    Some((secs, nanos))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn normalize_address(address: &str) -> Result<String, DidError> {
    let a = address.trim();
    if !a.starts_with("0x") || a.len() != 42 {
        return Err(DidError::Malformed(
            "endereço fora do padrão 0x.. 20 bytes".into(),
        ));
    }
    if !a[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DidError::Malformed(
            "endereço contém caracteres não hexadecimais".into(),
        ));
    }
    Ok(a.to_string())
}

fn address_from_verifying_key(vk: &VerifyingKey) -> String {
    let pt = vk.to_encoded_point(false);
    let public_key = &pt.as_bytes()[1..]; // 64 bytes
    let hash = Keccak256::digest(public_key);
    let bytes = &hash[12..];
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    out.push_str(&bytes.encode_hex::<String>());
    out
}

/// Domínio EIP-712.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Eip712Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
    pub verifying_contract: String,
}

/// Campo tipado de uma mensagem EIP-712.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum TypedField {
    Address,
    Uint256,
    String,
    Bool,
}

/// Estrutura tipada EIP-712.
#[derive(Debug, Clone)]
pub struct TypedStruct {
    pub name: String,
    pub fields: Vec<(String, TypedField)>,
    pub values: BTreeMap<String, String>,
}

const EIP712_DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// Calcula o digest EIP-712 de uma mensagem tipada.
pub fn eip712_digest(
    domain: &Eip712Domain,
    message: &TypedStruct,
) -> Result<[u8; 32], DidError> {
    if !domain.verifying_contract.starts_with("0x") {
        return Err(DidError::InvalidDomain);
    }
    let mut hasher = Keccak256::new();
    hasher.update(encode_type(&message.name, &message.fields));
    let type_hash = hasher.finalize();

    let mut msg_hasher = Keccak256::new();
    msg_hasher.update([0x19u8, 0x01u8]);
    msg_hasher.update(encode_domain(domain));
    msg_hasher.update(type_hash);
    msg_hasher.update(encode_data(&message.fields, &message.values)?);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&msg_hasher.finalize());
    Ok(digest)
}

fn encode_type(name: &str, fields: &[(String, TypedField)]) -> String {
    let mut s = format!("{name}(");
    let parts: Vec<String> = fields
        .iter()
        .map(|(n, t)| format!("{}({n})", field_kind(t)))
        .collect();
    s.push_str(&parts.join(","));
    s.push(')');
    s
}

fn field_kind(t: &TypedField) -> String {
    match t {
        TypedField::Address => "address".into(),
        TypedField::Uint256 => "uint256".into(),
        TypedField::String => "string".into(),
        TypedField::Bool => "bool".into(),
    }
}

fn encode_domain(domain: &Eip712Domain) -> [u8; 32] {
    // keccak(domainSeparator) = keccak(EIP712Domain(...) + encoded)
    let mut h = Keccak256::new();
    h.update(EIP712_DOMAIN_TYPE.as_bytes());
    h.update(
        format!("{}\x02{}\x03{}", domain.name, domain.version, domain.chain_id)
            .as_bytes(),
    );
    h.update(hex::decode(domain.verifying_contract.trim_start_matches("0x")).unwrap_or_default());
    h.finalize().into()
}

fn encode_data(
    fields: &[(String, TypedField)],
    values: &BTreeMap<String, String>,
) -> Result<Vec<u8>, DidError> {
    let mut out = Vec::new();
    for (name, t) in fields {
        let v = values.get(name);
        match t {
            TypedField::Address => {
                let mut b = [0u8; 32];
                if let Some(raw) = v {
                    let addr = normalize_address(raw)?;
                    let bytes = hex::decode(&addr[2..]).map_err(|_| {
                        DidError::Malformed(format!("hex inválido no campo '{name}'"))
                    })?;
                    b[32 - bytes.len()..].copy_from_slice(&bytes);
                }
                out.extend_from_slice(&b);
            }
            TypedField::Uint256 => {
                let mut b = [0u8; 32];
                if let Some(raw) = v {
                    let s = raw.trim();
                    if let Some(hex_str) = s.strip_prefix("0x") {
                        if hex_str.is_empty() || hex_str.len() % 2 != 0 {
                            return Err(DidError::Malformed(format!(
                                "hex inválido no campo '{name}'"
                            )));
                        }
                        let bytes = hex::decode(hex_str).map_err(|_| {
                            DidError::Malformed(format!("hex inválido no campo '{name}'"))
                        })?;
                        if bytes.len() > 32 {
                            return Err(DidError::Malformed(format!(
                                "campo '{name}' excede 32 bytes ({} bytes)",
                                bytes.len()
                            )));
                        }
                        b[32 - bytes.len()..].copy_from_slice(&bytes);
                    } else if !s.is_empty()
                        && s.len() <= 39
                        && s.bytes().all(|c| c.is_ascii_digit())
                    {
                        let val = s.parse::<u128>().map_err(|_| {
                            DidError::Malformed(format!("inteiro inválido no campo '{name}'"))
                        })?;
                        b[16..].copy_from_slice(&val.to_be_bytes());
                    } else {
                        return Err(DidError::Malformed(format!(
                            "valor inválido no campo '{name}' (esperado hex 0x.. ou decimal)"
                        )));
                    }
                }
                out.extend_from_slice(&b);
            }
            TypedField::String => {
                let h = Keccak256::digest(v.map_or("", |s| s).as_bytes());
                out.extend_from_slice(&h);
            }
            TypedField::Bool => {
                let v = v.map(|s| s == "true").unwrap_or(false);
                out.push(if v { 1 } else { 0 });
                out.extend_from_slice(&[0u8; 31]);
            }
        }
    }
    Ok(out)
}

fn recover_signer(digest: &[u8; 32], env: &SignatureEnvelope) -> Result<String, DidError> {
    if env.raw.len() != 65 {
        return Err(DidError::Malformed(format!(
            "assinatura deve ter 65 bytes (recebido {})",
            env.raw.len()
        )));
    }
    let sig: Signature = k256::ecdsa::Signature::from_slice(&env.raw[..64])
        .map_err(|_| DidError::Malformed("assinatura inválida".into()))?;
    let recovery_id = k256::ecdsa::RecoveryId::try_from(env.raw[64])
        .map_err(|_| DidError::Malformed("recovery id".into()))?;
    // `recover_from_prehash` verifica a assinatura internamente (eip: pk recovered).
    let vk = VerifyingKey::recover_from_prehash(&digest[..], &sig, recovery_id)
        .map_err(|_| DidError::Malformed("recuperação falhou".into()))?;
    Ok(address_from_verifying_key(&vk))
}

/// Verifica uma assinatura compacta (r‖s‖v) contra o digest.
pub fn verify_signature(digest: &[u8; 32], env: &SignatureEnvelope) -> Result<(), DidError> {
    let recovered = recover_signer(digest, env)?;
    let expected = normalize_address(&env.signer_address)?;
    if !recovered.eq_ignore_ascii_case(&expected) {
        return Err(DidError::AddressMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn signer() -> (SigningKey, String) {
        let signing = SigningKey::random(&mut rand::rngs::OsRng);
        let vk = signing.verifying_key();
        let addr = address_from_verifying_key(vk);
        (signing, addr)
    }

    /// Assina (prehash) e serializa no formato compacto r‖s‖v.
    fn sign_recoverable(sk: &SigningKey, prehash: &[u8]) -> Vec<u8> {
        let (sig, rid) = sk
            .sign_prehash_recoverable(prehash)
            .expect("falhou assinatura recoverable");
        let mut raw = sig.to_bytes().to_vec();
        raw.push(u8::from(rid));
        raw
    }

    #[test]
    fn parse_siwe_message() {
        let msg = "example.com wants you to sign in with your Ethereum account:\n0x1234567890abcdef1234567890abcdef12345678\n\nI accept the Terms.\n\nURI: https://example.com/login\nVersion: 1\nChain ID: 11155111\nNonce: abcdefg\nIssued At: 2026-01-01T00:00:00Z";
        let siwe = SiweMessage::parse(msg).unwrap();
        assert_eq!(siwe.domain, "example.com");
        assert_eq!(siwe.chain_id, 11155111);
        assert_eq!(siwe.nonce, "abcdefg");
    }

    #[test]
    fn malformed_siwe_rejected() {
        assert!(SiweMessage::parse("nope").is_err());
    }

    #[test]
    fn eip712_digest_is_deterministic() {
        let domain = Eip712Domain {
            name: "ARKHE".into(),
            version: "1".into(),
            chain_id: 1,
            verifying_contract: "0x0000000000000000000000000000000000000000".into(),
        };
        let msg = TypedStruct {
            name: "ReputationClaim".into(),
            fields: vec![
                ("owner".into(), TypedField::Address),
                ("score".into(), TypedField::Uint256),
            ],
            values: BTreeMap::from([
                ("owner".into(), "0x0000000000000000000000000000000000000001".into()),
                ("score".into(), "100".into()),
            ]),
        };
        let a = eip712_digest(&domain, &msg).unwrap();
        let b = eip712_digest(&domain, &msg).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (sk, addr) = signer();
        let msg = "I am node abc";
        let msg_hash = Keccak256::digest(msg.as_bytes());
        let raw = sign_recoverable(&sk, &msg_hash);
        let env = SignatureEnvelope { raw, signer_address: addr.clone() };
        let digest: [u8; 32] = msg_hash.into();
        verify_signature(&digest, &env).unwrap();
    }

    #[test]
    fn wrong_signer_rejected() {
        let (sk, _) = signer();
        let (_sk2, addr2) = signer();
        let msg_hash = Keccak256::digest(b"x");
        let raw = sign_recoverable(&sk, &msg_hash);
        let env = SignatureEnvelope { raw, signer_address: addr2 };
        let digest: [u8; 32] = msg_hash.into();
        assert!(verify_signature(&digest, &env).is_err());
    }

    fn build_siwe_text(domain: &str, address: &str, expiration: Option<&str>) -> String {
        let mut msg = format!(
            "{domain} wants you to sign in with your Ethereum account:\n{address}\n\nSign in.\n\nURI: https://{domain}/login\nVersion: 1\nChain ID: 1\nNonce: nonce123\nIssued At: 2026-01-01T00:00:00Z"
        );
        if let Some(exp) = expiration {
            msg.push_str(&format!("\nExpiration Time: {exp}"));
        }
        msg
    }

    #[test]
    fn siwe_verify_valid_with_uppercase_address_and_future_expiration() {
        let (sk, addr) = signer();
        let upper_addr = format!("0x{}", addr[2..].to_ascii_uppercase());
        let msg = build_siwe_text("arkhe.network", &upper_addr, Some("2099-01-01T00:00:00Z"));
        let siwe = SiweMessage::parse(&msg).unwrap();
        let digest = Keccak256::digest(msg.as_bytes());
        let raw = sign_recoverable(&sk, &digest);
        let env = SignatureEnvelope {
            raw,
            signer_address: upper_addr,
        };
        siwe.verify(&msg, &env).unwrap();
        siwe.verify_for_domain(&msg, &env, "ARKHE.NETWORK").unwrap();
    }

    #[test]
    fn siwe_verify_rejects_mismatched_self_address_vs_env_signer() {
        let (_sk_victim, victim_addr) = signer();
        let (sk_attacker, attacker_addr) = signer();
        let msg = build_siwe_text("arkhe.network", &victim_addr, None);
        let siwe = SiweMessage::parse(&msg).unwrap();
        // Attacker signs victim's SIWE message and puts attacker_addr in env.signer_address.
        let digest = Keccak256::digest(msg.as_bytes());
        let raw = sign_recoverable(&sk_attacker, &digest);
        let env = SignatureEnvelope {
            raw,
            signer_address: attacker_addr,
        };
        assert!(matches!(
            siwe.verify(&msg, &env),
            Err(DidError::AddressMismatch)
        ));
    }

    #[test]
    fn siwe_verify_rejects_raw_message_mismatch() {
        let (sk, addr) = signer();
        let msg_a = build_siwe_text("arkhe.network", &addr, None);
        let msg_b = build_siwe_text("evil.example", &addr, None);
        let siwe = SiweMessage::parse(&msg_a).unwrap();
        let digest = Keccak256::digest(msg_b.as_bytes());
        let raw = sign_recoverable(&sk, &digest);
        let env = SignatureEnvelope {
            raw,
            signer_address: addr,
        };
        assert!(matches!(
            siwe.verify(&msg_b, &env),
            Err(DidError::Malformed(_))
        ));
    }

    #[test]
    fn siwe_verify_rejects_expired_and_malformed_timestamps() {
        let (sk, addr) = signer();

        let expired_msg = build_siwe_text("arkhe.network", &addr, Some("2020-01-01T00:00:00Z"));
        let expired_siwe = SiweMessage::parse(&expired_msg).unwrap();
        let digest = Keccak256::digest(expired_msg.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: addr.clone(),
        };
        assert!(matches!(
            expired_siwe.verify(&expired_msg, &env),
            Err(DidError::Expired(_))
        ));

        let bad_ts_msg = build_siwe_text("arkhe.network", &addr, Some("not-a-timestamp"));
        let bad_ts_siwe = SiweMessage::parse(&bad_ts_msg).unwrap();
        let digest2 = Keccak256::digest(bad_ts_msg.as_bytes());
        let env2 = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest2),
            signer_address: addr,
        };
        assert!(matches!(
            bad_ts_siwe.verify(&bad_ts_msg, &env2),
            Err(DidError::Expired(_))
        ));
    }

    #[test]
    fn siwe_verify_for_domain_rejects_wrong_domain() {
        let (sk, addr) = signer();
        let msg = build_siwe_text("arkhe.network", &addr, None);
        let siwe = SiweMessage::parse(&msg).unwrap();
        let digest = Keccak256::digest(msg.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: addr,
        };
        assert!(matches!(
            siwe.verify_for_domain(&msg, &env, "other.network"),
            Err(DidError::InvalidDomain)
        ));
    }

    #[test]
    fn signature_length_bounds_return_malformed_without_panicking() {
        let (sk, addr) = signer();
        let msg = build_siwe_text("arkhe.network", &addr, None);
        let siwe = SiweMessage::parse(&msg).unwrap();
        let digest: [u8; 32] = Keccak256::digest(msg.as_bytes()).into();
        let valid_raw = sign_recoverable(&sk, &digest);

        let short_env = SignatureEnvelope {
            raw: valid_raw[..64].to_vec(),
            signer_address: addr.clone(),
        };
        let empty_env = SignatureEnvelope {
            raw: Vec::new(),
            signer_address: addr.clone(),
        };
        let mut long_raw = valid_raw;
        long_raw.push(0x00);
        let long_env = SignatureEnvelope {
            raw: long_raw,
            signer_address: addr,
        };

        for env in [&short_env, &empty_env, &long_env] {
            assert!(matches!(
                verify_signature(&digest, env),
                Err(DidError::Malformed(_))
            ));
            assert!(matches!(
                siwe.verify(&msg, env),
                Err(DidError::Malformed(_))
            ));
        }
    }

    #[test]
    fn missing_0x_prefix_address_returns_malformed() {
        let (sk, addr) = signer();
        let no_prefix = addr.trim_start_matches("0x").to_string();
        let digest: [u8; 32] = Keccak256::digest(b"hello").into();
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: no_prefix.clone(),
        };
        assert!(matches!(
            verify_signature(&digest, &env),
            Err(DidError::Malformed(_))
        ));

        let bad_siwe = build_siwe_text("arkhe.network", &no_prefix, None);
        assert!(matches!(
            SiweMessage::parse(&bad_siwe),
            Err(DidError::Malformed(_))
        ));
    }

    #[test]
    fn eip712_rejects_oversized_odd_and_unprefixed_hex_and_accepts_32_byte_hex() {
        let domain = Eip712Domain {
            name: "ARKHE".into(),
            version: "1".into(),
            chain_id: 1,
            verifying_contract: "0x0000000000000000000000000000000000000000".into(),
        };

        // 33-byte hex value must return Err(DidError::Malformed), not panic.
        let oversized = TypedStruct {
            name: "Claim".into(),
            fields: vec![("amount".into(), TypedField::Uint256)],
            values: BTreeMap::from([("amount".into(), format!("0x{}", "aa".repeat(33)))]),
        };
        assert!(matches!(
            eip712_digest(&domain, &oversized),
            Err(DidError::Malformed(_))
        ));

        // Odd-length hex string must return Err(DidError::Malformed).
        let odd_hex = TypedStruct {
            name: "Claim".into(),
            fields: vec![("amount".into(), TypedField::Uint256)],
            values: BTreeMap::from([("amount".into(), "0x123".into())]),
        };
        assert!(matches!(
            eip712_digest(&domain, &odd_hex),
            Err(DidError::Malformed(_))
        ));

        // Missing 0x prefix on non-decimal hex must return Err(DidError::Malformed).
        let unprefixed = TypedStruct {
            name: "Claim".into(),
            fields: vec![("amount".into(), TypedField::Uint256)],
            values: BTreeMap::from([("amount".into(), "deadbeef".into())]),
        };
        assert!(matches!(
            eip712_digest(&domain, &unprefixed),
            Err(DidError::Malformed(_))
        ));

        // Missing 0x prefix on Address must return Err(DidError::Malformed).
        let bad_addr = TypedStruct {
            name: "Claim".into(),
            fields: vec![("owner".into(), TypedField::Address)],
            values: BTreeMap::from([(
                "owner".into(),
                "0000000000000000000000000000000000000001".into(),
            )]),
        };
        assert!(matches!(
            eip712_digest(&domain, &bad_addr),
            Err(DidError::Malformed(_))
        ));

        // Valid 32-byte hex and uppercase Address must succeed.
        let valid_max = TypedStruct {
            name: "Claim".into(),
            fields: vec![
                ("owner".into(), TypedField::Address),
                ("amount".into(), TypedField::Uint256),
            ],
            values: BTreeMap::from([
                (
                    "owner".into(),
                    "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01".into(),
                ),
                ("amount".into(), format!("0x{}", "ff".repeat(32))),
            ]),
        };
        assert!(eip712_digest(&domain, &valid_max).is_ok());
    }
}