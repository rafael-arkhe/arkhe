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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
        let chain_id = chain_id.ok_or_else(|| DidError::Malformed("sem Chain ID".into()))?;
        let uri = uri.ok_or_else(|| DidError::Malformed("sem URI".into()))?;
        let version = version.ok_or_else(|| DidError::Malformed("sem Version".into()))?;
        let nonce = nonce.ok_or_else(|| DidError::Malformed("sem Nonce".into()))?;
        let issued_at = issued_at.ok_or_else(|| DidError::Malformed("sem Issued At".into()))?;
        Ok(Self {
            domain: domain.trim().to_string(),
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
                "assinatura deve ter 65 bytes, recebido {}",
                env.raw.len()
            )));
        }
        let self_address = normalize_address(&self.address)?;
        let env_address = normalize_address(&env.signer_address)?;

        let parsed = Self::parse(message)?;
        if !self.matches_parsed(&parsed) {
            return Err(DidError::Malformed(
                "mensagem SIWE não corresponde à estrutura".into(),
            ));
        }

        if let Some(ref exp) = self.expiration_time {
            validate_not_expired(exp)?;
        }

        let digest: [u8; 32] = Keccak256::digest(message.as_bytes()).into();
        let recovered = recover_signer(&digest, &env.raw)?;
        if !recovered.eq_ignore_ascii_case(&self_address)
            || !recovered.eq_ignore_ascii_case(&env_address)
        {
            return Err(DidError::AddressMismatch);
        }
        Ok(())
    }

    /// Verifica a assinatura SIWE exigindo também que `self.domain` corresponda ao domínio esperado.
    pub fn verify_for_domain(
        &self,
        message: &str,
        env: &SignatureEnvelope,
        expected_domain: &str,
    ) -> Result<(), DidError> {
        if expected_domain.is_empty() || self.domain != expected_domain {
            return Err(DidError::InvalidDomain);
        }
        self.verify(message, env)
    }

    fn matches_parsed(&self, parsed: &Self) -> bool {
        self.domain == parsed.domain
            && self.address.eq_ignore_ascii_case(&parsed.address)
            && self.uri == parsed.uri
            && self.version == parsed.version
            && self.chain_id == parsed.chain_id
            && self.nonce == parsed.nonce
            && self.issued_at == parsed.issued_at
            && self.expiration_time == parsed.expiration_time
    }
}

fn normalize_address(address: &str) -> Result<String, DidError> {
    let a = address.trim();
    if !a.starts_with("0x") || a.len() != 42 || !a[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DidError::Malformed(
            "endereço fora do padrão 0x.. 20 bytes".into(),
        ));
    }
    Ok(a.to_string())
}

fn recover_signer(digest: &[u8; 32], raw: &[u8]) -> Result<String, DidError> {
    if raw.len() != 65 {
        return Err(DidError::Malformed(format!(
            "assinatura deve ter 65 bytes, recebido {}",
            raw.len()
        )));
    }
    let sig: Signature = k256::ecdsa::Signature::from_slice(&raw[..64])
        .map_err(|_| DidError::Malformed("assinatura inválida".into()))?;
    let recovery_id = k256::ecdsa::RecoveryId::try_from(raw[64])
        .map_err(|_| DidError::Malformed("recovery id".into()))?;
    // `recover_from_prehash` verifica a assinatura internamente (eip: pk recovered).
    let vk = VerifyingKey::recover_from_prehash(&digest[..], &sig, recovery_id)
        .map_err(|_| DidError::Malformed("recuperação falhou".into()))?;
    Ok(address_from_verifying_key(&vk))
}

fn validate_not_expired(expiration: &str) -> Result<(), DidError> {
    let (exp_secs, exp_nanos) = parse_rfc3339_utc(expiration)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DidError::Expired("relógio do sistema anterior à época Unix".into()))?;
    let now_secs = i64::try_from(now.as_secs())
        .map_err(|_| DidError::Expired("timestamp do sistema fora de faixa".into()))?;
    let now_nanos = now.subsec_nanos();
    if now_secs > exp_secs || (now_secs == exp_secs && now_nanos >= exp_nanos) {
        return Err(DidError::Expired(format!("expirada em {expiration}")));
    }
    Ok(())
}

fn parse_rfc3339_utc(s: &str) -> Result<(i64, u32), DidError> {
    let err = || DidError::Expired(format!("timestamp de expiração inválido: {s}"));
    let b = s.as_bytes();
    if !s.is_ascii() || b.len() < 20 {
        return Err(err());
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(err());
    }
    let parse_u32 = |slice: &str| -> Result<u32, DidError> {
        if slice.is_empty() || !slice.bytes().all(|c| c.is_ascii_digit()) {
            return Err(err());
        }
        slice.parse::<u32>().map_err(|_| err())
    };
    let year = parse_u32(&s[0..4])? as i64;
    let month = parse_u32(&s[5..7])?;
    let day = parse_u32(&s[8..10])?;
    let hour = parse_u32(&s[11..13])?;
    let minute = parse_u32(&s[14..16])?;
    let second = parse_u32(&s[17..19])?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(err());
    }

    let mut rest = &s[19..];
    let mut nanos: u32 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(err());
        }
        let frac = &after_dot[..frac_len];
        let take = frac_len.min(9);
        let mut scale = 1_000_000_000u32;
        for c in frac[..take].bytes() {
            scale /= 10;
            nanos += (c - b'0') as u32 * scale;
        }
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let rb = rest.as_bytes();
        if rb[3] != b':' {
            return Err(err());
        }
        let off_h = parse_u32(&rest[1..3])?;
        let off_m = parse_u32(&rest[4..6])?;
        if off_h > 23 || off_m > 59 {
            return Err(err());
        }
        let mag = (off_h as i64) * 3600 + (off_m as i64) * 60;
        if rb[0] == b'+' {
            mag
        } else {
            -mag
        }
    } else {
        return Err(err());
    };

    let days = days_from_civil(year, month, day);
    let sec_clamped = second.min(59) as i64;
    let unix_secs =
        days * 86_400 + (hour as i64) * 3_600 + (minute as i64) * 60 + sec_clamped - offset_secs;
    Ok((unix_secs, nanos))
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
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn address_from_verifying_key(vk: &VerifyingKey) -> String {
    let pt = vk.to_sec1_point(false);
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
pub fn eip712_digest(domain: &Eip712Domain, message: &TypedStruct) -> Result<[u8; 32], DidError> {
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
        format!(
            "{}\x02{}\x03{}",
            domain.name, domain.version, domain.chain_id
        )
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
                let b = match v {
                    Some(raw) => decode_hex_word(raw)?,
                    None => [0u8; 32],
                };
                out.extend_from_slice(&b);
            }
            TypedField::Uint256 => {
                let b = match v {
                    Some(raw) => {
                        let s = raw.trim();
                        if s.starts_with("0x") {
                            decode_hex_word(s)?
                        } else {
                            parse_decimal_u256(s)?
                        }
                    }
                    None => [0u8; 32],
                };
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

fn decode_hex_word(raw: &str) -> Result<[u8; 32], DidError> {
    let s = raw.trim();
    let hex_str = s
        .strip_prefix("0x")
        .ok_or_else(|| DidError::Malformed(format!("valor hex sem prefixo 0x: {raw}")))?;
    if hex_str.is_empty() {
        return Err(DidError::Malformed("valor hex vazio".into()));
    }
    let bytes = hex::decode(hex_str)
        .map_err(|_| DidError::Malformed(format!("valor hex inválido: {raw}")))?;
    if bytes.len() > 32 {
        return Err(DidError::Malformed(format!(
            "valor hex excede 32 bytes: {} bytes",
            bytes.len()
        )));
    }
    let mut b = [0u8; 32];
    b[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(b)
}

fn parse_decimal_u256(s: &str) -> Result<[u8; 32], DidError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DidError::Malformed(format!("uint256 inválido: {s}")));
    }
    let mut out = [0u8; 32];
    for digit in s.bytes() {
        let mut carry = (digit - b'0') as u16;
        for byte in out.iter_mut().rev() {
            let val = (*byte as u16) * 10 + carry;
            *byte = (val & 0xff) as u8;
            carry = val >> 8;
        }
        if carry != 0 {
            return Err(DidError::Malformed("uint256 excede 32 bytes".into()));
        }
    }
    Ok(out)
}

/// Verifica uma assinatura compacta (r‖s‖v) contra o digest.
pub fn verify_signature(digest: &[u8; 32], env: &SignatureEnvelope) -> Result<(), DidError> {
    if env.raw.len() != 65 {
        return Err(DidError::Malformed(format!(
            "assinatura deve ter 65 bytes, recebido {}",
            env.raw.len()
        )));
    }
    let expected_signer = normalize_address(&env.signer_address)?;
    let recovered = recover_signer(digest, &env.raw)?;
    if !recovered.eq_ignore_ascii_case(&expected_signer) {
        return Err(DidError::AddressMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn signer() -> (SigningKey, String) {
        let mut rng = rand::rngs::OsRng;
        let mut buf = [0u8; 32];
        let signing = loop {
            rand::RngCore::fill_bytes(&mut rng, &mut buf);
            if let Ok(sk) = SigningKey::from_bytes((&buf).into()) {
                break sk;
            }
        };
        let vk = signing.verifying_key();
        let addr = address_from_verifying_key(vk);
        (signing, addr)
    }

    /// Assina (prehash) e serializa no formato compacto r‖s‖v.
    fn sign_recoverable(sk: &SigningKey, prehash: &[u8]) -> Vec<u8> {
        let (sig, rid) = sk.sign_prehash_recoverable(prehash);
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
                (
                    "owner".into(),
                    "0x0000000000000000000000000000000000000001".into(),
                ),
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
        let env = SignatureEnvelope {
            raw,
            signer_address: addr.clone(),
        };
        let digest: [u8; 32] = msg_hash.into();
        verify_signature(&digest, &env).unwrap();
    }

    #[test]
    fn wrong_signer_rejected() {
        let (sk, _) = signer();
        let (_sk2, addr2) = signer();
        let msg_hash = Keccak256::digest(b"x");
        let raw = sign_recoverable(&sk, &msg_hash);
        let env = SignatureEnvelope {
            raw,
            signer_address: addr2,
        };
        let digest: [u8; 32] = msg_hash.into();
        assert!(verify_signature(&digest, &env).is_err());
    }

    fn build_siwe_message(domain: &str, address: &str, expiration: Option<&str>) -> String {
        let mut msg = format!(
            "{domain} wants you to sign in with your Ethereum account:\n{address}\n\nSign in.\n\nURI: https://{domain}/login\nVersion: 1\nChain ID: 1\nNonce: nonce123\nIssued At: 2026-01-01T00:00:00Z"
        );
        if let Some(exp) = expiration {
            msg.push_str(&format!("\nExpiration Time: {exp}"));
        }
        msg
    }

    #[test]
    fn siwe_verify_roundtrip_and_uppercase_address() {
        let (sk, addr) = signer();
        let upper_addr = format!("0x{}", addr[2..].to_ascii_uppercase());
        let raw_msg = build_siwe_message("example.com", &upper_addr, Some("2099-01-01T00:00:00Z"));
        let siwe = SiweMessage::parse(&raw_msg).unwrap();
        let digest = Keccak256::digest(raw_msg.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: upper_addr,
        };
        siwe.verify(&raw_msg, &env).unwrap();
        siwe.verify_for_domain(&raw_msg, &env, "example.com")
            .unwrap();
    }

    #[test]
    fn siwe_verify_rejects_mismatched_self_address_vs_env_signer() {
        let (_victim_sk, victim_addr) = signer();
        let (attacker_sk, attacker_addr) = signer();
        let raw_msg = build_siwe_message("example.com", &victim_addr, None);
        let siwe = SiweMessage::parse(&raw_msg).unwrap();
        let digest = Keccak256::digest(raw_msg.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&attacker_sk, &digest),
            signer_address: attacker_addr,
        };
        let err = siwe.verify(&raw_msg, &env).unwrap_err();
        assert!(matches!(err, DidError::AddressMismatch));
    }

    #[test]
    fn siwe_verify_rejects_mismatched_raw_message() {
        let (sk, addr) = signer();
        let raw_msg_a = build_siwe_message("example.com", &addr, None);
        let raw_msg_b = build_siwe_message("other.com", &addr, None);
        let siwe = SiweMessage::parse(&raw_msg_a).unwrap();
        let digest = Keccak256::digest(raw_msg_b.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: addr,
        };
        let err = siwe.verify(&raw_msg_b, &env).unwrap_err();
        assert!(matches!(err, DidError::Malformed(_)));
    }

    #[test]
    fn siwe_verify_rejects_expired_and_malformed_timestamps() {
        let (sk, addr) = signer();

        let expired_msg = build_siwe_message("example.com", &addr, Some("2020-01-01T00:00:00Z"));
        let siwe_expired = SiweMessage::parse(&expired_msg).unwrap();
        let digest = Keccak256::digest(expired_msg.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: addr.clone(),
        };
        assert!(matches!(
            siwe_expired.verify(&expired_msg, &env),
            Err(DidError::Expired(_))
        ));

        let bad_ts_msg = build_siwe_message("example.com", &addr, Some("not-a-timestamp"));
        let siwe_bad = SiweMessage::parse(&bad_ts_msg).unwrap();
        let digest_bad = Keccak256::digest(bad_ts_msg.as_bytes());
        let env_bad = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest_bad),
            signer_address: addr,
        };
        assert!(matches!(
            siwe_bad.verify(&bad_ts_msg, &env_bad),
            Err(DidError::Expired(_))
        ));
    }

    #[test]
    fn siwe_verify_for_domain_rejects_wrong_domain() {
        let (sk, addr) = signer();
        let raw_msg = build_siwe_message("example.com", &addr, None);
        let siwe = SiweMessage::parse(&raw_msg).unwrap();
        let digest = Keccak256::digest(raw_msg.as_bytes());
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: addr,
        };
        assert!(matches!(
            siwe.verify_for_domain(&raw_msg, &env, "evil.com"),
            Err(DidError::InvalidDomain)
        ));
    }

    #[test]
    fn short_and_oversized_signature_slices_return_malformed() {
        let (_sk, addr) = signer();
        let raw_msg = build_siwe_message("example.com", &addr, None);
        let siwe = SiweMessage::parse(&raw_msg).unwrap();
        let digest: [u8; 32] = Keccak256::digest(raw_msg.as_bytes()).into();

        for len in [0usize, 1, 64, 66, 128] {
            let env = SignatureEnvelope {
                raw: vec![0u8; len],
                signer_address: addr.clone(),
            };
            assert!(matches!(
                verify_signature(&digest, &env),
                Err(DidError::Malformed(_))
            ));
            assert!(matches!(
                siwe.verify(&raw_msg, &env),
                Err(DidError::Malformed(_))
            ));
        }
    }

    #[test]
    fn missing_0x_prefix_and_bad_eip712_hex_return_malformed() {
        let domain = Eip712Domain {
            name: "ARKHE".into(),
            version: "1".into(),
            chain_id: 1,
            verifying_contract: "0x0000000000000000000000000000000000000000".into(),
        };

        // 33-byte hex value must return Malformed instead of panicking
        let oversized_hex = format!("0x{}", "ab".repeat(33));
        let msg_oversized = TypedStruct {
            name: "Claim".into(),
            fields: vec![("score".into(), TypedField::Uint256)],
            values: BTreeMap::from([("score".into(), oversized_hex)]),
        };
        assert!(matches!(
            eip712_digest(&domain, &msg_oversized),
            Err(DidError::Malformed(_))
        ));

        // Odd-length hex string must return Malformed
        let msg_odd = TypedStruct {
            name: "Claim".into(),
            fields: vec![("score".into(), TypedField::Uint256)],
            values: BTreeMap::from([("score".into(), "0x123".into())]),
        };
        assert!(matches!(
            eip712_digest(&domain, &msg_odd),
            Err(DidError::Malformed(_))
        ));

        // Missing 0x prefix on Address must return Malformed
        let msg_no_prefix = TypedStruct {
            name: "Claim".into(),
            fields: vec![("owner".into(), TypedField::Address)],
            values: BTreeMap::from([(
                "owner".into(),
                "0000000000000000000000000000000000000001".into(),
            )]),
        };
        assert!(matches!(
            eip712_digest(&domain, &msg_no_prefix),
            Err(DidError::Malformed(_))
        ));

        // Missing 0x prefix on SignatureEnvelope.signer_address must return Malformed
        let (sk, addr) = signer();
        let digest: [u8; 32] = Keccak256::digest(b"hello").into();
        let env = SignatureEnvelope {
            raw: sign_recoverable(&sk, &digest),
            signer_address: addr[2..].to_string(),
        };
        assert!(matches!(
            verify_signature(&digest, &env),
            Err(DidError::Malformed(_))
        ));
    }
}
