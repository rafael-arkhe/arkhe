//! AKG-CBOR-v1: RFC 8949 core deterministic encoding, definite lengths,
//! shortest integers, UTF-8 unchanged, byte digests, encoded-key ordered maps.
//! Unsigned projections contain all current fields (neither type has signatures).
use crate::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use serde::{ser, Serialize};
use serde_json::Value;
use std::fmt;
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("canonical CBOR serialization error: {0}")]
pub struct CanonicalError(String);

impl CanonicalError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl ser::Error for CanonicalError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

pub trait CanonicalEncode {
    const DOMAIN_OBJECT: &'static [u8];
    fn unsigned_projection(&self) -> Value;
    fn canonical_bytes(&self) -> Vec<u8> {
        encode_value(&self.unsigned_projection())
    }
    fn object_digest(&self) -> Digest32 {
        Digest32::blake3(Self::DOMAIN_OBJECT, &self.canonical_bytes())
    }
}

#[inline]
fn is_digest_field(field: Option<&str>) -> bool {
    matches!(
        field,
        Some(
            "hash"
                | "target"
                | "parameters_digest"
                | "request_identity"
                | "input_digest"
                | "output_digest"
                | "digest_element"
                | "classification_digest"
                | "policy_digest"
        )
    )
}

#[inline]
fn array_child_field(field: Option<&str>) -> Option<&'static str> {
    if matches!(field, Some("context_refs" | "evidence_refs")) {
        Some("digest_element")
    } else {
        None
    }
}

trait Sink {
    fn write_byte(&mut self, b: u8);
    fn write_bytes(&mut self, bytes: &[u8]);
    fn reserve(&mut self, _additional: usize) {}
}

struct VecSink<'a>(&'a mut Vec<u8>);

impl Sink for VecSink<'_> {
    #[inline]
    fn write_byte(&mut self, b: u8) {
        self.0.push(b);
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    #[inline]
    fn reserve(&mut self, additional: usize) {
        self.0.reserve(additional);
    }
}

struct Blake3Sink<'a> {
    hasher: &'a mut blake3::Hasher,
    buf: [u8; 4096],
    len: usize,
}

impl<'a> Blake3Sink<'a> {
    fn new(hasher: &'a mut blake3::Hasher) -> Self {
        Self {
            hasher,
            buf: [0u8; 4096],
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self) {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

impl Sink for Blake3Sink<'_> {
    #[inline]
    fn write_byte(&mut self, b: u8) {
        if self.len == self.buf.len() {
            self.flush();
        }
        self.buf[self.len] = b;
        self.len += 1;
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() <= self.buf.len() - self.len {
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        } else {
            self.flush();
            if bytes.len() >= self.buf.len() {
                self.hasher.update(bytes);
            } else {
                self.buf[..bytes.len()].copy_from_slice(bytes);
                self.len = bytes.len();
            }
        }
    }
}

#[inline]
fn head_sink<S: Sink + ?Sized>(major: u8, n: u64, out: &mut S) {
    let base = major << 5;
    match n {
        0..=23 => out.write_byte(base | n as u8),
        24..=255 => out.write_bytes(&[base | 24, n as u8]),
        256..=65535 => {
            let b = (n as u16).to_be_bytes();
            out.write_bytes(&[base | 25, b[0], b[1]]);
        }
        65536..=4294967295 => {
            let b = (n as u32).to_be_bytes();
            out.write_bytes(&[base | 26, b[0], b[1], b[2], b[3]]);
        }
        _ => {
            let b = n.to_be_bytes();
            out.write_bytes(&[base | 27, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        }
    }
}

#[inline]
fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    head_sink(major, n, &mut VecSink(out));
}

#[inline]
fn encode_str_sink<S: Sink + ?Sized>(s: &str, out: &mut S) {
    head_sink(3, s.len() as u64, out);
    out.write_bytes(s.as_bytes());
}

/// Serialize any `Serialize` value directly into AKG-CBOR-v1 bytes without
/// constructing an intermediate `serde_json::Value`.
pub fn to_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    value.serialize(CanonicalSerializer {
        sink: &mut VecSink(&mut out),
        field: None,
    })?;
    Ok(out)
}

/// Stream the AKG-CBOR-v1 encoding of any `Serialize` value directly into an
/// existing `blake3::Hasher`.
pub fn hash_into<T: Serialize + ?Sized>(
    hasher: &mut blake3::Hasher,
    value: &T,
) -> Result<(), CanonicalError> {
    let mut sink = Blake3Sink::new(hasher);
    value.serialize(CanonicalSerializer {
        sink: &mut sink,
        field: None,
    })?;
    sink.flush();
    Ok(())
}

/// Hash `domain` followed by the AKG-CBOR-v1 encoding of `value` directly into
/// a `blake3::Hasher`.
pub fn digest<T: Serialize + ?Sized>(domain: &[u8], value: &T) -> Result<Digest32, CanonicalError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hash_into(&mut hasher, value)?;
    Ok(Digest32(*hasher.finalize().as_bytes()))
}

/// Streaming canonical CBOR writer backed by a stack-buffered `Blake3Sink`.
pub(crate) struct CanonicalHasher<'a> {
    sink: Blake3Sink<'a>,
}

impl<'a> CanonicalHasher<'a> {
    pub(crate) fn new(hasher: &'a mut blake3::Hasher) -> Self {
        Self {
            sink: Blake3Sink::new(hasher),
        }
    }

    #[inline]
    pub(crate) fn write_map_header(&mut self, len: u64) {
        head_sink(5, len, &mut self.sink);
    }

    #[inline]
    pub(crate) fn write_array_header(&mut self, len: u64) {
        head_sink(4, len, &mut self.sink);
    }

    #[inline]
    pub(crate) fn write_str(&mut self, s: &str) {
        encode_str_sink(s, &mut self.sink);
    }

    #[inline]
    pub(crate) fn write_field<T: Serialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        encode_str_sink(key, &mut self.sink);
        value.serialize(CanonicalSerializer {
            sink: &mut self.sink,
            field: Some(key),
        })
    }

    #[inline]
    pub(crate) fn finish(mut self) {
        self.sink.flush();
    }
}

/// Encode `bytes` as CBOR unsigned integer elements (without the array header)
/// into `out` (which must have length at least `bytes.len() * 2`) and return
/// the number of CBOR bytes written.
#[inline]
pub fn encode_u8_elements_into_buf(bytes: &[u8], out: &mut [u8]) -> usize {
    assert!(out.len() >= bytes.len() * 2);
    let mut len = 0usize;
    for &b in bytes {
        if b <= 23 {
            out[len] = b;
            len += 1;
        } else {
            out[len] = 24;
            out[len + 1] = b;
            len += 2;
        }
    }
    len
}

/// Encode `bytes` as a sequence of CBOR unsigned integers (without the array
/// header) in fixed stack-buffered chunks and feed each encoded chunk into all
/// provided `blake3::Hasher` sinks.
pub fn hash_u8_slice_elements_into(bytes: &[u8], hashers: &mut [&mut blake3::Hasher]) {
    const IN_CHUNK: usize = 4096;
    let mut buf = [0u8; IN_CHUNK * 2];
    for chunk in bytes.chunks(IN_CHUNK) {
        let len = encode_u8_elements_into_buf(chunk, &mut buf);
        let encoded = &buf[..len];
        for hasher in hashers.iter_mut() {
            hasher.update(encoded);
        }
    }
}

pub fn encode_value(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, None, &mut out);
    out
}

/// Encode a top-level map with explicitly typed byte strings, without treating
/// ordinary JSON arrays as bytes. Existing `encode_value` encodings are unchanged.
/// Byte keys must be unique and must not occur in `fields`.
pub fn encode_map_with_bytes(
    fields: &serde_json::Map<String, Value>,
    bytes: &[(&str, &[u8])],
) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::new();
    let mut entries: Vec<(Range<usize>, Range<usize>)> =
        Vec::with_capacity(fields.len() + bytes.len());
    for (k, v) in fields {
        let key_start = buf.len();
        encode_str_sink(k, &mut VecSink(&mut buf));
        let key_end = buf.len();
        let val_start = buf.len();
        encode_into(v, Some(k), &mut buf);
        let val_end = buf.len();
        entries.push((key_start..key_end, val_start..val_end));
    }
    for (key, value) in bytes {
        let key_start = buf.len();
        encode_str_sink(key, &mut VecSink(&mut buf));
        let key_end = buf.len();
        if entries
            .iter()
            .any(|(existing, _)| buf[existing.clone()] == buf[key_start..key_end])
        {
            return Err("duplicate canonical map key");
        }
        let val_start = buf.len();
        head(2, value.len() as u64, &mut buf);
        buf.extend_from_slice(value);
        let val_end = buf.len();
        entries.push((key_start..key_end, val_start..val_end));
    }
    entries.sort_by(|a, b| buf[a.0.clone()].cmp(&buf[b.0.clone()]));
    let mut out = Vec::with_capacity(buf.len() + 9);
    head(5, entries.len() as u64, &mut out);
    for (key_range, val_range) in entries {
        out.extend_from_slice(&buf[key_range]);
        out.extend_from_slice(&buf[val_range]);
    }
    Ok(out)
}

fn encode_into(v: &Value, field: Option<&str>, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::String(s) => {
            head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Number(n) => {
            if let Some(n) = n.as_u64() {
                head(0, n, out);
            } else {
                head(
                    1,
                    (-1 - n.as_i64().expect("integer projection")) as u64,
                    out,
                );
            }
        }
        Value::Array(a) if is_digest_field(field) => {
            head(2, a.len() as u64, out);
            out.reserve(a.len());
            for v in a {
                out.push(v.as_u64().expect("digest byte") as u8);
            }
        }
        Value::Array(a) => {
            head(4, a.len() as u64, out);
            let child = array_child_field(field);
            out.reserve(a.len());
            for v in a {
                encode_into(v, child, out);
            }
        }
        Value::Object(m) => {
            let mut buf = Vec::new();
            let mut entries: Vec<(Range<usize>, Range<usize>)> = Vec::with_capacity(m.len());
            for (k, v) in m {
                let key_start = buf.len();
                encode_str_sink(k, &mut VecSink(&mut buf));
                let key_end = buf.len();
                let val_start = buf.len();
                encode_into(v, Some(k), &mut buf);
                let val_end = buf.len();
                entries.push((key_start..key_end, val_start..val_end));
            }
            entries.sort_by(|a, b| buf[a.0.clone()].cmp(&buf[b.0.clone()]));
            head(5, entries.len() as u64, out);
            out.reserve(buf.len());
            for (k, v) in entries {
                out.extend_from_slice(&buf[k]);
                out.extend_from_slice(&buf[v]);
            }
        }
    }
}

struct CanonicalSerializer<'a, S: Sink + ?Sized> {
    sink: &'a mut S,
    field: Option<&'a str>,
}

impl<'a, S: Sink + ?Sized> ser::Serializer for CanonicalSerializer<'a, S> {
    type Ok = ();
    type Error = CanonicalError;
    type SerializeSeq = SeqSerializer<'a, S>;
    type SerializeTuple = SeqSerializer<'a, S>;
    type SerializeTupleStruct = SeqSerializer<'a, S>;
    type SerializeTupleVariant = SeqSerializer<'a, S>;
    type SerializeMap = MapSerializer<'a, S>;
    type SerializeStruct = StructSerializer<'a, S>;
    type SerializeStructVariant = StructSerializer<'a, S>;

    #[inline]
    fn serialize_bool(self, v: bool) -> Result<(), CanonicalError> {
        self.sink.write_byte(if v { 0xf5 } else { 0xf4 });
        Ok(())
    }

    #[inline]
    fn serialize_i8(self, v: i8) -> Result<(), CanonicalError> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i16(self, v: i16) -> Result<(), CanonicalError> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i32(self, v: i32) -> Result<(), CanonicalError> {
        self.serialize_i64(i64::from(v))
    }

    #[inline]
    fn serialize_i64(self, v: i64) -> Result<(), CanonicalError> {
        if v >= 0 {
            head_sink(0, v as u64, self.sink);
        } else {
            head_sink(1, (-1 - v) as u64, self.sink);
        }
        Ok(())
    }

    fn serialize_i128(self, v: i128) -> Result<(), CanonicalError> {
        if v >= 0 {
            let n =
                u64::try_from(v).map_err(|_| CanonicalError::new("integer out of u64 range"))?;
            head_sink(0, n, self.sink);
        } else {
            let n =
                i64::try_from(v).map_err(|_| CanonicalError::new("integer out of i64 range"))?;
            head_sink(1, (-1 - n) as u64, self.sink);
        }
        Ok(())
    }

    #[inline]
    fn serialize_u8(self, v: u8) -> Result<(), CanonicalError> {
        if v <= 23 {
            self.sink.write_byte(v);
        } else {
            self.sink.write_bytes(&[24, v]);
        }
        Ok(())
    }

    #[inline]
    fn serialize_u16(self, v: u16) -> Result<(), CanonicalError> {
        head_sink(0, u64::from(v), self.sink);
        Ok(())
    }

    #[inline]
    fn serialize_u32(self, v: u32) -> Result<(), CanonicalError> {
        head_sink(0, u64::from(v), self.sink);
        Ok(())
    }

    #[inline]
    fn serialize_u64(self, v: u64) -> Result<(), CanonicalError> {
        head_sink(0, v, self.sink);
        Ok(())
    }

    fn serialize_u128(self, v: u128) -> Result<(), CanonicalError> {
        let n = u64::try_from(v).map_err(|_| CanonicalError::new("integer out of u64 range"))?;
        head_sink(0, n, self.sink);
        Ok(())
    }

    fn serialize_f32(self, _v: f32) -> Result<(), CanonicalError> {
        Err(CanonicalError::new(
            "floating-point values are not permitted in AKG-CBOR-v1",
        ))
    }

    fn serialize_f64(self, _v: f64) -> Result<(), CanonicalError> {
        Err(CanonicalError::new(
            "floating-point values are not permitted in AKG-CBOR-v1",
        ))
    }

    fn serialize_char(self, v: char) -> Result<(), CanonicalError> {
        let mut buf = [0u8; 4];
        encode_str_sink(v.encode_utf8(&mut buf), self.sink);
        Ok(())
    }

    #[inline]
    fn serialize_str(self, v: &str) -> Result<(), CanonicalError> {
        encode_str_sink(v, self.sink);
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), CanonicalError> {
        if is_digest_field(self.field) {
            head_sink(2, v.len() as u64, self.sink);
            self.sink.write_bytes(v);
        } else {
            head_sink(4, v.len() as u64, self.sink);
            self.sink.reserve(v.len());
            for &b in v {
                if b <= 23 {
                    self.sink.write_byte(b);
                } else {
                    self.sink.write_bytes(&[24, b]);
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn serialize_none(self) -> Result<(), CanonicalError> {
        self.sink.write_byte(0xf6);
        Ok(())
    }

    #[inline]
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), CanonicalError> {
        value.serialize(self)
    }

    #[inline]
    fn serialize_unit(self) -> Result<(), CanonicalError> {
        self.sink.write_byte(0xf6);
        Ok(())
    }

    #[inline]
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), CanonicalError> {
        self.sink.write_byte(0xf6);
        Ok(())
    }

    #[inline]
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), CanonicalError> {
        encode_str_sink(variant, self.sink);
        Ok(())
    }

    #[inline]
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        head_sink(5, 1, self.sink);
        encode_str_sink(variant, self.sink);
        value.serialize(CanonicalSerializer {
            sink: self.sink,
            field: Some(variant),
        })
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, CanonicalError> {
        Ok(SeqSerializer::new(self.sink, self.field, len))
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, CanonicalError> {
        Ok(SeqSerializer::new(self.sink, self.field, Some(len)))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, CanonicalError> {
        Ok(SeqSerializer::new(self.sink, self.field, Some(len)))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, CanonicalError> {
        head_sink(5, 1, self.sink);
        encode_str_sink(variant, self.sink);
        Ok(SeqSerializer::new(self.sink, Some(variant), Some(len)))
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, CanonicalError> {
        Ok(MapSerializer {
            sink: self.sink,
            buf: Vec::new(),
            entries: Vec::with_capacity(len.unwrap_or(0)),
            pending_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, CanonicalError> {
        Ok(StructSerializer {
            sink: self.sink,
            buf: Vec::new(),
            entries: Vec::with_capacity(len),
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, CanonicalError> {
        head_sink(5, 1, self.sink);
        encode_str_sink(variant, self.sink);
        Ok(StructSerializer {
            sink: self.sink,
            buf: Vec::new(),
            entries: Vec::with_capacity(len),
        })
    }
}

enum SeqMode {
    DigestFixed {
        expected: usize,
        written: usize,
    },
    DigestBuffered {
        buf: Vec<u8>,
    },
    ArrayFixed {
        child_field: Option<&'static str>,
        expected: usize,
        written: usize,
    },
    ArrayBuffered {
        child_field: Option<&'static str>,
        buf: Vec<u8>,
        count: u64,
    },
}

struct SeqSerializer<'a, S: Sink + ?Sized> {
    sink: &'a mut S,
    mode: SeqMode,
}

impl<'a, S: Sink + ?Sized> SeqSerializer<'a, S> {
    fn new(sink: &'a mut S, field: Option<&str>, len: Option<usize>) -> Self {
        let mode = if is_digest_field(field) {
            match len {
                Some(n) => {
                    head_sink(2, n as u64, sink);
                    sink.reserve(n);
                    SeqMode::DigestFixed {
                        expected: n,
                        written: 0,
                    }
                }
                None => SeqMode::DigestBuffered { buf: Vec::new() },
            }
        } else {
            let child_field = array_child_field(field);
            match len {
                Some(n) => {
                    head_sink(4, n as u64, sink);
                    sink.reserve(n);
                    SeqMode::ArrayFixed {
                        child_field,
                        expected: n,
                        written: 0,
                    }
                }
                None => SeqMode::ArrayBuffered {
                    child_field,
                    buf: Vec::new(),
                    count: 0,
                },
            }
        };
        Self { sink, mode }
    }

    #[inline]
    fn push_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CanonicalError> {
        match &mut self.mode {
            SeqMode::DigestFixed { written, .. } => {
                value.serialize(DigestByteSerializer { sink: self.sink })?;
                *written += 1;
                Ok(())
            }
            SeqMode::DigestBuffered { buf } => value.serialize(DigestByteSerializer {
                sink: &mut VecSink(buf),
            }),
            SeqMode::ArrayFixed {
                child_field,
                written,
                ..
            } => {
                value.serialize(CanonicalSerializer {
                    sink: self.sink,
                    field: *child_field,
                })?;
                *written += 1;
                Ok(())
            }
            SeqMode::ArrayBuffered {
                child_field,
                buf,
                count,
            } => {
                value.serialize(CanonicalSerializer {
                    sink: &mut VecSink(buf),
                    field: *child_field,
                })?;
                *count += 1;
                Ok(())
            }
        }
    }

    fn finish(self) -> Result<(), CanonicalError> {
        match self.mode {
            SeqMode::DigestFixed { expected, written }
            | SeqMode::ArrayFixed {
                expected, written, ..
            } => {
                if written != expected {
                    return Err(CanonicalError::new(
                        "sequence length did not match declared length",
                    ));
                }
                Ok(())
            }
            SeqMode::DigestBuffered { buf } => {
                head_sink(2, buf.len() as u64, self.sink);
                self.sink.write_bytes(&buf);
                Ok(())
            }
            SeqMode::ArrayBuffered { buf, count, .. } => {
                head_sink(4, count, self.sink);
                self.sink.write_bytes(&buf);
                Ok(())
            }
        }
    }
}

impl<S: Sink + ?Sized> ser::SerializeSeq for SeqSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    #[inline]
    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), CanonicalError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), CanonicalError> {
        self.finish()
    }
}

impl<S: Sink + ?Sized> ser::SerializeTuple for SeqSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    #[inline]
    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), CanonicalError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), CanonicalError> {
        self.finish()
    }
}

impl<S: Sink + ?Sized> ser::SerializeTupleStruct for SeqSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    #[inline]
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CanonicalError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), CanonicalError> {
        self.finish()
    }
}

impl<S: Sink + ?Sized> ser::SerializeTupleVariant for SeqSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    #[inline]
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CanonicalError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), CanonicalError> {
        self.finish()
    }
}

struct DigestByteSerializer<'a, S: Sink + ?Sized> {
    sink: &'a mut S,
}

impl<'a, S: Sink + ?Sized> ser::Serializer for DigestByteSerializer<'a, S> {
    type Ok = ();
    type Error = CanonicalError;
    type SerializeSeq = ser::Impossible<(), CanonicalError>;
    type SerializeTuple = ser::Impossible<(), CanonicalError>;
    type SerializeTupleStruct = ser::Impossible<(), CanonicalError>;
    type SerializeTupleVariant = ser::Impossible<(), CanonicalError>;
    type SerializeMap = ser::Impossible<(), CanonicalError>;
    type SerializeStruct = ser::Impossible<(), CanonicalError>;
    type SerializeStructVariant = ser::Impossible<(), CanonicalError>;

    #[inline]
    fn serialize_u8(self, v: u8) -> Result<(), CanonicalError> {
        self.sink.write_byte(v);
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<(), CanonicalError> {
        self.sink.write_byte(v as u8);
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<(), CanonicalError> {
        self.sink.write_byte(v as u8);
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<(), CanonicalError> {
        self.sink.write_byte(v as u8);
        Ok(())
    }

    fn serialize_u128(self, v: u128) -> Result<(), CanonicalError> {
        let n = u64::try_from(v).map_err(|_| CanonicalError::new("digest byte out of range"))?;
        self.sink.write_byte(n as u8);
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Result<(), CanonicalError> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i16(self, v: i16) -> Result<(), CanonicalError> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i32(self, v: i32) -> Result<(), CanonicalError> {
        self.serialize_i64(i64::from(v))
    }

    fn serialize_i64(self, v: i64) -> Result<(), CanonicalError> {
        if v < 0 {
            return Err(CanonicalError::new("expected unsigned digest byte"));
        }
        self.sink.write_byte(v as u8);
        Ok(())
    }

    fn serialize_i128(self, v: i128) -> Result<(), CanonicalError> {
        let n =
            u64::try_from(v).map_err(|_| CanonicalError::new("expected unsigned digest byte"))?;
        self.sink.write_byte(n as u8);
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), CanonicalError> {
        value.serialize(self)
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        value.serialize(self)
    }

    fn serialize_bool(self, _v: bool) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_f32(self, _v: f32) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_f64(self, _v: f64) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_char(self, _v: char) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_str(self, _v: &str) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_none(self) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_unit(self) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<(), CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, CanonicalError> {
        Err(CanonicalError::new("expected unsigned digest byte"))
    }
}

fn emit_sorted_map<S: Sink + ?Sized>(
    sink: &mut S,
    buf: &[u8],
    entries: &mut Vec<(Range<usize>, Range<usize>)>,
) {
    entries.sort_by(|a, b| buf[a.0.clone()].cmp(&buf[b.0.clone()]));
    let mut write = 0;
    for read in 0..entries.len() {
        if write > 0 && buf[entries[write - 1].0.clone()] == buf[entries[read].0.clone()] {
            entries[write - 1] = entries[read].clone();
        } else {
            if write != read {
                entries[write] = entries[read].clone();
            }
            write += 1;
        }
    }
    entries.truncate(write);
    head_sink(5, entries.len() as u64, sink);
    for (k, v) in entries.iter() {
        sink.write_bytes(&buf[k.clone()]);
        sink.write_bytes(&buf[v.clone()]);
    }
}

struct StructSerializer<'a, S: Sink + ?Sized> {
    sink: &'a mut S,
    buf: Vec<u8>,
    entries: Vec<(Range<usize>, Range<usize>)>,
}

impl<S: Sink + ?Sized> StructSerializer<'_, S> {
    fn push_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        let key_start = self.buf.len();
        encode_str_sink(key, &mut VecSink(&mut self.buf));
        let key_end = self.buf.len();
        let val_start = self.buf.len();
        value.serialize(CanonicalSerializer {
            sink: &mut VecSink(&mut self.buf),
            field: Some(key),
        })?;
        let val_end = self.buf.len();
        self.entries.push((key_start..key_end, val_start..val_end));
        Ok(())
    }

    fn finish(mut self) -> Result<(), CanonicalError> {
        emit_sorted_map(self.sink, &self.buf, &mut self.entries);
        Ok(())
    }
}

impl<S: Sink + ?Sized> ser::SerializeStruct for StructSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        self.push_field(key, value)
    }

    fn end(self) -> Result<(), CanonicalError> {
        self.finish()
    }
}

impl<S: Sink + ?Sized> ser::SerializeStructVariant for StructSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), CanonicalError> {
        self.push_field(key, value)
    }

    fn end(self) -> Result<(), CanonicalError> {
        self.finish()
    }
}

struct MapSerializer<'a, S: Sink + ?Sized> {
    sink: &'a mut S,
    buf: Vec<u8>,
    entries: Vec<(Range<usize>, Range<usize>)>,
    pending_key: Option<(Range<usize>, String)>,
}

impl<S: Sink + ?Sized> ser::SerializeMap for MapSerializer<'_, S> {
    type Ok = ();
    type Error = CanonicalError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), CanonicalError> {
        let key_str = key.serialize(MapKeySerializer)?;
        let key_start = self.buf.len();
        encode_str_sink(&key_str, &mut VecSink(&mut self.buf));
        let key_end = self.buf.len();
        self.pending_key = Some((key_start..key_end, key_str));
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CanonicalError> {
        let (key_range, key_str) = self
            .pending_key
            .take()
            .ok_or_else(|| CanonicalError::new("serialize_value called before serialize_key"))?;
        let val_start = self.buf.len();
        value.serialize(CanonicalSerializer {
            sink: &mut VecSink(&mut self.buf),
            field: Some(&key_str),
        })?;
        let val_end = self.buf.len();
        self.entries.push((key_range, val_start..val_end));
        Ok(())
    }

    fn end(mut self) -> Result<(), CanonicalError> {
        if self.pending_key.is_some() {
            return Err(CanonicalError::new("map ended with dangling key"));
        }
        emit_sorted_map(self.sink, &self.buf, &mut self.entries);
        Ok(())
    }
}

struct MapKeySerializer;

impl ser::Serializer for MapKeySerializer {
    type Ok = String;
    type Error = CanonicalError;
    type SerializeSeq = ser::Impossible<String, CanonicalError>;
    type SerializeTuple = ser::Impossible<String, CanonicalError>;
    type SerializeTupleStruct = ser::Impossible<String, CanonicalError>;
    type SerializeTupleVariant = ser::Impossible<String, CanonicalError>;
    type SerializeMap = ser::Impossible<String, CanonicalError>;
    type SerializeStruct = ser::Impossible<String, CanonicalError>;
    type SerializeStructVariant = ser::Impossible<String, CanonicalError>;

    fn serialize_bool(self, v: bool) -> Result<String, CanonicalError> {
        Ok(if v { "true" } else { "false" }.to_owned())
    }
    fn serialize_i8(self, v: i8) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_i16(self, v: i16) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_i32(self, v: i32) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_i64(self, v: i64) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_i128(self, v: i128) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_u8(self, v: u8) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_u16(self, v: u16) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_u32(self, v: u32) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_u64(self, v: u64) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_u128(self, v: u128) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_char(self, v: char) -> Result<String, CanonicalError> {
        Ok(v.to_string())
    }
    fn serialize_str(self, v: &str) -> Result<String, CanonicalError> {
        Ok(v.to_owned())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, CanonicalError> {
        Ok(variant.to_owned())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, CanonicalError> {
        value.serialize(self)
    }

    fn serialize_f32(self, _v: f32) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_f64(self, _v: f64) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_none(self) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _value: &T) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_unit(self) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, CanonicalError> {
        Err(CanonicalError::new("map key must be a string"))
    }
}

impl CanonicalEncode for WorkIntent {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:WORKINTENT:v1\0";
    fn unsigned_projection(&self) -> Value {
        let mut projection = serde_json::json!({"requested_by": self.requested_by, "intent_type": self.intent_type, "target": self.target, "parameters_digest": self.parameters_digest, "context_refs": self.context_refs, "request_identity": self.request_identity, "claimed_created_at": self.claimed_created_at});
        if !self.context.is_empty() {
            projection["context"] = serde_json::to_value(&self.context).expect("typed context");
        }
        projection
    }
}
impl CanonicalEncode for WorkerExecutionRecord {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:WER:v1\0";
    fn unsigned_projection(&self) -> Value {
        let mut projection = serde_json::json!({"module_id": self.module_id, "module_version": self.module_version, "input_digest": self.input_digest, "output_digest": self.output_digest, "evidence_refs": self.evidence_refs, "confidence_bps": self.confidence_bps, "uncertainty_note": self.uncertainty_note, "execution_id": self.execution_id});
        if let Some(operation) = self.operation {
            projection["operation"] = serde_json::to_value(operation).expect("operation");
        }
        if let Some(binding) = self.classification {
            projection["classification"] =
                serde_json::to_value(binding).expect("classification binding");
        }
        projection
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evidence::EvidenceEnvelope,
        formal_proof::{
            Ap2Flow, Ap2RoleAttestation, FormalPredicate, LicenseInput, LicenseOutput,
            LicensePolicy, LicenseProof, PaymentCheckpoint, PaymentExecution, PaymentPolicy,
            PaymentProof, PaymentStep, ProofCarryingOutput,
        },
        output_proof::{BudgetInput, BudgetOutput, BudgetProof, BudgetSpec, BUDGET_CHECKER},
        review::{
            HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewReason,
            ReviewVerdict,
        },
        work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
        worker::{ClassificationBinding, CognitiveOperation, WorkerExecutionRecord},
    };
    use serde::Serialize;
    use std::collections::{BTreeMap, BTreeSet};

    fn assert_equiv<T: Serialize>(domain: &[u8], value: &T) {
        let json_val = serde_json::to_value(value).expect("serde_json::to_value");
        let expected_bytes = encode_value(&json_val);
        let actual_bytes = to_bytes(value).expect("canonical::to_bytes");
        assert_eq!(actual_bytes, expected_bytes, "CBOR bytes mismatch");

        let expected_digest = Digest32::blake3(domain, &expected_bytes);
        let actual_digest = digest(domain, value).expect("canonical::digest");
        assert_eq!(actual_digest, expected_digest, "BLAKE3 digest mismatch");
    }

    fn sample_digest(seed: u8) -> Digest32 {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        Digest32(bytes)
    }

    fn sample_work_intent(with_context: bool) -> WorkIntent {
        WorkIntent {
            requested_by: "agent:alpha".to_owned(),
            intent_type: WorkIntentType::ReleaseSoftware,
            target: sample_digest(1),
            parameters_digest: sample_digest(2),
            context: if with_context {
                vec![
                    ContextEntry {
                        kind: ContextKind::AnalysisRecord,
                        hash: sample_digest(3),
                    },
                    ContextEntry {
                        kind: ContextKind::Named("custom-evidence".to_owned()),
                        hash: sample_digest(4),
                    },
                ]
            } else {
                Vec::new()
            },
            context_refs: vec![sample_digest(5), sample_digest(6)],
            request_identity: RequestIdentity(sample_digest(7)),
            claimed_created_at: -1_700_000_000,
        }
    }

    fn sample_worker_record(with_optionals: bool) -> WorkerExecutionRecord {
        WorkerExecutionRecord {
            classification: if with_optionals {
                Some(ClassificationBinding {
                    classification_digest: sample_digest(10),
                    policy_digest: sample_digest(11),
                })
            } else {
                None
            },
            operation: if with_optionals {
                Some(CognitiveOperation::Analyze)
            } else {
                None
            },
            module_id: "arkhe/license-checker".to_owned(),
            module_version: "1.2.3".to_owned(),
            input_digest: sample_digest(12),
            output_digest: sample_digest(13),
            evidence_refs: vec![sample_digest(14), sample_digest(15)],
            confidence_bps: if with_optionals { Some(9875) } else { None },
            uncertainty_note: if with_optionals {
                Some("bounded".to_owned())
            } else {
                None
            },
            execution_id: "exec-42".to_owned(),
        }
    }

    #[test]
    fn differential_all_arkhe_core_domain_types() {
        let mut obligations = BTreeMap::new();
        obligations.insert(
            "MIT".to_owned(),
            BTreeSet::from(["attribution".to_owned(), "notice".to_owned()]),
        );
        obligations.insert(
            "Apache-2.0".to_owned(),
            BTreeSet::from(["notice".to_owned()]),
        );
        let license_policy = LicensePolicy {
            version: 1,
            obligations,
            permitted_obligations: BTreeSet::from(["attribution".to_owned(), "notice".to_owned()]),
            require_zk: false,
        };
        assert_equiv(b"AKG:LICENSE:POLICY:v1\0", &license_policy);

        let license_input = LicenseInput {
            spdx_json: r#"{"spdxVersion":"SPDX-2.3"}"#.to_owned(),
            artifact: (0..=255u8).collect(),
        };
        assert_equiv(b"AKG:LICENSE:INPUT:v1\0", &license_input);

        let license_output = LicenseOutput {
            compatible: true,
            sbom_digest: license_input.sbom_digest(),
            artifact_digest: license_input.artifact_digest(),
        };
        assert_equiv(b"AKG:LICENSE:OUTPUT:v1\0", &license_output);

        let license_proof = LicenseProof {
            checker: "arkhe/spdx-license-checker/v1".to_owned(),
            policy_digest: sample_digest(20),
            spec_digest: license_policy.digest(),
            intent_digest: sample_digest(21),
            worker_digest: sample_digest(22),
            input: license_input.clone(),
            output: license_output.clone(),
        };
        assert_equiv(b"AKG:LICENSE:PROOF:v1\0", &license_proof);

        let payment_execution = PaymentExecution {
            network: "arc".to_owned(),
            payee: "0x1111111111111111111111111111111111111111".to_owned(),
            currency: "USDC".to_owned(),
            amount_minor: 1_250_000,
            instrument_digest: sample_digest(30),
            checkout_sha256: [0xAB; 32],
        };
        assert_equiv(b"AKG:AP2:EXECUTION:v1\0", &payment_execution);

        let role_attestation_some = Ap2RoleAttestation {
            bridge_profile: "arkhe/ap2-bridge/v1".to_owned(),
            ap2_version: "1.0".to_owned(),
            role_id: "role-1".to_owned(),
            flow: Ap2Flow::Autonomous,
            principal: "user:bob".to_owned(),
            operation_id: sample_digest(31),
            policy_digest: sample_digest(32),
            closed_sha256: [0x11; 32],
            closed_mandate_id: sample_digest(33),
            open_sha256: Some([0x22; 32]),
            execution: payment_execution.clone(),
            signatures_validated: true,
            constraints_validated: true,
            checkout_binding_validated: true,
            open_issued_at: Some(1_700_000_000),
            closed_issued_at: 1_700_000_100,
            validated_at: 1_700_000_200,
            expires_at: 1_700_003_600,
        };
        assert_equiv(b"AKG:AP2:ROLE:v1\0", &role_attestation_some);

        let mut role_attestation_none = role_attestation_some.clone();
        role_attestation_none.flow = Ap2Flow::Direct;
        role_attestation_none.open_sha256 = None;
        role_attestation_none.open_issued_at = None;
        assert_equiv(b"AKG:AP2:ROLE:v1\0", &role_attestation_none);

        let checkpoint = PaymentCheckpoint {
            profile_digest: "deadbeef".to_owned(),
            root: [0x33; 32],
            leaf_count: 17,
            issued_at: 1_700_000_050,
        };
        assert_equiv(b"AKG:AP2:CHECKPOINT:v1\0", &checkpoint);

        let payment_policy = PaymentPolicy {
            version: 1,
            role_id: "role-1".to_owned(),
            role_public_key: [0x44; 32],
            log_public_key: [0x55; 32],
            retained_checkpoint: checkpoint,
            now: 1_700_000_250,
            max_role_age: 300,
            max_checkpoint_age: 600,
        };
        assert_equiv(b"AKG:AP2:POLICY:v1\0", &payment_policy);

        assert_equiv(
            b"AKG:FORMAL:SPEC:v1\0",
            &FormalPredicate::License(license_policy),
        );
        assert_equiv(
            b"AKG:FORMAL:SPEC:v1\0",
            &FormalPredicate::PaymentMandate(payment_policy),
        );

        let payment_proof = PaymentProof {
            role: role_attestation_some,
            role_signature: vec![1, 2, 23, 24, 25, 255],
            closed_sd_jwt: "closed.jwt.sig".to_owned(),
            open_sd_jwt: Some("open.jwt.sig".to_owned()),
            checkout_jwt: "checkout.jwt.sig".to_owned(),
            checkpoint_signature: vec![0, 10, 200],
            leaf_index: 7,
            steps: vec![PaymentStep {
                kind: "sibling".to_owned(),
                direction: "left".to_owned(),
                hash: [0x99; 32],
            }],
        };
        assert_equiv(b"AKG:AP2:PROOF:v1\0", &payment_proof);

        assert_equiv(
            b"AKG:FORMAL:PROOF:v1\0",
            &ProofCarryingOutput::License(Box::new(license_proof)),
        );
        assert_equiv(
            b"AKG:FORMAL:PROOF:v1\0",
            &ProofCarryingOutput::PaymentMandate(Box::new(payment_proof)),
        );

        let budget_spec = BudgetSpec {
            version: 1,
            limit: 100_000,
            max_items: 16,
        };
        assert_equiv(b"AKG:PCO:BUDGET-SPEC:v1\0", &(BUDGET_CHECKER, &budget_spec));

        let budget_input = BudgetInput {
            costs: vec![10, 20, 300, 65536, u64::MAX],
        };
        assert_equiv(b"AKG:PCO:BUDGET-INPUT:v1\0", &budget_input);

        let budget_output = BudgetOutput { total: 330 };
        assert_equiv(b"AKG:PCO:BUDGET-OUTPUT:v1\0", &budget_output);

        let budget_proof = BudgetProof {
            checker: BUDGET_CHECKER.to_owned(),
            spec_digest: budget_spec.digest(),
            policy_digest: sample_digest(40),
            intent_digest: sample_digest(41),
            worker_digest: sample_digest(42),
            input: budget_input,
            output: budget_output,
            prefix_totals: vec![0, 10, 30, 330],
        };
        assert_equiv(b"AKG:PCO:BUDGET-PROOF:v1\0", &budget_proof);

        let review_decision = ReviewDecision {
            verdict: ReviewVerdict::ReviewRequired,
            reasons: vec![ReviewReason::HighImpact, ReviewReason::LowConfidence],
            review_policy_digest: sample_digest(50),
        };
        assert_equiv(b"AKG:REVIEW:ROUTE:v1\0", &review_decision);

        let human_review = HumanReviewRecord {
            requested_by: "agent:alpha".to_owned(),
            operation_id: sample_digest(51),
            parameters_digest: sample_digest(52),
            analysis_digest: sample_digest(53),
            policy_digest: sample_digest(54),
            routing_digest: review_decision.digest(),
            reviewer: "human:carol".to_owned(),
            verdict: HumanVerdict::Approve,
            reviewed_at: 1_700_000_500,
            expires_at: 1_700_005_000,
        };
        assert_equiv(b"AKG:REVIEW:HUMAN:v1\0", &human_review);

        let human_evidence = HumanReviewEvidence {
            review: human_review,
            attestation: sample_worker_record(true),
        };
        assert_equiv(b"AKG:REVIEW:EVIDENCE:v1\0", &human_evidence);

        for with_ctx in [false, true] {
            let intent = sample_work_intent(with_ctx);
            assert_equiv(WorkIntent::DOMAIN_OBJECT, &intent);
            assert_eq!(
                to_bytes(&intent).unwrap(),
                intent.canonical_bytes(),
                "WorkIntent CanonicalEncode parity"
            );
            assert_eq!(
                digest(WorkIntent::DOMAIN_OBJECT, &intent).unwrap(),
                intent.object_digest(),
                "WorkIntent object_digest parity"
            );
        }

        for with_opt in [false, true] {
            let wer = sample_worker_record(with_opt);
            assert_equiv(WorkerExecutionRecord::DOMAIN_OBJECT, &wer);
            assert_eq!(
                to_bytes(&wer).unwrap(),
                wer.canonical_bytes(),
                "WorkerExecutionRecord CanonicalEncode parity"
            );
            assert_eq!(
                digest(WorkerExecutionRecord::DOMAIN_OBJECT, &wer).unwrap(),
                wer.object_digest(),
                "WorkerExecutionRecord object_digest parity"
            );
        }

        for policy_digest in [None, Some(sample_digest(60))] {
            let env = EvidenceEnvelope {
                record_hash: sample_digest(61),
                kind: "FormalProof".to_owned(),
                subject: sample_digest(62),
                payload_digest: sample_digest(63),
                policy_digest,
                causal_parents: vec![sample_digest(64), sample_digest(65)],
            };
            assert_equiv(b"AKG:EVIDENCE:v1\0", &env);
        }
    }

    #[test]
    fn serde_edge_cases_and_integer_only_rule() {
        // Floating-point values must be rejected.
        assert!(to_bytes(&1.5f64).is_err());
        assert!(to_bytes(&0.0f32).is_err());
        assert!(digest(b"DOMAIN\0", &42.25f64).is_err());

        // Extreme integers and negative values.
        assert_equiv(
            b"D\0",
            &(
                0u64,
                23u64,
                24u64,
                255u64,
                256u64,
                65535u64,
                65536u64,
                u32::MAX,
                u64::MAX,
            ),
        );
        assert_equiv(
            b"D\0",
            &(
                -1i64,
                -24i64,
                -25i64,
                -256i64,
                -65536i64,
                i64::MIN,
                i64::MAX,
            ),
        );

        // Unit, unit struct, tuple struct, externally/internally/adjacently tagged enums.
        #[derive(Serialize)]
        struct UnitStruct;
        #[derive(Serialize)]
        struct TupleStruct(u8, String);
        #[derive(Serialize)]
        enum ExternalEnum {
            Unit,
            Newtype(u64),
            Tuple(u8, bool),
            Struct { b: u8, a: String },
        }
        #[derive(Serialize)]
        #[serde(tag = "type")]
        enum InternalEnum {
            Alpha { z: i64, a: bool },
            Beta,
        }
        assert_equiv(b"D\0", &());
        assert_equiv(b"D\0", &UnitStruct);
        assert_equiv(b"D\0", &TupleStruct(24, "hi".to_owned()));
        assert_equiv(b"D\0", &ExternalEnum::Unit);
        assert_equiv(b"D\0", &ExternalEnum::Newtype(99));
        assert_equiv(b"D\0", &ExternalEnum::Tuple(7, true));
        assert_equiv(
            b"D\0",
            &ExternalEnum::Struct {
                b: 25,
                a: "x".to_owned(),
            },
        );
        assert_equiv(b"D\0", &InternalEnum::Alpha { z: -5, a: false });
        assert_equiv(b"D\0", &InternalEnum::Beta);

        // Unknown-length sequence (serialize_seq(None)).
        struct UnknownLenSeq(&'static [u8]);
        impl Serialize for UnknownLenSeq {
            fn serialize<S: ser::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(None)?;
                for b in self.0 {
                    seq.serialize_element(b)?;
                }
                seq.end()
            }
        }
        #[derive(Serialize)]
        struct WithUnknownLen {
            hash: UnknownLenSeq,
            artifact: UnknownLenSeq,
        }
        assert_equiv(
            b"D\0",
            &WithUnknownLen {
                hash: UnknownLenSeq(&[0, 23, 24, 255]),
                artifact: UnknownLenSeq(&[0, 23, 24, 255]),
            },
        );

        // serialize_bytes on digest vs non-digest field.
        struct RawBytes(&'static [u8]);
        impl Serialize for RawBytes {
            fn serialize<S: ser::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(self.0)
            }
        }
        #[derive(Serialize)]
        struct WithRawBytes {
            policy_digest: RawBytes,
            payload: RawBytes,
        }
        assert_equiv(
            b"D\0",
            &WithRawBytes {
                policy_digest: RawBytes(&[1, 2, 24, 255]),
                payload: RawBytes(&[1, 2, 24, 255]),
            },
        );
    }

    #[test]
    fn streamed_license_digests_match_canonical_and_json_encode_value() {
        let mut obligations = BTreeMap::new();
        obligations.insert("MIT".to_owned(), BTreeSet::from(["notice".to_owned()]));
        let policy = LicensePolicy {
            version: 1,
            obligations,
            permitted_obligations: BTreeSet::from(["notice".to_owned()]),
            require_zk: false,
        };

        // Cover empty artifact, full 0..=255 byte range, and chunk-boundary sizes (4095, 4096, 4097, 9000).
        let artifacts: Vec<Vec<u8>> = vec![
            Vec::new(),
            (0..=255u8).collect(),
            (0..4095usize).map(|i| (i % 256) as u8).collect(),
            (0..4096usize).map(|i| ((i * 7) % 256) as u8).collect(),
            (0..4097usize)
                .map(|i| {
                    if i % 2 == 0 {
                        (i % 24) as u8
                    } else {
                        24 + (i % 232) as u8
                    }
                })
                .collect(),
            (0..9000usize).map(|i| (255 - (i % 256)) as u8).collect(),
        ];

        for artifact in artifacts {
            let input = LicenseInput {
                spdx_json: r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}"#.to_owned(),
                artifact: artifact.clone(),
            };
            let expected_input_bytes = encode_value(&serde_json::to_value(&input).unwrap());
            let expected_input_digest =
                Digest32::blake3(b"AKG:LICENSE:INPUT:v1\0", &expected_input_bytes);
            assert_eq!(
                input.digest(),
                expected_input_digest,
                "LicenseInput::digest mismatch for len {}",
                artifact.len()
            );
            assert_eq!(
                input.digest(),
                digest(b"AKG:LICENSE:INPUT:v1\0", &input).unwrap(),
                "LicenseInput::digest vs canonical::digest mismatch for len {}",
                artifact.len()
            );

            let output = LicenseOutput {
                compatible: true,
                sbom_digest: input.sbom_digest(),
                artifact_digest: input.artifact_digest(),
            };
            let expected_output_bytes = encode_value(&serde_json::to_value(&output).unwrap());
            let expected_output_digest =
                Digest32::blake3(b"AKG:LICENSE:OUTPUT:v1\0", &expected_output_bytes);
            assert_eq!(output.digest(), expected_output_digest);
            assert_eq!(
                output.digest(),
                digest(b"AKG:LICENSE:OUTPUT:v1\0", &output).unwrap()
            );

            let proof = LicenseProof {
                checker: "arkhe/spdx23-obligations/v1".to_owned(),
                policy_digest: sample_digest(20),
                spec_digest: policy.digest(),
                intent_digest: sample_digest(21),
                worker_digest: sample_digest(22),
                input: input.clone(),
                output,
            };
            let pco = ProofCarryingOutput::License(Box::new(proof.clone()));
            let expected_pco_bytes = encode_value(&serde_json::to_value(&pco).unwrap());
            let expected_pco_digest =
                Digest32::blake3(b"AKG:FORMAL:PROOF:v1\0", &expected_pco_bytes);
            assert_eq!(
                pco.digest(),
                expected_pco_digest,
                "ProofCarryingOutput::License::digest mismatch for len {}",
                artifact.len()
            );
            assert_eq!(
                pco.digest(),
                digest(b"AKG:FORMAL:PROOF:v1\0", &pco).unwrap(),
                "ProofCarryingOutput::License::digest vs canonical::digest mismatch for len {}",
                artifact.len()
            );

            let mut visited = Vec::with_capacity(artifact.len());
            let (streamed_input, streamed_pco) =
                proof.stream_digests_with_artifact_chunks(|chunk| visited.extend_from_slice(chunk));
            assert_eq!(visited, artifact);
            assert_eq!(streamed_input, expected_input_digest);
            assert_eq!(streamed_pco, expected_pco_digest);
        }
    }
}
