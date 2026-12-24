//! Motor interno de sanitização streaming GGUF do Gate 0.
//!
//! Este submódulo concentra as abstrações de leitura sequencial e o percurso
//! fail-closed sobre os bytes crus (`SanitizeError`, `ByteSource`,
//! `SliceSource`, `ReaderSource`, `Sanitizer` e `scalar_width`), preservando a
//! API pública e os re-exports congelados em [`super`] (`sanitize.rs`) e
//! `lib.rs`.

use std::convert::Infallible;
use std::io::{self, Read};

use arkhe_verify_wasm::encoding::encode_hex;

use crate::gguf::{parse_header, GGUF_MAGIC, HEADER_LEN, SUPPORTED_VERSIONS};

use super::{
    Field, Limit, Rejection, SanitizeLimits, SanitizeReport, ARRAY_HEADER_LEN,
    DECODED_SCALAR_WIDTH, DEFAULT_ALIGNMENT, DISCARD_BUF_LEN, GENERAL_ALIGNMENT, MIN_KV_BYTES,
    MIN_TENSOR_BYTES, STRING_LEN_PREFIX,
};

/// Erro interno do sanitizador: distingue uma recusa estrutural ([`Rejection`])
/// de um erro de I/O do leitor subjacente.
pub(super) enum SanitizeError<E> {
    Reject(Rejection),
    Io(E),
}

impl<E> From<Rejection> for SanitizeError<E> {
    fn from(rejection: Rejection) -> Self {
        Self::Reject(rejection)
    }
}

/// Fonte sequencial de bytes para o [`Sanitizer`].
///
/// Permite partilhar exactamente o mesmo percurso entre uma slice em memória
/// ([`SliceSource`], zero-copy) e um leitor em streaming ([`ReaderSource`],
/// memória `O(1)`).
pub(super) trait ByteSource {
    type IoError;

    /// Comprimento total do ficheiro em bytes.
    fn total_len(&self) -> u64;

    /// Deslocamento actual do próximo byte a consumir.
    fn pos(&self) -> u64;

    /// Lê até `HEADER_LEN` bytes do início do ficheiro.
    fn read_header_prefix(
        &mut self,
    ) -> Result<([u8; HEADER_LEN], usize), SanitizeError<Self::IoError>>;

    /// Lê exactamente `N` bytes, ou recusa se o fim exceder o ficheiro.
    fn read_exact_array<const N: usize>(
        &mut self,
        field: Field,
    ) -> Result<[u8; N], SanitizeError<Self::IoError>>;

    /// Descarta `len` bytes sem os materializar em memória.
    fn skip(&mut self, len: u64, field: Field) -> Result<(), SanitizeError<Self::IoError>>;

    /// Consome os `key_len` bytes de uma chave de metadados e devolve `true` se
    /// a chave for exactamente `general.alignment`.
    fn read_key_is_alignment(
        &mut self,
        key_len: u64,
    ) -> Result<bool, SanitizeError<Self::IoError>> {
        if key_len == GENERAL_ALIGNMENT.len() as u64 {
            let key = self.read_exact_array::<17>(Field::StringBytes)?;
            Ok(key == GENERAL_ALIGNMENT)
        } else {
            self.skip(key_len, Field::StringBytes)?;
            Ok(false)
        }
    }
}

/// Fonte em memória sobre `&[u8]`, sem cópias nem erros de I/O.
pub(super) struct SliceSource<'a> {
    bytes: &'a [u8],
    pos: u64,
}

impl<'a> SliceSource<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: u64, field: Field) -> Result<&'a [u8], SanitizeError<Infallible>> {
        let start = self.pos as usize;
        let len_usize = usize::try_from(len).map_err(|_| {
            SanitizeError::Reject(Rejection::ArithmeticOverflow {
                field,
                offset: self.pos,
            })
        })?;
        let end = start.checked_add(len_usize).ok_or(SanitizeError::Reject(
            Rejection::ArithmeticOverflow {
                field,
                offset: self.pos,
            },
        ))?;
        let slice =
            self.bytes
                .get(start..end)
                .ok_or(SanitizeError::Reject(Rejection::Truncated {
                    field,
                    offset: self.pos,
                    end: end as u64,
                    available: self.bytes.len() as u64,
                }))?;
        self.pos = end as u64;
        Ok(slice)
    }
}

impl<'a> ByteSource for SliceSource<'a> {
    type IoError = Infallible;

    fn total_len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn pos(&self) -> u64 {
        self.pos
    }

    fn read_header_prefix(
        &mut self,
    ) -> Result<([u8; HEADER_LEN], usize), SanitizeError<Infallible>> {
        let expected = self.bytes.len().min(HEADER_LEN);
        let mut buf = [0u8; HEADER_LEN];
        buf[..expected].copy_from_slice(&self.bytes[..expected]);
        self.pos = expected as u64;
        Ok((buf, expected))
    }

    fn read_exact_array<const N: usize>(
        &mut self,
        field: Field,
    ) -> Result<[u8; N], SanitizeError<Infallible>> {
        let src = self.take(N as u64, field)?;
        let mut buffer = [0u8; N];
        buffer.copy_from_slice(src);
        Ok(buffer)
    }

    fn skip(&mut self, len: u64, field: Field) -> Result<(), SanitizeError<Infallible>> {
        let _ = self.take(len, field)?;
        Ok(())
    }
}

/// Fonte em streaming sobre qualquer `R: Read`, mantendo uso de memória `O(1)`.
pub(super) struct ReaderSource<R: Read> {
    reader: R,
    total_len: u64,
    pos: u64,
}

impl<R: Read> ReaderSource<R> {
    pub(super) fn new(reader: R, total_len: u64) -> Self {
        Self {
            reader,
            total_len,
            pos: 0,
        }
    }

    fn check_advance(&self, len: u64, field: Field) -> Result<u64, SanitizeError<io::Error>> {
        let start = self.pos;
        let end =
            start
                .checked_add(len)
                .ok_or(SanitizeError::Reject(Rejection::ArithmeticOverflow {
                    field,
                    offset: start,
                }))?;
        if end > self.total_len {
            return Err(SanitizeError::Reject(Rejection::Truncated {
                field,
                offset: start,
                end,
                available: self.total_len,
            }));
        }
        Ok(end)
    }

    fn read_exact_buf(&mut self, mut buf: &mut [u8]) -> Result<(), SanitizeError<io::Error>> {
        while !buf.is_empty() {
            match self.reader.read(buf) {
                Ok(0) => {
                    return Err(SanitizeError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "EOF inesperado durante a leitura do arquivo GGUF no deslocamento {} \
                             (tamanho esperado: {} byte(s))",
                            self.pos, self.total_len
                        ),
                    )));
                }
                Ok(n) => {
                    buf = &mut buf[n..];
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(SanitizeError::Io(err)),
            }
        }
        Ok(())
    }
}

impl<R: Read> ByteSource for ReaderSource<R> {
    type IoError = io::Error;

    fn total_len(&self) -> u64 {
        self.total_len
    }

    fn pos(&self) -> u64 {
        self.pos
    }

    fn read_header_prefix(
        &mut self,
    ) -> Result<([u8; HEADER_LEN], usize), SanitizeError<io::Error>> {
        let expected = self.total_len.min(HEADER_LEN as u64) as usize;
        let mut buf = [0u8; HEADER_LEN];
        self.read_exact_buf(&mut buf[..expected])?;
        self.pos = expected as u64;
        Ok((buf, expected))
    }

    fn read_exact_array<const N: usize>(
        &mut self,
        field: Field,
    ) -> Result<[u8; N], SanitizeError<io::Error>> {
        let end = self.check_advance(N as u64, field)?;
        let mut buffer = [0u8; N];
        self.read_exact_buf(&mut buffer)?;
        self.pos = end;
        Ok(buffer)
    }

    fn skip(&mut self, len: u64, field: Field) -> Result<(), SanitizeError<io::Error>> {
        let end = self.check_advance(len, field)?;
        let mut remaining = len;
        let mut discard = [0u8; DISCARD_BUF_LEN];
        while remaining > 0 {
            let chunk_len = remaining.min(discard.len() as u64) as usize;
            self.read_exact_buf(&mut discard[..chunk_len])?;
            remaining -= chunk_len as u64;
            self.pos += chunk_len as u64;
        }
        debug_assert_eq!(self.pos, end);
        Ok(())
    }
}

/// O estado do percurso sobre os bytes crus.
///
/// Nenhum campo é uma coleção do tamanho do ficheiro: os contadores são
/// escalares e a secção é percorrida sem ser guardada.
pub(super) struct Sanitizer<'a, S: ByteSource> {
    /// A fonte sequencial de bytes (slice em memória ou leitor em streaming).
    source: S,
    /// Os limites com que o percurso corre.
    limits: &'a SanitizeLimits,
    /// A versão declarada, quando o cabeçalho interpretou.
    version: Option<u32>,
    /// O número de pares chave-valor declarado.
    declared_kv_count: Option<u64>,
    /// O número de tensores declarado.
    declared_tensor_count: Option<u64>,
    /// Quantos pares chave-valor foram percorridos.
    kv_pairs_walked: u64,
    /// Quantos descritores de tensor foram percorridos.
    tensors_walked: u64,
    /// O orçamento descodificado já comprometido.
    decoded: u64,
    /// A maior profundidade de arrays aberta.
    nesting_seen: u64,
    /// O alinhamento declarado por `general.alignment`.
    alignment: Option<u64>,
    /// O maior deslocamento de tensor declarado e o deslocamento do campo que o
    /// declarou, enquanto algum tensor tiver sido percorrido.
    max_tensor_offset: Option<(u64, u64)>,
    /// Onde a secção de dados começa.
    data_offset: Option<u64>,
    /// Quantos bytes de secção de dados existem.
    data_bytes_available: Option<u64>,
}

impl<'a, S: ByteSource> Sanitizer<'a, S> {
    /// Um percurso novo sobre `source`.
    pub(super) fn new(source: S, limits: &'a SanitizeLimits) -> Self {
        Self {
            source,
            limits,
            version: None,
            declared_kv_count: None,
            declared_tensor_count: None,
            kv_pairs_walked: 0,
            tensors_walked: 0,
            decoded: 0,
            nesting_seen: 0,
            alignment: None,
            max_tensor_offset: None,
            data_offset: None,
            data_bytes_available: None,
        }
    }

    /// O relatório, com a recusa quando houve uma.
    pub(super) fn into_report(self, rejection: Option<Rejection>) -> SanitizeReport {
        let error = rejection.as_ref().map(ToString::to_string);
        let available_bytes = usize::try_from(self.source.total_len()).unwrap_or(usize::MAX);
        let metadata_bytes = self.source.pos().saturating_sub(HEADER_LEN as u64);
        SanitizeReport {
            ok: rejection.is_none(),
            available_bytes,
            version: self.version,
            declared_kv_count: self.declared_kv_count,
            declared_tensor_count: self.declared_tensor_count,
            kv_pairs_walked: self.kv_pairs_walked,
            tensors_walked: self.tensors_walked,
            metadata_bytes,
            decoded_metadata_bytes: self.decoded,
            max_array_nesting_seen: self.nesting_seen,
            alignment: self.alignment,
            data_offset: self.data_offset,
            data_bytes_available: self.data_bytes_available,
            max_tensor_offset: self.max_tensor_offset.map(|(offset, _)| offset),
            rejection,
            error,
        }
    }

    /// O percurso inteiro, na ordem em que as verificações têm de acontecer.
    pub(super) fn run(&mut self) -> Result<(), SanitizeError<S::IoError>> {
        let (header_buf, header_len) = self.source.read_header_prefix()?;
        let header = parse_header(&header_buf[..header_len]);
        if !header.ok {
            return Err(SanitizeError::Reject(
                self.reject_header(&header, &header_buf[..header_len]),
            ));
        }

        // `parse_header` só devolve `ok: true` com os três campos presentes; o
        // `else` é uma guarda de tipo, não um caminho alcançável.
        let (Some(version), Some(kv_count), Some(tensor_count)) = (
            header.version,
            header.metadata_kv_count,
            header.tensor_count,
        ) else {
            return Err(SanitizeError::Reject(
                self.reject_header(&header, &header_buf[..header_len]),
            ));
        };
        self.version = Some(version);
        self.declared_kv_count = Some(kv_count);
        self.declared_tensor_count = Some(tensor_count);

        // As contagens declaradas primeiro (CVE-2026-65315): nada é percorrido
        // antes de elas caberem nos limites.
        self.check_limit(
            Limit::KvPairs,
            kv_count,
            self.limits.max_kv_pairs,
            HEADER_LEN as u64,
        )?;
        self.check_limit(
            Limit::TensorCount,
            tensor_count,
            self.limits.max_tensor_count,
            HEADER_LEN as u64,
        )?;

        // E depois o confronto com o tamanho real do ficheiro (CVE-2026-5757,
        // CVE-2026-7482): uma contagem que não cabe nos bytes presentes é
        // recusada sem iterar sobre ela. O mínimo por par/descritor é um piso —
        // a caminhada confirma o resto, elemento a elemento.
        let available = self.source.total_len().saturating_sub(HEADER_LEN as u64);
        let kv_minimum =
            kv_count
                .checked_mul(MIN_KV_BYTES)
                .ok_or(Rejection::ArithmeticOverflow {
                    field: Field::KvCount,
                    offset: 16,
                })?;
        if kv_minimum > available {
            return Err(Rejection::DeclaredCountExceedsFile {
                field: Field::KvCount,
                declared: kv_count,
                minimum_bytes: kv_minimum,
                available_bytes: available,
                offset: 16,
            }
            .into());
        }
        let tensor_minimum =
            tensor_count
                .checked_mul(MIN_TENSOR_BYTES)
                .ok_or(Rejection::ArithmeticOverflow {
                    field: Field::TensorCount,
                    offset: 8,
                })?;
        if tensor_minimum > available {
            return Err(Rejection::DeclaredCountExceedsFile {
                field: Field::TensorCount,
                declared: tensor_count,
                minimum_bytes: tensor_minimum,
                available_bytes: available,
                offset: 8,
            }
            .into());
        }

        self.walk_metadata(kv_count)?;
        self.walk_tensors(tensor_count)?;
        self.finish_layout(tensor_count)
    }

    /// Traduz o relatório de [`parse_header`] numa recusa tipada, sem ler as
    /// frases dele: os factos que o relatório expõe bastam para distinguir os
    /// modos de falha.
    fn reject_header(&self, header: &crate::gguf::GgufHeaderReport, prefix: &[u8]) -> Rejection {
        let available = self.source.total_len();

        // Menos de quatro bytes não é um magic errado: é um ficheiro truncado, e
        // não há quatro bytes para citar.
        if available < GGUF_MAGIC.len() as u64 {
            return Rejection::Truncated {
                field: Field::Magic,
                offset: 0,
                end: GGUF_MAGIC.len() as u64,
                available,
            };
        }
        if !header.magic_ok {
            // A partir daqui os quatro bytes existem: o `unwrap_or` nunca corre.
            let found = prefix
                .get(..GGUF_MAGIC.len())
                .map(encode_hex)
                .unwrap_or_else(|| format!("{available} byte(s)"));
            return Rejection::BadMagic { found };
        }
        let Some(version) = header.version else {
            return Rejection::Truncated {
                field: Field::Version,
                offset: 4,
                end: 8,
                available,
            };
        };
        if !SUPPORTED_VERSIONS.contains(&version) {
            return Rejection::UnsupportedVersion { version };
        }
        // Magic e versão válidos: só um contador pode ter falhado, e o `None` só
        // vem de um valor negativo quando os 24 bytes estão todos presentes.
        let field = if header.tensor_count.is_none() {
            Field::TensorCount
        } else {
            Field::KvCount
        };
        if available >= HEADER_LEN as u64 {
            return Rejection::NegativeCount { field };
        }
        Rejection::Truncated {
            field,
            offset: 0,
            end: HEADER_LEN as u64,
            available,
        }
    }

    /// Recusa se `found` exceder `max`. É a única forma de aplicar um limite.
    fn check_limit(
        &self,
        limit: Limit,
        found: u64,
        max: u64,
        offset: u64,
    ) -> Result<(), Rejection> {
        if found > max {
            return Err(Rejection::LimitExceeded {
                limit,
                found,
                max,
                offset,
            });
        }
        Ok(())
    }

    /// Soma `bytes` ao orçamento descodificado e confere o orçamento.
    ///
    /// A soma é verificada: um array de comprimento suficiente para transbordar
    /// o `u64` do orçamento é recusado como overflow em vez de dar a volta e
    /// passar, que é exatamente o que o CVE-2026-86289 fazia.
    fn add_decoded(&mut self, bytes: u64, offset: u64) -> Result<(), Rejection> {
        self.decoded = self
            .decoded
            .checked_add(bytes)
            .ok_or(Rejection::ArithmeticOverflow {
                field: Field::Value,
                offset,
            })?;
        self.check_limit(
            Limit::DecodedMetadataSize,
            self.decoded,
            self.limits.max_decoded_metadata_size,
            offset,
        )
    }

    /// Lê um inteiro little-endian de `N` bytes.
    fn read_array<const N: usize>(
        &mut self,
        field: Field,
    ) -> Result<[u8; N], SanitizeError<S::IoError>> {
        self.source.read_exact_array::<N>(field)
    }

    /// Lê um `u64` little-endian.
    fn read_u64(&mut self, field: Field) -> Result<u64, SanitizeError<S::IoError>> {
        Ok(u64::from_le_bytes(self.read_array::<8>(field)?))
    }

    /// Confere o orçamento da secção lida do ficheiro no ponto atual.
    fn check_metadata_budget(&self, offset: u64) -> Result<(), Rejection> {
        let consumed = self.source.pos().saturating_sub(HEADER_LEN as u64);
        self.check_limit(
            Limit::MetadataSize,
            consumed,
            self.limits.max_metadata_size,
            offset,
        )
    }

    /// Percorre os pares chave-valor declarados.
    fn walk_metadata(&mut self, kv_count: u64) -> Result<(), SanitizeError<S::IoError>> {
        for _ in 0..kv_count {
            let entry_offset = self.source.pos();
            // O orçamento da secção é conferido no início de cada par: um
            // ficheiro cuja secção de metadados já passou do limite é recusado
            // sem percorrer o resto dela.
            self.check_metadata_budget(entry_offset)?;

            let key_len = self.read_u64(Field::StringLength)?;
            self.check_limit(
                Limit::StringLength,
                key_len,
                self.limits.max_string_len,
                entry_offset,
            )?;
            let key_is_alignment = self.source.read_key_is_alignment(key_len)?;
            let key_len_cost =
                key_len
                    .checked_add(STRING_LEN_PREFIX)
                    .ok_or(Rejection::ArithmeticOverflow {
                        field: Field::StringLength,
                        offset: entry_offset,
                    })?;
            self.add_decoded(key_len_cost, entry_offset)?;

            // O tipo do valor vem depois da chave e antes do valor; o
            // deslocamento reportado numa recusa do valor é o do valor, não o do
            // tipo.
            let value_type = u32::from_le_bytes(self.read_array::<4>(Field::ValueType)?);
            let value_offset = self.source.pos();
            self.walk_value(value_type, 1, value_offset, key_is_alignment)?;

            self.kv_pairs_walked += 1;
        }
        Ok(())
    }

    /// Percorre um valor de metadados e compromete o orçamento descodificado.
    ///
    /// `depth` é a profundidade **deste** valor: 1 para um valor de topo, e mais
    /// um por cada array que o contenha. `alignment_key` diz se este valor é o
    /// de `general.alignment`, que não é um valor como os outros — é o que
    /// localiza a secção de dados.
    fn walk_value(
        &mut self,
        value_type: u32,
        depth: u64,
        offset: u64,
        alignment_key: bool,
    ) -> Result<(), SanitizeError<S::IoError>> {
        if alignment_key {
            return self.read_alignment(value_type, offset);
        }

        if let Some(width) = scalar_width(value_type) {
            self.source.skip(width, Field::Value)?;
            self.add_decoded(DECODED_SCALAR_WIDTH, offset)?;
            return Ok(());
        }

        match value_type {
            // STRING
            8 => {
                let length = self.read_u64(Field::StringLength)?;
                self.check_limit(
                    Limit::StringLength,
                    length,
                    self.limits.max_string_len,
                    offset,
                )?;
                self.source.skip(length, Field::StringBytes)?;
                let cost = length.checked_add(DECODED_SCALAR_WIDTH).ok_or(
                    Rejection::ArithmeticOverflow {
                        field: Field::StringLength,
                        offset,
                    },
                )?;
                self.add_decoded(cost, offset)?;
                Ok(())
            }
            // ARRAY
            9 => self.walk_array(depth, offset),
            other => Err(Rejection::UnknownMetadataValueType {
                value_type: other,
                offset,
            }
            .into()),
        }
    }

    /// Percorre um array de metadados: o cabeçalho, o limite de elementos e os
    /// elementos, cujo custo descodificado é o que o orçamento descodificado
    /// existe para limitar.
    fn walk_array(&mut self, depth: u64, offset: u64) -> Result<(), SanitizeError<S::IoError>> {
        // O limite de aninhamento é conferido antes de abrir mais um nível: sem
        // isto, um ficheiro com 12 bytes por nível esgotaria a pilha.
        self.check_limit(
            Limit::ArrayNesting,
            depth,
            self.limits.max_array_nesting,
            offset,
        )?;
        self.nesting_seen = self.nesting_seen.max(depth);

        let header_offset = self.source.pos();
        let element_type = u32::from_le_bytes(self.read_array::<4>(Field::ArrayHeader)?);
        let count = u64::from_le_bytes(self.read_array::<8>(Field::ArrayHeader)?);
        self.check_limit(
            Limit::ArrayElements,
            count,
            self.limits.max_array_elements,
            header_offset,
        )?;
        self.add_decoded(ARRAY_HEADER_LEN, header_offset)?;

        if let Some(width) = scalar_width(element_type) {
            // Um array de escalares de largura fixa atravessa-se com uma
            // multiplicação verificada, sem iterar elemento a elemento: são
            // `count` elementos e cada um custa o mesmo. A multiplicação é
            // verificada porque `count` chega de um `u64` do ficheiro.
            let total = count
                .checked_mul(width)
                .ok_or(Rejection::ArithmeticOverflow {
                    field: Field::ArrayElement,
                    offset: header_offset,
                })?;
            self.source.skip(total, Field::ArrayElement)?;
            let decoded =
                count
                    .checked_mul(DECODED_SCALAR_WIDTH)
                    .ok_or(Rejection::ArithmeticOverflow {
                        field: Field::ArrayElement,
                        offset: header_offset,
                    })?;
            self.add_decoded(decoded, header_offset)?;
            return Ok(());
        }

        match element_type {
            // Um array de strings tem de ser percorrido: cada elemento traz o
            // seu próprio comprimento, e é a soma deles que o orçamento mede.
            8 => {
                for _ in 0..count {
                    let element_offset = self.source.pos();
                    let length = self.read_u64(Field::StringLength)?;
                    self.check_limit(
                        Limit::StringLength,
                        length,
                        self.limits.max_string_len,
                        element_offset,
                    )?;
                    self.source.skip(length, Field::StringBytes)?;
                    let cost = length.checked_add(DECODED_SCALAR_WIDTH).ok_or(
                        Rejection::ArithmeticOverflow {
                            field: Field::StringLength,
                            offset: element_offset,
                        },
                    )?;
                    self.add_decoded(cost, element_offset)?;
                }
                Ok(())
            }
            // E um array de arrays é recursivo, com a profundidade a subir um
            // por nível até o limite de aninhamento o travar.
            9 => {
                for _ in 0..count {
                    let element_offset = self.source.pos();
                    let nested = depth.checked_add(1).ok_or(Rejection::ArithmeticOverflow {
                        field: Field::ArrayElement,
                        offset: element_offset,
                    })?;
                    self.walk_value(9, nested, element_offset, false)?;
                }
                Ok(())
            }
            other => Err(Rejection::UnknownMetadataValueType {
                value_type: other,
                offset: header_offset,
            }
            .into()),
        }
    }

    /// Lê o valor de `general.alignment`.
    ///
    /// Só inteiros servem, e zero não serve: sem um alinhamento não negativo
    /// não há um resto que se possa calcular, e calcular `% 0` seria um pânico.
    fn read_alignment(
        &mut self,
        value_type: u32,
        offset: u64,
    ) -> Result<(), SanitizeError<S::IoError>> {
        let alignment = match value_type {
            4 => u32::from_le_bytes(self.read_array::<4>(Field::Alignment)?) as u64,
            10 => u64::from_le_bytes(self.read_array::<8>(Field::Alignment)?),
            other => {
                return Err(Rejection::AlignmentNotAnInteger {
                    value_type: other,
                    offset,
                }
                .into());
            }
        };
        if alignment == 0 {
            return Err(Rejection::ZeroAlignment { offset }.into());
        }
        self.alignment = Some(alignment);
        self.add_decoded(DECODED_SCALAR_WIDTH, offset)?;
        Ok(())
    }

    /// Percorre os descritores de tensor declarados.
    fn walk_tensors(&mut self, tensor_count: u64) -> Result<(), SanitizeError<S::IoError>> {
        for _ in 0..tensor_count {
            let entry_offset = self.source.pos();
            self.check_metadata_budget(entry_offset)?;

            let name_len = self.read_u64(Field::StringLength)?;
            self.check_limit(
                Limit::StringLength,
                name_len,
                self.limits.max_string_len,
                entry_offset,
            )?;
            self.source.skip(name_len, Field::StringBytes)?;
            let name_cost =
                name_len
                    .checked_add(STRING_LEN_PREFIX)
                    .ok_or(Rejection::ArithmeticOverflow {
                        field: Field::StringLength,
                        offset: entry_offset,
                    })?;
            self.add_decoded(name_cost, entry_offset)?;

            let dims_offset = self.source.pos();
            let dims = u32::from_le_bytes(self.read_array::<4>(Field::TensorDims)?) as u64;
            // CVE-2026-53923: o número de dimensões é limitado antes de ser
            // usado como contagem de um laço.
            self.check_limit(
                Limit::TensorDims,
                dims,
                self.limits.max_tensor_dims,
                dims_offset,
            )?;
            for _ in 0..dims {
                let dimension_offset = self.source.pos();
                let dimension = u64::from_le_bytes(self.read_array::<8>(Field::TensorDimension)?);
                // CVE-2026-53923, a outra metade: uma dimensão que não cabe num
                // `u32` é a que um kernel que a receba em `u32` trunca.
                self.check_limit(
                    Limit::TensorDimValue,
                    dimension,
                    self.limits.max_tensor_dim_value,
                    dimension_offset,
                )?;
                self.add_decoded(DECODED_SCALAR_WIDTH, dimension_offset)?;
            }

            let _tensor_type = self.read_array::<4>(Field::TensorType)?;

            let offset_field = self.source.pos();
            let tensor_offset = self.read_u64(Field::TensorOffset)?;
            if self
                .max_tensor_offset
                .is_none_or(|(previous, _)| tensor_offset >= previous)
            {
                self.max_tensor_offset = Some((tensor_offset, offset_field));
            }

            self.tensors_walked += 1;
        }
        Ok(())
    }

    /// Fecha o percurso: o orçamento da secção lida, o padding de alinhamento, o
    /// início da secção de dados e os deslocamentos declarados dos tensores.
    fn finish_layout(&mut self, tensor_count: u64) -> Result<(), SanitizeError<S::IoError>> {
        let descriptors_end = self.source.pos();
        let total_len = self.source.total_len();
        let metadata_bytes = descriptors_end.saturating_sub(HEADER_LEN as u64);
        self.check_limit(
            Limit::MetadataSize,
            metadata_bytes,
            self.limits.max_metadata_size,
            HEADER_LEN as u64,
        )?;

        // Sem tensores não há secção de dados e não há padding a exigir. É a
        // regra que permite que a fixture real — 24 bytes, zero tensores, zero
        // pares — passe sem oito bytes de alinhamento que não existem.
        let data_offset = if tensor_count == 0 {
            descriptors_end
        } else {
            let alignment = self.alignment.unwrap_or(DEFAULT_ALIGNMENT);
            let remainder = descriptors_end % alignment;
            let padding = (alignment - remainder) % alignment;
            descriptors_end
                .checked_add(padding)
                .ok_or(Rejection::ArithmeticOverflow {
                    field: Field::Alignment,
                    offset: descriptors_end,
                })?
        };

        if data_offset > total_len {
            return Err(Rejection::Truncated {
                field: Field::Alignment,
                offset: descriptors_end,
                end: data_offset,
                available: total_len,
            }
            .into());
        }
        self.data_offset = Some(data_offset);
        self.data_bytes_available = Some(total_len - data_offset);

        if tensor_count > 0 {
            let (declared_offset, declared_field) = self.max_tensor_offset.unwrap_or((0, 0));
            let end =
                data_offset
                    .checked_add(declared_offset)
                    .ok_or(Rejection::ArithmeticOverflow {
                        field: Field::TensorOffset,
                        offset: declared_field,
                    })?;
            if end > total_len {
                return Err(Rejection::Truncated {
                    field: Field::TensorOffset,
                    offset: declared_field,
                    end,
                    available: total_len,
                }
                .into());
            }
        }
        Ok(())
    }
}

/// A largura em bytes de um tipo escalar de metadados GGUF, ou `None` se o tipo
/// não for escalar de largura fixa (string, array, ou um tipo que não existe).
///
/// Os tipos são os do GGUF: 0 `UINT8`, 1 `INT8`, 2 `UINT16`, 3 `INT16`,
/// 4 `UINT32`, 5 `INT32`, 6 `FLOAT32`, 7 `BOOL`, 8 `STRING`, 9 `ARRAY`,
/// 10 `UINT64`, 11 `INT64`, 12 `FLOAT64`.
fn scalar_width(value_type: u32) -> Option<u64> {
    match value_type {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}
