// ============================================================================
// ARKHE Q-Art Engine — Kernel Module
// ============================================================================

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtBlockType {
    Visual = 0,
    Musical = 1,
    Literary = 2,
    Generative = 3,
}

impl TryFrom<u8> for ArtBlockType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Visual),
            1 => Ok(Self::Musical),
            2 => Ok(Self::Literary),
            3 => Ok(Self::Generative),
            other => Err(other),
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct ArtBlockHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub block_type: ArtBlockType,
    pub timestamp_ns: u64,
    pub data_length: u32,
    pub style_embedding_offset: u32,
    pub perceptual_hash_offset: u32,
}

impl ArtBlockHeader {
    pub fn try_from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < core::mem::size_of::<Self>() {
            return None;
        }
        let magic: [u8; 4] = data[0..4].try_into().ok()?;
        let version = u16::from_le_bytes(data[4..6].try_into().ok()?);
        let block_type = ArtBlockType::try_from(data[6]).ok()?;
        let timestamp_ns = u64::from_le_bytes(data[7..15].try_into().ok()?);
        let data_length = u32::from_le_bytes(data[15..19].try_into().ok()?);
        let style_embedding_offset = u32::from_le_bytes(data[19..23].try_into().ok()?);
        let perceptual_hash_offset = u32::from_le_bytes(data[23..27].try_into().ok()?);
        Some(Self {
            magic,
            version,
            block_type,
            timestamp_ns,
            data_length,
            style_embedding_offset,
            perceptual_hash_offset,
        })
    }

    pub fn is_valid(&self) -> bool {
        self.magic == [b'A', b'R', b'T', 0]
    }
}

pub struct QArtEngine {
    pub registered_artworks: u64,
    pub total_royalties: u64,
}

impl QArtEngine {
    pub const fn new() -> Self {
        Self {
            registered_artworks: 0,
            total_royalties: 0,
        }
    }

    pub fn process_art_block(&mut self, data: &[u8], _block_number: u64) -> Option<ArtBlockHeader> {
        let header = ArtBlockHeader::try_from_bytes(data)?;
        if !header.is_valid() {
            return None;
        }

        self.registered_artworks += 1;

        let royalty = match header.block_type {
            ArtBlockType::Visual => 100,
            ArtBlockType::Musical => 150,
            ArtBlockType::Literary => 80,
            ArtBlockType::Generative => 120,
        };

        self.total_royalties += royalty as u64;
        Some(header)
    }
}

impl Default for QArtEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn art_bytes(block_type: u8) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&[b'A', b'R', b'T', 0]);
        b[6] = block_type; // offset do campo block_type no header packed
        b
    }

    #[test]
    fn rejects_non_art_and_short_input() {
        let mut e = QArtEngine::new();
        assert!(e.process_art_block(b"no", 0).is_none());
        let mut bad = [0u8; 32];
        bad[0..4].copy_from_slice(b"XXXX");
        assert!(e.process_art_block(&bad, 0).is_none());
        assert_eq!(e.registered_artworks, 0);
    }

    #[test]
    fn accepts_valid_art_and_accrues_royalty() {
        let mut e = QArtEngine::new();
        let out = e.process_art_block(&art_bytes(0), 1); // Visual => 100
        assert!(out.is_some());
        assert_eq!(e.registered_artworks, 1);
        assert_eq!(e.total_royalties, 100);
    }

    #[test]
    fn rejects_invalid_art_block_type_discriminant() {
        let mut e = QArtEngine::new();
        let mut payload = [0u8; 32];
        payload[0..4].copy_from_slice(&[b'A', b'R', b'T', 0]);
        payload[4..6].copy_from_slice(&1u16.to_le_bytes());
        payload[6] = 0xFF;
        assert!(e.process_art_block(&payload, 1).is_none());

        for invalid_discriminant in 4u8..=u8::MAX {
            assert!(
                e.process_art_block(&art_bytes(invalid_discriminant), 1)
                    .is_none(),
                "discriminante inválido {invalid_discriminant} deve ser rejeitado"
            );
        }
        assert_eq!(e.registered_artworks, 0);
        assert_eq!(e.total_royalties, 0);
    }

    #[test]
    fn decodes_all_valid_art_block_types_little_endian() {
        let mut e = QArtEngine::new();
        let expected_royalties = [
            (0u8, ArtBlockType::Visual, 100u64),
            (1, ArtBlockType::Musical, 150),
            (2, ArtBlockType::Literary, 80),
            (3, ArtBlockType::Generative, 120),
        ];
        let mut running_total = 0u64;
        for (idx, (disc, expected_type, royalty)) in expected_royalties.into_iter().enumerate() {
            let mut payload = art_bytes(disc);
            payload[4..6].copy_from_slice(&2u16.to_le_bytes());
            payload[7..15].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
            payload[15..19].copy_from_slice(&4096u32.to_le_bytes());
            payload[19..23].copy_from_slice(&64u32.to_le_bytes());
            payload[23..27].copy_from_slice(&128u32.to_le_bytes());
            let header = e
                .process_art_block(&payload, idx as u64)
                .expect("header válido deve ser decodificado");
            let version = header.version;
            let block_type = header.block_type;
            let timestamp_ns = header.timestamp_ns;
            let data_length = header.data_length;
            let style_offset = header.style_embedding_offset;
            let perceptual_offset = header.perceptual_hash_offset;
            assert_eq!(version, 2);
            assert_eq!(block_type, expected_type);
            assert_eq!(timestamp_ns, 0x0102_0304_0506_0708);
            assert_eq!(data_length, 4096);
            assert_eq!(style_offset, 64);
            assert_eq!(perceptual_offset, 128);
            running_total += royalty;
        }
        assert_eq!(e.registered_artworks, 4);
        assert_eq!(e.total_royalties, running_total);
    }
}
