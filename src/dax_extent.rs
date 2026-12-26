//! Zero-copy extent view (`DaxExtentView`) and verifiable compacted DAX extent
//! format (4 KiB blocks, sorted block index, 4-probe Bloom filter, Merkle state root,
//! IEEE-CRC32 integrity, and atomic file persistence).

use crate::cow_art::{ArtRoot, ValueTag};
use crate::dwal::crc32_ieee;
use crate::merkle::{Checksum256, Merkleizer};
use crate::sal::raw;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const DAX_MAGIC: [u8; 4] = *b"VDAX";
const DAX_VERSION: u32 = 1;
const DAX_HEADER_BYTES: usize = 88;
const DAX_BLOCK_BYTES: usize = 4096;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaxError {
    Truncated,
    BadMagic,
    UnsupportedVersion(u32),
    CorruptCrc { expected: u32, actual: u32 },
    CorruptLayout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaxExtentHeader {
    pub version: u32,
    pub checkpoint_block_num: u64,
    pub entry_count: u64,
    pub block_count: u32,
    pub bloom_bits: u32,
    pub data_offset: u64,
    pub index_offset: u64,
    pub bloom_offset: u64,
    pub state_root: Checksum256,
    pub payload_crc32: u32,
}

fn fnv1a_seeded(key: &[u8], seed: u64) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for &b in key {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn bloom_bit_positions(key: &[u8], bloom_bits: u32) -> [usize; 4] {
    let m = bloom_bits.max(1) as u64;
    let h1 = fnv1a_seeded(key, 0);
    let h2 = fnv1a_seeded(key, 0x9e37_79b9_7f4a_7c15) | 1;
    [
        (h1 % m) as usize,
        (h1.wrapping_add(h2) % m) as usize,
        (h1.wrapping_add(h2.wrapping_mul(2)) % m) as usize,
        (h1.wrapping_add(h2.wrapping_mul(3)) % m) as usize,
    ]
}

/// Immutable zero-copy view over a contiguous extent slice.
#[derive(Debug, Clone, Copy)]
pub struct DaxExtentView<'a> {
    data: &'a [u8],
}

impl<'a> DaxExtentView<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub const fn len(&self) -> usize {
        self.data.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn slice(&self, offset: usize, len: usize) -> Option<&'a [u8]> {
        raw::read_bytes_checked(self.data, offset, len)
    }

    /// Parse and validate a compacted `VDAX` extent backed by this view.
    pub fn parse_extent(&self, verify_crc: bool) -> Result<DaxExtentReader<'a>, DaxError> {
        if self.data.len() < DAX_HEADER_BYTES {
            return Err(DaxError::Truncated);
        }
        if self.data[0..4] != DAX_MAGIC {
            return Err(DaxError::BadMagic);
        }
        let version = u32::from_le_bytes(self.data[4..8].try_into().unwrap());
        if version != DAX_VERSION {
            return Err(DaxError::UnsupportedVersion(version));
        }
        let checkpoint_block_num = u64::from_le_bytes(self.data[8..16].try_into().unwrap());
        let entry_count = u64::from_le_bytes(self.data[16..24].try_into().unwrap());
        let block_count = u32::from_le_bytes(self.data[24..28].try_into().unwrap());
        let bloom_bits = u32::from_le_bytes(self.data[28..32].try_into().unwrap());
        let data_offset = u64::from_le_bytes(self.data[32..40].try_into().unwrap());
        let index_offset = u64::from_le_bytes(self.data[40..48].try_into().unwrap());
        let bloom_offset = u64::from_le_bytes(self.data[48..56].try_into().unwrap());
        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&self.data[56..88]);

        if self.data.len() < DAX_HEADER_BYTES + 4 {
            return Err(DaxError::Truncated);
        }
        let crc_pos = self.data.len() - 4;
        let payload_crc32 = u32::from_le_bytes(self.data[crc_pos..].try_into().unwrap());
        if verify_crc {
            let actual = crc32_ieee(&self.data[..crc_pos]);
            if actual != payload_crc32 {
                return Err(DaxError::CorruptCrc {
                    expected: payload_crc32,
                    actual,
                });
            }
        }

        let header = DaxExtentHeader {
            version,
            checkpoint_block_num,
            entry_count,
            block_count,
            bloom_bits,
            data_offset,
            index_offset,
            bloom_offset,
            state_root,
            payload_crc32,
        };

        let data_off = usize::try_from(data_offset).map_err(|_| DaxError::CorruptLayout)?;
        let idx_off = usize::try_from(index_offset).map_err(|_| DaxError::CorruptLayout)?;
        let bloom_off = usize::try_from(bloom_offset).map_err(|_| DaxError::CorruptLayout)?;
        if data_off < DAX_HEADER_BYTES || data_off > idx_off || idx_off > bloom_off || bloom_off > crc_pos {
            return Err(DaxError::CorruptLayout);
        }

        // Parse block index with checked arithmetic and bounded pre-allocation.
        let max_possible_blocks = (bloom_off - idx_off) / 16;
        if (block_count as usize) > max_possible_blocks {
            return Err(DaxError::CorruptLayout);
        }
        let mut blocks: Vec<BlockIndexEntry<'a>> = Vec::with_capacity(block_count as usize);
        let mut pos = idx_off;
        for _ in 0..block_count {
            let Some(hdr_end) = pos.checked_add(16) else {
                return Err(DaxError::CorruptLayout);
            };
            if hdr_end > bloom_off {
                return Err(DaxError::CorruptLayout);
            }
            let block_off =
                usize::try_from(u64::from_le_bytes(self.data[pos..pos + 8].try_into().unwrap()))
                    .map_err(|_| DaxError::CorruptLayout)?;
            let block_len = u32::from_le_bytes(self.data[pos + 8..pos + 12].try_into().unwrap()) as usize;
            let fk_len = u32::from_le_bytes(self.data[pos + 12..pos + 16].try_into().unwrap()) as usize;
            pos = hdr_end;
            let Some(fk_end) = pos.checked_add(fk_len) else {
                return Err(DaxError::CorruptLayout);
            };
            let Some(block_end) = block_off.checked_add(block_len) else {
                return Err(DaxError::CorruptLayout);
            };
            if fk_end > bloom_off || block_off < data_off || block_end > idx_off {
                return Err(DaxError::CorruptLayout);
            }
            let first_key = &self.data[pos..fk_end];
            if let Some(prev) = blocks.last() {
                if first_key <= prev.first_key {
                    return Err(DaxError::CorruptLayout);
                }
            }
            pos = fk_end;
            blocks.push(BlockIndexEntry {
                offset: block_off,
                len: block_len,
                first_key,
            });
        }

        let bloom_bytes = &self.data[bloom_off..crc_pos];
        if bloom_bits > 0 && bloom_bytes.len().saturating_mul(8) < bloom_bits as usize {
            return Err(DaxError::CorruptLayout);
        }

        Ok(DaxExtentReader {
            data: self.data,
            header,
            blocks,
            bloom_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct BlockIndexEntry<'a> {
    offset: usize,
    len: usize,
    first_key: &'a [u8],
}

/// Zero-copy reader over a validated compacted `VDAX` extent.
pub struct DaxExtentReader<'a> {
    data: &'a [u8],
    header: DaxExtentHeader,
    blocks: Vec<BlockIndexEntry<'a>>,
    bloom_bytes: &'a [u8],
}

impl<'a> DaxExtentReader<'a> {
    pub fn header(&self) -> DaxExtentHeader {
        self.header
    }

    /// O(1) 4-probe Bloom filter pre-check. Returns `false` if key is definitely absent.
    pub fn might_contain(&self, key: &[u8]) -> bool {
        if self.header.entry_count == 0 {
            return false;
        }
        if self.header.bloom_bits == 0 {
            return true;
        }
        for bit in bloom_bit_positions(key, self.header.bloom_bits) {
            if (self.bloom_bytes[bit / 8] & (1u8 << (bit % 8))) == 0 {
                return false;
            }
        }
        true
    }

    /// Zero-copy point lookup: Bloom filter -> binary search block index -> scan single 4 KiB block.
    pub fn get(&self, key: &[u8]) -> Option<(ValueTag, &'a [u8])> {
        if self.blocks.is_empty() || !self.might_contain(key) {
            return None;
        }
        let block_idx = match self.blocks.binary_search_by(|b| b.first_key.cmp(key)) {
            Ok(i) => i,
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let b = self.blocks[block_idx];
        let mut pos = b.offset;
        let end = b.offset + b.len;
        while pos + 9 <= end {
            let klen = u32::from_le_bytes(self.data[pos..pos + 4].try_into().unwrap()) as usize;
            let tag_byte = self.data[pos + 4];
            let vlen = u32::from_le_bytes(self.data[pos + 5..pos + 9].try_into().unwrap()) as usize;
            pos += 9;
            let rec_end = pos.checked_add(klen).and_then(|x| x.checked_add(vlen))?;
            if rec_end > end {
                return None;
            }
            let k = &self.data[pos..pos + klen];
            let v = &self.data[pos + klen..rec_end];
            pos = rec_end;
            match k.cmp(key) {
                std::cmp::Ordering::Equal => {
                    let tag = if tag_byte == ValueTag::Subtree as u8 {
                        ValueTag::Subtree
                    } else {
                        ValueTag::Bytes
                    };
                    return Some((tag, v));
                }
                std::cmp::Ordering::Greater => return None,
                std::cmp::Ordering::Less => {}
            }
        }
        None
    }

    /// Ordered iteration over all `(key, tag, value)` entries in the extent.
    pub fn iter(&self) -> Vec<(&'a [u8], ValueTag, &'a [u8])> {
        let mut out = Vec::new();
        for b in &self.blocks {
            let mut pos = b.offset;
            let end = b.offset + b.len;
            while pos + 9 <= end {
                let klen = u32::from_le_bytes(self.data[pos..pos + 4].try_into().unwrap()) as usize;
                let tag_byte = self.data[pos + 4];
                let vlen =
                    u32::from_le_bytes(self.data[pos + 5..pos + 9].try_into().unwrap()) as usize;
                pos += 9;
                let Some(rec_end) = pos.checked_add(klen).and_then(|x| x.checked_add(vlen)) else {
                    break;
                };
                if rec_end > end {
                    break;
                }
                let k = &self.data[pos..pos + klen];
                let v = &self.data[pos + klen..rec_end];
                pos = rec_end;
                let tag = if tag_byte == ValueTag::Subtree as u8 {
                    ValueTag::Subtree
                } else {
                    ValueTag::Bytes
                };
                out.push((k, tag, v));
            }
        }
        out
    }
}

/// Compacts an immutable `ArtRoot` snapshot into a verifiable, self-contained `VDAX` image
/// (4 KiB-aligned blocks + sorted block index + 10-bits/entry 4-probe Bloom filter + Merkle root + CRC32).
pub struct DaxExtentBuilder;

impl DaxExtentBuilder {
    pub fn compact_from_art(root: &ArtRoot) -> Vec<u8> {
        Self::compact_from_art_at_block(root, 0)
    }

    pub fn compact_from_art_at_block(root: &ArtRoot, checkpoint_block_num: u64) -> Vec<u8> {
        let state_root = Merkleizer::compute_root(root);
        let entry_count = root.len() as u64;
        let bloom_bits: u32 = if entry_count == 0 {
            0
        } else {
            entry_count
                .saturating_mul(10)
                .clamp(64, u32::MAX as u64) as u32
        };
        let bloom_byte_len = (bloom_bits as usize).div_ceil(8);
        let mut bloom = vec![0u8; bloom_byte_len];

        let mut data_section = Vec::new();
        let mut block_index: Vec<(usize, usize, Vec<u8>)> = Vec::new();
        let mut cur_block = Vec::with_capacity(DAX_BLOCK_BYTES);
        let mut cur_first_key: Option<Vec<u8>> = None;

        for (k, v) in root.iter() {
            if bloom_bits > 0 {
                for bit in bloom_bit_positions(k, bloom_bits) {
                    bloom[bit / 8] |= 1u8 << (bit % 8);
                }
            }
            let rec_size = 9 + k.len() + v.bytes.len();
            if !cur_block.is_empty() && cur_block.len() + rec_size > DAX_BLOCK_BYTES {
                let block_off = DAX_HEADER_BYTES + data_section.len();
                let block_len = cur_block.len();
                let fk = cur_first_key.take().unwrap();
                block_index.push((block_off, block_len, fk));
                data_section.extend_from_slice(&cur_block);
                let pad = (DAX_BLOCK_BYTES - (block_len % DAX_BLOCK_BYTES)) % DAX_BLOCK_BYTES;
                data_section.resize(data_section.len() + pad, 0);
                cur_block.clear();
            }
            if cur_first_key.is_none() {
                cur_first_key = Some(k.to_vec());
            }
            cur_block.extend_from_slice(&(k.len() as u32).to_le_bytes());
            cur_block.push(v.tag as u8);
            cur_block.extend_from_slice(&(v.bytes.len() as u32).to_le_bytes());
            cur_block.extend_from_slice(k);
            cur_block.extend_from_slice(&v.bytes);
        }

        if !cur_block.is_empty() {
            let block_off = DAX_HEADER_BYTES + data_section.len();
            let block_len = cur_block.len();
            let fk = cur_first_key.take().unwrap();
            block_index.push((block_off, block_len, fk));
            data_section.extend_from_slice(&cur_block);
        }

        let data_offset = DAX_HEADER_BYTES as u64;
        let index_offset = data_offset + data_section.len() as u64;
        let mut index_section = Vec::new();
        for (off, len, fk) in &block_index {
            index_section.extend_from_slice(&(*off as u64).to_le_bytes());
            index_section.extend_from_slice(&(*len as u32).to_le_bytes());
            index_section.extend_from_slice(&(fk.len() as u32).to_le_bytes());
            index_section.extend_from_slice(fk);
        }
        let bloom_offset = index_offset + index_section.len() as u64;

        let mut image = Vec::with_capacity(
            DAX_HEADER_BYTES + data_section.len() + index_section.len() + bloom.len() + 4,
        );
        image.extend_from_slice(&DAX_MAGIC);
        image.extend_from_slice(&DAX_VERSION.to_le_bytes());
        image.extend_from_slice(&checkpoint_block_num.to_le_bytes());
        image.extend_from_slice(&entry_count.to_le_bytes());
        image.extend_from_slice(&(block_index.len() as u32).to_le_bytes());
        image.extend_from_slice(&bloom_bits.to_le_bytes());
        image.extend_from_slice(&data_offset.to_le_bytes());
        image.extend_from_slice(&index_offset.to_le_bytes());
        image.extend_from_slice(&bloom_offset.to_le_bytes());
        image.extend_from_slice(&state_root);
        debug_assert_eq!(image.len(), DAX_HEADER_BYTES);
        image.extend_from_slice(&data_section);
        image.extend_from_slice(&index_section);
        image.extend_from_slice(&bloom);
        let crc = crc32_ieee(&image);
        image.extend_from_slice(&crc.to_le_bytes());
        image
    }

    /// Atomically write a compacted `VDAX` extent to `path` (unique `.tmp` -> `sync_all` -> `rename`).
    pub fn write_atomic(
        path: &Path,
        root: &ArtRoot,
        checkpoint_block_num: u64,
        sync_on_create: bool,
    ) -> io::Result<DaxExtentHeader> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let image = Self::compact_from_art_at_block(root, checkpoint_block_num);
        let header = DaxExtentView::new(&image)
            .parse_extent(false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?
            .header();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.{}.{}.vdax.tmp",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
            std::process::id(),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(&image)?;
            if sync_on_create {
                f.sync_all()?;
            }
        }
        fs::rename(&tmp_path, path)?;
        Ok(header)
    }

    /// Load a compacted `VDAX` file from disk, verifying magic/layout and optional CRC32.
    pub fn load_file(path: &Path, verify_crc: bool) -> io::Result<Vec<u8>> {
        let bytes = fs::read(path)?;
        DaxExtentView::new(&bytes)
            .parse_extent(verify_crc)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cow_art::CowArt;

    #[test]
    fn dax_extent_view_bounds_checked() {
        let backing = b"muabase-dax-extent";
        let view = DaxExtentView::new(backing);
        assert_eq!(view.slice(0, 7), Some(&b"muabase"[..]));
        assert_eq!(view.slice(8, 3), Some(&b"dax"[..]));
        assert_eq!(view.slice(15, 10), None);
    }

    #[test]
    fn dax_compact_bloom_lookup_and_crc_verification() {
        let art = CowArt::new();
        let mut root = ArtRoot::empty();
        for i in 0..250u32 {
            let k = format!("acct/{i:05}");
            let v = format!("{{\"bal\":{}}}", i * 1000);
            root = art.upsert(&root, k.as_bytes(), v.as_bytes());
        }
        let expected_root = Merkleizer::compute_root(&root);
        let image = DaxExtentBuilder::compact_from_art(&root);
        let view = DaxExtentView::new(&image);
        let reader = view.parse_extent(true).unwrap();

        assert_eq!(reader.header().entry_count, 250);
        assert_eq!(reader.header().state_root, expected_root);
        assert!(reader.header().block_count >= 2);
        assert_eq!(
            reader.get(b"acct/00123"),
            Some((ValueTag::Bytes, &br#"{"bal":123000}"#[..]))
        );
        assert_eq!(reader.get(b"acct/99999"), None);
        assert_eq!(reader.iter().len(), 250);

        // Tampering any byte fails CRC32 check
        let mut tampered = image.clone();
        tampered[DAX_HEADER_BYTES + 10] ^= 0xff;
        assert!(matches!(
            DaxExtentView::new(&tampered).parse_extent(true),
            Err(DaxError::CorruptCrc { .. })
        ));
    }
}
