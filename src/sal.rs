//! Segment Append Log (SAL) with `segments.cold` tiering and isolated `unsafe`
//! buffer primitives in `sal::raw` (auditable under `cargo miri test`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Isolated `unsafe` primitives for aligned record framing inside SAL buffers.
/// Every `unsafe` block in `nfoldx/veritrie` is confined to this module so
/// `cargo miri test` can exhaustively verify zero undefined behavior.
pub mod raw {
    /// Copy `src` into `dst[offset..offset + src.len()]` after bounds check.
    ///
    /// # Safety invariants
    /// - Bounds checked (`offset + src.len() <= dst.len()`).
    /// - Non-overlapping slices guaranteed by Rust `&[u8]` / `&mut [u8]` aliasing rules.
    pub fn write_bytes_checked(dst: &mut [u8], offset: usize, src: &[u8]) -> Option<()> {
        let end = offset.checked_add(src.len())?;
        if end > dst.len() {
            return None;
        }
        // SAFETY: `offset + src.len() <= dst.len()` and `src` / `dst` cannot alias.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr().add(offset), src.len());
        }
        Some(())
    }

    /// Read a slice of `len` bytes from `buf` at `offset` after bounds check.
    pub fn read_bytes_checked(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        // SAFETY: `offset + len <= buf.len()`, lifetime tied to `&buf`.
        unsafe { Some(core::slice::from_raw_parts(buf.as_ptr().add(offset), len)) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SalConfig {
    pub segment_bytes: usize,
    pub hot_segment_cap: usize,
}

impl Default for SalConfig {
    fn default() -> Self {
        Self {
            segment_bytes: 1024 * 1024,
            hot_segment_cap: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SegmentAddress {
    pub segment_id: u32,
    pub offset: u32,
    pub len: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ColdTierStats {
    pub hot_segments: usize,
    pub cold_segments: usize,
    pub cold_bytes: u64,
}

/// Append-only Segment Allocator with automatic `segments.cold` spillover.
pub struct SegmentAllocator {
    dir: Option<PathBuf>,
    cfg: SalConfig,
    hot_segments: Vec<Option<Vec<u8>>>,
    write_cursor: usize,
    cold_offsets: Vec<Option<(u64, usize)>>,
    cold_bytes: u64,
}

impl SegmentAllocator {
    pub fn in_memory(cfg: SalConfig) -> Self {
        let seg_bytes = cfg.segment_bytes.max(4096);
        Self {
            dir: None,
            cfg: SalConfig {
                segment_bytes: seg_bytes,
                hot_segment_cap: cfg.hot_segment_cap.max(2),
            },
            hot_segments: vec![Some(vec![0u8; seg_bytes])],
            write_cursor: 0,
            cold_offsets: vec![None],
            cold_bytes: 0,
        }
    }

    pub fn open<P: AsRef<Path>>(dir: P, cfg: SalConfig) -> io::Result<Self> {
        let dir_path = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir_path)?;
        let mut s = Self::in_memory(cfg);
        s.dir = Some(dir_path);
        Ok(s)
    }

    pub fn append(&mut self, payload: &[u8]) -> io::Result<SegmentAddress> {
        let rec_len = payload
            .len()
            .checked_add(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "record overflow"))?;
        if rec_len > self.cfg.segment_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "record exceeds segment_bytes",
            ));
        }

        if self.write_cursor + rec_len > self.cfg.segment_bytes {
            self.rotate_segment()?;
        }

        let seg_id = (self.hot_segments.len() - 1) as u32;
        let offset = self.write_cursor;
        let seg = self.hot_segments[seg_id as usize]
            .as_mut()
            .expect("active hot segment missing");
        let len_le = (payload.len() as u32).to_le_bytes();
        raw::write_bytes_checked(seg, offset, &len_le).expect("len fits");
        raw::write_bytes_checked(seg, offset + 4, payload).expect("payload fits");
        self.write_cursor += rec_len;

        Ok(SegmentAddress {
            segment_id: seg_id,
            offset: offset as u32,
            len: payload.len() as u32,
        })
    }

    pub fn read(&self, addr: SegmentAddress) -> io::Result<Vec<u8>> {
        let idx = addr.segment_id as usize;
        if let Some(Some(seg)) = self.hot_segments.get(idx) {
            let slice = raw::read_bytes_checked(seg, addr.offset as usize + 4, addr.len as usize)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "bad segment addr"))?;
            return Ok(slice.to_vec());
        }
        if let (Some(dir), Some(Some((file_off, seg_len)))) =
            (&self.dir, self.cold_offsets.get(idx))
        {
            let rel_end = addr.offset as usize + 4 + addr.len as usize;
            if rel_end > *seg_len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "cold segment addr out of bounds",
                ));
            }
            let mut f = File::open(dir.join("segments.cold"))?;
            f.seek(SeekFrom::Start(*file_off + addr.offset as u64 + 4))?;
            let mut out = vec![0u8; addr.len as usize];
            f.read_exact(&mut out)?;
            return Ok(out);
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "segment not found"))
    }

    pub fn cold_stats(&self) -> ColdTierStats {
        let hot = self.hot_segments.iter().filter(|s| s.is_some()).count();
        let cold = self.cold_offsets.iter().filter(|c| c.is_some()).count();
        ColdTierStats {
            hot_segments: hot,
            cold_segments: cold,
            cold_bytes: self.cold_bytes,
        }
    }

    fn rotate_segment(&mut self) -> io::Result<()> {
        let hot_count = self.hot_segments.iter().filter(|s| s.is_some()).count();
        if hot_count >= self.cfg.hot_segment_cap {
            if let Some(dir) = &self.dir {
                if let Some(evict_idx) = self.hot_segments.iter().position(|s| s.is_some()) {
                    if let Some(buf) = self.hot_segments[evict_idx].take() {
                        let cold_path = dir.join("segments.cold");
                        let mut f = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(cold_path)?;
                        let file_off = self.cold_bytes;
                        f.write_all(&buf)?;
                        self.cold_offsets[evict_idx] = Some((file_off, buf.len()));
                        self.cold_bytes += buf.len() as u64;
                    }
                }
            }
        }
        self.hot_segments.push(Some(vec![0u8; self.cfg.segment_bytes]));
        self.cold_offsets.push(None);
        self.write_cursor = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_checked_copy_and_read_roundtrip() {
        let mut buf = [0u8; 32];
        assert!(raw::write_bytes_checked(&mut buf, 4, b"veritrie").is_some());
        assert_eq!(raw::read_bytes_checked(&buf, 4, 8), Some(&b"veritrie"[..]));
        assert!(raw::write_bytes_checked(&mut buf, 28, b"overflow!").is_none());
        assert!(raw::read_bytes_checked(&buf, 28, 8).is_none());
    }

    #[test]
    fn sal_in_memory_append_and_read() {
        let mut sal = SegmentAllocator::in_memory(SalConfig {
            segment_bytes: 4096,
            hot_segment_cap: 4,
        });
        let a1 = sal.append(b"alpha").unwrap();
        let a2 = sal.append(b"beta-payload").unwrap();
        assert_eq!(sal.read(a1).unwrap(), b"alpha");
        assert_eq!(sal.read(a2).unwrap(), b"beta-payload");
    }
}
