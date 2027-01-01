//! Segment Append Log (SAL) with `segments.cold` tiering, refcounted deferred GC
//! reclamation, buffer pooling, and isolated `unsafe` buffer primitives in `sal::raw`
//! (auditable under `cargo miri test`).

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReclamationStats {
    pub live_records: usize,
    pub live_bytes: u64,
    pub dead_queued: usize,
    pub reclaimed_segments: usize,
    pub reclaimed_bytes: u64,
    pub pooled_buffers: usize,
}

#[derive(Debug, Default, Clone, Copy)]
struct SegmentMeta {
    live_records: usize,
    live_bytes: usize,
    sealed: bool,
    reclaimed: bool,
}

/// Append-only Segment Allocator with automatic `segments.cold` spillover,
/// refcounted record lifetimes, and deferred segment reclamation.
pub struct SegmentAllocator {
    dir: Option<PathBuf>,
    cold_file: Option<File>,
    cfg: SalConfig,
    hot_segments: Vec<Option<Vec<u8>>>,
    seg_meta: Vec<SegmentMeta>,
    write_cursor: usize,
    cold_offsets: Vec<Option<(u64, usize)>>,
    cold_bytes: u64,
    refcounts: HashMap<SegmentAddress, u32>,
    deferred_release: VecDeque<SegmentAddress>,
    free_buffers: Vec<Vec<u8>>,
    reclaimed_segments: usize,
    reclaimed_bytes: u64,
}

impl SegmentAllocator {
    pub fn in_memory(cfg: SalConfig) -> Self {
        let seg_bytes = cfg.segment_bytes.max(4096);
        Self {
            dir: None,
            cold_file: None,
            cfg: SalConfig {
                segment_bytes: seg_bytes,
                hot_segment_cap: cfg.hot_segment_cap.max(2),
            },
            hot_segments: vec![Some(vec![0u8; seg_bytes])],
            seg_meta: vec![SegmentMeta::default()],
            write_cursor: 0,
            cold_offsets: vec![None],
            cold_bytes: 0,
            refcounts: HashMap::new(),
            deferred_release: VecDeque::new(),
            free_buffers: Vec::new(),
            reclaimed_segments: 0,
            reclaimed_bytes: 0,
        }
    }

    pub fn open<P: AsRef<Path>>(dir: P, cfg: SalConfig) -> io::Result<Self> {
        let dir_path = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir_path)?;
        // Truncate any stale cold spill file from a prior run so cold_bytes=0 matches disk.
        let cold_path = dir_path.join("segments.cold");
        let cold_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&cold_path)?;
        let mut s = Self::in_memory(cfg);
        s.dir = Some(dir_path);
        s.cold_file = Some(cold_file);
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

        let addr = SegmentAddress {
            segment_id: seg_id,
            offset: offset as u32,
            len: payload.len() as u32,
        };
        self.refcounts.insert(addr, 1);
        let meta = &mut self.seg_meta[seg_id as usize];
        meta.live_records += 1;
        meta.live_bytes += rec_len;

        Ok(addr)
    }

    /// Increment refcount on a live record. Returns `false` if already released/unknown.
    pub fn retain(&mut self, addr: SegmentAddress) -> bool {
        if let Some(rc) = self.refcounts.get_mut(&addr) {
            *rc = rc.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Decrement refcount on a live record. When refcount hits 0, the record is
    /// enqueued for incremental deferred reclamation via `drain_garbage`.
    pub fn release(&mut self, addr: SegmentAddress) -> bool {
        let Some(rc) = self.refcounts.get_mut(&addr) else {
            return false;
        };
        if *rc > 1 {
            *rc -= 1;
            return true;
        }
        self.refcounts.remove(&addr);
        self.deferred_release.push_back(addr);
        true
    }

    /// Incrementally drain up to `budget` zero-ref records and reclaim any sealed
    /// segments whose live record count drops to zero, returning reclaimed hot
    /// buffers to the internal pool.
    pub fn drain_garbage(&mut self, budget: usize) -> usize {
        let mut drained = 0usize;
        while drained < budget {
            let Some(addr) = self.deferred_release.pop_front() else {
                break;
            };
            drained += 1;
            let idx = addr.segment_id as usize;
            if let Some(meta) = self.seg_meta.get_mut(idx) {
                let rec_len = addr.len as usize + 4;
                meta.live_records = meta.live_records.saturating_sub(1);
                meta.live_bytes = meta.live_bytes.saturating_sub(rec_len);
                if meta.sealed && !meta.reclaimed && meta.live_records == 0 {
                    self.reclaim_segment(idx);
                }
            }
        }
        drained
    }

    fn reclaim_segment(&mut self, idx: usize) {
        self.seg_meta[idx].reclaimed = true;
        self.reclaimed_segments += 1;
        if let Some(mut buf) = self.hot_segments[idx].take() {
            self.reclaimed_bytes += buf.len() as u64;
            if self.free_buffers.len() < self.cfg.hot_segment_cap {
                buf.fill(0);
                self.free_buffers.push(buf);
            }
        } else if let Some((_, cold_len)) = self.cold_offsets[idx].take() {
            self.reclaimed_bytes += cold_len as u64;
        }
    }

    pub fn reclamation_stats(&self) -> ReclamationStats {
        let live_bytes: u64 = self.seg_meta.iter().map(|m| m.live_bytes as u64).sum();
        ReclamationStats {
            live_records: self.refcounts.len(),
            live_bytes,
            dead_queued: self.deferred_release.len(),
            reclaimed_segments: self.reclaimed_segments,
            reclaimed_bytes: self.reclaimed_bytes,
            pooled_buffers: self.free_buffers.len(),
        }
    }

    pub fn read(&self, addr: SegmentAddress) -> io::Result<Vec<u8>> {
        let idx = addr.segment_id as usize;
        if self.seg_meta.get(idx).is_some_and(|m| m.reclaimed) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "segment already reclaimed",
            ));
        }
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
            let abs_off = *file_off + addr.offset as u64 + 4;
            let mut out = vec![0u8; addr.len as usize];
            #[cfg(unix)]
            {
                if let Some(ref f) = self.cold_file {
                    f.read_exact_at(&mut out, abs_off)?;
                } else {
                    let f = File::open(dir.join("segments.cold"))?;
                    f.read_exact_at(&mut out, abs_off)?;
                }
            }
            #[cfg(not(unix))]
            {
                let mut f = File::open(dir.join("segments.cold"))?;
                f.seek(SeekFrom::Start(abs_off))?;
                f.read_exact(&mut out)?;
            }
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
        let active_idx = self.seg_meta.len().checked_sub(1);
        let hot_count = self.hot_segments.iter().filter(|s| s.is_some()).count();
        // Perform fallible cold-spill I/O before mutating segment state so I/O errors
        // never leave the allocator without an active hot segment.
        let mut evicted: Option<(usize, u64, usize)> = None;
        if hot_count >= self.cfg.hot_segment_cap {
            if let Some(dir) = &self.dir {
                if let Some(evict_idx) = self.hot_segments.iter().position(|s| s.is_some()) {
                    if let Some(buf) = self.hot_segments[evict_idx].as_ref() {
                        let cold_path = dir.join("segments.cold");
                        let mut f = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(cold_path)?;
                        let file_off = self.cold_bytes;
                        f.write_all(buf)?;
                        evicted = Some((evict_idx, file_off, buf.len()));
                    }
                }
            }
        }
        if let Some((evict_idx, file_off, len)) = evicted {
            self.hot_segments[evict_idx] = None;
            self.cold_offsets[evict_idx] = Some((file_off, len));
            self.cold_bytes += len as u64;
        }
        if let Some(idx) = active_idx {
            self.seg_meta[idx].sealed = true;
            if self.seg_meta[idx].live_records == 0 && !self.seg_meta[idx].reclaimed {
                self.reclaim_segment(idx);
            }
        }
        let next_buf = self
            .free_buffers
            .pop()
            .unwrap_or_else(|| vec![0u8; self.cfg.segment_bytes]);
        self.hot_segments.push(Some(next_buf));
        self.seg_meta.push(SegmentMeta::default());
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

    #[test]
    fn sal_refcount_deferred_gc_reclaims_sealed_segments_and_pools_buffers() {
        let mut sal = SegmentAllocator::in_memory(SalConfig {
            segment_bytes: 4096,
            hot_segment_cap: 4,
        });
        let payload = vec![0x5a; 2000];
        let a0 = sal.append(&payload).unwrap();
        let a1 = sal.append(&payload).unwrap();
        // Rotate onto segment 1 (seals segment 0)
        let a2 = sal.append(&payload).unwrap();
        assert_eq!(a0.segment_id, 0);
        assert_eq!(a1.segment_id, 0);
        assert_eq!(a2.segment_id, 1);

        // Retain a0 once, release once -> still live (refcount 1)
        assert!(sal.retain(a0));
        assert!(sal.release(a0));
        assert_eq!(sal.drain_garbage(16), 0);
        assert_eq!(sal.reclamation_stats().reclaimed_segments, 0);

        // Release both records on sealed segment 0 and drain GC -> segment 0 reclaimed into pool
        assert!(sal.release(a0));
        assert!(sal.release(a1));
        assert_eq!(sal.drain_garbage(16), 2);
        let stats = sal.reclamation_stats();
        assert_eq!(stats.reclaimed_segments, 1);
        assert_eq!(stats.reclaimed_bytes, 4096);
        assert_eq!(stats.pooled_buffers, 1);
        assert_eq!(stats.live_records, 1);
        assert!(sal.read(a0).is_err());
        assert_eq!(sal.read(a2).unwrap(), payload);

        // Next rotation reuses the pooled buffer instead of allocating fresh
        let _a3 = sal.append(&payload).unwrap();
        let _a4 = sal.append(&payload).unwrap();
        assert_eq!(sal.reclamation_stats().pooled_buffers, 0);
    }
}
