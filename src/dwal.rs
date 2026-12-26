//! Durable Write-Ahead Log (DWAL) with persistent file handle, adaptive
//! group-commit `fdatasync`, checkpoint truncation, and CRC32 crash recovery.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const DWAL_MAGIC: [u8; 4] = *b"DWAL";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DwalOp {
    Upsert = 1,
    Remove = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwalRecord {
    pub seq: u64,
    pub op: DwalOp,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DwalConfig {
    /// Whether `sync_data()` (`fdatasync`) is enforced for durability.
    pub fsync_on_commit: bool,
    /// When `fsync_on_commit` is true, coalesce up to this many commits between
    /// `sync_data()` calls (`1` = per-commit durable fsync, `64` = anchor-interval group commit).
    pub fsync_every_commits: usize,
}

impl Default for DwalConfig {
    fn default() -> Self {
        Self {
            fsync_on_commit: false,
            fsync_every_commits: 1,
        }
    }
}

impl DwalConfig {
    /// Buffered local dev mode (writes to OS page cache, no `sync_data()`).
    pub const fn buffered() -> Self {
        Self {
            fsync_on_commit: false,
            fsync_every_commits: 1,
        }
    }

    /// Group-commit durable mode (`sync_data()` every `every_commits`, clamped to >= 1).
    pub const fn group_commit(every_commits: usize) -> Self {
        let interval = if every_commits == 0 { 1 } else { every_commits };
        Self {
            fsync_on_commit: true,
            fsync_every_commits: interval,
        }
    }

    /// Strict per-commit `sync_data()` durability (for `Federated` / urgent commits).
    pub const fn strict_fsync() -> Self {
        Self {
            fsync_on_commit: true,
            fsync_every_commits: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DwalStats {
    pub commits_written: u64,
    pub bytes_written: u64,
    pub fsync_count: u64,
    pub unsynced_commits: usize,
    pub pending_records: usize,
}

const CRC32_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if (c & 1) != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            j += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = tables[0][(prev & 0xff) as usize] ^ (prev >> 8);
            i += 1;
        }
        t += 1;
    }
    tables
};

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    let (chunks, remainder) = data.as_chunks::<8>();
    for ch in chunks {
        let lo = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]) ^ crc;
        let hi = u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]);
        crc = CRC32_TABLES[7][(lo & 0xff) as usize]
            ^ CRC32_TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ CRC32_TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ CRC32_TABLES[4][(lo >> 24) as usize]
            ^ CRC32_TABLES[3][(hi & 0xff) as usize]
            ^ CRC32_TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ CRC32_TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ CRC32_TABLES[0][(hi >> 24) as usize];
    }
    for &b in remainder {
        crc = CRC32_TABLES[0][((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

pub struct DwalEngine {
    path: PathBuf,
    cfg: DwalConfig,
    file: File,
    next_seq: u64,
    pending: Vec<DwalRecord>,
    commits_written: u64,
    bytes_written: u64,
    fsync_count: u64,
    unsynced_commits: usize,
}

impl DwalEngine {
    pub fn open<P: AsRef<Path>>(dir: P, cfg: DwalConfig) -> io::Result<(Self, Vec<DwalRecord>)> {
        fs::create_dir_all(dir.as_ref())?;
        let path = dir.as_ref().join("dwal.log");
        let (recovered, valid_end, file_len) = if path.exists() {
            Self::recover_file(&path)?
        } else {
            (Vec::new(), 0, 0)
        };
        if valid_end < file_len {
            let f = OpenOptions::new().write(true).open(&path)?;
            f.set_len(valid_end)?;
            f.sync_all()?;
        }
        let next_seq = recovered.last().map(|r| r.seq + 1).unwrap_or(1);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let normalized_cfg = DwalConfig {
            fsync_on_commit: cfg.fsync_on_commit,
            fsync_every_commits: cfg.fsync_every_commits.max(1),
        };
        Ok((
            Self {
                path,
                cfg: normalized_cfg,
                file,
                next_seq,
                pending: Vec::new(),
                commits_written: 0,
                bytes_written: 0,
                fsync_count: 0,
                unsynced_commits: 0,
            },
            recovered,
        ))
    }

    pub fn config(&self) -> DwalConfig {
        self.cfg
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stats(&self) -> DwalStats {
        DwalStats {
            commits_written: self.commits_written,
            bytes_written: self.bytes_written,
            fsync_count: self.fsync_count,
            unsynced_commits: self.unsynced_commits,
            pending_records: self.pending.len(),
        }
    }

    pub fn stage_upsert(&mut self, key: Vec<u8>, value: Vec<u8>) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.pending.push(DwalRecord {
            seq,
            op: DwalOp::Upsert,
            key,
            value,
        });
        seq
    }

    pub fn stage_remove(&mut self, key: Vec<u8>) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.pending.push(DwalRecord {
            seq,
            op: DwalOp::Remove,
            key,
            value: Vec::new(),
        });
        seq
    }

    /// Atomically flush all staged records in a single write; invokes `sync_data()`
    /// according to `DwalConfig::{fsync_on_commit, fsync_every_commits}`.
    pub fn group_commit(&mut self) -> io::Result<usize> {
        self.commit_inner(false)
    }

    /// Flush all staged records (if any) and unconditionally invoke `sync_data()`
    /// if there are any unsynced writes. Use for checkpoints, shutdown, or urgent commits.
    pub fn flush_and_sync(&mut self) -> io::Result<usize> {
        self.commit_inner(true)
    }

    fn commit_inner(&mut self, force_sync: bool) -> io::Result<usize> {
        let count = self.pending.len();
        if count > 0 {
            let total_est: usize = self
                .pending
                .iter()
                .map(|r| 29 + r.key.len() + r.value.len())
                .sum();
            let mut batch = Vec::with_capacity(total_est);
            for rec in &self.pending {
                let mut body = Vec::with_capacity(17 + rec.key.len() + rec.value.len());
                body.extend_from_slice(&rec.seq.to_le_bytes());
                body.push(rec.op as u8);
                body.extend_from_slice(&(rec.key.len() as u32).to_le_bytes());
                body.extend_from_slice(&(rec.value.len() as u32).to_le_bytes());
                body.extend_from_slice(&rec.key);
                body.extend_from_slice(&rec.value);
                let crc = crc32_ieee(&body);

                batch.extend_from_slice(&DWAL_MAGIC);
                batch.extend_from_slice(&(body.len() as u32).to_le_bytes());
                batch.extend_from_slice(&crc.to_le_bytes());
                batch.extend_from_slice(&body);
            }

            self.file.write_all(&batch)?;
            self.commits_written += 1;
            self.bytes_written += batch.len() as u64;
            self.unsynced_commits += 1;
            self.pending.clear();
        }

        let should_sync = if force_sync {
            self.unsynced_commits > 0
        } else {
            self.cfg.fsync_on_commit && self.unsynced_commits >= self.cfg.fsync_every_commits
        };
        if should_sync {
            self.file.sync_data()?;
            self.fsync_count += 1;
            self.unsynced_commits = 0;
        }
        Ok(count)
    }

    /// Truncate `dwal.log` after state has been durably compacted to a DAX extent or checkpoint.
    pub fn checkpoint_truncate(&mut self) -> io::Result<()> {
        let truncated = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        if self.cfg.fsync_on_commit {
            truncated.sync_all()?;
            self.fsync_count += 1;
        }
        drop(truncated);
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.pending.clear();
        self.unsynced_commits = 0;
        Ok(())
    }

    fn recover_file(path: &Path) -> io::Result<(Vec<DwalRecord>, u64, u64)> {
        let mut buf = Vec::new();
        File::open(path)?.read_to_end(&mut buf)?;
        let file_len = buf.len() as u64;
        let mut records = Vec::new();
        let mut pos = 0usize;
        let mut valid_end = 0usize;
        while pos + 12 <= buf.len() {
            if buf[pos..pos + 4] != DWAL_MAGIC {
                break;
            }
            let body_len = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let expected_crc = u32::from_le_bytes(buf[pos + 8..pos + 12].try_into().unwrap());
            let body_start = pos + 12;
            let Some(body_end) = body_start.checked_add(body_len) else {
                break;
            };
            if body_end > buf.len() || body_len < 17 {
                break;
            }
            let body = &buf[body_start..body_end];
            if crc32_ieee(body) != expected_crc {
                break;
            }
            let seq = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let op = match body[8] {
                1 => DwalOp::Upsert,
                2 => DwalOp::Remove,
                _ => break,
            };
            let klen = u32::from_le_bytes(body[9..13].try_into().unwrap()) as usize;
            let vlen = u32::from_le_bytes(body[13..17].try_into().unwrap()) as usize;
            if 17usize
                .checked_add(klen)
                .and_then(|x| x.checked_add(vlen))
                != Some(body.len())
            {
                break;
            }
            records.push(DwalRecord {
                seq,
                op,
                key: body[17..17 + klen].to_vec(),
                value: body[17 + klen..17 + klen + vlen].to_vec(),
            });
            pos = body_end;
            valid_end = body_end;
        }
        Ok((records, valid_end as u64, file_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dwal_group_commit_and_recovery_ignores_torn_tail() {
        let dir = std::env::temp_dir().join(format!("veritrie_dwal_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let (mut dwal, rec) = DwalEngine::open(&dir, DwalConfig::default()).unwrap();
            assert!(rec.is_empty());
            dwal.stage_upsert(b"k1".to_vec(), b"v1".to_vec());
            dwal.stage_remove(b"k0".to_vec());
            assert_eq!(dwal.group_commit().unwrap(), 2);
            assert_eq!(dwal.stats().fsync_count, 0);
        }
        // Simulate torn tail bytes
        let mut f = OpenOptions::new().append(true).open(dir.join("dwal.log")).unwrap();
        f.write_all(b"DWAL\x99\x00").unwrap();

        let (mut dwal_reopened, recovered) = DwalEngine::open(&dir, DwalConfig::default()).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].key, b"k1");
        assert_eq!(recovered[0].value, b"v1");
        assert_eq!(recovered[1].op, DwalOp::Remove);

        // Post-recovery writes must succeed and survive a subsequent restart (torn tail was truncated)
        dwal_reopened.stage_upsert(b"k2".to_vec(), b"v2".to_vec());
        assert_eq!(dwal_reopened.group_commit().unwrap(), 1);
        drop(dwal_reopened);

        let (_dwal3, recovered2) = DwalEngine::open(&dir, DwalConfig::default()).unwrap();
        assert_eq!(recovered2.len(), 3);
        assert_eq!(recovered2[2].key, b"k2");
        assert_eq!(recovered2[2].value, b"v2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dwal_coalesced_fsync_and_checkpoint_truncate() {
        let dir =
            std::env::temp_dir().join(format!("veritrie_dwal_fsync_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (mut dwal, _) = DwalEngine::open(&dir, DwalConfig::group_commit(3)).unwrap();
        for i in 0..5u8 {
            dwal.stage_upsert(vec![b'k', i], vec![b'v', i]);
            dwal.group_commit().unwrap();
        }
        // 5 commits with fsync_every_commits=3 -> 1 automatic fsync (at commit 3), 2 unsynced
        assert_eq!(dwal.stats().fsync_count, 1);
        assert_eq!(dwal.stats().unsynced_commits, 2);

        // Explicit flush_and_sync persists the remaining 2 commits
        dwal.flush_and_sync().unwrap();
        assert_eq!(dwal.stats().fsync_count, 2);
        assert_eq!(dwal.stats().unsynced_commits, 0);

        // Checkpoint truncate clears log after durable compaction
        dwal.checkpoint_truncate().unwrap();
        let (_dwal2, recovered) = DwalEngine::open(&dir, DwalConfig::default()).unwrap();
        assert!(recovered.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
