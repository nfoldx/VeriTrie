//! Durable Write-Ahead Log (DWAL) with group commit and CRC32 crash recovery.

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
    pub fsync_on_commit: bool,
}

impl Default for DwalConfig {
    fn default() -> Self {
        Self {
            fsync_on_commit: false,
        }
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

pub struct DwalEngine {
    path: PathBuf,
    cfg: DwalConfig,
    next_seq: u64,
    pending: Vec<DwalRecord>,
}

impl DwalEngine {
    pub fn open<P: AsRef<Path>>(dir: P, cfg: DwalConfig) -> io::Result<(Self, Vec<DwalRecord>)> {
        fs::create_dir_all(dir.as_ref())?;
        let path = dir.as_ref().join("dwal.log");
        let recovered = if path.exists() {
            Self::recover_file(&path)?
        } else {
            Vec::new()
        };
        let next_seq = recovered.last().map(|r| r.seq + 1).unwrap_or(1);
        Ok((
            Self {
                path,
                cfg,
                next_seq,
                pending: Vec::new(),
            },
            recovered,
        ))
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

    /// Atomically flush all staged records in a single group-commit write.
    pub fn group_commit(&mut self) -> io::Result<usize> {
        if self.pending.is_empty() {
            return Ok(0);
        }
        let mut batch = Vec::new();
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

        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(&batch)?;
        if self.cfg.fsync_on_commit {
            f.sync_data()?;
        }
        let count = self.pending.len();
        self.pending.clear();
        Ok(count)
    }

    fn recover_file(path: &Path) -> io::Result<Vec<DwalRecord>> {
        let mut buf = Vec::new();
        File::open(path)?.read_to_end(&mut buf)?;
        let mut records = Vec::new();
        let mut pos = 0usize;
        while pos + 12 <= buf.len() {
            if buf[pos..pos + 4] != DWAL_MAGIC {
                break;
            }
            let body_len = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let expected_crc = u32::from_le_bytes(buf[pos + 8..pos + 12].try_into().unwrap());
            pos += 12;
            if pos + body_len > buf.len() || body_len < 17 {
                break;
            }
            let body = &buf[pos..pos + body_len];
            pos += body_len;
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
            if 17 + klen + vlen != body.len() {
                break;
            }
            records.push(DwalRecord {
                seq,
                op,
                key: body[17..17 + klen].to_vec(),
                value: body[17 + klen..17 + klen + vlen].to_vec(),
            });
        }
        Ok(records)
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
        }
        // Simulate torn tail bytes
        let mut f = OpenOptions::new().append(true).open(dir.join("dwal.log")).unwrap();
        f.write_all(b"DWAL\x99\x00").unwrap();

        let (_dwal, recovered) = DwalEngine::open(&dir, DwalConfig::default()).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].key, b"k1");
        assert_eq!(recovered[0].value, b"v1");
        assert_eq!(recovered[1].op, DwalOp::Remove);
        let _ = fs::remove_dir_all(&dir);
    }
}
