//! Byte-metered speculative write overlay (`DeltaOverlay`) with nested `Mark`
//! save/restore rollbacks and atomic commit onto `CowArt` / `ArtRoot`.

use crate::cow_art::{ArtRoot, CowArt};
use std::collections::BTreeMap;

/// Errors returned by [`DeltaOverlay`] mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaError {
    QuotaExceeded {
        used_bytes: usize,
        attempted_bytes: usize,
        quota_bytes: usize,
    },
}

impl std::fmt::Display for DeltaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeltaError::QuotaExceeded {
                used_bytes,
                attempted_bytes,
                quota_bytes,
            } => write!(
                f,
                "delta quota exceeded: used={used_bytes}, attempted={attempted_bytes}, quota={quota_bytes}"
            ),
        }
    }
}

impl std::error::Error for DeltaError {}

/// Nested savepoint token for [`DeltaOverlay::rollback_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaMark {
    undo_len: usize,
    used_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OverlayEntry {
    Upsert(Vec<u8>),
    Remove,
}

impl OverlayEntry {
    fn byte_cost(&self, key_len: usize) -> usize {
        match self {
            OverlayEntry::Upsert(v) => key_len + v.len(),
            OverlayEntry::Remove => key_len,
        }
    }
}

struct UndoRecord {
    key: Vec<u8>,
    previous: Option<OverlayEntry>,
}

/// Byte-metered speculative write buffer sitting above an immutable `ArtRoot`.
pub struct DeltaOverlay {
    quota_bytes: usize,
    used_bytes: usize,
    entries: BTreeMap<Vec<u8>, OverlayEntry>,
    undo_log: Vec<UndoRecord>,
}

impl DeltaOverlay {
    pub fn new(quota_bytes: usize) -> Self {
        Self {
            quota_bytes,
            used_bytes: 0,
            entries: BTreeMap::new(),
            undo_log: Vec::new(),
        }
    }

    pub fn quota_bytes(&self) -> usize {
        self.quota_bytes
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Capture an O(1) savepoint for nested speculative rollback.
    pub fn mark(&self) -> DeltaMark {
        DeltaMark {
            undo_len: self.undo_log.len(),
            used_bytes: self.used_bytes,
        }
    }

    /// Unwind all overlay mutations recorded after `mark`.
    pub fn rollback_to(&mut self, mark: DeltaMark) {
        while self.undo_log.len() > mark.undo_len {
            if let Some(rec) = self.undo_log.pop() {
                match rec.previous {
                    Some(prev) => {
                        self.entries.insert(rec.key, prev);
                    }
                    None => {
                        self.entries.remove(&rec.key);
                    }
                }
            }
        }
        self.used_bytes = mark.used_bytes;
    }

    pub fn upsert(&mut self, key: &[u8], value: &[u8]) -> Result<(), DeltaError> {
        let new_entry = OverlayEntry::Upsert(value.to_vec());
        let new_cost = new_entry.byte_cost(key.len());
        let old_cost = self
            .entries
            .get(key)
            .map(|e| e.byte_cost(key.len()))
            .unwrap_or(0);
        let next_used = self
            .used_bytes
            .saturating_sub(old_cost)
            .saturating_add(new_cost);
        if next_used > self.quota_bytes {
            return Err(DeltaError::QuotaExceeded {
                used_bytes: self.used_bytes,
                attempted_bytes: new_cost,
                quota_bytes: self.quota_bytes,
            });
        }
        let previous = self.entries.insert(key.to_vec(), new_entry);
        self.undo_log.push(UndoRecord {
            key: key.to_vec(),
            previous,
        });
        self.used_bytes = next_used;
        Ok(())
    }

    pub fn remove(&mut self, key: &[u8]) -> Result<(), DeltaError> {
        let new_entry = OverlayEntry::Remove;
        let new_cost = new_entry.byte_cost(key.len());
        let old_cost = self
            .entries
            .get(key)
            .map(|e| e.byte_cost(key.len()))
            .unwrap_or(0);
        let next_used = self
            .used_bytes
            .saturating_sub(old_cost)
            .saturating_add(new_cost);
        if next_used > self.quota_bytes {
            return Err(DeltaError::QuotaExceeded {
                used_bytes: self.used_bytes,
                attempted_bytes: new_cost,
                quota_bytes: self.quota_bytes,
            });
        }
        let previous = self.entries.insert(key.to_vec(), new_entry);
        self.undo_log.push(UndoRecord {
            key: key.to_vec(),
            previous,
        });
        self.used_bytes = next_used;
        Ok(())
    }

    /// Read through the overlay first, falling back to the immutable `base` `ArtRoot`.
    pub fn get(&self, art: &CowArt, base: &ArtRoot, key: &[u8]) -> Option<Vec<u8>> {
        if let Some(entry) = self.entries.get(key) {
            return match entry {
                OverlayEntry::Upsert(v) => Some(v.clone()),
                OverlayEntry::Remove => None,
            };
        }
        art.get(base, key)
    }

    /// Atomically apply all net overlay mutations onto `base`, returning the new `ArtRoot`.
    pub fn commit_to(&self, art: &CowArt, base: &ArtRoot) -> ArtRoot {
        let mut cur = base.clone();
        for (k, entry) in &self.entries {
            match entry {
                OverlayEntry::Upsert(v) => {
                    cur = art.upsert(&cur, k, v);
                }
                OverlayEntry::Remove => {
                    let (next, _) = art.remove(&cur, k);
                    cur = next;
                }
            }
        }
        cur
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::Merkleizer;

    #[test]
    fn delta_overlay_enforces_quota_nested_marks_and_atomic_commit() {
        let art = CowArt::new();
        let base = art.upsert(&ArtRoot::empty(), b"k1", b"v1");

        let mut delta = DeltaOverlay::new(16);
        delta.upsert(b"k2", b"v2").unwrap(); // 4 bytes
        assert_eq!(delta.get(&art, &base, b"k1"), Some(b"v1".to_vec()));
        assert_eq!(delta.get(&art, &base, b"k2"), Some(b"v2".to_vec()));

        let m1 = delta.mark();
        delta.upsert(b"k1", b"v1_new").unwrap(); // +8 bytes (total 12)
        delta.remove(b"k2").unwrap(); // k2 shrinks 4 -> 2 (total 10)
        assert_eq!(delta.get(&art, &base, b"k1"), Some(b"v1_new".to_vec()));
        assert_eq!(delta.get(&art, &base, b"k2"), None);

        // Exceeding quota fails cleanly without mutating overlay
        assert!(matches!(
            delta.upsert(b"huge_key", b"0123456789"),
            Err(DeltaError::QuotaExceeded { .. })
        ));

        // Rollback restores exact pre-mark state and byte usage
        delta.rollback_to(m1);
        assert_eq!(delta.used_bytes(), 4);
        assert_eq!(delta.get(&art, &base, b"k1"), Some(b"v1".to_vec()));
        assert_eq!(delta.get(&art, &base, b"k2"), Some(b"v2".to_vec()));

        // Commit produces exact same Merkle root as direct CowArt mutation
        let committed = delta.commit_to(&art, &base);
        let expected = art.upsert(&base, b"k2", b"v2");
        assert_eq!(
            Merkleizer::compute_root(&committed),
            Merkleizer::compute_root(&expected)
        );
    }
}
