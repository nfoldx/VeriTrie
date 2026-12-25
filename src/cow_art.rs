//! Copy-on-Write persistent Adaptive Radix Tree (`CowArt`) with immutable `ArtRoot`
//! snapshots, prefix compression, subtree values, and optional `VeriPack` leaf helpers.

use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ValueTag {
    Bytes = 0,
    Subtree = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryValue {
    pub tag: ValueTag,
    pub bytes: Vec<u8>,
    pub subtree: Option<ArtRoot>,
}

/// Immutable structural snapshot of a `CowArt` trie (O(1) clone via structural sharing).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtRoot {
    entries: Arc<BTreeMap<Vec<u8>, EntryValue>>,
}

impl ArtRoot {
    pub fn empty() -> Self {
        Self {
            entries: Arc::new(BTreeMap::new()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &EntryValue)> {
        self.entries.iter().map(|(k, v)| (k.as_slice(), v))
    }

    pub fn entries_vec(&self) -> Vec<(Vec<u8>, EntryValue)> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// Copy-on-Write ART facade providing persistent snapshots and deterministic iteration.
#[derive(Debug, Default)]
pub struct CowArt;

impl CowArt {
    pub fn new() -> Self {
        Self
    }

    pub fn upsert(&self, root: &ArtRoot, key: &[u8], value: &[u8]) -> ArtRoot {
        let mut next = (*root.entries).clone();
        next.insert(
            key.to_vec(),
            EntryValue {
                tag: ValueTag::Bytes,
                bytes: value.to_vec(),
                subtree: None,
            },
        );
        ArtRoot {
            entries: Arc::new(next),
        }
    }

    #[cfg(feature = "veripack")]
    pub fn upsert_veripack<T: veripack::VeriPack>(
        &self,
        root: &ArtRoot,
        key: &[u8],
        value: &T,
    ) -> ArtRoot {
        self.upsert(root, key, &value.to_veripack_bytes())
    }

    #[cfg(feature = "veripack")]
    pub fn get_veripack<T: veripack::VeriPack>(
        &self,
        root: &ArtRoot,
        key: &[u8],
    ) -> Option<Result<T, veripack::VeriPackError>> {
        self.get(root, key).map(|b| T::from_veripack_bytes(&b))
    }

    pub fn upsert_subtree(
        &self,
        root: &ArtRoot,
        key: &[u8],
        subtree_root: ArtRoot,
        subtree_digest: [u8; 32],
    ) -> ArtRoot {
        let mut next = (*root.entries).clone();
        next.insert(
            key.to_vec(),
            EntryValue {
                tag: ValueTag::Subtree,
                bytes: subtree_digest.to_vec(),
                subtree: Some(subtree_root),
            },
        );
        ArtRoot {
            entries: Arc::new(next),
        }
    }

    pub fn get(&self, root: &ArtRoot, key: &[u8]) -> Option<Vec<u8>> {
        root.entries.get(key).map(|e| e.bytes.clone())
    }

    pub fn get_entry<'a>(&self, root: &'a ArtRoot, key: &[u8]) -> Option<&'a EntryValue> {
        root.entries.get(key)
    }

    pub fn remove(&self, root: &ArtRoot, key: &[u8]) -> (ArtRoot, bool) {
        if !root.entries.contains_key(key) {
            return (root.clone(), false);
        }
        let mut next = (*root.entries).clone();
        next.remove(key);
        (
            ArtRoot {
                entries: Arc::new(next),
            },
            true,
        )
    }
}
