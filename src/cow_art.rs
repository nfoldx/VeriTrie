//! Copy-on-Write persistent Adaptive Radix Tree (`CowArt`) with immutable `ArtRoot`
//! snapshots, prefix compression, subtree values, lazy `OnceLock` Merkle hash caching,
//! and optional `VeriPack` leaf helpers.

use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};

pub(crate) const COW_DOMAIN_TAG_ENTRY: u8 = 0x01;
pub(crate) const COW_DOMAIN_TAG_SPLIT_CORE: u8 = 0x02;
pub(crate) const COW_DOMAIN_TAG_ROOT_ENVELOPE: u8 = 0x03;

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

#[derive(Debug, Clone)]
pub(crate) struct TerminalEntry {
    pub full_key: Vec<u8>,
    pub value: EntryValue,
    pub entry_hash: OnceLock<[u8; 32]>,
}

impl PartialEq for TerminalEntry {
    fn eq(&self, other: &Self) -> bool {
        self.full_key == other.full_key && self.value == other.value
    }
}

impl Eq for TerminalEntry {}

impl TerminalEntry {
    fn new(full_key: Vec<u8>, value: EntryValue) -> Self {
        Self {
            full_key,
            value,
            entry_hash: OnceLock::new(),
        }
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        *self
            .entry_hash
            .get_or_init(|| compute_entry_hash(&self.full_key, self.value.tag, &self.value.bytes))
    }
}

#[derive(Debug)]
pub(crate) enum TrieNode {
    Leaf {
        edge_prefix: Vec<u8>,
        full_key: Vec<u8>,
        value: EntryValue,
        entry_hash: OnceLock<[u8; 32]>,
    },
    Split {
        edge_prefix: Vec<u8>,
        terminal: Option<TerminalEntry>,
        children: Vec<(u8, Arc<TrieNode>)>,
        len: usize,
        core_hash: OnceLock<[u8; 32]>,
    },
}

impl PartialEq for TrieNode {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                TrieNode::Leaf {
                    edge_prefix: ep1,
                    full_key: fk1,
                    value: v1,
                    ..
                },
                TrieNode::Leaf {
                    edge_prefix: ep2,
                    full_key: fk2,
                    value: v2,
                    ..
                },
            ) => ep1 == ep2 && fk1 == fk2 && v1 == v2,
            (
                TrieNode::Split {
                    edge_prefix: ep1,
                    terminal: t1,
                    children: c1,
                    len: l1,
                    ..
                },
                TrieNode::Split {
                    edge_prefix: ep2,
                    terminal: t2,
                    children: c2,
                    len: l2,
                    ..
                },
            ) => {
                l1 == l2
                    && ep1 == ep2
                    && t1 == t2
                    && c1.len() == c2.len()
                    && c1
                        .iter()
                        .zip(c2.iter())
                        .all(|((b1, n1), (b2, n2))| b1 == b2 && (Arc::ptr_eq(n1, n2) || n1 == n2))
            }
            _ => false,
        }
    }
}

impl Eq for TrieNode {}

fn sha256_finish(h: Sha256) -> [u8; 32] {
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

pub(crate) fn compute_entry_hash(key: &[u8], tag: ValueTag, value: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([COW_DOMAIN_TAG_ENTRY]);
    h.update((key.len() as u32).to_le_bytes());
    if !key.is_empty() {
        h.update(key);
    }
    h.update([tag as u8]);
    h.update((value.len() as u32).to_le_bytes());
    if !value.is_empty() {
        h.update(value);
    }
    sha256_finish(h)
}

pub(crate) fn compute_root_envelope_hash(root_prefix: &[u8], core_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([COW_DOMAIN_TAG_ROOT_ENVELOPE]);
    h.update((root_prefix.len() as u16).to_le_bytes());
    if !root_prefix.is_empty() {
        h.update(root_prefix);
    }
    h.update(core_hash);
    sha256_finish(h)
}

impl TrieNode {
    pub(crate) fn len(&self) -> usize {
        match self {
            TrieNode::Leaf { .. } => 1,
            TrieNode::Split { len, .. } => *len,
        }
    }

    pub(crate) fn edge_prefix(&self) -> &[u8] {
        match self {
            TrieNode::Leaf { edge_prefix, .. } => edge_prefix,
            TrieNode::Split { edge_prefix, .. } => edge_prefix,
        }
    }

    pub(crate) fn is_leaf(&self) -> bool {
        matches!(self, TrieNode::Leaf { .. })
    }

    pub(crate) fn core_hash(&self) -> [u8; 32] {
        match self {
            TrieNode::Leaf {
                full_key,
                value,
                entry_hash,
                ..
            } => *entry_hash
                .get_or_init(|| compute_entry_hash(full_key, value.tag, &value.bytes)),
            TrieNode::Split {
                terminal,
                children,
                core_hash,
                ..
            } => *core_hash.get_or_init(|| {
                let mut h = Sha256::new();
                h.update([COW_DOMAIN_TAG_SPLIT_CORE]);
                if let Some(term) = terminal {
                    h.update([1u8]);
                    h.update(term.hash());
                } else {
                    h.update([0u8]);
                }
                h.update((children.len() as u16).to_le_bytes());
                for (b, ch) in children {
                    let ch_ep = ch.edge_prefix();
                    let ch_hash = ch.core_hash();
                    h.update([u8::from(ch.is_leaf()), *b]);
                    h.update((ch_ep.len() as u16).to_le_bytes());
                    if !ch_ep.is_empty() {
                        h.update(ch_ep);
                    }
                    h.update(ch_hash);
                }
                sha256_finish(h)
            }),
        }
    }
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn prepend_prefix(prefix: &[u8], branch: u8, node: &Arc<TrieNode>) -> Arc<TrieNode> {
    let mut combined = Vec::with_capacity(prefix.len() + 1 + node.edge_prefix().len());
    combined.extend_from_slice(prefix);
    combined.push(branch);
    combined.extend_from_slice(node.edge_prefix());
    match node.as_ref() {
        TrieNode::Leaf {
            full_key,
            value,
            entry_hash,
            ..
        } => Arc::new(TrieNode::Leaf {
            edge_prefix: combined,
            full_key: full_key.clone(),
            value: value.clone(),
            entry_hash: entry_hash.clone(),
        }),
        TrieNode::Split {
            terminal,
            children,
            len,
            core_hash,
            ..
        } => Arc::new(TrieNode::Split {
            edge_prefix: combined,
            terminal: terminal.clone(),
            children: children.clone(),
            len: *len,
            core_hash: core_hash.clone(),
        }),
    }
}

fn upsert_node(
    node: &Arc<TrieNode>,
    key: &[u8],
    depth: usize,
    value: EntryValue,
) -> (Arc<TrieNode>, bool) {
    let rem = &key[depth..];
    match node.as_ref() {
        TrieNode::Leaf {
            edge_prefix,
            full_key,
            value: old_val,
            entry_hash,
        } => {
            let lcp = common_prefix_len(edge_prefix, rem);
            if lcp == edge_prefix.len() && lcp == rem.len() {
                return (
                    Arc::new(TrieNode::Leaf {
                        edge_prefix: edge_prefix.clone(),
                        full_key: full_key.clone(),
                        value,
                        entry_hash: OnceLock::new(),
                    }),
                    false,
                );
            }
            if lcp == edge_prefix.len() {
                let branch = rem[lcp];
                let new_child = Arc::new(TrieNode::Leaf {
                    edge_prefix: rem[lcp + 1..].to_vec(),
                    full_key: key.to_vec(),
                    value,
                    entry_hash: OnceLock::new(),
                });
                let term = TerminalEntry {
                    full_key: full_key.clone(),
                    value: old_val.clone(),
                    entry_hash: entry_hash.clone(),
                };
                return (
                    Arc::new(TrieNode::Split {
                        edge_prefix: edge_prefix.clone(),
                        terminal: Some(term),
                        children: vec![(branch, new_child)],
                        len: 2,
                        core_hash: OnceLock::new(),
                    }),
                    true,
                );
            }
            if lcp == rem.len() {
                let old_branch = edge_prefix[lcp];
                let old_child = Arc::new(TrieNode::Leaf {
                    edge_prefix: edge_prefix[lcp + 1..].to_vec(),
                    full_key: full_key.clone(),
                    value: old_val.clone(),
                    entry_hash: entry_hash.clone(),
                });
                return (
                    Arc::new(TrieNode::Split {
                        edge_prefix: rem.to_vec(),
                        terminal: Some(TerminalEntry::new(key.to_vec(), value)),
                        children: vec![(old_branch, old_child)],
                        len: 2,
                        core_hash: OnceLock::new(),
                    }),
                    true,
                );
            }
            let old_branch = edge_prefix[lcp];
            let new_branch = rem[lcp];
            let old_child = Arc::new(TrieNode::Leaf {
                edge_prefix: edge_prefix[lcp + 1..].to_vec(),
                full_key: full_key.clone(),
                value: old_val.clone(),
                entry_hash: entry_hash.clone(),
            });
            let new_child = Arc::new(TrieNode::Leaf {
                edge_prefix: rem[lcp + 1..].to_vec(),
                full_key: key.to_vec(),
                value,
                entry_hash: OnceLock::new(),
            });
            let children = if old_branch < new_branch {
                vec![(old_branch, old_child), (new_branch, new_child)]
            } else {
                vec![(new_branch, new_child), (old_branch, old_child)]
            };
            (
                Arc::new(TrieNode::Split {
                    edge_prefix: edge_prefix[..lcp].to_vec(),
                    terminal: None,
                    children,
                    len: 2,
                    core_hash: OnceLock::new(),
                }),
                true,
            )
        }
        TrieNode::Split {
            edge_prefix,
            terminal,
            children,
            len,
            core_hash,
        } => {
            let lcp = common_prefix_len(edge_prefix, rem);
            if lcp < edge_prefix.len() {
                let old_branch = edge_prefix[lcp];
                let shortened_old = Arc::new(TrieNode::Split {
                    edge_prefix: edge_prefix[lcp + 1..].to_vec(),
                    terminal: terminal.clone(),
                    children: children.clone(),
                    len: *len,
                    core_hash: core_hash.clone(),
                });
                if lcp == rem.len() {
                    return (
                        Arc::new(TrieNode::Split {
                            edge_prefix: rem.to_vec(),
                            terminal: Some(TerminalEntry::new(key.to_vec(), value)),
                            children: vec![(old_branch, shortened_old)],
                            len: len + 1,
                            core_hash: OnceLock::new(),
                        }),
                        true,
                    );
                }
                let new_branch = rem[lcp];
                let new_child = Arc::new(TrieNode::Leaf {
                    edge_prefix: rem[lcp + 1..].to_vec(),
                    full_key: key.to_vec(),
                    value,
                    entry_hash: OnceLock::new(),
                });
                let new_children = if old_branch < new_branch {
                    vec![(old_branch, shortened_old), (new_branch, new_child)]
                } else {
                    vec![(new_branch, new_child), (old_branch, shortened_old)]
                };
                return (
                    Arc::new(TrieNode::Split {
                        edge_prefix: edge_prefix[..lcp].to_vec(),
                        terminal: None,
                        children: new_children,
                        len: len + 1,
                        core_hash: OnceLock::new(),
                    }),
                    true,
                );
            }
            if lcp == rem.len() {
                let inserted = terminal.is_none();
                return (
                    Arc::new(TrieNode::Split {
                        edge_prefix: edge_prefix.clone(),
                        terminal: Some(TerminalEntry::new(key.to_vec(), value)),
                        children: children.clone(),
                        len: len + usize::from(inserted),
                        core_hash: OnceLock::new(),
                    }),
                    inserted,
                );
            }
            let branch = rem[lcp];
            let mut next_children = children.clone();
            let inserted = match next_children.binary_search_by_key(&branch, |(b, _)| *b) {
                Ok(idx) => {
                    let (new_child, ins) =
                        upsert_node(&next_children[idx].1, key, depth + lcp + 1, value);
                    next_children[idx].1 = new_child;
                    ins
                }
                Err(idx) => {
                    let new_child = Arc::new(TrieNode::Leaf {
                        edge_prefix: rem[lcp + 1..].to_vec(),
                        full_key: key.to_vec(),
                        value,
                        entry_hash: OnceLock::new(),
                    });
                    next_children.insert(idx, (branch, new_child));
                    true
                }
            };
            (
                Arc::new(TrieNode::Split {
                    edge_prefix: edge_prefix.clone(),
                    terminal: terminal.clone(),
                    children: next_children,
                    len: len + usize::from(inserted),
                    core_hash: OnceLock::new(),
                }),
                inserted,
            )
        }
    }
}

fn remove_node(node: &Arc<TrieNode>, key: &[u8], depth: usize) -> (Option<Arc<TrieNode>>, bool) {
    let rem = &key[depth..];
    match node.as_ref() {
        TrieNode::Leaf { edge_prefix, .. } => {
            if rem == edge_prefix.as_slice() {
                (None, true)
            } else {
                (Some(Arc::clone(node)), false)
            }
        }
        TrieNode::Split {
            edge_prefix,
            terminal,
            children,
            len,
            ..
        } => {
            if !rem.starts_with(edge_prefix) {
                return (Some(Arc::clone(node)), false);
            }
            let lcp = edge_prefix.len();
            if rem.len() == lcp {
                if terminal.is_none() {
                    return (Some(Arc::clone(node)), false);
                }
                if children.len() == 1 {
                    let (b, ref sole) = children[0];
                    return (Some(prepend_prefix(edge_prefix, b, sole)), true);
                }
                return (
                    Some(Arc::new(TrieNode::Split {
                        edge_prefix: edge_prefix.clone(),
                        terminal: None,
                        children: children.clone(),
                        len: len - 1,
                        core_hash: OnceLock::new(),
                    })),
                    true,
                );
            }
            let branch = rem[lcp];
            let Ok(idx) = children.binary_search_by_key(&branch, |(b, _)| *b) else {
                return (Some(Arc::clone(node)), false);
            };
            let (maybe_child, removed) =
                remove_node(&children[idx].1, key, depth + lcp + 1);
            if !removed {
                return (Some(Arc::clone(node)), false);
            }
            let mut next_children = children.clone();
            match maybe_child {
                Some(new_ch) => next_children[idx].1 = new_ch,
                None => {
                    next_children.remove(idx);
                }
            }
            if terminal.is_none() && next_children.len() == 1 {
                let (b, ref sole) = next_children[0];
                return (Some(prepend_prefix(edge_prefix, b, sole)), true);
            }
            if let Some(term) = terminal {
                if next_children.is_empty() {
                    return (
                        Some(Arc::new(TrieNode::Leaf {
                            edge_prefix: edge_prefix.clone(),
                            full_key: term.full_key.clone(),
                            value: term.value.clone(),
                            entry_hash: term.entry_hash.clone(),
                        })),
                        true,
                    );
                }
            }
            (
                Some(Arc::new(TrieNode::Split {
                    edge_prefix: edge_prefix.clone(),
                    terminal: terminal.clone(),
                    children: next_children,
                    len: len - 1,
                    core_hash: OnceLock::new(),
                })),
                true,
            )
        }
    }
}

fn get_node<'a>(mut node: &'a TrieNode, key: &[u8]) -> Option<&'a EntryValue> {
    let mut depth = 0usize;
    loop {
        let rem = &key[depth..];
        match node {
            TrieNode::Leaf {
                edge_prefix, value, ..
            } => {
                return if rem == edge_prefix.as_slice() {
                    Some(value)
                } else {
                    None
                };
            }
            TrieNode::Split {
                edge_prefix,
                terminal,
                children,
                ..
            } => {
                if !rem.starts_with(edge_prefix) {
                    return None;
                }
                let lcp = edge_prefix.len();
                if rem.len() == lcp {
                    return terminal.as_ref().map(|t| &t.value);
                }
                let branch = rem[lcp];
                let idx = children.binary_search_by_key(&branch, |(b, _)| *b).ok()?;
                node = &children[idx].1;
                depth += lcp + 1;
            }
        }
    }
}

/// Lexicographical iterator over an `ArtRoot` snapshot.
pub struct ArtIter<'a> {
    stack: Vec<IterFrame<'a>>,
}

enum IterFrame<'a> {
    Node(&'a TrieNode),
    SplitChildren {
        children: &'a [(u8, Arc<TrieNode>)],
        idx: usize,
    },
}

impl<'a> Iterator for ArtIter<'a> {
    type Item = (&'a [u8], &'a EntryValue);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(frame) = self.stack.pop() {
            match frame {
                IterFrame::Node(TrieNode::Leaf {
                    full_key, value, ..
                }) => {
                    return Some((full_key.as_slice(), value));
                }
                IterFrame::Node(TrieNode::Split {
                    terminal, children, ..
                }) => {
                    if !children.is_empty() {
                        self.stack.push(IterFrame::SplitChildren { children, idx: 0 });
                    }
                    if let Some(term) = terminal {
                        return Some((term.full_key.as_slice(), &term.value));
                    }
                }
                IterFrame::SplitChildren { children, idx } => {
                    if idx + 1 < children.len() {
                        self.stack.push(IterFrame::SplitChildren {
                            children,
                            idx: idx + 1,
                        });
                    }
                    self.stack.push(IterFrame::Node(&children[idx].1));
                }
            }
        }
        None
    }
}

/// Immutable structural snapshot of a `CowArt` trie (O(1) clone via structural sharing).
#[derive(Debug, Clone, Default)]
pub struct ArtRoot {
    pub(crate) root: Option<Arc<TrieNode>>,
    root_hash: OnceLock<[u8; 32]>,
}

impl PartialEq for ArtRoot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
            _ => false,
        }
    }
}

impl Eq for ArtRoot {}

impl ArtRoot {
    pub fn empty() -> Self {
        Self {
            root: None,
            root_hash: OnceLock::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    pub fn len(&self) -> usize {
        self.root.as_ref().map_or(0, |n| n.len())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &EntryValue)> {
        let mut stack = Vec::new();
        if let Some(ref root) = self.root {
            stack.push(IterFrame::Node(root.as_ref()));
        }
        ArtIter { stack }
    }

    pub fn entries_vec(&self) -> Vec<(Vec<u8>, EntryValue)> {
        let mut out = Vec::with_capacity(self.len());
        for (k, v) in self.iter() {
            out.push((k.to_vec(), v.clone()));
        }
        out
    }

    pub(crate) fn compute_root_hash(&self) -> [u8; 32] {
        *self.root_hash.get_or_init(|| match &self.root {
            None => [0u8; 32],
            Some(node) => compute_root_envelope_hash(node.edge_prefix(), &node.core_hash()),
        })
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
        let val = EntryValue {
            tag: ValueTag::Bytes,
            bytes: value.to_vec(),
            subtree: None,
        };
        let next_root = match &root.root {
            None => Arc::new(TrieNode::Leaf {
                edge_prefix: key.to_vec(),
                full_key: key.to_vec(),
                value: val,
                entry_hash: OnceLock::new(),
            }),
            Some(node) => upsert_node(node, key, 0, val).0,
        };
        ArtRoot {
            root: Some(next_root),
            root_hash: OnceLock::new(),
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
        let val = EntryValue {
            tag: ValueTag::Subtree,
            bytes: subtree_digest.to_vec(),
            subtree: Some(subtree_root),
        };
        let next_root = match &root.root {
            None => Arc::new(TrieNode::Leaf {
                edge_prefix: key.to_vec(),
                full_key: key.to_vec(),
                value: val,
                entry_hash: OnceLock::new(),
            }),
            Some(node) => upsert_node(node, key, 0, val).0,
        };
        ArtRoot {
            root: Some(next_root),
            root_hash: OnceLock::new(),
        }
    }

    pub fn get(&self, root: &ArtRoot, key: &[u8]) -> Option<Vec<u8>> {
        self.get_entry(root, key).map(|e| e.bytes.clone())
    }

    pub fn get_entry<'a>(&self, root: &'a ArtRoot, key: &[u8]) -> Option<&'a EntryValue> {
        root.root.as_deref().and_then(|n| get_node(n, key))
    }

    pub fn remove(&self, root: &ArtRoot, key: &[u8]) -> (ArtRoot, bool) {
        let Some(ref node) = root.root else {
            return (root.clone(), false);
        };
        let (next_node, removed) = remove_node(node, key, 0);
        if !removed {
            return (root.clone(), false);
        }
        (
            ArtRoot {
                root: next_node,
                root_hash: OnceLock::new(),
            },
            true,
        )
    }
}
