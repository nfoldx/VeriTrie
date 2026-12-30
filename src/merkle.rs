//! Cryptographic Merkleizer & offline verifier for:
//! - `veritrie.state_proof.v1` (inclusion, non-inclusion, Private-Edge `valueRedacted`)
//! - `veritrie.range_proof.v1` (omission-resistant ordered range completeness + pagination)
//! - `veritrie.diff_proof.v1`  (sparse skeleton state-transition `pre_root -> post_root`)
//!
//! Matches `muabase/tools/verify-merkle-proof.mjs` and C++ `detail/merkle_hash.hpp`
//! bit-for-bit using domain tags `0x01`, `0x02`, and `0x03`.

use crate::cow_art::{
    compute_entry_hash, compute_root_envelope_hash, ArtRoot, EntryValue, TrieNode, ValueTag,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const PROOF_VERSION: &str = "veritrie.state_proof.v1";
pub const RANGE_PROOF_VERSION: &str = "veritrie.range_proof.v1";
pub const DIFF_PROOF_VERSION: &str = "veritrie.diff_proof.v1";

pub const DOMAIN_TAG_ENTRY: u8 = 0x01;
pub const DOMAIN_TAG_SPLIT_CORE: u8 = 0x02;
pub const DOMAIN_TAG_ROOT_ENVELOPE: u8 = 0x03;

pub type Checksum256 = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderAnchor {
    pub block_num: u32,
    pub block_id: String,
    pub producer: String,
    pub state_root: Checksum256,
    pub header_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleSibling {
    pub branch_byte: u8,
    pub is_leaf: bool,
    pub edge_prefix: Vec<u8>,
    pub core_hash: Checksum256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProofStep {
    pub edge_prefix: Vec<u8>,
    pub has_terminal: bool,
    pub terminal_hash: Checksum256,
    pub siblings: Vec<MerkleSibling>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MerkleProof {
    pub is_inclusion: bool,
    pub empty_tree: bool,
    pub single_entry: bool,
    pub target_key: Vec<u8>,
    pub root_prefix: Vec<u8>,
    pub witness_key: Vec<u8>,
    pub witness_core_hash: Checksum256,
    pub steps: Vec<MerkleProofStep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredMerkleProof {
    pub version: String,
    pub anchor: BlockHeaderAnchor,
    pub value_tag: ValueTag,
    pub value: Vec<u8>,
    pub value_redacted: bool,
    pub entry_hash: Checksum256,
    pub proof: MerkleProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeProofEntry {
    pub key: Vec<u8>,
    pub value_tag: ValueTag,
    pub value: Vec<u8>,
    pub value_redacted: bool,
    pub entry_hash: Checksum256,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeProofNode {
    pub edge_prefix: Vec<u8>,
    pub has_pruned_terminal: bool,
    pub pruned_terminal_hash: Checksum256,
    pub pruned_siblings: Vec<MerkleSibling>,
    pub expanded_children: Vec<(u8, RangeProofNode)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeProof {
    pub lower_key: Vec<u8>,
    pub upper_key: Vec<u8>,
    pub limit: usize,
    pub empty_tree: bool,
    pub single_entry: bool,
    pub pruned_root: bool,
    pub has_more: bool,
    pub next_key: Vec<u8>,
    pub next_entry_hash: Checksum256,
    pub root_prefix: Vec<u8>,
    pub root_core_hash: Checksum256,
    pub root_node: Option<RangeProofNode>,
    pub entries: Vec<RangeProofEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredRangeProof {
    pub version: String,
    pub anchor: BlockHeaderAnchor,
    pub proof: RangeProof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffOp {
    Upsert,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffProofNodeKind {
    Empty,
    Leaf,
    Opaque,
    Split,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffProofChild {
    pub branch_byte: u8,
    pub node: Box<DiffProofNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffProofNode {
    pub kind: DiffProofNodeKind,
    pub edge_prefix: Vec<u8>,
    pub core_hash: Checksum256,
    pub has_terminal: bool,
    pub terminal_hash: Checksum256,
    pub children: Vec<DiffProofChild>,
}

impl Default for DiffProofNode {
    fn default() -> Self {
        Self {
            kind: DiffProofNodeKind::Empty,
            edge_prefix: Vec::new(),
            core_hash: [0u8; 32],
            has_terminal: false,
            terminal_hash: [0u8; 32],
            children: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffMutation {
    pub op: DiffOp,
    pub key: Vec<u8>,
    pub value_tag: ValueTag,
    pub value: Vec<u8>,
    pub value_redacted: bool,
    pub entry_hash: Checksum256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffProof {
    pub pre_state_root: Checksum256,
    pub pre_skeleton: DiffProofNode,
    pub mutations: Vec<DiffMutation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredDiffProof {
    pub version: String,
    pub anchor: BlockHeaderAnchor,
    pub proof: DiffProof,
}

fn sha256_finish(h: Sha256) -> Checksum256 {
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

pub fn hash_entry(key: &[u8], tag: ValueTag, value: &[u8]) -> Checksum256 {
    compute_entry_hash(key, tag, value)
}

pub fn hash_split_core(
    has_terminal: bool,
    terminal_hash: &Checksum256,
    children: &[MerkleSibling],
) -> Checksum256 {
    let mut h = Sha256::new();
    h.update([DOMAIN_TAG_SPLIT_CORE]);
    h.update([u8::from(has_terminal)]);
    if has_terminal {
        h.update(terminal_hash);
    }
    h.update((children.len() as u16).to_le_bytes());
    for c in children {
        h.update([u8::from(c.is_leaf), c.branch_byte]);
        h.update((c.edge_prefix.len() as u16).to_le_bytes());
        if !c.edge_prefix.is_empty() {
            h.update(&c.edge_prefix);
        }
        h.update(c.core_hash);
    }
    sha256_finish(h)
}

pub fn hash_root_envelope(root_prefix: &[u8], core_hash: &Checksum256) -> Checksum256 {
    compute_root_envelope_hash(root_prefix, core_hash)
}

fn leaf_outside_range(key: &[u8], lower: &[u8], upper: &[u8]) -> bool {
    if key < lower {
        return true;
    }
    if !upper.is_empty() && key >= upper {
        return true;
    }
    false
}

fn subtree_outside_range(prefix: &[u8], lower: &[u8], upper: &[u8]) -> bool {
    if prefix < lower && !lower.starts_with(prefix) {
        return true;
    }
    if !upper.is_empty() && prefix >= upper {
        return true;
    }
    false
}

fn subtree_fully_inside_range(prefix: &[u8], lower: &[u8], upper: &[u8]) -> bool {
    if prefix < lower {
        return false;
    }
    if !upper.is_empty() && (prefix >= upper || upper.starts_with(prefix)) {
        return false;
    }
    true
}

fn key_successor(k: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(k.len() + 1);
    out.extend_from_slice(k);
    out.push(0x00);
    out
}

fn collect_range_entries<'a>(
    node: &'a TrieNode,
    prefix_before: &[u8],
    lower: &[u8],
    upper: &[u8],
    max_collect: usize,
    out: &mut Vec<(&'a [u8], &'a EntryValue, Checksum256)>,
) {
    if max_collect > 0 && out.len() >= max_collect {
        return;
    }
    match node {
        TrieNode::Leaf {
            full_key, value, ..
        } => {
            if !leaf_outside_range(full_key, lower, upper) {
                out.push((full_key.as_slice(), value, node.core_hash()));
            }
        }
        TrieNode::Split {
            edge_prefix,
            terminal,
            children,
            ..
        } => {
            let mut full_prefix = Vec::with_capacity(prefix_before.len() + edge_prefix.len());
            full_prefix.extend_from_slice(prefix_before);
            full_prefix.extend_from_slice(edge_prefix);
            if subtree_outside_range(&full_prefix, lower, upper) {
                return;
            }
            if let Some(term) = terminal {
                if !leaf_outside_range(&term.full_key, lower, upper) {
                    out.push((term.full_key.as_slice(), &term.value, term.hash()));
                    if max_collect > 0 && out.len() >= max_collect {
                        return;
                    }
                }
            }
            for (b, ch) in children {
                let mut next_before = Vec::with_capacity(full_prefix.len() + 1);
                next_before.extend_from_slice(&full_prefix);
                next_before.push(*b);
                collect_range_entries(ch, &next_before, lower, upper, max_collect, out);
                if max_collect > 0 && out.len() >= max_collect {
                    return;
                }
            }
        }
    }
}

fn collect_all_entries_as_mutations(node: &TrieNode, op: DiffOp, out: &mut Vec<DiffMutation>) {
    match node {
        TrieNode::Leaf {
            full_key, value, ..
        } => {
            let (val, eh) = match op {
                DiffOp::Upsert => (value.bytes.clone(), node.core_hash()),
                DiffOp::Remove => (Vec::new(), [0u8; 32]),
            };
            out.push(DiffMutation {
                op,
                key: full_key.clone(),
                value_tag: value.tag,
                value: val,
                value_redacted: false,
                entry_hash: eh,
            });
        }
        TrieNode::Split {
            terminal, children, ..
        } => {
            if let Some(term) = terminal {
                let (val, eh) = match op {
                    DiffOp::Upsert => (term.value.bytes.clone(), term.hash()),
                    DiffOp::Remove => (Vec::new(), [0u8; 32]),
                };
                out.push(DiffMutation {
                    op,
                    key: term.full_key.clone(),
                    value_tag: term.value.tag,
                    value: val,
                    value_redacted: false,
                    entry_hash: eh,
                });
            }
            for (_, ch) in children {
                collect_all_entries_as_mutations(ch, op, out);
            }
        }
    }
}

fn collect_subtree_entries<'a>(
    node: &'a TrieNode,
    out: &mut Vec<(&'a [u8], &'a EntryValue, Checksum256)>,
) {
    match node {
        TrieNode::Leaf {
            full_key, value, ..
        } => {
            out.push((full_key.as_slice(), value, node.core_hash()));
        }
        TrieNode::Split {
            terminal, children, ..
        } => {
            if let Some(term) = terminal {
                out.push((term.full_key.as_slice(), &term.value, term.hash()));
            }
            for (_, ch) in children {
                collect_subtree_entries(ch, out);
            }
        }
    }
}

fn diff_nodes(pre: &Arc<TrieNode>, post: &Arc<TrieNode>, out: &mut Vec<DiffMutation>) {
    if Arc::ptr_eq(pre, post) {
        return;
    }
    match (pre.as_ref(), post.as_ref()) {
        (
            TrieNode::Split {
                edge_prefix: ep1,
                terminal: t1,
                children: c1,
                ..
            },
            TrieNode::Split {
                edge_prefix: ep2,
                terminal: t2,
                children: c2,
                ..
            },
        ) if ep1 == ep2 => {
            match (t1, t2) {
                (None, None) => {}
                (Some(a), None) => out.push(DiffMutation {
                    op: DiffOp::Remove,
                    key: a.full_key.clone(),
                    value_tag: a.value.tag,
                    value: Vec::new(),
                    value_redacted: false,
                    entry_hash: [0u8; 32],
                }),
                (None, Some(b)) => out.push(DiffMutation {
                    op: DiffOp::Upsert,
                    key: b.full_key.clone(),
                    value_tag: b.value.tag,
                    value: b.value.bytes.clone(),
                    value_redacted: false,
                    entry_hash: b.hash(),
                }),
                (Some(a), Some(b)) => {
                    if a.value.tag != b.value.tag || a.value.bytes != b.value.bytes {
                        out.push(DiffMutation {
                            op: DiffOp::Upsert,
                            key: b.full_key.clone(),
                            value_tag: b.value.tag,
                            value: b.value.bytes.clone(),
                            value_redacted: false,
                            entry_hash: b.hash(),
                        });
                    }
                }
            }
            let (mut i, mut j) = (0usize, 0usize);
            while i < c1.len() || j < c2.len() {
                if j == c2.len() || (i < c1.len() && c1[i].0 < c2[j].0) {
                    collect_all_entries_as_mutations(&c1[i].1, DiffOp::Remove, out);
                    i += 1;
                } else if i == c1.len() || c2[j].0 < c1[i].0 {
                    collect_all_entries_as_mutations(&c2[j].1, DiffOp::Upsert, out);
                    j += 1;
                } else {
                    diff_nodes(&c1[i].1, &c2[j].1, out);
                    i += 1;
                    j += 1;
                }
            }
        }
        (
            TrieNode::Leaf {
                full_key: k1,
                value: v1,
                ..
            },
            TrieNode::Leaf {
                full_key: k2,
                value: v2,
                ..
            },
        ) if k1 == k2 => {
            if v1.tag != v2.tag || v1.bytes != v2.bytes {
                out.push(DiffMutation {
                    op: DiffOp::Upsert,
                    key: k2.clone(),
                    value_tag: v2.tag,
                    value: v2.bytes.clone(),
                    value_redacted: false,
                    entry_hash: post.core_hash(),
                });
            }
        }
        // Prefix-split fast path: `post` split `pre`'s edge_prefix (`ep2` is a strict prefix of `ep1`).
        (
            pre_node,
            TrieNode::Split {
                edge_prefix: ep2,
                terminal: t2,
                children: c2,
                ..
            },
        ) if pre_node.edge_prefix().len() > ep2.len()
            && pre_node.edge_prefix().starts_with(ep2.as_slice()) =>
        {
            let ep1 = pre_node.edge_prefix();
            let branch = ep1[ep2.len()];
            let suffix = &ep1[ep2.len() + 1..];
            if let Some(b) = t2 {
                out.push(DiffMutation {
                    op: DiffOp::Upsert,
                    key: b.full_key.clone(),
                    value_tag: b.value.tag,
                    value: b.value.bytes.clone(),
                    value_redacted: false,
                    entry_hash: b.hash(),
                });
            }
            let mut emitted_branch = false;
            for (b, ch2) in c2 {
                if !emitted_branch && *b > branch {
                    collect_all_entries_as_mutations(pre_node, DiffOp::Remove, out);
                    emitted_branch = true;
                }
                if *b == branch {
                    emitted_branch = true;
                    // O(1) skip when the hoisted child is bit-identical to pre_node's core
                    if !(pre_node.is_leaf() == ch2.is_leaf()
                        && ch2.edge_prefix() == suffix
                        && pre_node.core_hash() == ch2.core_hash())
                    {
                        diff_nodes_shifted_pre(pre_node, suffix, ch2, out);
                    }
                } else {
                    collect_all_entries_as_mutations(ch2, DiffOp::Upsert, out);
                }
            }
            if !emitted_branch {
                collect_all_entries_as_mutations(pre_node, DiffOp::Remove, out);
            }
        }
        // Prefix-collapse fast path: `pre` collapsed into `post` (`ep1` is a strict prefix of `ep2`).
        (
            TrieNode::Split {
                edge_prefix: ep1,
                terminal: t1,
                children: c1,
                ..
            },
            post_node,
        ) if post_node.edge_prefix().len() > ep1.len()
            && post_node.edge_prefix().starts_with(ep1.as_slice()) =>
        {
            let ep2 = post_node.edge_prefix();
            let branch = ep2[ep1.len()];
            let suffix = &ep2[ep1.len() + 1..];
            if let Some(a) = t1 {
                out.push(DiffMutation {
                    op: DiffOp::Remove,
                    key: a.full_key.clone(),
                    value_tag: a.value.tag,
                    value: Vec::new(),
                    value_redacted: false,
                    entry_hash: [0u8; 32],
                });
            }
            let mut emitted_branch = false;
            for (b, ch1) in c1 {
                if !emitted_branch && *b > branch {
                    collect_all_entries_as_mutations(post_node, DiffOp::Upsert, out);
                    emitted_branch = true;
                }
                if *b == branch {
                    emitted_branch = true;
                    if !(ch1.is_leaf() == post_node.is_leaf()
                        && ch1.edge_prefix() == suffix
                        && ch1.core_hash() == post_node.core_hash())
                    {
                        diff_nodes_shifted_post(ch1, post_node, suffix, out);
                    }
                } else {
                    collect_all_entries_as_mutations(ch1, DiffOp::Remove, out);
                }
            }
            if !emitted_branch {
                collect_all_entries_as_mutations(post_node, DiffOp::Upsert, out);
            }
        }
        _ => {
            diff_subtrees_flat(pre, post, out);
        }
    }
}

fn diff_nodes_shifted_pre(
    pre: &TrieNode,
    pre_suffix: &[u8],
    post: &Arc<TrieNode>,
    out: &mut Vec<DiffMutation>,
) {
    if let (
        TrieNode::Split {
            terminal: t1,
            children: c1,
            ..
        },
        TrieNode::Split {
            edge_prefix: ep2,
            terminal: t2,
            children: c2,
            ..
        },
    ) = (pre, post.as_ref())
    {
        if ep2.as_slice() == pre_suffix {
            diff_split_bodies(t1, c1, t2, c2, out);
            return;
        }
    }
    diff_subtrees_flat(pre, post, out);
}

fn diff_nodes_shifted_post(
    pre: &Arc<TrieNode>,
    post: &TrieNode,
    post_suffix: &[u8],
    out: &mut Vec<DiffMutation>,
) {
    if let (
        TrieNode::Split {
            edge_prefix: ep1,
            terminal: t1,
            children: c1,
            ..
        },
        TrieNode::Split {
            terminal: t2,
            children: c2,
            ..
        },
    ) = (pre.as_ref(), post)
    {
        if ep1.as_slice() == post_suffix {
            diff_split_bodies(t1, c1, t2, c2, out);
            return;
        }
    }
    diff_subtrees_flat(pre, post, out);
}

fn diff_split_bodies(
    t1: &Option<crate::cow_art::TerminalEntry>,
    c1: &[(u8, Arc<TrieNode>)],
    t2: &Option<crate::cow_art::TerminalEntry>,
    c2: &[(u8, Arc<TrieNode>)],
    out: &mut Vec<DiffMutation>,
) {
    match (t1, t2) {
        (None, None) => {}
        (Some(a), None) => out.push(DiffMutation {
            op: DiffOp::Remove,
            key: a.full_key.clone(),
            value_tag: a.value.tag,
            value: Vec::new(),
            value_redacted: false,
            entry_hash: [0u8; 32],
        }),
        (None, Some(b)) => out.push(DiffMutation {
            op: DiffOp::Upsert,
            key: b.full_key.clone(),
            value_tag: b.value.tag,
            value: b.value.bytes.clone(),
            value_redacted: false,
            entry_hash: b.hash(),
        }),
        (Some(a), Some(b)) => {
            if a.value.tag != b.value.tag || a.value.bytes != b.value.bytes {
                out.push(DiffMutation {
                    op: DiffOp::Upsert,
                    key: b.full_key.clone(),
                    value_tag: b.value.tag,
                    value: b.value.bytes.clone(),
                    value_redacted: false,
                    entry_hash: b.hash(),
                });
            }
        }
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < c1.len() || j < c2.len() {
        if j == c2.len() || (i < c1.len() && c1[i].0 < c2[j].0) {
            collect_all_entries_as_mutations(&c1[i].1, DiffOp::Remove, out);
            i += 1;
        } else if i == c1.len() || c2[j].0 < c1[i].0 {
            collect_all_entries_as_mutations(&c2[j].1, DiffOp::Upsert, out);
            j += 1;
        } else {
            diff_nodes(&c1[i].1, &c2[j].1, out);
            i += 1;
            j += 1;
        }
    }
}

fn diff_subtrees_flat(pre: &TrieNode, post: &TrieNode, out: &mut Vec<DiffMutation>) {
    let mut pre_entries = Vec::new();
    let mut post_entries = Vec::new();
    collect_subtree_entries(pre, &mut pre_entries);
    collect_subtree_entries(post, &mut post_entries);
    let (mut i, mut j) = (0usize, 0usize);
    while i < pre_entries.len() || j < post_entries.len() {
        if j == post_entries.len()
            || (i < pre_entries.len() && pre_entries[i].0 < post_entries[j].0)
        {
            let (k, v, _) = pre_entries[i];
            out.push(DiffMutation {
                op: DiffOp::Remove,
                key: k.to_vec(),
                value_tag: v.tag,
                value: Vec::new(),
                value_redacted: false,
                entry_hash: [0u8; 32],
            });
            i += 1;
        } else if i == pre_entries.len() || post_entries[j].0 < pre_entries[i].0 {
            let (k, v, eh) = post_entries[j];
            out.push(DiffMutation {
                op: DiffOp::Upsert,
                key: k.to_vec(),
                value_tag: v.tag,
                value: v.bytes.clone(),
                value_redacted: false,
                entry_hash: eh,
            });
            j += 1;
        } else {
            let (k, pv, _) = pre_entries[i];
            let (_, qv, qh) = post_entries[j];
            if pv.tag != qv.tag || pv.bytes != qv.bytes {
                out.push(DiffMutation {
                    op: DiffOp::Upsert,
                    key: k.to_vec(),
                    value_tag: qv.tag,
                    value: qv.bytes.clone(),
                    value_redacted: false,
                    entry_hash: qh,
                });
            }
            i += 1;
            j += 1;
        }
    }
}

pub struct Merkleizer;

impl Merkleizer {
    pub fn hash_entry(key: &[u8], tag: ValueTag, value: &[u8]) -> Checksum256 {
        hash_entry(key, tag, value)
    }

    pub fn compute_root(root: &ArtRoot) -> Checksum256 {
        root.compute_root_hash()
    }

    /// Offline cryptographic verifier for `veritrie.state_proof.v1` covering
    /// inclusion, non-inclusion, empty-tree, single-entry, and Private-Edge
    /// `value_redacted` proofs.
    pub fn verify_state_proof(anchored: &AnchoredMerkleProof) -> bool {
        if anchored.version != PROOF_VERSION {
            return false;
        }
        let p = &anchored.proof;

        if p.empty_tree {
            return !p.is_inclusion
                && !p.single_entry
                && p.steps.is_empty()
                && anchored.anchor.state_root == [0u8; 32];
        }

        let entry_hash = if p.is_inclusion {
            if anchored.value_redacted {
                if anchored.entry_hash == [0u8; 32] {
                    return false;
                }
                anchored.entry_hash
            } else {
                let computed = hash_entry(&p.target_key, anchored.value_tag, &anchored.value);
                if anchored.entry_hash != [0u8; 32] && anchored.entry_hash != computed {
                    return false;
                }
                computed
            }
        } else {
            [0u8; 32]
        };

        if p.single_entry {
            if !p.steps.is_empty() {
                return false;
            }
            return if p.is_inclusion {
                p.root_prefix == p.target_key
                    && hash_root_envelope(&p.root_prefix, &entry_hash) == anchored.anchor.state_root
            } else {
                p.witness_key != p.target_key
                    && p.root_prefix == p.witness_key
                    && hash_root_envelope(&p.root_prefix, &p.witness_core_hash)
                        == anchored.anchor.state_root
            };
        }

        if p.steps.is_empty() || p.root_prefix != p.steps[0].edge_prefix {
            return false;
        }

        // Precompute split_pos for each step walking top-down
        let mut split_positions = Vec::with_capacity(p.steps.len());
        let mut depth = 0usize;
        for (i, step) in p.steps.iter().enumerate() {
            let split_pos = depth + step.edge_prefix.len();
            split_positions.push(split_pos);
            if i + 1 < p.steps.len() {
                if p.target_key.len() <= split_pos
                    || &p.target_key[depth..split_pos] != step.edge_prefix.as_slice()
                {
                    return false;
                }
                depth = split_pos + 1;
            }
        }

        let last_idx = p.steps.len() - 1;
        let last = &p.steps[last_idx];
        let last_split = split_positions[last_idx];
        let last_depth = last_split - last.edge_prefix.len();

        let check_sorted_unique = |sibs: &[MerkleSibling]| -> bool {
            sibs.windows(2).all(|w| w[0].branch_byte < w[1].branch_byte)
        };

        let insert_child = |sibs: &[MerkleSibling], child: MerkleSibling| -> Option<Vec<MerkleSibling>> {
            if sibs.iter().any(|s| s.branch_byte == child.branch_byte) {
                return None;
            }
            let mut merged = Vec::with_capacity(sibs.len() + 1);
            merged.extend_from_slice(sibs);
            merged.push(child);
            merged.sort_by_key(|s| s.branch_byte);
            if !check_sorted_unique(&merged) {
                return None;
            }
            Some(merged)
        };

        let mut current_core = if p.is_inclusion {
            if p.target_key.len() < last_split
                || &p.target_key[last_depth..last_split] != last.edge_prefix.as_slice()
            {
                return false;
            }
            if p.target_key.len() == last_split {
                if !last.has_terminal
                    || last.terminal_hash != entry_hash
                    || !check_sorted_unique(&last.siblings)
                {
                    return false;
                }
                hash_split_core(true, &entry_hash, &last.siblings)
            } else {
                let branch = p.target_key[last_split];
                let leaf_edge = p.target_key[last_split + 1..].to_vec();
                let Some(merged) = insert_child(
                    &last.siblings,
                    MerkleSibling {
                        branch_byte: branch,
                        is_leaf: true,
                        edge_prefix: leaf_edge,
                        core_hash: entry_hash,
                    },
                ) else {
                    return false;
                };
                hash_split_core(last.has_terminal, &last.terminal_hash, &merged)
            }
        } else {
            let prefix_matches = p.target_key.len() >= last_split
                && &p.target_key[last_depth..last_split] == last.edge_prefix.as_slice();
            if !prefix_matches {
                if !check_sorted_unique(&last.siblings) {
                    return false;
                }
                hash_split_core(last.has_terminal, &last.terminal_hash, &last.siblings)
            } else if p.target_key.len() == last_split {
                if last.has_terminal || !check_sorted_unique(&last.siblings) {
                    return false;
                }
                hash_split_core(false, &[0u8; 32], &last.siblings)
            } else {
                let branch = p.target_key[last_split];
                if !p.witness_key.is_empty() {
                    if p.witness_key == p.target_key
                        || p.witness_key.len() <= last_split
                        || p.witness_key[..last_split] != p.target_key[..last_split]
                        || p.witness_key[last_split] != branch
                    {
                        return false;
                    }
                    let witness_edge = p.witness_key[last_split + 1..].to_vec();
                    let Some(merged) = insert_child(
                        &last.siblings,
                        MerkleSibling {
                            branch_byte: branch,
                            is_leaf: true,
                            edge_prefix: witness_edge,
                            core_hash: p.witness_core_hash,
                        },
                    ) else {
                        return false;
                    };
                    hash_split_core(last.has_terminal, &last.terminal_hash, &merged)
                } else {
                    if last.siblings.iter().any(|s| s.branch_byte == branch)
                        || !check_sorted_unique(&last.siblings)
                    {
                        return false;
                    }
                    hash_split_core(last.has_terminal, &last.terminal_hash, &last.siblings)
                }
            }
        };

        for i in (0..last_idx).rev() {
            let step = &p.steps[i];
            let branch = p.target_key[split_positions[i]];
            let child_edge = p.steps[i + 1].edge_prefix.clone();
            let Some(merged) = insert_child(
                &step.siblings,
                MerkleSibling {
                    branch_byte: branch,
                    is_leaf: false,
                    edge_prefix: child_edge,
                    core_hash: current_core,
                },
            ) else {
                return false;
            };
            current_core = hash_split_core(step.has_terminal, &step.terminal_hash, &merged);
        }

        hash_root_envelope(&p.root_prefix, &current_core) == anchored.anchor.state_root
    }

    pub fn prove_inclusion(root: &ArtRoot, target_key: &[u8]) -> MerkleProof {
        let Some(ref tree) = root.root else {
            panic!("cannot prove inclusion in empty tree");
        };
        if let TrieNode::Leaf {
            full_key,
            edge_prefix,
            ..
        } = tree.as_ref()
        {
            assert_eq!(full_key.as_slice(), target_key, "key not present");
            return MerkleProof {
                is_inclusion: true,
                empty_tree: false,
                single_entry: true,
                target_key: target_key.to_vec(),
                root_prefix: edge_prefix.clone(),
                witness_key: Vec::new(),
                witness_core_hash: [0u8; 32],
                steps: Vec::new(),
            };
        }

        let mut steps = Vec::new();
        Self::collect_inclusion_steps(tree, target_key, 0, &mut steps);
        MerkleProof {
            is_inclusion: true,
            empty_tree: false,
            single_entry: false,
            target_key: target_key.to_vec(),
            root_prefix: tree.edge_prefix().to_vec(),
            witness_key: Vec::new(),
            witness_core_hash: [0u8; 32],
            steps,
        }
    }

    fn collect_inclusion_steps(
        node: &TrieNode,
        target: &[u8],
        depth: usize,
        steps: &mut Vec<MerkleProofStep>,
    ) {
        match node {
            TrieNode::Leaf { .. } => panic!("expected split node along inclusion path"),
            TrieNode::Split {
                edge_prefix,
                terminal,
                children,
                ..
            } => {
                let split_pos = depth + edge_prefix.len();
                assert_eq!(&target[depth..split_pos], edge_prefix.as_slice());
                let (has_terminal, terminal_hash) = match terminal {
                    Some(t) => (true, t.hash()),
                    None => (false, [0u8; 32]),
                };
                if target.len() == split_pos {
                    assert!(has_terminal, "target key not terminal at split");
                    let siblings = children
                        .iter()
                        .map(|(b, ch)| MerkleSibling {
                            branch_byte: *b,
                            is_leaf: ch.is_leaf(),
                            edge_prefix: ch.edge_prefix().to_vec(),
                            core_hash: ch.core_hash(),
                        })
                        .collect();
                    steps.push(MerkleProofStep {
                        edge_prefix: edge_prefix.clone(),
                        has_terminal: true,
                        terminal_hash,
                        siblings,
                    });
                    return;
                }
                let branch = target[split_pos];
                let mut siblings = Vec::with_capacity(children.len().saturating_sub(1));
                let mut next_child: Option<&TrieNode> = None;
                for (b, ch) in children {
                    if *b == branch {
                        next_child = Some(ch.as_ref());
                    } else {
                        siblings.push(MerkleSibling {
                            branch_byte: *b,
                            is_leaf: ch.is_leaf(),
                            edge_prefix: ch.edge_prefix().to_vec(),
                            core_hash: ch.core_hash(),
                        });
                    }
                }
                steps.push(MerkleProofStep {
                    edge_prefix: edge_prefix.clone(),
                    has_terminal,
                    terminal_hash,
                    siblings,
                });
                let child = next_child.expect("target branch missing");
                if !child.is_leaf() {
                    Self::collect_inclusion_steps(child, target, split_pos + 1, steps);
                }
            }
        }
    }

    pub fn prove_non_inclusion(root: &ArtRoot, target_key: &[u8]) -> MerkleProof {
        let Some(ref tree) = root.root else {
            return MerkleProof {
                is_inclusion: false,
                empty_tree: true,
                single_entry: false,
                target_key: target_key.to_vec(),
                ..Default::default()
            };
        };
        if let TrieNode::Leaf {
            full_key,
            edge_prefix,
            ..
        } = tree.as_ref()
        {
            assert_ne!(full_key.as_slice(), target_key, "key exists");
            return MerkleProof {
                is_inclusion: false,
                empty_tree: false,
                single_entry: true,
                target_key: target_key.to_vec(),
                root_prefix: edge_prefix.clone(),
                witness_key: full_key.clone(),
                witness_core_hash: tree.core_hash(),
                steps: Vec::new(),
            };
        }

        let mut steps = Vec::new();
        let mut witness_key = Vec::new();
        let mut witness_core_hash = [0u8; 32];
        Self::collect_non_inclusion(
            tree,
            target_key,
            0,
            &mut steps,
            &mut witness_key,
            &mut witness_core_hash,
        );
        MerkleProof {
            is_inclusion: false,
            empty_tree: false,
            single_entry: false,
            target_key: target_key.to_vec(),
            root_prefix: tree.edge_prefix().to_vec(),
            witness_key,
            witness_core_hash,
            steps,
        }
    }

    fn collect_non_inclusion(
        node: &TrieNode,
        target: &[u8],
        depth: usize,
        steps: &mut Vec<MerkleProofStep>,
        witness_key: &mut Vec<u8>,
        witness_core_hash: &mut Checksum256,
    ) {
        match node {
            TrieNode::Leaf { full_key, .. } => {
                assert_ne!(full_key.as_slice(), target);
                *witness_key = full_key.clone();
                *witness_core_hash = node.core_hash();
            }
            TrieNode::Split {
                edge_prefix,
                terminal,
                children,
                ..
            } => {
                let split_pos = depth + edge_prefix.len();
                let (has_terminal, terminal_hash) = match terminal {
                    Some(t) => (true, t.hash()),
                    None => (false, [0u8; 32]),
                };
                let all_siblings: Vec<MerkleSibling> = children
                    .iter()
                    .map(|(b, ch)| MerkleSibling {
                        branch_byte: *b,
                        is_leaf: ch.is_leaf(),
                        edge_prefix: ch.edge_prefix().to_vec(),
                        core_hash: ch.core_hash(),
                    })
                    .collect();

                if target.len() < split_pos || &target[depth..split_pos] != edge_prefix.as_slice() {
                    steps.push(MerkleProofStep {
                        edge_prefix: edge_prefix.clone(),
                        has_terminal,
                        terminal_hash,
                        siblings: all_siblings,
                    });
                    return;
                }
                if target.len() == split_pos {
                    assert!(!has_terminal, "target key exists as terminal");
                    steps.push(MerkleProofStep {
                        edge_prefix: edge_prefix.clone(),
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        siblings: all_siblings,
                    });
                    return;
                }
                let branch = target[split_pos];
                let mut found: Option<&TrieNode> = None;
                let mut rest = Vec::with_capacity(children.len());
                for (b, ch) in children {
                    if *b == branch {
                        found = Some(ch.as_ref());
                    } else {
                        rest.push(MerkleSibling {
                            branch_byte: *b,
                            is_leaf: ch.is_leaf(),
                            edge_prefix: ch.edge_prefix().to_vec(),
                            core_hash: ch.core_hash(),
                        });
                    }
                }
                match found {
                    None => {
                        steps.push(MerkleProofStep {
                            edge_prefix: edge_prefix.clone(),
                            has_terminal,
                            terminal_hash,
                            siblings: all_siblings,
                        });
                    }
                    Some(child) => {
                        steps.push(MerkleProofStep {
                            edge_prefix: edge_prefix.clone(),
                            has_terminal,
                            terminal_hash,
                            siblings: rest,
                        });
                        Self::collect_non_inclusion(
                            child,
                            target,
                            split_pos + 1,
                            steps,
                            witness_key,
                            witness_core_hash,
                        );
                    }
                }
            }
        }
    }

    pub fn prove_range(
        root: &ArtRoot,
        lower_key: &[u8],
        upper_key: &[u8],
        limit: usize,
    ) -> RangeProof {
        let Some(ref tree) = root.root else {
            return RangeProof {
                lower_key: lower_key.to_vec(),
                upper_key: upper_key.to_vec(),
                limit,
                empty_tree: true,
                ..Default::default()
            };
        };

        let max_collect = if limit > 0 { limit + 1 } else { 0 };
        let mut in_range = Vec::new();
        collect_range_entries(tree, &[], lower_key, upper_key, max_collect, &mut in_range);

        let (selected, has_more, next_entry) = if limit > 0 && in_range.len() > limit {
            (&in_range[..limit], true, Some(in_range[limit]))
        } else {
            (&in_range[..], false, None)
        };

        let entries: Vec<RangeProofEntry> = selected
            .iter()
            .map(|(k, v, eh)| RangeProofEntry {
                key: k.to_vec(),
                value_tag: v.tag,
                value: v.bytes.clone(),
                value_redacted: false,
                entry_hash: *eh,
            })
            .collect();

        let (eff_upper, next_key, next_entry_hash) = if let Some((nk, _, neh)) = next_entry {
            (key_successor(nk), nk.to_vec(), neh)
        } else {
            (upper_key.to_vec(), Vec::new(), [0u8; 32])
        };

        if let TrieNode::Leaf { full_key, .. } = tree.as_ref() {
            let root_core = tree.core_hash();
            let outside = leaf_outside_range(full_key, lower_key, &eff_upper);
            return RangeProof {
                lower_key: lower_key.to_vec(),
                upper_key: upper_key.to_vec(),
                limit,
                empty_tree: false,
                single_entry: true,
                pruned_root: outside,
                has_more,
                next_key,
                next_entry_hash,
                root_prefix: tree.edge_prefix().to_vec(),
                root_core_hash: if outside { root_core } else { [0u8; 32] },
                root_node: None,
                entries,
            };
        }

        if subtree_outside_range(tree.edge_prefix(), lower_key, &eff_upper) {
            return RangeProof {
                lower_key: lower_key.to_vec(),
                upper_key: upper_key.to_vec(),
                limit,
                empty_tree: false,
                single_entry: false,
                pruned_root: true,
                has_more,
                next_key,
                next_entry_hash,
                root_prefix: tree.edge_prefix().to_vec(),
                root_core_hash: tree.core_hash(),
                root_node: None,
                entries,
            };
        }

        let root_node = Self::build_range_node(tree, &[], lower_key, &eff_upper);
        RangeProof {
            lower_key: lower_key.to_vec(),
            upper_key: upper_key.to_vec(),
            limit,
            empty_tree: false,
            single_entry: false,
            pruned_root: false,
            has_more,
            next_key,
            next_entry_hash,
            root_prefix: tree.edge_prefix().to_vec(),
            root_core_hash: [0u8; 32],
            root_node,
            entries,
        }
    }

    fn build_range_node(
        node: &TrieNode,
        prefix_before: &[u8],
        lower: &[u8],
        upper: &[u8],
    ) -> Option<RangeProofNode> {
        let mut full_prefix = Vec::with_capacity(prefix_before.len() + node.edge_prefix().len());
        full_prefix.extend_from_slice(prefix_before);
        full_prefix.extend_from_slice(node.edge_prefix());

        if subtree_fully_inside_range(&full_prefix, lower, upper) {
            return None;
        }

        match node {
            TrieNode::Leaf { .. } => None,
            TrieNode::Split {
                edge_prefix,
                terminal,
                children,
                ..
            } => {
                let mut rnode = RangeProofNode {
                    edge_prefix: edge_prefix.clone(),
                    has_pruned_terminal: false,
                    pruned_terminal_hash: [0u8; 32],
                    pruned_siblings: Vec::new(),
                    expanded_children: Vec::new(),
                };
                if let Some(term) = terminal {
                    if leaf_outside_range(&term.full_key, lower, upper) {
                        rnode.has_pruned_terminal = true;
                        rnode.pruned_terminal_hash = term.hash();
                    }
                }
                for (b, ch) in children {
                    let mut child_prefix = full_prefix.clone();
                    child_prefix.push(*b);
                    child_prefix.extend_from_slice(ch.edge_prefix());
                    let outside = match ch.as_ref() {
                        TrieNode::Leaf { full_key, .. } => {
                            leaf_outside_range(full_key, lower, upper)
                        }
                        TrieNode::Split { .. } => subtree_outside_range(&child_prefix, lower, upper),
                    };
                    if outside {
                        rnode.pruned_siblings.push(MerkleSibling {
                            branch_byte: *b,
                            is_leaf: ch.is_leaf(),
                            edge_prefix: ch.edge_prefix().to_vec(),
                            core_hash: ch.core_hash(),
                        });
                    } else if !subtree_fully_inside_range(&child_prefix, lower, upper) {
                        if let TrieNode::Split { .. } = ch.as_ref() {
                            let mut next_before = full_prefix.clone();
                            next_before.push(*b);
                            if let Some(sub) =
                                Self::build_range_node(ch, &next_before, lower, upper)
                            {
                                rnode.expanded_children.push((*b, sub));
                            }
                        }
                    }
                }
                Some(rnode)
            }
        }
    }

    pub fn prove_diff_roots(
        pre_root: &ArtRoot,
        post_root: &ArtRoot,
        anchor: BlockHeaderAnchor,
    ) -> AnchoredDiffProof {
        let pre_state_root = Self::compute_root(pre_root);
        let mut mutations = Vec::new();
        match (&pre_root.root, &post_root.root) {
            (None, None) => {}
            (None, Some(post_node)) => {
                collect_all_entries_as_mutations(post_node, DiffOp::Upsert, &mut mutations);
            }
            (Some(pre_node), None) => {
                collect_all_entries_as_mutations(pre_node, DiffOp::Remove, &mut mutations);
            }
            (Some(pre_node), Some(post_node)) => {
                diff_nodes(pre_node, post_node, &mut mutations);
            }
        }

        let mut_keys: Vec<&[u8]> = mutations.iter().map(|m| m.key.as_slice()).collect();
        let pre_skeleton = match &pre_root.root {
            None => DiffProofNode::default(),
            Some(pre_tree) => Self::build_diff_skeleton(pre_tree, &[], &mut_keys),
        };

        AnchoredDiffProof {
            version: DIFF_PROOF_VERSION.to_string(),
            anchor,
            proof: DiffProof {
                pre_state_root,
                pre_skeleton,
                mutations,
            },
        }
    }

    fn build_diff_skeleton(
        node: &TrieNode,
        prefix_before: &[u8],
        mut_keys: &[&[u8]],
    ) -> DiffProofNode {
        let mut full_prefix = Vec::with_capacity(prefix_before.len() + node.edge_prefix().len());
        full_prefix.extend_from_slice(prefix_before);
        full_prefix.extend_from_slice(node.edge_prefix());

        let idx = mut_keys.partition_point(|k| *k < full_prefix.as_slice());
        let touches = idx < mut_keys.len() && mut_keys[idx].starts_with(&full_prefix);
        match node {
            TrieNode::Leaf { edge_prefix, .. } => DiffProofNode {
                kind: DiffProofNodeKind::Leaf,
                edge_prefix: edge_prefix.clone(),
                core_hash: node.core_hash(),
                has_terminal: false,
                terminal_hash: [0u8; 32],
                children: Vec::new(),
            },
            TrieNode::Split {
                edge_prefix,
                terminal,
                children,
                ..
            } => {
                if !touches {
                    return DiffProofNode {
                        kind: DiffProofNodeKind::Opaque,
                        edge_prefix: edge_prefix.clone(),
                        core_hash: node.core_hash(),
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        children: Vec::new(),
                    };
                }
                let (has_terminal, terminal_hash) = match terminal {
                    Some(t) => (true, t.hash()),
                    None => (false, [0u8; 32]),
                };
                let mut diff_children = Vec::with_capacity(children.len());
                for (b, ch) in children {
                    let mut next_before = full_prefix.clone();
                    next_before.push(*b);
                    let child_node = Self::build_diff_skeleton(ch, &next_before, mut_keys);
                    diff_children.push(DiffProofChild {
                        branch_byte: *b,
                        node: Box::new(child_node),
                    });
                }
                DiffProofNode {
                    kind: DiffProofNodeKind::Split,
                    edge_prefix: edge_prefix.clone(),
                    core_hash: [0u8; 32],
                    has_terminal,
                    terminal_hash,
                    children: diff_children,
                }
            }
        }
    }

    /// Offline cryptographic verifier for `veritrie.diff_proof.v1`.
    ///
    /// Verifies that `pre_skeleton` hashes to `pre_state_root`, applies all
    /// `mutations` strictly in ascending key order without descending into any
    /// `Opaque` subtree, and verifies that the resulting tree hashes to
    /// `anchor.state_root`.
    pub fn verify_diff_proof(anchored: &AnchoredDiffProof) -> bool {
        if anchored.version != DIFF_PROOF_VERSION {
            return false;
        }
        let p = &anchored.proof;
        if diff_node_root_hash(&p.pre_skeleton) != Some(p.pre_state_root) {
            return false;
        }

        let mut cur = p.pre_skeleton.clone();
        let mut prev_key: Option<&[u8]> = None;
        for m in &p.mutations {
            if let Some(pk) = prev_key {
                if m.key.as_slice() <= pk {
                    return false;
                }
            }
            prev_key = Some(m.key.as_slice());

            cur = match m.op {
                DiffOp::Upsert => {
                    let eh = if m.value_redacted {
                        if m.entry_hash == [0u8; 32] {
                            return false;
                        }
                        m.entry_hash
                    } else {
                        let computed = hash_entry(&m.key, m.value_tag, &m.value);
                        if m.entry_hash != [0u8; 32] && m.entry_hash != computed {
                            return false;
                        }
                        computed
                    };
                    let Some(next) = diff_upsert(cur, &m.key, 0, eh) else {
                        return false;
                    };
                    next
                }
                DiffOp::Remove => {
                    let Some(next) = diff_remove(cur, &m.key, 0) else {
                        return false;
                    };
                    next
                }
            };
        }

        diff_node_root_hash(&cur) == Some(anchored.anchor.state_root)
    }

    /// Offline cryptographic verifier for `veritrie.range_proof.v1` covering
    /// omission-resistant ordered completeness, pagination (`has_more` / `next_key`),
    /// empty/single-entry/pruned roots, and `value_redacted` entries.
    pub fn verify_range_proof(anchored: &AnchoredRangeProof) -> bool {
        if anchored.version != RANGE_PROOF_VERSION {
            return false;
        }
        let p = &anchored.proof;

        // Validate entry ordering, bounds, and hashes
        let mut items: Vec<(&[u8], Checksum256)> = Vec::with_capacity(p.entries.len() + 1);
        for (i, e) in p.entries.iter().enumerate() {
            if i > 0 && e.key <= p.entries[i - 1].key {
                return false;
            }
            if leaf_outside_range(&e.key, &p.lower_key, &p.upper_key) {
                return false;
            }
            let eh = if e.value_redacted {
                if e.entry_hash == [0u8; 32] {
                    return false;
                }
                e.entry_hash
            } else {
                let computed = hash_entry(&e.key, e.value_tag, &e.value);
                if e.entry_hash != [0u8; 32] && e.entry_hash != computed {
                    return false;
                }
                computed
            };
            items.push((e.key.as_slice(), eh));
        }

        let eff_upper = if p.has_more {
            if p.limit == 0 || p.entries.len() != p.limit || p.next_key.is_empty() || p.next_entry_hash == [0u8; 32] {
                return false;
            }
            if let Some(last) = p.entries.last() {
                if p.next_key <= last.key {
                    return false;
                }
            }
            if leaf_outside_range(&p.next_key, &p.lower_key, &p.upper_key) {
                return false;
            }
            items.push((p.next_key.as_slice(), p.next_entry_hash));
            key_successor(&p.next_key)
        } else {
            if p.limit > 0 && p.entries.len() > p.limit {
                return false;
            }
            p.upper_key.clone()
        };

        if p.empty_tree {
            return items.is_empty()
                && !p.single_entry
                && !p.has_more
                && p.root_node.is_none()
                && anchored.anchor.state_root == [0u8; 32];
        }

        if p.single_entry {
            if p.root_node.is_some() {
                return false;
            }
            return if p.pruned_root {
                items.is_empty()
                    && leaf_outside_range(&p.root_prefix, &p.lower_key, &eff_upper)
                    && hash_root_envelope(&p.root_prefix, &p.root_core_hash)
                        == anchored.anchor.state_root
            } else {
                items.len() == 1
                    && items[0].0 == p.root_prefix.as_slice()
                    && hash_root_envelope(&p.root_prefix, &items[0].1) == anchored.anchor.state_root
            };
        }

        if p.pruned_root {
            return items.is_empty()
                && p.root_node.is_none()
                && subtree_outside_range(&p.root_prefix, &p.lower_key, &eff_upper)
                && hash_root_envelope(&p.root_prefix, &p.root_core_hash)
                    == anchored.anchor.state_root;
        }

        match &p.root_node {
            Some(rnode) => {
                if rnode.edge_prefix != p.root_prefix {
                    return false;
                }
                let Some(core) =
                    verify_range_node(rnode, &[], &items, &p.lower_key, &eff_upper)
                else {
                    return false;
                };
                hash_root_envelope(&p.root_prefix, &core) == anchored.anchor.state_root
            }
            None => {
                if !subtree_fully_inside_range(&p.root_prefix, &p.lower_key, &eff_upper) {
                    return false;
                }
                let Some((_, edge, core)) = build_in_range_subtree(&items, 0) else {
                    return false;
                };
                edge == p.root_prefix
                    && hash_root_envelope(&p.root_prefix, &core) == anchored.anchor.state_root
            }
        }
    }
}

fn diff_lcp(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn hash_diff_node_core(node: &DiffProofNode) -> Option<Checksum256> {
    match node.kind {
        DiffProofNodeKind::Empty => None,
        DiffProofNodeKind::Leaf | DiffProofNodeKind::Opaque => Some(node.core_hash),
        DiffProofNodeKind::Split => {
            if !node
                .children
                .windows(2)
                .all(|w| w[0].branch_byte < w[1].branch_byte)
            {
                return None;
            }
            let mut sibs = Vec::with_capacity(node.children.len());
            for ch in &node.children {
                let core = hash_diff_node_core(&ch.node)?;
                sibs.push(MerkleSibling {
                    branch_byte: ch.branch_byte,
                    is_leaf: ch.node.kind == DiffProofNodeKind::Leaf,
                    edge_prefix: ch.node.edge_prefix.clone(),
                    core_hash: core,
                });
            }
            Some(hash_split_core(node.has_terminal, &node.terminal_hash, &sibs))
        }
    }
}

fn diff_node_root_hash(node: &DiffProofNode) -> Option<Checksum256> {
    if node.kind == DiffProofNodeKind::Empty {
        return Some([0u8; 32]);
    }
    let core = hash_diff_node_core(node)?;
    Some(hash_root_envelope(&node.edge_prefix, &core))
}

fn diff_upsert(
    mut node: DiffProofNode,
    key: &[u8],
    depth: usize,
    entry_hash: Checksum256,
) -> Option<DiffProofNode> {
    let rem = &key[depth..];
    match node.kind {
        DiffProofNodeKind::Empty => Some(DiffProofNode {
            kind: DiffProofNodeKind::Leaf,
            edge_prefix: rem.to_vec(),
            core_hash: entry_hash,
            has_terminal: false,
            terminal_hash: [0u8; 32],
            children: Vec::new(),
        }),
        DiffProofNodeKind::Leaf => {
            if rem == node.edge_prefix.as_slice() {
                node.core_hash = entry_hash;
                return Some(node);
            }
            let lcp = diff_lcp(rem, &node.edge_prefix);
            let shared = rem[..lcp].to_vec();
            let old_rem = node.edge_prefix[lcp..].to_vec();
            let new_rem = rem[lcp..].to_vec();
            let mut children = Vec::new();
            let mut has_terminal = false;
            let mut terminal_hash = [0u8; 32];
            if old_rem.is_empty() {
                has_terminal = true;
                terminal_hash = node.core_hash;
            } else {
                children.push(DiffProofChild {
                    branch_byte: old_rem[0],
                    node: Box::new(DiffProofNode {
                        kind: DiffProofNodeKind::Leaf,
                        edge_prefix: old_rem[1..].to_vec(),
                        core_hash: node.core_hash,
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        children: Vec::new(),
                    }),
                });
            }
            if new_rem.is_empty() {
                has_terminal = true;
                terminal_hash = entry_hash;
            } else {
                children.push(DiffProofChild {
                    branch_byte: new_rem[0],
                    node: Box::new(DiffProofNode {
                        kind: DiffProofNodeKind::Leaf,
                        edge_prefix: new_rem[1..].to_vec(),
                        core_hash: entry_hash,
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        children: Vec::new(),
                    }),
                });
            }
            children.sort_by_key(|c| c.branch_byte);
            Some(DiffProofNode {
                kind: DiffProofNodeKind::Split,
                edge_prefix: shared,
                core_hash: [0u8; 32],
                has_terminal,
                terminal_hash,
                children,
            })
        }
        DiffProofNodeKind::Opaque => {
            let lcp = diff_lcp(rem, &node.edge_prefix);
            if lcp == node.edge_prefix.len() {
                // Mutation would descend into an opaque subtree — invalid skeleton
                return None;
            }
            let shared = rem[..lcp].to_vec();
            let old_branch = node.edge_prefix[lcp];
            let old_suffix = node.edge_prefix[lcp + 1..].to_vec();
            let mut children = vec![DiffProofChild {
                branch_byte: old_branch,
                node: Box::new(DiffProofNode {
                    kind: DiffProofNodeKind::Opaque,
                    edge_prefix: old_suffix,
                    core_hash: node.core_hash,
                    has_terminal: false,
                    terminal_hash: [0u8; 32],
                    children: Vec::new(),
                }),
            }];
            let (has_terminal, terminal_hash) = if lcp == rem.len() {
                (true, entry_hash)
            } else {
                children.push(DiffProofChild {
                    branch_byte: rem[lcp],
                    node: Box::new(DiffProofNode {
                        kind: DiffProofNodeKind::Leaf,
                        edge_prefix: rem[lcp + 1..].to_vec(),
                        core_hash: entry_hash,
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        children: Vec::new(),
                    }),
                });
                (false, [0u8; 32])
            };
            children.sort_by_key(|c| c.branch_byte);
            Some(DiffProofNode {
                kind: DiffProofNodeKind::Split,
                edge_prefix: shared,
                core_hash: [0u8; 32],
                has_terminal,
                terminal_hash,
                children,
            })
        }
        DiffProofNodeKind::Split => {
            let lcp = diff_lcp(rem, &node.edge_prefix);
            if lcp < node.edge_prefix.len() {
                let shared = rem[..lcp].to_vec();
                let old_branch = node.edge_prefix[lcp];
                node.edge_prefix = node.edge_prefix[lcp + 1..].to_vec();
                let mut children = vec![DiffProofChild {
                    branch_byte: old_branch,
                    node: Box::new(node),
                }];
                let (has_terminal, terminal_hash) = if lcp == rem.len() {
                    (true, entry_hash)
                } else {
                    children.push(DiffProofChild {
                        branch_byte: rem[lcp],
                        node: Box::new(DiffProofNode {
                            kind: DiffProofNodeKind::Leaf,
                            edge_prefix: rem[lcp + 1..].to_vec(),
                            core_hash: entry_hash,
                            has_terminal: false,
                            terminal_hash: [0u8; 32],
                            children: Vec::new(),
                        }),
                    });
                    (false, [0u8; 32])
                };
                children.sort_by_key(|c| c.branch_byte);
                return Some(DiffProofNode {
                    kind: DiffProofNodeKind::Split,
                    edge_prefix: shared,
                    core_hash: [0u8; 32],
                    has_terminal,
                    terminal_hash,
                    children,
                });
            }
            if lcp == rem.len() {
                node.has_terminal = true;
                node.terminal_hash = entry_hash;
                return Some(node);
            }
            let branch = rem[lcp];
            let next_depth = depth + lcp + 1;
            if let Some(pos) = node.children.iter().position(|c| c.branch_byte == branch) {
                let existing = *node.children[pos].node.clone();
                let updated = diff_upsert(existing, key, next_depth, entry_hash)?;
                node.children[pos].node = Box::new(updated);
            } else {
                node.children.push(DiffProofChild {
                    branch_byte: branch,
                    node: Box::new(DiffProofNode {
                        kind: DiffProofNodeKind::Leaf,
                        edge_prefix: key[next_depth..].to_vec(),
                        core_hash: entry_hash,
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        children: Vec::new(),
                    }),
                });
                node.children.sort_by_key(|c| c.branch_byte);
            }
            Some(node)
        }
    }
}

fn diff_remove(mut node: DiffProofNode, key: &[u8], depth: usize) -> Option<DiffProofNode> {
    let rem = &key[depth..];
    match node.kind {
        DiffProofNodeKind::Empty | DiffProofNodeKind::Opaque => None,
        DiffProofNodeKind::Leaf => {
            if rem == node.edge_prefix.as_slice() {
                Some(DiffProofNode::default())
            } else {
                None
            }
        }
        DiffProofNodeKind::Split => {
            if rem.len() < node.edge_prefix.len() || &rem[..node.edge_prefix.len()] != node.edge_prefix.as_slice() {
                return None;
            }
            let lcp = node.edge_prefix.len();
            if rem.len() == lcp {
                if !node.has_terminal {
                    return None;
                }
                node.has_terminal = false;
                node.terminal_hash = [0u8; 32];
            } else {
                let branch = rem[lcp];
                let pos = node.children.iter().position(|c| c.branch_byte == branch)?;
                let existing = *node.children[pos].node.clone();
                let updated = diff_remove(existing, key, depth + lcp + 1)?;
                if updated.kind == DiffProofNodeKind::Empty {
                    node.children.remove(pos);
                } else {
                    node.children[pos].node = Box::new(updated);
                }
            }
            if !node.has_terminal && node.children.is_empty() {
                Some(DiffProofNode::default())
            } else if node.has_terminal && node.children.is_empty() {
                Some(DiffProofNode {
                    kind: DiffProofNodeKind::Leaf,
                    edge_prefix: node.edge_prefix,
                    core_hash: node.terminal_hash,
                    has_terminal: false,
                    terminal_hash: [0u8; 32],
                    children: Vec::new(),
                })
            } else if !node.has_terminal && node.children.len() == 1 {
                let only = node.children.remove(0);
                let mut merged_prefix = node.edge_prefix;
                merged_prefix.push(only.branch_byte);
                merged_prefix.extend_from_slice(&only.node.edge_prefix);
                let mut child = *only.node;
                child.edge_prefix = merged_prefix;
                Some(child)
            } else {
                Some(node)
            }
        }
    }
}

fn build_in_range_subtree(
    items: &[(&[u8], Checksum256)],
    depth: usize,
) -> Option<(bool, Vec<u8>, Checksum256)> {
    if items.is_empty() {
        return None;
    }
    if items.len() == 1 {
        return Some((true, items[0].0[depth..].to_vec(), items[0].1));
    }
    // Common prefix across all items starting at depth
    let first = &items[0].0[depth..];
    let mut lcp = first.len();
    for (k, _) in &items[1..] {
        lcp = lcp.min(diff_lcp(first, &k[depth..]));
    }
    let edge_prefix = first[..lcp].to_vec();
    let split_pos = depth + lcp;

    let mut has_terminal = false;
    let mut terminal_hash = [0u8; 32];
    let mut start = 0;
    if items[0].0.len() == split_pos {
        has_terminal = true;
        terminal_hash = items[0].1;
        start = 1;
    }

    let mut siblings = Vec::new();
    let mut i = start;
    while i < items.len() {
        let branch = items[i].0[split_pos];
        let mut j = i + 1;
        while j < items.len() && items[j].0[split_pos] == branch {
            j += 1;
        }
        let (is_leaf, child_edge, child_core) =
            build_in_range_subtree(&items[i..j], split_pos + 1)?;
        siblings.push(MerkleSibling {
            branch_byte: branch,
            is_leaf,
            edge_prefix: child_edge,
            core_hash: child_core,
        });
        i = j;
    }
    Some((
        false,
        edge_prefix,
        hash_split_core(has_terminal, &terminal_hash, &siblings),
    ))
}

fn verify_range_node(
    rnode: &RangeProofNode,
    prefix_before: &[u8],
    items: &[(&[u8], Checksum256)],
    lower: &[u8],
    eff_upper: &[u8],
) -> Option<Checksum256> {
    let mut full_prefix = Vec::with_capacity(prefix_before.len() + rnode.edge_prefix.len());
    full_prefix.extend_from_slice(prefix_before);
    full_prefix.extend_from_slice(&rnode.edge_prefix);

    for (k, _) in items {
        if !k.starts_with(&full_prefix) {
            return None;
        }
    }

    let (has_terminal, terminal_hash, start) = if rnode.has_pruned_terminal {
        if !leaf_outside_range(&full_prefix, lower, eff_upper) {
            return None;
        }
        if items.first().map(|(k, _)| *k == full_prefix.as_slice()).unwrap_or(false) {
            return None;
        }
        (true, rnode.pruned_terminal_hash, 0)
    } else if items.first().map(|(k, _)| *k == full_prefix.as_slice()).unwrap_or(false) {
        (true, items[0].1, 1)
    } else {
        (false, [0u8; 32], 0)
    };

    let mut all_siblings = Vec::new();
    for sib in &rnode.pruned_siblings {
        let mut child_prefix = full_prefix.clone();
        child_prefix.push(sib.branch_byte);
        child_prefix.extend_from_slice(&sib.edge_prefix);
        let outside = if sib.is_leaf {
            leaf_outside_range(&child_prefix, lower, eff_upper)
        } else {
            subtree_outside_range(&child_prefix, lower, eff_upper)
        };
        if !outside {
            return None;
        }
        all_siblings.push(sib.clone());
    }

    // Group remaining items by branch byte
    let mut by_branch: std::collections::BTreeMap<u8, Vec<(&[u8], Checksum256)>> =
        std::collections::BTreeMap::new();
    for &(k, h) in &items[start..] {
        if k.len() <= full_prefix.len() {
            return None;
        }
        by_branch.entry(k[full_prefix.len()]).or_default().push((k, h));
    }

    let mut expanded_bytes = std::collections::BTreeSet::new();
    for (b, sub) in &rnode.expanded_children {
        if !expanded_bytes.insert(*b) {
            return None;
        }
        let sub_items = by_branch.remove(b).unwrap_or_default();
        let mut next_before = full_prefix.clone();
        next_before.push(*b);
        let core = verify_range_node(sub, &next_before, &sub_items, lower, eff_upper)?;
        all_siblings.push(MerkleSibling {
            branch_byte: *b,
            is_leaf: false,
            edge_prefix: sub.edge_prefix.clone(),
            core_hash: core,
        });
    }

    for (b, sub_items) in by_branch {
        let (is_leaf, child_edge, child_core) =
            build_in_range_subtree(&sub_items, full_prefix.len() + 1)?;
        all_siblings.push(MerkleSibling {
            branch_byte: b,
            is_leaf,
            edge_prefix: child_edge,
            core_hash: child_core,
        });
    }

    all_siblings.sort_by_key(|s| s.branch_byte);
    if !all_siblings
        .windows(2)
        .all(|w| w[0].branch_byte < w[1].branch_byte)
    {
        return None;
    }

    Some(hash_split_core(has_terminal, &terminal_hash, &all_siblings))
}

pub const CHUNK_DOMAIN_LEAF: u8 = 0x10;
pub const CHUNK_DOMAIN_INTERNAL: u8 = 0x11;
pub const CHUNK_DOMAIN_ROOT: u8 = 0x12;

fn hash_chunk_leaf(chunk_index: u64, data: &[u8]) -> Checksum256 {
    let mut h = Sha256::new();
    h.update([CHUNK_DOMAIN_LEAF]);
    h.update(chunk_index.to_le_bytes());
    h.update((data.len() as u32).to_le_bytes());
    h.update(data);
    sha256_finish(h)
}

/// Parallel chunked SHA-256 Merkle root over a large snapshot payload using stock
/// `sha2` (hardware SHA-NI via `cpufeatures`) and `std::thread::scope`.
pub fn chunked_sha256_root(data: &[u8], chunk_bytes: usize, worker_threads: usize) -> Checksum256 {
    let chunk_size = chunk_bytes.max(4096);
    if data.is_empty() {
        let mut h = Sha256::new();
        h.update([CHUNK_DOMAIN_ROOT]);
        h.update(0u64.to_le_bytes());
        h.update([0u8; 32]);
        return sha256_finish(h);
    }
    let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
    let workers = worker_threads.clamp(1, 16);
    let mut level: Vec<Checksum256> = if workers == 1 || data.len() < 512 * 1024 || chunks.len() < 4
    {
        chunks
            .iter()
            .enumerate()
            .map(|(idx, ch)| hash_chunk_leaf(idx as u64, ch))
            .collect()
    } else {
        let per_worker = chunks.len().div_ceil(workers);
        let mut out = Vec::with_capacity(chunks.len());
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (w_idx, slice) in chunks.chunks(per_worker).enumerate() {
                let base = (w_idx * per_worker) as u64;
                handles.push(s.spawn(move || {
                    slice
                        .iter()
                        .enumerate()
                        .map(|(i, ch)| hash_chunk_leaf(base + i as u64, ch))
                        .collect::<Vec<_>>()
                }));
            }
            for h in handles {
                out.extend(h.join().unwrap());
            }
        });
        out
    };

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut h = Sha256::new();
            h.update([CHUNK_DOMAIN_INTERNAL]);
            h.update(pair[0]);
            if pair.len() == 2 {
                h.update(pair[1]);
            } else {
                h.update(pair[0]);
            }
            next.push(sha256_finish(h));
        }
        level = next;
    }

    let mut root_h = Sha256::new();
    root_h.update([CHUNK_DOMAIN_ROOT]);
    root_h.update((data.len() as u64).to_le_bytes());
    root_h.update(level[0]);
    sha256_finish(root_h)
}
