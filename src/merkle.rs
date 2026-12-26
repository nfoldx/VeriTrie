//! Cryptographic Merkleizer & offline verifier for:
//! - `veritrie.state_proof.v1` (inclusion, non-inclusion, Private-Edge `valueRedacted`)
//! - `veritrie.range_proof.v1` (omission-resistant ordered range completeness + pagination)
//! - `veritrie.diff_proof.v1`  (sparse skeleton state-transition `pre_root -> post_root`)
//!
//! Matches `muabase/tools/verify-merkle-proof.mjs` and C++ `detail/merkle_hash.hpp`
//! bit-for-bit using domain tags `0x01`, `0x02`, and `0x03`.

use crate::cow_art::{ArtRoot, ValueTag};
use sha2::{Digest, Sha256};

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

/// Internal canonical Patricia trie built from sorted `(key, entry_hash)` pairs.
#[derive(Debug, Clone)]
enum PatNode {
    Leaf {
        edge_prefix: Vec<u8>,
        full_key: Vec<u8>,
        entry_hash: Checksum256,
    },
    Split {
        edge_prefix: Vec<u8>,
        has_terminal: bool,
        terminal_key: Vec<u8>,
        terminal_hash: Checksum256,
        children: Vec<(u8, PatNode)>,
        core_hash: Checksum256,
    },
}

impl PatNode {
    fn edge_prefix(&self) -> &[u8] {
        match self {
            PatNode::Leaf { edge_prefix, .. } => edge_prefix,
            PatNode::Split { edge_prefix, .. } => edge_prefix,
        }
    }

    fn core_hash(&self) -> Checksum256 {
        match self {
            PatNode::Leaf { entry_hash, .. } => *entry_hash,
            PatNode::Split { core_hash, .. } => *core_hash,
        }
    }

    fn is_leaf(&self) -> bool {
        matches!(self, PatNode::Leaf { .. })
    }
}

fn sha256_finish(h: Sha256) -> Checksum256 {
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

pub fn hash_entry(key: &[u8], tag: ValueTag, value: &[u8]) -> Checksum256 {
    let mut h = Sha256::new();
    h.update([DOMAIN_TAG_ENTRY]);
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
        h.update(&c.core_hash);
    }
    sha256_finish(h)
}

pub fn hash_root_envelope(root_prefix: &[u8], core_hash: &Checksum256) -> Checksum256 {
    let mut h = Sha256::new();
    h.update([DOMAIN_TAG_ROOT_ENVELOPE]);
    h.update((root_prefix.len() as u16).to_le_bytes());
    if !root_prefix.is_empty() {
        h.update(root_prefix);
    }
    h.update(core_hash);
    sha256_finish(h)
}

fn build_pat_tree(entries: &[(Vec<u8>, Checksum256)], depth: usize) -> PatNode {
    if entries.len() == 1 {
        let (ref k, eh) = entries[0];
        return PatNode::Leaf {
            edge_prefix: k[depth..].to_vec(),
            full_key: k.clone(),
            entry_hash: eh,
        };
    }

    let first_k = &entries[0].0;
    let last_k = &entries[entries.len() - 1].0;
    let max_lcp = first_k.len().min(last_k.len());
    let mut lcp = 0;
    while depth + lcp < max_lcp && first_k[depth + lcp] == last_k[depth + lcp] {
        lcp += 1;
    }
    let split_pos = depth + lcp;
    let mut has_terminal = false;
    let mut terminal_key = Vec::new();
    let mut terminal_hash = [0u8; 32];
    let mut idx = 0;
    if entries[0].0.len() == split_pos {
        has_terminal = true;
        terminal_key = entries[0].0.clone();
        terminal_hash = entries[0].1;
        idx = 1;
    }

    let mut children = Vec::new();
    let mut siblings = Vec::new();
    while idx < entries.len() {
        let b = entries[idx].0[split_pos];
        let start = idx;
        while idx < entries.len() && entries[idx].0[split_pos] == b {
            idx += 1;
        }
        let child = build_pat_tree(&entries[start..idx], split_pos + 1);
        siblings.push(MerkleSibling {
            branch_byte: b,
            is_leaf: child.is_leaf(),
            edge_prefix: child.edge_prefix().to_vec(),
            core_hash: child.core_hash(),
        });
        children.push((b, child));
    }

    let core_hash = hash_split_core(has_terminal, &terminal_hash, &siblings);
    PatNode::Split {
        edge_prefix: first_k[depth..split_pos].to_vec(),
        has_terminal,
        terminal_key,
        terminal_hash,
        children,
        core_hash,
    }
}

fn sorted_digests(root: &ArtRoot) -> Vec<(Vec<u8>, Checksum256)> {
    root.iter()
        .map(|(k, v)| (k.to_vec(), hash_entry(k, v.tag, &v.bytes)))
        .collect()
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

pub struct Merkleizer;

impl Merkleizer {
    pub fn hash_entry(key: &[u8], tag: ValueTag, value: &[u8]) -> Checksum256 {
        hash_entry(key, tag, value)
    }

    pub fn compute_root(root: &ArtRoot) -> Checksum256 {
        let digests = sorted_digests(root);
        if digests.is_empty() {
            return [0u8; 32];
        }
        let tree = build_pat_tree(&digests, 0);
        hash_root_envelope(tree.edge_prefix(), &tree.core_hash())
    }

    pub fn prove_inclusion(root: &ArtRoot, target_key: &[u8]) -> MerkleProof {
        let digests = sorted_digests(root);
        assert!(!digests.is_empty(), "cannot prove inclusion in empty tree");
        if digests.len() == 1 {
            assert_eq!(digests[0].0.as_slice(), target_key, "key not present");
            return MerkleProof {
                is_inclusion: true,
                empty_tree: false,
                single_entry: true,
                target_key: target_key.to_vec(),
                root_prefix: digests[0].0.clone(),
                witness_key: Vec::new(),
                witness_core_hash: [0u8; 32],
                steps: Vec::new(),
            };
        }

        let tree = build_pat_tree(&digests, 0);
        let mut steps = Vec::new();
        Self::collect_inclusion_steps(&tree, target_key, 0, &mut steps);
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
        node: &PatNode,
        target: &[u8],
        depth: usize,
        steps: &mut Vec<MerkleProofStep>,
    ) {
        match node {
            PatNode::Leaf { .. } => panic!("expected split node along inclusion path"),
            PatNode::Split {
                edge_prefix,
                has_terminal,
                terminal_hash,
                children,
                ..
            } => {
                let split_pos = depth + edge_prefix.len();
                assert_eq!(&target[depth..split_pos], edge_prefix.as_slice());
                if target.len() == split_pos {
                    assert!(*has_terminal, "target key not terminal at split");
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
                        terminal_hash: *terminal_hash,
                        siblings,
                    });
                    return;
                }
                let branch = target[split_pos];
                let mut siblings = Vec::new();
                let mut next_child: Option<&PatNode> = None;
                for (b, ch) in children {
                    if *b == branch {
                        next_child = Some(ch);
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
                    has_terminal: *has_terminal,
                    terminal_hash: *terminal_hash,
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
        let digests = sorted_digests(root);
        if digests.is_empty() {
            return MerkleProof {
                is_inclusion: false,
                empty_tree: true,
                single_entry: false,
                target_key: target_key.to_vec(),
                ..Default::default()
            };
        }
        if digests.len() == 1 {
            assert_ne!(digests[0].0.as_slice(), target_key, "key exists");
            return MerkleProof {
                is_inclusion: false,
                empty_tree: false,
                single_entry: true,
                target_key: target_key.to_vec(),
                root_prefix: digests[0].0.clone(),
                witness_key: digests[0].0.clone(),
                witness_core_hash: digests[0].1,
                steps: Vec::new(),
            };
        }

        let tree = build_pat_tree(&digests, 0);
        let mut steps = Vec::new();
        let mut witness_key = Vec::new();
        let mut witness_core_hash = [0u8; 32];
        Self::collect_non_inclusion(
            &tree,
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
        node: &PatNode,
        target: &[u8],
        depth: usize,
        steps: &mut Vec<MerkleProofStep>,
        witness_key: &mut Vec<u8>,
        witness_core_hash: &mut Checksum256,
    ) {
        match node {
            PatNode::Leaf {
                full_key,
                entry_hash,
                ..
            } => {
                assert_ne!(full_key.as_slice(), target);
                *witness_key = full_key.clone();
                *witness_core_hash = *entry_hash;
            }
            PatNode::Split {
                edge_prefix,
                has_terminal,
                terminal_hash,
                children,
                ..
            } => {
                let split_pos = depth + edge_prefix.len();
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
                        has_terminal: *has_terminal,
                        terminal_hash: *terminal_hash,
                        siblings: all_siblings,
                    });
                    return;
                }
                if target.len() == split_pos {
                    assert!(!*has_terminal, "target key exists as terminal");
                    steps.push(MerkleProofStep {
                        edge_prefix: edge_prefix.clone(),
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        siblings: all_siblings,
                    });
                    return;
                }
                let branch = target[split_pos];
                let mut found: Option<&PatNode> = None;
                let mut rest = Vec::new();
                for (b, ch) in children {
                    if *b == branch {
                        found = Some(ch);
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
                            has_terminal: *has_terminal,
                            terminal_hash: *terminal_hash,
                            siblings: all_siblings,
                        });
                    }
                    Some(child) => {
                        steps.push(MerkleProofStep {
                            edge_prefix: edge_prefix.clone(),
                            has_terminal: *has_terminal,
                            terminal_hash: *terminal_hash,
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
        let all_entries = root.entries_vec();
        let digests = sorted_digests(root);
        if digests.is_empty() {
            return RangeProof {
                lower_key: lower_key.to_vec(),
                upper_key: upper_key.to_vec(),
                limit,
                empty_tree: true,
                ..Default::default()
            };
        }

        let in_range: Vec<_> = all_entries
            .iter()
            .filter(|(k, _)| !leaf_outside_range(k, lower_key, upper_key))
            .collect();

        let (selected, has_more, next_entry) = if limit > 0 && in_range.len() > limit {
            (&in_range[..limit], true, Some(in_range[limit]))
        } else {
            (&in_range[..], false, None)
        };

        let entries: Vec<RangeProofEntry> = selected
            .iter()
            .map(|(k, v)| RangeProofEntry {
                key: k.clone(),
                value_tag: v.tag,
                value: v.bytes.clone(),
                value_redacted: false,
                entry_hash: hash_entry(k, v.tag, &v.bytes),
            })
            .collect();

        let (eff_upper, next_key, next_entry_hash) = if let Some((nk, nv)) = next_entry {
            (
                key_successor(nk),
                nk.clone(),
                hash_entry(nk, nv.tag, &nv.bytes),
            )
        } else {
            (upper_key.to_vec(), Vec::new(), [0u8; 32])
        };

        let tree = build_pat_tree(&digests, 0);
        if digests.len() == 1 {
            let root_core = tree.core_hash();
            let outside = leaf_outside_range(&digests[0].0, lower_key, &eff_upper);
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

        let root_node = Self::build_range_node(&tree, &[], lower_key, &eff_upper);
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
        node: &PatNode,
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
            PatNode::Leaf { .. } => None,
            PatNode::Split {
                edge_prefix,
                has_terminal,
                terminal_key,
                terminal_hash,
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
                if *has_terminal && leaf_outside_range(terminal_key, lower, upper) {
                    rnode.has_pruned_terminal = true;
                    rnode.pruned_terminal_hash = *terminal_hash;
                }
                for (b, ch) in children {
                    let mut child_prefix = full_prefix.clone();
                    child_prefix.push(*b);
                    child_prefix.extend_from_slice(ch.edge_prefix());
                    let outside = match ch {
                        PatNode::Leaf { full_key, .. } => leaf_outside_range(full_key, lower, upper),
                        PatNode::Split { .. } => subtree_outside_range(&child_prefix, lower, upper),
                    };
                    if outside {
                        rnode.pruned_siblings.push(MerkleSibling {
                            branch_byte: *b,
                            is_leaf: ch.is_leaf(),
                            edge_prefix: ch.edge_prefix().to_vec(),
                            core_hash: ch.core_hash(),
                        });
                    } else if !subtree_fully_inside_range(&child_prefix, lower, upper) {
                        if let PatNode::Split { .. } = ch {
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
        let pre_digests = sorted_digests(pre_root);
        let pre_entries = pre_root.entries_vec();
        let post_entries = post_root.entries_vec();

        // Compute minimal sorted mutations
        let mut mutations = Vec::new();
        let mut i = 0;
        let mut j = 0;
        while i < pre_entries.len() || j < post_entries.len() {
            if j == post_entries.len()
                || (i < pre_entries.len() && pre_entries[i].0 < post_entries[j].0)
            {
                let (ref k, ref v) = pre_entries[i];
                mutations.push(DiffMutation {
                    op: DiffOp::Remove,
                    key: k.clone(),
                    value_tag: v.tag,
                    value: Vec::new(),
                    value_redacted: false,
                    entry_hash: [0u8; 32],
                });
                i += 1;
            } else if i == pre_entries.len() || post_entries[j].0 < pre_entries[i].0 {
                let (ref k, ref v) = post_entries[j];
                mutations.push(DiffMutation {
                    op: DiffOp::Upsert,
                    key: k.clone(),
                    value_tag: v.tag,
                    value: v.bytes.clone(),
                    value_redacted: false,
                    entry_hash: hash_entry(k, v.tag, &v.bytes),
                });
                j += 1;
            } else {
                let (ref k, ref pv) = pre_entries[i];
                let (_, ref qv) = post_entries[j];
                if pv.tag != qv.tag || pv.bytes != qv.bytes {
                    mutations.push(DiffMutation {
                        op: DiffOp::Upsert,
                        key: k.clone(),
                        value_tag: qv.tag,
                        value: qv.bytes.clone(),
                        value_redacted: false,
                        entry_hash: hash_entry(k, qv.tag, &qv.bytes),
                    });
                }
                i += 1;
                j += 1;
            }
        }

        let mut_keys: Vec<&[u8]> = mutations.iter().map(|m| m.key.as_slice()).collect();
        let pre_skeleton = if pre_digests.is_empty() {
            DiffProofNode::default()
        } else {
            let pre_tree = build_pat_tree(&pre_digests, 0);
            Self::build_diff_skeleton(&pre_tree, &[], &mut_keys)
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
        node: &PatNode,
        prefix_before: &[u8],
        mut_keys: &[&[u8]],
    ) -> DiffProofNode {
        let mut full_prefix = Vec::with_capacity(prefix_before.len() + node.edge_prefix().len());
        full_prefix.extend_from_slice(prefix_before);
        full_prefix.extend_from_slice(node.edge_prefix());

        let touches = mut_keys.iter().any(|k| k.starts_with(&full_prefix));
        match node {
            PatNode::Leaf {
                edge_prefix,
                entry_hash,
                ..
            } => DiffProofNode {
                kind: DiffProofNodeKind::Leaf,
                edge_prefix: edge_prefix.clone(),
                core_hash: *entry_hash,
                has_terminal: false,
                terminal_hash: [0u8; 32],
                children: Vec::new(),
            },
            PatNode::Split {
                edge_prefix,
                has_terminal,
                terminal_hash,
                children,
                core_hash,
                ..
            } => {
                if !touches {
                    return DiffProofNode {
                        kind: DiffProofNodeKind::Opaque,
                        edge_prefix: edge_prefix.clone(),
                        core_hash: *core_hash,
                        has_terminal: false,
                        terminal_hash: [0u8; 32],
                        children: Vec::new(),
                    };
                }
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
                    has_terminal: *has_terminal,
                    terminal_hash: *terminal_hash,
                    children: diff_children,
                }
            }
        }
    }
}
