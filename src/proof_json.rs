//! Canonical JSON serialization for `veritrie.{state,range,diff}_proof.v1`
//! matching `muabase/tools/verify-merkle-proof.mjs` bit-for-bit.

use crate::merkle::{
    AnchoredDiffProof, AnchoredMerkleProof, AnchoredRangeProof, BlockHeaderAnchor, Checksum256,
    DiffOp, DiffProofNode, DiffProofNodeKind, MerkleSibling, RangeProofNode,
};
use serde_json::{json, Value};

pub fn bytes_to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn checksum_to_hex(digest: &Checksum256) -> String {
    bytes_to_hex(digest)
}

pub fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X")).unwrap_or(hex);
    if clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(b);
    }
    Some(out)
}

pub fn hex_to_checksum(hex: &str) -> Option<Checksum256> {
    let bytes = hex_to_bytes(hex)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn anchor_to_value(a: &BlockHeaderAnchor) -> Value {
    json!({
        "blockNum": a.block_num,
        "blockId": a.block_id,
        "producer": a.producer,
        "stateRoot": checksum_to_hex(&a.state_root),
        "headerSignature": a.header_signature,
    })
}

fn sibling_to_value(s: &MerkleSibling) -> Value {
    json!({
        "branchByte": s.branch_byte,
        "isLeaf": s.is_leaf,
        "edgePrefixHex": bytes_to_hex(&s.edge_prefix),
        "coreHash": checksum_to_hex(&s.core_hash),
    })
}

fn range_node_to_value(n: &RangeProofNode) -> Value {
    json!({
        "edgePrefixHex": bytes_to_hex(&n.edge_prefix),
        "hasPrunedTerminal": n.has_pruned_terminal,
        "prunedTerminalHash": checksum_to_hex(&n.pruned_terminal_hash),
        "prunedSiblings": n.pruned_siblings.iter().map(sibling_to_value).collect::<Vec<_>>(),
        "expandedChildren": n.expanded_children.iter().map(|(b, child)| {
            json!({
                "branchByte": b,
                "node": range_node_to_value(child),
            })
        }).collect::<Vec<_>>(),
    })
}

fn diff_node_to_value(n: &DiffProofNode) -> Value {
    let kind = match n.kind {
        DiffProofNodeKind::Empty => "empty",
        DiffProofNodeKind::Leaf => "leaf",
        DiffProofNodeKind::Opaque => "opaque",
        DiffProofNodeKind::Split => "split",
    };
    json!({
        "kind": kind,
        "edgePrefixHex": bytes_to_hex(&n.edge_prefix),
        "coreHash": checksum_to_hex(&n.core_hash),
        "hasTerminal": n.has_terminal,
        "terminalHash": checksum_to_hex(&n.terminal_hash),
        "children": n.children.iter().map(|c| {
            json!({
                "branchByte": c.branch_byte,
                "node": diff_node_to_value(&c.node),
            })
        }).collect::<Vec<_>>(),
    })
}

pub fn anchored_proof_to_json(bundle: &AnchoredMerkleProof) -> String {
    let steps: Vec<Value> = bundle
        .proof
        .steps
        .iter()
        .map(|s| {
            json!({
                "edgePrefixHex": bytes_to_hex(&s.edge_prefix),
                "hasTerminal": s.has_terminal,
                "terminalHash": checksum_to_hex(&s.terminal_hash),
                "siblings": s.siblings.iter().map(sibling_to_value).collect::<Vec<_>>(),
            })
        })
        .collect();

    let mut obj = serde_json::Map::new();
    obj.insert("version".into(), json!(bundle.version));
    obj.insert("anchor".into(), anchor_to_value(&bundle.anchor));
    obj.insert("valueTag".into(), json!(bundle.value_tag as u32));
    obj.insert(
        "valueHex".into(),
        json!(if bundle.value_redacted {
            String::new()
        } else {
            bytes_to_hex(&bundle.value)
        }),
    );
    if bundle.value_redacted {
        obj.insert("valueRedacted".into(), json!(true));
        obj.insert("entryHash".into(), json!(checksum_to_hex(&bundle.entry_hash)));
    }
    obj.insert(
        "proof".into(),
        json!({
            "isInclusion": bundle.proof.is_inclusion,
            "emptyTree": bundle.proof.empty_tree,
            "singleEntry": bundle.proof.single_entry,
            "targetKeyHex": bytes_to_hex(&bundle.proof.target_key),
            "rootPrefixHex": bytes_to_hex(&bundle.proof.root_prefix),
            "witnessKeyHex": bytes_to_hex(&bundle.proof.witness_key),
            "witnessCoreHash": checksum_to_hex(&bundle.proof.witness_core_hash),
            "steps": steps,
        }),
    );
    Value::Object(obj).to_string()
}

pub fn anchored_range_proof_to_json(bundle: &AnchoredRangeProof) -> String {
    let entries: Vec<Value> = bundle
        .proof
        .entries
        .iter()
        .map(|e| {
            json!({
                "keyHex": bytes_to_hex(&e.key),
                "valueTag": e.value_tag as u32,
                "valueHex": if e.value_redacted { String::new() } else { bytes_to_hex(&e.value) },
                "valueRedacted": e.value_redacted,
                "entryHash": checksum_to_hex(&e.entry_hash),
            })
        })
        .collect();

    json!({
        "version": bundle.version,
        "anchor": anchor_to_value(&bundle.anchor),
        "proof": {
            "lowerKeyHex": bytes_to_hex(&bundle.proof.lower_key),
            "upperKeyHex": bytes_to_hex(&bundle.proof.upper_key),
            "limit": bundle.proof.limit,
            "emptyTree": bundle.proof.empty_tree,
            "singleEntry": bundle.proof.single_entry,
            "prunedRoot": bundle.proof.pruned_root,
            "hasMore": bundle.proof.has_more,
            "nextKeyHex": bytes_to_hex(&bundle.proof.next_key),
            "nextEntryHash": checksum_to_hex(&bundle.proof.next_entry_hash),
            "rootPrefixHex": bytes_to_hex(&bundle.proof.root_prefix),
            "rootCoreHash": checksum_to_hex(&bundle.proof.root_core_hash),
            "rootNode": bundle.proof.root_node.as_ref().map(range_node_to_value),
            "entries": entries,
        }
    })
    .to_string()
}

pub fn anchored_diff_proof_to_json(bundle: &AnchoredDiffProof) -> String {
    let mutations: Vec<Value> = bundle
        .proof
        .mutations
        .iter()
        .map(|m| {
            json!({
                "op": match m.op { DiffOp::Upsert => "upsert", DiffOp::Remove => "remove" },
                "keyHex": bytes_to_hex(&m.key),
                "valueTag": m.value_tag as u32,
                "valueHex": if m.value_redacted { String::new() } else { bytes_to_hex(&m.value) },
                "valueRedacted": m.value_redacted,
                "entryHash": checksum_to_hex(&m.entry_hash),
            })
        })
        .collect();

    json!({
        "version": bundle.version,
        "anchor": anchor_to_value(&bundle.anchor),
        "proof": {
            "preStateRoot": checksum_to_hex(&bundle.proof.pre_state_root),
            "preSkeleton": diff_node_to_value(&bundle.proof.pre_skeleton),
            "mutations": mutations,
        }
    })
    .to_string()
}
