//! Rust `veritrie-proof-tool` emitting the exact 10-vector JSON proof bundle
//! verified by `muabase/tools/verify-merkle-proof.mjs`.

use veritrie::{
    anchored_diff_proof_to_json, anchored_proof_to_json, anchored_range_proof_to_json,
    checksum_to_hex, AnchoredMerkleProof, AnchoredRangeProof, ArtRoot, BlockHeaderAnchor, CowArt,
    Merkleizer, ValueTag, PROOF_VERSION, RANGE_PROOF_VERSION,
};

fn emit_vectors() {
    let art = CowArt::new();

    let mut child = ArtRoot::empty();
    child = art.upsert(&child, b"zakat/1", b"100000");
    child = art.upsert(&child, b"zakat/2", b"250000");
    let child_root = Merkleizer::compute_root(&child);

    let mut root = ArtRoot::empty();
    root = art.upsert(&root, b"receipt/0001", br#"{"amount":100000,"fee":0}"#);
    root = art.upsert(&root, b"receipt/0001/detail", br#"{"corridor":"TR"}"#);
    root = art.upsert(&root, b"receipt/0002", br#"{"amount":250000,"fee":0}"#);
    root = art.upsert_subtree(&root, b"subtree/zakat", child, child_root);
    let state_root = Merkleizer::compute_root(&root);

    let make_anchor = || BlockHeaderAnchor {
        block_num: 100,
        block_id: format!("00000064{}", &checksum_to_hex(&state_root)[8..]),
        producer: "qirim-ist-1".to_string(),
        state_root,
        header_signature: "SIG_K1_vector_100".to_string(),
    };

    // 1) Leaf inclusion
    let leaf_inc = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        value_tag: ValueTag::Bytes,
        value: art.get(&root, b"receipt/0002").unwrap(),
        value_redacted: false,
        entry_hash: [0u8; 32],
        proof: Merkleizer::prove_inclusion(&root, b"receipt/0002"),
    };

    // 2) Prefix-terminal inclusion
    let term_inc = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        value_tag: ValueTag::Bytes,
        value: art.get(&root, b"receipt/0001").unwrap(),
        value_redacted: false,
        entry_hash: [0u8; 32],
        proof: Merkleizer::prove_inclusion(&root, b"receipt/0001"),
    };

    // 3) Subtree inclusion
    let sub_inc = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        value_tag: ValueTag::Subtree,
        value: child_root.to_vec(),
        value_redacted: false,
        entry_hash: [0u8; 32],
        proof: Merkleizer::prove_inclusion(&root, b"subtree/zakat"),
    };

    // 4) Non-inclusion gap
    let absent = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        value_tag: ValueTag::Bytes,
        value: Vec::new(),
        value_redacted: false,
        entry_hash: [0u8; 32],
        proof: Merkleizer::prove_non_inclusion(&root, b"receipt/0003"),
    };

    // 5) Single-entry inclusion
    let solo = art.upsert(&ArtRoot::empty(), b"waqf/corpus", b"locked:1000000");
    let solo_root = Merkleizer::compute_root(&solo);
    let s_inc = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: BlockHeaderAnchor {
            block_num: 101,
            block_id: format!("00000065{}", &checksum_to_hex(&solo_root)[8..]),
            producer: "masjid-prod-1".to_string(),
            state_root: solo_root,
            header_signature: String::new(),
        },
        value_tag: ValueTag::Bytes,
        value: b"locked:1000000".to_vec(),
        value_redacted: false,
        entry_hash: [0u8; 32],
        proof: Merkleizer::prove_inclusion(&solo, b"waqf/corpus"),
    };

    // 6) Private-Edge redacted inclusion commitment
    let receipt_2_val = art.get(&root, b"receipt/0002").unwrap();
    let redacted_inc = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        value_tag: ValueTag::Bytes,
        value: Vec::new(),
        value_redacted: true,
        entry_hash: Merkleizer::hash_entry(b"receipt/0002", ValueTag::Bytes, &receipt_2_val),
        proof: Merkleizer::prove_inclusion(&root, b"receipt/0002"),
    };

    // 7) Complete ordered range proof over receipt/*
    let range_proof = AnchoredRangeProof {
        version: RANGE_PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        proof: Merkleizer::prove_range(&root, b"receipt/", b"receipt0", 0),
    };

    // 8) Paginated range proof with limit = 2
    let paginated_range = AnchoredRangeProof {
        version: RANGE_PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        proof: Merkleizer::prove_range(&root, b"receipt/", b"receipt0", 2),
    };

    // 9) Empty range proof over [receipt/0001a, receipt/0002)
    let empty_range = AnchoredRangeProof {
        version: RANGE_PROOF_VERSION.to_string(),
        anchor: make_anchor(),
        proof: Merkleizer::prove_range(&root, b"receipt/0001a", b"receipt/0002", 0),
    };

    // 10) Diff proof (pre_root -> post_root)
    let mut post_root = art.upsert(&root, b"receipt/0003", br#"{"amount":300000,"fee":0}"#);
    post_root = art.remove(&post_root, b"receipt/0001/detail").0;
    let post_state_root = Merkleizer::compute_root(&post_root);
    let diff_proof = Merkleizer::prove_diff_roots(
        &root,
        &post_root,
        BlockHeaderAnchor {
            block_num: 102,
            block_id: format!("00000066{}", &checksum_to_hex(&post_state_root)[8..]),
            producer: "qirim-ist-1".to_string(),
            state_root: post_state_root,
            header_signature: "SIG_K1_vector_102".to_string(),
        },
    );

    println!(
        "{{\"leafInclusion\":{},\"terminalInclusion\":{},\"subtreeInclusion\":{},\"nonInclusion\":{},\"singleEntryInclusion\":{},\"redactedInclusion\":{},\"rangeProof\":{},\"paginatedRangeProof\":{},\"emptyRangeProof\":{},\"diffProof\":{}}}",
        anchored_proof_to_json(&leaf_inc),
        anchored_proof_to_json(&term_inc),
        anchored_proof_to_json(&sub_inc),
        anchored_proof_to_json(&absent),
        anchored_proof_to_json(&s_inc),
        anchored_proof_to_json(&redacted_inc),
        anchored_range_proof_to_json(&range_proof),
        anchored_range_proof_to_json(&paginated_range),
        anchored_range_proof_to_json(&empty_range),
        anchored_diff_proof_to_json(&diff_proof),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--emit-vectors") {
        emit_vectors();
    } else {
        eprintln!("Usage: veritrie-proof-tool --emit-vectors");
        std::process::exit(2);
    }
}
