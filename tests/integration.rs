#[cfg(feature = "veripack")]
use veritrie::ValueTag;
use veritrie::{ArtRoot, CowArt, Merkleizer, SalConfig, SegmentAllocator};

#[cfg(feature = "veripack")]
#[test]
fn veripack_leaf_roundtrip_and_merkle_root_determinism() {
    let art = CowArt::new();
    let mut r = ArtRoot::empty();
    let amount: u128 = 123_456_789_012_345_678_901u128;
    r = art.upsert_veripack(&r, b"balance/alice", &amount);
    assert_eq!(art.get_veripack::<u128>(&r, b"balance/alice"), Some(Ok(amount)));

    let root1 = Merkleizer::compute_root(&r);
    let root2 = Merkleizer::compute_root(&r);
    assert_eq!(root1, root2);
    assert_ne!(root1, [0u8; 32]);
    let eh = Merkleizer::hash_entry(b"balance/alice", ValueTag::Bytes, &art.get(&r, b"balance/alice").unwrap());
    assert_ne!(eh, [0u8; 32]);
}

#[test]
fn sal_cold_tier_spillover_and_read_back() {
    let dir = std::env::temp_dir().join(format!("veritrie_cold_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut sal = SegmentAllocator::open(
        &dir,
        SalConfig {
            segment_bytes: 4096,
            hot_segment_cap: 2,
        },
    )
    .unwrap();
    let payload = vec![0xab; 2000];
    let a0 = sal.append(&payload).unwrap();
    let _a1 = sal.append(&payload).unwrap();
    let _a2 = sal.append(&payload).unwrap();
    let _a3 = sal.append(&payload).unwrap();
    let _a4 = sal.append(&payload).unwrap();
    let stats = sal.cold_stats();
    assert!(stats.cold_segments >= 1, "expected at least one cold spillover segment");
    assert!(stats.cold_bytes >= 4096);
    assert_eq!(sal.read(a0).unwrap(), payload);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cow_patricia_prefix_keys_remove_collapse_and_snapshot_isolation() {
    let art = CowArt::new();
    let r0 = ArtRoot::empty();
    assert_eq!(Merkleizer::compute_root(&r0), [0u8; 32]);

    // Insert prefix chains and sibling branches (exercises all Split/Leaf/Terminal cases)
    let keys: &[(&[u8], &[u8])] = &[
        (b"a", b"1"),
        (b"ab", b"2"),
        (b"abc", b"3"),
        (b"abd", b"4"),
        (b"b", b"5"),
        (b"ba", b"6"),
        (b"", b"0"),
    ];
    let mut r = r0.clone();
    for (k, v) in keys {
        r = art.upsert(&r, k, v);
    }
    assert_eq!(r.len(), keys.len());
    // Lexicographical iteration order
    let collected: Vec<Vec<u8>> = r.iter().map(|(k, _)| k.to_vec()).collect();
    let mut expected: Vec<Vec<u8>> = keys.iter().map(|(k, _)| k.to_vec()).collect();
    expected.sort();
    assert_eq!(collected, expected);

    // Snapshot isolation: mutating r_next must not alter r or its root hash
    let root_before = Merkleizer::compute_root(&r);
    let r_updated = art.upsert(&r, b"ab", b"22");
    assert_eq!(art.get(&r, b"ab"), Some(b"2".to_vec()));
    assert_eq!(art.get(&r_updated, b"ab"), Some(b"22".to_vec()));
    assert_eq!(Merkleizer::compute_root(&r), root_before);
    assert_ne!(Merkleizer::compute_root(&r_updated), root_before);

    // Remove keys one by one back to empty (exercises terminal removal & split collapse)
    let mut cur = r_updated.clone();
    for (k, _) in keys {
        let (next, removed) = art.remove(&cur, k);
        assert!(removed, "expected removal of {:?}", k);
        assert_eq!(art.get(&next, k), None);
        // Removing again is a no-op
        let (again, removed2) = art.remove(&next, k);
        assert!(!removed2);
        assert_eq!(again, next);
        cur = next;
    }
    assert!(cur.is_empty());
    assert_eq!(cur.len(), 0);
    assert_eq!(Merkleizer::compute_root(&cur), [0u8; 32]);

    // Re-inserting in reverse order produces the exact same canonical Merkle root
    let mut r_rev = ArtRoot::empty();
    for (k, v) in keys.iter().rev() {
        r_rev = art.upsert(&r_rev, k, v);
    }
    assert_eq!(Merkleizer::compute_root(&r_rev), root_before);
    assert_eq!(r_rev, r);

    // Proofs on prefix-heavy tree
    let inc = Merkleizer::prove_inclusion(&r, b"ab");
    assert!(inc.is_inclusion);
    let non_inc = Merkleizer::prove_non_inclusion(&r, b"abe");
    assert!(!non_inc.is_inclusion);
    let range = Merkleizer::prove_range(&r, b"a", b"b", 2);
    assert_eq!(range.entries.len(), 2);
    assert!(range.has_more);
    assert_eq!(range.next_key, b"abc");

    let anchor = veritrie::BlockHeaderAnchor {
        block_num: 1,
        block_id: "00000001".into(),
        producer: "p1".into(),
        state_root: Merkleizer::compute_root(&r_updated),
        header_signature: String::new(),
    };
    let diff = Merkleizer::prove_diff_roots(&r, &r_updated, anchor);
    assert_eq!(diff.proof.pre_state_root, root_before);
    assert_eq!(diff.proof.mutations.len(), 1);
    assert_eq!(diff.proof.mutations[0].key, b"ab");
}

#[test]
fn chunked_sha256_root_single_and_multi_thread_are_bit_identical() {
    let payload: Vec<u8> = (0usize..(1024 * 1024))
        .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
        .collect();
    let r1 = veritrie::chunked_sha256_root(&payload, 64 * 1024, 1);
    let r4 = veritrie::chunked_sha256_root(&payload, 64 * 1024, 4);
    assert_eq!(r1, r4);
    assert_ne!(r1, [0u8; 32]);
    let empty = veritrie::chunked_sha256_root(&[], 64 * 1024, 4);
    assert_ne!(empty, r1);
}
