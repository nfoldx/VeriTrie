use veritrie::{ArtRoot, CowArt, Merkleizer, SalConfig, SegmentAllocator, ValueTag};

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
