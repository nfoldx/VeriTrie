//! Profiling harness for Rust `nfoldx/veritrie` to evaluate whether C++20's
//! multi-lane SIMD SHA-256 and OS `mmap` DAX/PinnedStatePool are worth porting.
//! Run with: `cargo run --release --manifest-path veritrie/Cargo.toml --example veritrie_profile`

use sha2::{Digest, Sha256};
use std::time::Instant;
use veritrie::{
    ArtRoot, BlockHeaderAnchor, CowArt, DaxExtentBuilder, DaxExtentView, Merkleizer, PinLane,
    PinnedStatePool,
};

fn bench_merkle_and_dax(n: usize) {
    let art = CowArt::new();
    let t0 = Instant::now();
    let mut root = ArtRoot::empty();
    for i in 0..n {
        let k = format!("account/{i:08}");
        let v = format!("{{\"balance\":{},\"nonce\":{}}}", i * 100, i % 17);
        root = art.upsert(&root, k.as_bytes(), v.as_bytes());
    }
    let upsert_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let h0 = Merkleizer::compute_root(&root);
    let cold_root_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // 1 dirty key incremental root + diff proof
    let root_1 = art.upsert(&root, b"account/00001000", br#"{"balance":999999,"nonce":1}"#);
    let t2 = Instant::now();
    let h1 = Merkleizer::compute_root(&root_1);
    let inc1_us = t2.elapsed().as_secs_f64() * 1_000_000.0;

    let anchor1 = BlockHeaderAnchor {
        block_num: 1,
        block_id: "00000001".into(),
        producer: "p1".into(),
        state_root: h1,
        header_signature: String::new(),
    };
    let t2d = Instant::now();
    let _diff1 = Merkleizer::prove_diff_roots(&root, &root_1, anchor1);
    let diff1_us = t2d.elapsed().as_secs_f64() * 1_000_000.0;

    // 100 dirty keys incremental root + diff proof
    let mut root_100 = root.clone();
    for i in 0..100usize {
        let idx = (i * (n / 100)).min(n - 1);
        let k = format!("account/{idx:08}");
        let v = format!("{{\"balance\":{},\"nonce\":99}}", idx * 200);
        root_100 = art.upsert(&root_100, k.as_bytes(), v.as_bytes());
    }
    let t3 = Instant::now();
    let h100 = Merkleizer::compute_root(&root_100);
    let inc100_us = t3.elapsed().as_secs_f64() * 1_000_000.0;

    let anchor100 = BlockHeaderAnchor {
        block_num: 2,
        block_id: "00000002".into(),
        producer: "p1".into(),
        state_root: h100,
        header_signature: String::new(),
    };
    let t3d = Instant::now();
    let _diff100 = Merkleizer::prove_diff_roots(&root, &root_100, anchor100);
    let diff100_us = t3d.elapsed().as_secs_f64() * 1_000_000.0;

    // prove_inclusion (1,000 calls)
    let t4 = Instant::now();
    for i in 0..1000usize {
        let idx = (i * (n / 1000)).min(n - 1);
        let k = format!("account/{idx:08}");
        let _p = Merkleizer::prove_inclusion(&root, k.as_bytes());
    }
    let prove_inc_us = (t4.elapsed().as_secs_f64() * 1_000_000.0) / 1000.0;

    // DAX compaction + disk write + load (verify_crc=true vs false) + point lookups
    let t5 = Instant::now();
    let image = DaxExtentBuilder::compact_from_art_at_block(&root, 1);
    let compact_ms = t5.elapsed().as_secs_f64() * 1000.0;

    let tmp_path = std::env::temp_dir().join(format!("veritrie_profile_{n}.vdax"));
    let t5w = Instant::now();
    let _hdr = DaxExtentBuilder::write_atomic(&tmp_path, &root, 1, false).unwrap();
    let write_nosync_ms = t5w.elapsed().as_secs_f64() * 1000.0;

    let t5ws = Instant::now();
    let _hdr2 = DaxExtentBuilder::write_atomic(&tmp_path, &root, 1, true).unwrap();
    let write_sync_ms = t5ws.elapsed().as_secs_f64() * 1000.0;

    let t6a = Instant::now();
    let bytes_nocrc = DaxExtentBuilder::load_file(&tmp_path, false).unwrap();
    let load_nocrc_ms = t6a.elapsed().as_secs_f64() * 1000.0;

    let t6b = Instant::now();
    let bytes_crc = DaxExtentBuilder::load_file(&tmp_path, true).unwrap();
    let load_crc_ms = t6b.elapsed().as_secs_f64() * 1000.0;

    let t6p = Instant::now();
    let view = DaxExtentView::new(&bytes_nocrc);
    let reader = view.parse_extent(false).unwrap();
    let parse_only_us = t6p.elapsed().as_secs_f64() * 1_000_000.0;

    // 10,000 DAX point hits & Bloom misses
    let mut hits = 0usize;
    let t7 = Instant::now();
    for i in 0..10_000usize {
        let idx = i % n;
        let k = format!("account/{idx:08}");
        if reader.get(k.as_bytes()).is_some() {
            hits += 1;
        }
    }
    let dax_hit_ns = (t7.elapsed().as_secs_f64() * 1e9) / 10_000.0;

    let mut misses = 0usize;
    let t8 = Instant::now();
    for i in 0..10_000usize {
        let k = format!("missing/{i:08}");
        if reader.get(k.as_bytes()).is_none() {
            misses += 1;
        }
    }
    let dax_miss_ns = (t8.elapsed().as_secs_f64() * 1e9) / 10_000.0;

    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(bytes_crc.len(), image.len());
    assert_eq!(hits, 10_000);
    assert_eq!(misses, 10_000);
    assert_ne!(h0, [0u8; 32]);

    println!("=== N = {n} ===");
    println!("  upsert:              {upsert_ms:7.2} ms ({:.2} us/op)", upsert_ms * 1000.0 / n as f64);
    println!("  compute_root (cold): {cold_root_ms:7.2} ms");
    println!("  compute_root (1d):   {inc1_us:7.1} us | diff_proof(1d):   {diff1_us:7.1} us");
    println!("  compute_root (100d): {inc100_us:7.1} us | diff_proof(100d): {diff100_us:7.1} us");
    println!("  prove_inclusion:     {prove_inc_us:7.2} us/op");
    println!("  DAX image size:      {:.2} MiB ({} blocks)", image.len() as f64 / (1024.0 * 1024.0), reader.header().block_count);
    println!("  DAX compact (RAM):   {compact_ms:7.2} ms | write(nosync): {write_nosync_ms:6.2} ms | write(sync): {write_sync_ms:6.2} ms");
    println!("  DAX load (no CRC):   {load_nocrc_ms:7.2} ms | load (+CRC32): {load_crc_ms:6.2} ms | parse_only: {parse_only_us:6.1} us");
    println!("  DAX get (hit):       {dax_hit_ns:7.0} ns/op | get (Bloom miss): {dax_miss_ns:6.0} ns/op");
}

fn bench_chunked_sha256(size_mib: usize) {
    let total = size_mib * 1024 * 1024;
    let buf: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let chunk_size = 64 * 1024;

    // 1-thread chunked SHA-256 (uses SHA-NI via sha2 cpufeatures on Zen2/IceLake+)
    let t0 = Instant::now();
    let mut leaves_1 = Vec::with_capacity(total / chunk_size);
    for ch in buf.chunks(chunk_size) {
        leaves_1.push(Sha256::digest(ch));
    }
    let dt1 = t0.elapsed().as_secs_f64();

    // 4-thread chunked SHA-256 via std::thread::scope (zero external deps)
    let t1 = Instant::now();
    let chunks: Vec<&[u8]> = buf.chunks(chunk_size).collect();
    let per_worker = chunks.len().div_ceil(4);
    let mut leaves_4 = Vec::with_capacity(chunks.len());
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for slice in chunks.chunks(per_worker) {
            handles.push(s.spawn(move || {
                slice.iter().map(Sha256::digest).collect::<Vec<_>>()
            }));
        }
        for h in handles {
            leaves_4.extend(h.join().unwrap());
        }
    });
    let dt4 = t1.elapsed().as_secs_f64();
    assert_eq!(leaves_1, leaves_4);

    println!(
        "=== Chunked SHA-256 ({size_mib} MiB, 64 KiB chunks) ===\n  1-thread: {:.2} ms ({:.0} MiB/s)\n  4-thread: {:.2} ms ({:.0} MiB/s) [speedup {:.2}x]",
        dt1 * 1000.0,
        size_mib as f64 / dt1,
        dt4 * 1000.0,
        size_mib as f64 / dt4,
        dt1 / dt4,
    );
}

fn bench_pinned_pool() {
    let pool = PinnedStatePool::new(64, 16);
    let root = ArtRoot::empty();
    let iters = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let h = pool.try_pin(root.clone(), PinLane::ExitCritical).unwrap();
        drop(h);
    }
    let ns = (t0.elapsed().as_secs_f64() * 1e9) / iters as f64;
    println!("=== PinnedStatePool (ExitCritical try_pin + drop) ===\n  {ns:.1} ns/op ({iters} iters)");
}

fn main() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    println!(
        "CPU ISA: sha-ni={} avx2={} sse4.1={}",
        std::arch::is_x86_feature_detected!("sha"),
        std::arch::is_x86_feature_detected!("avx2"),
        std::arch::is_x86_feature_detected!("sse4.1"),
    );

    bench_merkle_and_dax(10_000);
    bench_merkle_and_dax(50_000);
    bench_chunked_sha256(8);
    bench_chunked_sha256(32);
    bench_pinned_pool();
}
