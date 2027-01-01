//! Reproducible COW snapshot branching, Merkle proof verification, and
//! `PinLane::ExitCritical` saturation benchmark for `nfoldx/veritrie`.
//!
//! Run with: `cargo run --release --example cow_branch_bench`

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::thread;
use std::time::Instant;
use veritrie::{
    AnchoredMerkleProof, ArtRoot, BlockHeaderAnchor, CowArt, Merkleizer, PinLane, PinnedStatePool,
    ValueTag, PROOF_VERSION,
};

fn percentile_us(sorted_ns: &[u64], pct: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
    sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1000.0
}

fn main() {
    let art = CowArt::new();
    let base_keys: usize = 2_000;
    let mut base_root = ArtRoot::empty();
    for i in 0..base_keys {
        let k = format!("state/record/{i:06}");
        let v = format!("seq={i};status=committed");
        base_root = art.upsert(&base_root, k.as_bytes(), v.as_bytes());
    }
    let base_hash = Merkleizer::compute_root(&base_root);

    // 1. O(1) speculative ArtRoot COW forking
    let fork_iters: usize = 50_000;
    let t0 = Instant::now();
    for _ in 0..fork_iters {
        let forked = base_root.clone();
        std::hint::black_box(forked);
    }
    let fork_ns = t0.elapsed().as_nanos() as f64 / fork_iters as f64;

    // 2. Speculative branch mutation + abort vs. commit + AnchoredDiffProof
    let branch_iters: usize = 2_000;
    let t1 = Instant::now();
    let mut winning_branch = base_root.clone();
    for i in 0..branch_iters {
        let k = format!("state/branch/{i:06}");
        let cand = art.upsert(&base_root, k.as_bytes(), b"speculative_commit");
        if i + 1 == branch_iters {
            winning_branch = cand;
        }
    }
    let branch_mutate_us = (t1.elapsed().as_nanos() as f64 / branch_iters as f64) / 1000.0;

    let t2 = Instant::now();
    let post_hash = Merkleizer::compute_root(&winning_branch);
    let anchor = BlockHeaderAnchor {
        block_num: 1,
        block_id: "00000001".into(),
        producer: "local".into(),
        state_root: post_hash,
        header_signature: String::new(),
    };
    let diff = Merkleizer::prove_diff_roots(&base_root, &winning_branch, anchor);
    let diff_proof_us = t2.elapsed().as_secs_f64() * 1e6;
    assert_eq!(diff.proof.pre_state_root, base_hash);
    assert_eq!(diff.proof.mutations.len(), 1);

    // 3. Offline Rust state_proof.v1 verification latency
    let target_key = b"state/record/001000";
    let target_val = b"seq=1000;status=committed".to_vec();
    let inc_proof = Merkleizer::prove_inclusion(&base_root, target_key);
    let anchored = AnchoredMerkleProof {
        version: PROOF_VERSION.to_string(),
        anchor: BlockHeaderAnchor {
            block_num: 1,
            block_id: "00000001".into(),
            producer: "local".into(),
            state_root: base_hash,
            header_signature: String::new(),
        },
        value_tag: ValueTag::Bytes,
        value: target_val,
        value_redacted: false,
        entry_hash: [0u8; 32],
        proof: inc_proof,
    };
    let verify_iters: usize = 10_000;
    let t3 = Instant::now();
    for _ in 0..verify_iters {
        let ok = Merkleizer::verify_state_proof(&anchored);
        debug_assert!(ok);
        std::hint::black_box(ok);
    }
    let verify_us = (t3.elapsed().as_nanos() as f64 / verify_iters as f64) / 1000.0;

    // 4. PinLane::ExitCritical latency under 100% saturated PinLane::Standard load
    let pool = PinnedStatePool::new(4, 2);
    let stop = Arc::new(AtomicBool::new(false));
    let std_ok = Arc::new(AtomicU64::new(0));
    let std_rej = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for _ in 0..6 {
        let pool_c = pool.clone();
        let root_c = base_root.clone();
        let stop_c = Arc::clone(&stop);
        let ok_c = Arc::clone(&std_ok);
        let rej_c = Arc::clone(&std_rej);
        workers.push(thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match pool_c.try_pin(root_c.clone(), PinLane::Standard) {
                    Some(h) => {
                        std::hint::black_box(h.root().len());
                        ok_c.fetch_add(1, Ordering::Relaxed);
                        drop(h);
                    }
                    None => {
                        rej_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    let exit_iters: usize = 2_000;
    let mut exit_ns = Vec::with_capacity(exit_iters);
    for _ in 0..exit_iters {
        let te = Instant::now();
        let handle = pool
            .try_pin(base_root.clone(), PinLane::ExitCritical)
            .expect("PinLane::ExitCritical must never be starved by Standard saturation");
        let proof = Merkleizer::prove_inclusion(handle.root(), target_key);
        debug_assert!(proof.is_inclusion);
        drop(handle);
        exit_ns.push(te.elapsed().as_nanos() as u64);
    }

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }

    exit_ns.sort_unstable();
    println!(
        "veritrie_cow_branch_bench: base_keys={base_keys} cow_fork={fork_ns:.1}ns branch_mutate={branch_mutate_us:.2}us diff_proof={diff_proof_us:.1}us verify_state_proof={verify_us:.2}us exit_critical_p50_us={:.2} p95_us={:.2} p99_us={:.2} std_ok={} std_rejected={}",
        percentile_us(&exit_ns, 0.50),
        percentile_us(&exit_ns, 0.95),
        percentile_us(&exit_ns, 0.99),
        std_ok.load(Ordering::Relaxed),
        std_rej.load(Ordering::Relaxed),
    );
}
