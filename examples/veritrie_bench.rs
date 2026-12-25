//! Reproducible throughput benchmark for Rust `nfoldx/veritrie` (COW-ART + Merkle proofs).
//! Run with: `cargo run --release --example veritrie_bench`

use std::time::Instant;
use veritrie::{ArtRoot, CowArt, Merkleizer};

fn main() {
    let art = CowArt::new();
    let n: usize = 2_000;
    let t0 = Instant::now();
    let mut root = ArtRoot::empty();
    for i in 0..n {
        let k = format!("account/{i:06}");
        let v = format!("{{\"balance\":{}}}", i * 100);
        root = art.upsert(&root, k.as_bytes(), v.as_bytes());
    }
    let upsert_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let state_root = Merkleizer::compute_root(&root);
    let root_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let proof = Merkleizer::prove_inclusion(&root, b"account/001000");
    let prove_ms = t2.elapsed().as_secs_f64() * 1000.0;

    println!(
        "veritrie_bench: n={n} upsert={upsert_ms:.2}ms compute_root={root_ms:.2}ms prove_inclusion={prove_ms:.2}ms steps={} root={:02x}{:02x}{:02x}{:02x}..",
        proof.steps.len(),
        state_root[0],
        state_root[1],
        state_root[2],
        state_root[3],
    );
}
