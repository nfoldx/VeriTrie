# VeriTrie (`nfoldx/VeriTrie`)

[![crates.io](https://img.shields.io/crates/v/veritrie)](https://crates.io/crates/veritrie)
[![docs.rs](https://img.shields.io/docsrs/veritrie)](https://docs.rs/veritrie)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

**VeriTrie** is `nfoldx`'s Verifiable Core hermetic, ordered, copy-on-write verifiable storage engine written in **100% Rust** (`Cargo.toml`, `src/`, `fuzz/`, `examples/`, `tests/`).

## Install

```bash
cargo add veritrie
```

## Core Modules (`src/`)

- **`cow_art.rs`** — Copy-on-Write persistent `CowArt` / `ArtRoot` with `O(1)` immutable snapshot forking, path-compressed prefix nodes, lazy `OnceLock` Merkle hash memoization, subtree values, and optional `VeriPack` leaf helpers (`upsert_veripack` / `get_veripack`).
- **`delta.rs`** — Byte-metered speculative write overlay (`DeltaOverlay`) with hard `DeltaError::QuotaExceeded` enforcement, nested `DeltaMark` save/rollback, overlay-aware point reads, and atomic `commit_to`.
- **`sal.rs`** — Append-only `SegmentAllocator` with `segments.cold` spillover, cached lockless positional `pread` (`FileExt::read_exact_at`) cold reads, refcounted deferred segment reclamation, and **all `unsafe` primitives isolated in `sal::raw`** (verified with 0 UB under `cargo +nightly miri test` and fuzzed via `fuzz/fuzz_targets/sal_raw.rs`).
- **`dwal.rs`** — Durable Write-Ahead Log (`DwalEngine`) with IEEE-CRC32 framing, atomic `group_commit`, and torn-tail crash recovery.
- **`dax_extent.rs`** — Zero-copy bounds-checked `DaxExtentView` read-only archival extents with Bloom filters and CRC verification.
- **`pinned_handle.rs`** — Disjoint-lane `PinnedStatePool` (`PinLane::Standard` vs. `PinLane::ExitCritical`) ensuring critical exits and proof reads remain unstarved under 100% `Standard` saturation.
- **`merkle.rs` & `proof_json.rs`** — Complete offline-verifiable prover **and** Rust-native verifier triad (`Merkleizer::verify_state_proof`, `verify_range_proof`, `verify_diff_proof`) for `veritrie.state_proof.v1` (inclusion, non-inclusion, Private-Edge `valueRedacted`), `veritrie.range_proof.v1`, and `veritrie.diff_proof.v1` (with `O(1)` prefix-split/collapse diff fast paths) using domain tags `0x01`/`0x02`/`0x03`, plus parallel `chunked_sha256_root`.
- **`src/bin/veritrie_proof_tool.rs`** — Emits the 10-vector JSON proof bundle verified live by `muabase/tools/test-verify-merkle-proof.mjs`.

```mermaid
flowchart LR
    Overlay["DeltaOverlay (Byte Quota + Nested Marks)"] -->|"Atomic commit_to"| CowArt["CowArt / ArtRoot (O(1) COW Fork + OnceLock Hashes)"]
    CowArt -->|"Disjoint Lane Pin"| Pool["PinnedStatePool (Standard vs. ExitCritical)"]
    CowArt -->|"Durable Group Commit"| DWAL["DwalEngine (CRC32 + Torn-Tail Recovery)"]
    CowArt -->|"Cold Spill + Positional pread"| SAL["SegmentAllocator (sal::raw Miri-Audited)"]
    CowArt -->|"Finalized Archive"| DAX["DaxExtentView (Bounds-Checked Read-Only)"]
    CowArt -->|"Prover & Offline Verifier Triad"| Merkle["Merkleizer (state_proof / range_proof / diff_proof v1)"]
```

## Verification, Miri, Fuzz & Benchmarks

```bash
cargo test --no-default-features
cargo test
cargo +nightly miri test -- sal::tests dax_extent::tests pinned_handle::tests
cargo +nightly fuzz list
cargo run --release --example veritrie_bench
cargo run --release --example cow_branch_bench
```

## Position in the nFold Verifiable Core

**VeriTrie** is the storage and cryptographic proof pillar of the [`nfoldx`](https://github.com/nfoldx) Verifiable Core, composed alongside two hermetic sibling primitives inside [`nfoldx/muabase`](https://github.com/nfoldx/muabase) (`muanode`):

- **[`nfoldx/VeriPack`](https://github.com/nfoldx/VeriPack):** Canonical, float-free wire/storage codec, `hash_tree_root`, and deduplicated `RedactedMultiproof` selective disclosure (`veripack.schema.v1`).
- **[`nfoldx/VeriVM`](https://github.com/nfoldx/VeriVM):** Deterministic, float-free metered Wasm runtime wrapping stock `wasmtime` (fast path) and stock `wasmi` (fraud-proof oracle) with matching `Standard` / `ExitCritical` `LanePool` isolation.
- **Outer Trust Tiers (`mua-*`):** `muanode` streams `veritrie.state_proof.v1` and `veritrie.diff_proof.v1` out to `mua-watch` (Falsifiable), `mua-attest` (Attested), `mua-replica` (Auditable), and `mua-edge` (Async/Opaque)—preserving continuous verifiability from `dev` through `anchored`, `witnessed`, and `federated` modes.

VeriTrie remains **100% hermetic**: zero coupling to `psibase`, `psio`, `verivm`, or application-domain logic.
