# VeriTrie (`nfoldx/veritrie`)

**VeriTrie** is `nfoldx`'s Verifiable Core hermetic, ordered, copy-on-write verifiable storage engine with a **Rust-native crate** (`Cargo.toml`, `src/`, `fuzz/`, `examples/`) and bit-for-bit cryptographic parity with the C++20 reference implementation (`include/`, `src/*.cpp`, `test/`).

## Rust-Native Crate (`nfoldx/veritrie`)

- **Core Modules (`src/`):**
  - `cow_art.rs` — Copy-on-Write persistent `CowArt` / `ArtRoot` with subtree references and `VeriPack` leaf helpers (`upsert_veripack` / `get_veripack`).
  - `sal.rs` — Append-only `SegmentAllocator` with `segments.cold` spillover and **all `unsafe` primitives isolated in `sal::raw`** (verified with 0 UB under `cargo +nightly miri test` and fuzzed via `fuzz/fuzz_targets/sal_raw.rs`).
  - `dwal.rs` — Durable Write-Ahead Log (`DwalEngine`) with IEEE-CRC32 framing, atomic `group_commit`, and torn-tail crash recovery.
  - `dax_extent.rs` — Zero-copy bounds-checked `DaxExtentView`.
  - `pinned_handle.rs` — Disjoint-lane `PinnedStatePool` (`Standard` vs. `ExitCritical`) ensuring depositor exits remain unstarved under `FROZEN_SHORTFALL`/`FROZEN_STALE`.
  - `merkle.rs` & `proof_json.rs` — Offline-verifiable `veritrie.state_proof.v1` (inclusion, non-inclusion, Private-Edge `valueRedacted`), `veritrie.range_proof.v1`, and `veritrie.diff_proof.v1` using domain tags `0x01`/`0x02`/`0x03` and `sha2` hardware intrinsics.
  - `src/bin/veritrie_proof_tool.rs` — Emits the 10-vector JSON proof bundle verified live by `muabase/tools/test-verify-merkle-proof.mjs`.

### Rust Verification, Miri, Fuzz & Benchmark

```bash
cargo test
cargo +nightly miri test -- sal::tests dax_extent::tests pinned_handle::tests
cargo +nightly fuzz list
cargo run --release --example veritrie_bench
```

---

## C++20 Reference Architecture

**VeriTrie** is built from four composable layers:

1. **SAL (`sal.hpp`)** — Segment allocator over demand-paged `mmap` hot segments with `64M` virtual object slots (`MAP_NORESERVE`), explicit per-slot generation counters, `O(1)` `free_bitmap` 16-slot cacheline-group co-location, bounded-memory 2-generation × 16-stripe epoch reclamation (`HotReadGuard`), `hot_cache_budget_bytes` spilling sealed segments to `segments.cold` via **16-lane striped `io_uring` cold readers** (`AsyncColdReader` / `pread` + `1/N^2` MFU promotion), and unlinked `/tmp` ephemeral cold spill (`ephemeral_cold_file`) for `ReadOnly` opens.
2. **COW-ART, TxSession & Pinned Handles (`cow_art.hpp`, `tx_session.hpp`, `pinned_handle.hpp`)** — Adaptive Radix Tree with path-compressed inner nodes, packed `BTreeLeaf` buckets, multi-slot `ValueTag::Subtree` references, `O(log N)` structural `splice_range` / `remove_range` / `is_equal_range`, ordered cursor ops (`lower_bound`, `less_than`, `max_with_prefix`), abort-safe `TxSession` SAL garbage draining, persistent caller-participating `WaveWorkerPool` in `execute_parallel_batch`, and pooled speculative `PinnedStatePool` / `PinnedStateHandle` arenas with hard per-connection quotas and `StreamPriority::ExitCritical` isolation.
3. **DWAL, Merkleizer & Chunked Snapshots (`dwal.hpp`, `proof.hpp`, `chunked_merkle.hpp`, `merkle_verify.cpp`, `proof_json.cpp`)** — Buffered RW/RO overlay with IEEE-CRC32 WAL group commit coalescing `::fdatasync` outside state locks (`LeaderFollower`), generation-safe `(PtrAddress, slot_generation, path_hash, path_len)` Merkle memoization, three offline-verifiable SHA-256 proof schemas (domain tags `0x01`/`0x02`/`0x03`: `veritrie.state_proof.v1` including Private-Edge `valueRedacted` commitments, `veritrie.range_proof.v1` omission-resistant ordered completeness + pagination, and `veritrie.diff_proof.v1` sparse `Opaque`-skeleton state transitions), thread-local OpenSSL `EVP_MD_CTX` hashing, and size-gated (`>= 512 KiB`, `<= 40%` dirty) runtime-dispatched AVX2 8-lane chunked Merkle snapshots (`compute_snapshot_manifest`, `plan_snapshot_delta`).
4. **Store, DAX Extents, Modes & Realtime (`store.hpp`, `dax_extent.hpp`, `node_mode.hpp`, `realtime_bus.hpp`, `live_sql.hpp`)** — Exclusive `veritrie.lock` (`flock`) writer coordination, `veritrie.ckpt` fast tail recovery, persistent `veritrie.log` DAG checkpointing, `auto_compact_bytes` + `Store::compact()`, **contiguous-arena `Delta` overlays** with byte quotas and `Mark` save/restore, **finalized-epoch (`>= 100` epochs) read-only `4 KiB`-aligned `DaxExtentView` snapshots** pinning `Merkleizer` roots, `Dev`/`Anchored` (durable `SyncPolicy::Flush` default)/`Witnessed`/`Federated` node runtimes, and `RealtimeEventBus::publish_diff_commit` SSE/WS + `muabase.live_sql.v1` query/delta fan-out.

VeriTrie is deliberately **hermetic**: zero `#include <psibase/...>`, zero `#include <psio/...>`, and zero chain-domain logic reside in `libraries/veritrie`.

```mermaid
flowchart LR
    WriteTx["Speculative / Write Overlay"] -->|"O(1) abort or export"| PinnedArena["PinnedStatePool (ExitCritical Priority)"]
    WriteTx -->|"Contiguous Arena Delta"| StoreEngine["Store & DWAL (Lockless fdatasync Coalesce)"]
    StoreEngine -->|"Hot 4 MiB mmap Segments"| CowArtTier["COW-ART Active Tier & WaveWorkerPool"]
    CowArtTier -->|"Sealed Spill to segments.cold"| ColdLanes["SAL 16-Lane Striped io_uring Reader"]
    CowArtTier -->|"Finalized >= 100 Epochs"| DaxTier["DaxExtentView (4 KiB Read-Only mmap)"]
    CowArtTier -->|"State, Range & Diff Proofs"| MerkleSuite["Merkleizer + Chunked Snapshot (>= 512 KiB)"]
    StoreEngine -->|"Anchored ChangeSet Diffs"| EventBus["RealtimeEventBus & muabase.live_sql.v1"]
```

---

## Improvements Over Legacy Triedent

- **Path-compressed ART vs. fixed 64-way `mmap` trie tiers:** Triedent stored nodes in a fixed 4-tier ring (`hot`/`warm`/`cool`/`cold`) with 64-way branching that amplified storage on long structured keys (accounts, indices, prefixes). VeriTrie compresses shared prefixes in `ArtInner`, packs small subtrees into `BTreeLeaf`, and bounds hot RAM via `hot_cache_budget_bytes` spilling sealed segments to `segments.cold`.
- **RLIMIT-bounded striped `io_uring` cold reads & leader-follower WAL sync:** Shards `AsyncColdReader` across up to 16 independent `io_uring` mutex stripes bounded by `RLIMIT_NOFILE`/`RLIMIT_MEMLOCK` so cold-demoted reads scale cleanly without exhausting container quotas, and coalesces `::fdatasync` calls across concurrent writers outside `RootSlot::mtx`, `wal_mtx`, and `state_mtx`.
- **Bounded memory reclamation & `ExitCritical` speculative previews:** Replaced ad-hoc unpinned buffers with 2-generation × 16-stripe `HotReadGuard` epochs, draining deferred SAL garbage automatically on aborted `TxSession` / `abort_frame()` scopes while backing `psinode`'s `POST /api/<service>/preview/<method>` (`muabase.intent.v1`) with pooled `PinnedStatePool` mmap arenas (`StreamPriority::ExitCritical` shielded via `evict_standard_under_pressure` under `FROZEN_SHORTFALL` pressure).
- **Contiguous `Delta` arena overlays & persistent worker pools:** Pushes speculative byte-metered write buffering (`DeltaQuotaExceeded`, nested `Mark` rollbacks) onto a single contiguous buffer below `psibase::Database`, reuses a caller-participating `WaveWorkerPool` across `execute_parallel_batch` waves, and coalesces per-block `set_top_root` syncs in `Flush`/`None` modes while persisting `writeRevision()` immediately under `SyncPolicy::Full` (`Federated`).
- **Tiered read-only DAX extents & gated SIMD chunked snapshots:** Compacts finalized epochs (`>= 100` epochs old, optionally automated in `psinode` via `--database-dax-archive`) into zero-copy `4 KiB`-aligned `DaxExtentView` files (`v2` superblock anchoring `Merkleizer` state roots + Bloom + binary block fence index), while gating x86-64 runtime AVX2 (8-lane) and ARM64 NEON (4-lane) chunked Merkle hashing strictly at `>= 512 KiB` and `<= 40%` dirty chunks.
- **Private-by-default live SQL, bounded `MerklePool` & guarded gateways:** `psibase::SharedDatabase` (`computeStateRoot`, `proveState`, `proveRange`, `proveDiff`, `archiveFinalizedExtent`) shards proof contexts across hardware-bounded stripes (`<= 65,536` memo entries/stripe). `psinode` enforces private-by-default `TableAccessGate` (`HTTP 403` unless opted into `--public-table`) with read-only `DbMode::rpc()` Wasm `view()` execution and deterministic `ORDER BY` on `POST /api/<service>/sql`, restricts unsigned `/api/<service>/action/<method>` dispatch to `Dev` mode, and skips `onCommit` `proveDiff` work whenever `RealtimeEventBus` has zero subscribers.
- **Exclusive writer safety, fast checkpoint tails & self-healing compaction:** `veritrie.lock` (`flock`) prevents concurrent multi-process corruption; `veritrie.ckpt` accelerates reopen tail replay; `veritrie.log` deduplicates shared DAG nodes across commits, truncates torn crash tails on `ReadWrite` open (rejecting corrupt tails on `ReadOnly`), and compacts unreachable history via `Store::compact()` or `auto_compact_bytes` (default `256 MiB` in `psinode`).

---

## Credibly Neutral Engineering Trade-Offs

| Dimension | VeriTrie (in-tree) | PsiTri (upstream psibase direction) | LMDB / MDBX | SQLite |
| :--- | :--- | :--- | :--- | :--- |
| **Data Model & Cursors** | Ordered byte-key ART + multi-root `Subtree` pointers | Ordered copy-on-write B+-tree + multi-root trie | Ordered B+-tree named sub-DBs | Relational tables / B-tree |
| **Verifiable State Proofs** | Native (`veritrie.state_proof.v1` incl. Private-Edge `valueRedacted`, `range_proof.v1`, `diff_proof.v1`) | Designed around native trie hashing | None built-in | None built-in |
| **RAM vs. >100 GB Cold State** | **Trade-off:** `hot_cache_budget_bytes` spills sealed segments to `segments.cold` (`16-lane io_uring`/`pread` + MFU promotion), and finalized `>= 100`-epoch snapshots compact to `DaxExtentView` read-only extents; `MAP_NORESERVE` control/generation tables for active segments still scale with active object count compared to pure disk page-tree engines | Disk-paged block allocator supports multi-hundred-GB databases natively from disk pages | Zero-copy OS file mmap scales past RAM when IO-bound, fragile under cross-process write locking | Mature file-backed page cache |
| **Write Concurrency & Footprints** | Wait-free readers (`ArtRoot` snapshots + `HotReadGuard`), contiguous `Delta`, `PinnedStatePool`, leader-follower DWAL coalescing, and persistent `WaveWorkerPool` parallel batches | Single-writer / multi-reader MVCC | Single writer / lock-free readers | File/WAL lock; SQL overhead |
| **Operational Modes** | Single binary defaults to durable `Anchored` (`SyncPolicy::Flush`, `64 MiB` Delta quota, `256 MiB` auto-compact) alongside `Dev`, `Witnessed`, and `Federated` (`3f+1`) modes with exclusive `veritrie.lock` | Consensus-coupled chain store | Embedded library only | Embedded library only |

**Bottom line:** Choose **VeriTrie** when ordered snapshot isolation, bounded delta metering, pooled client speculative handles, deterministic wave-parallel batches, multi-root composition, zero-copy historical DAX extents, and compact offline-verifiable point/range/diff Merkle proofs are primary requirements. Pure disk-resident page-tree engines still win on minimal startup metadata footprint for cold multi-terabyte mutable stores where control-slot virtual tables would consume significant metadata RAM.

---

## Hermetic Incubation Guidance for Upstream `psibase` Refactorings

If evaluating large upstream `psibase` shifts, apply the same **hermetic in-tree incubation** discipline used for `VeriTrie`:

1. **`PSSZ` replacing Fracpack across ~569 files (`psibase` #2251): Defer.**
   Fracpack is woven into Muabase's compiled Wasm services, client `psio` types, `rust/muabase_core`, `sdk/headless-sdk`, and schema validators (`node --test tools/test-*.mjs`). Adopting `#2251` wholesale adds massive churn with little safety or throughput benefit over optimizing storage and execution behind stable boundaries. If serialization work is ever pursued, incubate `libraries/pssz` standalone without altering protocol ABIs first.
2. **`psizam` + forked Wasmtime replacing `eos-vm` (`psibase` #2249): Prefer stock `libwasmtime` behind `psibase::ExecutionContext`.**
   Keep `eos-vm` today for deterministic execution parity across `psitest` and production nodes. If native JIT execution performance is needed later, incubate a hermetic backend against upstream `libwasmtime` (avoiding a long-lived compiler fork unless deterministic instruction-counting gaps cannot be closed cleanly) behind `ExecutionContext`, gating rollout on bit-for-bit differential parity against all `eos-vm` service suites.

---

## Build, Test & Benchmark

```bash
cmake -G Ninja -S libraries/veritrie -B build-native -DCMAKE_BUILD_TYPE=Release -DVERITRIE_BUILD_BENCH=ON
cmake --build build-native -j
ctest --test-dir build-native --output-on-failure

./build-native/workstream_eval_bench --self-test
./build-native/workstream_eval_bench --ws all
./build-native/veritrie_bench --fast --json
./build-native/realtime_fanout_bench --fast --json
./build-native/veritrie-proof-tool --emit-vectors
```
