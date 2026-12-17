# VeriTrie (`libraries/veritrie`)

**VeriTrie** is Muabase's hermetic, ordered, copy-on-write verifiable storage engine built from four composable layers:

1. **SAL (`sal.hpp`)** — Segment allocator over demand-paged `mmap` hot segments with `64M` virtual object slots (`MAP_NORESERVE`), explicit per-slot generation counters, `O(1)` `free_bitmap` 16-slot cacheline-group co-location, bounded-memory 2-generation × 16-stripe epoch reclamation (`HotReadGuard`), `hot_cache_budget_bytes` spilling sealed segments to `segments.cold` (`io_uring` / `pread` + `1/N^2` MFU promotion), and unlinked `/tmp` ephemeral cold spill (`ephemeral_cold_file`) for `ReadOnly` opens.
2. **COW-ART (`cow_art.hpp`)** — Adaptive Radix Tree with path-compressed inner nodes, packed `BTreeLeaf` buckets, multi-slot `ValueTag::Subtree` references, `O(log N)` structural `splice_range` / `remove_range` / `is_equal_range`, and ordered cursor ops (`lower_bound`, `less_than`, `max_with_prefix`).
3. **DWAL + Merkleizer + TxSession (`dwal.hpp`, `proof.hpp`, `tx_session.hpp`, `merkle_verify.cpp`, `proof_json.cpp`)** — Buffered RW/RO overlay with IEEE-CRC32 WAL group commit, generation-safe `(PtrAddress, slot_generation, path_hash, path_len)` Merkle memoization, three offline-verifiable SHA-256 proof schemas (domain tags `0x01`/`0x02`/`0x03`: `veritrie.state_proof.v1` including 3-Zone `valueRedacted` commitments, `veritrie.range_proof.v1` omission-resistant ordered completeness + pagination, and `veritrie.diff_proof.v1` sparse `Opaque`-skeleton state transitions), thread-local OpenSSL `EVP_MD_CTX` hashing, and deterministic Block-STM-style wave-parallel `execute_parallel_batch`.
4. **Store + Modes + Realtime (`store.hpp`, `node_mode.hpp`, `realtime_bus.hpp`, `live_sql.hpp`)** — Exclusive `veritrie.lock` (`flock`) writer coordination, `veritrie.ckpt` fast tail recovery, persistent `veritrie.log` DAG checkpointing, `auto_compact_bytes` + `Store::compact()`, isolated `Delta` transaction overlays with byte quotas and `Mark` save/restore, `Standalone`/`Anchor`/`Bft` node runtimes, and `RealtimeEventBus::publish_diff_commit` SSE/WS + `muabase.live_sql.v1` query/delta fan-out.

VeriTrie is deliberately **hermetic**: zero `#include <psibase/...>`, zero `#include <psio/...>`, and zero chain-domain logic reside in `libraries/veritrie`.

---

## Improvements Over Legacy Triedent

- **Path-compressed ART vs. fixed 64-way `mmap` trie tiers:** Triedent stored nodes in a fixed 4-tier ring (`hot`/`warm`/`cool`/`cold`) with 64-way branching that amplified storage on long structured keys (accounts, indices, prefixes). VeriTrie compresses shared prefixes in `ArtInner`, packs small subtrees into `BTreeLeaf`, and bounds hot RAM via `hot_cache_budget_bytes` spilling sealed segments to `segments.cold`.
- **Bounded memory reclamation without stop-the-world stalls:** Replaced ad-hoc unpinned buffers with 2-generation × 16-stripe `HotReadGuard` epochs, reclaiming or demoting sealed segments immediately after draining one read generation.
- **Native byte-metered `Delta` overlays & deterministic parallel batches:** Pushes write buffering, quota enforcement (`DeltaQuotaExceeded`), and nested savepoint rollbacks cleanly below `psibase::Database`, while `execute_parallel_batch` speculatively executes disjoint transactions across threads with exact sequential conflict validation and deterministic root equivalence.
- **Built-in `O(log N)` proof suite (`state_proof.v1`, `range_proof.v1`, `diff_proof.v1`):** `psibase::SharedDatabase` (`computeStateRoot`, `proveState`, `proveRange`) and `psinode` (`POST /native/proof/state`) serve direct `O(log N)` point, 3-Zone redacted, paginated ordered-range, and incremental diff proofs without table scans.
- **Exclusive writer safety, fast checkpoint tails & self-healing compaction:** `veritrie.lock` (`flock`) prevents concurrent multi-process corruption; `veritrie.ckpt` accelerates reopen tail replay; `veritrie.log` deduplicates shared DAG nodes across commits, truncates torn crash tails on `ReadWrite` open (rejecting corrupt tails on `ReadOnly`), and compacts unreachable history via `Store::compact()` or `auto_compact_bytes`.

---

## Credibly Neutral Engineering Trade-Offs

| Dimension | VeriTrie (in-tree) | PsiTri (upstream psibase direction) | LMDB / MDBX | SQLite |
| :--- | :--- | :--- | :--- | :--- |
| **Data Model & Cursors** | Ordered byte-key ART + multi-root `Subtree` pointers | Ordered copy-on-write B+-tree + multi-root trie | Ordered B+-tree named sub-DBs | Relational tables / B-tree |
| **Verifiable State Proofs** | Native (`veritrie.state_proof.v1` incl. 3-Zone `valueRedacted`, `range_proof.v1`, `diff_proof.v1`) | Designed around native trie hashing | None built-in | None built-in |
| **RAM vs. >100 GB Cold State** | **Trade-off:** `hot_cache_budget_bytes` spills sealed segments to `segments.cold` (`io_uring`/`pread` + MFU promotion), keeping hot RSS bounded; however, `MAP_NORESERVE` control/generation tables still scale with object count and unsealed segments / `veritrie.log` DAG recovery remain memory-oriented compared to pure disk page-tree engines | Disk-paged block allocator supports multi-hundred-GB databases natively from disk pages | Zero-copy OS file mmap scales past RAM when IO-bound, fragile under cross-process write locking | Mature file-backed page cache |
| **Write Concurrency & Footprints** | Wait-free readers (`ArtRoot` snapshots + `HotReadGuard`), `Delta` buffering, DWAL group commit, and `execute_parallel_batch` wave parallelism | Single-writer / multi-reader MVCC | Single writer / lock-free readers | File/WAL lock; SQL overhead |
| **Operational Modes** | Single binary supports `Standalone`, `Anchor`, and `Bft` (`3f+1`) modes with exclusive `veritrie.lock` | Consensus-coupled chain store | Embedded library only | Embedded library only |

**Bottom line:** Choose **VeriTrie** when ordered snapshot isolation, bounded delta metering, deterministic wave-parallel batches, multi-root composition, and compact offline-verifiable point/range/diff Merkle proofs are primary requirements. Pure disk-resident page-tree engines still win on minimal startup metadata footprint for cold multi-terabyte stores where control-slot virtual tables would consume significant metadata RAM.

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

./build-native/veritrie_bench --fast --json
./build-native/realtime_fanout_bench --fast --json
./build-native/veritrie-proof-tool --emit-vectors
```
