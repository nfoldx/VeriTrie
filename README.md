# VeriTrie (`libraries/veritrie`)

**VeriTrie** is Muabase's hermetic, ordered, copy-on-write verifiable storage engine built from four composable layers:

1. **SAL (`sal.hpp`)** — Segment allocator over demand-paged `mmap` hot segments with 4M-slot recycled object IDs, explicit slot generation counters, and bounded-memory 2-generation × 16-stripe epoch reclamation (`HotReadGuard`).
2. **COW-ART (`cow_art.hpp`)** — Adaptive Radix Tree with path-compressed inner nodes, packed `BTreeLeaf` buckets, multi-slot `ValueTag::Subtree` references, `O(log N)` structural `splice_range` / `remove_range` / `is_equal_range`, and ordered cursor ops (`lower_bound`, `less_than`, `max_with_prefix`).
3. **DWAL + Merkleizer (`dwal.hpp`, `proof.hpp`, `merkle_verify.cpp`, `proof_json.cpp`)** — Buffered RW/RO overlay with IEEE-CRC32 WAL group commit, online/offline SHA-256 Merkle proofs (`veritrie.state_proof.v1`, domain tags `0x01`/`0x02`/`0x03`), and thread-local OpenSSL `EVP_MD_CTX` hashing.
4. **Store + Modes + Realtime (`store.hpp`, `node_mode.hpp`, `realtime_bus.hpp`)** — Persistent `veritrie.log` DAG checkpointing, torn-tail recovery, `compact()`, isolated `Delta` transaction overlays with byte quotas and `Mark` save/restore, `Standalone`/`Anchor`/`Bft` node runtimes, and atomic reactive subscription fan-out.

VeriTrie is deliberately **hermetic**: zero `#include <psibase/...>`, zero `#include <psio/...>`, and zero chain-domain logic reside in `libraries/veritrie`.

---

## Improvements Over Legacy Triedent

- **Path-compressed ART vs. fixed 64-way `mmap` trie tiers:** Triedent stored nodes in a fixed 4-tier ring (`hot`/`warm`/`cool`/`cold`) with 64-way branching that amplified storage on long structured keys (accounts, indices, prefixes). VeriTrie compresses shared prefixes in `ArtInner` and packs small subtrees into `BTreeLeaf`.
- **Bounded memory reclamation without stop-the-world stalls:** Replaced ad-hoc unpinned buffers with 2-generation × 16-stripe `HotReadGuard` epochs, reclaiming sealed segments immediately after draining one read generation.
- **Native byte-metered `Delta` overlays:** Pushes write buffering, quota enforcement (`DeltaQuotaExceeded`), and nested savepoint rollbacks cleanly below `psibase::Database`, avoiding copy-on-write tree allocation per intermediate KV mutation inside Wasm execution.
- **Built-in verifiable proof pipeline (`veritrie.state_proof.v1`):** Produces standalone offline-verifiable inclusion and non-inclusion proofs anchored to checkpoint commitments without requiring external indexers.
- **Self-healing snapshot log + compaction:** `veritrie.log` deduplicates unchanged shared DAG nodes across commits via monotonic persistent IDs, automatically truncates torn crash tails on `ReadWrite` open (while `ReadOnly` rejects corrupt tails), and compacts unreachable history via `Store::compact()`.

---

## Credibly Neutral Engineering Trade-Offs

| Dimension | VeriTrie (in-tree) | PsiTri (upstream psibase direction) | LMDB / MDBX | SQLite |
| :--- | :--- | :--- | :--- | :--- |
| **Data Model & Cursors** | Ordered byte-key ART + multi-root `Subtree` pointers | Ordered copy-on-write B+-tree + multi-root trie | Ordered B+-tree named sub-DBs | Relational tables / B-tree |
| **Verifiable State Proofs** | Native (`veritrie.state_proof.v1`, anchored inclusion + non-inclusion) | Designed around native trie hashing | None built-in | None built-in |
| **RAM vs. >100 GB Cold State** | **Trade-off:** Working set resides in demand-paged anonymous segments recovered from `veritrie.log` on open; fast for multi-GB state, higher startup cost & RSS once active DB exceeds physical RAM until file-backed cold paging is added to SAL | Disk-paged block allocator supports multi-hundred-GB databases cleanly beyond RAM | Zero-copy OS file mmap scales cleanly past RAM when IO-bound, fragile under cross-process write locking | Mature file-backed page cache |
| **Write Concurrency & Footprints** | Thread-safe readers (`ArtRoot` snapshots + `HotReadGuard`) + `Delta` buffering + DWAL | Optimized single-writer / multi-reader MVCC | Single writer / lock-free readers | File/WAL lock; SQL overhead |
| **Operational Modes** | Single binary supports `Standalone`, `Anchor`, and `Bft` (`3f+1`) modes | Consensus-coupled chain store | Embedded library only | Embedded library only |

**Bottom line:** Choose **VeriTrie** when ordered snapshot isolation, bounded delta metering, multi-root composition, and cryptographic Merkle proofs are primary requirements. Revisit SAL disk-backed cold segments if Muabase node state grows substantially past host physical memory.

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
