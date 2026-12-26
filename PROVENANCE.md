# VeriTrie Provenance & Downstream Pinning Contract

## 1. Extraction Provenance

| Field | Value |
| :--- | :--- |
| **Source Repository** | `git@github.com:tseyt/muabase.git` |
| **Source Branch** | `muabase` |
| **Source Prefix** | `libraries/veritrie` |
| **Source Split Commit SHA** | `8da6d0d10887fe6141f426f8c47587bfc456d898` |
| **Extraction Method** | `git subtree split --prefix=libraries/veritrie` on a clean temporary clone (zero mutation to `tseyt/muabase`) |
| **Extracted History Tip (pre-`PROVENANCE.md`)** | `bda48c9f95bf2e0fbe075b4cddcb30d37696b03f` (30 commits preserved, originating at `9cce4aa5d`) |
| **Target Repository** | `git@github.com:nfoldx/veritrie.git` (`main`) |

## 2. Hermeticity Invariant

`nfoldx/veritrie` is **100% hermetic C++20**:

- **Allowed Dependencies:** C++20 standard library, POSIX threads (`Threads::Threads`), and OpenSSL Crypto (`OpenSSL::Crypto`).
- **Forbidden Includes (Zero Tolerance):**
  - `#include <psibase/...>`
  - `#include <psio/...>`
  - `#include <verivm/...>`
  - `#include <veripack/...>`
- **Standalone Build Verification:** Must build cleanly in Release mode with `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j && ctest --test-dir build --output-on-failure` with zero parent-repo files present.

## 3. Public Header Contract (`include/veritrie/*.hpp`)

Downstream consumers (`nfoldx/muabase`, `tseyt/muabase`, and third-party C++20 hosts) depend exclusively on headers under `include/veritrie/` (excluding `include/veritrie/detail/`):

- `include/veritrie/chunked_merkle.hpp` — Size-gated (`>= 512 KiB`, `<= 40%` dirty) AVX2/NEON chunked snapshot Merkle hashing.
- `include/veritrie/cow_art.hpp` — Path-compressed COW-ART inner nodes, packed `BTreeLeaf`, multi-root `ValueTag::Subtree`.
- `include/veritrie/dax_extent.hpp` — Finalized-epoch (`>= 100` epochs) read-only `4 KiB`-aligned `DaxExtentView` snapshots.
- `include/veritrie/dwal.hpp` — Buffered RW/RO overlay with lockless leader-follower `fdatasync` WAL group commit.
- `include/veritrie/live_sql.hpp` — `muabase.live_sql.v1` query/delta fan-out primitives.
- `include/veritrie/node_mode.hpp` — `Standalone` / `Anchor` / `Bft` storage durability profiles.
- `include/veritrie/pinned_handle.hpp` — `PinnedStatePool` / `PinnedStateHandle` with `StreamPriority::ExitCritical` isolation.
- `include/veritrie/proof.hpp` — `veritrie.state_proof.v1` (incl. Private-Edge `valueRedacted`), `veritrie.range_proof.v1`, `veritrie.diff_proof.v1`.
- `include/veritrie/realtime_bus.hpp` — `RealtimeEventBus::publish_diff_commit` change-stream fan-out.
- `include/veritrie/sal.hpp` — 64B Segment Allocator, 2-gen × 16-stripe `HotReadGuard`, 16-lane striped `io_uring` cold reader.
- `include/veritrie/store.hpp` — `Store`, `Delta` contiguous arena overlays, `veritrie.lock`, `veritrie.ckpt`, `Store::compact()`.
- `include/veritrie/tx_session.hpp` — Abort-safe `TxSession` and persistent `WaveWorkerPool` parallel batch execution.

## 4. Downstream Pinning Contract (`nfoldx/muabase` & `tseyt/muabase`)

1. **No Floating Pins:** Downstream `CMakeLists.txt` (`FetchContent` or git submodule) MUST pin an exact 40-character commit SHA of `nfoldx/veritrie` (never `main` or a mutable branch name).
2. **During Phase 0–1 Incubation:** `libraries/veritrie` remains in-tree inside `muabase` so `nfoldx/muabase` and `tseyt/muabase` stay cleanly diffable while `nfoldx/veritrie` stabilizes its standalone release workflow. Once switched over to `FetchContent`, `nfoldx/veritrie` becomes the sole authoritative source and in-tree `libraries/veritrie` is retired (see `../SYNC_POLICY.md`).
3. **Proof Schema Stability:** Any change to `veritrie.state_proof.v1`, `veritrie.range_proof.v1`, or `veritrie.diff_proof.v1` wire JSON or domain tags (`0x01`/`0x02`/`0x03`) requires regenerating vectors via `veritrie-proof-tool --emit-vectors` and passing `tools/test-verify-merkle-proof.mjs` in `muabase`.
