# Changelog

## 0.1.0 (Initial Release)

### Stable
- Rust-native `veritrie` crate (`CowArt` / `ArtRoot`, `SegmentAllocator` with `segments.cold`, `DwalEngine`, `DaxExtentView`, `PinnedStatePool` with `ExitCritical` lane).
- Offline-verifiable `veritrie.state_proof.v1` (inclusion, non-inclusion, Private-Edge `valueRedacted`) and `veritrie.diff_proof.v1` (state-transition proofs for read replicas and webhooks).
- Optional `veripack` and `proof-json` Cargo features (both enabled by default).
- Clean crates.io packaging excluding legacy C++20 reference sources (`src/*.cpp`, `include/`, `CMakeLists.txt`).

### Experimental / Deferred
- `veritrie.range_proof.v1` and `chunked_sha256_root` APIs are included for preview/testing and are not yet frozen for v1.0.
