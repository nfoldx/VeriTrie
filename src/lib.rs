//! `nfoldx/veritrie` — Rust-native verifiable Copy-on-Write Adaptive Radix Tree
//! storage engine with Segment Append Log (SAL + `segments.cold`), Durable WAL
//! group commit (DWAL), `DaxExtentView`, `PinnedStatePool` (`ExitCritical` lane),
//! and cryptographic `veritrie.{state,range,diff}_proof.v1` proofs.

pub mod cow_art;
pub mod dax_extent;
pub mod delta;
pub mod dwal;
pub mod merkle;
pub mod pinned_handle;
#[cfg(feature = "proof-json")]
pub mod proof_json;
pub mod sal;

pub use cow_art::{ArtRoot, CowArt, EntryValue, ValueTag};
pub use dax_extent::{
    DaxError, DaxExtentBuilder, DaxExtentHeader, DaxExtentReader, DaxExtentView,
};
pub use delta::{DeltaError, DeltaMark, DeltaOverlay};
pub use dwal::{DwalConfig, DwalEngine, DwalOp, DwalRecord, DwalStats};
pub use merkle::{
    chunked_sha256_root, AnchoredDiffProof, AnchoredMerkleProof, AnchoredRangeProof,
    BlockHeaderAnchor, Checksum256, DiffMutation, DiffOp, DiffProof, DiffProofChild, DiffProofNode,
    DiffProofNodeKind, MerkleProof, MerkleProofStep, MerkleSibling, Merkleizer, RangeProof,
    RangeProofEntry, RangeProofNode, CHUNK_DOMAIN_INTERNAL, CHUNK_DOMAIN_LEAF, CHUNK_DOMAIN_ROOT,
    DIFF_PROOF_VERSION, DOMAIN_TAG_ENTRY, DOMAIN_TAG_ROOT_ENVELOPE, DOMAIN_TAG_SPLIT_CORE,
    PROOF_VERSION, RANGE_PROOF_VERSION,
};
pub use pinned_handle::{PinLane, PinnedHandle, PinnedStatePool};
#[cfg(feature = "proof-json")]
pub use proof_json::{
    anchored_diff_proof_to_json, anchored_proof_to_json, anchored_range_proof_to_json,
    bytes_to_hex, checksum_to_hex, hex_to_bytes, hex_to_checksum,
};
pub use sal::{ColdTierStats, ReclamationStats, SalConfig, SegmentAddress, SegmentAllocator};
