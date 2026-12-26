#pragma once

#include <veritrie/cow_art.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace veritrie
{
   using Checksum256 = std::array<std::uint8_t, 32>;

   struct MerkleSibling
   {
      std::uint8_t           branch_byte = 0;
      bool                   is_leaf     = false;
      std::vector<std::byte> edge_prefix = {};
      Checksum256            core_hash{};
   };

   struct MerkleProofStep
   {
      std::vector<std::byte>     edge_prefix = {};
      bool                       has_terminal = false;
      Checksum256                terminal_hash{};  // Populated when terminal is a sibling witness
      std::vector<MerkleSibling> siblings = {};    // Sorted by branch_byte
   };

   struct MerkleProof
   {
      bool                         is_inclusion = false;
      bool                         empty_tree   = false;
      bool                         single_entry = false;
      std::vector<std::byte>       target_key   = {};
      std::vector<std::byte>       root_prefix  = {};
      // Used for single-entry non-inclusion witness (proves the sole key != query_key without
      // revealing its value payload) or leaf-mismatch witness at the bottom of a path:
      std::vector<std::byte>       witness_key       = {};
      Checksum256                  witness_core_hash{};
      std::vector<MerkleProofStep> steps             = {};
   };

   struct BlockHeaderAnchor
   {
      std::uint32_t block_num = 0;
      std::string   block_id;
      std::string   producer;
      Checksum256   state_root{};
      std::string   header_signature;
   };

   inline constexpr std::string_view kAnchoredProofVersion      = "veritrie.state_proof.v1";
   inline constexpr std::string_view kAnchoredRangeProofVersion = "veritrie.range_proof.v1";
   inline constexpr std::string_view kAnchoredDiffProofVersion  = "veritrie.diff_proof.v1";

   struct AnchoredMerkleProof
   {
      std::string            version        = std::string(kAnchoredProofVersion);
      BlockHeaderAnchor      anchor{};
      ValueTag               value_tag      = ValueTag::Bytes;
      std::vector<std::byte> value          = {};
      bool                   value_redacted = false;  // Private-Edge commitment-only proof: value withheld, entry_hash verified
      Checksum256            entry_hash{};
      MerkleProof            proof{};
   };

   // -------------------------------------------------------------------------
   // Omission-Resistant Ordered Range Completeness Proofs (`veritrie.range_proof.v1`)
   // -------------------------------------------------------------------------

   struct RangeProofEntry
   {
      std::vector<std::byte> key            = {};
      ValueTag               value_tag      = ValueTag::Bytes;
      std::vector<std::byte> value          = {};
      bool                   value_redacted = false;
      Checksum256            entry_hash{};
   };

   struct RangeProofNode;

   struct RangeProofChild
   {
      std::uint8_t                    branch_byte = 0;
      std::unique_ptr<RangeProofNode> node        = {};

      RangeProofChild() noexcept = default;
      RangeProofChild(std::uint8_t b, RangeProofNode n);
      ~RangeProofChild();
      RangeProofChild(RangeProofChild&&) noexcept            = default;
      RangeProofChild& operator=(RangeProofChild&&) noexcept = default;
      RangeProofChild(const RangeProofChild& other);
      RangeProofChild& operator=(const RangeProofChild& other);
   };

   struct RangeProofNode
   {
      std::vector<std::byte>       edge_prefix         = {};
      bool                         has_pruned_terminal = false;
      Checksum256                  pruned_terminal_hash{};
      std::vector<MerkleSibling>   pruned_siblings     = {};  // Strictly sorted, outside [lower_key, effective_upper)
      std::vector<RangeProofChild> expanded_children   = {};  // Strictly sorted, disjoint from pruned_siblings
   };

   struct MerkleRangeProof
   {
      std::vector<std::byte>        lower_key    = {};
      std::vector<std::byte>        upper_key    = {};  // Empty denotes +infinity
      std::size_t                   limit        = 0;   // 0 denotes unbounded
      bool                          empty_tree   = false;
      bool                          single_entry = false;
      bool                          pruned_root  = false;
      bool                          has_more     = false;
      std::vector<std::byte>        next_key     = {};  // Pagination boundary witness iff has_more
      Checksum256                   next_entry_hash{};
      std::vector<std::byte>        root_prefix  = {};  // Sole/pruned root witness prefix
      Checksum256                   root_core_hash{};
      std::optional<RangeProofNode> root_node    = std::nullopt;
      std::vector<RangeProofEntry>  entries      = {};
   };

   struct AnchoredRangeProof
   {
      std::string       version = std::string(kAnchoredRangeProofVersion);
      BlockHeaderAnchor anchor{};
      MerkleRangeProof  proof{};
   };

   // -------------------------------------------------------------------------
   // Incremental State-Transition Proofs (`veritrie.diff_proof.v1`)
   // -------------------------------------------------------------------------

   enum class DiffOp : std::uint8_t
   {
      Upsert = 1,
      Remove = 2,
   };

   struct DiffMutation
   {
      DiffOp                 op             = DiffOp::Upsert;
      std::vector<std::byte> key            = {};
      ValueTag               value_tag      = ValueTag::Bytes;
      std::vector<std::byte> value          = {};
      bool                   value_redacted = false;
      Checksum256            entry_hash{};
   };

   struct DiffProofNode;

   struct DiffProofChild
   {
      std::uint8_t                   branch_byte = 0;
      std::unique_ptr<DiffProofNode> node        = {};

      DiffProofChild() noexcept = default;
      DiffProofChild(std::uint8_t b, DiffProofNode n);
      ~DiffProofChild();
      DiffProofChild(DiffProofChild&&) noexcept            = default;
      DiffProofChild& operator=(DiffProofChild&&) noexcept = default;
      DiffProofChild(const DiffProofChild& other);
      DiffProofChild& operator=(const DiffProofChild& other);
   };

   struct DiffProofNode
   {
      enum class Kind : std::uint8_t
      {
         Empty  = 0,  // Allowed only at root when pre_state_root == 0x00...00
         Leaf   = 1,  // Single key with suffix edge_prefix; core_hash = entry digest
         Opaque = 2,  // Untouched split subtree (>= 2 keys); mutations must never enter edge_prefix
         Split  = 3,  // Expanded canonical split node (>= 2 total branches)
      };

      Kind                        kind        = Kind::Empty;
      std::vector<std::byte>      edge_prefix = {};
      Checksum256                 core_hash{};
      bool                        has_terminal = false;
      Checksum256                 terminal_hash{};
      std::vector<DiffProofChild> children    = {};
   };

   struct MerkleDiffProof
   {
      Checksum256               pre_state_root{};
      DiffProofNode             pre_skeleton{};
      std::vector<DiffMutation> mutations = {};
   };

   struct AnchoredDiffProof
   {
      std::string       version = std::string(kAnchoredDiffProofVersion);
      BlockHeaderAnchor anchor{};  // anchor.state_root is post_state_root
      MerkleDiffProof   proof{};
   };

   std::string                           bytes_to_hex(std::span<const std::byte> data);
   std::string                           checksum_to_hex(const Checksum256& digest);
   std::optional<std::vector<std::byte>> hex_to_bytes(std::string_view hex);
   std::optional<Checksum256>            hex_to_checksum(std::string_view hex);

   std::string                        anchored_proof_to_json(const AnchoredMerkleProof& bundle);
   std::optional<AnchoredMerkleProof> anchored_proof_from_json(std::string_view json);
   bool                               verify_anchored_proof(const AnchoredMerkleProof& bundle);

   std::string                       anchored_range_proof_to_json(const AnchoredRangeProof& bundle);
   std::optional<AnchoredRangeProof> anchored_range_proof_from_json(std::string_view json);
   bool                              verify_anchored_range_proof(const AnchoredRangeProof& bundle);

   std::string                      anchored_diff_proof_to_json(const AnchoredDiffProof& bundle);
   std::optional<AnchoredDiffProof> anchored_diff_proof_from_json(std::string_view json);
   bool                             verify_anchored_diff_proof(const AnchoredDiffProof& bundle);

   // Non-leaky RAII helper for building anchored inclusion/non-inclusion proofs over an
   // ephemeral snapshot without exposing temp-dir, SAL, CowArt, or Merkleizer plumbing.
   class EphemeralProofBuilder
   {
     public:
      explicit EphemeralProofBuilder(std::size_t segment_bytes = 256 * 1024);
      ~EphemeralProofBuilder();

      EphemeralProofBuilder(const EphemeralProofBuilder&)            = delete;
      EphemeralProofBuilder& operator=(const EphemeralProofBuilder&) = delete;

      void upsert(std::span<const std::byte> key,
                  std::span<const std::byte> value,
                  ValueTag                   tag = ValueTag::Bytes);

      Checksum256         state_root();
      AnchoredMerkleProof prove(std::span<const std::byte> target_key, BlockHeaderAnchor anchor);

     private:
      struct Impl;
      std::unique_ptr<Impl> _impl;
   };

   struct MerkleStats
   {
      std::uint64_t nodes_hashed = 0;
      std::uint64_t cache_hits   = 0;
   };

   // Canonical Patricia-Radix SHA-256 Merkleizer.
   // Computes insertion-order-independent state roots and compact proofs over immutable CowArt
   // snapshots while memoizing unmodified SAL (PtrAddress, slot_generation, path) subtrees.
   class Merkleizer
   {
     public:
      explicit Merkleizer(CowArt& art);

      Checksum256 compute_root(const ArtRoot& root);

      MerkleProof      prove_inclusion(const ArtRoot& root, std::span<const std::byte> key);
      MerkleProof      prove_non_inclusion(const ArtRoot& root, std::span<const std::byte> key);
      MerkleRangeProof prove_range(const ArtRoot&             root,
                                   std::span<const std::byte> lower_key,
                                   std::span<const std::byte> upper_key     = {},
                                   std::size_t                limit         = 0,
                                   bool                       redact_values = false);
      MerkleDiffProof  prove_diff(const ArtRoot&                pre_root,
                                  std::span<const DiffMutation> sorted_mutations);
      AnchoredDiffProof prove_diff_roots(const ArtRoot&    pre_root,
                                         const ArtRoot&    post_root,
                                         BlockHeaderAnchor post_anchor,
                                         bool              redact_values = false);

      static Checksum256 hash_entry(std::span<const std::byte> key,
                                    ValueTag                   tag,
                                    std::span<const std::byte> value);

      static bool verify_inclusion_digest(const Checksum256&         expected_root,
                                          std::span<const std::byte> key,
                                          const Checksum256&         entry_hash,
                                          const MerkleProof&         proof);

      static bool verify_inclusion(const Checksum256&         expected_root,
                                   std::span<const std::byte> key,
                                   std::span<const std::byte> value,
                                   const MerkleProof&         proof,
                                   ValueTag                   tag = ValueTag::Bytes);

      static bool verify_non_inclusion(const Checksum256&         expected_root,
                                       std::span<const std::byte> key,
                                       const MerkleProof&         proof);

      static bool verify_range(const Checksum256&      expected_root,
                               const MerkleRangeProof& proof);

      static bool verify_diff(const Checksum256&     pre_root,
                              const Checksum256&     post_root,
                              const MerkleDiffProof& proof);

      MerkleStats stats() const noexcept { return _stats; }
      std::size_t cache_size() const noexcept { return _memo.size(); }
      void        clear_cache() noexcept;

     private:
      struct CachedSummary
      {
         std::uint64_t          count = 0;
         std::vector<std::byte> edge_prefix;
         Checksum256            core_hash{};
      };

      // Mix slot_generation into cache keys so SAL PtrAddress recycling after deletions never
      // serves stale cached subtree digests across long-lived incremental block runs.
      struct MemoKey
      {
         std::uint32_t addr      = 0;
         std::uint64_t slot_gen  = 0;
         std::uint64_t path_hash = 0;
         std::uint32_t path_len  = 0;

         bool operator==(const MemoKey&) const noexcept = default;
      };

      struct MemoKeyHash
      {
         std::size_t operator()(const MemoKey& k) const noexcept
         {
            std::uint64_t h = k.slot_gen * 0x9E3779B97F4A7C15ull;
            h ^= static_cast<std::uint64_t>(k.addr) * 0xBF58476D1CE4E5B9ull;
            h ^= k.path_hash * 0x94D049BB133111EBull;
            h ^= static_cast<std::uint64_t>(k.path_len) << 32;
            return static_cast<std::size_t>(h ^ (h >> 31));
         }
      };

      Checksum256 hash_logical_entry(std::span<const std::byte> key,
                                     ValueTag                   tag,
                                     std::span<const std::byte> value);

      CachedSummary summarize_node(PtrAddress addr, std::vector<std::byte>& path_buf);

      CowArt&                                                   _art;
      std::unordered_map<MemoKey, CachedSummary, MemoKeyHash>   _memo;
      MerkleStats                                               _stats{};
   };
}  // namespace veritrie
