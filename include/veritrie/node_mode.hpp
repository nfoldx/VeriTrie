#pragma once

#include <veritrie/dwal.hpp>
#include <veritrie/proof.hpp>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace veritrie
{
   enum class NodeExecutionMode : std::uint8_t
   {
      Dev       = 0,  // Local dev sandbox DWAL, zero quorum overhead
      Anchored  = 1,  // Single-operator DWAL + periodic Merkle checkpoint emission
      Witnessed = 2,  // Single-operator DWAL + live independent external witnesses
      Federated = 3,  // 3f + 1 multi-org validator quorum + per-block Merkle root
   };

   std::optional<NodeExecutionMode> parse_node_mode(std::string_view mode_str) noexcept;
   std::string_view                 node_mode_to_string(NodeExecutionMode mode) noexcept;

   struct NodeModeConfig
   {
      NodeExecutionMode mode                    = NodeExecutionMode::Dev;
      std::uint64_t     anchor_interval_commits = 64;
      bool              sync_wal_on_commit      = false;
      std::uint32_t     validator_count         = 1;
      std::uint32_t     witness_count           = 0;
      std::string       producer_name           = "local";
      std::size_t       segment_bytes           = 1024 * 1024;
   };

   // Validates mode invariants (e.g., Federated requires validator_count >= 4 for 3f + 1 safety,
   // Witnessed requires witness_count >= 1 and anchor_interval_commits >= 1,
   // Anchored requires anchor_interval_commits >= 1). Throws std::invalid_argument on violation.
   void validate_node_mode_config(const NodeModeConfig& cfg);

   struct CheckpointRecord
   {
      std::uint64_t commit_seq = 0;
      Checksum256   state_root{};
      std::string   state_root_hex = {};
   };

   // Execution-mode runtime binding SegmentAllocator, CowArt, DwalEngine, and Merkleizer.
   // Supports zero-config local DWAL crash recovery (Dev), periodic Merkle checkpointing
   // (Anchored), live external witness verification (Witnessed), and strict per-commit
   // durable Merkle sealing (Federated).
   class ModeRuntime
   {
     public:
      ModeRuntime(const std::filesystem::path& data_dir, NodeModeConfig cfg = {});
      ~ModeRuntime();

      ModeRuntime(const ModeRuntime&)            = delete;
      ModeRuntime& operator=(const ModeRuntime&) = delete;

      // Commits a key-value mutation according to the active NodeExecutionMode policy.
      // Returns a CheckpointRecord whenever this commit seals a Merkle checkpoint.
      std::optional<CheckpointRecord> commit_kv(std::span<const std::byte> key,
                                                std::span<const std::byte> value);

      std::optional<std::vector<std::byte>> get(std::span<const std::byte> key) const;

      // Generates an offline-verifiable veritrie.state_proof.v1 inclusion/non-inclusion proof.
      AnchoredMerkleProof prove_key(std::span<const std::byte> key);

      void flush_and_sync();

      NodeExecutionMode                    mode() const noexcept;
      std::uint64_t                        commit_count() const noexcept;
      const std::vector<CheckpointRecord>& checkpoints() const noexcept;
      DwalRootStats                        stats() const;

     private:
      struct Impl;
      std::unique_ptr<Impl> _impl;
   };

}  // namespace veritrie
