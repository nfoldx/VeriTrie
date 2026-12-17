#pragma once

#include <veritrie/proof.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace veritrie
{
   struct ChunkedMerkleConfig
   {
      std::size_t   min_chunked_bytes       = 512 * 1024;
      std::size_t   small_chunk_bytes       = 128 * 1024;
      std::size_t   large_chunk_bytes       = 2 * 1024 * 1024;
      std::size_t   large_payload_threshold = 16 * 1024 * 1024;
      std::uint32_t max_delta_dirty_bps     = 4000;
      std::size_t   worker_threads          = 4;
   };

   enum class SnapshotHashStrategy : std::uint8_t
   {
      FlatSha256  = 0,
      ChunkedTree = 1,
   };

   struct SnapshotMerkleManifest
   {
      SnapshotHashStrategy     strategy      = SnapshotHashStrategy::FlatSha256;
      std::size_t              payload_bytes = 0;
      std::size_t              chunk_bytes   = 0;
      Checksum256              root{};
      std::vector<Checksum256> chunk_hashes = {};

      std::size_t metadata_bytes() const noexcept;
   };

   struct SnapshotDeltaPlan
   {
      bool                       use_delta_sync      = false;
      std::uint32_t              dirty_bps           = 0;
      std::vector<std::uint32_t> dirty_chunk_indices = {};
      std::size_t                wire_bytes          = 0;
      std::size_t                full_bytes          = 0;
   };

   // Computes a snapshot digest and optional chunked Merkle manifest.
   // Payloads smaller than cfg.min_chunked_bytes use flat TLS SHA-256 to avoid metadata and
   // thread-wakeup overhead; larger snapshots hash 128 KiB or 2 MiB chunks in parallel.
   SnapshotMerkleManifest compute_snapshot_manifest(std::span<const std::byte> payload,
                                                    const ChunkedMerkleConfig& cfg = {});

   // Verifies payload integrity against a SnapshotMerkleManifest regardless of worker count.
   bool verify_snapshot_manifest(std::span<const std::byte>     payload,
                                 const SnapshotMerkleManifest& manifest);

   // Computes a chunk-level delta transfer plan, enabling delta sync only when dirty chunks stay
   // within cfg.max_delta_dirty_bps (default 40%) and wire bytes beat full retransmission.
   SnapshotDeltaPlan plan_snapshot_delta(const SnapshotMerkleManifest& baseline,
                                         const SnapshotMerkleManifest& target,
                                         const ChunkedMerkleConfig&    cfg = {});

}  // namespace veritrie
