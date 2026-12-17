#pragma once

#include <veritrie/cow_art.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace veritrie
{
   struct DwalConfig
   {
      std::size_t   swap_threshold_ops       = 100'000;  // Auto-freeze RW -> RO threshold per root
      bool          sync_wal_on_write        = false;    // fdatasync each append when true
      bool          adaptive_group_commit    = true;     // Coalesce concurrent fdatasync callers at high queue depth
      std::size_t   coalesce_queue_threshold = 10;       // Queue depth above which adaptive coalesce window applies
      std::uint32_t max_coalesce_window_us   = 500;      // Bounded max coalesce dwell window (us)
   };

   struct DwalRootStats
   {
      std::size_t   rw_entries     = 0;
      std::size_t   ro_entries     = 0;
      std::uint64_t flushed_epochs = 0;
      std::uint64_t wal_replayed   = 0;
   };

   struct DwalMutation
   {
      bool                       is_remove = false;
      ValueTag                   tag       = ValueTag::Bytes;
      std::span<const std::byte> key{};
      std::span<const std::byte> value{};
   };

   // Dual-Mode Write-Ahead Log + Buffered In-Memory Overlay Engine (PsiTri DWAL pattern).
   // Supports up to 512 independent sharded roots, serving live merged reads across
   // active RW overlay -> frozen RO snapshot -> persistent CowArt base snapshot.
   class DwalEngine
   {
     public:
      static constexpr std::uint16_t kMaxRoots = 512;

      DwalEngine(const std::filesystem::path& wal_dir, CowArt& art, DwalConfig cfg = {});
      ~DwalEngine();

      DwalEngine(const DwalEngine&)            = delete;
      DwalEngine& operator=(const DwalEngine&) = delete;

      void    set_base_root(std::uint16_t root_id, ArtRoot base);
      ArtRoot base_root(std::uint16_t root_id) const;

      // Sub-microsecond buffered mutations appended to CRC-framed sequential WAL + RW overlay
      void upsert(std::uint16_t              root_id,
                  std::span<const std::byte> key,
                  std::span<const std::byte> value,
                  ValueTag                   tag = ValueTag::Bytes);

      void remove(std::uint16_t root_id, std::span<const std::byte> key);

      // Append a multi-key batch in one WAL write + optional single fdatasync (group commit)
      void apply_batch(std::uint16_t                 root_id,
                       std::span<const DwalMutation> mutations,
                       bool                          sync   = false,
                       bool                          urgent = false);

      // Explicitly fdatasync the WAL file descriptor (group-commit barrier)
      void sync_wal();

      // Freeze active RW overlay into immutable RO snapshot without blocking new RW writes
      bool swap_rw_to_ro(std::uint16_t root_id);

      // Drain frozen RO (and RW if freeze_rw == true) into persistent CowArt in one amortized batch
      ArtRoot flush(std::uint16_t root_id, bool freeze_rw = true);
      void    flush_all();

      // Live merged point & ordered cursor reads across RW -> RO -> CowArt (honoring tombstones)
      std::optional<std::vector<std::byte>> get(std::uint16_t              root_id,
                                                std::span<const std::byte> key,
                                                ValueTag*                  out_tag = nullptr) const;

      std::optional<KvEntry> lower_bound(std::uint16_t              root_id,
                                         std::span<const std::byte> key,
                                         std::size_t                prefix_len = 0) const;

      std::optional<KvEntry> less_than(std::uint16_t              root_id,
                                       std::span<const std::byte> key,
                                       std::size_t                prefix_len = 0) const;

      std::optional<KvEntry> max_with_prefix(std::uint16_t              root_id,
                                             std::span<const std::byte> prefix) const;

      DwalRootStats         root_stats(std::uint16_t root_id) const;
      std::filesystem::path wal_file_path() const;

     private:
      struct Impl;
      std::unique_ptr<Impl> _impl;
   };
}  // namespace veritrie
