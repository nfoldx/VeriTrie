#pragma once

#include <veritrie/cow_art.hpp>
#include <veritrie/store.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace veritrie
{
   struct PinnedQuotaExceeded : public std::runtime_error
   {
      using std::runtime_error::runtime_error;
   };

   enum class StreamPriority : std::uint8_t
   {
      Standard     = 0,
      ExitCritical = 1,  // Custody exits / UNILATERAL_USER_EXIT / IntentPreview under FROZEN_SHORTFALL
   };

   struct PinnedPoolConfig
   {
      std::size_t arena_capacity_bytes      = 64 * 1024;
      std::size_t max_standard_handles      = 256;
      std::size_t max_exit_critical_handles = 64;
      std::size_t max_cached_arenas         = 256;
   };

   struct PinnedPoolStats
   {
      std::size_t   active_standard      = 0;
      std::size_t   active_exit_critical = 0;
      std::size_t   cached_arenas        = 0;
      std::uint64_t arena_reuses         = 0;
      std::uint64_t fresh_mmaps          = 0;
      std::uint64_t standard_evictions   = 0;
      std::uint64_t quota_rejections     = 0;
   };

   class PinnedStatePool;

   // Move-only RAII speculative handle bound to a client stream lifecycle and an immutable ArtRoot.
   // All speculative writes stay isolated inside a pooled demand-paged mmap arena with zero dirty
   // SAL object allocations, O(1) abort() reclamation, and hard per-connection quota enforcement.
   class PinnedStateHandle
   {
     public:
      PinnedStateHandle() = default;
      ~PinnedStateHandle();

      PinnedStateHandle(PinnedStateHandle&& other) noexcept;
      PinnedStateHandle& operator=(PinnedStateHandle&& other) noexcept;

      PinnedStateHandle(const PinnedStateHandle&)            = delete;
      PinnedStateHandle& operator=(const PinnedStateHandle&) = delete;

      void put(std::span<const std::byte> key, std::span<const std::byte> value);
      void erase(std::span<const std::byte> key);

      std::optional<std::vector<std::byte>> get(std::span<const std::byte> key) const;
      std::optional<KvEntry> lower_bound(std::span<const std::byte> lower_key) const;

      void abort() noexcept;
      void export_to_delta(Delta& out) const;

      StreamPriority priority() const noexcept;
      bool           is_evicted() const noexcept;
      std::size_t    used_bytes() const noexcept;
      std::size_t    quota_bytes() const noexcept;
      const ArtRoot& base_root() const noexcept;

     private:
      struct Impl;
      explicit PinnedStateHandle(std::unique_ptr<Impl> impl);
      std::unique_ptr<Impl> _impl;

      friend class PinnedStatePool;
   };

   // Bounded speculative-handle arena pool separating Standard connections from ExitCritical
   // lanes so client floods or eviction pressure never starve unilateral user exits.
   class PinnedStatePool
   {
     public:
      explicit PinnedStatePool(PinnedPoolConfig cfg = {});
      ~PinnedStatePool();

      PinnedStatePool(const PinnedStatePool&)            = delete;
      PinnedStatePool& operator=(const PinnedStatePool&) = delete;

      PinnedStateHandle acquire(const CowArt&  art,
                                ArtRoot        pinned_root,
                                StreamPriority priority    = StreamPriority::Standard,
                                std::size_t    quota_bytes = 0);

      std::size_t evict_standard_under_pressure(std::size_t max_to_evict = 1);

      PinnedPoolStats stats() const noexcept;

     private:
      struct State;
      std::shared_ptr<State> _state;

      friend class PinnedStateHandle;
   };

}  // namespace veritrie
