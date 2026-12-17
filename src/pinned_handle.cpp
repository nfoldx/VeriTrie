#include <veritrie/pinned_handle.hpp>

#include "detail/bytes.hpp"

#include <sys/mman.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <deque>
#include <mutex>
#include <new>
#include <utility>

namespace veritrie
{
   namespace
   {
      constexpr std::size_t kMmapPageBytes = 4096;

      std::size_t page_align_up(std::size_t n) noexcept
      {
         const std::size_t clamped = std::max<std::size_t>(n, kMmapPageBytes);
         return ((clamped + kMmapPageBytes - 1) / kMmapPageBytes) * kMmapPageBytes;
      }

      struct ArenaBlock
      {
         std::byte*  base       = nullptr;
         std::size_t mmap_bytes = 0;
      };

      ArenaBlock alloc_mmap_block(std::size_t bytes)
      {
         const std::size_t aligned = page_align_up(bytes);
         void* mem = ::mmap(nullptr, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1,
                            0);
         if (mem == MAP_FAILED)
            throw std::bad_alloc();
         return ArenaBlock{.base = static_cast<std::byte*>(mem), .mmap_bytes = aligned};
      }

      void free_mmap_block(ArenaBlock& blk) noexcept
      {
         if (blk.base && blk.mmap_bytes > 0)
            ::munmap(blk.base, blk.mmap_bytes);
         blk.base       = nullptr;
         blk.mmap_bytes = 0;
      }

      struct HandleControl
      {
         std::atomic<bool> evicted{false};
         std::atomic<bool> slot_accounted{true};
         StreamPriority    priority{StreamPriority::Standard};
      };
   }  // namespace

   struct PinnedStatePool::State
   {
      PinnedPoolConfig                        cfg;
      mutable std::mutex                      mtx;
      std::vector<ArenaBlock>                 free_arenas;
      std::deque<std::weak_ptr<HandleControl>> standard_handles;
      std::size_t                             active_standard      = 0;
      std::size_t                             active_exit_critical = 0;
      std::uint64_t                           arena_reuses         = 0;
      std::uint64_t                           fresh_mmaps          = 0;
      std::uint64_t                           standard_evictions   = 0;
      std::uint64_t                           quota_rejections     = 0;

      explicit State(PinnedPoolConfig c) : cfg(c) {}

      ~State()
      {
         std::lock_guard lk{mtx};
         for (auto& blk : free_arenas)
            free_mmap_block(blk);
         free_arenas.clear();
      }

      void release_handle(const std::shared_ptr<HandleControl>& ctrl, ArenaBlock& blk) noexcept
      {
         std::lock_guard lk{mtx};
         if (ctrl && ctrl->slot_accounted.exchange(false, std::memory_order_acq_rel))
         {
            if (ctrl->priority == StreamPriority::ExitCritical)
            {
               if (active_exit_critical > 0)
                  --active_exit_critical;
            }
            else
            {
               if (active_standard > 0)
                  --active_standard;
            }
         }

         if (blk.base)
         {
            const bool standard_size = blk.mmap_bytes == page_align_up(cfg.arena_capacity_bytes);
            if (standard_size && free_arenas.size() < cfg.max_cached_arenas)
            {
               free_arenas.push_back(blk);
               blk.base       = nullptr;
               blk.mmap_bytes = 0;
            }
            else
            {
               free_mmap_block(blk);
            }
         }
      }
   };

   struct PinnedStateHandle::Impl
   {
      struct EntrySlot
      {
         std::uint32_t key_off   = 0;
         std::uint32_t key_len   = 0;
         std::uint32_t val_off   = 0;
         std::uint32_t val_len   = 0;
         bool          tombstone = false;
      };

      const CowArt*                  art = nullptr;
      ArtRoot                        base_root{};
      StreamPriority                 priority    = StreamPriority::Standard;
      std::size_t                    quota_bytes = 0;
      ArenaBlock                     arena{};
      std::size_t                    used_bytes  = 0;
      std::vector<EntrySlot>         slots;
      std::weak_ptr<PinnedStatePool::State> pool;
      std::shared_ptr<HandleControl> ctrl;

      ~Impl()
      {
         if (auto st = pool.lock())
         {
            st->release_handle(ctrl, arena);
         }
         else
         {
            free_mmap_block(arena);
         }
      }

      std::span<const std::byte> key_span(const EntrySlot& s) const noexcept
      {
         if (s.key_len == 0)
            return {};
         return {arena.base + s.key_off, s.key_len};
      }

      std::span<const std::byte> val_span(const EntrySlot& s) const noexcept
      {
         if (s.tombstone || s.val_len == 0)
            return {};
         return {arena.base + s.val_off, s.val_len};
      }

      std::size_t lower_bound_slot(std::span<const std::byte> key) const noexcept
      {
         std::size_t lo = 0;
         std::size_t hi = slots.size();
         while (lo < hi)
         {
            const std::size_t mid = lo + (hi - lo) / 2;
            if (detail::lex_compare(key_span(slots[mid]), key) < 0)
               lo = mid + 1;
            else
               hi = mid;
         }
         return lo;
      }

      bool matches_at(std::size_t idx, std::span<const std::byte> key) const noexcept
      {
         return idx < slots.size() && detail::lex_compare(key_span(slots[idx]), key) == 0;
      }

      void ensure_active_not_evicted() const
      {
         if (ctrl && ctrl->evicted.load(std::memory_order_acquire))
         {
            if (auto st = pool.lock())
            {
               std::lock_guard lk{st->mtx};
               ++st->quota_rejections;
            }
            throw PinnedQuotaExceeded("PinnedStateHandle was evicted under memory pressure");
         }
      }

      void compact_live_arena()
      {
         std::vector<std::byte> tmp;
         tmp.reserve(used_bytes);
         std::size_t cursor = 0;
         for (auto& s : slots)
         {
            const std::size_t k_off = cursor;
            if (s.key_len > 0)
            {
               tmp.insert(tmp.end(), arena.base + s.key_off, arena.base + s.key_off + s.key_len);
               cursor += s.key_len;
            }
            const std::size_t v_off = cursor;
            if (!s.tombstone && s.val_len > 0)
            {
               tmp.insert(tmp.end(), arena.base + s.val_off, arena.base + s.val_off + s.val_len);
               cursor += s.val_len;
            }
            s.key_off = static_cast<std::uint32_t>(k_off);
            s.val_off = static_cast<std::uint32_t>(s.tombstone ? 0u : v_off);
            if (s.tombstone)
               s.val_len = 0;
         }
         if (!tmp.empty())
            std::memcpy(arena.base, tmp.data(), tmp.size());
         used_bytes = tmp.size();
      }

      std::uint32_t append_bytes(std::span<const std::byte> src)
      {
         if (used_bytes + src.size() > quota_bytes)
         {
            compact_live_arena();
            if (used_bytes + src.size() > quota_bytes)
            {
               if (auto st = pool.lock())
               {
                  std::lock_guard lk{st->mtx};
                  ++st->quota_rejections;
               }
               throw PinnedQuotaExceeded("PinnedStateHandle per-connection arena quota exceeded");
            }
         }
         const auto off = static_cast<std::uint32_t>(used_bytes);
         if (!src.empty())
         {
            std::memcpy(arena.base + used_bytes, src.data(), src.size());
            used_bytes += src.size();
         }
         return off;
      }

      void put(std::span<const std::byte> key, std::span<const std::byte> value)
      {
         ensure_active_not_evicted();
         const std::size_t idx = lower_bound_slot(key);
         if (matches_at(idx, key))
         {
            auto& slot = slots[idx];
            if (!slot.tombstone && value.size() <= slot.val_len)
            {
               if (!value.empty())
                  std::memcpy(arena.base + slot.val_off, value.data(), value.size());
               slot.val_len = static_cast<std::uint32_t>(value.size());
               return;
            }
            // Check quota proactively before modifying existing slot
            if (used_bytes + value.size() > quota_bytes)
               compact_live_arena();
            if (used_bytes + value.size() > quota_bytes)
            {
               if (auto st = pool.lock())
               {
                  std::lock_guard lk{st->mtx};
                  ++st->quota_rejections;
               }
               throw PinnedQuotaExceeded("PinnedStateHandle per-connection arena quota exceeded");
            }
            slot.val_off   = append_bytes(value);
            slot.val_len   = static_cast<std::uint32_t>(value.size());
            slot.tombstone = false;
            return;
         }

         if (used_bytes + key.size() + value.size() > quota_bytes)
            compact_live_arena();
         if (used_bytes + key.size() + value.size() > quota_bytes)
         {
            if (auto st = pool.lock())
            {
               std::lock_guard lk{st->mtx};
               ++st->quota_rejections;
            }
            throw PinnedQuotaExceeded("PinnedStateHandle per-connection arena quota exceeded");
         }
         const std::uint32_t k_off = append_bytes(key);
         const std::uint32_t v_off = append_bytes(value);
         slots.insert(slots.begin() + static_cast<std::ptrdiff_t>(idx),
                      EntrySlot{
                          .key_off   = k_off,
                          .key_len   = static_cast<std::uint32_t>(key.size()),
                          .val_off   = v_off,
                          .val_len   = static_cast<std::uint32_t>(value.size()),
                          .tombstone = false,
                      });
      }

      void erase(std::span<const std::byte> key)
      {
         ensure_active_not_evicted();
         const std::size_t idx = lower_bound_slot(key);
         if (matches_at(idx, key))
         {
            slots[idx].tombstone = true;
            slots[idx].val_off   = 0;
            slots[idx].val_len   = 0;
            return;
         }

         if (used_bytes + key.size() > quota_bytes)
            compact_live_arena();
         if (used_bytes + key.size() > quota_bytes)
         {
            if (auto st = pool.lock())
            {
               std::lock_guard lk{st->mtx};
               ++st->quota_rejections;
            }
            throw PinnedQuotaExceeded("PinnedStateHandle per-connection arena quota exceeded");
         }
         const std::uint32_t k_off = append_bytes(key);
         slots.insert(slots.begin() + static_cast<std::ptrdiff_t>(idx),
                      EntrySlot{
                          .key_off   = k_off,
                          .key_len   = static_cast<std::uint32_t>(key.size()),
                          .val_off   = 0,
                          .val_len   = 0,
                          .tombstone = true,
                      });
      }
   };

   PinnedStateHandle::PinnedStateHandle(std::unique_ptr<Impl> impl) : _impl(std::move(impl)) {}
   PinnedStateHandle::~PinnedStateHandle()                                    = default;
   PinnedStateHandle::PinnedStateHandle(PinnedStateHandle&& other) noexcept   = default;
   PinnedStateHandle& PinnedStateHandle::operator=(PinnedStateHandle&& other) noexcept = default;

   void PinnedStateHandle::put(std::span<const std::byte> key, std::span<const std::byte> value)
   {
      if (!_impl)
         throw PinnedQuotaExceeded("PinnedStateHandle is empty");
      _impl->put(key, value);
   }

   void PinnedStateHandle::erase(std::span<const std::byte> key)
   {
      if (!_impl)
         throw PinnedQuotaExceeded("PinnedStateHandle is empty");
      _impl->erase(key);
   }

   std::optional<std::vector<std::byte>> PinnedStateHandle::get(
       std::span<const std::byte> key) const
   {
      if (!_impl)
         return std::nullopt;
      const std::size_t idx = _impl->lower_bound_slot(key);
      if (_impl->matches_at(idx, key))
      {
         const auto& s = _impl->slots[idx];
         if (s.tombstone)
            return std::nullopt;
         auto v = _impl->val_span(s);
         return std::vector<std::byte>(v.begin(), v.end());
      }
      if (!_impl->art)
         return std::nullopt;
      return _impl->art->get(_impl->base_root, key);
   }

   std::optional<KvEntry> PinnedStateHandle::lower_bound(
       std::span<const std::byte> lower_key) const
   {
      if (!_impl)
         return std::nullopt;

      std::size_t            slot_idx = _impl->lower_bound_slot(lower_key);
      std::vector<std::byte> probe(lower_key.begin(), lower_key.end());
      std::optional<KvEntry> art_cand;
      bool                   need_art = (_impl->art != nullptr);

      while (true)
      {
         if (need_art)
         {
            art_cand = _impl->art->lower_bound(_impl->base_root, probe);
            need_art = false;
         }

         const bool has_art  = art_cand.has_value();
         const bool has_slot = slot_idx < _impl->slots.size();
         if (!has_art && !has_slot)
            return std::nullopt;

         if (has_art)
         {
            if (!has_slot ||
                detail::lex_compare(art_cand->key, _impl->key_span(_impl->slots[slot_idx])) < 0)
            {
               return art_cand;
            }
         }

         const auto& s  = _impl->slots[slot_idx];
         const auto  sk = _impl->key_span(s);
         if (has_art && detail::lex_compare(sk, art_cand->key) == 0)
         {
            ++slot_idx;
            if (!s.tombstone)
            {
               const auto sv = _impl->val_span(s);
               return KvEntry{
                   .key   = std::vector<std::byte>(sk.begin(), sk.end()),
                   .value = std::vector<std::byte>(sv.begin(), sv.end()),
                   .tag   = ValueTag::Bytes,
               };
            }
            probe    = detail::key_successor(sk);
            need_art = true;
            continue;
         }

         ++slot_idx;
         if (!s.tombstone)
         {
            const auto sv = _impl->val_span(s);
            return KvEntry{
                .key   = std::vector<std::byte>(sk.begin(), sk.end()),
                .value = std::vector<std::byte>(sv.begin(), sv.end()),
                .tag   = ValueTag::Bytes,
            };
         }
      }
   }

   void PinnedStateHandle::abort() noexcept
   {
      if (!_impl)
         return;
      _impl->used_bytes = 0;
      _impl->slots.clear();
   }

   void PinnedStateHandle::export_to_delta(Delta& out) const
   {
      if (!_impl)
         return;
      for (const auto& s : _impl->slots)
      {
         const auto k = _impl->key_span(s);
         const std::span<const char> kc{reinterpret_cast<const char*>(k.data()), k.size()};
         if (s.tombstone)
         {
            out.erase(kc);
         }
         else
         {
            const auto v = _impl->val_span(s);
            const std::span<const char> vc{reinterpret_cast<const char*>(v.data()), v.size()};
            out.put(kc, vc);
         }
      }
   }

   StreamPriority PinnedStateHandle::priority() const noexcept
   {
      return _impl ? _impl->priority : StreamPriority::Standard;
   }

   bool PinnedStateHandle::is_evicted() const noexcept
   {
      return _impl && _impl->ctrl && _impl->ctrl->evicted.load(std::memory_order_acquire);
   }

   std::size_t PinnedStateHandle::used_bytes() const noexcept
   {
      return _impl ? _impl->used_bytes : 0;
   }

   std::size_t PinnedStateHandle::quota_bytes() const noexcept
   {
      return _impl ? _impl->quota_bytes : 0;
   }

   const ArtRoot& PinnedStateHandle::base_root() const noexcept
   {
      static const ArtRoot empty_root{};
      return _impl ? _impl->base_root : empty_root;
   }

   PinnedStatePool::PinnedStatePool(PinnedPoolConfig cfg)
       : _state(std::make_shared<State>(cfg))
   {
   }

   PinnedStatePool::~PinnedStatePool() = default;

   PinnedStateHandle PinnedStatePool::acquire(const CowArt&  art,
                                              ArtRoot        pinned_root,
                                              StreamPriority priority,
                                              std::size_t    quota_bytes)
   {
      const std::size_t effective_quota =
          quota_bytes == 0 ? _state->cfg.arena_capacity_bytes : quota_bytes;
      const std::size_t aligned_req     = page_align_up(effective_quota);
      const std::size_t aligned_default = page_align_up(_state->cfg.arena_capacity_bytes);

      std::shared_ptr<HandleControl> ctrl;
      ArenaBlock                     blk{};
      {
         std::lock_guard lk{_state->mtx};
         if (priority == StreamPriority::ExitCritical)
         {
            if (_state->active_exit_critical >= _state->cfg.max_exit_critical_handles)
            {
               ++_state->quota_rejections;
               throw PinnedQuotaExceeded("PinnedStatePool ExitCritical capacity reached");
            }
            ++_state->active_exit_critical;
         }
         else
         {
            if (_state->active_standard >= _state->cfg.max_standard_handles)
            {
               ++_state->quota_rejections;
               throw PinnedQuotaExceeded("PinnedStatePool Standard handle quota reached");
            }
            ++_state->active_standard;
         }

         ctrl           = std::make_shared<HandleControl>();
         ctrl->priority = priority;
         if (priority == StreamPriority::Standard)
            _state->standard_handles.push_back(ctrl);

         if (aligned_req <= aligned_default && !_state->free_arenas.empty())
         {
            blk = _state->free_arenas.back();
            _state->free_arenas.pop_back();
            ++_state->arena_reuses;
         }
      }

      if (!blk.base)
      {
         try
         {
            blk = alloc_mmap_block(std::max(effective_quota, aligned_default));
         }
         catch (...)
         {
            _state->release_handle(ctrl, blk);
            throw;
         }
         std::lock_guard lk{_state->mtx};
         ++_state->fresh_mmaps;
      }

      auto impl         = std::make_unique<PinnedStateHandle::Impl>();
      impl->art         = &art;
      impl->base_root   = std::move(pinned_root);
      impl->priority    = priority;
      impl->quota_bytes = effective_quota;
      impl->arena       = blk;
      impl->pool        = _state;
      impl->ctrl        = std::move(ctrl);
      return PinnedStateHandle{std::move(impl)};
   }

   std::size_t PinnedStatePool::evict_standard_under_pressure(std::size_t max_to_evict)
   {
      if (max_to_evict == 0)
         return 0;

      std::lock_guard lk{_state->mtx};
      std::size_t     evicted_count = 0;
      while (evicted_count < max_to_evict && !_state->standard_handles.empty())
      {
         auto ctrl = _state->standard_handles.front().lock();
         _state->standard_handles.pop_front();
         if (!ctrl)
            continue;
         if (!ctrl->evicted.exchange(true, std::memory_order_acq_rel))
         {
            if (ctrl->slot_accounted.exchange(false, std::memory_order_acq_rel) &&
                _state->active_standard > 0)
            {
               --_state->active_standard;
            }
            ++_state->standard_evictions;
            ++evicted_count;
         }
      }
      return evicted_count;
   }

   PinnedPoolStats PinnedStatePool::stats() const noexcept
   {
      std::lock_guard lk{_state->mtx};
      return PinnedPoolStats{
          .active_standard      = _state->active_standard,
          .active_exit_critical = _state->active_exit_critical,
          .cached_arenas        = _state->free_arenas.size(),
          .arena_reuses         = _state->arena_reuses,
          .fresh_mmaps          = _state->fresh_mmaps,
          .standard_evictions   = _state->standard_evictions,
          .quota_rejections     = _state->quota_rejections,
      };
   }
}  // namespace veritrie
