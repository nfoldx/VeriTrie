#include <veritrie/sal.hpp>

#include <fcntl.h>
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cassert>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <thread>

namespace veritrie
{
   namespace
   {
      constexpr std::size_t align_up(std::size_t n, std::size_t alignment) noexcept
      {
         return (n + alignment - 1) & ~(alignment - 1);
      }

      // Raw Linux io_uring async file reader sharded across rlimit-bounded striped ring lanes
      // (up to 16) so concurrent cold segment reads never queue behind a single submission mutex,
      // with transparent lock-free POSIX pread fallback under contention or seccomp blocks.
      class AsyncColdReader
      {
        public:
         static constexpr std::size_t kColdRingLanes = 16;

         static std::size_t compute_lane_budget() noexcept
         {
            std::size_t budget = kColdRingLanes;
            const auto  hw     = static_cast<std::size_t>(std::thread::hardware_concurrency());
            if (hw > 0)
               budget = std::min<std::size_t>(budget, std::max<std::size_t>(4, hw * 2));

            struct rlimit rl{};
            if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
            {
               // Keep generous FD headroom for sockets, WALs, and segments.
               const std::size_t fd_cap = rl.rlim_cur > 128 ? static_cast<std::size_t>((rl.rlim_cur - 128) / 8) : 1u;
               budget = std::min(budget, std::max<std::size_t>(1, fd_cap));
            }
            if (::getrlimit(RLIMIT_MEMLOCK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY)
            {
               // Budget ~64 KiB locked memory headroom per 8-entry io_uring lane.
               const std::size_t lock_cap = static_cast<std::size_t>(rl.rlim_cur / (64u * 1024u));
               budget = std::min(budget, std::max<std::size_t>(1, lock_cap));
            }
            return std::clamp<std::size_t>(budget, 1, kColdRingLanes);
         }

         AsyncColdReader(int cold_fd, bool enable_uring)
             : _cold_fd(cold_fd),
               _enable_uring(enable_uring),
               _lane_count(compute_lane_budget())
         {
            if (!_enable_uring || _cold_fd < 0)
               return;

            // Eagerly initialize lane 0 so active() accurately reflects io_uring availability.
            std::lock_guard lk{_lanes[0].mtx};
            _lanes[0].init_locked();
            _active = _lanes[0].active;
         }

         ~AsyncColdReader()
         {
            for (std::size_t i = 0; i < _lane_count; ++i)
            {
               std::lock_guard lk{_lanes[i].mtx};
               _lanes[i].teardown();
            }
         }

         bool        active() const noexcept { return _active; }
         std::size_t lane_count() const noexcept { return _lane_count; }

         void read_exact(std::uint64_t         file_offset,
                         std::byte*            dst,
                         std::size_t           len,
                         const FiberYieldHook& yield_hook)
         {
            bool yielded         = false;
            auto fire_yield_once = [&]()
            {
               if (!yielded && yield_hook)
               {
                  yielded = true;
                  yield_hook();
               }
            };

            if (_active && _enable_uring)
            {
               static std::atomic<std::size_t> next_home_lane{0};
               thread_local const std::size_t  thread_slot =
                   next_home_lane.fetch_add(1, std::memory_order_relaxed);
               const std::size_t home_lane = thread_slot % _lane_count;

               for (std::size_t step = 0; step < _lane_count; ++step)
               {
                  auto&            lane = _lanes[(home_lane + step) % _lane_count];
                  std::unique_lock lk{lane.mtx, std::try_to_lock};
                  if (!lk.owns_lock())
                     continue;

                  if (!lane.init_attempted)
                     lane.init_locked();
                  if (!lane.active)
                     break;

                  if (read_with_lane_locked(lane, file_offset, dst, len, fire_yield_once))
                     return;
                  break;
               }
            }

            fire_yield_once();

            // Fallback / contention / short-read completion via lock-free pread
            std::size_t done = 0;
            while (done < len)
            {
               ssize_t r = ::pread(_cold_fd, dst + done, len - done,
                                   static_cast<off_t>(file_offset + done));
               if (r < 0 && errno == EINTR)
                  continue;
               if (r <= 0)
                  throw std::runtime_error("SAL cold segment pread failed");
               done += static_cast<std::size_t>(r);
            }
         }

        private:
         struct alignas(64) ColdRingLane
         {
            std::mutex      mtx;
            int             ring_fd        = -1;
            bool            init_attempted = false;
            bool            active         = false;
            io_uring_params params         = {};
            void*           sq_ptr         = nullptr;
            void*           cq_ptr         = nullptr;
            io_uring_sqe*   sqes           = nullptr;
            std::size_t     sq_ring_sz     = 0;
            std::size_t     cq_ring_sz     = 0;
            std::size_t     sqes_sz        = 0;
            std::uint64_t   req_id         = 0;

            void init_locked() noexcept
            {
               if (init_attempted)
                  return;
               init_attempted = true;

               std::memset(&params, 0, sizeof(params));
               const int fd = static_cast<int>(::syscall(__NR_io_uring_setup, 8u, &params));
               if (fd < 0)
                  return;

               ring_fd    = fd;
               sq_ring_sz = params.sq_off.array + params.sq_entries * sizeof(std::uint32_t);
               cq_ring_sz = params.cq_off.cqes + params.cq_entries * sizeof(io_uring_cqe);
               if (params.features & IORING_FEAT_SINGLE_MMAP)
               {
                  sq_ring_sz = std::max(sq_ring_sz, cq_ring_sz);
                  cq_ring_sz = sq_ring_sz;
               }

               sq_ptr = ::mmap(nullptr, sq_ring_sz, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_SQ_RING);
               if (sq_ptr == MAP_FAILED)
               {
                  sq_ptr = nullptr;
                  teardown();
                  return;
               }

               if (params.features & IORING_FEAT_SINGLE_MMAP)
               {
                  cq_ptr = sq_ptr;
               }
               else
               {
                  cq_ptr = ::mmap(nullptr, cq_ring_sz, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_POPULATE, ring_fd, IORING_OFF_CQ_RING);
                  if (cq_ptr == MAP_FAILED)
                  {
                     cq_ptr = nullptr;
                     teardown();
                     return;
                  }
               }

               sqes_sz = params.sq_entries * sizeof(io_uring_sqe);
               sqes    = static_cast<io_uring_sqe*>(::mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE,
                                                           MAP_SHARED | MAP_POPULATE, ring_fd,
                                                           IORING_OFF_SQES));
               if (sqes == MAP_FAILED)
               {
                  sqes = nullptr;
                  teardown();
                  return;
               }
               active = true;
            }

            void teardown() noexcept
            {
               if (sqes && sqes != MAP_FAILED)
                  ::munmap(sqes, sqes_sz);
               if (cq_ptr && cq_ptr != MAP_FAILED && cq_ptr != sq_ptr)
                  ::munmap(cq_ptr, cq_ring_sz);
               if (sq_ptr && sq_ptr != MAP_FAILED)
                  ::munmap(sq_ptr, sq_ring_sz);
               if (ring_fd >= 0)
                  ::close(ring_fd);
               sqes       = nullptr;
               cq_ptr     = nullptr;
               sq_ptr     = nullptr;
               ring_fd    = -1;
               sq_ring_sz = 0;
               cq_ring_sz = 0;
               sqes_sz    = 0;
               active     = false;
            }
         };

         template <typename YieldFn>
         bool read_with_lane_locked(ColdRingLane& lane,
                                    std::uint64_t file_offset,
                                    std::byte*    dst,
                                    std::size_t   len,
                                    YieldFn&&     fire_yield_once)
         {
            auto* sq_base  = static_cast<std::uint8_t*>(lane.sq_ptr);
            auto* sq_tail  = reinterpret_cast<std::uint32_t*>(sq_base + lane.params.sq_off.tail);
            auto* sq_mask  = reinterpret_cast<std::uint32_t*>(sq_base + lane.params.sq_off.ring_mask);
            auto* sq_array = reinterpret_cast<std::uint32_t*>(sq_base + lane.params.sq_off.array);

            auto* cq_base = static_cast<std::uint8_t*>(lane.cq_ptr);
            auto* cq_head = reinterpret_cast<std::uint32_t*>(cq_base + lane.params.cq_off.head);
            auto* cq_tail = reinterpret_cast<std::uint32_t*>(cq_base + lane.params.cq_off.tail);
            auto* cq_mask = reinterpret_cast<std::uint32_t*>(cq_base + lane.params.cq_off.ring_mask);
            auto* cqes    = reinterpret_cast<io_uring_cqe*>(cq_base + lane.params.cq_off.cqes);

            const std::uint32_t tail  = *sq_tail;
            const std::uint32_t index = tail & *sq_mask;
            io_uring_sqe&       sqe   = lane.sqes[index];
            std::memset(&sqe, 0, sizeof(sqe));
            sqe.opcode    = IORING_OP_READ;
            sqe.fd        = _cold_fd;
            sqe.off       = file_offset;
            sqe.addr      = reinterpret_cast<std::uint64_t>(dst);
            sqe.len       = static_cast<std::uint32_t>(len);
            sqe.user_data = ++lane.req_id;

            sq_array[index] = index;
            std::atomic_ref<std::uint32_t>(*sq_tail).store(tail + 1, std::memory_order_release);

            const long submitted =
                ::syscall(__NR_io_uring_enter, lane.ring_fd, 1u, 0u, 0u, nullptr, 0);
            if (submitted < 0)
               return false;

            fire_yield_once();

            while (std::atomic_ref<std::uint32_t>(*cq_head).load(std::memory_order_acquire) ==
                   std::atomic_ref<std::uint32_t>(*cq_tail).load(std::memory_order_acquire))
            {
               const long rc = ::syscall(__NR_io_uring_enter, lane.ring_fd, 0u, 1u,
                                         IORING_ENTER_GETEVENTS, nullptr, 0);
               if (rc < 0 && errno != EINTR)
                  break;
            }

            const std::uint32_t head =
                std::atomic_ref<std::uint32_t>(*cq_head).load(std::memory_order_relaxed);
            if (head == std::atomic_ref<std::uint32_t>(*cq_tail).load(std::memory_order_acquire))
               return false;

            const io_uring_cqe& cqe = cqes[head & *cq_mask];
            const std::int32_t  res = cqe.res;
            std::atomic_ref<std::uint32_t>(*cq_head).store(head + 1, std::memory_order_release);
            return res == static_cast<std::int32_t>(len);
         }

         int                                         _cold_fd      = -1;
         bool                                        _enable_uring = false;
         std::size_t                                 _lane_count   = 1;
         bool                                        _active       = false;
         std::array<ColdRingLane, kColdRingLanes>    _lanes{};
      };

      struct HotBufferDeleter
      {
         std::size_t size = 0;
         void operator()(std::byte* p) const noexcept
         {
            if (p && size > 0)
               ::munmap(p, size);
         }
      };
      using HotBufferPtr = std::unique_ptr<std::byte, HotBufferDeleter>;

      HotBufferPtr make_mmap_segment(std::size_t bytes)
      {
         std::size_t aligned = align_up(bytes, 4096u);
         void*       raw     = ::mmap(nullptr, aligned, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
         if (raw == MAP_FAILED)
            throw std::bad_alloc();
         return HotBufferPtr{static_cast<std::byte*>(raw), HotBufferDeleter{aligned}};
      }

      struct alignas(64) PaddedReaderCount
      {
         std::atomic<std::uint64_t> value{0};
      };
   }  // namespace

   struct SegmentAllocator::Impl
   {
      static constexpr std::size_t kMaxSegments   = 1u << 16;  // 65,536 segments
      static constexpr std::size_t kReaderStripes = 16;

      struct SegmentSlot
      {
         std::atomic<std::byte*>    hot_data{nullptr};
         std::atomic<bool>          in_use{false};
         std::atomic<bool>          is_cold{false};
         std::atomic<bool>          is_sealed{false};
         std::atomic<std::size_t>   write_cachelines{0};
         std::atomic<std::int64_t>  live_cachelines{0};
         std::atomic<std::uint64_t> cold_file_offset{0};
      };

      std::filesystem::path            dir;
      SalConfig                        cfg;
      std::size_t                      max_control_slots  = 0;
      std::size_t                      segment_bytes      = 0;
      std::size_t                      segment_cachelines = 0;
      int                              cold_fd            = -1;
      std::unique_ptr<AsyncColdReader> cold_reader;

      std::atomic<std::uint64_t>* controls        = nullptr;
      std::atomic<std::uint64_t>* slot_gens       = nullptr;
      std::size_t                 ctrl_mmap_bytes = 0;

      std::vector<SegmentSlot>   segments{kMaxSegments};
      std::vector<HotBufferPtr>  owned_hot_buffers;
      std::vector<std::uint32_t> cold_segment_order;  // ordered by cold_file_offset

      mutable std::mutex         alloc_mutex;
      std::uint32_t              active_hot_seg = 0;
      std::uint32_t              next_seg_id    = 0;
      std::uint32_t              high_water_id  = 0;  // slot 0 reserved as null
      std::deque<std::uint32_t>  free_ids;
      std::vector<std::uint64_t> free_bitmap;  // O(1) membership guard mirroring free_ids

      mutable std::mutex     deferred_mutex;
      std::deque<PtrAddress> deferred_queue;

      mutable std::shared_mutex hook_mutex;
      FiberYieldHook            yield_hook;

      alignas(64) std::atomic<std::uint64_t> hot_reader_gen{0};
      mutable PaddedReaderCount active_hot_readers[2][kReaderStripes];

      std::atomic<std::size_t>   live_objects{0};
      std::atomic<std::uint64_t> cold_file_bytes{0};
      std::atomic<std::uint64_t> cold_reads{0};
      std::atomic<std::uint64_t> mfu_promotions{0};
      std::atomic<std::uint64_t> fiber_yields{0};
      std::atomic<std::uint32_t> mfu_difficulty{1};
      std::atomic<std::uint64_t> rng_state{0x9E3779B97F4A7C15ull};

      Impl(const std::filesystem::path& d, SalConfig c) : dir(d), cfg(c)
      {
         max_control_slots =
             std::clamp<std::size_t>(cfg.max_control_slots, 1024ull, 1ull << 28);
         std::size_t min_seg = std::max<std::size_t>(cfg.segment_bytes, 4096);
         segment_cachelines  = std::bit_ceil(align_up(min_seg, kCachelineBytes) / kCachelineBytes);
         segment_bytes       = segment_cachelines * kCachelineBytes;
         mfu_difficulty.store(std::max(1u, cfg.mfu_difficulty), std::memory_order_relaxed);

         // Reserve virtual control and generation arrays with MAP_NORESERVE so Linux
         // demand-pages untouched slots with zero upfront RSS while keeping ~2ns raw base
         // pointers stable for lock-free hot reads without array reallocation stalls.
         ctrl_mmap_bytes = max_control_slots * sizeof(std::atomic<std::uint64_t>);
         int map_flags   = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
         map_flags |= MAP_NORESERVE;
#endif
         void* mem = ::mmap(nullptr, ctrl_mmap_bytes, PROT_READ | PROT_WRITE, map_flags, -1, 0);
         if (mem == MAP_FAILED)
            mem = ::mmap(nullptr, ctrl_mmap_bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
         if (mem == MAP_FAILED)
            throw std::bad_alloc();
         controls = static_cast<std::atomic<std::uint64_t>*>(mem);

         void* gen_mem =
             ::mmap(nullptr, ctrl_mmap_bytes, PROT_READ | PROT_WRITE, map_flags, -1, 0);
         if (gen_mem == MAP_FAILED)
            gen_mem = ::mmap(nullptr, ctrl_mmap_bytes, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
         if (gen_mem == MAP_FAILED)
         {
            ::munmap(controls, ctrl_mmap_bytes);
            controls = nullptr;
            throw std::bad_alloc();
         }
         slot_gens = static_cast<std::atomic<std::uint64_t>*>(gen_mem);

         if (cfg.ephemeral_cold_file)
         {
            // ReadOnly stores never create or truncate dir/segments.cold owned by another process.
            std::string tmpl =
                (std::filesystem::temp_directory_path() / "veritrie_cold_XXXXXX").string();
            cold_fd = ::mkstemp(tmpl.data());
            if (cold_fd >= 0)
               ::unlink(tmpl.c_str());
         }
         else
         {
            std::filesystem::create_directories(dir);
            auto cold_path = dir / "segments.cold";
            cold_fd =
                ::open(cold_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
         }
         if (cold_fd < 0)
         {
            ::munmap(slot_gens, ctrl_mmap_bytes);
            ::munmap(controls, ctrl_mmap_bytes);
            slot_gens = nullptr;
            controls  = nullptr;
            throw std::runtime_error("Failed to open SAL cold segment file in " + dir.string());
         }

         cold_reader    = std::make_unique<AsyncColdReader>(cold_fd, cfg.enable_io_uring);
         active_hot_seg = create_hot_segment_locked();
      }

      ~Impl()
      {
         cold_reader.reset();
         if (cold_fd >= 0)
            ::close(cold_fd);
         owned_hot_buffers.clear();
         if (slot_gens)
            ::munmap(slot_gens, ctrl_mmap_bytes);
         if (controls)
            ::munmap(controls, ctrl_mmap_bytes);
      }

      std::uint32_t create_hot_segment_locked()
      {
         if (next_seg_id >= kMaxSegments)
            throw std::runtime_error("SAL segment table exhausted");
         std::uint32_t sid = next_seg_id++;
         auto          buf = make_mmap_segment(segment_bytes);
         segments[sid].hot_data.store(buf.get(), std::memory_order_release);
         segments[sid].write_cachelines.store(0, std::memory_order_relaxed);
         segments[sid].live_cachelines.store(0, std::memory_order_relaxed);
         segments[sid].is_cold.store(false, std::memory_order_relaxed);
         segments[sid].is_sealed.store(false, std::memory_order_relaxed);
         segments[sid].in_use.store(true, std::memory_order_release);
         owned_hot_buffers.push_back(std::move(buf));
         return sid;
      }

      std::pair<std::uint32_t, std::size_t> reserve_hot_space_locked(std::size_t needed_cl)
      {
         if (needed_cl > segment_cachelines)
            throw std::runtime_error("SAL object exceeds segment_bytes capacity");

         auto& cur  = segments[active_hot_seg];
         auto  wpos = cur.write_cachelines.load(std::memory_order_relaxed);
         if (wpos + needed_cl > segment_cachelines)
         {
            cur.is_sealed.store(true, std::memory_order_release);
            active_hot_seg = create_hot_segment_locked();
            wpos           = 0;
         }
         segments[active_hot_seg].write_cachelines.store(wpos + needed_cl,
                                                         std::memory_order_relaxed);
         segments[active_hot_seg].live_cachelines.fetch_add(static_cast<std::int64_t>(needed_cl),
                                                            std::memory_order_relaxed);
         return {active_hot_seg, wpos};
      }

      void mark_slot_free_locked(std::uint32_t id, bool front = true)
      {
         const std::size_t   word = static_cast<std::size_t>(id) >> 6;
         const std::uint64_t bit  = 1ull << (id & 63u);
         if (word >= free_bitmap.size())
            free_bitmap.resize(word + 1, 0ull);
         if ((free_bitmap[word] & bit) == 0)
         {
            free_bitmap[word] |= bit;
            if (front)
               free_ids.push_front(id);
            else
               free_ids.push_back(id);
         }
      }

      bool try_claim_free_bit_locked(std::uint32_t id) noexcept
      {
         const std::size_t   word = static_cast<std::size_t>(id) >> 6;
         const std::uint64_t bit  = 1ull << (id & 63u);
         if (word >= free_bitmap.size() || (free_bitmap[word] & bit) == 0)
            return false;
         free_bitmap[word] &= ~bit;
         return true;
      }

      std::uint32_t claim_control_slot_locked(PtrAddress hint)
      {
         auto bump_gen = [&](std::uint32_t id) -> std::uint32_t
         {
            slot_gens[id].fetch_add(1, std::memory_order_release);
            return id;
         };

         // 1. Try 16-slot cacheline-co-located sibling group first when locality_hint is set.
         // free_bitmap turns hinted slot claims from O(|free_ids|) scan+erase into O(1).
         if (hint)
         {
            std::uint32_t group_base = (hint.value / kSiblingGroupSlots) * kSiblingGroupSlots;
            std::uint32_t start      = std::max<std::uint32_t>(1u, group_base);
            std::uint32_t end        = static_cast<std::uint32_t>(std::min<std::size_t>(
                max_control_slots, static_cast<std::size_t>(group_base) + kSiblingGroupSlots));
            for (std::uint32_t cand = start; cand < end; ++cand)
            {
               if (cand > high_water_id)
               {
                  // Advance high_water_id up to cand, placing skipped intermediate slots on free_ids
                  while (high_water_id + 1 < cand)
                  {
                     ++high_water_id;
                     mark_slot_free_locked(high_water_id, /*front=*/false);
                  }
                  high_water_id = cand;
                  return bump_gen(cand);
               }
               if (controls[cand].load(std::memory_order_acquire) == 0 &&
                   try_claim_free_bit_locked(cand))
               {
                  return bump_gen(cand);
               }
            }
         }

         // 2. Pop from LIFO/FIFO free queue, skipping entries already claimed via locality_hint.
         while (!free_ids.empty())
         {
            std::uint32_t id = free_ids.front();
            free_ids.pop_front();
            if (controls[id].load(std::memory_order_acquire) == 0 &&
                try_claim_free_bit_locked(id))
            {
               return bump_gen(id);
            }
         }

         if (static_cast<std::size_t>(high_water_id) + 1 >= max_control_slots)
            throw std::runtime_error("SAL control table exhausted");
         return bump_gen(++high_water_id);
      }

      void drain_hot_readers_generation(std::uint64_t gen) const noexcept
      {
         for (std::size_t i = 0; i < kReaderStripes; ++i)
         {
            while (active_hot_readers[gen][i].value.load(std::memory_order_seq_cst) != 0)
            {
               std::this_thread::yield();
            }
         }
      }

      bool should_promote_mfu() noexcept
      {
         std::uint64_t d = mfu_difficulty.load(std::memory_order_relaxed);
         if (d <= 1)
            return true;
         std::uint64_t x = rng_state.fetch_add(0x9E3779B97F4A7C15ull, std::memory_order_relaxed);
         x               = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
         x               = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
         x               = x ^ (x >> 31);
         return (x % (d * d)) == 0;
      }
   };

   SegmentAllocator::SegmentAllocator(const std::filesystem::path& dir, SalConfig cfg)
       : _impl(std::make_unique<Impl>(dir, cfg))
   {
   }

   SegmentAllocator::~SegmentAllocator() = default;

   PtrAddress SegmentAllocator::allocate(std::span<const std::byte> payload,
                                         ObjectKind                 kind,
                                         PtrAddress                 locality_hint)
   {
      const std::size_t total_bytes = sizeof(AllocHeader) + payload.size();
      const std::size_t needed_cl   = align_up(total_bytes, kCachelineBytes) / kCachelineBytes;

      std::lock_guard lk{_impl->alloc_mutex};
      std::uint32_t   id        = _impl->claim_control_slot_locked(locality_hint);
      auto [seg_id, seg_cl_idx] = _impl->reserve_hot_space_locked(needed_cl);
      std::byte* seg_base       = _impl->segments[seg_id].hot_data.load(std::memory_order_relaxed);
      std::byte* obj_ptr        = seg_base + seg_cl_idx * kCachelineBytes;

      auto* hdr           = new (obj_ptr) AllocHeader{};
      hdr->magic_and_kind = AllocHeader::pack_magic(kind);
      hdr->payload_size   = static_cast<std::uint32_t>(payload.size());
      hdr->address        = id;
      hdr->flags          = 0;

      if (!payload.empty())
         std::memcpy(obj_ptr + sizeof(AllocHeader), payload.data(), payload.size());

      std::uint64_t global_cl =
          static_cast<std::uint64_t>(seg_id) * _impl->segment_cachelines + seg_cl_idx;
      auto cw = ControlWord::pack(/*ref=*/1u, global_cl, /*is_pinned=*/true, /*is_read=*/false);
      _impl->controls[id].store(cw.raw, std::memory_order_release);
      _impl->live_objects.fetch_add(1, std::memory_order_relaxed);
      return PtrAddress{id};
   }

   std::uint32_t SegmentAllocator::retain(PtrAddress addr, std::uint32_t delta)
   {
      if (!addr || addr.value >= _impl->max_control_slots)
         throw std::out_of_range("SAL retain on invalid PtrAddress");
      if (delta == 0)
         return ref_count(addr);

      auto&         slot = _impl->controls[addr.value];
      std::uint64_t cur  = slot.load(std::memory_order_relaxed);
      while (true)
      {
         ControlWord   cw{cur};
         std::uint32_t r = cw.ref_count();
         if (r == 0)
            throw std::runtime_error("SAL retain on released object");
         if (delta > kMaxRefCount - r)
            throw std::overflow_error("SAL 21-bit ref_count overflow");
         std::uint64_t next =
             (cur & ~ControlWord::kRefMask) | static_cast<std::uint64_t>(r + delta);
         if (slot.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                        std::memory_order_relaxed))
         {
            return r + delta;
         }
      }
   }

   std::uint32_t SegmentAllocator::ref_count(PtrAddress addr) const noexcept
   {
      return inspect_control(addr).ref_count();
   }

   ControlWord SegmentAllocator::inspect_control(PtrAddress addr) const noexcept
   {
      if (!addr || addr.value >= _impl->max_control_slots)
         return {};
      return ControlWord{_impl->controls[addr.value].load(std::memory_order_acquire)};
   }

   bool SegmentAllocator::release(PtrAddress addr)
   {
      if (!addr || addr.value >= _impl->max_control_slots)
         return false;

      auto&         slot = _impl->controls[addr.value];
      std::uint64_t cur  = slot.load(std::memory_order_acquire);
      while (true)
      {
         ControlWord   cw{cur};
         std::uint32_t r = cw.ref_count();
         if (r == 0)
            throw std::runtime_error("SAL double-release on zero ref_count");
         if (r > 1)
         {
            std::uint64_t next = (cur & ~ControlWord::kRefMask) | static_cast<std::uint64_t>(r - 1);
            if (slot.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                           std::memory_order_acquire))
            {
               return false;
            }
         }
         else
         {
            // Keep location bits intact until drain_deferred_releases harvests children + size;
            // zero only ref_count bits to mark logically dead, then enqueue O(1) without recursion!
            std::uint64_t zombie = cur & ~ControlWord::kRefMask;
            if (slot.compare_exchange_weak(cur, zombie, std::memory_order_acq_rel,
                                           std::memory_order_acquire))
            {
               std::lock_guard qlk{_impl->deferred_mutex};
               _impl->deferred_queue.push_back(addr);
               return true;
            }
         }
      }
   }

   std::uint64_t SegmentAllocator::enter_hot_read() const noexcept
   {
      const std::size_t stripe =
          std::hash<std::thread::id>{}(std::this_thread::get_id()) % Impl::kReaderStripes;
      while (true)
      {
         const std::uint64_t gen = _impl->hot_reader_gen.load(std::memory_order_acquire) & 1ull;
         _impl->active_hot_readers[gen][stripe].value.fetch_add(1, std::memory_order_seq_cst);
         if ((_impl->hot_reader_gen.load(std::memory_order_seq_cst) & 1ull) == gen)
            return 0x10000ull | (gen << 8) | static_cast<std::uint64_t>(stripe);
         _impl->active_hot_readers[gen][stripe].value.fetch_sub(1, std::memory_order_release);
      }
   }

   void SegmentAllocator::leave_hot_read(std::uint64_t token) const noexcept
   {
      if (!token)
         return;
      const std::uint64_t gen    = (token >> 8) & 1ull;
      const std::size_t   stripe = static_cast<std::size_t>(token & 0xFFull);
      _impl->active_hot_readers[gen][stripe].value.fetch_sub(1, std::memory_order_release);
   }

   std::uint64_t SegmentAllocator::slot_generation(PtrAddress addr) const noexcept
   {
      if (!addr || addr.value >= _impl->max_control_slots)
         return 0;
      return _impl->slot_gens[addr.value].load(std::memory_order_acquire);
   }

   std::vector<std::span<const char>> SegmentAllocator::memory_spans() const
   {
      std::vector<std::span<const char>> spans;
      if (_impl->controls)
         spans.emplace_back(reinterpret_cast<const char*>(_impl->controls), _impl->ctrl_mmap_bytes);
      if (_impl->slot_gens)
         spans.emplace_back(reinterpret_cast<const char*>(_impl->slot_gens), _impl->ctrl_mmap_bytes);
      std::lock_guard lk{_impl->alloc_mutex};
      for (const auto& buf : _impl->owned_hot_buffers)
      {
         if (buf)
            spans.emplace_back(reinterpret_cast<const char*>(buf.get()), buf.get_deleter().size);
      }
      return spans;
   }

   std::size_t SegmentAllocator::drain_deferred_releases(std::size_t              max_steps,
                                                         const ChildEnumeratorFn& child_enumerator)
   {
      std::size_t            drained = 0;
      std::vector<std::byte> cold_scratch;

      while (drained < max_steps)
      {
         PtrAddress addr{};
         {
            std::lock_guard qlk{_impl->deferred_mutex};
            if (_impl->deferred_queue.empty())
               break;
            addr = _impl->deferred_queue.front();
            _impl->deferred_queue.pop_front();
         }

         std::uint64_t guard_token = enter_hot_read();
         auto          release_guard = [&]() noexcept
         {
            if (guard_token)
            {
               leave_hot_read(guard_token);
               guard_token = 0;
            }
         };

         std::uint32_t seg_id  = 0;
         std::size_t   used_cl = 0;
         try
         {
            ControlWord   cw{_impl->controls[addr.value].load(std::memory_order_seq_cst)};
            std::uint64_t cl_off     = cw.cacheline_offset();
            seg_id                   = static_cast<std::uint32_t>(cl_off / _impl->segment_cachelines);
            std::size_t   seg_cl_idx = static_cast<std::size_t>(cl_off % _impl->segment_cachelines);

            const AllocHeader* hdr     = nullptr;
            const std::byte*   payload = nullptr;
            if (cw.pinned())
            {
               std::byte* base = _impl->segments[seg_id].hot_data.load(std::memory_order_acquire);
               hdr     = reinterpret_cast<const AllocHeader*>(base + seg_cl_idx * kCachelineBytes);
               payload = base + seg_cl_idx * kCachelineBytes + sizeof(AllocHeader);
            }
            else
            {
               release_guard();
               std::uint64_t file_off =
                   _impl->segments[seg_id].cold_file_offset.load(std::memory_order_acquire) +
                   seg_cl_idx * kCachelineBytes;
               cold_scratch.resize(kCachelineBytes);
               _impl->cold_reader->read_exact(file_off, cold_scratch.data(), kCachelineBytes, {});
               auto*       h0      = reinterpret_cast<const AllocHeader*>(cold_scratch.data());
               std::size_t full_sz = align_up(sizeof(AllocHeader) + h0->payload_size, kCachelineBytes);
               if (full_sz > kCachelineBytes && child_enumerator)
               {
                  cold_scratch.resize(full_sz);
                  _impl->cold_reader->read_exact(file_off + kCachelineBytes,
                                                 cold_scratch.data() + kCachelineBytes,
                                                 full_sz - kCachelineBytes, {});
               }
               hdr     = reinterpret_cast<const AllocHeader*>(cold_scratch.data());
               payload = cold_scratch.data() + sizeof(AllocHeader);
            }

            used_cl =
                align_up(sizeof(AllocHeader) + hdr->payload_size, kCachelineBytes) / kCachelineBytes;

            if (child_enumerator)
            {
               auto emit_child = [this](PtrAddress child)
               {
                  if (child)
                     release(child);
               };
               child_enumerator(hdr->kind(), {payload, hdr->payload_size}, emit_child);
            }
         }
         catch (...)
         {
            release_guard();
            throw;
         }
         release_guard();

         _impl->segments[seg_id].live_cachelines.fetch_sub(static_cast<std::int64_t>(used_cl),
                                                           std::memory_order_acq_rel);
         _impl->controls[addr.value].store(0, std::memory_order_release);
         {
            std::lock_guard alk{_impl->alloc_mutex};
            _impl->mark_slot_free_locked(addr.value, /*front=*/true);
         }
         _impl->live_objects.fetch_sub(1, std::memory_order_relaxed);
         ++drained;
      }
      return drained;
   }

   std::span<const std::byte> SegmentAllocator::acquire_view(
       PtrAddress                             addr,
       ObjectKind&                            out_kind,
       std::optional<std::vector<std::byte>>& cold_buf,
       std::uint64_t&                         hot_token)
   {
      if (!addr || addr.value >= _impl->max_control_slots)
         throw std::out_of_range("SAL read on invalid PtrAddress");

      auto&         slot = _impl->controls[addr.value];
      std::uint64_t raw  = slot.load(std::memory_order_seq_cst);
      ControlWord   cw{raw};
      if (cw.ref_count() == 0)
         throw std::runtime_error("SAL read on released PtrAddress");

      // Fast path: pinned/resident hot segment (~2ns direct pointer dereference, zero syscalls)
      if (cw.pinned())
      {
         std::uint64_t cl_off     = cw.cacheline_offset();
         std::uint32_t seg_id     = static_cast<std::uint32_t>(cl_off / _impl->segment_cachelines);
         std::size_t   seg_cl_idx = static_cast<std::size_t>(cl_off % _impl->segment_cachelines);
         std::byte*    base = _impl->segments[seg_id].hot_data.load(std::memory_order_acquire);
         const auto*   hdr =
             reinterpret_cast<const AllocHeader*>(base + seg_cl_idx * kCachelineBytes);
         assert(hdr->valid());
         out_kind = hdr->kind();
         return {base + seg_cl_idx * kCachelineBytes + sizeof(AllocHeader), hdr->payload_size};
      }

      // Cold path: release hot-read guard before disk I/O or fiber yield
      leave_hot_read(hot_token);
      hot_token = 0;

      FiberYieldHook hook_copy;
      {
         std::shared_lock hlk{_impl->hook_mutex};
         hook_copy = _impl->yield_hook;
      }
      auto wrapped_yield = [&]()
      {
         _impl->fiber_yields.fetch_add(1, std::memory_order_relaxed);
         if (hook_copy)
            hook_copy();
      };

      std::uint64_t cl_off     = cw.cacheline_offset();
      std::uint32_t cold_seg   = static_cast<std::uint32_t>(cl_off / _impl->segment_cachelines);
      std::size_t   seg_cl_idx = static_cast<std::size_t>(cl_off % _impl->segment_cachelines);
      std::uint64_t file_off =
          _impl->segments[cold_seg].cold_file_offset.load(std::memory_order_acquire) +
          seg_cl_idx * kCachelineBytes;

      cold_buf.emplace(kCachelineBytes);
      _impl->cold_reader->read_exact(file_off, cold_buf->data(), kCachelineBytes, wrapped_yield);
      _impl->cold_reads.fetch_add(1, std::memory_order_relaxed);

      const auto* hdr0 = reinterpret_cast<const AllocHeader*>(cold_buf->data());
      if (!hdr0->valid())
         throw std::runtime_error("Corrupt AllocHeader in SAL cold segment");

      std::size_t total_aligned =
          align_up(sizeof(AllocHeader) + hdr0->payload_size, kCachelineBytes);
      if (total_aligned > kCachelineBytes)
      {
         cold_buf->resize(total_aligned);
         // Complete remaining cachelines without double-counting the fiber yield of this logical read
         _impl->cold_reader->read_exact(file_off + kCachelineBytes,
                                        cold_buf->data() + kCachelineBytes,
                                        total_aligned - kCachelineBytes, {});
      }

      const auto* hdr = reinterpret_cast<const AllocHeader*>(cold_buf->data());
      out_kind        = hdr->kind();

      // Scan-resistant MFU policy:
      //   1st touch -> set read_bit (bit 63), do NOT promote single-scan cold items!
      //   2nd+ touch -> promote to hot resident segment with probability 1 / difficulty^2.
      if (!cw.read_marked())
      {
         std::uint64_t expected = raw;
         while (ControlWord{expected}.ref_count() > 0 && !ControlWord{expected}.pinned() &&
                !ControlWord{expected}.read_marked())
         {
            if (slot.compare_exchange_weak(expected, expected | ControlWord::kReadBit,
                                           std::memory_order_acq_rel, std::memory_order_acquire))
               break;
         }
      }
      else if (_impl->should_promote_mfu())
      {
         std::size_t     needed_cl = total_aligned / kCachelineBytes;
         std::lock_guard alk{_impl->alloc_mutex};
         std::uint64_t   cur = slot.load(std::memory_order_acquire);
         ControlWord     cur_cw{cur};
         if (cur_cw.ref_count() > 0 && !cur_cw.pinned() && cur_cw.cacheline_offset() == cl_off)
         {
            auto [hot_seg, hot_cl_idx] = _impl->reserve_hot_space_locked(needed_cl);
            std::byte* dst = _impl->segments[hot_seg].hot_data.load(std::memory_order_relaxed) +
                             hot_cl_idx * kCachelineBytes;
            std::memcpy(dst, cold_buf->data(), total_aligned);

            std::uint64_t hot_global_cl =
                static_cast<std::uint64_t>(hot_seg) * _impl->segment_cachelines + hot_cl_idx;
            while (cur_cw.ref_count() > 0 && !cur_cw.pinned() &&
                   cur_cw.cacheline_offset() == cl_off)
            {
               auto next = ControlWord::pack(cur_cw.ref_count(), hot_global_cl, /*is_pinned=*/true,
                                             /*is_read=*/true);
               if (slot.compare_exchange_weak(cur, next.raw, std::memory_order_acq_rel,
                                              std::memory_order_acquire))
               {
                  _impl->segments[cold_seg].live_cachelines.fetch_sub(
                      static_cast<std::int64_t>(needed_cl), std::memory_order_acq_rel);
                  _impl->mfu_promotions.fetch_add(1, std::memory_order_relaxed);
                  break;
               }
               cur_cw = ControlWord{cur};
            }
         }
      }

      return {cold_buf->data() + sizeof(AllocHeader), hdr->payload_size};
   }

   std::size_t SegmentAllocator::demote_to_budget(std::size_t max_hot_bytes)
   {
      std::lock_guard lk{_impl->alloc_mutex};
      if (max_hot_bytes > 0 &&
          _impl->owned_hot_buffers.size() * _impl->segment_bytes <= max_hot_bytes)
      {
         return 0;
      }

      std::size_t demoted = 0;

      auto unmap_hot_buffer = [&](std::uint32_t sid, std::byte* hot_ptr)
      {
         _impl->segments[sid].hot_data.store(nullptr, std::memory_order_release);
         const std::uint64_t prev_gen =
             _impl->hot_reader_gen.fetch_xor(1ull, std::memory_order_seq_cst) & 1ull;
         _impl->drain_hot_readers_generation(prev_gen);

         for (auto it = _impl->owned_hot_buffers.begin(); it != _impl->owned_hot_buffers.end();
              ++it)
         {
            if (it->get() == hot_ptr)
            {
               _impl->owned_hot_buffers.erase(it);
               break;
            }
         }
      };

      for (std::uint32_t sid = 0; sid < _impl->next_seg_id; ++sid)
      {
         if (max_hot_bytes > 0 &&
             _impl->owned_hot_buffers.size() * _impl->segment_bytes <= max_hot_bytes)
         {
            break;
         }

         auto& seg = _impl->segments[sid];
         if (!seg.in_use.load(std::memory_order_relaxed) ||
             seg.is_cold.load(std::memory_order_relaxed) ||
             !seg.is_sealed.load(std::memory_order_relaxed) || sid == _impl->active_hot_seg)
         {
            continue;
         }

         std::byte*  hot_ptr  = seg.hot_data.load(std::memory_order_acquire);
         std::size_t written  = seg.write_cachelines.load(std::memory_order_acquire);
         std::size_t byte_len = written * kCachelineBytes;
         if (seg.live_cachelines.load(std::memory_order_acquire) <= 0 || byte_len == 0)
         {
            seg.in_use.store(false, std::memory_order_release);
            if (hot_ptr)
               unmap_hot_buffer(sid, hot_ptr);
            continue;
         }

         std::uint64_t cold_off = _impl->cold_file_bytes.load(std::memory_order_relaxed);
         std::size_t   done     = 0;
         while (done < byte_len)
         {
            ssize_t w = ::pwrite(_impl->cold_fd, hot_ptr + done, byte_len - done,
                                 static_cast<off_t>(cold_off + done));
            if (w <= 0)
               throw std::runtime_error("SAL cold segment pwrite failed");
            done += static_cast<std::size_t>(w);
         }
         _impl->cold_file_bytes.store(cold_off + _impl->segment_bytes, std::memory_order_release);
         if (::ftruncate(_impl->cold_fd, static_cast<off_t>(cold_off + _impl->segment_bytes)) != 0)
         {
            throw std::runtime_error("SAL cold segment ftruncate expand failed");
         }

         seg.cold_file_offset.store(cold_off, std::memory_order_release);
         seg.is_cold.store(true, std::memory_order_release);
         _impl->cold_segment_order.push_back(sid);

         // Walk segment objects and clear kPinnedBit atomically on every live ControlBlock
         std::size_t cl = 0;
         while (cl < written)
         {
            const auto* hdr = reinterpret_cast<const AllocHeader*>(hot_ptr + cl * kCachelineBytes);
            if (!hdr->valid())
               break;
            std::size_t obj_cl =
                align_up(sizeof(AllocHeader) + hdr->payload_size, kCachelineBytes) /
                kCachelineBytes;
            std::uint64_t expected_cl_off =
                static_cast<std::uint64_t>(sid) * _impl->segment_cachelines + cl;
            auto&         cslot = _impl->controls[hdr->address];
            std::uint64_t cur   = cslot.load(std::memory_order_acquire);
            while (true)
            {
               ControlWord cw{cur};
               if (cw.cacheline_offset() != expected_cl_off || !cw.pinned())
                  break;
               std::uint64_t unpinned = cur & ~(ControlWord::kPinnedBit | ControlWord::kReadBit);
               if (cslot.compare_exchange_weak(cur, unpinned, std::memory_order_seq_cst,
                                               std::memory_order_acquire))
               {
                  break;
               }
            }
            cl += obj_cl;
         }

         unmap_hot_buffer(sid, hot_ptr);
         ++demoted;
      }
      return demoted;
   }

   std::size_t SegmentAllocator::demote_sealed_hot_segments()
   {
      return demote_to_budget(0);
   }

   std::size_t SegmentAllocator::prune_tail()
   {
      std::lock_guard lk{_impl->alloc_mutex};
      std::size_t     pruned = 0;

      while (!_impl->cold_segment_order.empty())
      {
         std::uint32_t tail_sid = _impl->cold_segment_order.back();
         auto&         seg      = _impl->segments[tail_sid];
         if (seg.live_cachelines.load(std::memory_order_acquire) != 0)
            break;

         std::uint64_t new_len = seg.cold_file_offset.load(std::memory_order_relaxed);
         if (::ftruncate(_impl->cold_fd, static_cast<off_t>(new_len)) != 0)
            throw std::runtime_error("SAL prune_tail ftruncate failed");
         _impl->cold_file_bytes.store(new_len, std::memory_order_release);
         seg.in_use.store(false, std::memory_order_release);
         seg.is_cold.store(false, std::memory_order_release);
         _impl->cold_segment_order.pop_back();
         ++pruned;
      }
      return pruned;
   }

   void SegmentAllocator::set_fiber_yield_hook(FiberYieldHook hook)
   {
      std::unique_lock hlk{_impl->hook_mutex};
      _impl->yield_hook = std::move(hook);
   }

   void SegmentAllocator::set_mfu_difficulty(std::uint32_t difficulty) noexcept
   {
      _impl->mfu_difficulty.store(std::max(1u, difficulty), std::memory_order_relaxed);
   }

   SalStats SegmentAllocator::stats() const
   {
      SalStats s{};
      s.live_objects    = _impl->live_objects.load(std::memory_order_relaxed);
      s.cold_file_bytes = _impl->cold_file_bytes.load(std::memory_order_acquire);
      s.cold_reads      = _impl->cold_reads.load(std::memory_order_relaxed);
      s.mfu_promotions  = _impl->mfu_promotions.load(std::memory_order_relaxed);
      s.fiber_yields    = _impl->fiber_yields.load(std::memory_order_relaxed);
      s.io_uring_active = _impl->cold_reader && _impl->cold_reader->active();
      {
         std::lock_guard qlk{_impl->deferred_mutex};
         s.deferred_queue_depth = _impl->deferred_queue.size();
      }
      {
         std::lock_guard alk{_impl->alloc_mutex};
         for (std::uint32_t i = 0; i < _impl->next_seg_id; ++i)
         {
            if (!_impl->segments[i].in_use.load(std::memory_order_relaxed))
               continue;
            if (_impl->segments[i].is_cold.load(std::memory_order_relaxed))
               ++s.cold_segments;
            else
               ++s.hot_segments;
         }
         s.hot_segment_bytes =
             static_cast<std::uint64_t>(_impl->owned_hot_buffers.size()) * _impl->segment_bytes;
      }
      return s;
   }
}  // namespace veritrie
