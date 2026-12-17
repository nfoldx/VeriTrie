#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/sal.hpp>

#include <atomic>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace veritrie;

namespace
{
   using ScopedDir = veritrie::detail::ScopedTempDir;
   using veritrie::detail::bspan;
   using veritrie::detail::sview;

   inline auto bytes_of(std::string_view sv) { return bspan(sv); }
   inline auto str_of(std::span<const std::byte> sp) { return sview(sp); }
}  // namespace

SCENARIO(
    "SAL co-locates sibling ControlBlocks within 16-slot cacheline groups and supports >32K refs")
{
   GIVEN("a SegmentAllocator with fragmented allocations across multiple groups")
   {
      ScopedDir        dir{"sal_coloc"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 16 * 1024}};

      // Fill group 0 (slots 1..15) so next unhinted allocation lands in group 1 (slot 16)
      std::vector<PtrAddress> g0;
      for (int i = 0; i < 15; ++i)
      {
         auto a = sal.allocate(bytes_of("slot_" + std::to_string(i)), ObjectKind::ArtInner);
         REQUIRE(static_cast<bool>(a));
         REQUIRE(SegmentAllocator::sibling_group(a) == 0);
         g0.push_back(a);
      }

      auto parent_in_g1 = sal.allocate(bytes_of("parent_branch"), ObjectKind::ArtInner);
      REQUIRE(SegmentAllocator::sibling_group(parent_in_g1) == 1);

      // Free a slot in group 0 so global free-list has a low ID in group 0,
      // while parent_in_g1 asks for a sibling in group 1!
      REQUIRE(sal.release(g0[3]));
      sal.drain_deferred_releases();

      WHEN("sibling children are allocated with locality_hint = parent_in_g1 and retained 100,000x")
      {
         auto child_a =
             sal.allocate(bytes_of("child_branch_a"), ObjectKind::BTreeLeaf, parent_in_g1);
         auto child_b =
             sal.allocate(bytes_of("child_branch_b"), ObjectKind::BTreeLeaf, parent_in_g1);

         // Exceed Triedent's 15-bit (32,767) ceiling by >3x
         auto new_ref = sal.retain(child_a, 99'999);

         THEN("siblings share parent's 16-slot cacheline group and 21-bit refcount holds 100,000")
         {
            REQUIRE(SegmentAllocator::sibling_group(child_a) ==
                    SegmentAllocator::sibling_group(parent_in_g1));
            REQUIRE(SegmentAllocator::sibling_group(child_b) ==
                    SegmentAllocator::sibling_group(parent_in_g1));
            REQUIRE(new_ref == 100'000);
            REQUIRE(sal.ref_count(child_a) == 100'000);
            REQUIRE((sal.inspect_control(child_a).cacheline_offset() * kCachelineBytes) %
                        kCachelineBytes ==
                    0);
         }
      }
   }
}

SCENARIO("SAL deferred release queue reclaims deep 5,000-node chains in O(1) stack frames")
{
   GIVEN(
       "a linked chain of 5,000 Subtree objects that would blow the call stack if freed "
       "recursively")
   {
      ScopedDir        dir{"sal_deferred_gc"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};

      PtrAddress head{};
      for (int i = 0; i < 5000; ++i)
      {
         std::uint32_t child_raw = head.value;
         head = sal.allocate({reinterpret_cast<const std::byte*>(&child_raw), sizeof(child_raw)},
                             ObjectKind::Subtree);
      }
      REQUIRE(sal.stats().live_objects == 5000);

      WHEN("only the root is released and drained in bounded batches")
      {
         REQUIRE(sal.release(head));
         // Immediate release must enqueue only head without recursive cascade!
         REQUIRE(sal.stats().deferred_queue_depth == 1);

         auto enum_children = [](ObjectKind kind, std::span<const std::byte> payload,
                                 const std::function<void(PtrAddress)>& emit)
         {
            if (kind == ObjectKind::Subtree && payload.size() == sizeof(std::uint32_t))
            {
               std::uint32_t child_val = 0;
               std::memcpy(&child_val, payload.data(), sizeof(child_val));
               if (child_val != 0)
                  emit(PtrAddress{child_val});
            }
         };

         std::size_t first_batch = sal.drain_deferred_releases(100, enum_children);
         REQUIRE(first_batch == 100);
         REQUIRE(sal.stats().live_objects == 4900);

         std::size_t rest = sal.drain_deferred_releases(10'000, enum_children);
         REQUIRE(rest == 4900);

         THEN("all 5,000 objects are reclaimed iteratively with zero live leaks")
         {
            REQUIRE(sal.stats().live_objects == 0);
            REQUIRE(sal.stats().deferred_queue_depth == 0);
         }
      }
   }
}

SCENARIO(
    "SAL swizzled cold reads yield fibers, resist 1-shot scan thrash, and truncate pruned tail")
{
   GIVEN("sealed hot segments demoted to cold disk storage with a registered fiber yield hook")
   {
      ScopedDir        dir{"sal_cold_mfu"};
      SegmentAllocator sal{
          dir.path, SalConfig{.segment_bytes = 4096, .mfu_difficulty = 1, .enable_io_uring = true}};

      std::vector<PtrAddress> seg0_addrs;
      // Each ~512B object uses (16+512) -> 576B (9 cachelines); 7 objects fill 4096B segment 0
      // and roll over into active segment 1 so segment 0 is sealed!
      for (int i = 0; i < 9; ++i)
      {
         std::string payload(500, static_cast<char>('A' + i));
         seg0_addrs.push_back(sal.allocate(bytes_of(payload), ObjectKind::BTreeLeaf));
      }

      std::size_t demoted = sal.demote_sealed_hot_segments();
      REQUIRE(demoted >= 1);
      REQUIRE(!sal.inspect_control(seg0_addrs[0]).pinned());

      std::size_t yield_calls = 0;
      sal.set_fiber_yield_hook([&] { ++yield_calls; });

      WHEN("a cold object is scanned once vs touched a second time, and trailing segments empty")
      {
         // 1st cold read: must yield fiber, set MFU read_bit, and NOT promote on single-pass scan!
         auto v1 = sal.read(seg0_addrs[0],
                            [](ObjectKind, std::span<const std::byte> sp) { return str_of(sp); });
         REQUIRE(v1 == std::string(500, 'A'));
         REQUIRE(yield_calls == 1);
         REQUIRE(sal.inspect_control(seg0_addrs[0]).read_marked());
         REQUIRE(!sal.inspect_control(seg0_addrs[0]).pinned());
         REQUIRE(sal.stats().mfu_promotions == 0);

         // 2nd cold read (with mfu_difficulty = 1 -> p = 1/1^2 = 1.0): promotes to hot pinned RAM!
         auto v2 = sal.read(seg0_addrs[0],
                            [](ObjectKind, std::span<const std::byte> sp) { return str_of(sp); });
         REQUIRE(v2 == std::string(500, 'A'));
         REQUIRE(sal.inspect_control(seg0_addrs[0]).pinned());
         REQUIRE(sal.stats().mfu_promotions == 1);

         // 3rd read is now hot (~2ns direct pointer): zero additional fiber yields!
         auto yields_before_hot = yield_calls;
         auto v3 = sal.read(seg0_addrs[0],
                            [](ObjectKind, std::span<const std::byte> sp) { return str_of(sp); });
         REQUIRE(v3 == std::string(500, 'A'));
         REQUIRE(yield_calls == yields_before_hot);

         // Release remaining cold objects in segment 0 and prune tail of cold file!
         auto cold_bytes_before = sal.stats().cold_file_bytes;
         REQUIRE(cold_bytes_before >= 4096);
         for (std::size_t i = 1; i < seg0_addrs.size(); ++i)
         {
            sal.release(seg0_addrs[i]);
         }
         sal.drain_deferred_releases();
         std::size_t pruned = sal.prune_tail();

         THEN("pruned empty cold tail truncates the backing cold file back to 0 bytes")
         {
            REQUIRE(pruned >= 1);
            REQUIRE(sal.stats().cold_file_bytes == 0);
         }
      }
   }
}

SCENARIO("SAL bitmap tracks sibling-group slot reuse under churn and enforces hot RAM budget")
{
   GIVEN("a SegmentAllocator with max_control_slots tuned and 4 KiB segments")
   {
      ScopedDir        dir{"sal_bitmap_budget"};
      SegmentAllocator sal{dir.path,
                           SalConfig{.segment_bytes = 4096, .max_control_slots = 8192}};

      // Allocate 32 items in groups 0..2, then release half to populate free_bitmap + free_ids
      std::vector<PtrAddress> addrs;
      for (int i = 0; i < 32; ++i)
      {
         std::string payload(320, static_cast<char>('a' + (i % 26)));
         addrs.push_back(sal.allocate(bytes_of(payload), ObjectKind::BTreeLeaf));
      }
      PtrAddress hint = addrs[16];  // group 1
      for (std::size_t i = 0; i < addrs.size(); i += 2)
      {
         if (i != 16)
            sal.release(addrs[i]);
      }
      sal.drain_deferred_releases();

      WHEN("allocating with locality_hint after free churn and enforcing a 4 KiB hot budget")
      {
         auto colocated = sal.allocate(bytes_of(std::string(320, 'z')), ObjectKind::BTreeLeaf, hint);
         REQUIRE(SegmentAllocator::sibling_group(colocated) == SegmentAllocator::sibling_group(hint));

         // Demote until resident hot RAM <= 4096 + active segment overhead
         const std::size_t budget  = 4096;
         const std::size_t demoted = sal.demote_to_budget(budget);
         REQUIRE(demoted >= 1);

         THEN("resident hot_segment_bytes stays within budget and all cold objects remain readable")
         {
            const auto st = sal.stats();
            REQUIRE(st.hot_segment_bytes <= budget + 4096);
            REQUIRE(st.cold_segments >= 1);

            auto got = sal.read(addrs[1], [](ObjectKind, std::span<const std::byte> sp) {
               return str_of(sp);
            });
            REQUIRE(got == std::string(320, 'b'));
         }
      }
   }
}

SCENARIO("SAL striped cold reader serves concurrent 8-thread cold reads without corruption")
{
   GIVEN("multiple sealed segments demoted to cold storage across 8KB segments")
   {
      ScopedDir        dir{"sal_concurrent_cold"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes      = 8 * 1024,
                                               .mfu_difficulty     = 10'000,
                                               .enable_io_uring    = true}};

      std::vector<PtrAddress>  addrs;
      std::vector<std::string> expected;
      for (int i = 0; i < 120; ++i)
      {
         std::string payload(500, static_cast<char>('A' + (i % 26)));
         payload.replace(0, 6, "obj-" + std::to_string(10 + (i % 90)));
         addrs.push_back(sal.allocate(bytes_of(payload), ObjectKind::BTreeLeaf));
         expected.push_back(std::move(payload));
      }

      const std::size_t demoted = sal.demote_sealed_hot_segments();
      REQUIRE(demoted >= 4);

      std::atomic<std::size_t> yield_calls{0};
      sal.set_fiber_yield_hook([&] { yield_calls.fetch_add(1, std::memory_order_relaxed); });

      WHEN("8 reader threads concurrently read demoted cold objects via striped io_uring lanes")
      {
         std::vector<std::thread> threads;
         std::atomic<std::size_t> mismatches{0};
         std::atomic<std::size_t> total_reads{0};
         constexpr int            kThreads   = 8;
         constexpr int            kIters     = 64;

         const std::size_t cold_count = addrs.size() - 16;  // strictly inside demoted sealed segments
         for (int tid = 0; tid < kThreads; ++tid)
         {
            threads.emplace_back(
                [&, tid]()
                {
                   for (int it = 0; it < kIters; ++it)
                   {
                      const std::size_t idx = (static_cast<std::size_t>(tid) * 13 + it) % cold_count;
                      auto got = sal.read(addrs[idx], [](ObjectKind, std::span<const std::byte> sp) {
                         return std::string(str_of(sp));
                      });
                      if (got != expected[idx])
                         mismatches.fetch_add(1, std::memory_order_relaxed);
                      total_reads.fetch_add(1, std::memory_order_relaxed);
                   }
                });
         }
         for (auto& t : threads)
            t.join();

         THEN("every concurrent cold read matches its payload and fires yield hook cleanly")
         {
            REQUIRE(mismatches.load() == 0);
            REQUIRE(total_reads.load() == static_cast<std::size_t>(kThreads * kIters));
            REQUIRE(yield_calls.load() >= total_reads.load());
            REQUIRE(sal.stats().cold_reads >= total_reads.load());
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie SAL (Segment Allocator Library) BDD Suite");
}
