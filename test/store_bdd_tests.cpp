#include "bdd_lite.hpp"

#include <veritrie/dax_extent.hpp>
#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/pinned_handle.hpp>
#include <veritrie/store.hpp>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace veritrie;
using ScopedDir = veritrie::detail::ScopedTempDir;

namespace
{
   std::span<const char> cspan(std::string_view sv) noexcept
   {
      return {sv.data(), sv.size()};
   }

   std::string str(std::span<const char> s)
   {
      return {s.data(), s.size()};
   }
}  // namespace

SCENARIO("WriteSession persists multi-root ValueTag::Subtree slots alongside null slots")
{
   GIVEN("an empty VeriTrie Store")
   {
      ScopedDir dir{"veritrie_store_subtrees"};

      WHEN("a root packs 6 child ArtRoot slots matching psibase Revision::roots")
      {
         {
            Store store{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::Create};
            auto  ws = store.start_write_session();

            ArtRoot db_service;
            ws->upsert(db_service, cspan("acct/alice"), cspan("balance:100"));

            ArtRoot db_native;
            ws->upsert(db_native, cspan("meta/chain"), cspan("muabase"));

            ArtRoot db_proof;
            ws->upsert(db_proof, cspan("blk/1"), cspan("root-abc"));

            std::vector<ArtRoot> slots(6);
            slots[0] = db_service;
            slots[2] = db_native;
            slots[5] = db_proof;

            ArtRoot rev_root;
            ws->upsert_roots(rev_root, cspan("rev/0001"), slots);
            ws->set_top_root(rev_root);
         }

         THEN("opening ReadOnly allows WriteSession reads while rejecting all mutations")
         {
            Store reopened{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::ReadOnly};
            auto  ws  = reopened.start_write_session();
            auto  top = ws->get_top_root();
            REQUIRE(bool(top));

            std::vector<char>    ro_bytes;
            std::vector<ArtRoot> ro_subs;
            REQUIRE(ws->get(top, cspan("rev/0001"), &ro_bytes, &ro_subs));
            REQUIRE(ro_subs.size() == 6);
            auto v0 = ws->get(ro_subs[0], cspan("acct/alice"));
            REQUIRE(v0.has_value() && str(*v0) == "balance:100");

            bool upsert_rejected = false;
            try
            {
               ArtRoot dummy;
               ws->upsert(dummy, cspan("x"), cspan("y"));
            }
            catch (const std::runtime_error&)
            {
               upsert_rejected = true;
            }
            REQUIRE(upsert_rejected);

            bool set_top_rejected = false;
            try
            {
               ws->set_top_root(top);
            }
            catch (const std::runtime_error&)
            {
               set_top_rejected = true;
            }
            REQUIRE(set_top_rejected);
         }

         AND_THEN("reopening ReadWrite recovers top root and every nested child ArtRoot")
         {
            Store reopened{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::ReadWrite};
            auto  ws  = reopened.start_write_session();
            auto  top = ws->get_top_root();
            REQUIRE(bool(top));

            std::vector<char>    bytes_out;
            std::vector<ArtRoot> sub_roots;
            REQUIRE(ws->get(top, cspan("rev/0001"), &bytes_out, &sub_roots));
            REQUIRE(bytes_out.empty());
            REQUIRE(sub_roots.size() == 6);
            REQUIRE(bool(sub_roots[0]));
            REQUIRE(!sub_roots[1]);
            REQUIRE(bool(sub_roots[2]));
            REQUIRE(!sub_roots[3]);
            REQUIRE(!sub_roots[4]);
            REQUIRE(bool(sub_roots[5]));

            auto v0 = ws->get(sub_roots[0], cspan("acct/alice"));
            auto v2 = ws->get(sub_roots[2], cspan("meta/chain"));
            auto v5 = ws->get(sub_roots[5], cspan("blk/1"));
            REQUIRE(v0.has_value() && str(*v0) == "balance:100");
            REQUIRE(v2.has_value() && str(*v2) == "muabase");
            REQUIRE(v5.has_value() && str(*v5) == "root-abc");
         }
      }
   }
}

SCENARIO("Delta enforces quotas, nested Mark save/restore, and merged ordered cursor reads")
{
   GIVEN("a populated base ArtRoot and a bounded Delta overlay")
   {
      ScopedDir dir{"veritrie_store_delta"};
      Store     store{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::Temporary};
      auto      ws = store.start_write_session();

      ArtRoot base;
      ws->upsert(base, cspan("t/a"), cspan("base-a"));
      ws->upsert(base, cspan("t/b"), cspan("base-b"));
      ws->upsert(base, cspan("t/d"), cspan("base-d"));
      ws->upsert(base, cspan("u/x"), cspan("outside-prefix"));

      WHEN("nested save/restore Marks rollback partial mutations and quota overflow throws cleanly")
      {
         Delta delta;
         delta.set_quota_bytes(32);

         delta.put(cspan("t/b"), cspan("ovr-b"));  // 3 + 5 = 8 bytes
         REQUIRE(delta.bytes() == 8);
         auto m1 = delta.save();

         delta.erase(cspan("t/a"));                // +3 => 11 bytes
         delta.put(cspan("t/c"), cspan("new-c"));  // +8 => 19 bytes
         REQUIRE(delta.bytes() == 19);

         bool threw_quota = false;
         try
         {
            delta.put(cspan("t/big"), cspan("01234567890123456789"));  // +25 => 44 > 32
         }
         catch (const DeltaQuotaExceeded&)
         {
            threw_quota = true;
         }
         REQUIRE(threw_quota);
         REQUIRE(delta.bytes() == 19);

         auto m2 = delta.save();
         delta.put(cspan("t/e"), cspan("temp-e"));  // +9 => 28 bytes
         REQUIRE(delta.bytes() == 28);
         delta.restore(m2);
         REQUIRE(delta.bytes() == 19);

         THEN("merged get, lower_bound, less_than, and max reflect live overlay + tombstones")
         {
            std::vector<char> k, v;
            REQUIRE(!ws->get(base, delta, cspan("t/a"), &v));  // Tombstoned in delta
            REQUIRE(ws->get(base, delta, cspan("t/b"), &v) && str(v) == "ovr-b");
            REQUIRE(ws->get(base, delta, cspan("t/c"), &v) && str(v) == "new-c");
            REQUIRE(ws->get(base, delta, cspan("t/d"), &v) && str(v) == "base-d");

            REQUIRE(ws->get_greater_equal(base, delta, cspan("t/"), 2, &k, &v));
            REQUIRE(str(k) == "t/b");
            REQUIRE(str(v) == "ovr-b");

            REQUIRE(ws->get_greater_equal(base, delta, cspan("t/c"), 2, &k, &v));
            REQUIRE(str(k) == "t/c");
            REQUIRE(!ws->get_greater_equal(base, delta, cspan("t/z"), 2, &k, &v));

            REQUIRE(ws->get_less_than(base, delta, cspan("t/d"), 2, &k, &v));
            REQUIRE(str(k) == "t/c");
            REQUIRE(!ws->get_less_than(base, delta, cspan("t/b"), 2, &k, &v));

            REQUIRE(ws->get_max(base, delta, cspan("t/"), &k, &v));
            REQUIRE(str(k) == "t/d");
            REQUIRE(str(v) == "base-d");

            delta.erase(cspan("t/d"));
            REQUIRE(ws->get_max(base, delta, cspan("t/"), &k, &v));
            REQUIRE(str(k) == "t/c");

            delta.restore(m1);
            REQUIRE(delta.bytes() == 8);
            REQUIRE(ws->get(base, delta, cspan("t/a"), &v) && str(v) == "base-a");

            ws->apply(base, delta);
            REQUIRE(ws->get(base, cspan("t/b"), &v) && str(v) == "ovr-b");
            REQUIRE(ws->get(base, cspan("t/a"), &v) && str(v) == "base-a");
         }
      }
   }
}

SCENARIO("WriteSession splice and is_equal_weak maintain structural ART correctness across splits")
{
   GIVEN("two populated multi-node ART roots (> 80 entries forcing inner nodes)")
   {
      ScopedDir dir{"veritrie_store_splice"};
      Store     store{dir.path, StoreConfig{.segment_bytes = 256 * 1024}, OpenMode::Temporary};
      auto      ws = store.start_write_session();

      ArtRoot dst;
      ArtRoot src;
      for (int i = 0; i < 120; ++i)
      {
         char buf[32];
         std::snprintf(buf, sizeof(buf), "k/%04d", i);
         ws->upsert(dst, std::string_view{buf}, cspan("dst-val"));
         ws->upsert(src, std::string_view{buf}, cspan("src-val"));
      }
      ws->upsert(dst, cspan("only-dst"), cspan("keep-dst"));
      ws->upsert(src, cspan("k/0050"), cspan("special-50"));

      WHEN("splicing range [k/0020, k/0090) from src into dst")
      {
         ws->splice(dst, src, cspan("k/0020"), cspan("k/0090"));

         THEN("dst equals src inside [k/0020, k/0090) and keeps outside keys untouched")
         {
            REQUIRE(ws->is_equal_weak(dst, src, cspan("k/0020"), cspan("k/0090")));
            REQUIRE(!ws->is_equal_weak(dst, src, cspan("k/0000"), cspan("k/0120")));
            REQUIRE(!ws->is_empty(dst, cspan("k/0020"), cspan("k/0090")));
            REQUIRE(ws->is_empty(dst, cspan("z/0000"), cspan("z/9999")));

            std::vector<char> v;
            REQUIRE(ws->get(dst, cspan("k/0019"), &v) && str(v) == "dst-val");
            REQUIRE(ws->get(dst, cspan("k/0020"), &v) && str(v) == "src-val");
            REQUIRE(ws->get(dst, cspan("k/0050"), &v) && str(v) == "special-50");
            REQUIRE(ws->get(dst, cspan("k/0089"), &v) && str(v) == "src-val");
            REQUIRE(ws->get(dst, cspan("k/0090"), &v) && str(v) == "dst-val");
            REQUIRE(ws->get(dst, cspan("only-dst"), &v) && str(v) == "keep-dst");
         }
      }
   }
}

SCENARIO("Store recovers cleanly from torn tails while ReadOnly rejects corrupt tails and compact shrinks logs")
{
   GIVEN("a persistent Store with multiple commits")
   {
      ScopedDir dir{"veritrie_store_recovery_compact"};
      std::uintmax_t pre_compact_bytes = 0;

      {
         Store store{dir.path, StoreConfig{.segment_bytes = 64 * 1024, .sync = SyncPolicy::Flush},
                     OpenMode::Create};
         auto  ws = store.start_write_session();
         ArtRoot root;
         for (int i = 0; i < 60; ++i)
         {
            ws->upsert(root, cspan("counter"), std::string_view(std::to_string(i)));
            ws->set_top_root(root);
         }
         ArtRoot loc;
         ws->upsert(loc, cspan("local/node"), cspan("v-local"));
         ws->set_local_root(loc);
      }

      pre_compact_bytes = std::filesystem::file_size(dir.path / "veritrie.log");

      WHEN("a torn garbage tail is appended at EOF of veritrie.log")
      {
         {
            std::ofstream ofs(dir.path / "veritrie.log", std::ios::binary | std::ios::app);
            const char    garbage[] = "TORN_TAIL_BYTES_0123456789";
            ofs.write(garbage, sizeof(garbage));
         }

         THEN("ReadOnly rejects the torn tail while ReadWrite truncates and preserves committed roots")
         {
            bool ro_threw = false;
            try
            {
               Store ro{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::ReadOnly};
            }
            catch (const std::runtime_error&)
            {
               ro_threw = true;
            }
            REQUIRE(ro_threw);

            Store rw{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::ReadWrite};
            auto  ws = rw.start_write_session();
            auto  v  = ws->get(ws->get_top_root(), cspan("counter"));
            auto  lv = ws->get(ws->get_local_root(), cspan("local/node"));
            REQUIRE(v.has_value() && str(*v) == "59");
            REQUIRE(lv.has_value() && str(*lv) == "v-local");

            rw.compact();
            const auto post_compact_bytes = std::filesystem::file_size(dir.path / "veritrie.log");
            REQUIRE(post_compact_bytes < pre_compact_bytes);

            Store ro_after{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::ReadOnly};
            auto  rs = ro_after.start_read_session();
            REQUIRE(!ro_after.read_only() ? false : true);
         }
      }
   }
}

SCENARIO("Temporary stores isolate sibling temp paths, clone() isolates mutations, and legacy Triedent dirs fail")
{
   GIVEN("a shared temp parent directory and source Store")
   {
      ScopedDir parent{"veritrie_store_temp_clone"};
      const auto sentinel = parent.path / "keep_me.txt";
      {
         std::ofstream ofs(sentinel);
         ofs << "intact";
      }

      {
         Store tmp{parent.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::Temporary};
         auto  ws = tmp.start_write_session();
         ArtRoot root;
         ws->upsert(root, cspan("shared/key"), cspan("initial"));
         ws->set_top_root(root);

         auto cloned = tmp.clone();
         auto cws    = cloned->start_write_session();
         auto croot  = cws->get_top_root();
         REQUIRE(cws->get(croot, cspan("shared/key")).has_value());
         cws->upsert(croot, cspan("shared/key"), cspan("cloned-mutated"));
         cws->upsert(croot, cspan("clone-only"), cspan("yes"));
         cws->set_top_root(croot);

         auto orig_val = ws->get(ws->get_top_root(), cspan("shared/key"));
         REQUIRE(orig_val.has_value() && str(*orig_val) == "initial");
         REQUIRE(!ws->get(ws->get_top_root(), cspan("clone-only")).has_value());
      }

      REQUIRE(std::filesystem::exists(sentinel));

      WHEN("opening a legacy Triedent directory containing hot/cold/data markers")
      {
         ScopedDir legacy_dir{"veritrie_reject_triedent"};
         {
            std::ofstream ofs(legacy_dir.path / "hot");
            ofs << "legacy";
         }
         bool rejected = false;
         try
         {
            Store bad{legacy_dir.path, StoreConfig{}, OpenMode::Create};
         }
         catch (const std::runtime_error&)
         {
            rejected = true;
         }
         REQUIRE(rejected);
      }
   }
}

SCENARIO("Store enforces exclusive writer locking while permitting concurrent ReadOnly readers")
{
   GIVEN("an already open writable Store")
   {
      ScopedDir dir{"veritrie_store_flock"};
      Store     writer{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::Create};
      {
         auto ws = writer.start_write_session();
         ArtRoot r;
         ws->upsert(r, cspan("guard/key"), cspan("live-value"));
         ws->set_top_root(r);
      }

      WHEN("a second writable Store tries Create, ReadWrite, or Trunc on the same directory")
      {
         for (OpenMode m : {OpenMode::Create, OpenMode::ReadWrite, OpenMode::Trunc})
         {
            bool locked_out = false;
            try
            {
               Store second{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, m};
            }
            catch (const std::runtime_error&)
            {
               locked_out = true;
            }
            REQUIRE(locked_out);
         }

         THEN("the first writer's state remains intact (never truncated) and ReadOnly opens cleanly")
         {
            Store ro{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::ReadOnly};
            auto  ws = ro.start_write_session();
            auto  v  = ws->get(ws->get_top_root(), cspan("guard/key"));
            REQUIRE(v.has_value() && str(*v) == "live-value");
         }
      }
   }
}

SCENARIO("Store checkpoints accelerate tail recovery via veritrie.ckpt and auto-demote hot segments")
{
   GIVEN("a Store configured with small hot_cache_budget_bytes and auto_compact_bytes")
   {
      ScopedDir dir{"veritrie_store_ckpt_budget"};

      {
         Store store{dir.path,
                     StoreConfig{.segment_bytes          = 4096,
                                 .sync                   = SyncPolicy::Flush,
                                 .hot_cache_budget_bytes = 4096,
                                 .auto_compact_bytes     = 8192},
                     OpenMode::Create};
         auto  ws = store.start_write_session();
         ArtRoot root;
         for (int i = 0; i < 40; ++i)
         {
            std::string val(320, static_cast<char>('A' + (i % 26)));
            ws->upsert(root, "k/" + std::to_string(i), val);
            ws->set_top_root(root);
         }
         REQUIRE(store.allocator().stats().hot_segment_bytes <= 8192);

         // Explicitly force an inline checkpoint + incremental trailing commit
         store.checkpoint();
         ws->upsert(root, cspan("k/tail"), cspan("post-ckpt-value"));
         ws->set_top_root(root);
         REQUIRE(std::filesystem::exists(dir.path / "veritrie.ckpt"));
      }

      WHEN("reopening from veritrie.ckpt, corrupting the sidecar falls back cleanly, and compact resets offset")
      {
         {
            Store rw{dir.path, StoreConfig{.segment_bytes = 4096}, OpenMode::ReadWrite};
            REQUIRE(rw.last_recovery_offset() > 8);
            auto ws   = rw.start_write_session();
            auto top  = ws->get_top_root();
            auto v0   = ws->get(top, cspan("k/0"));
            auto v39  = ws->get(top, cspan("k/39"));
            auto vtl  = ws->get(top, cspan("k/tail"));
            REQUIRE(v0.has_value() && str(*v0) == std::string(320, 'A'));
            REQUIRE(v39.has_value() && str(*v39) == std::string(320, 'N'));
            REQUIRE(vtl.has_value() && str(*vtl) == "post-ckpt-value");
         }

         // Corrupt veritrie.ckpt -> Store must silently fall back to offset 8 full recovery
         {
            std::ofstream ofs(dir.path / "veritrie.ckpt", std::ios::binary | std::ios::trunc);
            ofs << "CORRUPTED_CKPT_HINT";
         }
         {
            Store rw_fallback{dir.path, StoreConfig{.segment_bytes = 4096}, OpenMode::ReadWrite};
            REQUIRE(rw_fallback.last_recovery_offset() == 8);
            auto ws = rw_fallback.start_write_session();
            auto v  = ws->get(ws->get_top_root(), cspan("k/tail"));
            REQUIRE(v.has_value() && str(*v) == "post-ckpt-value");

            rw_fallback.compact();
         }

         {
            Store rw_after_compact{dir.path, StoreConfig{.segment_bytes = 4096}, OpenMode::ReadWrite};
            REQUIRE(rw_after_compact.last_recovery_offset() == 8);
            auto ws = rw_after_compact.start_write_session();
            auto v  = ws->get(ws->get_top_root(), cspan("k/tail"));
            REQUIRE(v.has_value() && str(*v) == "post-ckpt-value");
         }
      }
   }
}

SCENARIO("Store skips duplicate set_top_root frames and finishes concurrent durable syncs safely")
{
   GIVEN("an initialized writable Store with SyncPolicy::Flush")
   {
      ScopedDir dir{"veritrie_store_noop_sync"};
      Store     store{dir.path, StoreConfig{.segment_bytes = 64 * 1024, .sync = SyncPolicy::Flush},
                  OpenMode::Create};
      auto      ws = store.start_write_session();

      ArtRoot root;
      ws->upsert(root, cspan("alpha"), cspan("one"));
      ws->set_top_root(root, /*urgent=*/true);
      const auto bytes_after_first = std::filesystem::file_size(dir.path / "veritrie.log");

      WHEN("set_top_root is called repeatedly with the identical ArtRoot and urgent barrier")
      {
         ws->set_top_root(root, /*urgent=*/false);
         ws->set_top_root(root, /*urgent=*/true);
         const auto bytes_after_noop = std::filesystem::file_size(dir.path / "veritrie.log");

         THEN("no duplicate commit frames are appended to veritrie.log")
         {
            REQUIRE(bytes_after_noop == bytes_after_first);
         }
      }

      WHEN("multiple threads invoke set_top_root with urgent durable barriers concurrently")
      {
         std::vector<std::thread> threads;
         for (int t = 0; t < 4; ++t)
         {
            threads.emplace_back(
                [&]()
                {
                   auto tws = store.start_write_session();
                   for (int i = 0; i < 8; ++i)
                   {
                      auto cur = tws->get_top_root();
                      tws->set_top_root(cur, /*urgent=*/true);
                   }
                });
         }
         for (auto& th : threads)
            th.join();

         auto v = ws->get(ws->get_top_root(), cspan("alpha"));
         REQUIRE(v.has_value() && str(*v) == "one");
      }
   }
}

SCENARIO("Contiguous-arena Delta orders binary keys consistently and compacts overwrites cleanly")
{
   GIVEN("a Store and Delta receiving high-bit binary keys, overwrites, and nested savepoints")
   {
      ScopedDir dir{"veritrie_delta_arena_binary"};
      Store     store{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::Temporary};
      auto      ws = store.start_write_session();

      ArtRoot base;
      const std::string k_low("\x00\x01", 2);
      const std::string k_mid("\x7f\xff", 2);
      const std::string k_hi("\x80\x00", 2);
      const std::string k_max("\xff\xfe", 2);
      ws->upsert(base, k_low, cspan("b-low"));
      ws->upsert(base, k_hi, cspan("b-hi"));

      Delta delta;
      delta.put(k_max, cspan("d-max"));
      delta.put(k_mid, cspan("d-mid"));

      std::vector<char> k, v;
      REQUIRE(ws->get_greater_equal(base, delta, k_low, 0, &k, &v) && str(k) == k_low);
      REQUIRE(ws->get_greater_equal(base, delta, k_mid, 0, &k, &v) && str(v) == "d-mid");
      REQUIRE(ws->get_less_than(base, delta, k_hi, 0, &k, &v) && str(k) == k_mid);
      REQUIRE(ws->get_less_than(base, delta, k_max, 0, &k, &v) && str(k) == k_hi);

      // Erase base key then restore across two savepoints
      auto m1 = delta.save();
      delta.erase(k_low);
      delta.put(k_mid, cspan("mut-1"));
      auto m2 = delta.save();
      delta.put(k_hi, cspan("mut-2"));
      delta.restore(m2);
      REQUIRE(ws->get(base, delta, k_hi, &v) && str(v) == "b-hi");
      REQUIRE(ws->get(base, delta, k_mid, &v) && str(v) == "mut-1");
      REQUIRE(!ws->get(base, delta, k_low, &v));
      delta.restore(m1);
      REQUIRE(ws->get(base, delta, k_low, &v) && str(v) == "b-low");
      REQUIRE(ws->get(base, delta, k_mid, &v) && str(v) == "d-mid");

      delta.commit_all_marks();
      // Repeated overwrites of single key should trigger arena compaction cleanly without quota inflation
      delta.set_quota_bytes(4096);
      for (int i = 0; i < 400; ++i)
      {
         std::string payload(512, static_cast<char>('A' + (i % 26)));
         delta.put(cspan("hot-key"), payload);
      }
      REQUIRE(delta.bytes() == 14 + 7 + 512);
      REQUIRE(ws->get(base, delta, cspan("hot-key"), &v) && v.size() == 512);

      ws->apply(base, delta);
      REQUIRE(ws->get(base, cspan("hot-key"), &v) && v.size() == 512);
      delta.clear();
      REQUIRE(delta.empty());
      REQUIRE(delta.bytes() == 0);
      delta.put(cspan("reused"), cspan("ok"));
      REQUIRE(delta.bytes() == 8);
   }
}

SCENARIO("PinnedStatePool isolates speculative state with ExitCritical priority and zero SAL churn")
{
   GIVEN("a Store root, a small PinnedStatePool, and standard plus ExitCritical handles")
   {
      auto bview = [](std::string_view sv) noexcept -> std::span<const std::byte>
      { return {reinterpret_cast<const std::byte*>(sv.data()), sv.size()}; };
      auto bstr = [](const std::vector<std::byte>& v)
      { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); };

      ScopedDir dir{"veritrie_pinned_handle_bdd"};
      Store     store{dir.path, StoreConfig{.segment_bytes = 64 * 1024}, OpenMode::Temporary};
      auto      ws = store.start_write_session();

      ArtRoot base;
      ws->upsert(base, cspan("acct/a"), cspan("100"));
      ws->upsert(base, cspan("acct/b"), cspan("200"));
      ws->upsert(base, cspan("acct/c"), cspan("300"));
      while (store.art().drain_garbage(4096) > 0)
      {
      }
      const auto baseline_live = store.allocator().stats().live_objects;

      PinnedStatePool pool{PinnedPoolConfig{
          .arena_capacity_bytes      = 4096,
          .max_standard_handles      = 2,
          .max_exit_critical_handles = 1,
          .max_cached_arenas         = 4,
      }};

      WHEN("speculative mutations run, abort, exceed quotas, and experience pressure eviction")
      {
         {
            auto h = pool.acquire(store.art(), base, StreamPriority::Standard, 128);
            h.put(bview("acct/b"), bview("250"));
            h.put(bview("acct/b2"), bview("260"));
            h.erase(bview("acct/a"));

            auto gb = h.get(bview("acct/b"));
            REQUIRE(gb.has_value() && bstr(*gb) == "250");
            REQUIRE(!h.get(bview("acct/a")).has_value());

            auto lb1 = h.lower_bound(bview("acct/"));
            REQUIRE(lb1.has_value() && bstr(lb1->key) == "acct/b" && bstr(lb1->value) == "250");
            auto lb2 = h.lower_bound(bview("acct/b2"));
            REQUIRE(lb2.has_value() && bstr(lb2->key) == "acct/b2");
            auto lb3 = h.lower_bound(bview("acct/c"));
            REQUIRE(lb3.has_value() && bstr(lb3->key) == "acct/c");

            Delta delta;
            h.export_to_delta(delta);
            std::vector<char> dv;
            REQUIRE(ws->get(base, delta, cspan("acct/b"), &dv) && str(dv) == "250");
            REQUIRE(!ws->get(base, delta, cspan("acct/a"), &dv));

            bool quota_hit = false;
            try
            {
               h.put(bview("oversize"), std::vector<std::byte>(256, std::byte{0x42}));
            }
            catch (const PinnedQuotaExceeded&)
            {
               quota_hit = true;
            }
            REQUIRE(quota_hit);

            h.abort();
            REQUIRE(h.used_bytes() == 0);
            REQUIRE(h.get(bview("acct/b")).has_value() &&
                    bstr(*h.get(bview("acct/b"))) == "200");
         }

         auto s1 = pool.acquire(store.art(), base, StreamPriority::Standard);
         auto s2 = pool.acquire(store.art(), base, StreamPriority::Standard);

         bool std_full = false;
         try
         {
            (void)pool.acquire(store.art(), base, StreamPriority::Standard);
         }
         catch (const PinnedQuotaExceeded&)
         {
            std_full = true;
         }
         REQUIRE(std_full);

         // ExitCritical stays available even when Standard capacity is saturated
         auto exit_h = pool.acquire(store.art(), base, StreamPriority::ExitCritical);
         exit_h.put(bview("custody/exit"), bview("UNILATERAL_USER_EXIT"));

         REQUIRE(pool.evict_standard_under_pressure(1) == 1);
         REQUIRE(s1.is_evicted());
         REQUIRE(!exit_h.is_evicted());

         bool evicted_rejected = false;
         try
         {
            s1.put(bview("blocked"), bview("fail"));
         }
         catch (const PinnedQuotaExceeded&)
         {
            evicted_rejected = true;
         }
         REQUIRE(evicted_rejected);

         THEN("pooled arenas reuse without allocating dirty SAL objects and ExitCritical works")
         {
            auto st = pool.stats();
            REQUIRE(st.arena_reuses >= 1);
            REQUIRE(st.standard_evictions == 1);
            REQUIRE(st.active_exit_critical == 1);
            auto ev = exit_h.get(bview("custody/exit"));
            REQUIRE(ev.has_value() && bstr(*ev) == "UNILATERAL_USER_EXIT");
            REQUIRE(store.allocator().stats().live_objects == baseline_live);
         }
      }
   }
}

SCENARIO("DaxExtentView enforces 100-epoch finality gate and serves zero-copy anchored extents")
{
   GIVEN("a populated Store snapshot compacted into a read-only 4 KiB-aligned extent")
   {
      auto bview = [](std::string_view sv) noexcept -> std::span<const std::byte>
      { return {reinterpret_cast<const std::byte*>(sv.data()), sv.size()}; };
      auto bstr = [](std::span<const std::byte> v)
      { return std::string(reinterpret_cast<const char*>(v.data()), v.size()); };

      ScopedDir dir{"veritrie_dax_extent_bdd"};
      Store     store{dir.path / "store", StoreConfig{.segment_bytes = 256 * 1024},
                  OpenMode::Create};
      auto      ws = store.start_write_session();

      ArtRoot root;
      for (int i = 0; i < 400; ++i)
      {
         char kbuf[32];
         std::snprintf(kbuf, sizeof(kbuf), "epoch/%04d", i);
         ws->upsert(root, cspan(kbuf), std::string(96, static_cast<char>('a' + (i % 26))));
      }
      ws->set_top_root(root);

      const auto extent_path = dir.path / "epoch_0001_0050.dax";

      WHEN("attempting compaction before 100 epochs vs after 100 epochs of finality")
      {
         bool young_rejected = false;
         try
         {
            DaxExtentView::compact_from_art(extent_path, store.art(), root, 1, 50, 149);
         }
         catch (const std::invalid_argument&)
         {
            young_rejected = true;
         }
         REQUIRE(young_rejected);

         DaxExtentView::compact_from_art(extent_path, store.art(), root, 1, 50, 150);
         auto dax = DaxExtentView::open_readonly(extent_path, true);

         Merkleizer merkle{store.art()};
         const auto expected_root = merkle.compute_root(root);

         auto v123 = dax.get_view(bview("epoch/0123"));
         auto miss = dax.get_view(bview("epoch/9999"));

         std::vector<std::string> scanned_keys;
         const std::size_t scanned =
             dax.scan_range(bview("epoch/0100"), bview("epoch/0115"), 0,
                            [&](std::span<const std::byte> k, std::span<const std::byte> v)
                            {
                               REQUIRE(v.size() == 96);
                               scanned_keys.push_back(bstr(k));
                               return true;
                            });

         // Tamper payload byte and check verify_payload_crc catches corruption
         const auto bad_payload_path = dir.path / "bad_payload.dax";
         std::filesystem::copy_file(extent_path, bad_payload_path);
         {
            std::fstream fs(bad_payload_path, std::ios::binary | std::ios::in | std::ios::out);
            fs.seekp(static_cast<std::streamoff>(kDaxPageBytes + 16));
            char b = 0;
            fs.read(&b, 1);
            b ^= 0x55;
            fs.seekp(static_cast<std::streamoff>(kDaxPageBytes + 16));
            fs.write(&b, 1);
         }
         bool payload_crc_caught = false;
         try
         {
            (void)DaxExtentView::open_readonly(bad_payload_path, true);
         }
         catch (const std::runtime_error&)
         {
            payload_crc_caught = true;
         }

         // Tamper superblock field and check header CRC catches corruption
         const auto bad_hdr_path = dir.path / "bad_header.dax";
         std::filesystem::copy_file(extent_path, bad_hdr_path);
         {
            std::fstream fs(bad_hdr_path, std::ios::binary | std::ios::in | std::ios::out);
            fs.seekp(offsetof(DaxExtentSuperblock, epoch_max));
            std::uint64_t bogus = 9999;
            fs.write(reinterpret_cast<const char*>(&bogus), sizeof(bogus));
         }
         bool header_crc_caught = false;
         try
         {
            (void)DaxExtentView::open_readonly(bad_hdr_path, false);
         }
         catch (const std::runtime_error&)
         {
            header_crc_caught = true;
         }

         THEN("finalized extents match Merkle root, serve zero-copy scans, and reject tampering")
         {
            REQUIRE(dax.is_open());
            REQUIRE(dax.superblock().version == 2);
            REQUIRE(dax.superblock().entry_count == 400);
            REQUIRE(dax.merkle_root() == expected_root);
            REQUIRE(v123.has_value() && v123->size() == 96);
            REQUIRE(!miss.has_value());
            REQUIRE(scanned == 15);
            REQUIRE(scanned_keys.front() == "epoch/0100");
            REQUIRE(scanned_keys.back() == "epoch/0114");
            REQUIRE(payload_crc_caught);
            REQUIRE(header_crc_caught);
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie Store / Delta / Recovery / Compaction BDD Suite");
}
