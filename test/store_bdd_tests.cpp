#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/store.hpp>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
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

int main()
{
   return bdd_lite::run_all("VeriTrie Store / Delta / Recovery / Compaction BDD Suite");
}
