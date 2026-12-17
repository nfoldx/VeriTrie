#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/dwal.hpp>

#include <array>
#include <atomic>
#include <fstream>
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
}  // namespace

SCENARIO("DWAL buffered writes serve live merged reads across RW, frozen RO, and persistent COW-ART")
{
   GIVEN("a persistent CowArt base snapshot on root 0 and an independent shard on root 511")
   {
      ScopedDir        dir{"dwal_live_merge"};
      SegmentAllocator sal{dir.path / "sal", SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};

      ArtRoot base0;
      base0 = art.upsert(base0, bspan("k/10"), bspan("base_10"));
      base0 = art.upsert(base0, bspan("k/20"), bspan("base_20"));
      base0 = art.upsert(base0, bspan("k/30"), bspan("base_30"));
      base0 = art.upsert(base0, bspan("k/40"), bspan("base_40"));

      DwalEngine dwal{dir.path / "wal", art};
      dwal.set_base_root(0, base0);

      WHEN("writes and tombstones span frozen RO and active RW before batch flush")
      {
         // Layer 1 (will become frozen RO): overwrite k/20, delete k/30, insert k/25
         dwal.upsert(0, bspan("k/20"), bspan("ro_20"));
         dwal.remove(0, bspan("k/30"));
         dwal.upsert(0, bspan("k/25"), bspan("ro_25"));
         REQUIRE(dwal.swap_rw_to_ro(0));

         // Layer 2 (active RW): delete k/25, overwrite k/10, delete k/40, insert k/35
         dwal.remove(0, bspan("k/25"));
         dwal.upsert(0, bspan("k/10"), bspan("rw_10"));
         dwal.remove(0, bspan("k/40"));
         dwal.upsert(0, bspan("k/35"), bspan("rw_35"));

         // Independent root 511 mutation does not pollute root 0
         dwal.upsert(511, bspan("k/15"), bspan("shard_511"));

         THEN("live point and cursor reads reflect exact RW -> RO -> COW-ART precedence")
         {
            // Live keys on root 0 should be exactly: k/10=rw_10, k/20=ro_20, k/35=rw_35
            auto v10 = dwal.get(0, bspan("k/10"));
            auto v20 = dwal.get(0, bspan("k/20"));
            auto v25 = dwal.get(0, bspan("k/25"));
            auto v30 = dwal.get(0, bspan("k/30"));
            auto v35 = dwal.get(0, bspan("k/35"));
            auto v40 = dwal.get(0, bspan("k/40"));
            REQUIRE(v10.has_value() && sview(*v10) == "rw_10");
            REQUIRE(v20.has_value() && sview(*v20) == "ro_20");
            REQUIRE(!v25.has_value());
            REQUIRE(!v30.has_value());
            REQUIRE(v35.has_value() && sview(*v35) == "rw_35");
            REQUIRE(!v40.has_value());

            auto lb_after_20 = dwal.lower_bound(0, bspan("k/21"), 2);
            REQUIRE(lb_after_20.has_value() && sview(lb_after_20->key) == "k/35");

            auto lt_before_35 = dwal.less_than(0, bspan("k/35"), 2);
            REQUIRE(lt_before_35.has_value() && sview(lt_before_35->key) == "k/20");

            auto mx = dwal.max_with_prefix(0, bspan("k/"));
            REQUIRE(mx.has_value() && sview(mx->key) == "k/35");

            auto v511 = dwal.get(511, bspan("k/15"));
            REQUIRE(v511.has_value() && sview(*v511) == "shard_511");
            REQUIRE(!dwal.get(0, bspan("k/15")).has_value());
         }

         AND_THEN("flushing drains RO and RW into a persistent CowArt snapshot")
         {
            ArtRoot flushed = dwal.flush(0);
            REQUIRE(art.count(flushed) == 3);
            REQUIRE(dwal.root_stats(0).rw_entries == 0);
            REQUIRE(dwal.root_stats(0).ro_entries == 0);

            auto p10 = art.get(flushed, bspan("k/10"));
            auto p20 = art.get(flushed, bspan("k/20"));
            auto p35 = art.get(flushed, bspan("k/35"));
            REQUIRE(p10.has_value() && sview(*p10) == "rw_10");
            REQUIRE(p20.has_value() && sview(*p20) == "ro_20");
            REQUIRE(p35.has_value() && sview(*p35) == "rw_35");
            REQUIRE(!art.get(flushed, bspan("k/25")).has_value());
            REQUIRE(!art.get(flushed, bspan("k/30")).has_value());
         }
      }
   }
}

SCENARIO("DWAL CRC32-framed WAL recovers unflushed writes across crash and ignores torn tail bytes")
{
   GIVEN("a DWAL directory with one flushed epoch, subsequent unflushed writes, and a torn tail frame")
   {
      ScopedDir        dir{"dwal_crash_recovery"};
      SegmentAllocator sal{dir.path / "sal", SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      ArtRoot          persisted_epoch1;

      std::filesystem::path wal_file;
      {
         DwalEngine dwal{dir.path / "wal", art, DwalConfig{.sync_wal_on_write = true}};
         dwal.upsert(2, bspan("epoch1/a"), bspan("flushed_a"));
         persisted_epoch1 = dwal.flush(2);

         // Unflushed buffered mutations committed to WAL before simulated crash:
         dwal.upsert(2, bspan("epoch2/b"), bspan("recovered_b"));
         dwal.upsert(2, bspan("epoch2/c"), bspan("temp_c"));
         dwal.remove(2, bspan("epoch2/c"));
         dwal.remove(2, bspan("epoch1/a"));
         wal_file = dwal.wal_file_path();
      }

      // Simulate power-loss torn write at the end of dwal.log
      {
         std::ofstream out(wal_file, std::ios::binary | std::ios::app);
         const char    torn_bytes[] = "\x4D\x57\x41\x4C\x02\x00\x01\x99\x88";
         out.write(torn_bytes, sizeof(torn_bytes) - 1);
      }

      WHEN("a fresh DwalEngine reopens the WAL directory atop persisted_epoch1")
      {
         DwalEngine reopened{dir.path / "wal", art};
         reopened.set_base_root(2, persisted_epoch1);

         THEN("all valid post-checkpoint frames are replayed and the torn tail is safely discarded")
         {
            REQUIRE(reopened.root_stats(2).wal_replayed == 4);
            auto vb = reopened.get(2, bspan("epoch2/b"));
            REQUIRE(vb.has_value() && sview(*vb) == "recovered_b");
            REQUIRE(!reopened.get(2, bspan("epoch2/c")).has_value());
            REQUIRE(!reopened.get(2, bspan("epoch1/a")).has_value());
         }
      }
   }
}

SCENARIO("DWAL apply_batch commits multi-key mutations in one WAL write and recovers after reopen")
{
   GIVEN("an initialized DWAL engine with a pre-existing key")
   {
      ScopedDir        dir{"dwal_batch_commit"};
      SegmentAllocator sal{dir.path / "sal", SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};

      {
         DwalEngine dwal{dir.path / "wal", art, DwalConfig{.sync_wal_on_write = false}};
         dwal.upsert(0, bspan("acct/0"), bspan("100"));
         dwal.upsert(0, bspan("acct/obsolete"), bspan("temp"));

         WHEN("applying a mixed upsert+remove batch with group-commit sync")
         {
            const std::array<DwalMutation, 3> batch = {
                DwalMutation{.is_remove = false, .key = bspan("acct/0"), .value = bspan("90")},
                DwalMutation{.is_remove = false, .key = bspan("acct/1"), .value = bspan("10")},
                DwalMutation{.is_remove = true, .key = bspan("acct/obsolete")},
            };
            dwal.apply_batch(0, batch, /*sync=*/true);

            THEN("live reads reflect all batched changes immediately")
            {
               auto v0 = dwal.get(0, bspan("acct/0"));
               auto v1 = dwal.get(0, bspan("acct/1"));
               REQUIRE(v0.has_value() && sview(*v0) == "90");
               REQUIRE(v1.has_value() && sview(*v1) == "10");
               REQUIRE(!dwal.get(0, bspan("acct/obsolete")).has_value());
            }
         }
      }

      // Reopen from WAL without prior flush -> all batched frames must replay cleanly
      DwalEngine reopened{dir.path / "wal", art, DwalConfig{}};
      auto       r0 = reopened.get(0, bspan("acct/0"));
      auto       r1 = reopened.get(0, bspan("acct/1"));
      REQUIRE(r0.has_value() && sview(*r0) == "90");
      REQUIRE(r1.has_value() && sview(*r1) == "10");
      REQUIRE(!reopened.get(0, bspan("acct/obsolete")).has_value());
   }
}

SCENARIO("DWAL 8-thread concurrent durable commits coalesce outside slot locks and recover cleanly")
{
   GIVEN("a DwalEngine with adaptive group commit enabled across 8 writer shards")
   {
      ScopedDir        dir{"dwal_concurrent_group_sync"};
      SegmentAllocator sal{dir.path / "sal", SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};

      constexpr std::uint16_t kThreads    = 8;
      constexpr int           kOpsPerThr  = 25;

      {
         DwalConfig cfg{};
         cfg.adaptive_group_commit    = true;
         cfg.coalesce_queue_threshold = 2;
         cfg.max_coalesce_window_us   = 250;
         DwalEngine dwal{dir.path / "wal", art, cfg};

         std::vector<std::thread> writers;
         for (std::uint16_t tid = 0; tid < kThreads; ++tid)
         {
            writers.emplace_back(
                [&, tid]()
                {
                   for (int op = 0; op < kOpsPerThr; ++op)
                   {
                      std::string k = "t" + std::to_string(tid) + "/k" + std::to_string(op);
                      std::string v = "v-" + std::to_string(tid * 100 + op);
                      std::array<DwalMutation, 1> m{DwalMutation{
                          .is_remove = false,
                          .key       = bspan(k),
                          .value     = bspan(v),
                      }};
                      const bool urgent = (op % 5 == 0);
                      dwal.apply_batch(tid, m, /*sync=*/true, /*urgent=*/urgent);
                   }
                });
         }
         for (auto& w : writers)
            w.join();
      }

      WHEN("a fresh DwalEngine reopens from dwal.log")
      {
         DwalEngine reopened{dir.path / "wal", art, DwalConfig{}};
         THEN("all 8 shards recover every durably synced mutation")
         {
            for (std::uint16_t tid = 0; tid < kThreads; ++tid)
            {
               for (int op = 0; op < kOpsPerThr; ++op)
               {
                  std::string k   = "t" + std::to_string(tid) + "/k" + std::to_string(op);
                  std::string exp = "v-" + std::to_string(tid * 100 + op);
                  auto        got = reopened.get(tid, bspan(k));
                  REQUIRE(got.has_value() && sview(*got) == exp);
               }
            }
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie DWAL Buffer BDD Suite");
}
