#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/tx_session.hpp>

#include <cstdio>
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

SCENARIO("TxSession tracks multi-service subtrees across nested savepoint frames without detached loss")
{
   GIVEN("an initial world state with Lease and RiskPool service subtrees")
   {
      ScopedDir        dir{"tx_subtree_frames"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};

      ArtRoot base_world;
      {
         TxSession init{art, base_world};
         auto      leases   = init.open_subtree(bspan("svc/lease"));
         auto      riskpool = init.open_subtree(bspan("svc/riskpool"));
         leases.upsert(bspan("lease/001"), bspan("active_cnc"));
         riskpool.upsert(bspan("pool/reserve"), bspan("10000_MUA"));
         base_world = init.commit().post_root;
      }

      WHEN("outer and nested frames mutate multiple subtrees, one nested frame aborts, and another commits")
      {
         TxSession tx{art, base_world};
         auto      leases   = tx.open_subtree(bspan("svc/lease"));
         auto      riskpool = tx.open_subtree(bspan("svc/riskpool"));

         // Outer frame mutation
         leases.upsert(bspan("lease/002"), bspan("active_forklift"));

         // Nested frame #1: performs invalid payout -> aborted!
         tx.push_frame();
         REQUIRE(tx.frame_depth() == 1);
         riskpool.upsert(bspan("pool/reserve"), bspan("0_MUA_DRAINED"));
         leases.upsert(bspan("lease/999_aborted"), bspan("ghost_lease"));
         tx.abort_frame();
         REQUIRE(tx.frame_depth() == 0);

         // Nested frame #2: valid Claims payout -> committed!
         tx.push_frame();
         riskpool.upsert(bspan("pool/reserve"), bspan("9500_MUA"));
         auto council = tx.open_subtree(bspan("svc/claims"));
         council.upsert(bspan("claim/101"), bspan("paid_500_MUA"));
         tx.commit_frame();
         REQUIRE(tx.frame_depth() == 0);

         // Re-opening subtree before commit sees live uncommitted frame state
         auto riskpool_reopened = tx.open_subtree(bspan("svc/riskpool"));
         auto live_reserve      = riskpool_reopened.get(bspan("pool/reserve"));
         REQUIRE(live_reserve.has_value() && sview(*live_reserve) == "9500_MUA");

         CommittedTx committed = tx.commit();

         THEN("committed world atomically persists outer + committed inner subtrees and drops aborted edits")
         {
            auto post_leases   = art.get_subtree(committed.post_root, bspan("svc/lease"));
            auto post_riskpool = art.get_subtree(committed.post_root, bspan("svc/riskpool"));
            auto post_council  = art.get_subtree(committed.post_root, bspan("svc/claims"));
            REQUIRE(post_leases.has_value());
            REQUIRE(post_riskpool.has_value());
            REQUIRE(post_council.has_value());

            auto l1 = art.get(*post_leases, bspan("lease/001"));
            auto l2 = art.get(*post_leases, bspan("lease/002"));
            auto lg = art.get(*post_leases, bspan("lease/999_aborted"));
            REQUIRE(l1.has_value() && sview(*l1) == "active_cnc");
            REQUIRE(l2.has_value() && sview(*l2) == "active_forklift");
            REQUIRE(!lg.has_value());

            auto rsv = art.get(*post_riskpool, bspan("pool/reserve"));
            auto clm = art.get(*post_council, bspan("claim/101"));
            REQUIRE(rsv.has_value() && sview(*rsv) == "9500_MUA");
            REQUIRE(clm.has_value() && sview(*clm) == "paid_500_MUA");

            // Base world snapshot remains untouched
            auto base_riskpool = art.get_subtree(base_world, bspan("svc/riskpool"));
            REQUIRE(base_riskpool.has_value());
            auto base_rsv = art.get(*base_riskpool, bspan("pool/reserve"));
            REQUIRE(base_rsv.has_value() && sview(*base_rsv) == "10000_MUA");
         }
      }
   }
}

SCENARIO("Commutative 3-way merge yields identical state and Merkle roots regardless of merge order")
{
   GIVEN("two parallel agent transactions sharing a read-only config key and writing disjoint subtree keys")
   {
      ScopedDir        dir{"tx_commutative_merge"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot base;
      {
         TxSession setup{art, base};
         setup.upsert(bspan("cfg/guild_fee_bps"), bspan("25"));
         auto leases = setup.open_subtree(bspan("svc/lease"));
         for (int i = 0; i < 20; ++i)
         {
            leases.upsert(bspan("lease/seed_" + std::to_string(i)), bspan("seed"));
         }
         leases.upsert(bspan("lease/stale_a"), bspan("to_delete_a"));
         leases.upsert(bspan("lease/stale_b"), bspan("to_delete_b"));
         base = setup.commit().post_root;
      }

      // Parallel Transaction A: reads shared cfg, mutates disjoint keys in svc/lease + svc/staged-tx
      TxSession s_a{art, base};
      REQUIRE(s_a.get(bspan("cfg/guild_fee_bps")).has_value());
      {
         auto leases = s_a.open_subtree(bspan("svc/lease"));
         leases.upsert(bspan("lease/agent_A_1"), bspan("proposal_A1"));
         leases.upsert(bspan("lease/agent_A_2"), bspan("proposal_A2"));
         REQUIRE(leases.remove(bspan("lease/stale_a")));
         auto staged = s_a.open_subtree(bspan("svc/staged-tx"));
         staged.upsert(bspan("tx/1001"), bspan("sanad_A"));
      }
      CommittedTx tx_a = s_a.commit();

      // Parallel Transaction B: ALSO reads shared cfg, mutates disjoint keys in svc/lease + svc/evals
      TxSession s_b{art, base};
      REQUIRE(s_b.get(bspan("cfg/guild_fee_bps")).has_value());
      {
         auto leases = s_b.open_subtree(bspan("svc/lease"));
         leases.upsert(bspan("lease/agent_B_1"), bspan("proposal_B1"));
         REQUIRE(leases.remove(bspan("lease/stale_b")));
         auto evals = s_b.open_subtree(bspan("svc/evaluations"));
         evals.upsert(bspan("halaqah/42"), bspan("condorcet_winner"));
      }
      CommittedTx tx_b = s_b.commit();

      WHEN("tx_a and tx_b are merged in both orders: merge(base, A, B) vs merge(base, B, A)")
      {
         MergeResult ab = merge_transactions(art, base, tx_a, tx_b, &merkle);
         MergeResult ba = merge_transactions(art, base, tx_b, tx_a, &merkle);

         THEN("both merges succeed without conflict and produce bit-for-bit identical Merkle roots")
         {
            REQUIRE(ab.ok);
            REQUIRE(ba.ok);
            REQUIRE(!ab.conflict.has_value());
            REQUIRE(!ba.conflict.has_value());
            REQUIRE(ab.merkle_root != Checksum256{});
            REQUIRE(ab.merkle_root == ba.merkle_root);
            REQUIRE(ab.merged.changes == ba.merged.changes);

            // Verify both A's and B's edits inside the shared svc/lease subtree survived!
            auto leases_ab = art.get_subtree(ab.merged.post_root, bspan("svc/lease"));
            REQUIRE(leases_ab.has_value());
            REQUIRE(art.get(*leases_ab, bspan("lease/agent_A_1")).has_value());
            REQUIRE(art.get(*leases_ab, bspan("lease/agent_B_1")).has_value());
            REQUIRE(!art.get(*leases_ab, bspan("lease/stale_a")).has_value());
            REQUIRE(!art.get(*leases_ab, bspan("lease/stale_b")).has_value());

            // Verify top-level subtree digests ALSO match between ab and ba
            auto leases_ba = art.get_subtree(ba.merged.post_root, bspan("svc/lease"));
            REQUIRE(leases_ba.has_value());
            REQUIRE(merkle.compute_root(*leases_ab) == merkle.compute_root(*leases_ba));
         }
      }
   }
}

SCENARIO("3-way merge isolates exact Read-Write and Write-Write conflict loci (Tahrir Mahall al-Niza')")
{
   GIVEN("a base snapshot queried via range cursors and mutated concurrently")
   {
      ScopedDir        dir{"tx_conflict_locus"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};

      ArtRoot base;
      {
         TxSession init{art, base};
         init.upsert(bspan("order/10"), bspan("100"));
         init.upsert(bspan("order/30"), bspan("300"));
         base = init.commit().post_root;
      }

      WHEN("Tx A performs a lower_bound scan over [order/15, order/30] and Tx B inserts phantom key order/20")
      {
         TxSession s_scan{art, base};
         auto      ge = s_scan.lower_bound(bspan("order/15"), 6);
         REQUIRE(ge.has_value() && sview(ge->key) == "order/30");
         CommittedTx tx_scan = s_scan.commit();

         TxSession s_phantom{art, base};
         s_phantom.upsert(bspan("order/20"), bspan("200_phantom"));
         CommittedTx tx_phantom = s_phantom.commit();

         MergeResult r1 = merge_transactions(art, base, tx_scan, tx_phantom);
         MergeResult r2 = merge_transactions(art, base, tx_phantom, tx_scan);

         // Also test symmetric Write-Write conflict on identical subtree key
         TxSession w1{art, base};
         w1.open_subtree(bspan("svc/tokens")).upsert(bspan("bal/alice"), bspan("90"));
         CommittedTx tx_w1 = w1.commit();

         TxSession w2{art, base};
         w2.open_subtree(bspan("svc/tokens")).upsert(bspan("bal/alice"), bspan("80"));
         CommittedTx tx_w2 = w2.commit();

         MergeResult ww1 = merge_transactions(art, base, tx_w1, tx_w2);
         MergeResult ww2 = merge_transactions(art, base, tx_w2, tx_w1);

         THEN("phantom Read-Write and concurrent Write-Write conflicts are caught symmetrically with exact loci")
         {
            REQUIRE(!r1.ok);
            REQUIRE(!r2.ok);
            REQUIRE(r1.conflict.has_value());
            REQUIRE(r1.conflict == r2.conflict);
            REQUIRE(r1.conflict->kind == ConflictKind::ReadWrite);
            REQUIRE(!r1.conflict->locus_lower.empty());

            REQUIRE(!ww1.ok);
            REQUIRE(!ww2.ok);
            REQUIRE(ww1.conflict.has_value());
            REQUIRE(ww1.conflict == ww2.conflict);
            REQUIRE(ww1.conflict->kind == ConflictKind::WriteWrite);
         }
      }
   }
}

SCENARIO("execute_parallel_batch matches sequential execution on 0%-contention multi-subtree batches")
{
   GIVEN("an initial CowArt world state with global config and 64 disjoint multi-subtree txs")
   {
      ScopedDir        dir{"tx_parallel_disjoint"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot base_root = art.upsert(ArtRoot{}, bspan("cfg/fee_bps"), bspan("300"));

      std::vector<ParallelTxFn> batch;
      batch.reserve(64);
      for (int i = 0; i < 64; ++i)
      {
         batch.push_back(
             [i](TxSession& tx) -> bool
             {
                auto fee = tx.get(bspan("cfg/fee_bps"));
                REQUIRE(fee.has_value());
                tx.upsert(bspan("top/tx_" + std::to_string(i)), bspan(sview(*fee)));

                auto tokens = tx.open_subtree(bspan("svc/tokens"));
                tokens.upsert(bspan("acct_" + std::to_string(i)), bspan(std::to_string(1000 + i)));

                if ((i % 2) == 0)
                {
                   auto custody = tx.open_subtree(bspan("svc/custody"));
                   custody.upsert(bspan("vault_" + std::to_string(i)), bspan("solvent"));
                }
                return true;
             });
      }

      WHEN("executing sequentially vs. execute_parallel_batch with 1 and 4 workers")
      {
         ArtRoot seq_root = base_root;
         for (const auto& fn : batch)
         {
            TxSession s{art, seq_root};
            if (fn(s))
               seq_root = s.commit().post_root;
         }
         const Checksum256 seq_digest = merkle.compute_root(seq_root);

         const auto res_1w =
             execute_parallel_batch(art, base_root, batch, {.worker_threads = 1}, &merkle);
         const auto res_4w =
             execute_parallel_batch(art, base_root, batch, {.worker_threads = 4}, &merkle);

         THEN("all execution modes converge bit-for-bit with zero conflict reruns")
         {
            REQUIRE(res_1w.stats.total_txs == 64);
            REQUIRE(res_1w.stats.committed_txs == 64);
            REQUIRE(res_1w.stats.aborted_txs == 0);
            REQUIRE(res_1w.stats.conflict_reruns == 0);
            REQUIRE(res_1w.merkle_root == seq_digest);

            REQUIRE(res_4w.stats.total_txs == 64);
            REQUIRE(res_4w.stats.committed_txs == 64);
            REQUIRE(res_4w.stats.aborted_txs == 0);
            REQUIRE(res_4w.stats.conflict_reruns == 0);
            REQUIRE(res_4w.stats.parallel_waves >= 1);
            REQUIRE(res_4w.merkle_root == seq_digest);
         }
      }
   }
}

SCENARIO(
    "execute_parallel_batch re-runs phantom scans, conditional aborts, and stale-read exceptions "
    "to preserve exact sequential semantics")
{
   GIVEN("transactions with lower_bound phantom reads, conditional abort, subtree count(), and throws")
   {
      ScopedDir        dir{"tx_parallel_mixed"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot base_root;
      for (int i = 1; i <= 9; ++i)
         base_root = art.upsert(base_root, bspan("item/0" + std::to_string(i)), bspan("orig"));

      std::vector<ParallelTxFn> batch = {
          [](TxSession& tx) -> bool
          {
             tx.upsert(bspan("item/05a"), bspan("from_tx0"));
             return true;
          },
          [](TxSession& tx) -> bool
          {
             // Speculatively finds item/06 before tx0 runs; phantom overlap must trigger rerun.
             auto found = tx.lower_bound(bspan("item/05a"), 5);
             tx.upsert(bspan("seen/tx1"), bspan(found ? sview(found->key) : std::string_view("none")));
             return true;
          },
          [](TxSession& tx) -> bool
          {
             tx.upsert(bspan("gate/flag"), bspan("open"));
             return true;
          },
          [](TxSession& tx) -> bool
          {
             // Speculatively returns false (conditional abort); must rerun after tx2 and commit!
             auto flag = tx.get(bspan("gate/flag"));
             if (!flag || sview(*flag) != "open")
                return false;
             auto pool = tx.open_subtree(bspan("svc/pool"));
             pool.upsert(bspan("entry"), bspan("funded"));
             return true;
          },
          [](TxSession& tx) -> bool
          {
             // Speculatively throws because svc/pool is empty; count() tracks namespace read
             // so rerun after tx3 succeeds cleanly without propagating stale throw.
             auto pool = tx.open_subtree(bspan("svc/pool"));
             if (pool.count() == 0)
                throw std::runtime_error("pool_empty_stale_read");
             tx.upsert(bspan("pool/status"), bspan("count_" + std::to_string(pool.count())));
             return true;
          },
          [](TxSession& tx) -> bool
          {
             // Intentional unconditional abort; write must never leak.
             tx.upsert(bspan("should/never/exist"), bspan("leaked"));
             return false;
          },
      };

      WHEN("comparing sequential execution vs. 4-thread parallel execution")
      {
         ArtRoot seq_root = base_root;
         for (const auto& fn : batch)
         {
            TxSession s{art, seq_root};
            if (fn(s))
               seq_root = s.commit().post_root;
         }
         const Checksum256 seq_digest = merkle.compute_root(seq_root);

         const auto res_par =
             execute_parallel_batch(art, base_root, batch, {.worker_threads = 4}, &merkle);

         THEN("phantom scans, conditional aborts, and stale throws match sequential state identically")
         {
            REQUIRE(res_par.stats.committed_txs == 5);
            REQUIRE(res_par.stats.aborted_txs == 1);
            REQUIRE(res_par.stats.conflict_reruns > 0);
            REQUIRE(res_par.merkle_root == seq_digest);
            REQUIRE(sview(art.get(res_par.post_root, bspan("seen/tx1")).value()) == "item/05a");
            REQUIRE(sview(art.get(res_par.post_root, bspan("pool/status")).value()) == "count_1");
            REQUIRE(!art.get(res_par.post_root, bspan("should/never/exist")).has_value());
         }
      }

      WHEN("a valid transaction genuinely throws on fresh committed state")
      {
         std::vector<ParallelTxFn> throwing_batch = {
             [](TxSession& tx) -> bool
             {
                tx.upsert(bspan("before/throw"), bspan("ok"));
                return true;
             },
             [](TxSession&) -> bool { throw std::runtime_error("genuine_abort"); },
         };

         bool caught = false;
         try
         {
            (void)execute_parallel_batch(art, base_root, throwing_batch, {.worker_threads = 2});
         }
         catch (const std::runtime_error& e)
         {
            caught = (std::string_view(e.what()) == "genuine_abort");
         }

         THEN("the genuine exception propagates deterministically after worker join")
         {
            REQUIRE(caught);
         }
      }
   }
}

SCENARIO("execute_parallel_batch converges deterministically under 100% hot-key contention")
{
   GIVEN("48 transactions incrementing the same hot counter key")
   {
      ScopedDir        dir{"tx_parallel_hot"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot base_root = art.upsert(ArtRoot{}, bspan("hot/counter"), bspan("0"));

      std::vector<ParallelTxFn> hot_batch(48, [](TxSession& tx) -> bool {
         auto cur = tx.get(bspan("hot/counter"));
         int  val = cur ? std::stoi(std::string(sview(*cur))) : 0;
         tx.upsert(bspan("hot/counter"), bspan(std::to_string(val + 1)));
         return true;
      });

      WHEN("running with 4 worker threads")
      {
         const auto res =
             execute_parallel_batch(art, base_root, hot_batch, {.worker_threads = 4}, &merkle);

         ArtRoot seq_root = base_root;
         for (const auto& fn : hot_batch)
         {
            TxSession s{art, seq_root};
            if (fn(s))
               seq_root = s.commit().post_root;
         }

         THEN("all 48 increments serialize deterministically with identical root and counter")
         {
            REQUIRE(res.stats.committed_txs == 48);
            REQUIRE(res.stats.aborted_txs == 0);
            REQUIRE(res.stats.conflict_reruns > 0);
            REQUIRE(sview(art.get(res.post_root, bspan("hot/counter")).value()) == "48");
            REQUIRE(res.merkle_root == merkle.compute_root(seq_root));
         }
      }
   }
}

SCENARIO("Aborted TxSessions automatically drain deferred SAL garbage without manual cleanup")
{
   GIVEN("a populated CowArt root and 256 speculative TxSessions that each write 16 keys and abort")
   {
      ScopedDir        dir{"tx_abort_sal_reclaim"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 256 * 1024}};
      CowArt           art{sal};

      ArtRoot base_root;
      for (int i = 0; i < 64; ++i)
      {
         base_root = art.upsert(base_root, bspan("base/" + std::to_string(i)),
                                bspan("value-" + std::to_string(i)));
      }
      while (art.drain_garbage(4096) > 0)
      {
      }
      const auto baseline_live = sal.stats().live_objects;

      WHEN("256 TxSessions mutate 16 keys and destroy without calling commit()")
      {
         for (int s = 0; s < 256; ++s)
         {
            TxSession tx{art, base_root};
            tx.push_frame();
            for (int k = 0; k < 16; ++k)
            {
               tx.upsert(bspan("spec/" + std::to_string(s) + "/" + std::to_string(k)),
                         bspan("payload-" + std::to_string(k)));
            }
            tx.abort_frame();
            for (int k = 0; k < 16; ++k)
            {
               tx.upsert(bspan("root_spec/" + std::to_string(s) + "/" + std::to_string(k)),
                         bspan("payload-" + std::to_string(k)));
            }
         }

         THEN("SAL live object count returns to baseline without external drain_garbage calls")
         {
            REQUIRE(sal.stats().live_objects == baseline_live);
         }
      }
   }
}

SCENARIO("Concurrent callers running execute_parallel_batch converge cleanly on persistent wave pool")
{
   GIVEN("four concurrent caller threads running independent parallel batches")
   {
      ScopedDir        dir{"tx_parallel_multi_caller"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 512 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      std::vector<ArtRoot> bases(4);
      for (int c = 0; c < 4; ++c)
      {
         for (int k = 0; k < 16; ++k)
         {
            bases[static_cast<std::size_t>(c)] =
                art.upsert(bases[static_cast<std::size_t>(c)],
                           bspan("c/" + std::to_string(c) + "/init/" + std::to_string(k)),
                           bspan("0"));
         }
      }

      WHEN("all 4 callers run execute_parallel_batch simultaneously with worker_threads = 4")
      {
         std::vector<ParallelBatchResult> results(4);
         std::vector<std::thread>         callers;
         callers.reserve(4);

         auto make_batch = [](int caller_id)
         {
            std::vector<ParallelTxFn> batch;
            batch.reserve(32);
            for (int i = 0; i < 32; ++i)
            {
               batch.push_back(
                   [caller_id, i](TxSession& tx) -> bool
                   {
                      tx.upsert(bspan("c/" + std::to_string(caller_id) + "/tx/" +
                                      std::to_string(i)),
                                bspan(std::to_string(caller_id * 100 + i)));
                      return (i % 5) != 0;
                   });
            }
            return batch;
         };

         for (int c = 0; c < 4; ++c)
         {
            callers.emplace_back(
                [&, c]()
                {
                   auto batch = make_batch(c);
                   results[static_cast<std::size_t>(c)] = execute_parallel_batch(
                       art, bases[static_cast<std::size_t>(c)], batch, {.worker_threads = 4}, nullptr);
                });
         }
         for (auto& th : callers)
            th.join();

         THEN("every caller matches sequential execution without worker deadlocks")
         {
            for (int c = 0; c < 4; ++c)
            {
               auto    batch    = make_batch(c);
               ArtRoot seq_root = bases[static_cast<std::size_t>(c)];
               for (const auto& fn : batch)
               {
                  TxSession s{art, seq_root};
                  if (fn(s))
                     seq_root = s.commit().post_root;
               }
               REQUIRE(results[static_cast<std::size_t>(c)].stats.committed_txs == 25);
               REQUIRE(results[static_cast<std::size_t>(c)].stats.aborted_txs == 7);
               REQUIRE(merkle.compute_root(results[static_cast<std::size_t>(c)].post_root) ==
                       merkle.compute_root(seq_root));
            }
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie Transactional Subtrees + Commutative 3-Way Merge BDD Suite");
}
