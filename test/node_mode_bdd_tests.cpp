#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/node_mode.hpp>

#include <memory>
#include <stdexcept>
#include <string>

using namespace veritrie;
using ScopedDir = veritrie::detail::ScopedTempDir;
using veritrie::detail::bspan;
using veritrie::detail::sview;

SCENARIO("Standalone mode commits persist across ungraceful restart via DWAL replay")
{
   GIVEN("a ModeRuntime initialized in Standalone mode with zero peers")
   {
      ScopedDir dir{"mode_standalone_recovery"};

      WHEN("keys are committed without manual flush and the runtime is destroyed and reopened")
      {
         {
            ModeRuntime rt{dir.path, NodeModeConfig{
                                         .mode          = NodeExecutionMode::Standalone,
                                         .segment_bytes = 64 * 1024,
                                     }};
            REQUIRE(rt.mode() == NodeExecutionMode::Standalone);
            auto cp1 = rt.commit_kv(bspan("flavor/bastani"), bspan("stock:50"));
            auto cp2 = rt.commit_kv(bspan("flavor/sheer-yakh"), bspan("stock:35"));
            REQUIRE(!cp1.has_value());
            REQUIRE(!cp2.has_value());
            REQUIRE(rt.commit_count() == 2);
         }

         ModeRuntime reopened{dir.path, NodeModeConfig{
                                            .mode          = NodeExecutionMode::Standalone,
                                            .segment_bytes = 64 * 1024,
                                        }};

         THEN("DWAL replay recovers every committed key intact")
         {
            auto v1 = reopened.get(bspan("flavor/bastani"));
            auto v2 = reopened.get(bspan("flavor/sheer-yakh"));
            REQUIRE(v1.has_value() && sview(*v1) == "stock:50");
            REQUIRE(v2.has_value() && sview(*v2) == "stock:35");
            REQUIRE(reopened.stats().wal_replayed >= 2);
         }
      }
   }
}

SCENARIO("Anchor mode emits periodic Merkle checkpoints and verifiable state_proof.v1 proofs")
{
   GIVEN("a ModeRuntime in Anchor mode with anchor_interval_commits = 3")
   {
      ScopedDir dir{"mode_anchor_checkpoints"};
      auto      rt = std::make_unique<ModeRuntime>(
          dir.path, NodeModeConfig{
                        .mode                    = NodeExecutionMode::Anchor,
                        .anchor_interval_commits = 3,
                        .producer_name           = "coldflower-nyc",
                        .segment_bytes           = 64 * 1024,
                    });

      WHEN("three commits are applied")
      {
         auto c1 = rt->commit_kv(bspan("order/1"), bspan("paid:1500"));
         auto c2 = rt->commit_kv(bspan("order/2"), bspan("paid:3000"));
         auto c3 = rt->commit_kv(bspan("order/3"), bspan("paid:4500"));

         THEN("checkpoint emits on commit 3 and prove_key matches the checkpoint root offline")
         {
            REQUIRE(!c1.has_value());
            REQUIRE(!c2.has_value());
            REQUIRE(c3.has_value());
            REQUIRE(c3->commit_seq == 3);
            REQUIRE(c3->state_root_hex.size() == 64);

            auto bundle = rt->prove_key(bspan("order/2"));
            REQUIRE(bundle.anchor.state_root == c3->state_root);
            REQUIRE(bundle.anchor.producer == "coldflower-nyc");
            REQUIRE(verify_anchored_proof(bundle));

            const std::string json = anchored_proof_to_json(bundle);
            REQUIRE(json.find("\"version\":\"veritrie.state_proof.v1\"") != std::string::npos);

            // Release exclusive writer lock before simulating a restarted runtime instance.
            rt.reset();

            ModeRuntime reopened{dir.path, NodeModeConfig{
                                               .mode                    = NodeExecutionMode::Anchor,
                                               .anchor_interval_commits = 3,
                                               .producer_name           = "coldflower-nyc",
                                               .segment_bytes           = 64 * 1024,
                                           }};
            REQUIRE(reopened.commit_count() == 3);
            auto v2 = reopened.get(bspan("order/2"));
            REQUIRE(v2.has_value() && sview(*v2) == "paid:3000");
            auto reopened_bundle = reopened.prove_key(bspan("order/2"));
            REQUIRE(reopened_bundle.anchor.state_root == c3->state_root);
            REQUIRE(verify_anchored_proof(reopened_bundle));

            // Next 3 commits advance cleanly and seal checkpoint 6 on durable Anchor store
            REQUIRE(!reopened.commit_kv(bspan("order/4"), bspan("paid:6000")).has_value());
            REQUIRE(!reopened.commit_kv(bspan("order/5"), bspan("paid:7500")).has_value());
            auto c6 = reopened.commit_kv(bspan("order/6"), bspan("paid:9000"));
            REQUIRE(c6.has_value() && c6->commit_seq == 6);
            REQUIRE(reopened.prove_key(bspan("order/6")).anchor.state_root == c6->state_root);
         }
      }
   }
}

SCENARIO("BFT mode enforces the 3f + 1 validator quorum invariant and per-commit checkpoints")
{
   GIVEN("mode parser and configuration validator")
   {
      WHEN("parsing valid and invalid mode strings and validating BFT validator counts")
      {
         REQUIRE(parse_node_mode("standalone") == NodeExecutionMode::Standalone);
         REQUIRE(parse_node_mode("anchor") == NodeExecutionMode::Anchor);
         REQUIRE(parse_node_mode("bft") == NodeExecutionMode::Bft);
         REQUIRE(!parse_node_mode("raft-invalid").has_value());
         REQUIRE(node_mode_to_string(NodeExecutionMode::Bft) == "bft");

         bool bft_small_rejected = false;
         try
         {
            validate_node_mode_config(NodeModeConfig{
                .mode            = NodeExecutionMode::Bft,
                .validator_count = 3,
            });
         }
         catch (const std::invalid_argument&)
         {
            bft_small_rejected = true;
         }

         ScopedDir   dir{"mode_bft_seal"};
         ModeRuntime bft_rt{dir.path, NodeModeConfig{
                                          .mode            = NodeExecutionMode::Bft,
                                          .validator_count = 4,
                                          .segment_bytes   = 64 * 1024,
                                      }};
         auto        cp = bft_rt.commit_kv(bspan("escrow/1"), bspan("funded:10000"));

         THEN("validator_count < 4 is rejected and valid BFT seals a checkpoint on every commit")
         {
            REQUIRE(bft_small_rejected);
            REQUIRE(cp.has_value());
            REQUIRE(cp->commit_seq == 1);
            REQUIRE(bft_rt.checkpoints().size() == 1);
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie Standalone / Anchor / BFT Execution Modes BDD Suite");
}
