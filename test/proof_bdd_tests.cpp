#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/proof.hpp>

#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using namespace veritrie;

namespace
{
   using ScopedDir = veritrie::detail::ScopedTempDir;
   using veritrie::detail::bspan;

   std::string pad_key(int n)
   {
      char buf[32];
      std::snprintf(buf, sizeof(buf), "claim/%05d", n);
      return buf;
   }
}  // namespace

SCENARIO("Canonical Patricia Merkleizer is history-independent and memoizes unmodified SAL subtrees")
{
   GIVEN("two CowArt trees populated with the same final 200 KV pairs in opposite orders + deletions")
   {
      ScopedDir        dir{"merkle_canonical"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};

      ArtRoot forward_root;
      for (int i = 0; i < 200; ++i)
      {
         forward_root = art.upsert(forward_root, bspan(pad_key(i)), bspan("val_" + std::to_string(i)));
      }

      // Build reverse_root in descending order AND insert+delete 40 extra keys to perturb physical leaves
      ArtRoot reverse_root;
      for (int i = 239; i >= 0; --i)
      {
         reverse_root = art.upsert(reverse_root, bspan(pad_key(i)), bspan("val_" + std::to_string(i)));
      }
      for (int i = 200; i < 240; ++i)
      {
         reverse_root = art.remove(reverse_root, bspan(pad_key(i))).first;
      }

      WHEN("Merkleizer computes state roots across both trees and across an incremental single-key block")
      {
         Merkleizer m_fwd{art};
         Merkleizer m_rev{art};

         Checksum256 root_fwd = m_fwd.compute_root(forward_root);
         Checksum256 root_rev = m_rev.compute_root(reverse_root);

         auto hashed_initial = m_fwd.stats().nodes_hashed;
         ArtRoot next_block  = art.upsert(forward_root, bspan(pad_key(7)), bspan("val_7_v2"));
         Checksum256 root_v2 = m_fwd.compute_root(next_block);
         auto hashed_delta   = m_fwd.stats().nodes_hashed - hashed_initial;

         THEN("canonical SHA-256 roots match bit-for-bit and incremental update hits memoized subtrees")
         {
            REQUIRE(root_fwd != Checksum256{});
            REQUIRE(root_fwd == root_rev);
            REQUIRE(root_v2 != root_fwd);
            REQUIRE(m_fwd.stats().cache_hits > 0);
            REQUIRE(hashed_delta < hashed_initial);
         }
      }
   }
}

SCENARIO("Merkleizer Bayyinah inclusion and non-inclusion proofs verify state and reject tampering")
{
   GIVEN("an authenticated CowArt state containing settled guild claims and prefix-overlapping keys")
   {
      ScopedDir        dir{"merkle_bayyinah"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      // Verify empty-tree non-inclusion first
      ArtRoot     empty_root;
      Checksum256 empty_digest = merkle.compute_root(empty_root);
      auto        empty_absent = merkle.prove_non_inclusion(empty_root, bspan("claim/00001"));
      REQUIRE(Merkleizer::verify_non_inclusion(empty_digest, bspan("claim/00001"), empty_absent));

      // Verify single-entry inclusion & non-inclusion
      ArtRoot     single_root   = art.upsert(empty_root, bspan("claim/solo"), bspan("solo_val"));
      Checksum256 single_digest = merkle.compute_root(single_root);
      auto        single_inc    = merkle.prove_inclusion(single_root, bspan("claim/solo"));
      auto        single_abs    = merkle.prove_non_inclusion(single_root, bspan("claim/other"));
      REQUIRE(Merkleizer::verify_inclusion(single_digest, bspan("claim/solo"), bspan("solo_val"),
                                           single_inc));
      REQUIRE(Merkleizer::verify_non_inclusion(single_digest, bspan("claim/other"), single_abs));
      REQUIRE(!Merkleizer::verify_non_inclusion(single_digest, bspan("claim/solo"), single_abs));

      // Multi-branch state with prefix-terminal key ("claim/0001") + 120 claims
      ArtRoot root;
      root = art.upsert(root, bspan("claim/0001"), bspan("prefix_terminal_val"));
      for (int i = 0; i < 120; i += 2)  // even indices only, leaving odd indices absent!
      {
         root = art.upsert(root, bspan(pad_key(i)), bspan("settled_" + std::to_string(i)));
      }
      Checksum256 state_root = merkle.compute_root(root);

      WHEN("inclusion and non-inclusion proofs are generated across terminals, leaves, and gaps")
      {
         auto p_term = merkle.prove_inclusion(root, bspan("claim/0001"));
         auto p_even = merkle.prove_inclusion(root, bspan(pad_key(42)));

         auto abs_gap    = merkle.prove_non_inclusion(root, bspan(pad_key(43)));
         auto abs_before = merkle.prove_non_inclusion(root, bspan("aaa/before"));
         auto abs_short  = merkle.prove_non_inclusion(root, bspan("claim/00"));
         auto abs_ext    = merkle.prove_non_inclusion(root, bspan("claim/00042/extra"));

         THEN("all honest Bayyinah proofs verify and any tampered value, key, or root is rejected")
         {
            REQUIRE(Merkleizer::verify_inclusion(state_root, bspan("claim/0001"),
                                                 bspan("prefix_terminal_val"), p_term));
            REQUIRE(Merkleizer::verify_inclusion(state_root, bspan(pad_key(42)),
                                                 bspan("settled_42"), p_even));

            // Tampered value or key must fail verification
            REQUIRE(!Merkleizer::verify_inclusion(state_root, bspan(pad_key(42)),
                                                  bspan("settled_999_forged"), p_even));
            REQUIRE(!Merkleizer::verify_inclusion(state_root, bspan(pad_key(44)),
                                                  bspan("settled_42"), p_even));

            // Non-inclusion proofs across all structural cases verify cleanly
            REQUIRE(Merkleizer::verify_non_inclusion(state_root, bspan(pad_key(43)), abs_gap));
            REQUIRE(Merkleizer::verify_non_inclusion(state_root, bspan("aaa/before"), abs_before));
            REQUIRE(Merkleizer::verify_non_inclusion(state_root, bspan("claim/00"), abs_short));
            REQUIRE(
                Merkleizer::verify_non_inclusion(state_root, bspan("claim/00042/extra"), abs_ext));

            // Swapping a non-inclusion proof onto a different key or forging target_key onto
            // a present key (44) or sibling branch (53) must fail verification
            REQUIRE(!Merkleizer::verify_non_inclusion(state_root, bspan(pad_key(45)), abs_gap));

            MerkleProof forged_present = abs_gap;
            auto        k44            = pad_key(44);
            forged_present.target_key.assign(bspan(k44).begin(), bspan(k44).end());
            REQUIRE(!Merkleizer::verify_non_inclusion(state_root, bspan(k44), forged_present));

            MerkleProof forged_branch = abs_gap;
            auto        k53           = pad_key(53);
            forged_branch.target_key.assign(bspan(k53).begin(), bspan(k53).end());
            REQUIRE(!Merkleizer::verify_non_inclusion(state_root, bspan(k53), forged_branch));
         }
      }
   }
}

SCENARIO("Subtree-tagged entries verify identically in Merkle inclusion proofs")
{
   GIVEN("a CowArt root embedding a ValueTag::Subtree alongside plain byte entries")
   {
      ScopedDir        dir{"merkle_subtree_proof"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot child;
      child = art.upsert(child, bspan("zakat/001"), bspan("tamlik_100000"));
      child = art.upsert(child, bspan("zakat/002"), bspan("tamlik_250000"));
      Checksum256 child_root = merkle.compute_root(child);

      ArtRoot parent;
      parent = art.upsert_subtree(parent, bspan("service/payrails"), child);
      parent = art.upsert(parent, bspan("service/meta"), bspan("v1"));
      Checksum256 parent_root = merkle.compute_root(parent);

      WHEN("inclusion proofs are generated for the embedded subtree and sibling byte key")
      {
         auto p_sub  = merkle.prove_inclusion(parent, bspan("service/payrails"));
         auto p_meta = merkle.prove_inclusion(parent, bspan("service/meta"));

         THEN("both verify against compute_root using the child subtree root digest")
         {
            std::span<const std::byte> sub_bytes{
                reinterpret_cast<const std::byte*>(child_root.data()), child_root.size()};
            REQUIRE(Merkleizer::verify_inclusion(parent_root, bspan("service/payrails"),
                                                 sub_bytes, p_sub, ValueTag::Subtree));
            REQUIRE(Merkleizer::verify_inclusion(parent_root, bspan("service/meta"), bspan("v1"),
                                                 p_meta, ValueTag::Bytes));
         }
      }
   }
}

SCENARIO("Anchored JSON Merkle proofs round-trip cleanly and reject tampering")
{
   GIVEN("a disbursement receipt stored in CowArt and anchored to a block header")
   {
      ScopedDir        dir{"merkle_json_anchor"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot root;
      root = art.upsert(root, bspan("receipt/corridor/1"), bspan("{\"amount\":100000,\"fee\":0}"));
      root = art.upsert(root, bspan("receipt/corridor/2"), bspan("{\"amount\":250000,\"fee\":0}"));
      Checksum256 state_root = merkle.compute_root(root);

      AnchoredMerkleProof bundle;
      bundle.anchor = BlockHeaderAnchor{
          .block_num        = 42,
          .block_id         = "0000002a" + checksum_to_hex(state_root).substr(8),
          .producer         = "qirim-ist-1",
          .state_root       = state_root,
          .header_signature = "SIG_K1_stub_block_42",
      };
      auto val     = art.get(root, bspan("receipt/corridor/1")).value();
      bundle.value = val;
      bundle.proof = merkle.prove_inclusion(root, bspan("receipt/corridor/1"));

      WHEN("the anchored proof is serialized to JSON and parsed back offline")
      {
         std::string json   = anchored_proof_to_json(bundle);
         auto        parsed = anchored_proof_from_json(json);

         THEN("the parsed proof verifies offline and tampered values fail verification")
         {
            REQUIRE(parsed.has_value());
            REQUIRE(parsed->anchor.block_num == 42);
            REQUIRE(parsed->anchor.producer == "qirim-ist-1");
            REQUIRE(verify_anchored_proof(*parsed));

            auto tampered = *parsed;
            tampered.value.push_back(std::byte{'!'});
            REQUIRE(!verify_anchored_proof(tampered));
         }
      }
   }
}

SCENARIO("EphemeralProofBuilder emits verified inclusion/non-inclusion proofs and JSON parser rejects incomplete payloads")
{
   GIVEN("an EphemeralProofBuilder populated with two receipt entries")
   {
      EphemeralProofBuilder builder{64 * 1024};
      builder.upsert(bspan("receipt/1"), bspan("{\"amount\":100}"));
      builder.upsert(bspan("receipt/2"), bspan("{\"amount\":200}"));

      BlockHeaderAnchor anchor{
          .block_num        = 77,
          .block_id         = "0000004d" + checksum_to_hex(builder.state_root()).substr(8),
          .producer         = "prod-1",
          .state_root       = {},
          .header_signature = "SIG_K1_77",
      };

      WHEN("proving a present key and an absent key")
      {
         auto inc = builder.prove(bspan("receipt/1"), anchor);
         auto abs = builder.prove(bspan("receipt/9"), anchor);

         THEN("both round-trip through JSON, verify offline, and malformed/incomplete JSON is rejected")
         {
            REQUIRE(inc.proof.is_inclusion);
            REQUIRE(!abs.proof.is_inclusion);
            REQUIRE(verify_anchored_proof(inc));
            REQUIRE(verify_anchored_proof(abs));

            auto parsed_abs = anchored_proof_from_json(anchored_proof_to_json(abs));
            REQUIRE(parsed_abs.has_value());
            REQUIRE(verify_anchored_proof(*parsed_abs));

            // Incomplete / malformed payloads must be rejected
            REQUIRE(!anchored_proof_from_json("{\"version\":\"veritrie.state_proof.v1\"}").has_value());
            REQUIRE(!anchored_proof_from_json("{\"version\":\"veritrie.state_proof.v99\",\"anchor\":{},\"proof\":{}}").has_value());
            REQUIRE(!anchored_proof_from_json("{\"version\":\"veritrie.state_proof.v1\",\"anchor\":{\"blockNum\":0042,\"stateRoot\":\"" +
                                              std::string(64, 'a') + "\"},\"proof\":{\"isInclusion\":false}}")
                         .has_value());
         }
      }
   }
}

SCENARIO("Merkle proof generation reuses memoized sibling summaries without re-hashing off-path subtrees")
{
   GIVEN("a 200-entry CowArt tree whose canonical root has already been computed")
   {
      ScopedDir        dir{"merkle_proof_memo"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      ArtRoot          root;
      for (int i = 0; i < 200; ++i)
      {
         root = art.upsert(root, bspan(pad_key(i * 2)), bspan("v_" + std::to_string(i)));
      }

      Merkleizer  merkle{art};
      Checksum256 state_root = merkle.compute_root(root);
      const auto  before     = merkle.stats();

      WHEN("generating inclusion and non-inclusion proofs against the warm Merkleizer")
      {
         auto inc = merkle.prove_inclusion(root, bspan(pad_key(84)));
         auto abs = merkle.prove_non_inclusion(root, bspan(pad_key(85)));
         const auto after = merkle.stats();

         THEN("both proofs verify and off-path siblings are served from memo cache with zero new node hashes")
         {
            REQUIRE(Merkleizer::verify_inclusion(state_root, bspan(pad_key(84)), bspan("v_42"), inc));
            REQUIRE(Merkleizer::verify_non_inclusion(state_root, bspan(pad_key(85)), abs));
            REQUIRE(after.cache_hits > before.cache_hits);
            REQUIRE(after.nodes_hashed == before.nodes_hashed);
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie Canonical Merkleizer & State Proof BDD Suite");
}
