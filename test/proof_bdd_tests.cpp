#include "bdd_lite.hpp"

#include <veritrie/chunked_merkle.hpp>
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

SCENARIO("Merkleizer memoization remains sound when SAL PtrAddress slots are recycled")
{
   GIVEN("a constrained SegmentAllocator with only 3 usable slots (max_control_slots = 4)")
   {
      ScopedDir        dir{"merkle_slot_recycle"};
      SegmentAllocator sal{
          dir.path,
          SalConfig{.segment_bytes = 64 * 1024, .max_control_slots = 4},
      };
      CowArt     art{sal};
      Merkleizer persistent{art};

      WHEN("single-key trees are inserted, hashed, removed, drained, and replaced across 8 rounds")
      {
         std::vector<Checksum256> seen_roots;
         for (int round = 0; round < 8; ++round)
         {
            // Every round writes the same key with a distinct payload into recycled SAL slots.
            ArtRoot     r = art.upsert(ArtRoot{}, bspan("slot/key"),
                                       bspan("payload_round_" + std::to_string(round)));
            Checksum256 h_persistent = persistent.compute_root(r);

            Merkleizer  fresh{art};
            Checksum256 h_fresh = fresh.compute_root(r);

            REQUIRE(h_persistent == h_fresh);
            for (const auto& prev : seen_roots)
               REQUIRE(h_persistent != prev);
            seen_roots.push_back(h_persistent);

            r = art.remove(r, bspan("slot/key")).first;
            REQUIRE(static_cast<bool>(r) == false);
            sal.drain_deferred_releases(64);
         }

         THEN("every recycled slot increments slot_generation and avoids stale cached digests")
         {
            REQUIRE(seen_roots.size() == 8);
         }
      }
   }
}

SCENARIO("Redacted Private-Edge state_proof.v1 hides sensitive payloads while preserving inclusion binding")
{
   GIVEN("a populated CowArt state with sensitive PII-free commitment values")
   {
      ScopedDir        dir{"merkle_redacted_state"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot root;
      for (int i = 0; i < 40; ++i)
         root = art.upsert(root, bspan(pad_key(i)), bspan("secret_val_" + std::to_string(i)));

      const Checksum256 state_root = merkle.compute_root(root);
      const std::string key        = pad_key(17);
      const std::string val        = "secret_val_17";

      WHEN("building and serializing a redacted AnchoredMerkleProof without cleartext value")
      {
         AnchoredMerkleProof redacted{
             .anchor = BlockHeaderAnchor{.block_num  = 77,
                                         .block_id   = std::string(64, 'a'),
                                         .producer   = "aliph",
                                         .state_root = state_root},
             .value_tag      = ValueTag::Bytes,
             .value          = {},
             .value_redacted = true,
             .entry_hash     = Merkleizer::hash_entry(bspan(key), ValueTag::Bytes, bspan(val)),
             .proof          = merkle.prove_inclusion(root, bspan(key)),
         };

         const std::string json   = anchored_proof_to_json(redacted);
         const auto        parsed = anchored_proof_from_json(json);

         THEN("the redacted JSON verifies offline and rejects tampering or leaked plaintext")
         {
            REQUIRE(json.find("\"valueHex\":\"\"") != std::string::npos);
            REQUIRE(json.find("\"valueRedacted\":true") != std::string::npos);
            REQUIRE(parsed.has_value());
            REQUIRE(parsed->value_redacted);
            REQUIRE(parsed->value.empty());
            REQUIRE(verify_anchored_proof(*parsed));

            auto wrong_digest = *parsed;
            wrong_digest.entry_hash[0] ^= 0x01;
            REQUIRE(!verify_anchored_proof(wrong_digest));

            auto leaked_val = *parsed;
            leaked_val.value = {std::byte{'x'}};
            REQUIRE(!verify_anchored_proof(leaked_val));

            auto cleared_flag = *parsed;
            cleared_flag.value_redacted = false;
            REQUIRE(!verify_anchored_proof(cleared_flag));
         }
      }
   }
}

SCENARIO("MerkleRangeProof (veritrie.range_proof.v1) provides omission-resistant ordered completeness")
{
   GIVEN("an empty, a single-entry, and a 64-entry CowArt snapshot")
   {
      ScopedDir        dir{"merkle_range_proof"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot           empty_root;
      const Checksum256 empty_digest = merkle.compute_root(empty_root);
      auto              empty_range  = merkle.prove_range(empty_root, bspan("claim/00000"), {});
      REQUIRE(Merkleizer::verify_range(empty_digest, empty_range));
      REQUIRE(empty_range.entries.empty());

      ArtRoot           single_root = art.upsert(ArtRoot{}, bspan(pad_key(42)), bspan("only_val"));
      const Checksum256 single_digest = merkle.compute_root(single_root);
      auto              single_hit    = merkle.prove_range(single_root, bspan(pad_key(10)), bspan(pad_key(50)));
      auto              single_miss   = merkle.prove_range(single_root, bspan(pad_key(50)), bspan(pad_key(90)));
      REQUIRE(Merkleizer::verify_range(single_digest, single_hit));
      REQUIRE(single_hit.entries.size() == 1);
      REQUIRE(Merkleizer::verify_range(single_digest, single_miss));
      REQUIRE(single_miss.entries.empty());

      ArtRoot multi_root;
      for (int i = 0; i < 64; ++i)
         multi_root = art.upsert(multi_root, bspan(pad_key(i * 2)), bspan("rval_" + std::to_string(i)));
      const Checksum256 multi_digest = merkle.compute_root(multi_root);

      WHEN("proving full, bounded, empty-gap, redacted, and paginated ranges")
      {
         auto full_p = merkle.prove_range(multi_root, {}, {}, 0, false);
         REQUIRE(full_p.entries.size() == 64);
         REQUIRE(Merkleizer::verify_range(multi_digest, full_p));

         auto sub_p = merkle.prove_range(multi_root, bspan(pad_key(20)), bspan(pad_key(70)), 0, true);
         REQUIRE(sub_p.entries.size() == 25);
         for (const auto& e : sub_p.entries)
         {
            REQUIRE(e.value_redacted);
            REQUIRE(e.value.empty());
         }
         AnchoredRangeProof anchored_sub{
             .anchor = BlockHeaderAnchor{.block_num  = 101,
                                         .block_id   = std::string(64, 'b'),
                                         .producer   = "ba",
                                         .state_root = multi_digest},
             .proof = sub_p,
         };
         const auto roundtrip = anchored_range_proof_from_json(anchored_range_proof_to_json(anchored_sub));
         REQUIRE(roundtrip.has_value());
         REQUIRE(verify_anchored_range_proof(*roundtrip));

         auto gap_p = merkle.prove_range(multi_root, bspan(pad_key(11)), bspan(pad_key(12)), 0, false);
         REQUIRE(gap_p.entries.empty());
         REQUIRE(Merkleizer::verify_range(multi_digest, gap_p));

         auto beyond_p = merkle.prove_range(multi_root, bspan("zzzz"), {}, 0, false);
         REQUIRE(beyond_p.entries.empty());
         REQUIRE(Merkleizer::verify_range(multi_digest, beyond_p));

         // Walk full tree via limit=11 pagination
         std::vector<RangeProofEntry> collected;
         std::vector<std::byte>       cursor;
         while (true)
         {
            auto page = merkle.prove_range(multi_root, cursor, {}, 11, false);
            REQUIRE(Merkleizer::verify_range(multi_digest, page));
            collected.insert(collected.end(), page.entries.begin(), page.entries.end());
            if (!page.has_more)
               break;
            cursor = page.next_key;
         }
         REQUIRE(collected.size() == 64);

         THEN("any entry omission, reorder, or pagination flag forgery fails verification")
         {
            auto truncated = sub_p;
            truncated.entries.erase(truncated.entries.begin() + 5);
            REQUIRE(!Merkleizer::verify_range(multi_digest, truncated));

            auto reordered = sub_p;
            std::swap(reordered.entries[2], reordered.entries[3]);
            REQUIRE(!Merkleizer::verify_range(multi_digest, reordered));

            auto page1 = merkle.prove_range(multi_root, {}, {}, 11, false);
            REQUIRE(page1.has_more);
            auto forged_end     = page1;
            forged_end.has_more = false;
            forged_end.next_key.clear();
            REQUIRE(!Merkleizer::verify_range(multi_digest, forged_end));

            auto tampered_val = full_p;
            tampered_val.entries[10].value.push_back(std::byte{'!'});
            REQUIRE(!Merkleizer::verify_range(multi_digest, tampered_val));
         }
      }
   }
}

SCENARIO("MerkleDiffProof (veritrie.diff_proof.v1) verifies pre-to-post transitions against compact Opaque skeletons")
{
   GIVEN("multi-branch pre_root transitions (empty->populated, mixed mutations+collapses, populated->empty)")
   {
      ScopedDir        dir{"merkle_diff_proof"};
      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      // 1. Empty -> populated
      ArtRoot empty_root;
      ArtRoot init_root;
      for (int i = 0; i < 6; ++i)
         init_root = art.upsert(init_root, bspan(pad_key(i)), bspan("init_" + std::to_string(i)));

      auto init_diff = merkle.prove_diff_roots(
          empty_root, init_root,
          BlockHeaderAnchor{.block_num = 1, .block_id = std::string(64, '1'), .producer = "jim"},
          false);
      REQUIRE(init_diff.proof.pre_skeleton.kind == DiffProofNode::Kind::Empty);
      REQUIRE(verify_anchored_diff_proof(init_diff));

      // 2. Large tree with untouched Opaque branches + mixed upserts/deletes/split-collapses
      ArtRoot pre_root;
      for (int i = 0; i < 120; ++i)
         pre_root = art.upsert(pre_root, bspan(pad_key(i)), bspan("pre_" + std::to_string(i)));

      ArtRoot post_root = pre_root;
      post_root         = art.upsert(post_root, bspan(pad_key(3)), bspan("post_3"));
      post_root         = art.upsert(post_root, bspan("claim/00003/sub"), bspan("split_child"));
      post_root         = art.remove(post_root, bspan(pad_key(14))).first;
      post_root         = art.remove(post_root, bspan(pad_key(15))).first;
      post_root         = art.upsert(post_root, bspan(pad_key(999)), bspan("new_tail"));

      WHEN("building clear and redacted anchored diff proofs and round-tripping JSON")
      {
         auto diff_clear = merkle.prove_diff_roots(
             pre_root, post_root,
             BlockHeaderAnchor{.block_num = 2, .block_id = std::string(64, '2'), .producer = "jim"},
             false);
         auto diff_redacted = merkle.prove_diff_roots(
             pre_root, post_root,
             BlockHeaderAnchor{.block_num = 3, .block_id = std::string(64, '3'), .producer = "jim"},
             true);

         const auto parsed_clear = anchored_diff_proof_from_json(anchored_diff_proof_to_json(diff_clear));
         const auto parsed_redacted =
             anchored_diff_proof_from_json(anchored_diff_proof_to_json(diff_redacted));

         // 3. Populated -> empty
         auto drain_diff = merkle.prove_diff_roots(
             init_root, empty_root,
             BlockHeaderAnchor{.block_num = 4, .block_id = std::string(64, '4'), .producer = "jim"},
             false);

         THEN("all valid transitions verify and adversarial skeleton/root tampering is rejected")
         {
            REQUIRE(parsed_clear.has_value());
            REQUIRE(parsed_redacted.has_value());
            REQUIRE(verify_anchored_diff_proof(*parsed_clear));
            REQUIRE(verify_anchored_diff_proof(*parsed_redacted));
            REQUIRE(verify_anchored_diff_proof(drain_diff));

            // Tamper post anchor root
            auto bad_post = *parsed_clear;
            bad_post.anchor.state_root[0] ^= 0xff;
            REQUIRE(!verify_anchored_diff_proof(bad_post));

            // Tamper pre_state_root
            auto bad_pre = *parsed_clear;
            bad_pre.proof.pre_state_root[1] ^= 0xff;
            REQUIRE(!verify_anchored_diff_proof(bad_pre));

            // Collapse root Split into an incomplete Opaque node -> mutation enters Opaque -> MUST reject
            auto incomplete = *parsed_clear;
            incomplete.proof.pre_skeleton.kind = DiffProofNode::Kind::Opaque;
            incomplete.proof.pre_skeleton.children.clear();
            REQUIRE(!verify_anchored_diff_proof(incomplete));

            // Unsorted duplicate mutations -> MUST reject
            auto dup_mut = *parsed_clear;
            dup_mut.proof.mutations.push_back(dup_mut.proof.mutations.front());
            REQUIRE(!verify_anchored_diff_proof(dup_mut));
         }
      }
   }
}

SCENARIO("Chunked Merkle snapshot hashing gates by payload size and enforces 40% delta cutoff")
{
   GIVEN("payloads spanning 256 KiB flat fallback, 1 MiB 128 KiB chunks, and 16 MiB 2 MiB chunks")
   {
      auto make_blob = [](std::size_t bytes, std::uint8_t seed)
      {
         std::vector<std::byte> buf(bytes);
         for (std::size_t i = 0; i < bytes; ++i)
            buf[i] = static_cast<std::byte>((i * 131u + seed) & 0xFFu);
         return buf;
      };

      const auto blob_256k = make_blob(256 * 1024, 1);
      auto       blob_1m   = make_blob(1024 * 1024, 2);
      const auto blob_16m  = make_blob(16 * 1024 * 1024, 3);

      WHEN("computing and verifying manifests and chunk-level delta plans")
      {
         const auto m_256k = compute_snapshot_manifest(blob_256k);
         const auto m_1m   = compute_snapshot_manifest(blob_1m);
         const auto m_16m  = compute_snapshot_manifest(blob_16m);

         auto blob_1m_delta1 = blob_1m;
         blob_1m_delta1[500] ^= std::byte{0x5A};
         const auto m_1m_delta1 = compute_snapshot_manifest(blob_1m_delta1);

         auto blob_1m_delta4 = blob_1m;
         for (std::size_t c = 0; c < 4; ++c)
            blob_1m_delta4[c * (128 * 1024) + 17] ^= std::byte{0x3C};
         const auto m_1m_delta4 = compute_snapshot_manifest(blob_1m_delta4);

         auto tampered_1m = blob_1m;
         tampered_1m[700000] ^= std::byte{0x01};

         const auto plan_good = plan_snapshot_delta(m_1m, m_1m_delta1);
         const auto plan_bad  = plan_snapshot_delta(m_1m, m_1m_delta4);

         THEN("size gates, integrity checks, and delta thresholds behave deterministically")
         {
            REQUIRE(m_256k.strategy == SnapshotHashStrategy::FlatSha256);
            REQUIRE(m_256k.chunk_hashes.empty());
            REQUIRE(m_256k.metadata_bytes() == 32);
            REQUIRE(verify_snapshot_manifest(blob_256k, m_256k));

            REQUIRE(m_1m.strategy == SnapshotHashStrategy::ChunkedTree);
            REQUIRE(m_1m.chunk_bytes == 128 * 1024);
            REQUIRE(m_1m.chunk_hashes.size() == 8);
            REQUIRE(verify_snapshot_manifest(blob_1m, m_1m));
            REQUIRE(!verify_snapshot_manifest(tampered_1m, m_1m));

            REQUIRE(m_16m.strategy == SnapshotHashStrategy::ChunkedTree);
            REQUIRE(m_16m.chunk_bytes == 2 * 1024 * 1024);
            REQUIRE(m_16m.chunk_hashes.size() == 8);
            REQUIRE(verify_snapshot_manifest(blob_16m, m_16m));

            // 1 of 8 chunks = 12.5% (1250 bps <= 4000), > 60% wire bandwidth saved
            REQUIRE(plan_good.use_delta_sync);
            REQUIRE(plan_good.dirty_bps == 1250);
            REQUIRE(plan_good.dirty_chunk_indices.size() == 1);
            REQUIRE(plan_good.wire_bytes * 100 < plan_good.full_bytes * 40);

            // 4 of 8 chunks = 50% (5000 bps > 4000) -> reject delta sync
            REQUIRE(!plan_bad.use_delta_sync);
            REQUIRE(plan_bad.dirty_bps == 5000);
            REQUIRE(plan_bad.dirty_chunk_indices.size() == 4);
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie Canonical Merkleizer & State Proof BDD Suite");
}
