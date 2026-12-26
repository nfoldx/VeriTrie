#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/proof.hpp>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

using namespace veritrie;
using veritrie::detail::bspan;

namespace
{
   int emit_vectors()
   {
      detail::ScopedTempDir dir{"muabase_proof_tool"};

      SegmentAllocator sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt           art{sal};
      Merkleizer       merkle{art};

      ArtRoot child;
      child = art.upsert(child, bspan("zakat/1"), bspan("100000"));
      child = art.upsert(child, bspan("zakat/2"), bspan("250000"));
      Checksum256 child_root = merkle.compute_root(child);

      ArtRoot root;
      root = art.upsert(root, bspan("receipt/0001"), bspan("{\"amount\":100000,\"fee\":0}"));
      root = art.upsert(root, bspan("receipt/0001/detail"), bspan("{\"corridor\":\"TR\"}"));
      root = art.upsert(root, bspan("receipt/0002"), bspan("{\"amount\":250000,\"fee\":0}"));
      root = art.upsert_subtree(root, bspan("subtree/zakat"), child);
      Checksum256 state_root = merkle.compute_root(root);

      auto make_anchor = [&]()
      {
         return BlockHeaderAnchor{
             .block_num        = 100,
             .block_id         = "00000064" + checksum_to_hex(state_root).substr(8),
             .producer         = "qirim-ist-1",
             .state_root       = state_root,
             .header_signature = "SIG_K1_vector_100",
         };
      };

      // 1) Leaf inclusion
      AnchoredMerkleProof leaf_inc;
      leaf_inc.anchor = make_anchor();
      leaf_inc.value  = art.get(root, bspan("receipt/0002")).value();
      leaf_inc.proof  = merkle.prove_inclusion(root, bspan("receipt/0002"));

      // 2) Prefix-terminal inclusion
      AnchoredMerkleProof term_inc;
      term_inc.anchor = make_anchor();
      term_inc.value  = art.get(root, bspan("receipt/0001")).value();
      term_inc.proof  = merkle.prove_inclusion(root, bspan("receipt/0001"));

      // 3) Subtree inclusion
      AnchoredMerkleProof sub_inc;
      sub_inc.anchor    = make_anchor();
      sub_inc.value_tag = ValueTag::Subtree;
      sub_inc.value.assign(reinterpret_cast<const std::byte*>(child_root.data()),
                           reinterpret_cast<const std::byte*>(child_root.data()) +
                               child_root.size());
      sub_inc.proof = merkle.prove_inclusion(root, bspan("subtree/zakat"));

      // 4) Non-inclusion gap
      AnchoredMerkleProof absent;
      absent.anchor = make_anchor();
      absent.proof  = merkle.prove_non_inclusion(root, bspan("receipt/0003"));

      // 5) Single-entry inclusion
      EphemeralProofBuilder solo{64 * 1024};
      solo.upsert(bspan("waqf/corpus"), bspan("locked:1000000"));
      Checksum256         solo_root = solo.state_root();
      AnchoredMerkleProof s_inc     = solo.prove(
          bspan("waqf/corpus"),
          BlockHeaderAnchor{
              .block_num        = 101,
              .block_id         = "00000065" + checksum_to_hex(solo_root).substr(8),
              .producer         = "masjid-prod-1",
              .state_root       = solo_root,
              .header_signature = "",
          });

      // 6) Private-Edge redacted inclusion commitment (value withheld, entryHash proven)
      AnchoredMerkleProof redacted_inc;
      redacted_inc.anchor         = make_anchor();
      redacted_inc.value_tag      = ValueTag::Bytes;
      redacted_inc.value_redacted = true;
      redacted_inc.entry_hash =
          Merkleizer::hash_entry(bspan("receipt/0002"), ValueTag::Bytes,
                                 art.get(root, bspan("receipt/0002")).value());
      redacted_inc.proof = merkle.prove_inclusion(root, bspan("receipt/0002"));

      // 7) Complete ordered range proof over receipt/*
      AnchoredRangeProof range_proof;
      range_proof.anchor = make_anchor();
      range_proof.proof  = merkle.prove_range(root, bspan("receipt/"), bspan("receipt0"));

      // 8) Paginated range proof with limit = 2 (hasMore = true + nextKey witness)
      AnchoredRangeProof paginated_range;
      paginated_range.anchor = make_anchor();
      paginated_range.proof =
          merkle.prove_range(root, bspan("receipt/"), bspan("receipt0"), /*limit=*/2);

      // 9) Pruned empty range proof proving zero omitted keys in [receipt/0001a, receipt/0002)
      AnchoredRangeProof empty_range;
      empty_range.anchor = make_anchor();
      empty_range.proof  = merkle.prove_range(root, bspan("receipt/0001a"), bspan("receipt/0002"));

      // 10) Incremental transition proof (pre_state_root -> post_state_root)
      ArtRoot post_root = root;
      post_root         = art.upsert(post_root, bspan("receipt/0003"),
                                     bspan("{\"amount\":300000,\"fee\":0}"));
      post_root         = art.remove(post_root, bspan("receipt/0001/detail")).first;
      Checksum256       post_state_root = merkle.compute_root(post_root);
      AnchoredDiffProof diff_proof      = merkle.prove_diff_roots(
          root, post_root,
          BlockHeaderAnchor{
              .block_num        = 102,
              .block_id         = "00000066" + checksum_to_hex(post_state_root).substr(8),
              .producer         = "qirim-ist-1",
              .state_root       = post_state_root,
              .header_signature = "SIG_K1_vector_102",
          });

      std::cout << "{\"leafInclusion\":" << anchored_proof_to_json(leaf_inc)
                << ",\"terminalInclusion\":" << anchored_proof_to_json(term_inc)
                << ",\"subtreeInclusion\":" << anchored_proof_to_json(sub_inc)
                << ",\"nonInclusion\":" << anchored_proof_to_json(absent)
                << ",\"singleEntryInclusion\":" << anchored_proof_to_json(s_inc)
                << ",\"redactedInclusion\":" << anchored_proof_to_json(redacted_inc)
                << ",\"rangeProof\":" << anchored_range_proof_to_json(range_proof)
                << ",\"paginatedRangeProof\":" << anchored_range_proof_to_json(paginated_range)
                << ",\"emptyRangeProof\":" << anchored_range_proof_to_json(empty_range)
                << ",\"diffProof\":" << anchored_diff_proof_to_json(diff_proof) << "}\n";

      return 0;
   }

   int verify_file(const std::string& path)
   {
      std::ifstream in(path);
      if (!in)
      {
         std::cerr << "Unable to open proof file: " << path << "\n";
         return 2;
      }
      std::ostringstream ss;
      ss << in.rdbuf();
      const std::string payload = ss.str();

      if (payload.find("veritrie.range_proof.v1") != std::string::npos)
      {
         auto parsed = anchored_range_proof_from_json(payload);
         if (!parsed || !verify_anchored_range_proof(*parsed))
         {
            std::cerr << "Range proof verification FAILED\n";
            return 1;
         }
         std::cout << "VERIFIED block=" << parsed->anchor.block_num
                   << " root=" << checksum_to_hex(parsed->anchor.state_root)
                   << " mode=range entries=" << parsed->proof.entries.size() << "\n";
         return 0;
      }

      if (payload.find("veritrie.diff_proof.v1") != std::string::npos)
      {
         auto parsed = anchored_diff_proof_from_json(payload);
         if (!parsed || !verify_anchored_diff_proof(*parsed))
         {
            std::cerr << "Diff proof verification FAILED\n";
            return 1;
         }
         std::cout << "VERIFIED block=" << parsed->anchor.block_num
                   << " root=" << checksum_to_hex(parsed->anchor.state_root)
                   << " mode=diff mutations=" << parsed->proof.mutations.size() << "\n";
         return 0;
      }

      auto parsed = anchored_proof_from_json(payload);
      if (!parsed)
      {
         std::cerr << "Invalid anchored proof JSON\n";
         return 1;
      }
      if (!verify_anchored_proof(*parsed))
      {
         std::cerr << "Proof verification FAILED\n";
         return 1;
      }
      std::cout << "VERIFIED block=" << parsed->anchor.block_num
                << " root=" << checksum_to_hex(parsed->anchor.state_root)
                << " mode=" << (parsed->proof.is_inclusion ? "inclusion" : "non-inclusion") << "\n";
      return 0;
   }
}  // namespace

int main(int argc, char** argv)
{
   if (argc == 2 && std::string_view(argv[1]) == "--emit-vectors")
      return emit_vectors();
   if (argc == 3 && std::string_view(argv[1]) == "--verify")
      return verify_file(argv[2]);

   std::cerr << "Usage:\n"
             << "  veritrie-proof-tool --emit-vectors\n"
             << "  veritrie-proof-tool --verify <proof.json>\n";
   return 2;
}
