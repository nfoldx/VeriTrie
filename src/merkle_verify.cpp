#include <veritrie/dwal_merkle.hpp>

#include "detail/bytes.hpp"
#include "detail/merkle_hash.hpp"

#include <algorithm>
#include <vector>

namespace veritrie
{
   namespace
   {
      using detail::fold_proof_to_root;
      using detail::hash_root_envelope;
      using detail::hash_split_core;
      using detail::insert_sibling_sorted;
      using detail::lex_compare;
      using detail::starts_with;
      using detail::strictly_sorted_siblings;
   }  // namespace

   bool Merkleizer::verify_inclusion(const Checksum256&         expected_root,
                                     std::span<const std::byte> key,
                                     std::span<const std::byte> value,
                                     const MerkleProof&         proof,
                                     ValueTag                   tag)
   {
      if (!proof.is_inclusion || proof.empty_tree || expected_root == Checksum256{} ||
          lex_compare(proof.target_key, key) != 0)
         return false;

      const Checksum256 entry_hash = hash_entry(key, tag, value);

      if (proof.single_entry)
      {
         if (!proof.steps.empty() || lex_compare(proof.root_prefix, key) != 0)
            return false;
         return hash_root_envelope(key, entry_hash) == expected_root;
      }

      if (proof.steps.empty())
         return false;

      const std::size_t        k = proof.steps.size();
      std::vector<std::size_t> split_positions(k, 0);
      std::size_t              depth = 0;

      for (std::size_t i = 0; i < k; ++i)
      {
         const auto& step = proof.steps[i];
         if (!strictly_sorted_siblings(step.siblings))
            return false;
         if (key.size() < depth + step.edge_prefix.size() ||
             !starts_with(key.subspan(depth), step.edge_prefix))
         {
            return false;
         }
         split_positions[i] = depth + step.edge_prefix.size();
         if (i + 1 < k)
         {
            if (key.size() <= split_positions[i])
               return false;
            depth = split_positions[i] + 1;
         }
      }

      Checksum256 cur_core{};
      {
         const auto&       last      = proof.steps[k - 1];
         const std::size_t split_pos = split_positions[k - 1];
         if (key.size() == split_pos)
         {
            if (!last.has_terminal || last.siblings.empty())
               return false;
            cur_core = hash_split_core(true, entry_hash, last.siblings);
         }
         else
         {
            if (!last.has_terminal && last.siblings.empty())
               return false;
            const auto    b   = std::to_integer<std::uint8_t>(key[split_pos]);
            const auto    rem = key.subspan(split_pos + 1);
            bool          dup = false;
            MerkleSibling leaf_sib{
                .branch_byte = b,
                .is_leaf     = true,
                .edge_prefix = {rem.begin(), rem.end()},
                .core_hash   = entry_hash,
            };
            auto merged = insert_sibling_sorted(last.siblings, std::move(leaf_sib), dup);
            if (dup)
               return false;
            cur_core = hash_split_core(last.has_terminal, last.terminal_hash, merged);
         }
      }

      auto computed = fold_proof_to_root(proof, key, split_positions, cur_core);
      return computed.has_value() && *computed == expected_root;
   }

   bool Merkleizer::verify_non_inclusion(const Checksum256&         expected_root,
                                         std::span<const std::byte> key,
                                         const MerkleProof&         proof)
   {
      if (proof.is_inclusion || lex_compare(proof.target_key, key) != 0)
         return false;

      if (proof.empty_tree)
      {
         return proof.steps.empty() && !proof.single_entry && expected_root == Checksum256{};
      }

      if (expected_root == Checksum256{})
         return false;

      if (proof.single_entry)
      {
         if (!proof.steps.empty() || lex_compare(proof.witness_key, key) == 0)
            return false;
         return hash_root_envelope(proof.witness_key, proof.witness_core_hash) == expected_root;
      }

      if (proof.steps.empty())
         return false;

      const std::size_t        k = proof.steps.size();
      std::vector<std::size_t> split_positions(k, 0);
      std::size_t              depth = 0;

      for (std::size_t i = 0; i + 1 < k; ++i)
      {
         const auto& step = proof.steps[i];
         if (!strictly_sorted_siblings(step.siblings))
            return false;
         if (key.size() <= depth + step.edge_prefix.size() ||
             !starts_with(key.subspan(depth), step.edge_prefix))
         {
            return false;
         }
         split_positions[i] = depth + step.edge_prefix.size();
         depth              = split_positions[i] + 1;
      }

      // Check final split node proves absence via Stop A, B, C, or D
      const auto& last = proof.steps[k - 1];
      if (!strictly_sorted_siblings(last.siblings))
         return false;
      if ((last.has_terminal && last.siblings.empty()) ||
          (!last.has_terminal && last.siblings.size() < 2))
      {
         return false;
      }

      const std::size_t split_pos = depth + last.edge_prefix.size();
      const bool        pfx_matches =
          key.size() >= split_pos && starts_with(key.subspan(depth), last.edge_prefix);

      bool proven_absent = false;
      if (!pfx_matches)
      {
         proven_absent = true;  // Stop A: key diverges inside edge_prefix
      }
      else if (key.size() == split_pos)
      {
         proven_absent = !last.has_terminal;  // Stop B: no terminal at split_pos
      }
      else
      {
         const auto b   = std::to_integer<std::uint8_t>(key[split_pos]);
         auto       cit = std::find_if(last.siblings.begin(), last.siblings.end(),
                                       [b](const MerkleSibling& s) { return s.branch_byte == b; });
         if (cit == last.siblings.end())
         {
            proven_absent = true;  // Stop C: branch byte missing
         }
         else if (cit->is_leaf)
         {
            const auto rem = key.subspan(split_pos + 1);
            proven_absent  = (lex_compare(rem, cit->edge_prefix) != 0);  // Stop D: leaf key != key
         }
      }

      if (!proven_absent)
         return false;

      Checksum256 cur_core = hash_split_core(last.has_terminal, last.terminal_hash, last.siblings);
      auto        computed = fold_proof_to_root(proof, key, split_positions, cur_core);
      return computed.has_value() && *computed == expected_root;
   }

}  // namespace veritrie
