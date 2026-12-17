#include <veritrie/proof.hpp>

#include "detail/bytes.hpp"
#include "detail/merkle_hash.hpp"

#include <algorithm>
#include <optional>
#include <vector>

namespace veritrie
{
   RangeProofChild::RangeProofChild(std::uint8_t b, RangeProofNode n)
       : branch_byte(b), node(std::make_unique<RangeProofNode>(std::move(n)))
   {
   }

   RangeProofChild::~RangeProofChild() = default;

   RangeProofChild::RangeProofChild(const RangeProofChild& other)
       : branch_byte(other.branch_byte),
         node(other.node ? std::make_unique<RangeProofNode>(*other.node) : nullptr)
   {
   }

   RangeProofChild& RangeProofChild::operator=(const RangeProofChild& other)
   {
      if (this != &other)
      {
         branch_byte = other.branch_byte;
         node        = other.node ? std::make_unique<RangeProofNode>(*other.node) : nullptr;
      }
      return *this;
   }

   DiffProofChild::DiffProofChild(std::uint8_t b, DiffProofNode n)
       : branch_byte(b), node(std::make_unique<DiffProofNode>(std::move(n)))
   {
   }

   DiffProofChild::~DiffProofChild() = default;

   DiffProofChild::DiffProofChild(const DiffProofChild& other)
       : branch_byte(other.branch_byte),
         node(other.node ? std::make_unique<DiffProofNode>(*other.node) : nullptr)
   {
   }

   DiffProofChild& DiffProofChild::operator=(const DiffProofChild& other)
   {
      if (this != &other)
      {
         branch_byte = other.branch_byte;
         node        = other.node ? std::make_unique<DiffProofNode>(*other.node) : nullptr;
      }
      return *this;
   }

   namespace
   {
      using detail::CanonicalDigestEntry;
      using detail::CanonicalDigestSummary;
      using detail::fold_proof_to_root;
      using detail::hash_root_envelope;
      using detail::hash_split_core;
      using detail::insert_sibling_sorted;
      using detail::key_successor;
      using detail::leaf_outside_range;
      using detail::lex_compare;
      using detail::starts_with;
      using detail::strictly_sorted_siblings;
      using detail::subtree_outside_range;
      using detail::summarize_canonical_digests;

      struct VerifiedRangeNode
      {
         std::size_t            branch_cardinality = 0;
         std::vector<std::byte> edge_prefix;
         Checksum256            core_hash{};
      };

      std::optional<VerifiedRangeNode> verify_range_node(
          const RangeProofNode&                 node,
          std::size_t                           depth,
          std::vector<std::byte>&               prefix_buf,
          std::span<const CanonicalDigestEntry> slice,
          std::span<const std::byte>            lower,
          std::span<const std::byte>            upper_eff)
      {
         if (!strictly_sorted_siblings(node.pruned_siblings))
            return std::nullopt;
         for (std::size_t i = 0; i < node.expanded_children.size(); ++i)
         {
            if (!node.expanded_children[i].node)
               return std::nullopt;
            if (i > 0 &&
                node.expanded_children[i - 1].branch_byte >= node.expanded_children[i].branch_byte)
            {
               return std::nullopt;
            }
         }

         const std::size_t saved_sz = prefix_buf.size();
         prefix_buf.insert(prefix_buf.end(), node.edge_prefix.begin(), node.edge_prefix.end());
         const std::size_t split_pos = prefix_buf.size();

         auto restore = [&]() { prefix_buf.resize(saved_sz); };

         for (const auto& e : slice)
         {
            if (e.key.size() < split_pos || !starts_with(e.key.subspan(depth), node.edge_prefix))
            {
               restore();
               return std::nullopt;
            }
         }

         bool        has_terminal = false;
         Checksum256 term_hash{};
         std::size_t s_idx = 0;

         if (!slice.empty() && slice[0].key.size() == split_pos)
         {
            if (node.has_pruned_terminal)
            {
               restore();
               return std::nullopt;
            }
            has_terminal = true;
            term_hash    = slice[0].entry_hash;
            s_idx        = 1;
         }
         else if (node.has_pruned_terminal)
         {
            if (!leaf_outside_range(prefix_buf, lower, upper_eff))
            {
               restore();
               return std::nullopt;
            }
            has_terminal = true;
            term_hash    = node.pruned_terminal_hash;
         }

         std::vector<MerkleSibling> all_children;
         std::size_t                p_idx = 0;
         std::size_t                e_idx = 0;

         while (p_idx < node.pruned_siblings.size() || e_idx < node.expanded_children.size() ||
                s_idx < slice.size())
         {
            std::uint16_t min_b = 256;
            if (p_idx < node.pruned_siblings.size())
               min_b = std::min<std::uint16_t>(min_b, node.pruned_siblings[p_idx].branch_byte);
            if (e_idx < node.expanded_children.size())
               min_b = std::min<std::uint16_t>(min_b, node.expanded_children[e_idx].branch_byte);
            if (s_idx < slice.size())
            {
               min_b = std::min<std::uint16_t>(
                   min_b, std::to_integer<std::uint8_t>(slice[s_idx].key[split_pos]));
            }

            const auto b     = static_cast<std::uint8_t>(min_b);
            const bool has_p = (p_idx < node.pruned_siblings.size() &&
                                node.pruned_siblings[p_idx].branch_byte == b);
            const bool has_e = (e_idx < node.expanded_children.size() &&
                                node.expanded_children[e_idx].branch_byte == b);
            const bool has_s =
                (s_idx < slice.size() &&
                 std::to_integer<std::uint8_t>(slice[s_idx].key[split_pos]) == b);

            if (has_p)
            {
               if (has_e || has_s)
               {
                  restore();
                  return std::nullopt;
               }
               const auto&            sib     = node.pruned_siblings[p_idx++];
               std::vector<std::byte> k_child = prefix_buf;
               k_child.push_back(static_cast<std::byte>(b));
               k_child.insert(k_child.end(), sib.edge_prefix.begin(), sib.edge_prefix.end());
               const bool outside = sib.is_leaf ? leaf_outside_range(k_child, lower, upper_eff)
                                                : subtree_outside_range(k_child, lower, upper_eff);
               if (!outside)
               {
                  restore();
                  return std::nullopt;
               }
               all_children.push_back(sib);
               continue;
            }

            const std::size_t s_start = s_idx;
            while (s_idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[s_idx].key[split_pos]) == b)
            {
               ++s_idx;
            }
            const auto child_slice = slice.subspan(s_start, s_idx - s_start);

            if (has_e)
            {
               prefix_buf.push_back(static_cast<std::byte>(b));
               auto child_res = verify_range_node(*node.expanded_children[e_idx].node,
                                                  split_pos + 1, prefix_buf, child_slice, lower,
                                                  upper_eff);
               prefix_buf.pop_back();
               if (!child_res || child_res->branch_cardinality < 2)
               {
                  restore();
                  return std::nullopt;
               }
               all_children.push_back(MerkleSibling{
                   .branch_byte = b,
                   .is_leaf     = false,
                   .edge_prefix = std::move(child_res->edge_prefix),
                   .core_hash   = child_res->core_hash,
               });
               ++e_idx;
            }
            else
            {
               CanonicalDigestSummary csum =
                   summarize_canonical_digests(child_slice, split_pos + 1);
               all_children.push_back(MerkleSibling{
                   .branch_byte = b,
                   .is_leaf     = (csum.count == 1),
                   .edge_prefix = std::move(csum.edge_prefix),
                   .core_hash   = csum.core_hash,
               });
            }
         }

         const std::size_t deg = (has_terminal ? 1 : 0) + all_children.size();
         if (deg < 2 || !strictly_sorted_siblings(all_children))
         {
            restore();
            return std::nullopt;
         }

         Checksum256 core = hash_split_core(has_terminal, term_hash, all_children);
         restore();
         return VerifiedRangeNode{
             .branch_cardinality = deg,
             .edge_prefix        = node.edge_prefix,
             .core_hash          = core,
         };
      }

      std::optional<Checksum256> hash_diff_skeleton_node(const DiffProofNode& node, bool is_root)
      {
         switch (node.kind)
         {
            case DiffProofNode::Kind::Empty:
            {
               if (!is_root || !node.edge_prefix.empty() || node.has_terminal ||
                   !node.children.empty())
                  return std::nullopt;
               return Checksum256{};
            }
            case DiffProofNode::Kind::Leaf:
            case DiffProofNode::Kind::Opaque:
            {
               if (node.has_terminal || !node.children.empty())
                  return std::nullopt;
               return is_root ? hash_root_envelope(node.edge_prefix, node.core_hash)
                              : node.core_hash;
            }
            case DiffProofNode::Kind::Split:
            {
               if ((node.has_terminal ? 1 : 0) + node.children.size() < 2)
                  return std::nullopt;
               std::vector<MerkleSibling> sibs;
               sibs.reserve(node.children.size());
               for (std::size_t i = 0; i < node.children.size(); ++i)
               {
                  const auto& ch = node.children[i];
                  if (!ch.node || ch.node->kind == DiffProofNode::Kind::Empty)
                     return std::nullopt;
                  if (i > 0 && node.children[i - 1].branch_byte >= ch.branch_byte)
                     return std::nullopt;
                  auto ch_core = hash_diff_skeleton_node(*ch.node, false);
                  if (!ch_core)
                     return std::nullopt;
                  sibs.push_back(MerkleSibling{
                      .branch_byte = ch.branch_byte,
                      .is_leaf     = (ch.node->kind == DiffProofNode::Kind::Leaf),
                      .edge_prefix = ch.node->edge_prefix,
                      .core_hash   = *ch_core,
                  });
               }
               Checksum256 core = hash_split_core(node.has_terminal, node.terminal_hash, sibs);
               return is_root ? hash_root_envelope(node.edge_prefix, core) : core;
            }
         }
         return std::nullopt;
      }

      void normalize_diff_split(DiffProofNode& node)
      {
         const std::size_t deg = (node.has_terminal ? 1 : 0) + node.children.size();
         if (deg >= 2)
            return;
         if (deg == 0)
         {
            node = DiffProofNode{};
            return;
         }
         if (node.has_terminal)
         {
            DiffProofNode leaf;
            leaf.kind        = DiffProofNode::Kind::Leaf;
            leaf.edge_prefix = std::move(node.edge_prefix);
            leaf.core_hash   = node.terminal_hash;
            node             = std::move(leaf);
            return;
         }
         auto only_b     = node.children[0].branch_byte;
         auto only_child = std::move(*node.children[0].node);
         std::vector<std::byte> merged_edge = std::move(node.edge_prefix);
         merged_edge.push_back(static_cast<std::byte>(only_b));
         merged_edge.insert(merged_edge.end(), only_child.edge_prefix.begin(),
                            only_child.edge_prefix.end());
         only_child.edge_prefix = std::move(merged_edge);
         node                   = std::move(only_child);
      }

      void split_edge_for_upsert(DiffProofNode&             existing,
                                 std::span<const std::byte> rem_key,
                                 const Checksum256&         new_entry_hash)
      {
         const std::size_t max_lcp = std::min(existing.edge_prefix.size(), rem_key.size());
         std::size_t       lcp     = 0;
         while (lcp < max_lcp && existing.edge_prefix[lcp] == rem_key[lcp])
            ++lcp;

         DiffProofNode parent;
         parent.kind = DiffProofNode::Kind::Split;
         parent.edge_prefix.assign(rem_key.begin(),
                                   rem_key.begin() + static_cast<std::ptrdiff_t>(lcp));

         const auto old_b = std::to_integer<std::uint8_t>(existing.edge_prefix[lcp]);
         existing.edge_prefix.erase(existing.edge_prefix.begin(),
                                    existing.edge_prefix.begin() + static_cast<std::ptrdiff_t>(lcp + 1));

         if (lcp == rem_key.size())
         {
            parent.has_terminal  = true;
            parent.terminal_hash = new_entry_hash;
            parent.children.emplace_back(old_b, std::move(existing));
         }
         else
         {
            const auto    new_b = std::to_integer<std::uint8_t>(rem_key[lcp]);
            DiffProofNode nleaf;
            nleaf.kind = DiffProofNode::Kind::Leaf;
            nleaf.edge_prefix.assign(rem_key.begin() + static_cast<std::ptrdiff_t>(lcp + 1),
                                     rem_key.end());
            nleaf.core_hash = new_entry_hash;

            if (new_b < old_b)
            {
               parent.children.emplace_back(new_b, std::move(nleaf));
               parent.children.emplace_back(old_b, std::move(existing));
            }
            else
            {
               parent.children.emplace_back(old_b, std::move(existing));
               parent.children.emplace_back(new_b, std::move(nleaf));
            }
         }
         existing = std::move(parent);
      }

      bool apply_diff_mutation(DiffProofNode&      node,
                               std::size_t         depth,
                               const DiffMutation& m,
                               const Checksum256&  mut_hash)
      {
         const auto k_rem = std::span<const std::byte>(m.key).subspan(depth);
         switch (node.kind)
         {
            case DiffProofNode::Kind::Empty:
            {
               if (m.op == DiffOp::Remove)
                  return true;
               node.kind        = DiffProofNode::Kind::Leaf;
               node.edge_prefix.assign(k_rem.begin(), k_rem.end());
               node.core_hash   = mut_hash;
               return true;
            }
            case DiffProofNode::Kind::Leaf:
            {
               if (lex_compare(k_rem, node.edge_prefix) == 0)
               {
                  if (m.op == DiffOp::Remove)
                     node = DiffProofNode{};
                  else
                     node.core_hash = mut_hash;
                  return true;
               }
               if (m.op == DiffOp::Remove)
                  return true;

               const std::size_t max_lcp = std::min(node.edge_prefix.size(), k_rem.size());
               std::size_t       lcp     = 0;
               while (lcp < max_lcp && node.edge_prefix[lcp] == k_rem[lcp])
                  ++lcp;

               if (lcp == node.edge_prefix.size())
               {
                  const auto    new_b = std::to_integer<std::uint8_t>(k_rem[lcp]);
                  DiffProofNode parent;
                  parent.kind          = DiffProofNode::Kind::Split;
                  parent.edge_prefix   = std::move(node.edge_prefix);
                  parent.has_terminal  = true;
                  parent.terminal_hash = node.core_hash;
                  DiffProofNode nleaf;
                  nleaf.kind = DiffProofNode::Kind::Leaf;
                  nleaf.edge_prefix.assign(k_rem.begin() + static_cast<std::ptrdiff_t>(lcp + 1),
                                           k_rem.end());
                  nleaf.core_hash = mut_hash;
                  parent.children.emplace_back(new_b, std::move(nleaf));
                  node = std::move(parent);
                  return true;
               }
               split_edge_for_upsert(node, k_rem, mut_hash);
               return true;
            }
            case DiffProofNode::Kind::Opaque:
            {
               if (starts_with(k_rem, node.edge_prefix))
                  return false;  // Incomplete proof: mutation entered an unexpanded Opaque subtree
               if (m.op == DiffOp::Remove)
                  return true;
               split_edge_for_upsert(node, k_rem, mut_hash);
               return true;
            }
            case DiffProofNode::Kind::Split:
            {
               if (!starts_with(k_rem, node.edge_prefix))
               {
                  if (m.op == DiffOp::Remove)
                     return true;
                  split_edge_for_upsert(node, k_rem, mut_hash);
                  return true;
               }
               if (k_rem.size() == node.edge_prefix.size())
               {
                  if (m.op == DiffOp::Upsert)
                  {
                     node.has_terminal  = true;
                     node.terminal_hash = mut_hash;
                  }
                  else
                  {
                     node.has_terminal  = false;
                     node.terminal_hash = {};
                     normalize_diff_split(node);
                  }
                  return true;
               }

               const std::size_t plen       = node.edge_prefix.size();
               const auto        b          = std::to_integer<std::uint8_t>(k_rem[plen]);
               const std::size_t child_dep  = depth + plen + 1;

               auto it = std::lower_bound(node.children.begin(), node.children.end(), b,
                                          [](const DiffProofChild& ch, std::uint8_t byte)
                                          { return ch.branch_byte < byte; });
               if (it == node.children.end() || it->branch_byte != b)
               {
                  if (m.op == DiffOp::Remove)
                     return true;
                  DiffProofNode nleaf;
                  nleaf.kind = DiffProofNode::Kind::Leaf;
                  nleaf.edge_prefix.assign(k_rem.begin() + static_cast<std::ptrdiff_t>(plen + 1),
                                           k_rem.end());
                  nleaf.core_hash = mut_hash;
                  node.children.insert(it, DiffProofChild{b, std::move(nleaf)});
                  return true;
               }

               if (!apply_diff_mutation(*it->node, child_dep, m, mut_hash))
                  return false;
               if (it->node->kind == DiffProofNode::Kind::Empty)
               {
                  node.children.erase(it);
                  normalize_diff_split(node);
               }
               return true;
            }
         }
         return false;
      }
   }  // namespace

   bool Merkleizer::verify_inclusion_digest(const Checksum256&         expected_root,
                                            std::span<const std::byte> key,
                                            const Checksum256&         entry_hash,
                                            const MerkleProof&         proof)
   {
      if (!proof.is_inclusion || proof.empty_tree || expected_root == Checksum256{} ||
          lex_compare(proof.target_key, key) != 0)
         return false;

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

   bool Merkleizer::verify_inclusion(const Checksum256&         expected_root,
                                     std::span<const std::byte> key,
                                     std::span<const std::byte> value,
                                     const MerkleProof&         proof,
                                     ValueTag                   tag)
   {
      if (tag != ValueTag::Bytes && tag != ValueTag::Subtree)
         return false;
      return verify_inclusion_digest(expected_root, key, hash_entry(key, tag, value), proof);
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

   bool Merkleizer::verify_range(const Checksum256&      expected_root,
                                 const MerkleRangeProof& proof)
   {
      if (!proof.upper_key.empty() && lex_compare(proof.lower_key, proof.upper_key) >= 0)
         return false;

      const int mode_count = (proof.empty_tree ? 1 : 0) + (proof.single_entry ? 1 : 0) +
                             (proof.pruned_root ? 1 : 0) + (proof.root_node.has_value() ? 1 : 0);
      if (mode_count != 1)
         return false;

      std::vector<CanonicalDigestEntry> verified_digests;
      verified_digests.reserve(proof.entries.size() + (proof.has_more ? 1 : 0));

      for (std::size_t i = 0; i < proof.entries.size(); ++i)
      {
         const auto& e = proof.entries[i];
         if (e.value_tag != ValueTag::Bytes && e.value_tag != ValueTag::Subtree)
            return false;
         if (i > 0 && lex_compare(proof.entries[i - 1].key, e.key) >= 0)
            return false;
         if (leaf_outside_range(e.key, proof.lower_key, proof.upper_key))
            return false;
         if (e.value_redacted)
         {
            if (!e.value.empty() || e.entry_hash == Checksum256{})
               return false;
            verified_digests.push_back(CanonicalDigestEntry{e.key, e.entry_hash});
         }
         else
         {
            verified_digests.push_back(
                CanonicalDigestEntry{e.key, hash_entry(e.key, e.value_tag, e.value)});
         }
      }

      std::vector<std::byte> effective_upper;
      if (!proof.has_more)
      {
         if (proof.limit > 0 && proof.entries.size() > proof.limit)
            return false;
         if (!proof.next_key.empty() || proof.next_entry_hash != Checksum256{})
            return false;
         effective_upper = proof.upper_key;
      }
      else
      {
         if (proof.limit == 0 || proof.entries.size() != proof.limit)
            return false;
         if (proof.next_entry_hash == Checksum256{})
            return false;
         if (lex_compare(proof.entries.back().key, proof.next_key) >= 0)
            return false;
         if (!proof.upper_key.empty() && lex_compare(proof.next_key, proof.upper_key) >= 0)
            return false;
         verified_digests.push_back(CanonicalDigestEntry{proof.next_key, proof.next_entry_hash});
         effective_upper = key_successor(proof.next_key);
      }

      if (proof.empty_tree)
         return verified_digests.empty() && expected_root == Checksum256{};

      if (expected_root == Checksum256{})
         return false;

      if (proof.single_entry)
      {
         if (verified_digests.size() == 1)
         {
            if (!proof.root_prefix.empty() &&
                lex_compare(proof.root_prefix, verified_digests[0].key) != 0)
            {
               return false;
            }
            return hash_root_envelope(verified_digests[0].key, verified_digests[0].entry_hash) ==
                   expected_root;
         }
         if (verified_digests.empty())
         {
            if (!leaf_outside_range(proof.root_prefix, proof.lower_key, effective_upper))
               return false;
            return hash_root_envelope(proof.root_prefix, proof.root_core_hash) == expected_root;
         }
         return false;
      }

      if (proof.pruned_root)
      {
         if (!verified_digests.empty())
            return false;
         if (!subtree_outside_range(proof.root_prefix, proof.lower_key, effective_upper))
            return false;
         return hash_root_envelope(proof.root_prefix, proof.root_core_hash) == expected_root;
      }

      std::vector<std::byte> prefix_buf;
      auto                   top =
          verify_range_node(*proof.root_node, 0, prefix_buf, verified_digests, proof.lower_key,
                            effective_upper);
      if (!top || top->branch_cardinality < 2)
         return false;
      return hash_root_envelope(top->edge_prefix, top->core_hash) == expected_root;
   }

   bool Merkleizer::verify_diff(const Checksum256&     pre_root,
                                const Checksum256&     post_root,
                                const MerkleDiffProof& proof)
   {
      if (proof.pre_state_root != pre_root)
         return false;

      auto computed_pre = hash_diff_skeleton_node(proof.pre_skeleton, /*is_root=*/true);
      if (!computed_pre || *computed_pre != pre_root)
         return false;

      DiffProofNode working = proof.pre_skeleton;
      for (std::size_t i = 0; i < proof.mutations.size(); ++i)
      {
         const auto& m = proof.mutations[i];
         if (i > 0 && lex_compare(proof.mutations[i - 1].key, m.key) >= 0)
            return false;
         if (m.value_tag != ValueTag::Bytes && m.value_tag != ValueTag::Subtree)
            return false;

         Checksum256 mut_hash{};
         if (m.op == DiffOp::Remove)
         {
            if (m.value_redacted || !m.value.empty())
               return false;
         }
         else if (m.op == DiffOp::Upsert)
         {
            if (m.value_redacted)
            {
               if (!m.value.empty() || m.entry_hash == Checksum256{})
                  return false;
               mut_hash = m.entry_hash;
            }
            else
            {
               mut_hash = hash_entry(m.key, m.value_tag, m.value);
            }
         }
         else
         {
            return false;
         }

         if (!apply_diff_mutation(working, 0, m, mut_hash))
            return false;
      }

      auto computed_post = hash_diff_skeleton_node(working, /*is_root=*/true);
      return computed_post.has_value() && *computed_post == post_root;
   }

}  // namespace veritrie
