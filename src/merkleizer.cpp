#include <veritrie/proof.hpp>

#include "detail/art_codec.hpp"
#include "detail/bytes.hpp"
#include "detail/merkle_hash.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace veritrie
{
   namespace
   {
      using detail::CanonicalDigestEntry;
      using detail::DecodedInner;
      using detail::Sha256Hasher;
      using detail::decode_inner;
      using detail::decode_leaf;
      using detail::fnv1a_bytes;
      using detail::hash_root_envelope;
      using detail::hash_split_core;
      using detail::kMerkleLeafDomainTag;
      using detail::key_successor;
      using detail::leaf_outside_range;
      using detail::lex_compare;
      using detail::starts_with;
      using detail::subtree_outside_range;

      // Canonical Patricia node expansion used for generating inclusion & non-inclusion proofs
      struct CanonicalNode
      {
         std::uint64_t              count = 0;
         std::vector<std::byte>     edge_prefix;
         Checksum256                core_hash{};
         // Populated if count == 1:
         std::vector<std::byte>     single_full_key;
         // Populated if count >= 2:
         bool                       has_terminal = false;
         Checksum256                terminal_hash{};
         std::vector<MerkleSibling> children;
      };
   }  // namespace

   // =========================================================================
   // Merkleizer
   // =========================================================================

   Merkleizer::Merkleizer(CowArt& art) : _art(art) {}

   Checksum256 Merkleizer::hash_entry(std::span<const std::byte> key,
                                      ValueTag                   tag,
                                      std::span<const std::byte> value)
   {
      Sha256Hasher h;
      h.update_u8(kMerkleLeafDomainTag);
      h.update_u32(static_cast<std::uint32_t>(key.size()));
      if (!key.empty())
         h.update(key.data(), key.size());
      h.update_u8(static_cast<std::uint8_t>(tag));
      h.update_u32(static_cast<std::uint32_t>(value.size()));
      if (!value.empty())
         h.update(value.data(), value.size());
      return h.finalize();
   }

   void Merkleizer::clear_cache() noexcept
   {
      _memo.clear();
   }

   Checksum256 Merkleizer::hash_logical_entry(std::span<const std::byte> k,
                                              ValueTag                   t,
                                              std::span<const std::byte> v)
   {
      if (t == ValueTag::Subtree && v.size() == sizeof(std::uint32_t))
      {
         std::uint32_t sub_raw = 0;
         std::memcpy(&sub_raw, v.data(), sizeof(sub_raw));
         ArtRoot     sub_root{&_art.allocator(), PtrAddress{sub_raw}, /*adopt_existing_ref=*/false};
         Checksum256 sub_digest = compute_root(sub_root);
         return hash_entry(
             k, ValueTag::Subtree,
             {reinterpret_cast<const std::byte*>(sub_digest.data()), sub_digest.size()});
      }
      return hash_entry(k, t, v);
   }

   Merkleizer::CachedSummary Merkleizer::summarize_node(PtrAddress              addr,
                                                        std::vector<std::byte>& path_buf)
   {
      const MemoKey memo_key{
          .addr      = addr.value,
          .slot_gen  = _art.allocator().slot_generation(addr),
          .path_hash = fnv1a_bytes(path_buf),
          .path_len  = static_cast<std::uint32_t>(path_buf.size()),
      };
      if (auto it = _memo.find(memo_key); it != _memo.end())
      {
         ++_stats.cache_hits;
         return it->second;
      }

      auto logical_entry_hash = [&](std::span<const std::byte> k, ValueTag t,
                                    std::span<const std::byte> v) -> Checksum256
      { return hash_logical_entry(k, t, v); };

      auto summarize_slice = [&](auto&                    self_slice,
                                 std::span<const KvEntry> slice,
                                 std::size_t              depth) -> CachedSummary
      {
         if (slice.size() == 1)
         {
            ++_stats.nodes_hashed;
            const auto& e = slice[0];
            return CachedSummary{
                .count = 1,
                .edge_prefix =
                    {e.key.begin() + static_cast<std::ptrdiff_t>(depth), e.key.end()},
                .core_hash = logical_entry_hash(e.key, e.tag, e.value),
            };
         }

         const auto& first_k = slice.front().key;
         const auto& last_k  = slice.back().key;
         std::size_t max_lcp = std::min(first_k.size(), last_k.size());
         std::size_t lcp     = 0;
         while (depth + lcp < max_lcp && first_k[depth + lcp] == last_k[depth + lcp])
            ++lcp;

         const std::size_t split_pos    = depth + lcp;
         bool              has_terminal = false;
         Checksum256       term_hash{};
         std::size_t       idx = 0;

         if (slice[0].key.size() == split_pos)
         {
            has_terminal = true;
            ++_stats.nodes_hashed;
            term_hash = logical_entry_hash(slice[0].key, slice[0].tag, slice[0].value);
            idx       = 1;
         }

         std::vector<MerkleSibling> children;
         while (idx < slice.size())
         {
            const auto        b     = std::to_integer<std::uint8_t>(slice[idx].key[split_pos]);
            const std::size_t start = idx;
            while (idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[idx].key[split_pos]) == b)
            {
               ++idx;
            }
            CachedSummary csum = self_slice(self_slice, slice.subspan(start, idx - start),
                                            split_pos + 1);
            children.push_back(MerkleSibling{
                .branch_byte = b,
                .is_leaf     = (csum.count == 1),
                .edge_prefix = std::move(csum.edge_prefix),
                .core_hash   = csum.core_hash,
            });
         }

         ++_stats.nodes_hashed;
         return CachedSummary{
             .count = slice.size(),
             .edge_prefix =
                 {first_k.begin() + static_cast<std::ptrdiff_t>(depth),
                  first_k.begin() + static_cast<std::ptrdiff_t>(split_pos)},
             .core_hash = hash_split_core(has_terminal, term_hash, children),
         };
      };

      ObjectKind             kind{};
      std::vector<std::byte> raw;
      _art.allocator().read(addr,
                            [&](ObjectKind k, std::span<const std::byte> p)
                            {
                               kind = k;
                               raw.assign(p.begin(), p.end());
                            });

      CachedSummary result;
      if (kind == ObjectKind::BTreeLeaf)
      {
         auto entries = decode_leaf(raw).entries;
         result       = summarize_slice(summarize_slice, entries, path_buf.size());
      }
      else
      {
         DecodedInner      in         = decode_inner(raw);
         const std::size_t saved_size = path_buf.size();
         path_buf.insert(path_buf.end(), in.prefix.begin(), in.prefix.end());

         if (in.has_terminal && in.children.empty())
         {
            ++_stats.nodes_hashed;
            result = CachedSummary{
                .count       = 1,
                .edge_prefix = std::move(in.prefix),
                .core_hash   = logical_entry_hash(path_buf, in.terminal_tag, in.terminal_val),
            };
         }
         else if (!in.has_terminal && in.children.size() == 1)
         {
            const auto [b, caddr] = in.children[0];
            path_buf.push_back(static_cast<std::byte>(b));
            CachedSummary csum = summarize_node(caddr, path_buf);
            path_buf.pop_back();

            std::vector<std::byte> combined = std::move(in.prefix);
            combined.push_back(static_cast<std::byte>(b));
            combined.insert(combined.end(), csum.edge_prefix.begin(), csum.edge_prefix.end());
            result = CachedSummary{
                .count       = csum.count,
                .edge_prefix = std::move(combined),
                .core_hash   = csum.core_hash,
            };
         }
         else
         {
            Checksum256 term_hash{};
            if (in.has_terminal)
            {
               ++_stats.nodes_hashed;
               term_hash = logical_entry_hash(path_buf, in.terminal_tag, in.terminal_val);
            }

            std::vector<MerkleSibling> sibs;
            sibs.reserve(in.children.size());
            std::uint64_t total_cnt = in.has_terminal ? 1 : 0;

            for (const auto& [b, caddr] : in.children)
            {
               path_buf.push_back(static_cast<std::byte>(b));
               CachedSummary csum = summarize_node(caddr, path_buf);
               path_buf.pop_back();
               total_cnt += csum.count;
               sibs.push_back(MerkleSibling{
                   .branch_byte = b,
                   .is_leaf     = (csum.count == 1),
                   .edge_prefix = std::move(csum.edge_prefix),
                   .core_hash   = csum.core_hash,
               });
            }

            ++_stats.nodes_hashed;
            result = CachedSummary{
                .count       = total_cnt,
                .edge_prefix = std::move(in.prefix),
                .core_hash   = hash_split_core(in.has_terminal, term_hash, sibs),
            };
         }
         path_buf.resize(saved_size);
      }

      if (_memo.size() >= 262144)
         _memo.clear();
      _memo.emplace(memo_key, result);
      return result;
   }

   Checksum256 Merkleizer::compute_root(const ArtRoot& root)
   {
      if (!root)
         return Checksum256{};

      std::vector<std::byte> path_buf;
      CachedSummary          top = summarize_node(root.address(), path_buf);
      return hash_root_envelope(top.edge_prefix, top.core_hash);
   }

   namespace
   {
      using LogicalHashFn = std::function<Checksum256(
          std::span<const std::byte>, ValueTag, std::span<const std::byte>)>;

      // Expand ONLY the single root-to-query canonical path while summarizing off-path siblings
      CanonicalNode expand_canonical_slice(std::span<const KvEntry> slice,
                                           std::size_t              depth,
                                           const LogicalHashFn&     hash_fn)
      {
         CanonicalNode out;
         out.count = slice.size();
         if (slice.size() == 1)
         {
            const auto& e       = slice[0];
            out.edge_prefix     = {e.key.begin() + static_cast<std::ptrdiff_t>(depth), e.key.end()};
            out.core_hash       = hash_fn(e.key, e.tag, e.value);
            out.single_full_key = e.key;
            return out;
         }

         const auto& first_k = slice.front().key;
         const auto& last_k  = slice.back().key;
         std::size_t max_lcp = std::min(first_k.size(), last_k.size());
         std::size_t lcp     = 0;
         while (depth + lcp < max_lcp && first_k[depth + lcp] == last_k[depth + lcp])
            ++lcp;

         const std::size_t split_pos = depth + lcp;
         out.edge_prefix.assign(first_k.begin() + static_cast<std::ptrdiff_t>(depth),
                                first_k.begin() + static_cast<std::ptrdiff_t>(split_pos));

         std::size_t idx = 0;
         if (slice[0].key.size() == split_pos)
         {
            out.has_terminal  = true;
            out.terminal_hash = hash_fn(slice[0].key, slice[0].tag, slice[0].value);
            idx               = 1;
         }

         while (idx < slice.size())
         {
            const auto        b     = std::to_integer<std::uint8_t>(slice[idx].key[split_pos]);
            const std::size_t start = idx;
            while (idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[idx].key[split_pos]) == b)
            {
               ++idx;
            }
            CanonicalNode cnode = expand_canonical_slice(slice.subspan(start, idx - start),
                                                         split_pos + 1, hash_fn);
            out.children.push_back(MerkleSibling{
                .branch_byte = b,
                .is_leaf     = (cnode.count == 1),
                .edge_prefix = std::move(cnode.edge_prefix),
                .core_hash   = cnode.core_hash,
            });
         }
         out.core_hash = hash_split_core(out.has_terminal, out.terminal_hash, out.children);
         return out;
      }

      struct NodeSummary
      {
         std::uint64_t          count = 0;
         std::vector<std::byte> edge_prefix;
         Checksum256            core_hash{};
      };

      using NodeSummaryFn = std::function<NodeSummary(PtrAddress, std::vector<std::byte>&)>;

      std::vector<std::byte> full_key_from_summary(const std::vector<std::byte>& path_buf,
                                                   const NodeSummary&            ns)
      {
         std::vector<std::byte> out;
         out.reserve(path_buf.size() + ns.edge_prefix.size());
         out.insert(out.end(), path_buf.begin(), path_buf.end());
         out.insert(out.end(), ns.edge_prefix.begin(), ns.edge_prefix.end());
         return out;
      }

      // Build proof steps along a slice of BTreeLeaf entries for `key`
      bool build_proof_in_slice(std::span<const KvEntry>      slice,
                                std::size_t                   depth,
                                std::span<const std::byte>    key,
                                bool                          want_inclusion,
                                std::vector<MerkleProofStep>& steps,
                                const LogicalHashFn&          hash_fn)
      {
         CanonicalNode node      = expand_canonical_slice(slice, depth, hash_fn);
         const auto    split_pos = depth + node.edge_prefix.size();

         const bool pfx_matches =
             key.size() >= split_pos &&
             starts_with(key.subspan(depth), node.edge_prefix);

         if (want_inclusion)
         {
            if (node.count == 1 || !pfx_matches)
               return false;

            if (key.size() == split_pos)
            {
               if (!node.has_terminal)
                  return false;
               steps.push_back(MerkleProofStep{
                   .edge_prefix   = std::move(node.edge_prefix),
                   .has_terminal  = true,
                   .terminal_hash = {},
                   .siblings      = std::move(node.children),
               });
               return true;
            }

            const auto b = std::to_integer<std::uint8_t>(key[split_pos]);
            std::vector<MerkleSibling> sibs_without_b;
            bool                       found_b   = false;
            bool                       b_is_leaf = false;
            for (const auto& c : node.children)
            {
               if (c.branch_byte == b)
               {
                  found_b   = true;
                  b_is_leaf = c.is_leaf;
               }
               else
               {
                  sibs_without_b.push_back(c);
               }
            }
            if (!found_b)
               return false;

            steps.push_back(MerkleProofStep{
                .edge_prefix   = std::move(node.edge_prefix),
                .has_terminal  = node.has_terminal,
                .terminal_hash = node.terminal_hash,
                .siblings      = std::move(sibs_without_b),
            });

            if (b_is_leaf)
            {
               // Verify exact key exists in slice
               auto it = std::lower_bound(slice.begin(), slice.end(), key,
                                          [](const KvEntry& e, std::span<const std::byte> k)
                                          { return lex_compare(e.key, k) < 0; });
               return it != slice.end() && lex_compare(it->key, key) == 0;
            }

            // Recurse into matching bucket
            std::size_t idx = (slice[0].key.size() == split_pos) ? 1 : 0;
            while (idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[idx].key[split_pos]) != b)
            {
               ++idx;
            }
            const std::size_t start = idx;
            while (idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[idx].key[split_pos]) == b)
            {
               ++idx;
            }
            return build_proof_in_slice(slice.subspan(start, idx - start), split_pos + 1, key,
                                        true, steps, hash_fn);
         }

         // Non-inclusion in slice (node.count >= 2)
         if (!pfx_matches || key.size() == split_pos)
         {
            if (pfx_matches && key.size() == split_pos && node.has_terminal)
               return false;  // Key actually exists!
            steps.push_back(MerkleProofStep{
                .edge_prefix   = std::move(node.edge_prefix),
                .has_terminal  = node.has_terminal,
                .terminal_hash = node.terminal_hash,
                .siblings      = std::move(node.children),
            });
            return true;
         }

         const auto b   = std::to_integer<std::uint8_t>(key[split_pos]);
         auto       cit = std::find_if(node.children.begin(), node.children.end(),
                                       [b](const MerkleSibling& s) { return s.branch_byte == b; });
         if (cit == node.children.end())
         {
            steps.push_back(MerkleProofStep{
                .edge_prefix   = std::move(node.edge_prefix),
                .has_terminal  = node.has_terminal,
                .terminal_hash = node.terminal_hash,
                .siblings      = std::move(node.children),
            });
            return true;
         }

         const auto rem = key.subspan(split_pos + 1);
         if (cit->is_leaf)
         {
            if (lex_compare(rem, cit->edge_prefix) == 0)
               return false;  // Key actually exists!
            steps.push_back(MerkleProofStep{
                .edge_prefix   = std::move(node.edge_prefix),
                .has_terminal  = node.has_terminal,
                .terminal_hash = node.terminal_hash,
                .siblings      = std::move(node.children),
            });
            return true;
         }

         // Child is a split node: if `rem` doesn't even start with `cit->edge_prefix`, descend
         // one more step so Stop A triggers cleanly on that split node.
         std::vector<MerkleSibling> sibs_without_b;
         for (const auto& c : node.children)
         {
            if (c.branch_byte != b)
               sibs_without_b.push_back(c);
         }
         steps.push_back(MerkleProofStep{
             .edge_prefix   = std::move(node.edge_prefix),
             .has_terminal  = node.has_terminal,
             .terminal_hash = node.terminal_hash,
             .siblings      = std::move(sibs_without_b),
         });

         std::size_t idx = (slice[0].key.size() == split_pos) ? 1 : 0;
         while (idx < slice.size() &&
                std::to_integer<std::uint8_t>(slice[idx].key[split_pos]) != b)
         {
            ++idx;
         }
         const std::size_t start = idx;
         while (idx < slice.size() &&
                std::to_integer<std::uint8_t>(slice[idx].key[split_pos]) == b)
         {
            ++idx;
         }
         return build_proof_in_slice(slice.subspan(start, idx - start), split_pos + 1, key, false,
                                     steps, hash_fn);
      }

      bool build_proof_in_node(SegmentAllocator&             sal,
                               PtrAddress                    addr,
                               std::vector<std::byte>&       path_buf,
                               std::vector<std::byte>&       carried_prefix,
                               std::span<const std::byte>    key,
                               bool                          want_inclusion,
                               std::vector<MerkleProofStep>& steps,
                               const LogicalHashFn&          hash_fn,
                               const NodeSummaryFn&          summarize_fn)
      {
         ObjectKind             kind{};
         std::vector<std::byte> raw;
         sal.read(addr,
                  [&](ObjectKind k, std::span<const std::byte> p)
                  {
                     kind = k;
                     raw.assign(p.begin(), p.end());
                  });

         if (kind == ObjectKind::BTreeLeaf)
         {
            auto              entries = decode_leaf(raw).entries;
            const std::size_t start_d = path_buf.size() - carried_prefix.size();
            return build_proof_in_slice(entries, start_d, key, want_inclusion, steps, hash_fn);
         }

         DecodedInner      in         = decode_inner(raw);
         const std::size_t saved_path = path_buf.size();
         const std::size_t saved_car  = carried_prefix.size();
         path_buf.insert(path_buf.end(), in.prefix.begin(), in.prefix.end());
         carried_prefix.insert(carried_prefix.end(), in.prefix.begin(), in.prefix.end());

         auto restore = [&](bool ok)
         {
            path_buf.resize(saved_path);
            carried_prefix.resize(saved_car);
            return ok;
         };

         if (!in.has_terminal && in.children.size() == 1)
         {
            const auto [b, caddr] = in.children[0];
            path_buf.push_back(static_cast<std::byte>(b));
            carried_prefix.push_back(static_cast<std::byte>(b));
            bool ok = build_proof_in_node(sal, caddr, path_buf, carried_prefix, key, want_inclusion,
                                          steps, hash_fn, summarize_fn);
            return restore(ok);
         }

         // Canonical split node! `effective_prefix` since parent split is `carried_prefix`.
         const std::size_t start_d   = path_buf.size() - carried_prefix.size();
         const std::size_t split_pos = path_buf.size();
         const bool        pfx_matches =
             key.size() >= split_pos &&
             starts_with(key.subspan(start_d), carried_prefix);

         Checksum256 term_hash{};
         if (in.has_terminal)
            term_hash = hash_fn(path_buf, in.terminal_tag, in.terminal_val);

         if (want_inclusion)
         {
            if (!pfx_matches)
               return restore(false);

            if (key.size() == split_pos)
            {
               if (!in.has_terminal)
                  return restore(false);
               std::vector<MerkleSibling> all_sibs;
               all_sibs.reserve(in.children.size());
               for (const auto& [b, caddr] : in.children)
               {
                  path_buf.push_back(static_cast<std::byte>(b));
                  NodeSummary cn = summarize_fn(caddr, path_buf);
                  path_buf.pop_back();
                  all_sibs.push_back(MerkleSibling{
                      .branch_byte = b,
                      .is_leaf     = (cn.count == 1),
                      .edge_prefix = std::move(cn.edge_prefix),
                      .core_hash   = cn.core_hash,
                  });
               }
               steps.push_back(MerkleProofStep{
                   .edge_prefix   = carried_prefix,
                   .has_terminal  = true,
                   .terminal_hash = {},
                   .siblings      = std::move(all_sibs),
               });
               return restore(true);
            }

            const auto target_b = std::to_integer<std::uint8_t>(key[split_pos]);
            PtrAddress target_addr{};
            std::vector<MerkleSibling> sibs_without_b;
            for (const auto& [b, caddr] : in.children)
            {
               if (b == target_b)
               {
                  target_addr = caddr;
               }
               else
               {
                  path_buf.push_back(static_cast<std::byte>(b));
                  NodeSummary cn = summarize_fn(caddr, path_buf);
                  path_buf.pop_back();
                  sibs_without_b.push_back(MerkleSibling{
                      .branch_byte = b,
                      .is_leaf     = (cn.count == 1),
                      .edge_prefix = std::move(cn.edge_prefix),
                      .core_hash   = cn.core_hash,
                  });
               }
            }
            if (!target_addr)
               return restore(false);

            steps.push_back(MerkleProofStep{
                .edge_prefix   = carried_prefix,
                .has_terminal  = in.has_terminal,
                .terminal_hash = term_hash,
                .siblings      = std::move(sibs_without_b),
            });

            path_buf.push_back(static_cast<std::byte>(target_b));
            NodeSummary target_cn = summarize_fn(target_addr, path_buf);
            if (target_cn.count == 1)
            {
               auto full_k = full_key_from_summary(path_buf, target_cn);
               path_buf.pop_back();
               return restore(lex_compare(full_k, key) == 0);
            }
            std::vector<std::byte> fresh_carry;
            bool ok = build_proof_in_node(sal, target_addr, path_buf, fresh_carry, key, true,
                                          steps, hash_fn, summarize_fn);
            path_buf.pop_back();
            return restore(ok);
         }

         // Non-inclusion at canonical split `in`
         auto summarize_all_children = [&]()
         {
            std::vector<MerkleSibling> all_sibs;
            all_sibs.reserve(in.children.size());
            for (const auto& [b, caddr] : in.children)
            {
               path_buf.push_back(static_cast<std::byte>(b));
               NodeSummary cn = summarize_fn(caddr, path_buf);
               path_buf.pop_back();
               all_sibs.push_back(MerkleSibling{
                   .branch_byte = b,
                   .is_leaf     = (cn.count == 1),
                   .edge_prefix = std::move(cn.edge_prefix),
                   .core_hash   = cn.core_hash,
               });
            }
            return all_sibs;
         };

         if (!pfx_matches || key.size() == split_pos)
         {
            if (pfx_matches && key.size() == split_pos && in.has_terminal)
               return restore(false);
            steps.push_back(MerkleProofStep{
                .edge_prefix   = carried_prefix,
                .has_terminal  = in.has_terminal,
                .terminal_hash = term_hash,
                .siblings      = summarize_all_children(),
            });
            return restore(true);
         }

         const auto target_b = std::to_integer<std::uint8_t>(key[split_pos]);
         auto       cit      = std::lower_bound(in.children.begin(), in.children.end(), target_b,
                                                [](const auto& p, std::uint8_t b) { return p.first < b; });
         if (cit == in.children.end() || cit->first != target_b)
         {
            steps.push_back(MerkleProofStep{
                .edge_prefix   = carried_prefix,
                .has_terminal  = in.has_terminal,
                .terminal_hash = term_hash,
                .siblings      = summarize_all_children(),
            });
            return restore(true);
         }

         path_buf.push_back(static_cast<std::byte>(target_b));
         NodeSummary target_cn = summarize_fn(cit->second, path_buf);
         if (target_cn.count == 1)
         {
            auto full_k = full_key_from_summary(path_buf, target_cn);
            path_buf.pop_back();
            if (lex_compare(full_k, key) == 0)
               return restore(false);
            steps.push_back(MerkleProofStep{
                .edge_prefix   = carried_prefix,
                .has_terminal  = in.has_terminal,
                .terminal_hash = term_hash,
                .siblings      = summarize_all_children(),
            });
            return restore(true);
         }
         path_buf.pop_back();

         // Target child is itself a split node: emit siblings excluding target_b and recurse
         std::vector<MerkleSibling> sibs_without_b;
         for (const auto& [b, caddr] : in.children)
         {
            if (b == target_b)
               continue;
            path_buf.push_back(static_cast<std::byte>(b));
            NodeSummary cn = summarize_fn(caddr, path_buf);
            path_buf.pop_back();
            sibs_without_b.push_back(MerkleSibling{
                .branch_byte = b,
                .is_leaf     = (cn.count == 1),
                .edge_prefix = std::move(cn.edge_prefix),
                .core_hash   = cn.core_hash,
            });
         }
         steps.push_back(MerkleProofStep{
             .edge_prefix   = carried_prefix,
             .has_terminal  = in.has_terminal,
             .terminal_hash = term_hash,
             .siblings      = std::move(sibs_without_b),
         });

         path_buf.push_back(static_cast<std::byte>(target_b));
         std::vector<std::byte> fresh_carry;
         bool ok = build_proof_in_node(sal, cit->second, path_buf, fresh_carry, key, false, steps,
                                       hash_fn, summarize_fn);
         path_buf.pop_back();
         return restore(ok);
      }

   }  // namespace

   MerkleProof Merkleizer::prove_inclusion(const ArtRoot& root, std::span<const std::byte> key)
   {
      MerkleProof proof;
      proof.target_key.assign(key.begin(), key.end());
      if (!root)
         return proof;

      LogicalHashFn hash_fn = [this](std::span<const std::byte> k, ValueTag t,
                                     std::span<const std::byte> v)
      { return hash_logical_entry(k, t, v); };

      NodeSummaryFn summarize_fn = [this](PtrAddress a, std::vector<std::byte>& pb) -> NodeSummary
      {
         CachedSummary cs = summarize_node(a, pb);
         return NodeSummary{
             .count       = cs.count,
             .edge_prefix = std::move(cs.edge_prefix),
             .core_hash   = cs.core_hash,
         };
      };

      if (_art.count(root) == 1)
      {
         std::vector<std::byte> path_buf;
         NodeSummary            cn     = summarize_fn(root.address(), path_buf);
         auto                   full_k = full_key_from_summary(path_buf, cn);
         if (lex_compare(full_k, key) != 0)
            return proof;
         proof.is_inclusion = true;
         proof.single_entry = true;
         proof.root_prefix.assign(key.begin(), key.end());
         return proof;
      }

      std::vector<std::byte> path_buf;
      std::vector<std::byte> carried_prefix;
      if (!build_proof_in_node(_art.allocator(), root.address(), path_buf, carried_prefix, key,
                               true, proof.steps, hash_fn, summarize_fn))
      {
         proof.steps.clear();
         return proof;
      }
      proof.is_inclusion = true;
      return proof;
   }

   MerkleProof Merkleizer::prove_non_inclusion(const ArtRoot& root, std::span<const std::byte> key)
   {
      MerkleProof proof;
      proof.is_inclusion = false;
      proof.target_key.assign(key.begin(), key.end());
      if (!root)
      {
         proof.empty_tree = true;
         return proof;
      }

      LogicalHashFn hash_fn = [this](std::span<const std::byte> k, ValueTag t,
                                     std::span<const std::byte> v)
      { return hash_logical_entry(k, t, v); };

      NodeSummaryFn summarize_fn = [this](PtrAddress a, std::vector<std::byte>& pb) -> NodeSummary
      {
         CachedSummary cs = summarize_node(a, pb);
         return NodeSummary{
             .count       = cs.count,
             .edge_prefix = std::move(cs.edge_prefix),
             .core_hash   = cs.core_hash,
         };
      };

      if (_art.count(root) == 1)
      {
         std::vector<std::byte> path_buf;
         NodeSummary            cn     = summarize_fn(root.address(), path_buf);
         auto                   full_k = full_key_from_summary(path_buf, cn);
         if (lex_compare(full_k, key) == 0)
            return MerkleProof{};  // Key exists -> cannot prove non-inclusion
         proof.single_entry      = true;
         proof.witness_key       = std::move(full_k);
         proof.witness_core_hash = cn.core_hash;
         return proof;
      }

      std::vector<std::byte> path_buf;
      std::vector<std::byte> carried_prefix;
      if (!build_proof_in_node(_art.allocator(), root.address(), path_buf, carried_prefix, key,
                               false, proof.steps, hash_fn, summarize_fn))
      {
         proof.steps.clear();
      }
      return proof;
   }

   namespace
   {
      struct ResolvedKv
      {
         std::vector<std::byte> key;
         ValueTag               tag = ValueTag::Bytes;
         std::vector<std::byte> value;
         Checksum256            entry_hash{};
      };

      void resolve_logical_entry(Merkleizer&               merkle,
                                 CowArt&                   art,
                                 std::span<const std::byte> key,
                                 ValueTag                  tag,
                                 std::span<const std::byte> raw_val,
                                 ResolvedKv&               out)
      {
         out.key.assign(key.begin(), key.end());
         out.tag = tag;
         if (tag == ValueTag::Subtree && raw_val.size() == sizeof(std::uint32_t))
         {
            std::uint32_t sub_raw = 0;
            std::memcpy(&sub_raw, raw_val.data(), sizeof(sub_raw));
            ArtRoot sub_root{&art.allocator(), PtrAddress{sub_raw}, /*adopt_existing_ref=*/false};
            Checksum256 sub_digest = merkle.compute_root(sub_root);
            out.value.assign(reinterpret_cast<const std::byte*>(sub_digest.data()),
                             reinterpret_cast<const std::byte*>(sub_digest.data()) +
                                 sub_digest.size());
         }
         else
         {
            out.value.assign(raw_val.begin(), raw_val.end());
         }
         out.entry_hash = Merkleizer::hash_entry(out.key, out.tag, out.value);
      }

      void collect_range_kv(Merkleizer&                merkle,
                            CowArt&                    art,
                            PtrAddress                 addr,
                            std::vector<std::byte>&    path_buf,
                            std::span<const std::byte> lower,
                            std::span<const std::byte> upper,
                            std::size_t                max_collect,
                            std::vector<ResolvedKv>&   out)
      {
         if (!addr || out.size() >= max_collect)
            return;

         ObjectKind             kind{};
         std::vector<std::byte> raw;
         art.allocator().read(addr,
                              [&](ObjectKind k, std::span<const std::byte> p)
                              {
                                 kind = k;
                                 raw.assign(p.begin(), p.end());
                              });

         if (kind == ObjectKind::BTreeLeaf)
         {
            auto leaf = decode_leaf(raw);
            auto it   = std::lower_bound(leaf.entries.begin(), leaf.entries.end(), lower,
                                         [](const KvEntry& e, std::span<const std::byte> k)
                                         { return lex_compare(e.key, k) < 0; });
            for (; it != leaf.entries.end() && out.size() < max_collect; ++it)
            {
               if (!upper.empty() && lex_compare(it->key, upper) >= 0)
                  break;
               ResolvedKv r;
               resolve_logical_entry(merkle, art, it->key, it->tag, it->value, r);
               out.push_back(std::move(r));
            }
            return;
         }

         DecodedInner      in         = decode_inner(raw);
         const std::size_t saved_size = path_buf.size();
         path_buf.insert(path_buf.end(), in.prefix.begin(), in.prefix.end());

         auto restore = [&]() { path_buf.resize(saved_size); };

         if (subtree_outside_range(path_buf, lower, upper))
         {
            restore();
            return;
         }

         if (in.has_terminal && !leaf_outside_range(path_buf, lower, upper))
         {
            ResolvedKv r;
            resolve_logical_entry(merkle, art, path_buf, in.terminal_tag, in.terminal_val, r);
            out.push_back(std::move(r));
            if (out.size() >= max_collect)
            {
               restore();
               return;
            }
         }

         for (const auto& [b, caddr] : in.children)
         {
            if (out.size() >= max_collect)
               break;
            path_buf.push_back(static_cast<std::byte>(b));
            const bool skip = subtree_outside_range(path_buf, lower, upper);
            const bool past_upper =
                !upper.empty() && lex_compare(path_buf, upper) >= 0;
            if (!skip)
               collect_range_kv(merkle, art, caddr, path_buf, lower, upper, max_collect, out);
            path_buf.pop_back();
            if (past_upper)
               break;
         }
         restore();
      }

      RangeProofNode build_range_in_slice(
          std::span<const KvEntry>               slice,
          std::size_t                            depth,
          std::vector<std::byte>&                prefix_buf,
          std::span<const CanonicalDigestEntry>  target_slice,
          std::span<const std::byte>             lower,
          std::span<const std::byte>             upper_eff,
          const LogicalHashFn&                   hash_fn)
      {
         CanonicalNode node      = expand_canonical_slice(slice, depth, hash_fn);
         const auto    split_pos = depth + node.edge_prefix.size();
         const auto    saved_sz  = prefix_buf.size();
         prefix_buf.insert(prefix_buf.end(), node.edge_prefix.begin(), node.edge_prefix.end());

         RangeProofNode out;
         out.edge_prefix = std::move(node.edge_prefix);

         std::size_t t_idx = 0;
         if (node.has_terminal)
         {
            if (!target_slice.empty() && target_slice[0].key.size() == split_pos &&
                lex_compare(target_slice[0].key, prefix_buf) == 0)
            {
               out.has_pruned_terminal = false;
               t_idx                   = 1;
            }
            else
            {
               out.has_pruned_terminal  = true;
               out.pruned_terminal_hash = node.terminal_hash;
            }
         }

         std::size_t e_idx = slice[0].key.size() == split_pos ? 1 : 0;
         for (const auto& c : node.children)
         {
            const std::size_t e_start = e_idx;
            while (e_idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[e_idx].key[split_pos]) == c.branch_byte)
            {
               ++e_idx;
            }
            const auto child_slice = slice.subspan(e_start, e_idx - e_start);

            const std::size_t t_start = t_idx;
            while (t_idx < target_slice.size() &&
                   target_slice[t_idx].key.size() > split_pos &&
                   std::to_integer<std::uint8_t>(target_slice[t_idx].key[split_pos]) ==
                       c.branch_byte)
            {
               ++t_idx;
            }
            const auto child_target = target_slice.subspan(t_start, t_idx - t_start);

            if (child_target.size() == child_slice.size())
            {
               // Entire child subtree is inside target_slice; verifier folds it from entries directly.
               continue;
            }

            if (child_target.empty())
            {
               std::vector<std::byte> k_child = prefix_buf;
               k_child.push_back(static_cast<std::byte>(c.branch_byte));
               k_child.insert(k_child.end(), c.edge_prefix.begin(), c.edge_prefix.end());
               const bool outside = c.is_leaf
                                        ? leaf_outside_range(k_child, lower, upper_eff)
                                        : subtree_outside_range(k_child, lower, upper_eff);
               if (outside)
               {
                  out.pruned_siblings.push_back(c);
                  continue;
               }
            }

            prefix_buf.push_back(static_cast<std::byte>(c.branch_byte));
            RangeProofNode cnode = build_range_in_slice(child_slice, split_pos + 1, prefix_buf,
                                                        child_target, lower, upper_eff, hash_fn);
            prefix_buf.pop_back();
            out.expanded_children.emplace_back(c.branch_byte, std::move(cnode));
         }

         prefix_buf.resize(saved_sz);
         return out;
      }

      RangeProofNode build_range_in_node(
          SegmentAllocator&                      sal,
          PtrAddress                             addr,
          std::vector<std::byte>&                path_buf,
          std::vector<std::byte>&                carried_prefix,
          std::span<const CanonicalDigestEntry>  target_slice,
          std::span<const std::byte>             lower,
          std::span<const std::byte>             upper_eff,
          const LogicalHashFn&                   hash_fn,
          const NodeSummaryFn&                   summarize_fn)
      {
         ObjectKind             kind{};
         std::vector<std::byte> raw;
         sal.read(addr,
                  [&](ObjectKind k, std::span<const std::byte> p)
                  {
                     kind = k;
                     raw.assign(p.begin(), p.end());
                  });

         if (kind == ObjectKind::BTreeLeaf)
         {
            auto                   entries = decode_leaf(raw).entries;
            const std::size_t      start_d = path_buf.size() - carried_prefix.size();
            std::vector<std::byte> prefix_buf(path_buf.begin(),
                                              path_buf.begin() + static_cast<std::ptrdiff_t>(start_d));
            return build_range_in_slice(entries, start_d, prefix_buf, target_slice, lower,
                                        upper_eff, hash_fn);
         }

         DecodedInner      in         = decode_inner(raw);
         const std::size_t saved_path = path_buf.size();
         const std::size_t saved_car  = carried_prefix.size();
         path_buf.insert(path_buf.end(), in.prefix.begin(), in.prefix.end());
         carried_prefix.insert(carried_prefix.end(), in.prefix.begin(), in.prefix.end());

         auto restore = [&]()
         {
            path_buf.resize(saved_path);
            carried_prefix.resize(saved_car);
         };

         if (!in.has_terminal && in.children.size() == 1)
         {
            const auto [b, caddr] = in.children[0];
            path_buf.push_back(static_cast<std::byte>(b));
            carried_prefix.push_back(static_cast<std::byte>(b));
            RangeProofNode res = build_range_in_node(sal, caddr, path_buf, carried_prefix,
                                                     target_slice, lower, upper_eff, hash_fn,
                                                     summarize_fn);
            restore();
            return res;
         }

         const std::size_t split_pos = path_buf.size();
         RangeProofNode    out;
         out.edge_prefix = carried_prefix;

         std::size_t t_idx = 0;
         if (in.has_terminal)
         {
            if (!target_slice.empty() && target_slice[0].key.size() == split_pos &&
                lex_compare(target_slice[0].key, path_buf) == 0)
            {
               out.has_pruned_terminal = false;
               t_idx                   = 1;
            }
            else
            {
               out.has_pruned_terminal  = true;
               out.pruned_terminal_hash = hash_fn(path_buf, in.terminal_tag, in.terminal_val);
            }
         }

         for (const auto& [b, caddr] : in.children)
         {
            path_buf.push_back(static_cast<std::byte>(b));
            NodeSummary csum = summarize_fn(caddr, path_buf);

            const std::size_t t_start = t_idx;
            while (t_idx < target_slice.size() &&
                   target_slice[t_idx].key.size() > split_pos &&
                   std::to_integer<std::uint8_t>(target_slice[t_idx].key[split_pos]) == b)
            {
               ++t_idx;
            }
            const auto child_target = target_slice.subspan(t_start, t_idx - t_start);

            if (child_target.size() == csum.count)
            {
               path_buf.pop_back();
               continue;
            }

            if (child_target.empty())
            {
               auto k_child = full_key_from_summary(path_buf, csum);
               const bool outside =
                   (csum.count == 1) ? leaf_outside_range(k_child, lower, upper_eff)
                                     : subtree_outside_range(k_child, lower, upper_eff);
               if (outside)
               {
                  out.pruned_siblings.push_back(MerkleSibling{
                      .branch_byte = b,
                      .is_leaf     = (csum.count == 1),
                      .edge_prefix = std::move(csum.edge_prefix),
                      .core_hash   = csum.core_hash,
                  });
                  path_buf.pop_back();
                  continue;
               }
            }

            std::vector<std::byte> fresh_carry;
            RangeProofNode cnode = build_range_in_node(sal, caddr, path_buf, fresh_carry,
                                                       child_target, lower, upper_eff, hash_fn,
                                                       summarize_fn);
            out.expanded_children.emplace_back(b, std::move(cnode));
            path_buf.pop_back();
         }

         restore();
         return out;
      }

      DiffProofNode build_diff_in_slice(std::span<const KvEntry>      slice,
                                        std::size_t                   depth,
                                        std::vector<std::byte>&       prefix_buf,
                                        std::span<const DiffMutation> muts,
                                        const LogicalHashFn&          hash_fn)
      {
         CanonicalNode     node     = expand_canonical_slice(slice, depth, hash_fn);
         const std::size_t saved_sz = prefix_buf.size();
         prefix_buf.insert(prefix_buf.end(), node.edge_prefix.begin(), node.edge_prefix.end());
         const std::size_t split_pos = prefix_buf.size();

         DiffProofNode out;
         if (node.count == 1)
         {
            out.kind        = DiffProofNode::Kind::Leaf;
            out.edge_prefix = std::move(node.edge_prefix);
            out.core_hash   = node.core_hash;
            prefix_buf.resize(saved_sz);
            return out;
         }

         bool any_enters = false;
         for (const auto& m : muts)
         {
            if (starts_with(m.key, prefix_buf))
            {
               any_enters = true;
               break;
            }
         }
         if (!any_enters)
         {
            out.kind        = DiffProofNode::Kind::Opaque;
            out.edge_prefix = std::move(node.edge_prefix);
            out.core_hash   = node.core_hash;
            prefix_buf.resize(saved_sz);
            return out;
         }

         out.kind          = DiffProofNode::Kind::Split;
         out.edge_prefix   = std::move(node.edge_prefix);
         out.has_terminal  = node.has_terminal;
         out.terminal_hash = node.terminal_hash;

         std::size_t m_idx = 0;
         while (m_idx < muts.size() && lex_compare(muts[m_idx].key, prefix_buf) <= 0)
            ++m_idx;

         std::size_t e_idx = slice[0].key.size() == split_pos ? 1 : 0;
         for (const auto& c : node.children)
         {
            const std::size_t e_start = e_idx;
            while (e_idx < slice.size() &&
                   std::to_integer<std::uint8_t>(slice[e_idx].key[split_pos]) == c.branch_byte)
            {
               ++e_idx;
            }
            const auto child_slice = slice.subspan(e_start, e_idx - e_start);

            while (m_idx < muts.size() &&
                   (!starts_with(muts[m_idx].key, prefix_buf) ||
                    muts[m_idx].key.size() <= split_pos ||
                    std::to_integer<std::uint8_t>(muts[m_idx].key[split_pos]) < c.branch_byte))
            {
               ++m_idx;
            }
            const std::size_t m_start = m_idx;
            while (m_idx < muts.size() &&
                   starts_with(muts[m_idx].key, prefix_buf) &&
                   muts[m_idx].key.size() > split_pos &&
                   std::to_integer<std::uint8_t>(muts[m_idx].key[split_pos]) == c.branch_byte)
            {
               ++m_idx;
            }
            const auto child_muts = muts.subspan(m_start, m_idx - m_start);

            if (child_muts.empty())
            {
               DiffProofNode sib;
               sib.kind        = c.is_leaf ? DiffProofNode::Kind::Leaf : DiffProofNode::Kind::Opaque;
               sib.edge_prefix = c.edge_prefix;
               sib.core_hash   = c.core_hash;
               out.children.emplace_back(c.branch_byte, std::move(sib));
            }
            else
            {
               prefix_buf.push_back(static_cast<std::byte>(c.branch_byte));
               DiffProofNode cn = build_diff_in_slice(child_slice, split_pos + 1, prefix_buf,
                                                      child_muts, hash_fn);
               prefix_buf.pop_back();
               out.children.emplace_back(c.branch_byte, std::move(cn));
            }
         }

         prefix_buf.resize(saved_sz);
         return out;
      }

      DiffProofNode build_diff_in_node(SegmentAllocator&             sal,
                                       PtrAddress                    addr,
                                       std::vector<std::byte>&       path_buf,
                                       std::vector<std::byte>&       carried_prefix,
                                       std::span<const DiffMutation> muts,
                                       const LogicalHashFn&          hash_fn,
                                       const NodeSummaryFn&          summarize_fn)
      {
         ObjectKind             kind{};
         std::vector<std::byte> raw;
         sal.read(addr,
                  [&](ObjectKind k, std::span<const std::byte> p)
                  {
                     kind = k;
                     raw.assign(p.begin(), p.end());
                  });

         if (kind == ObjectKind::BTreeLeaf)
         {
            auto                   entries = decode_leaf(raw).entries;
            const std::size_t      start_d = path_buf.size() - carried_prefix.size();
            std::vector<std::byte> prefix_buf(path_buf.begin(),
                                              path_buf.begin() + static_cast<std::ptrdiff_t>(start_d));
            return build_diff_in_slice(entries, start_d, prefix_buf, muts, hash_fn);
         }

         DecodedInner      in         = decode_inner(raw);
         const std::size_t saved_path = path_buf.size();
         const std::size_t saved_car  = carried_prefix.size();
         path_buf.insert(path_buf.end(), in.prefix.begin(), in.prefix.end());
         carried_prefix.insert(carried_prefix.end(), in.prefix.begin(), in.prefix.end());

         auto restore = [&]()
         {
            path_buf.resize(saved_path);
            carried_prefix.resize(saved_car);
         };

         if (in.has_terminal && in.children.empty())
         {
            DiffProofNode leaf;
            leaf.kind        = DiffProofNode::Kind::Leaf;
            leaf.edge_prefix = carried_prefix;
            leaf.core_hash   = hash_fn(path_buf, in.terminal_tag, in.terminal_val);
            restore();
            return leaf;
         }

         if (!in.has_terminal && in.children.size() == 1)
         {
            const auto [b, caddr] = in.children[0];
            path_buf.push_back(static_cast<std::byte>(b));
            carried_prefix.push_back(static_cast<std::byte>(b));
            DiffProofNode res = build_diff_in_node(sal, caddr, path_buf, carried_prefix, muts,
                                                   hash_fn, summarize_fn);
            restore();
            return res;
         }

         const std::size_t split_pos = path_buf.size();
         bool              any_enters = false;
         for (const auto& m : muts)
         {
            if (starts_with(m.key, path_buf))
            {
               any_enters = true;
               break;
            }
         }

         if (!any_enters)
         {
            std::vector<std::byte> pb_before(path_buf.begin(),
                                             path_buf.begin() + static_cast<std::ptrdiff_t>(saved_path));
            NodeSummary ns = summarize_fn(addr, pb_before);
            DiffProofNode op;
            op.kind        = (ns.count == 1) ? DiffProofNode::Kind::Leaf : DiffProofNode::Kind::Opaque;
            op.edge_prefix = carried_prefix;
            op.core_hash   = ns.core_hash;
            restore();
            return op;
         }

         DiffProofNode out;
         out.kind          = DiffProofNode::Kind::Split;
         out.edge_prefix   = carried_prefix;
         out.has_terminal  = in.has_terminal;
         if (in.has_terminal)
            out.terminal_hash = hash_fn(path_buf, in.terminal_tag, in.terminal_val);

         std::size_t m_idx = 0;
         while (m_idx < muts.size() && lex_compare(muts[m_idx].key, path_buf) <= 0)
            ++m_idx;

         for (const auto& [b, caddr] : in.children)
         {
            while (m_idx < muts.size() &&
                   (!starts_with(muts[m_idx].key, path_buf) ||
                    muts[m_idx].key.size() <= split_pos ||
                    std::to_integer<std::uint8_t>(muts[m_idx].key[split_pos]) < b))
            {
               ++m_idx;
            }
            const std::size_t m_start = m_idx;
            while (m_idx < muts.size() &&
                   starts_with(muts[m_idx].key, path_buf) &&
                   muts[m_idx].key.size() > split_pos &&
                   std::to_integer<std::uint8_t>(muts[m_idx].key[split_pos]) == b)
            {
               ++m_idx;
            }
            const auto child_muts = muts.subspan(m_start, m_idx - m_start);

            path_buf.push_back(static_cast<std::byte>(b));
            if (child_muts.empty())
            {
               NodeSummary cns = summarize_fn(caddr, path_buf);
               DiffProofNode sib;
               sib.kind = (cns.count == 1) ? DiffProofNode::Kind::Leaf
                                           : DiffProofNode::Kind::Opaque;
               sib.edge_prefix = std::move(cns.edge_prefix);
               sib.core_hash   = cns.core_hash;
               out.children.emplace_back(b, std::move(sib));
            }
            else
            {
               std::vector<std::byte> fresh_carry;
               DiffProofNode cn = build_diff_in_node(sal, caddr, path_buf, fresh_carry, child_muts,
                                                     hash_fn, summarize_fn);
               out.children.emplace_back(b, std::move(cn));
            }
            path_buf.pop_back();
         }

         restore();
         return out;
      }

      // Lazy ordered cursor yielding KvEntry pairs from an ArtRoot while allowing O(1) skips of
      // identical (PtrAddress, prefix) COW subtrees during root-to-root diffing.
      struct TrieCursor
      {
         struct Frame
         {
            bool                   unopened = true;
            PtrAddress             addr{};
            std::vector<std::byte> prefix;
            std::vector<KvEntry>   entries;
            std::size_t            entry_idx = 0;
         };

         CowArt&            art;
         std::vector<Frame> stack;
         bool               has_current = false;
         KvEntry            current{};

         TrieCursor(CowArt& a, const ArtRoot& root) : art(a)
         {
            if (root)
               stack.push_back(Frame{.unopened = true, .addr = root.address()});
         }

         bool exhausted() const noexcept { return !has_current && stack.empty(); }

         bool top_unopened_matches(const TrieCursor& other) const noexcept
         {
            if (has_current || other.has_current || stack.empty() || other.stack.empty())
               return false;
            const auto& a = stack.back();
            const auto& b = other.stack.back();
            return a.unopened && b.unopened && a.addr == b.addr && a.prefix == b.prefix;
         }

         void skip_top_unopened() { stack.pop_back(); }

         bool ensure_ready()
         {
            if (has_current)
               return true;
            while (!stack.empty())
            {
               Frame& top = stack.back();
               if (top.unopened)
               {
                  ObjectKind             kind{};
                  std::vector<std::byte> raw;
                  art.allocator().read(top.addr,
                                       [&](ObjectKind k, std::span<const std::byte> p)
                                       {
                                          kind = k;
                                          raw.assign(p.begin(), p.end());
                                       });
                  if (kind == ObjectKind::BTreeLeaf)
                  {
                     auto leaf     = decode_leaf(raw);
                     top.unopened  = false;
                     top.entries   = std::move(leaf.entries);
                     top.entry_idx = 0;
                     if (top.entries.empty())
                        stack.pop_back();
                     continue;
                  }

                  DecodedInner in   = decode_inner(raw);
                  auto         pref = std::move(top.prefix);
                  pref.insert(pref.end(), in.prefix.begin(), in.prefix.end());
                  stack.pop_back();

                  for (auto it = in.children.rbegin(); it != in.children.rend(); ++it)
                  {
                     Frame cf;
                     cf.unopened = true;
                     cf.addr     = it->second;
                     cf.prefix   = pref;
                     cf.prefix.push_back(static_cast<std::byte>(it->first));
                     stack.push_back(std::move(cf));
                  }
                  if (in.has_terminal)
                  {
                     Frame tf;
                     tf.unopened = false;
                     tf.entries.push_back(KvEntry{
                         .key   = std::move(pref),
                         .value = std::move(in.terminal_val),
                         .tag   = in.terminal_tag,
                     });
                     tf.entry_idx = 0;
                     stack.push_back(std::move(tf));
                  }
                  continue;
               }

               if (top.entry_idx < top.entries.size())
               {
                  current     = std::move(top.entries[top.entry_idx++]);
                  has_current = true;
                  if (top.entry_idx >= top.entries.size())
                     stack.pop_back();
                  return true;
               }
               stack.pop_back();
            }
            return false;
         }

         void consume() noexcept { has_current = false; }
      };
   }  // namespace

   MerkleRangeProof Merkleizer::prove_range(const ArtRoot&             root,
                                            std::span<const std::byte> lower_key,
                                            std::span<const std::byte> upper_key,
                                            std::size_t                limit,
                                            bool                       redact_values)
   {
      if (!upper_key.empty() && lex_compare(lower_key, upper_key) >= 0)
         throw std::invalid_argument("prove_range requires lower_key < upper_key (or empty upper)");

      MerkleRangeProof proof;
      proof.lower_key.assign(lower_key.begin(), lower_key.end());
      proof.upper_key.assign(upper_key.begin(), upper_key.end());
      proof.limit = limit;

      if (!root)
      {
         proof.empty_tree = true;
         return proof;
      }

      LogicalHashFn hash_fn = [this](std::span<const std::byte> k, ValueTag t,
                                     std::span<const std::byte> v)
      { return hash_logical_entry(k, t, v); };

      NodeSummaryFn summarize_fn = [this](PtrAddress a, std::vector<std::byte>& pb) -> NodeSummary
      {
         CachedSummary cs = summarize_node(a, pb);
         return NodeSummary{
             .count       = cs.count,
             .edge_prefix = std::move(cs.edge_prefix),
             .core_hash   = cs.core_hash,
         };
      };

      const std::size_t max_collect =
          limit > 0 ? limit + 1 : std::numeric_limits<std::size_t>::max();
      std::vector<ResolvedKv> collected;
      {
         std::vector<std::byte> pb;
         collect_range_kv(*this, _art, root.address(), pb, lower_key, upper_key, max_collect,
                          collected);
      }

      ResolvedKv next_witness;
      if (limit > 0 && collected.size() > limit)
      {
         proof.has_more        = true;
         next_witness          = std::move(collected[limit]);
         proof.next_key        = next_witness.key;
         proof.next_entry_hash = next_witness.entry_hash;
         collected.resize(limit);
      }

      proof.entries.reserve(collected.size());
      std::vector<detail::CanonicalDigestEntry> verified_digests;
      verified_digests.reserve(collected.size() + (proof.has_more ? 1 : 0));

      for (const auto& item : collected)
      {
         RangeProofEntry entry;
         entry.key            = item.key;
         entry.value_tag      = item.tag;
         entry.value_redacted = redact_values;
         if (redact_values)
            entry.entry_hash = item.entry_hash;
         else
            entry.value = item.value;
         proof.entries.push_back(std::move(entry));
      }
      for (const auto& e : proof.entries)
      {
         verified_digests.push_back(detail::CanonicalDigestEntry{
             .key        = e.key,
             .entry_hash = e.value_redacted ? e.entry_hash
                                            : hash_entry(e.key, e.value_tag, e.value),
         });
      }
      if (proof.has_more)
      {
         verified_digests.push_back(detail::CanonicalDigestEntry{
             .key        = proof.next_key,
             .entry_hash = proof.next_entry_hash,
         });
      }

      const std::vector<std::byte> effective_upper =
          proof.has_more ? key_successor(proof.next_key)
                         : std::vector<std::byte>(upper_key.begin(), upper_key.end());

      std::vector<std::byte> root_pb;
      NodeSummary            top_sum = summarize_fn(root.address(), root_pb);
      if (top_sum.count == 1)
      {
         proof.single_entry = true;
         proof.root_prefix  = std::move(top_sum.edge_prefix);
         if (verified_digests.empty())
            proof.root_core_hash = top_sum.core_hash;
         return proof;
      }

      if (verified_digests.empty() &&
          subtree_outside_range(top_sum.edge_prefix, lower_key, effective_upper))
      {
         proof.pruned_root    = true;
         proof.root_prefix    = std::move(top_sum.edge_prefix);
         proof.root_core_hash = top_sum.core_hash;
         return proof;
      }

      std::vector<std::byte> path_buf;
      std::vector<std::byte> carried_prefix;
      proof.root_node = build_range_in_node(_art.allocator(), root.address(), path_buf,
                                            carried_prefix, verified_digests, lower_key,
                                            effective_upper, hash_fn, summarize_fn);
      return proof;
   }

   MerkleDiffProof Merkleizer::prove_diff(const ArtRoot&                pre_root,
                                          std::span<const DiffMutation> sorted_mutations)
   {
      for (std::size_t i = 0; i < sorted_mutations.size(); ++i)
      {
         const auto& m = sorted_mutations[i];
         if (i > 0 && lex_compare(sorted_mutations[i - 1].key, m.key) >= 0)
            throw std::invalid_argument("prove_diff requires strictly sorted unique mutation keys");
         if (m.op == DiffOp::Remove && !m.value.empty())
            throw std::invalid_argument("prove_diff Remove mutation must have empty value");
         if (m.op == DiffOp::Upsert && m.value_redacted &&
             (!m.value.empty() || m.entry_hash == Checksum256{}))
         {
            throw std::invalid_argument(
                "prove_diff redacted Upsert requires empty value and non-zero entry_hash");
         }
      }

      MerkleDiffProof proof;
      proof.pre_state_root = compute_root(pre_root);
      proof.mutations.assign(sorted_mutations.begin(), sorted_mutations.end());

      if (!pre_root)
      {
         proof.pre_skeleton.kind = DiffProofNode::Kind::Empty;
         return proof;
      }

      LogicalHashFn hash_fn = [this](std::span<const std::byte> k, ValueTag t,
                                     std::span<const std::byte> v)
      { return hash_logical_entry(k, t, v); };

      NodeSummaryFn summarize_fn = [this](PtrAddress a, std::vector<std::byte>& pb) -> NodeSummary
      {
         CachedSummary cs = summarize_node(a, pb);
         return NodeSummary{
             .count       = cs.count,
             .edge_prefix = std::move(cs.edge_prefix),
             .core_hash   = cs.core_hash,
         };
      };

      std::vector<std::byte> path_buf;
      std::vector<std::byte> carried_prefix;
      proof.pre_skeleton = build_diff_in_node(_art.allocator(), pre_root.address(), path_buf,
                                              carried_prefix, sorted_mutations, hash_fn,
                                              summarize_fn);
      return proof;
   }

   AnchoredDiffProof Merkleizer::prove_diff_roots(const ArtRoot&    pre_root,
                                                  const ArtRoot&    post_root,
                                                  BlockHeaderAnchor post_anchor,
                                                  bool              redact_values)
   {
      std::vector<DiffMutation> muts;
      TrieCursor                cur_a(_art, pre_root);
      TrieCursor                cur_b(_art, post_root);

      auto push_upsert = [&](const KvEntry& post_entry)
      {
         ResolvedKv r;
         resolve_logical_entry(*this, _art, post_entry.key, post_entry.tag, post_entry.value, r);
         DiffMutation m;
         m.op             = DiffOp::Upsert;
         m.key            = std::move(r.key);
         m.value_tag      = r.tag;
         m.value_redacted = redact_values;
         if (redact_values)
            m.entry_hash = r.entry_hash;
         else
            m.value = std::move(r.value);
         muts.push_back(std::move(m));
      };

      auto push_remove = [&](const KvEntry& pre_entry)
      {
         DiffMutation m;
         m.op  = DiffOp::Remove;
         m.key = pre_entry.key;
         muts.push_back(std::move(m));
      };

      while (!cur_a.exhausted() || !cur_b.exhausted())
      {
         if (cur_a.top_unopened_matches(cur_b))
         {
            cur_a.skip_top_unopened();
            cur_b.skip_top_unopened();
            continue;
         }

         const bool has_a = cur_a.ensure_ready();
         const bool has_b = cur_b.ensure_ready();
         if (!has_a && !has_b)
            break;

         if (has_a && !has_b)
         {
            push_remove(cur_a.current);
            cur_a.consume();
         }
         else if (!has_a && has_b)
         {
            push_upsert(cur_b.current);
            cur_b.consume();
         }
         else
         {
            const int cmp = lex_compare(cur_a.current.key, cur_b.current.key);
            if (cmp < 0)
            {
               push_remove(cur_a.current);
               cur_a.consume();
            }
            else if (cmp > 0)
            {
               push_upsert(cur_b.current);
               cur_b.consume();
            }
            else
            {
               ResolvedKv ra, rb;
               resolve_logical_entry(*this, _art, cur_a.current.key, cur_a.current.tag,
                                     cur_a.current.value, ra);
               resolve_logical_entry(*this, _art, cur_b.current.key, cur_b.current.tag,
                                     cur_b.current.value, rb);
               if (ra.tag != rb.tag || ra.value != rb.value)
                  push_upsert(cur_b.current);
               cur_a.consume();
               cur_b.consume();
            }
         }
      }

      post_anchor.state_root = compute_root(post_root);
      AnchoredDiffProof bundle;
      bundle.anchor = std::move(post_anchor);
      bundle.proof  = prove_diff(pre_root, muts);
      return bundle;
   }
}  // namespace veritrie
