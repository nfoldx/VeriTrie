#include <veritrie/dwal_merkle.hpp>

#include "detail/art_codec.hpp"
#include "detail/bytes.hpp"
#include "detail/merkle_hash.hpp"

#include <algorithm>
#include <cstring>
#include <functional>
#include <vector>

namespace veritrie
{
   namespace
   {
      using detail::DecodedInner;
      using detail::Sha256Hasher;
      using detail::decode_inner;
      using detail::decode_leaf;
      using detail::fnv1a_bytes;
      using detail::hash_root_envelope;
      using detail::hash_split_core;
      using detail::kMerkleLeafDomainTag;
      using detail::lex_compare;
      using detail::starts_with;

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
      const std::uint64_t memo_key =
          (fnv1a_bytes(path_buf) << 1) ^
          (static_cast<std::uint64_t>(addr.value) * 0x9E3779B97F4A7C15ull);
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
}  // namespace veritrie
