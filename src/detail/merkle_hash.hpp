#pragma once

#include <veritrie/proof.hpp>

#include "bytes.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace veritrie::detail
{
   inline constexpr std::uint8_t kMerkleLeafDomainTag  = 0x01u;
   inline constexpr std::uint8_t kMerkleSplitDomainTag = 0x02u;
   inline constexpr std::uint8_t kMerkleRootDomainTag  = 0x03u;

   class Sha256Hasher
   {
     private:
      struct ThreadCtxCache
      {
         EVP_MD_CTX* ctx    = nullptr;
         bool        in_use = false;
         ~ThreadCtxCache()
         {
            if (ctx)
               ::EVP_MD_CTX_free(ctx);
         }
      };

      static ThreadCtxCache& tls_cache() noexcept
      {
         thread_local ThreadCtxCache cache;
         return cache;
      }

      static EVP_MD_CTX* acquire_ctx()
      {
         auto&       cache = tls_cache();
         EVP_MD_CTX* ctx   = nullptr;
         if (!cache.in_use)
         {
            if (!cache.ctx)
               cache.ctx = ::EVP_MD_CTX_new();
            ctx = cache.ctx;
            if (ctx)
               cache.in_use = true;
         }
         else
         {
            ctx = ::EVP_MD_CTX_new();
         }
         if (!ctx || ::EVP_DigestInit_ex(ctx, ::EVP_sha256(), nullptr) != 1)
         {
            release_ctx(ctx);
            throw std::runtime_error("EVP_DigestInit_ex(SHA-256) failed");
         }
         return ctx;
      }

      static void release_ctx(EVP_MD_CTX* ctx) noexcept
      {
         if (!ctx)
            return;
         auto& cache = tls_cache();
         if (ctx == cache.ctx)
            cache.in_use = false;
         else
            ::EVP_MD_CTX_free(ctx);
      }

     public:
      Sha256Hasher() : _ctx(acquire_ctx()) {}
      ~Sha256Hasher() { release_ctx(_ctx); }
      Sha256Hasher(const Sha256Hasher&)            = delete;
      Sha256Hasher& operator=(const Sha256Hasher&) = delete;

      void update(const void* data, std::size_t len)
      {
         if (len > 0 && ::EVP_DigestUpdate(_ctx, data, len) != 1)
            throw std::runtime_error("EVP_DigestUpdate failed");
      }

      void update_u8(std::uint8_t v) { update(&v, 1); }
      void update_u16(std::uint16_t v)
      {
         const std::uint8_t le[2] = {
             static_cast<std::uint8_t>(v & 0xFFu),
             static_cast<std::uint8_t>((v >> 8) & 0xFFu),
         };
         update(le, sizeof(le));
      }
      void update_u32(std::uint32_t v)
      {
         const std::uint8_t le[4] = {
             static_cast<std::uint8_t>(v & 0xFFu),
             static_cast<std::uint8_t>((v >> 8) & 0xFFu),
             static_cast<std::uint8_t>((v >> 16) & 0xFFu),
             static_cast<std::uint8_t>((v >> 24) & 0xFFu),
         };
         update(le, sizeof(le));
      }

      Checksum256 finalize()
      {
         Checksum256  out{};
         unsigned int out_len = 0;
         if (::EVP_DigestFinal_ex(_ctx, out.data(), &out_len) != 1 || out_len != out.size())
            throw std::runtime_error("EVP_DigestFinal_ex failed");
         return out;
      }

     private:
      EVP_MD_CTX* _ctx = nullptr;
   };

   inline Checksum256 hash_split_core(bool                           has_terminal,
                                      const Checksum256&             terminal_hash,
                                      std::span<const MerkleSibling> children)
   {
      Sha256Hasher h;
      h.update_u8(kMerkleSplitDomainTag);
      h.update_u8(has_terminal ? 1u : 0u);
      if (has_terminal)
      {
         h.update(terminal_hash.data(), terminal_hash.size());
      }
      h.update_u16(static_cast<std::uint16_t>(children.size()));
      for (const auto& c : children)
      {
         h.update_u8(c.is_leaf ? 1u : 0u);
         h.update_u8(c.branch_byte);
         h.update_u16(static_cast<std::uint16_t>(c.edge_prefix.size()));
         if (!c.edge_prefix.empty())
            h.update(c.edge_prefix.data(), c.edge_prefix.size());
         h.update(c.core_hash.data(), c.core_hash.size());
      }
      return h.finalize();
   }

   inline Checksum256 hash_root_envelope(std::span<const std::byte> root_prefix,
                                         const Checksum256&         core_hash)
   {
      Sha256Hasher h;
      h.update_u8(kMerkleRootDomainTag);
      h.update_u16(static_cast<std::uint16_t>(root_prefix.size()));
      if (!root_prefix.empty())
         h.update(root_prefix.data(), root_prefix.size());
      h.update(core_hash.data(), core_hash.size());
      return h.finalize();
   }

   inline std::uint64_t fnv1a_bytes(std::span<const std::byte> data) noexcept
   {
      std::uint64_t h = 14695981039346656037ull;
      for (std::byte b : data)
      {
         h ^= std::to_integer<std::uint8_t>(b);
         h *= 1099511628211ull;
      }
      return h;
   }

   inline bool strictly_sorted_siblings(std::span<const MerkleSibling> sibs) noexcept
   {
      for (std::size_t i = 1; i < sibs.size(); ++i)
      {
         if (sibs[i - 1].branch_byte >= sibs[i].branch_byte)
            return false;
      }
      return true;
   }

   inline std::vector<MerkleSibling> insert_sibling_sorted(std::span<const MerkleSibling> sibs,
                                                           MerkleSibling                  extra,
                                                           bool&                          duplicate)
   {
      std::vector<MerkleSibling> out;
      out.reserve(sibs.size() + 1);
      bool inserted = false;
      duplicate     = false;
      for (const auto& s : sibs)
      {
         if (s.branch_byte == extra.branch_byte)
         {
            duplicate = true;
            return {};
         }
         if (!inserted && extra.branch_byte < s.branch_byte)
         {
            out.push_back(std::move(extra));
            inserted = true;
         }
         out.push_back(s);
      }
      if (!inserted)
         out.push_back(std::move(extra));
      return out;
   }

   inline std::optional<Checksum256> fold_proof_to_root(
       const MerkleProof&              proof,
       std::span<const std::byte>      key,
       const std::vector<std::size_t>& split_positions,
       Checksum256                     cur_core)
   {
      for (std::size_t idx = proof.steps.size() - 1; idx > 0; --idx)
      {
         const std::size_t i         = idx - 1;
         const auto&       step      = proof.steps[i];
         const auto        b         = std::to_integer<std::uint8_t>(key[split_positions[i]]);
         bool              dup       = false;
         MerkleSibling     child_sib = {
                 .branch_byte = b,
                 .is_leaf     = false,
                 .edge_prefix = proof.steps[i + 1].edge_prefix,
                 .core_hash   = cur_core,
         };
         auto merged = insert_sibling_sorted(step.siblings, std::move(child_sib), dup);
         if (dup || (!step.has_terminal && merged.size() < 2))
            return std::nullopt;
         cur_core = hash_split_core(step.has_terminal, step.terminal_hash, merged);
      }
      return hash_root_envelope(proof.steps[0].edge_prefix, cur_core);
   }

   // Exact closed-left, open-right boundary predicates on [lower, upper) (empty upper = +inf).
   inline bool leaf_outside_range(std::span<const std::byte> key,
                                  std::span<const std::byte> lower,
                                  std::span<const std::byte> upper) noexcept
   {
      if (lex_compare(key, lower) < 0)
         return true;
      if (!upper.empty() && lex_compare(key, upper) >= 0)
         return true;
      return false;
   }

   // Returns true iff NO byte string starting with `prefix` can ever lie inside [lower, upper).
   inline bool subtree_outside_range(std::span<const std::byte> prefix,
                                     std::span<const std::byte> lower,
                                     std::span<const std::byte> upper) noexcept
   {
      if (lex_compare(prefix, lower) < 0 && !starts_with(lower, prefix))
         return true;
      if (!upper.empty() && lex_compare(prefix, upper) >= 0)
         return true;
      return false;
   }

   struct CanonicalDigestEntry
   {
      std::span<const std::byte> key;
      Checksum256                entry_hash{};
   };

   struct CanonicalDigestSummary
   {
      std::uint64_t          count = 0;
      std::vector<std::byte> edge_prefix;
      Checksum256            core_hash{};
   };

   // Fold a sorted slice of (key, entry_digest) pairs into its unique canonical Patricia node
   // summary starting at `depth`. Shared by prover and offline verifiers so range-proof interior
   // subtrees reconstruct identically with zero extra proof nodes.
   inline CanonicalDigestSummary summarize_canonical_digests(
       std::span<const CanonicalDigestEntry> slice,
       std::size_t                           depth)
   {
      if (slice.size() == 1)
      {
         const auto& e = slice[0];
         return CanonicalDigestSummary{
             .count       = 1,
             .edge_prefix = {e.key.begin() + static_cast<std::ptrdiff_t>(depth), e.key.end()},
             .core_hash   = e.entry_hash,
         };
      }

      const auto& first_k = slice.front().key;
      const auto& last_k  = slice.back().key;
      const auto  max_lcp = std::min(first_k.size(), last_k.size());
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
         term_hash    = slice[0].entry_hash;
         idx          = 1;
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
         CanonicalDigestSummary csum =
             summarize_canonical_digests(slice.subspan(start, idx - start), split_pos + 1);
         children.push_back(MerkleSibling{
             .branch_byte = b,
             .is_leaf     = (csum.count == 1),
             .edge_prefix = std::move(csum.edge_prefix),
             .core_hash   = csum.core_hash,
         });
      }

      return CanonicalDigestSummary{
          .count       = slice.size(),
          .edge_prefix = {first_k.begin() + static_cast<std::ptrdiff_t>(depth),
                          first_k.begin() + static_cast<std::ptrdiff_t>(split_pos)},
          .core_hash   = hash_split_core(has_terminal, term_hash, children),
      };
   }
}  // namespace veritrie::detail
