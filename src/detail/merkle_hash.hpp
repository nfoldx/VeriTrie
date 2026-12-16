#pragma once

#include <veritrie/dwal_merkle.hpp>

#include <openssl/evp.h>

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
}  // namespace veritrie::detail
