#pragma once

#include <veritrie/cow_art.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace veritrie::detail
{
   inline constexpr std::size_t kLeafHeaderBytes      = 4;
   inline constexpr std::size_t kLeafEntryHeaderBytes = 8;
   inline constexpr std::size_t kInnerHeaderBytes     = 20;

   template <typename Fn>
   inline void for_each_subtree_addr(std::span<const std::byte> val, Fn&& fn)
   {
      if (val.size() % sizeof(std::uint32_t) != 0)
         throw std::runtime_error("Invalid subtree value size");
      for (std::size_t off = 0; off < val.size(); off += sizeof(std::uint32_t))
      {
         std::uint32_t raw = 0;
         std::memcpy(&raw, val.data() + off, sizeof(raw));
         if (raw != 0)
            fn(PtrAddress{raw});
      }
   }

   inline PtrAddress decode_subtree_addr(std::span<const std::byte> val)
   {
      if (val.size() != sizeof(std::uint32_t))
         throw std::runtime_error("Invalid subtree value size");
      std::uint32_t raw = 0;
      std::memcpy(&raw, val.data(), sizeof(raw));
      return PtrAddress{raw};
   }

   struct DecodedLeaf
   {
      std::vector<KvEntry> entries;
   };

   struct DecodedInner
   {
      std::uint64_t                                    subtree_count = 0;
      std::vector<std::byte>                           prefix;
      bool                                             has_terminal = false;
      ValueTag                                         terminal_tag = ValueTag::Bytes;
      std::vector<std::byte>                           terminal_val;
      std::vector<std::pair<std::uint8_t, PtrAddress>> children;  // sorted ascending by byte
   };

   inline DecodedLeaf decode_leaf(std::span<const std::byte> payload)
   {
      if (payload.size() < kLeafHeaderBytes)
         throw std::runtime_error("Corrupt BTreeLeaf header");
      std::uint16_t cnt = 0;
      std::memcpy(&cnt, payload.data(), 2);

      DecodedLeaf out;
      out.entries.reserve(cnt);
      std::size_t off = kLeafHeaderBytes;
      for (std::uint16_t i = 0; i < cnt; ++i)
      {
         if (payload.size() - off < kLeafEntryHeaderBytes)
            throw std::runtime_error("Corrupt BTreeLeaf entry header");
         std::uint16_t klen = 0;
         std::uint32_t vlen = 0;
         std::memcpy(&klen, payload.data() + off, 2);
         auto tag = static_cast<ValueTag>(std::to_integer<std::uint8_t>(payload[off + 2]));
         std::memcpy(&vlen, payload.data() + off + 4, 4);
         off += kLeafEntryHeaderBytes;
         const std::uint64_t need = static_cast<std::uint64_t>(klen) + vlen;
         if (need > payload.size() - off)
            throw std::runtime_error("Corrupt BTreeLeaf entry payload");

         KvEntry e;
         e.tag = tag;
         e.key.assign(payload.begin() + static_cast<std::ptrdiff_t>(off),
                      payload.begin() + static_cast<std::ptrdiff_t>(off + klen));
         off += klen;
         e.value.assign(payload.begin() + static_cast<std::ptrdiff_t>(off),
                        payload.begin() + static_cast<std::ptrdiff_t>(off + vlen));
         off += vlen;
         out.entries.push_back(std::move(e));
      }
      return out;
   }

   // Wire format for ArtInner (fixed 20-byte header):
   //   [0..8)   u64 subtree_count
   //   [8..10)  u16 prefix_len
   //   [10..12) u16 num_children (0..256)
   //   [12]     u8  has_terminal
   //   [13]     u8  terminal_tag
   //   [14..16) u16 reserved
   //   [16..20) u32 terminal_len
   inline DecodedInner decode_inner(std::span<const std::byte> payload)
   {
      if (payload.size() < kInnerHeaderBytes)
         throw std::runtime_error("Corrupt ArtInner header");

      DecodedInner  out;
      std::uint16_t plen = 0;
      std::uint16_t nc   = 0;
      std::uint32_t tlen = 0;
      std::memcpy(&out.subtree_count, payload.data() + 0, 8);
      std::memcpy(&plen, payload.data() + 8, 2);
      std::memcpy(&nc, payload.data() + 10, 2);
      out.has_terminal = std::to_integer<std::uint8_t>(payload[12]) != 0;
      out.terminal_tag = static_cast<ValueTag>(std::to_integer<std::uint8_t>(payload[13]));
      std::memcpy(&tlen, payload.data() + 16, 4);

      const std::uint64_t unaligned =
          static_cast<std::uint64_t>(kInnerHeaderBytes) + plen + tlen + nc;
      const std::uint64_t aligned = (unaligned + 3u) & ~std::uint64_t{3u};
      const std::uint64_t total   = aligned + static_cast<std::uint64_t>(nc) * sizeof(std::uint32_t);
      if (payload.size() < total)
         throw std::runtime_error("Corrupt ArtInner body");

      std::size_t off = kInnerHeaderBytes;
      out.prefix.assign(payload.begin() + static_cast<std::ptrdiff_t>(off),
                        payload.begin() + static_cast<std::ptrdiff_t>(off + plen));
      off += plen;

      if (tlen > 0)
      {
         out.terminal_val.assign(payload.begin() + static_cast<std::ptrdiff_t>(off),
                                 payload.begin() + static_cast<std::ptrdiff_t>(off + tlen));
         off += tlen;
      }

      out.children.reserve(nc);
      for (std::uint16_t i = 0; i < nc; ++i)
      {
         auto          b        = std::to_integer<std::uint8_t>(payload[off + i]);
         std::uint32_t raw_addr = 0;
         std::memcpy(&raw_addr, payload.data() + aligned + i * sizeof(std::uint32_t),
                     sizeof(std::uint32_t));
         out.children.emplace_back(b, PtrAddress{raw_addr});
      }
      return out;
   }

   inline std::size_t estimate_leaf_bytes(const std::vector<KvEntry>& entries) noexcept
   {
      std::size_t total = kLeafHeaderBytes;
      for (const auto& e : entries)
      {
         total += kLeafEntryHeaderBytes + e.key.size() + e.value.size();
      }
      return total;
   }

   inline std::vector<std::byte> encode_leaf(const std::vector<KvEntry>& entries)
   {
      std::vector<std::byte> buf(estimate_leaf_bytes(entries));
      std::byte*             p   = buf.data();
      const auto             cnt = static_cast<std::uint16_t>(entries.size());
      const std::uint16_t    pad = 0;
      std::memcpy(p, &cnt, 2);
      std::memcpy(p + 2, &pad, 2);
      p += 4;

      for (const auto& e : entries)
      {
         const auto         klen = static_cast<std::uint16_t>(e.key.size());
         const auto         tag  = static_cast<std::uint8_t>(e.tag);
         const std::uint8_t zpad = 0;
         const auto         vlen = static_cast<std::uint32_t>(e.value.size());
         std::memcpy(p, &klen, 2);
         p[2] = static_cast<std::byte>(tag);
         p[3] = static_cast<std::byte>(zpad);
         std::memcpy(p + 4, &vlen, 4);
         p += 8;
         if (klen > 0)
         {
            std::memcpy(p, e.key.data(), klen);
            p += klen;
         }
         if (vlen > 0)
         {
            std::memcpy(p, e.value.data(), vlen);
            p += vlen;
         }
      }
      return buf;
   }

   inline std::vector<std::byte> encode_inner(const DecodedInner& in)
   {
      const auto        plen = static_cast<std::uint16_t>(in.prefix.size());
      const auto        nc   = static_cast<std::uint16_t>(in.children.size());
      const auto        tlen = static_cast<std::uint32_t>(in.has_terminal ? in.terminal_val.size() : 0u);
      const std::size_t unaligned = kInnerHeaderBytes + plen + tlen + nc;
      const std::size_t aligned   = (unaligned + 3u) & ~std::size_t{3u};
      const std::size_t total     = aligned + static_cast<std::size_t>(nc) * sizeof(std::uint32_t);

      std::vector<std::byte> buf(total, std::byte{0});
      std::byte*             p   = buf.data();
      const std::uint8_t     ht  = in.has_terminal ? 1u : 0u;
      const auto             tt  = static_cast<std::uint8_t>(in.terminal_tag);
      const std::uint16_t    res = 0;

      std::memcpy(p + 0, &in.subtree_count, 8);
      std::memcpy(p + 8, &plen, 2);
      std::memcpy(p + 10, &nc, 2);
      p[12] = static_cast<std::byte>(ht);
      p[13] = static_cast<std::byte>(tt);
      std::memcpy(p + 14, &res, 2);
      std::memcpy(p + 16, &tlen, 4);

      std::size_t off = kInnerHeaderBytes;
      if (plen > 0)
      {
         std::memcpy(p + off, in.prefix.data(), plen);
         off += plen;
      }
      if (tlen > 0)
      {
         std::memcpy(p + off, in.terminal_val.data(), tlen);
         off += tlen;
      }
      for (std::uint16_t i = 0; i < nc; ++i)
      {
         p[off + i] = static_cast<std::byte>(in.children[i].first);
      }
      std::size_t addr_off = aligned;
      for (std::uint16_t i = 0; i < nc; ++i)
      {
         const std::uint32_t raw_addr = in.children[i].second.value;
         std::memcpy(p + addr_off + i * sizeof(std::uint32_t), &raw_addr, sizeof(std::uint32_t));
      }
      return buf;
   }

   inline void retain_inner_children(SegmentAllocator& sal, const DecodedInner& in)
   {
      for (const auto& [_, caddr] : in.children)
      {
         if (caddr)
            sal.retain(caddr, 1);
      }
   }

   inline PtrAddress alloc_leaf_retaining_subtrees(SegmentAllocator&           sal,
                                                   const std::vector<KvEntry>& entries,
                                                   PtrAddress                  hint = {})
   {
      for (const auto& e : entries)
      {
         if (e.tag == ValueTag::Subtree)
            for_each_subtree_addr(e.value, [&](PtrAddress sub) { sal.retain(sub, 1); });
      }
      auto encoded = encode_leaf(entries);
      return sal.allocate(encoded, ObjectKind::BTreeLeaf, hint);
   }

   // Assumes children in `in.children` ALREADY hold the exact ref owned by this new node,
   // and retains `terminal_val` iff `in.has_terminal && in.terminal_tag == ValueTag::Subtree`
   // when `retain_terminal_subtree` is true.
   inline PtrAddress alloc_inner_node(SegmentAllocator&   sal,
                                      const DecodedInner& in,
                                      bool                retain_terminal_subtree,
                                      PtrAddress          hint = {})
   {
      if (retain_terminal_subtree && in.has_terminal && in.terminal_tag == ValueTag::Subtree)
         for_each_subtree_addr(in.terminal_val, [&](PtrAddress sub) { sal.retain(sub, 1); });
      auto encoded = encode_inner(in);
      return sal.allocate(encoded, ObjectKind::ArtInner, hint);
   }
}  // namespace veritrie::detail
