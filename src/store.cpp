#include <veritrie/store.hpp>

#include "detail/art_codec.hpp"
#include "detail/bytes.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace veritrie
{
   namespace
   {
      using detail::DecodedInner;
      using detail::DecodedLeaf;
      using detail::decode_inner;
      using detail::decode_leaf;
      using detail::encode_inner;
      using detail::encode_leaf;
      using detail::for_each_subtree_addr;
      using detail::key_successor;
      using detail::lex_compare;
      using detail::prefix_successor;
      using detail::starts_with;

      constexpr std::array<std::byte, 8> kLogFileMagic = {
          std::byte{'V'}, std::byte{'T'}, std::byte{'L'}, std::byte{'O'},
          std::byte{'G'}, std::byte{1},   std::byte{0},   std::byte{0},
      };
      constexpr std::uint32_t kCommitFrameMagic = 0x314C5456u;  // "VTL1"
      constexpr std::uint32_t kCkptMagic        = 0x31435456u;  // "VTC1"
      constexpr std::uint32_t kCkptVersion      = 1u;
      constexpr std::size_t   kCkptFileBytes    = 24u;
      constexpr std::uint32_t kMaxFrameBytes    = 512u * 1024u * 1024u;
      constexpr std::uint8_t  kKindLeaf         = 1;
      constexpr std::uint8_t  kKindInner        = 2;

      constexpr std::array<std::uint32_t, 256> make_crc32_table() noexcept
      {
         std::array<std::uint32_t, 256> tbl{};
         for (std::uint32_t i = 0; i < 256; ++i)
         {
            std::uint32_t c = i;
            for (int bit = 0; bit < 8; ++bit)
               c = (c >> 1) ^ (0xEDB88320u & -(c & 1u));
            tbl[i] = c;
         }
         return tbl;
      }

      inline constexpr auto kCrc32Table = make_crc32_table();

      std::uint32_t crc32_ieee(std::span<const std::byte> data) noexcept
      {
         std::uint32_t crc = 0xFFFFFFFFu;
         for (std::byte b : data)
         {
            const auto idx =
                static_cast<std::uint8_t>((crc ^ std::to_integer<std::uint8_t>(b)) & 0xFFu);
            crc = (crc >> 8) ^ kCrc32Table[idx];
         }
         return ~crc;
      }

      std::span<const std::byte> to_bytes(std::span<const char> s) noexcept
      {
         return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
      }

      std::vector<char> to_chars(std::span<const std::byte> s)
      {
         const auto* p = reinterpret_cast<const char*>(s.data());
         return {p, p + s.size()};
      }

      std::string_view prefix_view(std::span<const char> key, std::size_t prefix_len) noexcept
      {
         if (prefix_len == 0)
            return {};
         const std::size_t clamped = std::min(prefix_len, key.size());
         return {key.data(), clamped};
      }

      bool starts_with_chars(std::string_view key, std::string_view prefix) noexcept
      {
         return key.size() >= prefix.size() && key.substr(0, prefix.size()) == prefix;
      }

      bool delta_key_lt(std::span<const std::byte> a, std::span<const std::byte> b) noexcept
      {
         return lex_compare(a, b) < 0;
      }

      std::uint64_t runtime_key(const SegmentAllocator& sal, PtrAddress addr) noexcept
      {
         return (static_cast<std::uint64_t>(sal.slot_generation(addr)) << 32) |
                static_cast<std::uint64_t>(addr.value);
      }

      bool looks_like_triedent_dir(const std::filesystem::path& dir)
      {
         std::error_code ec;
         if (!std::filesystem::exists(dir, ec))
            return false;
         for (const char* marker : {"hot", "warm", "cool", "cold", "data"})
         {
            if (std::filesystem::exists(dir / marker, ec))
               return true;
         }
         return false;
      }

      std::filesystem::path make_temp_work_dir(const std::filesystem::path& base)
      {
         static std::atomic<std::uint64_t> counter{0};
         const std::uint64_t               id = counter.fetch_add(1, std::memory_order_relaxed);
         std::filesystem::path             parent =
             base.empty() ? std::filesystem::temp_directory_path() : base;
         std::filesystem::path out =
             parent / ("veritrie-tmp-" + std::to_string(static_cast<std::uint64_t>(::getpid())) +
                       "-" + std::to_string(id));
         std::filesystem::create_directories(out);
         return out;
      }

      void write_all_fd(int fd, const void* buf, std::size_t len)
      {
         const auto* p   = static_cast<const std::uint8_t*>(buf);
         std::size_t rem = len;
         while (rem > 0)
         {
            const ssize_t w = ::write(fd, p, rem);
            if (w < 0)
            {
               if (errno == EINTR)
                  continue;
               throw std::runtime_error("veritrie.log write failed");
            }
            p += static_cast<std::size_t>(w);
            rem -= static_cast<std::size_t>(w);
         }
      }

      void sync_parent_dir(const std::filesystem::path& file_path)
      {
         const auto parent = file_path.parent_path();
         if (parent.empty())
            return;
         const int dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
         if (dfd >= 0)
         {
            (void)::fsync(dfd);
            ::close(dfd);
         }
      }

      // Per-open-file-description non-blocking advisory lock so accidental concurrent writers
      // (separate processes or duplicate Store opens) fail fast before mutating veritrie.log/sal.
      struct ExclusiveFileLock
      {
         int fd = -1;

         ExclusiveFileLock() noexcept = default;

         explicit ExclusiveFileLock(const std::filesystem::path& lock_path)
         {
            fd = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
            if (fd < 0)
               throw std::runtime_error("Failed to open VeriTrie lock file: " + lock_path.string());
            if (::flock(fd, LOCK_EX | LOCK_NB) != 0)
            {
               const int err = errno;
               ::close(fd);
               fd = -1;
               throw std::runtime_error("VeriTrie store is already locked by another writer (" +
                                        std::string(std::strerror(err)) + "): " +
                                        lock_path.parent_path().string());
            }
         }

         ExclusiveFileLock(const ExclusiveFileLock&)            = delete;
         ExclusiveFileLock& operator=(const ExclusiveFileLock&) = delete;

         ExclusiveFileLock(ExclusiveFileLock&& o) noexcept : fd(o.fd) { o.fd = -1; }

         ExclusiveFileLock& operator=(ExclusiveFileLock&& o) noexcept
         {
            if (this != &o)
            {
               reset();
               fd   = o.fd;
               o.fd = -1;
            }
            return *this;
         }

         ~ExclusiveFileLock() { reset(); }

         void reset() noexcept
         {
            if (fd >= 0)
            {
               (void)::flock(fd, LOCK_UN);
               ::close(fd);
               fd = -1;
            }
         }
      };

      void write_checkpoint_hint(const std::filesystem::path& ckpt_path,
                                 std::uint64_t                checkpoint_offset,
                                 bool                         sync_dir)
      {
         std::array<std::byte, kCkptFileBytes> buf{};
         const std::uint32_t                   reserved = 0;
         std::memcpy(buf.data(), &kCkptMagic, 4);
         std::memcpy(buf.data() + 4, &kCkptVersion, 4);
         std::memcpy(buf.data() + 8, &checkpoint_offset, 8);
         std::memcpy(buf.data() + 16, &reserved, 4);
         const std::uint32_t crc = crc32_ieee({buf.data(), 20});
         std::memcpy(buf.data() + 20, &crc, 4);

         auto      tmp = ckpt_path;
         tmp += ".tmp";
         const int fd  = ::open(tmp.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
         if (fd < 0)
            throw std::runtime_error("Failed to open veritrie.ckpt.tmp");
         try
         {
            write_all_fd(fd, buf.data(), buf.size());
            if (sync_dir)
               (void)::fdatasync(fd);
            ::close(fd);
         }
         catch (...)
         {
            ::close(fd);
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            throw;
         }
         std::filesystem::rename(tmp, ckpt_path);
         if (sync_dir)
            sync_parent_dir(ckpt_path);
      }

      std::optional<std::uint64_t> read_checkpoint_hint(const std::filesystem::path& ckpt_path) noexcept
      {
         const int fd = ::open(ckpt_path.c_str(), O_RDONLY | O_CLOEXEC);
         if (fd < 0)
            return std::nullopt;
         std::array<std::byte, kCkptFileBytes> buf{};
         std::size_t                           got = 0;
         while (got < buf.size())
         {
            const ssize_t n = ::read(fd, buf.data() + got, buf.size() - got);
            if (n < 0)
            {
               if (errno == EINTR)
                  continue;
               ::close(fd);
               return std::nullopt;
            }
            if (n == 0)
               break;
            got += static_cast<std::size_t>(n);
         }
         ::close(fd);
         if (got != buf.size())
            return std::nullopt;

         std::uint32_t magic    = 0;
         std::uint32_t version  = 0;
         std::uint64_t offset   = 0;
         std::uint32_t stored_c = 0;
         std::memcpy(&magic, buf.data(), 4);
         std::memcpy(&version, buf.data() + 4, 4);
         std::memcpy(&offset, buf.data() + 8, 8);
         std::memcpy(&stored_c, buf.data() + 20, 4);
         if (magic != kCkptMagic || version != kCkptVersion)
            return std::nullopt;
         if (crc32_ieee({buf.data(), 20}) != stored_c)
            return std::nullopt;
         return offset;
      }

      struct BinWriter
      {
         std::vector<std::byte>& out;

         void push_u8(std::uint8_t v) { out.push_back(static_cast<std::byte>(v)); }

         template <typename T>
         void push_pod(T v)
         {
            const auto off = out.size();
            out.resize(off + sizeof(T));
            std::memcpy(out.data() + off, &v, sizeof(T));
         }

         void push_bytes(std::span<const std::byte> b)
         {
            out.insert(out.end(), b.begin(), b.end());
         }
      };

      struct BinReader
      {
         std::span<const std::byte> src;
         std::size_t                pos = 0;

         bool can_read(std::size_t n) const noexcept { return pos <= src.size() && n <= src.size() - pos; }

         std::uint8_t read_u8()
         {
            if (!can_read(1))
               throw std::runtime_error("Corrupt node encoding in veritrie.log");
            return std::to_integer<std::uint8_t>(src[pos++]);
         }

         template <typename T>
         T read_pod()
         {
            if (!can_read(sizeof(T)))
               throw std::runtime_error("Corrupt node encoding in veritrie.log");
            T v{};
            std::memcpy(&v, src.data() + pos, sizeof(T));
            pos += sizeof(T);
            return v;
         }

         std::span<const std::byte> read_bytes(std::size_t n)
         {
            if (!can_read(n))
               throw std::runtime_error("Corrupt node encoding in veritrie.log");
            auto s = src.subspan(pos, n);
            pos += n;
            return s;
         }
      };

      struct CatalogNode
      {
         std::vector<std::byte> encoded;
      };

      void retain_inner_children(SegmentAllocator& sal, const DecodedInner& in)
      {
         for (const auto& [_, caddr] : in.children)
         {
            if (caddr)
               sal.retain(caddr, 1);
         }
      }

      PtrAddress alloc_leaf_retaining_subtrees_local(SegmentAllocator&           sal,
                                                     const std::vector<KvEntry>& entries)
      {
         for (const auto& e : entries)
         {
            if (e.tag == ValueTag::Subtree)
               for_each_subtree_addr(e.value, [&](PtrAddress sub) { sal.retain(sub, 1); });
         }
         auto encoded = encode_leaf(entries);
         return sal.allocate(encoded, ObjectKind::BTreeLeaf);
      }

      PtrAddress alloc_inner_local(SegmentAllocator& sal, const DecodedInner& in)
      {
         if (in.has_terminal && in.terminal_tag == ValueTag::Subtree)
            for_each_subtree_addr(in.terminal_val, [&](PtrAddress sub) { sal.retain(sub, 1); });
         retain_inner_children(sal, in);
         auto encoded = encode_inner(in);
         return sal.allocate(encoded, ObjectKind::ArtInner);
      }

      void encode_value_slots_for_persist(BinWriter&                                         w,
                                          ValueTag                                           tag,
                                          std::span<const std::byte>                         val,
                                          const std::function<std::uint64_t(PtrAddress)>&    pid_of)
      {
         w.push_u8(static_cast<std::uint8_t>(tag));
         if (tag == ValueTag::Bytes)
         {
            w.push_pod(static_cast<std::uint32_t>(val.size()));
            w.push_bytes(val);
            return;
         }
         if (val.size() % sizeof(std::uint32_t) != 0)
            throw std::runtime_error("Invalid Subtree value payload");
         const std::uint32_t slots = static_cast<std::uint32_t>(val.size() / sizeof(std::uint32_t));
         w.push_pod(slots);
         for (std::uint32_t i = 0; i < slots; ++i)
         {
            std::uint32_t raw = 0;
            std::memcpy(&raw, val.data() + i * sizeof(std::uint32_t), sizeof(raw));
            const std::uint64_t pid = raw == 0 ? 0ull : pid_of(PtrAddress{raw});
            w.push_pod(pid);
         }
      }

      std::vector<std::byte> decode_value_slots_from_persist(
          BinReader&                                       r,
          ValueTag&                                        tag_out,
          const std::function<PtrAddress(std::uint64_t)>& addr_of)
      {
         tag_out = static_cast<ValueTag>(r.read_u8());
         if (tag_out == ValueTag::Bytes)
         {
            const std::uint32_t len = r.read_pod<std::uint32_t>();
            auto                sp  = r.read_bytes(len);
            return {sp.begin(), sp.end()};
         }
         if (tag_out == ValueTag::Subtree)
         {
            const std::uint32_t    slots = r.read_pod<std::uint32_t>();
            std::vector<std::byte> buf(slots * sizeof(std::uint32_t));
            for (std::uint32_t i = 0; i < slots; ++i)
            {
               const std::uint64_t pid      = r.read_pod<std::uint64_t>();
               const std::uint32_t raw_addr = pid == 0 ? 0u : addr_of(pid).value;
               std::memcpy(buf.data() + i * sizeof(std::uint32_t), &raw_addr, sizeof(raw_addr));
            }
            return buf;
         }
         throw std::runtime_error("Unknown ValueTag in veritrie.log");
      }

      std::vector<std::byte> serialize_node_for_persist(
          ObjectKind                                      kind,
          std::span<const std::byte>                      payload,
          const std::function<std::uint64_t(PtrAddress)>& pid_of)
      {
         std::vector<std::byte> out;
         BinWriter              w{out};
         if (kind == ObjectKind::BTreeLeaf)
         {
            w.push_u8(kKindLeaf);
            DecodedLeaf leaf = decode_leaf(payload);
            w.push_pod(static_cast<std::uint32_t>(leaf.entries.size()));
            for (const auto& e : leaf.entries)
            {
               w.push_pod(static_cast<std::uint32_t>(e.key.size()));
               w.push_bytes(e.key);
               encode_value_slots_for_persist(w, e.tag, e.value, pid_of);
            }
            return out;
         }
         if (kind == ObjectKind::ArtInner)
         {
            w.push_u8(kKindInner);
            DecodedInner in = decode_inner(payload);
            w.push_pod(in.subtree_count);
            w.push_pod(static_cast<std::uint32_t>(in.prefix.size()));
            w.push_bytes(in.prefix);
            w.push_u8(in.has_terminal ? 1 : 0);
            if (in.has_terminal)
               encode_value_slots_for_persist(w, in.terminal_tag, in.terminal_val, pid_of);
            w.push_pod(static_cast<std::uint16_t>(in.children.size()));
            for (const auto& [b, caddr] : in.children)
            {
               w.push_u8(b);
               w.push_pod(caddr ? pid_of(caddr) : 0ull);
            }
            return out;
         }
         throw std::runtime_error("Unexpected SAL ObjectKind in Store persist");
      }

      void collect_serialized_children_ids(std::span<const std::byte> encoded,
                                           std::vector<std::uint64_t>& child_pids)
      {
         BinReader          r{encoded, 0};
         const std::uint8_t kind = r.read_u8();
         auto               skip_val = [&]()
         {
            const auto tag = static_cast<ValueTag>(r.read_u8());
            if (tag == ValueTag::Bytes)
            {
               const auto len = r.read_pod<std::uint32_t>();
               (void)r.read_bytes(len);
            }
            else if (tag == ValueTag::Subtree)
            {
               const auto slots = r.read_pod<std::uint32_t>();
               for (std::uint32_t i = 0; i < slots; ++i)
               {
                  const auto pid = r.read_pod<std::uint64_t>();
                  if (pid != 0)
                     child_pids.push_back(pid);
               }
            }
            else
            {
               throw std::runtime_error("Invalid ValueTag during veritrie.log scan");
            }
         };

         if (kind == kKindLeaf)
         {
            const auto n = r.read_pod<std::uint32_t>();
            for (std::uint32_t i = 0; i < n; ++i)
            {
               const auto klen = r.read_pod<std::uint32_t>();
               (void)r.read_bytes(klen);
               skip_val();
            }
         }
         else if (kind == kKindInner)
         {
            (void)r.read_pod<std::uint64_t>();
            const auto plen = r.read_pod<std::uint32_t>();
            (void)r.read_bytes(plen);
            if (r.read_u8() != 0)
               skip_val();
            const auto nc = r.read_pod<std::uint16_t>();
            for (std::uint16_t i = 0; i < nc; ++i)
            {
               (void)r.read_u8();
               const auto pid = r.read_pod<std::uint64_t>();
               if (pid != 0)
                  child_pids.push_back(pid);
            }
         }
         else
         {
            throw std::runtime_error("Unknown serialized node kind in veritrie.log");
         }
      }
   }  // namespace

   // =========================================================================
   // Delta
   // =========================================================================

   namespace
   {
      bool delta_bytes_lt(std::string_view a, std::string_view b) noexcept
      {
         const std::size_t n = std::min(a.size(), b.size());
         if (n > 0)
         {
            const int c = std::memcmp(a.data(), b.data(), n);
            if (c != 0)
               return c < 0;
         }
         return a.size() < b.size();
      }
   }  // namespace

   void Delta::set_quota_bytes(std::size_t quota_bytes)
   {
      _quota_bytes = quota_bytes;
   }

   std::size_t Delta::lower_bound_index(std::string_view key) const noexcept
   {
      auto it = std::lower_bound(_entries.begin(), _entries.end(), key,
                                 [&](const EntrySlot& slot, std::string_view target)
                                 { return delta_bytes_lt(key_view(slot), target); });
      return static_cast<std::size_t>(it - _entries.begin());
   }

   bool Delta::contains_key(std::string_view key) const noexcept
   {
      const std::size_t idx = lower_bound_index(key);
      return idx < _entries.size() && key_view(_entries[idx]) == key;
   }

   void Delta::compact_arena_if_needed()
   {
      if (_marking || _arena.size() <= 65536u || _arena.size() <= 4u * std::max<std::uint64_t>(_bytes, 1u))
         return;

      std::vector<char> compacted;
      compacted.reserve(static_cast<std::size_t>(_bytes) + 64u);
      for (auto& slot : _entries)
      {
         const auto k        = key_view(slot);
         const auto v        = val_view(slot);
         const auto new_koff = static_cast<std::uint32_t>(compacted.size());
         compacted.insert(compacted.end(), k.begin(), k.end());
         const auto new_voff = static_cast<std::uint32_t>(compacted.size());
         if (!slot.tombstone && !v.empty())
            compacted.insert(compacted.end(), v.begin(), v.end());
         slot.key_off = new_koff;
         slot.val_off = slot.tombstone ? 0u : new_voff;
      }
      _arena.swap(compacted);
   }

   void Delta::put(std::span<const char> key, std::span<const char> val)
   {
      const std::string_view k{key.data(), key.size()};
      const std::size_t      idx   = lower_bound_index(k);
      const bool             found = idx < _entries.size() && key_view(_entries[idx]) == k;

      const std::uint64_t old_bytes =
          !found ? 0
                 : (static_cast<std::uint64_t>(_entries[idx].key_len) +
                    (_entries[idx].tombstone ? 0 : static_cast<std::uint64_t>(_entries[idx].val_len)));
      const std::uint64_t new_bytes  = key.size() + val.size();
      const std::uint64_t next_bytes = _bytes - old_bytes + new_bytes;
      if (_quota_bytes > 0 && next_bytes > _quota_bytes)
         throw DeltaQuotaExceeded("VeriTrie delta quota exceeded");

      std::uint32_t koff = 0;
      if (found)
      {
         koff = _entries[idx].key_off;
      }
      else
      {
         if (key.size() > std::numeric_limits<std::uint32_t>::max() ||
             _arena.size() > std::numeric_limits<std::uint32_t>::max() - key.size())
         {
            throw DeltaQuotaExceeded("VeriTrie delta arena capacity exceeded");
         }
         koff = static_cast<std::uint32_t>(_arena.size());
         _arena.insert(_arena.end(), key.begin(), key.end());
      }

      if (val.size() > std::numeric_limits<std::uint32_t>::max() ||
          _arena.size() > std::numeric_limits<std::uint32_t>::max() - val.size())
      {
         throw DeltaQuotaExceeded("VeriTrie delta arena capacity exceeded");
      }
      const std::uint32_t voff = static_cast<std::uint32_t>(_arena.size());
      _arena.insert(_arena.end(), val.begin(), val.end());

      if (_marking)
      {
         UndoRecord rec;
         rec.key_off    = koff;
         rec.key_len    = static_cast<std::uint32_t>(key.size());
         rec.prev_bytes = _bytes;
         if (found)
         {
            rec.had_previous   = true;
            rec.prev_tombstone = _entries[idx].tombstone;
            rec.prev_val_off   = _entries[idx].val_off;
            rec.prev_val_len   = _entries[idx].val_len;
         }
         _undo.push_back(rec);
      }

      const EntrySlot slot{
          .key_off   = koff,
          .key_len   = static_cast<std::uint32_t>(key.size()),
          .val_off   = voff,
          .val_len   = static_cast<std::uint32_t>(val.size()),
          .tombstone = false,
      };
      if (!found)
         _entries.insert(_entries.begin() + static_cast<std::ptrdiff_t>(idx), slot);
      else
         _entries[idx] = slot;

      _bytes = next_bytes;
      compact_arena_if_needed();
   }

   void Delta::erase(std::span<const char> key)
   {
      const std::string_view k{key.data(), key.size()};
      const std::size_t      idx   = lower_bound_index(k);
      const bool             found = idx < _entries.size() && key_view(_entries[idx]) == k;

      const std::uint64_t old_bytes =
          !found ? 0
                 : (static_cast<std::uint64_t>(_entries[idx].key_len) +
                    (_entries[idx].tombstone ? 0 : static_cast<std::uint64_t>(_entries[idx].val_len)));
      const std::uint64_t new_bytes  = key.size();
      const std::uint64_t next_bytes = _bytes - old_bytes + new_bytes;
      if (_quota_bytes > 0 && next_bytes > _quota_bytes)
         throw DeltaQuotaExceeded("VeriTrie delta quota exceeded");

      std::uint32_t koff = 0;
      if (found)
      {
         koff = _entries[idx].key_off;
      }
      else
      {
         if (key.size() > std::numeric_limits<std::uint32_t>::max() ||
             _arena.size() > std::numeric_limits<std::uint32_t>::max() - key.size())
         {
            throw DeltaQuotaExceeded("VeriTrie delta arena capacity exceeded");
         }
         koff = static_cast<std::uint32_t>(_arena.size());
         _arena.insert(_arena.end(), key.begin(), key.end());
      }

      if (_marking)
      {
         UndoRecord rec;
         rec.key_off    = koff;
         rec.key_len    = static_cast<std::uint32_t>(key.size());
         rec.prev_bytes = _bytes;
         if (found)
         {
            rec.had_previous   = true;
            rec.prev_tombstone = _entries[idx].tombstone;
            rec.prev_val_off   = _entries[idx].val_off;
            rec.prev_val_len   = _entries[idx].val_len;
         }
         _undo.push_back(rec);
      }

      const EntrySlot tomb{
          .key_off   = koff,
          .key_len   = static_cast<std::uint32_t>(key.size()),
          .val_off   = 0,
          .val_len   = 0,
          .tombstone = true,
      };
      if (!found)
         _entries.insert(_entries.begin() + static_cast<std::ptrdiff_t>(idx), tomb);
      else
         _entries[idx] = tomb;

      _bytes = next_bytes;
      compact_arena_if_needed();
   }

   Delta::Mark Delta::save()
   {
      _marking = true;
      return Mark{.log_pos = _undo.size(), .arena_pos = _arena.size()};
   }

   void Delta::restore(const Mark& mark)
   {
      if (mark.log_pos > _undo.size() || mark.arena_pos > _arena.size())
         throw std::out_of_range("Invalid Delta::Mark");
      while (_undo.size() > mark.log_pos)
      {
         const UndoRecord rec = _undo.back();
         _undo.pop_back();
         const std::string_view k{rec.key_len > 0 ? (_arena.data() + rec.key_off) : "", rec.key_len};
         const std::size_t      idx   = lower_bound_index(k);
         const bool             found = idx < _entries.size() && key_view(_entries[idx]) == k;
         if (!rec.had_previous)
         {
            if (found)
               _entries.erase(_entries.begin() + static_cast<std::ptrdiff_t>(idx));
         }
         else
         {
            const EntrySlot restored{
                .key_off   = rec.key_off,
                .key_len   = rec.key_len,
                .val_off   = rec.prev_val_off,
                .val_len   = rec.prev_val_len,
                .tombstone = rec.prev_tombstone,
            };
            if (found)
               _entries[idx] = restored;
            else
               _entries.insert(_entries.begin() + static_cast<std::ptrdiff_t>(idx), restored);
         }
         _bytes = rec.prev_bytes;
      }
      _arena.resize(mark.arena_pos);
   }

   void Delta::commit_all_marks() noexcept
   {
      _undo.clear();
      _marking = false;
      compact_arena_if_needed();
   }

   void Delta::clear() noexcept
   {
      constexpr std::size_t kMaxRetainedArenaCap = 1024u * 1024u;
      constexpr std::size_t kCompactArenaCap     = 64u * 1024u;
      _entries.clear();
      _undo.clear();
      _arena.clear();
      if (_arena.capacity() > kMaxRetainedArenaCap)
      {
         std::vector<char> shrunk;
         shrunk.reserve(kCompactArenaCap);
         _arena.swap(shrunk);
      }
      _marking = false;
      _bytes   = 0;
   }

   // =========================================================================
   // Store::Impl
   // =========================================================================

   struct Store::Impl
   {
      Impl(const std::filesystem::path& dir, StoreConfig config, OpenMode mode)
          : requested_dir(dir),
            cfg(std::move(config)),
            open_mode(mode),
            is_temp(mode == OpenMode::Temporary),
            is_read_only(mode == OpenMode::ReadOnly),
            work_dir(prepare_directory(dir, mode)),
            log_path(work_dir / "veritrie.log"),
            ckpt_path(work_dir / "veritrie.ckpt"),
            write_lock(acquire_writer_lock_and_finalize(work_dir, mode)),
            sal(work_dir / "sal",
                SalConfig{.segment_bytes          = cfg.segment_bytes,
                          .hot_cache_budget_bytes = cfg.hot_cache_budget_bytes,
                          .ephemeral_cold_file    = is_read_only}),
            art(sal)
      {
         open_and_recover_log();
      }

      ~Impl()
      {
         top_root.reset();
         local_root.reset();
         while (art.drain_garbage(4096) > 0)
         {
         }
         if (log_fd >= 0)
         {
            ::close(log_fd);
            log_fd = -1;
         }
         if (is_temp)
         {
            write_lock.reset();
            std::error_code ec;
            std::filesystem::remove_all(work_dir, ec);
         }
      }

      static std::filesystem::path prepare_directory(const std::filesystem::path& dir, OpenMode mode)
      {
         if (mode == OpenMode::Temporary)
            return make_temp_work_dir(dir);

         std::error_code ec;
         const auto      log = dir / "veritrie.log";
         if (looks_like_triedent_dir(dir) && !std::filesystem::exists(log, ec))
         {
            throw std::runtime_error(
                "Legacy Triedent database directory detected; VeriTrie stores use veritrie.log format");
         }

         if (mode == OpenMode::CreateNew)
         {
            if (std::filesystem::exists(log, ec) || std::filesystem::exists(dir / "sal", ec))
               throw std::runtime_error("VeriTrie store already exists at target directory");
         }
         else if (mode == OpenMode::ReadOnly || mode == OpenMode::ReadWrite)
         {
            if (!std::filesystem::exists(log, ec))
               throw std::runtime_error("VeriTrie store does not exist at target directory");
         }

         if (mode != OpenMode::ReadOnly)
            std::filesystem::create_directories(dir);

         return dir;
      }

      // Lock ordering invariant: acquire veritrie.lock BEFORE truncating any existing files or
      // constructing SegmentAllocator (whose ctor opens/truncates sal/segments.cold).
      static ExclusiveFileLock acquire_writer_lock_and_finalize(const std::filesystem::path& dir,
                                                                OpenMode                     mode)
      {
         if (mode == OpenMode::ReadOnly)
            return {};

         ExclusiveFileLock lock{dir / "veritrie.lock"};

         std::error_code ec;
         if (mode == OpenMode::CreateNew)
         {
            if (std::filesystem::exists(dir / "veritrie.log", ec) ||
                std::filesystem::exists(dir / "sal", ec))
            {
               throw std::runtime_error("VeriTrie store already exists at target directory");
            }
         }
         else if (mode == OpenMode::Trunc)
         {
            std::filesystem::remove(dir / "veritrie.log", ec);
            std::filesystem::remove(dir / "veritrie.ckpt", ec);
            std::filesystem::remove_all(dir / "sal", ec);
         }

         return lock;
      }

      void open_and_recover_log()
      {
         const int flags = is_read_only ? O_RDONLY : (O_RDWR | O_CREAT | O_CLOEXEC);
         log_fd          = ::open(log_path.c_str(), flags, 0644);
         if (log_fd < 0)
            throw std::runtime_error("Failed to open veritrie.log: " + log_path.string());

         struct stat st{};
         if (::fstat(log_fd, &st) != 0)
            throw std::runtime_error("fstat(veritrie.log) failed");

         const auto file_size = static_cast<std::size_t>(st.st_size);
         if (file_size == 0)
         {
            if (is_read_only)
               throw std::runtime_error("Empty read-only veritrie.log missing header");
            write_all_fd(log_fd, kLogFileMagic.data(), kLogFileMagic.size());
            if (cfg.sync != SyncPolicy::None)
               ::fdatasync(log_fd);
            log_offset                 = kLogFileMagic.size();
            last_checkpoint_offset     = kLogFileMagic.size();
            last_checkpoint_end_offset = kLogFileMagic.size();
            recovered_from_offset      = kLogFileMagic.size();
            return;
         }

         if (file_size < kLogFileMagic.size())
            throw std::runtime_error("Invalid veritrie.log header magic");

         std::array<std::byte, kLogFileMagic.size()> hdr{};
         std::size_t                                 hdr_read = 0;
         while (hdr_read < hdr.size())
         {
            const ssize_t n = ::pread(log_fd, hdr.data() + hdr_read, hdr.size() - hdr_read,
                                      static_cast<off_t>(hdr_read));
            if (n < 0)
            {
               if (errno == EINTR)
                  continue;
               throw std::runtime_error("pread(veritrie.log header) failed");
            }
            if (n == 0)
               break;
            hdr_read += static_cast<std::size_t>(n);
         }
         if (hdr_read != kLogFileMagic.size() ||
             std::memcmp(hdr.data(), kLogFileMagic.data(), kLogFileMagic.size()) != 0)
         {
            throw std::runtime_error("Invalid veritrie.log header magic");
         }

         if (file_size == kLogFileMagic.size())
         {
            log_offset                 = kLogFileMagic.size();
            last_checkpoint_offset     = kLogFileMagic.size();
            last_checkpoint_end_offset = kLogFileMagic.size();
            recovered_from_offset      = kLogFileMagic.size();
            if (!is_read_only && ::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET) < 0)
               throw std::runtime_error("lseek(veritrie.log) failed");
            return;
         }

         // Fast startup path: when veritrie.ckpt points to a verified full-DAG checkpoint frame,
         // replay only the tail [ckpt_off, file_size). Fall back cleanly to offset 8 if missing or stale.
         if (auto hint = read_checkpoint_hint(ckpt_path);
             hint.has_value() && *hint > kLogFileMagic.size() && *hint < file_size)
         {
            if (replay_from_offset(static_cast<std::size_t>(*hint), file_size,
                                   /*allow_fallback=*/true))
            {
               return;
            }
         }

         (void)replay_from_offset(kLogFileMagic.size(), file_size, /*allow_fallback=*/false);
      }

      bool replay_from_offset(std::size_t start_off, std::size_t file_size, bool allow_fallback)
      {
         const std::size_t      tail_len = file_size - start_off;
         std::vector<std::byte> buf(tail_len);
         std::size_t            read_total = 0;
         while (read_total < tail_len)
         {
            const ssize_t n = ::pread(log_fd,
                                      buf.data() + read_total,
                                      tail_len - read_total,
                                      static_cast<off_t>(start_off + read_total));
            if (n < 0)
            {
               if (errno == EINTR)
                  continue;
               throw std::runtime_error("pread(veritrie.log) failed");
            }
            if (n == 0)
               break;
            read_total += static_cast<std::size_t>(n);
         }
         buf.resize(read_total);

         std::unordered_map<std::uint64_t, CatalogNode> catalog;
         std::uint64_t                                  max_pid         = 0;
         std::uint64_t                                  final_top_pid   = 0;
         std::uint64_t                                  final_loc_pid   = 0;
         std::uint64_t                                  last_seq        = 0;
         std::size_t                                    rel             = 0;
         std::size_t                                    parsed_frames   = 0;
         std::size_t                                    first_frame_end = start_off;
         std::optional<std::size_t>                     truncate_to;

         auto on_bad_tail = [&](std::size_t abs_frame_start, const char* reason) -> bool
         {
            if (allow_fallback && parsed_frames == 0)
               return false;
            if (is_read_only)
               throw std::runtime_error(std::string("ReadOnly store rejected torn veritrie.log: ") +
                                        reason);
            truncate_to = abs_frame_start;
            return true;
         };

         while (rel < buf.size())
         {
            const std::size_t     frame_start_abs = start_off + rel;
            constexpr std::size_t kHdrBytes       = 16;
            if (buf.size() - rel < kHdrBytes + sizeof(std::uint32_t))
            {
               if (!on_bad_tail(frame_start_abs, "truncated frame header"))
                  return false;
               break;
            }

            std::uint32_t magic = 0;
            std::uint32_t plen  = 0;
            std::uint64_t seq   = 0;
            std::memcpy(&magic, buf.data() + rel, sizeof(magic));
            std::memcpy(&plen, buf.data() + rel + 4, sizeof(plen));
            std::memcpy(&seq, buf.data() + rel + 8, sizeof(seq));

            if (magic != kCommitFrameMagic || plen > kMaxFrameBytes)
            {
               if (!on_bad_tail(frame_start_abs, "bad commit frame header"))
                  return false;
               break;
            }
            const std::size_t total_frame = kHdrBytes + plen + sizeof(std::uint32_t);
            if (buf.size() - rel < total_frame)
            {
               if (!on_bad_tail(frame_start_abs, "truncated commit frame payload"))
                  return false;
               break;
            }

            std::uint32_t stored_crc = 0;
            std::memcpy(&stored_crc, buf.data() + rel + kHdrBytes + plen, sizeof(stored_crc));
            const std::uint32_t calc_crc =
                crc32_ieee(std::span<const std::byte>(buf.data() + rel, kHdrBytes + plen));
            if (calc_crc != stored_crc)
            {
               if (!on_bad_tail(frame_start_abs, "CRC32 mismatch at frame tail"))
                  return false;
               break;
            }

            try
            {
               BinReader           r{std::span<const std::byte>(buf.data() + rel + kHdrBytes, plen), 0};
               const std::uint64_t f_top   = r.read_pod<std::uint64_t>();
               const std::uint64_t f_local = r.read_pod<std::uint64_t>();
               const std::uint32_t ncount  = r.read_pod<std::uint32_t>();

               std::vector<std::pair<std::uint64_t, CatalogNode>> parsed;
               parsed.reserve(ncount);
               std::uint64_t frame_max = max_pid;

               for (std::uint32_t i = 0; i < ncount; ++i)
               {
                  const std::uint64_t pid  = r.read_pod<std::uint64_t>();
                  const std::uint32_t nlen = r.read_pod<std::uint32_t>();
                  auto                sp   = r.read_bytes(nlen);
                  CatalogNode         node;
                  node.encoded.assign(sp.begin(), sp.end());
                  parsed.emplace_back(pid, std::move(node));
                  frame_max = std::max(frame_max, pid);
               }
               if (r.pos != plen)
                  throw std::runtime_error("Trailing bytes inside commit frame");

               for (auto& [pid, node] : parsed)
                  catalog[pid] = std::move(node);
               max_pid       = std::max({max_pid, frame_max, f_top, f_local});
               final_top_pid = f_top;
               final_loc_pid = f_local;
               last_seq      = seq;
               rel += total_frame;
               if (parsed_frames == 0)
                  first_frame_end = start_off + rel;
               ++parsed_frames;
            }
            catch (const std::exception& ex)
            {
               if (!on_bad_tail(frame_start_abs, ex.what()))
                  return false;
               break;
            }
         }

         std::unordered_map<std::uint64_t, PtrAddress>    restored;
         std::unordered_map<std::uint64_t, std::uint64_t> local_r2p;
         std::vector<ArtRoot>                             keepalive;

         auto cleanup_temp = [&]() noexcept
         {
            keepalive.clear();
            while (art.drain_garbage(4096) > 0)
            {
            }
         };

         auto materialize_dag = [&](std::uint64_t entry_pid) -> ArtRoot
         {
            if (entry_pid == 0)
               return {};

            struct WalkFrame
            {
               std::uint64_t pid;
               bool          children_queued = false;
            };
            std::vector<WalkFrame> stack;
            stack.push_back(WalkFrame{entry_pid, false});

            while (!stack.empty())
            {
               auto& top_f = stack.back();
               if (restored.contains(top_f.pid))
               {
                  stack.pop_back();
                  continue;
               }
               auto cat_it = catalog.find(top_f.pid);
               if (cat_it == catalog.end())
                  throw std::runtime_error("Missing DAG node during veritrie.log recovery");

               if (!top_f.children_queued)
               {
                  top_f.children_queued = true;
                  std::vector<std::uint64_t> kids;
                  collect_serialized_children_ids(cat_it->second.encoded, kids);
                  for (std::uint64_t kid : kids)
                  {
                     if (!restored.contains(kid))
                        stack.push_back(WalkFrame{kid, false});
                  }
                  continue;
               }

               const std::uint64_t pid = top_f.pid;
               stack.pop_back();

               auto addr_of = [&](std::uint64_t child_pid) -> PtrAddress
               {
                  auto rit = restored.find(child_pid);
                  if (rit == restored.end())
                     throw std::runtime_error("Unresolved child PID during recovery");
                  return rit->second;
               };

               BinReader          r{cat_it->second.encoded, 0};
               const std::uint8_t kind = r.read_u8();
               PtrAddress         new_addr{};

               if (kind == kKindLeaf)
               {
                  const std::uint32_t  n = r.read_pod<std::uint32_t>();
                  std::vector<KvEntry> entries;
                  entries.reserve(n);
                  for (std::uint32_t i = 0; i < n; ++i)
                  {
                     const std::uint32_t klen = r.read_pod<std::uint32_t>();
                     auto                ksp  = r.read_bytes(klen);
                     ValueTag            tag  = ValueTag::Bytes;
                     auto                val  = decode_value_slots_from_persist(r, tag, addr_of);
                     entries.push_back(KvEntry{
                         .key   = {ksp.begin(), ksp.end()},
                         .value = std::move(val),
                         .tag   = tag,
                     });
                  }
                  new_addr = alloc_leaf_retaining_subtrees_local(sal, entries);
               }
               else if (kind == kKindInner)
               {
                  DecodedInner in;
                  in.subtree_count = r.read_pod<std::uint64_t>();
                  const auto plen  = r.read_pod<std::uint32_t>();
                  auto       psp   = r.read_bytes(plen);
                  in.prefix.assign(psp.begin(), psp.end());
                  in.has_terminal = (r.read_u8() != 0);
                  if (in.has_terminal)
                     in.terminal_val = decode_value_slots_from_persist(r, in.terminal_tag, addr_of);
                  const auto nc = r.read_pod<std::uint16_t>();
                  in.children.reserve(nc);
                  for (std::uint16_t i = 0; i < nc; ++i)
                  {
                     const auto b    = r.read_u8();
                     const auto cpid = r.read_pod<std::uint64_t>();
                     in.children.emplace_back(b, cpid == 0 ? PtrAddress{} : addr_of(cpid));
                  }
                  new_addr = alloc_inner_local(sal, in);
               }
               else
               {
                  throw std::runtime_error("Invalid node kind during recovery");
               }

               restored[pid] = new_addr;
               keepalive.emplace_back(&sal, new_addr, /*adopt_existing_ref=*/true);
               local_r2p[runtime_key(sal, new_addr)] = pid;
            }

            return ArtRoot{&sal, restored.at(entry_pid), /*adopt_existing_ref=*/false};
         };

         ArtRoot rec_top;
         ArtRoot rec_local;
         try
         {
            rec_top   = materialize_dag(final_top_pid);
            rec_local = materialize_dag(final_loc_pid);
         }
         catch (...)
         {
            rec_top.reset();
            rec_local.reset();
            cleanup_temp();
            if (allow_fallback)
               return false;
            throw;
         }

         if (truncate_to.has_value())
         {
            if (::ftruncate(log_fd, static_cast<off_t>(*truncate_to)) != 0)
               throw std::runtime_error("ftruncate(veritrie.log) failed");
            ::fdatasync(log_fd);
            log_offset = *truncate_to;
         }
         else
         {
            log_offset = start_off + rel;
         }

         log_seq                    = last_seq;
         published_log_seq.store(last_seq, std::memory_order_relaxed);
         synced_log_seq             = last_seq;
         next_persist_id            = max_pid + 1;
         last_checkpoint_offset     = start_off;
         last_checkpoint_end_offset = (start_off > kLogFileMagic.size() || parsed_frames == 1)
                                          ? first_frame_end
                                          : kLogFileMagic.size();
         recovered_from_offset      = start_off;
         runtime_to_persist         = std::move(local_r2p);
         top_root                   = std::move(rec_top);
         local_root                 = std::move(rec_local);
         cleanup_temp();

         if (!is_read_only && ::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET) < 0)
            throw std::runtime_error("lseek(veritrie.log) failed");

         return true;
      }

      void collect_unpersisted_dag(
          PtrAddress                                      root_addr,
          bool                                            force_all,
          std::vector<std::pair<std::uint64_t, CatalogNode>>& out_nodes,
          std::unordered_map<std::uint64_t, std::uint64_t>&   staged_pids)
      {
         if (!root_addr)
            return;

         struct WalkItem
         {
            PtrAddress               addr;
            bool                     children_visited = false;
            ObjectKind               kind{};
            std::vector<std::byte>   payload;
            std::vector<PtrAddress>  children;
         };

         auto resolve_existing_pid = [&](PtrAddress a) -> std::uint64_t
         {
            const std::uint64_t rkey = runtime_key(sal, a);
            if (!force_all)
            {
               if (auto it = runtime_to_persist.find(rkey); it != runtime_to_persist.end())
                  return it->second;
            }
            if (auto it = staged_pids.find(rkey); it != staged_pids.end())
               return it->second;
            return 0;
         };

         std::vector<WalkItem> stack;
         stack.push_back(WalkItem{.addr = root_addr});

         while (!stack.empty())
         {
            auto& top = stack.back();
            if (resolve_existing_pid(top.addr) != 0)
            {
               stack.pop_back();
               continue;
            }

            if (!top.children_visited)
            {
               top.children_visited = true;
               sal.read(top.addr,
                        [&](ObjectKind k, std::span<const std::byte> p)
                        {
                           top.kind = k;
                           top.payload.assign(p.begin(), p.end());
                        });
               CowArt::enumerate_node_children(top.kind, top.payload,
                                               [&](PtrAddress child)
                                               {
                                                  if (child)
                                                     top.children.push_back(child);
                                               });
               for (PtrAddress child : top.children)
               {
                  if (resolve_existing_pid(child) == 0)
                     stack.push_back(WalkItem{.addr = child});
               }
               continue;
            }

            WalkItem cur = std::move(top);
            stack.pop_back();
            if (resolve_existing_pid(cur.addr) != 0)
               continue;

            const std::uint64_t my_pid = next_persist_id++;
            auto pid_of = [&](PtrAddress c) -> std::uint64_t
            {
               const std::uint64_t pid = resolve_existing_pid(c);
               if (pid == 0)
                  throw std::logic_error("VeriTrie DAG topological order violated");
               return pid;
            };

            CatalogNode cn;
            cn.encoded = serialize_node_for_persist(cur.kind, cur.payload, pid_of);

            const std::uint64_t rkey = runtime_key(sal, cur.addr);
            staged_pids[rkey]        = my_pid;
            out_nodes.emplace_back(my_pid, std::move(cn));
         }
      }

      std::vector<std::byte> encode_commit_frame(
          std::uint64_t                                              seq,
          std::uint64_t                                              top_pid,
          std::uint64_t                                              local_pid,
          const std::vector<std::pair<std::uint64_t, CatalogNode>>& nodes)
      {
         std::vector<std::byte> payload;
         BinWriter              pw{payload};
         pw.push_pod(top_pid);
         pw.push_pod(local_pid);
         pw.push_pod(static_cast<std::uint32_t>(nodes.size()));
         for (const auto& [pid, node] : nodes)
         {
            pw.push_pod(pid);
            pw.push_pod(static_cast<std::uint32_t>(node.encoded.size()));
            pw.push_bytes(node.encoded);
         }

         std::vector<std::byte> frame;
         frame.reserve(16 + payload.size() + sizeof(std::uint32_t));
         BinWriter fw{frame};
         fw.push_pod(kCommitFrameMagic);
         fw.push_pod(static_cast<std::uint32_t>(payload.size()));
         fw.push_pod(seq);
         fw.push_bytes(payload);
         const std::uint32_t crc = crc32_ieee(frame);
         fw.push_pod(crc);
         return frame;
      }

      struct PersistResult
      {
         std::uint64_t seq       = 0;
         bool          need_sync = false;
      };

      PersistResult persist_roots_locked(ArtRoot new_top, ArtRoot new_local, bool urgent)
      {
         if (is_read_only)
            throw std::runtime_error("Cannot modify ReadOnly VeriTrie store");

         std::vector<std::pair<std::uint64_t, CatalogNode>> nodes;
         std::unordered_map<std::uint64_t, std::uint64_t>   staged;

         collect_unpersisted_dag(new_top.address(), false, nodes, staged);
         collect_unpersisted_dag(new_local.address(), false, nodes, staged);

         auto pid_for_root = [&](const ArtRoot& r) -> std::uint64_t
         {
            if (!r)
               return 0;
            const std::uint64_t rk = runtime_key(sal, r.address());
            if (auto it = staged.find(rk); it != staged.end())
               return it->second;
            return runtime_to_persist.at(rk);
         };

         const std::uint64_t top_pid   = pid_for_root(new_top);
         const std::uint64_t local_pid = pid_for_root(new_local);
         const std::uint64_t seq       = ++log_seq;
         const auto          frame     = encode_commit_frame(seq, top_pid, local_pid, nodes);

         if (::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET) < 0)
            throw std::runtime_error("lseek(veritrie.log) failed");
         write_all_fd(log_fd, frame.data(), frame.size());
         log_offset += frame.size();
         published_log_seq.store(seq, std::memory_order_release);

         for (const auto& [rkey, pid] : staged)
            runtime_to_persist[rkey] = pid;

         top_root   = std::move(new_top);
         local_root = std::move(new_local);

         // Prune dead generation entries so runtime_to_persist remains bounded to live objects
         if (runtime_to_persist.size() > 65536)
         {
            for (auto it = runtime_to_persist.begin(); it != runtime_to_persist.end();)
            {
               const auto expected_gen = static_cast<std::uint32_t>(it->first >> 32);
               const auto raw_addr     = static_cast<std::uint32_t>(it->first & 0xFFFFFFFFull);
               if (sal.slot_generation(PtrAddress{raw_addr}) != expected_gen)
                  it = runtime_to_persist.erase(it);
               else
                  ++it;
            }
         }
         art.drain_garbage(256);

         if (cfg.hot_cache_budget_bytes > 0)
            sal.demote_to_budget(cfg.hot_cache_budget_bytes);

         bool need_sync = urgent || cfg.sync == SyncPolicy::Flush || cfg.sync == SyncPolicy::Full;
         if (cfg.auto_compact_bytes > 0 &&
             log_offset >= last_checkpoint_end_offset + cfg.auto_compact_bytes)
         {
            if (log_offset >= 4 * cfg.auto_compact_bytes)
            {
               compact_locked();
               need_sync = false;
            }
            else
            {
               checkpoint_locked();
            }
         }

         return PersistResult{.seq = published_log_seq.load(std::memory_order_acquire),
                              .need_sync = need_sync};
      }

      void sync_log_to_seq(std::uint64_t target_seq, bool urgent)
      {
         if (target_seq == 0)
            return;

         std::unique_lock lk{log_sync_mtx};
         if (log_fd < 0 || synced_log_seq >= target_seq)
            return;

         ++log_sync_waiters;
         while (log_sync_in_flight && synced_log_seq < target_seq)
            log_sync_cv.wait(lk);

         if (log_fd < 0 || synced_log_seq >= target_seq)
         {
            --log_sync_waiters;
            return;
         }

         log_sync_in_flight = true;
         if (!urgent && log_sync_waiters > 10)
         {
            lk.unlock();
            std::this_thread::sleep_for(std::chrono::microseconds(100));
            lk.lock();
         }

         const int           fd = log_fd;
         const std::uint64_t flush_upto =
             std::max(target_seq, published_log_seq.load(std::memory_order_acquire));
         lk.unlock();

         int sync_err = 0;
         if (fd >= 0)
         {
            while (::fdatasync(fd) != 0)
            {
               if (errno == EINTR)
                  continue;
               sync_err = errno;
               break;
            }
         }

         lk.lock();
         --log_sync_waiters;
         log_sync_in_flight = false;
         if (sync_err == 0)
            synced_log_seq = std::max(synced_log_seq, flush_upto);
         log_sync_cv.notify_all();
         if (sync_err != 0)
            throw std::runtime_error("fdatasync(veritrie.log) failed");
      }

      // Append a self-contained full-DAG frame to veritrie.log and update veritrie.ckpt so
      // future opens recover in O(|live DAG|) without scanning historical frames.
      void checkpoint_locked()
      {
         if (is_read_only)
            throw std::runtime_error("Cannot checkpoint ReadOnly VeriTrie store");

         std::vector<std::pair<std::uint64_t, CatalogNode>> nodes;
         std::unordered_map<std::uint64_t, std::uint64_t>   staged;

         const std::uint64_t saved_next = next_persist_id;
         try
         {
            collect_unpersisted_dag(top_root.address(), /*force_all=*/true, nodes, staged);
            collect_unpersisted_dag(local_root.address(), /*force_all=*/true, nodes, staged);
         }
         catch (...)
         {
            next_persist_id = saved_next;
            throw;
         }

         auto pid_for = [&](const ArtRoot& r) -> std::uint64_t
         {
            if (!r)
               return 0;
            return staged.at(runtime_key(sal, r.address()));
         };

         const std::size_t   ckpt_off  = log_offset;
         const std::uint64_t top_pid   = pid_for(top_root);
         const std::uint64_t local_pid = pid_for(local_root);
         const std::uint64_t seq       = ++log_seq;
         const auto          frame     = encode_commit_frame(seq, top_pid, local_pid, nodes);

         if (::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET) < 0)
            throw std::runtime_error("lseek(veritrie.log) failed during checkpoint");
         write_all_fd(log_fd, frame.data(), frame.size());
         log_offset += frame.size();
         published_log_seq.store(seq, std::memory_order_release);
         if (cfg.sync != SyncPolicy::None)
         {
            std::unique_lock slk{log_sync_mtx};
            log_sync_cv.wait(slk, [&]() { return !log_sync_in_flight; });
            ::fdatasync(log_fd);
            synced_log_seq = std::max(synced_log_seq, seq);
            slk.unlock();
            log_sync_cv.notify_all();
         }

         runtime_to_persist         = std::move(staged);
         last_checkpoint_offset     = ckpt_off;
         last_checkpoint_end_offset = log_offset;
         write_checkpoint_hint(ckpt_path, static_cast<std::uint64_t>(ckpt_off),
                               cfg.sync != SyncPolicy::None);
      }

      void compact_locked()
      {
         if (is_read_only)
            throw std::runtime_error("Cannot compact ReadOnly VeriTrie store");

         const auto tmp_path = work_dir / "veritrie.log.compact";
         std::vector<std::pair<std::uint64_t, CatalogNode>> nodes;
         std::unordered_map<std::uint64_t, std::uint64_t>   staged;

         const std::uint64_t saved_next = next_persist_id;
         next_persist_id                = 1;
         try
         {
            collect_unpersisted_dag(top_root.address(), true, nodes, staged);
            collect_unpersisted_dag(local_root.address(), true, nodes, staged);
         }
         catch (...)
         {
            next_persist_id = saved_next;
            throw;
         }

         auto pid_for = [&](const ArtRoot& r) -> std::uint64_t
         {
            if (!r)
               return 0;
            return staged.at(runtime_key(sal, r.address()));
         };

         const std::uint64_t top_pid   = pid_for(top_root);
         const std::uint64_t local_pid = pid_for(local_root);
         const std::uint64_t seq       = ++log_seq;
         const auto          frame     = encode_commit_frame(seq, top_pid, local_pid, nodes);

         const int cfd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
         if (cfd < 0)
         {
            next_persist_id = saved_next;
            throw std::runtime_error("Failed to open compact temp log");
         }
         try
         {
            write_all_fd(cfd, kLogFileMagic.data(), kLogFileMagic.size());
            write_all_fd(cfd, frame.data(), frame.size());
            ::fsync(cfd);
            ::close(cfd);
         }
         catch (...)
         {
            ::close(cfd);
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
            next_persist_id = saved_next;
            throw;
         }

         std::filesystem::rename(tmp_path, log_path);
         sync_parent_dir(log_path);

         const int nfd = ::open(log_path.c_str(), O_RDWR | O_CLOEXEC, 0644);
         if (nfd < 0)
            throw std::runtime_error("Failed to reopen compacted veritrie.log");

         {
            std::unique_lock slk{log_sync_mtx};
            log_sync_cv.wait(slk, [&]() { return !log_sync_in_flight; });
            if (log_fd >= 0)
               ::close(log_fd);
            log_fd = nfd;
            published_log_seq.store(seq, std::memory_order_release);
            synced_log_seq = std::max(synced_log_seq, seq);
         }
         log_sync_cv.notify_all();

         log_offset                 = kLogFileMagic.size() + frame.size();
         last_checkpoint_offset     = kLogFileMagic.size();
         last_checkpoint_end_offset = log_offset;
         ::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET);
         runtime_to_persist = std::move(staged);

         write_checkpoint_hint(ckpt_path, static_cast<std::uint64_t>(kLogFileMagic.size()),
                               cfg.sync != SyncPolicy::None);
      }

      std::filesystem::path                          requested_dir;
      StoreConfig                                    cfg;
      OpenMode                                       open_mode;
      bool                                           is_temp      = false;
      bool                                           is_read_only = false;
      std::filesystem::path                          work_dir;
      std::filesystem::path                          log_path;
      std::filesystem::path                          ckpt_path;
      ExclusiveFileLock                              write_lock;
      SegmentAllocator                               sal;
      CowArt                                         art;
      int                                            log_fd                     = -1;
      std::size_t                                    log_offset                 = 0;
      std::size_t                                    last_checkpoint_offset     = kLogFileMagic.size();
      std::size_t                                    last_checkpoint_end_offset = kLogFileMagic.size();
      std::size_t                                    recovered_from_offset      = kLogFileMagic.size();
      std::uint64_t                                  log_seq                    = 0;
      std::uint64_t                                  next_persist_id            = 1;
      ArtRoot                                        top_root;
      ArtRoot                                        local_root;
      std::unordered_map<std::uint64_t, std::uint64_t> runtime_to_persist;
      mutable std::mutex                             state_mtx;
      std::atomic<std::uint64_t>                     published_log_seq{0};
      mutable std::mutex                             log_sync_mtx;
      mutable std::condition_variable                log_sync_cv;
      std::uint64_t                                  synced_log_seq             = 0;
      bool                                           log_sync_in_flight         = false;
      std::size_t                                    log_sync_waiters           = 0;
   };

   // =========================================================================
   // ReadSession & WriteSession
   // =========================================================================

   namespace
   {
      Store::Impl& as_store_impl(const std::shared_ptr<void>& p) noexcept
      {
         return *static_cast<Store::Impl*>(p.get());
      }

      bool decode_kv_result(SegmentAllocator&     sal,
                            const KvEntry&        entry,
                            std::vector<char>*    val_out,
                            std::vector<ArtRoot>* roots_out)
      {
         if (entry.tag == ValueTag::Bytes)
         {
            if (roots_out)
               roots_out->clear();
            if (val_out)
               *val_out = to_chars(entry.value);
            return true;
         }
         if (entry.tag == ValueTag::Subtree)
         {
            if (val_out)
               val_out->clear();
            if (roots_out)
            {
               if (entry.value.size() % sizeof(std::uint32_t) != 0)
                  throw std::runtime_error("Invalid Subtree value size");
               const std::size_t n = entry.value.size() / sizeof(std::uint32_t);
               roots_out->clear();
               roots_out->reserve(n);
               for (std::size_t i = 0; i < n; ++i)
               {
                  std::uint32_t raw = 0;
                  std::memcpy(&raw, entry.value.data() + i * sizeof(std::uint32_t), sizeof(raw));
                  if (raw == 0)
                     roots_out->emplace_back();
                  else
                     roots_out->emplace_back(&sal, PtrAddress{raw}, /*adopt_existing_ref=*/false);
               }
            }
            return true;
         }
         throw std::runtime_error("Unknown ValueTag in KvEntry");
      }
   }  // namespace

   CowArt& ReadSession::art() const noexcept
   {
      return as_store_impl(_impl).art;
   }

   bool ReadSession::is_slow() const noexcept
   {
      return as_store_impl(_impl).sal.stats().deferred_queue_depth > 8192;
   }

   bool ReadSession::read_only() const noexcept
   {
      return as_store_impl(_impl).is_read_only;
   }

   bool ReadSession::get(const ArtRoot&        root,
                         std::span<const char> key,
                         std::vector<char>*    val,
                         std::vector<ArtRoot>* roots) const
   {
      auto&    impl = as_store_impl(_impl);
      ValueTag tag  = ValueTag::Bytes;
      auto     res  = impl.art.get(root, to_bytes(key), &tag);
      if (!res.has_value())
         return false;
      KvEntry entry{.key = {}, .value = std::move(*res), .tag = tag};
      return decode_kv_result(impl.sal, entry, val, roots);
   }

   std::optional<std::vector<char>> ReadSession::get(const ArtRoot&        root,
                                                     std::span<const char> key) const
   {
      std::vector<char> val;
      if (!get(root, key, &val, nullptr))
         return std::nullopt;
      return val;
   }

   bool ReadSession::get(const ArtRoot&        root,
                         const Delta&          delta,
                         std::span<const char> key,
                         std::vector<char>*    val,
                         std::vector<ArtRoot>* roots) const
   {
      const std::string_view k{key.data(), key.size()};
      const std::size_t      idx = delta.lower_bound_index(k);
      if (idx < delta._entries.size() && delta.key_view(delta._entries[idx]) == k)
      {
         const auto& slot = delta._entries[idx];
         if (slot.tombstone)
            return false;
         if (roots)
            roots->clear();
         if (val)
         {
            const auto vv = delta.val_view(slot);
            val->assign(vv.begin(), vv.end());
         }
         return true;
      }
      return get(root, key, val, roots);
   }

   std::optional<std::vector<char>> ReadSession::get(const ArtRoot&        root,
                                                     const Delta&          delta,
                                                     std::span<const char> key) const
   {
      std::vector<char> val;
      if (!get(root, delta, key, &val, nullptr))
         return std::nullopt;
      return val;
   }

   bool ReadSession::get_greater_equal(const ArtRoot&        root,
                                       std::span<const char> key,
                                       std::size_t           prefix_len,
                                       std::vector<char>*    key_out,
                                       std::vector<char>*    val_out,
                                       std::vector<ArtRoot>* roots_out) const
   {
      auto& impl = as_store_impl(_impl);
      auto  res  = impl.art.lower_bound(root, to_bytes(key), prefix_len);
      if (!res.has_value())
         return false;
      if (key_out)
         *key_out = to_chars(res->key);
      return decode_kv_result(impl.sal, *res, val_out, roots_out);
   }

   bool ReadSession::get_greater_equal(const ArtRoot&        root,
                                       const Delta&          delta,
                                       std::span<const char> key,
                                       std::size_t           prefix_len,
                                       std::vector<char>*    key_out,
                                       std::vector<char>*    val_out,
                                       std::vector<ArtRoot>* roots_out) const
   {
      if (delta.empty())
         return get_greater_equal(root, key, prefix_len, key_out, val_out, roots_out);

      auto&                  impl   = as_store_impl(_impl);
      const std::string_view prefix = prefix_view(key, prefix_len);

      // Base candidate (skip keys shadowed by Delta inserts or tombstones)
      std::optional<KvEntry> base_cand;
      std::vector<std::byte> search(to_bytes(key).begin(), to_bytes(key).end());
      while (root)
      {
         auto cur = impl.art.lower_bound(root, search, 0);
         if (!cur.has_value())
            break;
         const auto ck =
             std::string_view(reinterpret_cast<const char*>(cur->key.data()), cur->key.size());
         if (!starts_with_chars(ck, prefix))
            break;
         if (!delta.contains_key(ck))
         {
            base_cand = std::move(cur);
            break;
         }
         search = key_successor(cur->key);
      }

      // Delta candidate
      std::optional<std::size_t> delta_slot_idx;
      for (std::size_t i = delta.lower_bound_index(std::string_view{key.data(), key.size()});
           i < delta._entries.size();
           ++i)
      {
         const auto dk = delta.key_view(delta._entries[i]);
         if (!starts_with_chars(dk, prefix))
            break;
         if (!delta._entries[i].tombstone)
         {
            delta_slot_idx = i;
            break;
         }
      }

      if (!base_cand && !delta_slot_idx)
         return false;

      bool choose_delta = !base_cand.has_value();
      if (base_cand && delta_slot_idx)
      {
         const auto                       dk_v = delta.key_view(delta._entries[*delta_slot_idx]);
         const std::span<const std::byte> bk   = base_cand->key;
         const std::span<const std::byte> dk{
             reinterpret_cast<const std::byte*>(dk_v.data()),
             dk_v.size()};
         choose_delta = delta_key_lt(dk, bk);
      }

      if (choose_delta)
      {
         const auto& slot = delta._entries[*delta_slot_idx];
         const auto  dk_v = delta.key_view(slot);
         const auto  dv_v = delta.val_view(slot);
         if (key_out)
            key_out->assign(dk_v.begin(), dk_v.end());
         if (roots_out)
            roots_out->clear();
         if (val_out)
            val_out->assign(dv_v.begin(), dv_v.end());
         return true;
      }

      if (key_out)
         *key_out = to_chars(base_cand->key);
      return decode_kv_result(impl.sal, *base_cand, val_out, roots_out);
   }

   bool ReadSession::get_less_than(const ArtRoot&        root,
                                   std::span<const char> key,
                                   std::size_t           prefix_len,
                                   std::vector<char>*    key_out,
                                   std::vector<char>*    val_out,
                                   std::vector<ArtRoot>* roots_out) const
   {
      auto& impl = as_store_impl(_impl);
      auto  res  = impl.art.less_than(root, to_bytes(key), prefix_len);
      if (!res.has_value())
         return false;
      if (key_out)
         *key_out = to_chars(res->key);
      return decode_kv_result(impl.sal, *res, val_out, roots_out);
   }

   bool ReadSession::get_less_than(const ArtRoot&        root,
                                   const Delta&          delta,
                                   std::span<const char> key,
                                   std::size_t           prefix_len,
                                   std::vector<char>*    key_out,
                                   std::vector<char>*    val_out,
                                   std::vector<ArtRoot>* roots_out) const
   {
      if (delta.empty())
         return get_less_than(root, key, prefix_len, key_out, val_out, roots_out);

      auto&                  impl   = as_store_impl(_impl);
      const std::string_view prefix = prefix_view(key, prefix_len);

      // Base candidate
      std::optional<KvEntry> base_cand;
      std::vector<std::byte> search(to_bytes(key).begin(), to_bytes(key).end());
      while (root && !search.empty())
      {
         auto cur = impl.art.less_than(root, search, 0);
         if (!cur.has_value())
            break;
         const auto ck =
             std::string_view(reinterpret_cast<const char*>(cur->key.data()), cur->key.size());
         if (!starts_with_chars(ck, prefix))
            break;
         if (!delta.contains_key(ck))
         {
            base_cand = std::move(cur);
            break;
         }
         search = std::move(cur->key);
      }

      // Delta candidate
      std::optional<std::size_t> delta_slot_idx;
      std::size_t                idx = delta.lower_bound_index(std::string_view{key.data(), key.size()});
      while (idx > 0)
      {
         --idx;
         const auto dk = delta.key_view(delta._entries[idx]);
         if (!starts_with_chars(dk, prefix))
            break;
         if (!delta._entries[idx].tombstone)
         {
            delta_slot_idx = idx;
            break;
         }
      }

      if (!base_cand && !delta_slot_idx)
         return false;

      bool choose_delta = !base_cand.has_value();
      if (base_cand && delta_slot_idx)
      {
         const auto                       dk_v = delta.key_view(delta._entries[*delta_slot_idx]);
         const std::span<const std::byte> bk   = base_cand->key;
         const std::span<const std::byte> dk{
             reinterpret_cast<const std::byte*>(dk_v.data()),
             dk_v.size()};
         choose_delta = delta_key_lt(bk, dk);
      }

      if (choose_delta)
      {
         const auto& slot = delta._entries[*delta_slot_idx];
         const auto  dk_v = delta.key_view(slot);
         const auto  dv_v = delta.val_view(slot);
         if (key_out)
            key_out->assign(dk_v.begin(), dk_v.end());
         if (roots_out)
            roots_out->clear();
         if (val_out)
            val_out->assign(dv_v.begin(), dv_v.end());
         return true;
      }

      if (key_out)
         *key_out = to_chars(base_cand->key);
      return decode_kv_result(impl.sal, *base_cand, val_out, roots_out);
   }

   bool ReadSession::get_max(const ArtRoot&        root,
                             std::span<const char> prefix,
                             std::vector<char>*    key_out,
                             std::vector<char>*    val_out,
                             std::vector<ArtRoot>* roots_out) const
   {
      auto& impl = as_store_impl(_impl);
      auto  res  = impl.art.max_with_prefix(root, to_bytes(prefix));
      if (!res.has_value())
         return false;
      if (key_out)
         *key_out = to_chars(res->key);
      return decode_kv_result(impl.sal, *res, val_out, roots_out);
   }

   bool ReadSession::get_max(const ArtRoot&        root,
                             const Delta&          delta,
                             std::span<const char> prefix,
                             std::vector<char>*    key_out,
                             std::vector<char>*    val_out,
                             std::vector<ArtRoot>* roots_out) const
   {
      if (delta.empty())
         return get_max(root, prefix, key_out, val_out, roots_out);

      auto&                  impl = as_store_impl(_impl);
      const std::string_view pfx_v{prefix.data(), prefix.size()};

      std::optional<KvEntry> base_cand;
      if (root)
      {
         auto cur = impl.art.max_with_prefix(root, to_bytes(prefix));
         while (cur.has_value())
         {
            const auto ck =
                std::string_view(reinterpret_cast<const char*>(cur->key.data()), cur->key.size());
            if (!starts_with_chars(ck, pfx_v))
               break;
            if (!delta.contains_key(ck))
            {
               base_cand = std::move(cur);
               break;
            }
            if (cur->key.empty())
               break;
            auto prev_key = std::move(cur->key);
            cur           = impl.art.less_than(root, prev_key, 0);
         }
      }

      std::optional<std::size_t> delta_slot_idx;
      auto                       upper = prefix_successor(to_bytes(prefix));
      std::size_t                idx =
          !upper.empty()
                             ? delta.lower_bound_index(std::string_view{
                                   reinterpret_cast<const char*>(upper.data()), upper.size()})
                             : delta._entries.size();
      while (idx > 0)
      {
         --idx;
         const auto dk = delta.key_view(delta._entries[idx]);
         if (!starts_with_chars(dk, pfx_v))
            break;
         if (!delta._entries[idx].tombstone)
         {
            delta_slot_idx = idx;
            break;
         }
      }

      if (!base_cand && !delta_slot_idx)
         return false;

      bool choose_delta = !base_cand.has_value();
      if (base_cand && delta_slot_idx)
      {
         const auto                       dk_v = delta.key_view(delta._entries[*delta_slot_idx]);
         const std::span<const std::byte> bk   = base_cand->key;
         const std::span<const std::byte> dk{
             reinterpret_cast<const std::byte*>(dk_v.data()),
             dk_v.size()};
         choose_delta = delta_key_lt(bk, dk);
      }

      if (choose_delta)
      {
         const auto& slot = delta._entries[*delta_slot_idx];
         const auto  dk_v = delta.key_view(slot);
         const auto  dv_v = delta.val_view(slot);
         if (key_out)
            key_out->assign(dk_v.begin(), dk_v.end());
         if (roots_out)
            roots_out->clear();
         if (val_out)
            val_out->assign(dv_v.begin(), dv_v.end());
         return true;
      }

      if (key_out)
         *key_out = to_chars(base_cand->key);
      return decode_kv_result(impl.sal, *base_cand, val_out, roots_out);
   }

   bool ReadSession::is_empty(const ArtRoot&        root,
                              std::span<const char> lower,
                              std::span<const char> upper) const
   {
      return as_store_impl(_impl).art.is_empty_range(root, to_bytes(lower), to_bytes(upper));
   }

   bool ReadSession::is_equal_weak(const ArtRoot&        a,
                                   const ArtRoot&        b,
                                   std::span<const char> lower,
                                   std::span<const char> upper) const
   {
      return as_store_impl(_impl).art.is_equal_range(a, b, to_bytes(lower), to_bytes(upper));
   }

   // =========================================================================
   // WriteSession
   // =========================================================================

   void WriteSession::require_writable() const
   {
      if (as_store_impl(_impl).is_read_only)
         throw std::runtime_error("Cannot perform write operation on ReadOnly VeriTrie store");
   }

   ArtRoot WriteSession::get_top_root() const
   {
      auto&           impl = as_store_impl(_impl);
      std::lock_guard lk{impl.state_mtx};
      return impl.top_root;
   }

   void WriteSession::set_top_root(ArtRoot root, bool urgent)
   {
      auto&         impl       = as_store_impl(_impl);
      std::uint64_t target_seq = 0;
      bool          need_sync  = false;
      {
         std::lock_guard lk{impl.state_mtx};
         if (impl.is_read_only)
            throw std::runtime_error("Cannot modify ReadOnly VeriTrie store");

         if (impl.log_seq > 0 && root.address() == impl.top_root.address())
         {
            target_seq = impl.published_log_seq.load(std::memory_order_acquire);
            need_sync  = urgent || impl.cfg.sync == SyncPolicy::Flush ||
                        impl.cfg.sync == SyncPolicy::Full;
         }
         else
         {
            ArtRoot cur_local = impl.local_root;
            auto    res       = impl.persist_roots_locked(std::move(root), std::move(cur_local), urgent);
            target_seq        = res.seq;
            need_sync         = res.need_sync;
         }
      }
      if (need_sync && target_seq > 0)
         impl.sync_log_to_seq(target_seq, urgent);
   }

   ArtRoot WriteSession::get_local_root() const
   {
      auto&           impl = as_store_impl(_impl);
      std::lock_guard lk{impl.state_mtx};
      return impl.local_root;
   }

   void WriteSession::set_local_root(ArtRoot root)
   {
      auto&         impl       = as_store_impl(_impl);
      std::uint64_t target_seq = 0;
      bool          need_sync  = false;
      {
         std::lock_guard lk{impl.state_mtx};
         ArtRoot         cur_top = impl.top_root;
         auto            res = impl.persist_roots_locked(std::move(cur_top), std::move(root), false);
         target_seq          = res.seq;
         need_sync           = res.need_sync;
      }
      if (need_sync && target_seq > 0)
         impl.sync_log_to_seq(target_seq, false);
   }

   void WriteSession::upsert(ArtRoot& root, std::span<const char> key, std::span<const char> val)
   {
      require_writable();
      root = as_store_impl(_impl).art.upsert(root, to_bytes(key), to_bytes(val), ValueTag::Bytes);
   }

   void WriteSession::upsert_roots(ArtRoot&                 root,
                                   std::span<const char>    key,
                                   std::span<const ArtRoot> roots)
   {
      require_writable();
      root = as_store_impl(_impl).art.upsert_subtrees(root, to_bytes(key), roots);
   }

   void WriteSession::remove(ArtRoot& root, std::span<const char> key)
   {
      require_writable();
      root = as_store_impl(_impl).art.remove(root, to_bytes(key)).first;
   }

   void WriteSession::apply(ArtRoot& root, const Delta& delta)
   {
      require_writable();
      auto& art = as_store_impl(_impl).art;
      for (const auto& slot : delta._entries)
      {
         const auto k  = delta.key_view(slot);
         const auto kb = to_bytes(std::span<const char>(k.data(), k.size()));
         if (slot.tombstone)
         {
            root = art.remove(root, kb).first;
         }
         else
         {
            const auto v = delta.val_view(slot);
            root         = art.upsert(root, kb, to_bytes(std::span<const char>(v.data(), v.size())),
                                      ValueTag::Bytes);
         }
      }
   }

   void WriteSession::splice(ArtRoot&              dst,
                             const ArtRoot&        src,
                             std::span<const char> lower,
                             std::span<const char> upper)
   {
      require_writable();
      dst = as_store_impl(_impl).art.splice_range(dst, src, to_bytes(lower), to_bytes(upper));
   }

   // =========================================================================
   // Store
   // =========================================================================

   Store::Store(const std::filesystem::path& dir, StoreConfig cfg, OpenMode mode)
       : _impl(std::make_shared<Impl>(dir, std::move(cfg), mode))
   {
   }

   Store::~Store()                       = default;
   Store::Store(Store&&) noexcept        = default;
   Store& Store::operator=(Store&&) noexcept = default;

   std::shared_ptr<Store> Store::clone() const
   {
      ArtRoot     src_top;
      ArtRoot     src_local;
      StoreConfig cloned_cfg;
      {
         std::lock_guard lk{_impl->state_mtx};
         src_top    = _impl->top_root;
         src_local  = _impl->local_root;
         cloned_cfg = _impl->cfg;
      }

      const std::filesystem::path temp_base =
          _impl->is_read_only ? std::filesystem::temp_directory_path()
                              : (_impl->work_dir.parent_path().empty()
                                     ? std::filesystem::temp_directory_path()
                                     : _impl->work_dir.parent_path());

      auto cloned = std::shared_ptr<Store>(new Store(
          std::make_shared<Impl>(temp_base, cloned_cfg, OpenMode::Temporary)));

      std::unordered_map<std::uint32_t, PtrAddress> copied;
      std::vector<ArtRoot>                          keepalive;

      auto copy_dag = [&](const ArtRoot& src_root) -> ArtRoot
      {
         if (!src_root)
            return {};

         struct Frame
         {
            PtrAddress               addr;
            bool                     children_queued = false;
            ObjectKind               kind{};
            std::vector<std::byte>   payload;
         };
         std::vector<Frame> stack;
         stack.push_back(Frame{.addr = src_root.address()});

         while (!stack.empty())
         {
            auto& top = stack.back();
            if (copied.contains(top.addr.value))
            {
               stack.pop_back();
               continue;
            }
            if (!top.children_queued)
            {
               top.children_queued = true;
               _impl->sal.read(top.addr,
                               [&](ObjectKind k, std::span<const std::byte> p)
                               {
                                  top.kind = k;
                                  top.payload.assign(p.begin(), p.end());
                               });
               CowArt::enumerate_node_children(top.kind, top.payload,
                                               [&](PtrAddress child)
                                               {
                                                  if (child && !copied.contains(child.value))
                                                     stack.push_back(Frame{.addr = child});
                                               });
               continue;
            }

            Frame f = std::move(top);
            stack.pop_back();
            if (copied.contains(f.addr.value))
               continue;

            auto remap_val = [&](ValueTag tag, std::vector<std::byte> val) -> std::vector<std::byte>
            {
               if (tag != ValueTag::Subtree)
                  return val;
               for (std::size_t i = 0; i < val.size(); i += sizeof(std::uint32_t))
               {
                  std::uint32_t raw = 0;
                  std::memcpy(&raw, val.data() + i, sizeof(raw));
                  if (raw != 0)
                  {
                     const std::uint32_t dst_raw = copied.at(raw).value;
                     std::memcpy(val.data() + i, &dst_raw, sizeof(dst_raw));
                  }
               }
               return val;
            };

            PtrAddress dst_addr{};
            if (f.kind == ObjectKind::BTreeLeaf)
            {
               DecodedLeaf leaf = decode_leaf(f.payload);
               for (auto& e : leaf.entries)
                  e.value = remap_val(e.tag, std::move(e.value));
               dst_addr = alloc_leaf_retaining_subtrees_local(cloned->_impl->sal, leaf.entries);
            }
            else
            {
               DecodedInner in = decode_inner(f.payload);
               if (in.has_terminal)
                  in.terminal_val = remap_val(in.terminal_tag, std::move(in.terminal_val));
               for (auto& [_, caddr] : in.children)
                  caddr = copied.at(caddr.value);
               dst_addr = alloc_inner_local(cloned->_impl->sal, in);
            }

            copied[f.addr.value] = dst_addr;
            keepalive.emplace_back(&cloned->_impl->sal, dst_addr, /*adopt_existing_ref=*/true);
         }

         return ArtRoot{
             &cloned->_impl->sal,
             copied.at(src_root.address().value),
             /*adopt_existing_ref=*/false,
         };
      };

      ArtRoot dst_top   = copy_dag(src_top);
      ArtRoot dst_local = copy_dag(src_local);
      keepalive.clear();

      if (dst_top || dst_local)
      {
         std::lock_guard lk{cloned->_impl->state_mtx};
         cloned->_impl->persist_roots_locked(std::move(dst_top), std::move(dst_local), false);
      }
      return cloned;
   }

   std::shared_ptr<WriteSession> Store::start_write_session()
   {
      return std::shared_ptr<WriteSession>(new WriteSession(std::static_pointer_cast<void>(_impl)));
   }

   std::shared_ptr<ReadSession> Store::start_read_session()
   {
      return std::shared_ptr<ReadSession>(new ReadSession(std::static_pointer_cast<void>(_impl)));
   }

   CowArt& Store::art() noexcept
   {
      return _impl->art;
   }

   const CowArt& Store::art() const noexcept
   {
      return _impl->art;
   }

   SegmentAllocator& Store::allocator() noexcept
   {
      return _impl->sal;
   }

   const SegmentAllocator& Store::allocator() const noexcept
   {
      return _impl->sal;
   }

   bool Store::is_slow() const noexcept
   {
      return _impl->sal.stats().deferred_queue_depth > 8192;
   }

   bool Store::read_only() const noexcept
   {
      return _impl->is_read_only;
   }

   const std::filesystem::path& Store::directory() const noexcept
   {
      return _impl->work_dir;
   }

   const StoreConfig& Store::config() const noexcept
   {
      return _impl->cfg;
   }

   std::vector<std::span<const char>> Store::memory_spans() const
   {
      return _impl->sal.memory_spans();
   }

   void Store::checkpoint()
   {
      std::lock_guard lk{_impl->state_mtx};
      _impl->checkpoint_locked();
   }

   void Store::compact()
   {
      std::lock_guard lk{_impl->state_mtx};
      _impl->compact_locked();
   }

   std::size_t Store::last_recovery_offset() const noexcept
   {
      return _impl->recovered_from_offset;
   }
}  // namespace veritrie
