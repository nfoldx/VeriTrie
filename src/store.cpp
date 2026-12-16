#include <veritrie/store.hpp>

#include "detail/art_codec.hpp"
#include "detail/bytes.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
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

   void Delta::set_quota_bytes(std::size_t quota_bytes)
   {
      _quota_bytes = quota_bytes;
   }

   void Delta::put(std::span<const char> key, std::span<const char> val)
   {
      const std::string_view k{key.data(), key.size()};
      auto                   it = _entries.find(k);
      const std::uint64_t    old_bytes =
          (it == _entries.end())
                 ? 0
                 : (it->first.size() + (it->second.tombstone ? 0 : it->second.value.size()));
      const std::uint64_t new_bytes  = key.size() + val.size();
      const std::uint64_t next_bytes = _bytes - old_bytes + new_bytes;
      if (_quota_bytes > 0 && next_bytes > _quota_bytes)
         throw DeltaQuotaExceeded("VeriTrie delta quota exceeded");

      if (_marking)
      {
         UndoRecord rec;
         rec.key        = std::string(k);
         rec.prev_bytes = _bytes;
         if (it != _entries.end())
         {
            rec.had_previous   = true;
            rec.prev_tombstone = it->second.tombstone;
            rec.prev_value     = it->second.value;
         }
         _undo.push_back(std::move(rec));
      }

      if (it == _entries.end())
      {
         Entry e;
         e.tombstone = false;
         e.value.assign(val.begin(), val.end());
         _entries.emplace(std::string(k), std::move(e));
      }
      else
      {
         it->second.tombstone = false;
         it->second.value.assign(val.begin(), val.end());
      }
      _bytes = next_bytes;
   }

   void Delta::erase(std::span<const char> key)
   {
      const std::string_view k{key.data(), key.size()};
      auto                   it = _entries.find(k);
      const std::uint64_t    old_bytes =
          (it == _entries.end())
                 ? 0
                 : (it->first.size() + (it->second.tombstone ? 0 : it->second.value.size()));
      const std::uint64_t new_bytes  = key.size();
      const std::uint64_t next_bytes = _bytes - old_bytes + new_bytes;
      if (_quota_bytes > 0 && next_bytes > _quota_bytes)
         throw DeltaQuotaExceeded("VeriTrie delta quota exceeded");

      if (_marking)
      {
         UndoRecord rec;
         rec.key        = std::string(k);
         rec.prev_bytes = _bytes;
         if (it != _entries.end())
         {
            rec.had_previous   = true;
            rec.prev_tombstone = it->second.tombstone;
            rec.prev_value     = it->second.value;
         }
         _undo.push_back(std::move(rec));
      }

      if (it == _entries.end())
      {
         _entries.emplace(std::string(k), Entry{.tombstone = true, .value = {}});
      }
      else
      {
         it->second.tombstone = true;
         it->second.value.clear();
      }
      _bytes = next_bytes;
   }

   Delta::Mark Delta::save()
   {
      _marking = true;
      return Mark{.log_pos = _undo.size()};
   }

   void Delta::restore(const Mark& mark)
   {
      if (mark.log_pos > _undo.size())
         throw std::out_of_range("Invalid Delta::Mark");
      while (_undo.size() > mark.log_pos)
      {
         UndoRecord rec = std::move(_undo.back());
         _undo.pop_back();
         if (!rec.had_previous)
            _entries.erase(rec.key);
         else
            _entries[rec.key] = Entry{.tombstone = rec.prev_tombstone, .value = std::move(rec.prev_value)};
         _bytes = rec.prev_bytes;
      }
   }

   void Delta::commit_all_marks() noexcept
   {
      _undo.clear();
      _marking = false;
   }

   void Delta::clear() noexcept
   {
      _entries.clear();
      _undo.clear();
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
            work_dir(init_directory(dir, mode)),
            log_path(work_dir / "veritrie.log"),
            sal(work_dir / "sal", SalConfig{.segment_bytes = cfg.segment_bytes}),
            art(sal)
      {
         open_and_recover_log();
      }

      ~Impl()
      {
         top_root.reset();
         local_root.reset();
         art.drain_garbage();
         if (log_fd >= 0)
         {
            ::close(log_fd);
            log_fd = -1;
         }
         if (is_temp)
         {
            std::error_code ec;
            std::filesystem::remove_all(work_dir, ec);
         }
      }

      static std::filesystem::path init_directory(const std::filesystem::path& dir, OpenMode mode)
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
         else if (mode == OpenMode::Trunc)
         {
            std::filesystem::remove(log, ec);
            std::filesystem::remove_all(dir / "sal", ec);
         }

         if (mode != OpenMode::ReadOnly)
            std::filesystem::create_directories(dir);

         return dir;
      }

      void open_and_recover_log()
      {
         const int flags = is_read_only ? O_RDONLY : (O_RDWR | O_CREAT);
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
            log_offset = kLogFileMagic.size();
            return;
         }

         std::vector<std::byte> file_buf(file_size);
         std::size_t            read_total = 0;
         while (read_total < file_size)
         {
            const ssize_t n = ::pread(log_fd,
                                      file_buf.data() + read_total,
                                      file_size - read_total,
                                      static_cast<off_t>(read_total));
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
         file_buf.resize(read_total);

         if (file_buf.size() < kLogFileMagic.size() ||
             std::memcmp(file_buf.data(), kLogFileMagic.data(), kLogFileMagic.size()) != 0)
         {
            throw std::runtime_error("Invalid veritrie.log header magic");
         }

         std::unordered_map<std::uint64_t, CatalogNode> catalog;
         std::uint64_t                                  max_pid       = 0;
         std::uint64_t                                  final_top_pid = 0;
         std::uint64_t                                  final_loc_pid = 0;
         std::uint64_t                                  last_seq      = 0;
         std::size_t                                    off           = kLogFileMagic.size();

         auto handle_torn_tail = [&](std::size_t valid_end, const char* reason)
         {
            if (is_read_only)
               throw std::runtime_error(std::string("ReadOnly store rejected torn veritrie.log: ") +
                                        reason);
            if (::ftruncate(log_fd, static_cast<off_t>(valid_end)) != 0)
               throw std::runtime_error("ftruncate(veritrie.log) failed");
            ::fdatasync(log_fd);
            off = valid_end;
         };

         while (off < file_buf.size())
         {
            const std::size_t frame_start = off;
            constexpr std::size_t kHdrBytes = 16;
            if (file_buf.size() - off < kHdrBytes + sizeof(std::uint32_t))
            {
               handle_torn_tail(frame_start, "truncated frame header");
               break;
            }

            std::uint32_t magic   = 0;
            std::uint32_t plen    = 0;
            std::uint64_t seq     = 0;
            std::memcpy(&magic, file_buf.data() + off, sizeof(magic));
            std::memcpy(&plen, file_buf.data() + off + 4, sizeof(plen));
            std::memcpy(&seq, file_buf.data() + off + 8, sizeof(seq));

            if (magic != kCommitFrameMagic || plen > kMaxFrameBytes)
            {
               handle_torn_tail(frame_start, "bad commit frame header");
               break;
            }
            const std::size_t total_frame = kHdrBytes + plen + sizeof(std::uint32_t);
            if (file_buf.size() - off < total_frame)
            {
               handle_torn_tail(frame_start, "truncated commit frame payload");
               break;
            }

            std::uint32_t stored_crc = 0;
            std::memcpy(&stored_crc, file_buf.data() + off + kHdrBytes + plen, sizeof(stored_crc));
            const std::uint32_t calc_crc =
                crc32_ieee(std::span<const std::byte>(file_buf.data() + off, kHdrBytes + plen));
            if (calc_crc != stored_crc)
            {
               handle_torn_tail(frame_start, "CRC32 mismatch at frame tail");
               break;
            }

            try
            {
               BinReader           r{std::span<const std::byte>(file_buf.data() + off + kHdrBytes, plen), 0};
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
               off += total_frame;
            }
            catch (const std::exception& ex)
            {
               handle_torn_tail(frame_start, ex.what());
               break;
            }
         }

         log_offset      = off;
         log_seq         = last_seq;
         next_persist_id = max_pid + 1;
         if (!is_read_only && ::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET) < 0)
            throw std::runtime_error("lseek(veritrie.log) failed");

         if (final_top_pid == 0 && final_loc_pid == 0)
            return;

         std::unordered_map<std::uint64_t, PtrAddress> restored;
         std::vector<ArtRoot>                          keepalive;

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
                     const auto b   = r.read_u8();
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
               runtime_to_persist[runtime_key(sal, new_addr)] = pid;
            }

            return ArtRoot{&sal, restored.at(entry_pid), /*adopt_existing_ref=*/false};
         };

         top_root   = materialize_dag(final_top_pid);
         local_root = materialize_dag(final_loc_pid);
         keepalive.clear();
         art.drain_garbage();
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

      void persist_roots_locked(ArtRoot new_top, ArtRoot new_local, bool urgent)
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
         const auto          frame     = encode_commit_frame(++log_seq, top_pid, local_pid, nodes);

         if (::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET) < 0)
            throw std::runtime_error("lseek(veritrie.log) failed");
         write_all_fd(log_fd, frame.data(), frame.size());
         log_offset += frame.size();

         const bool need_sync =
             urgent || cfg.sync == SyncPolicy::Flush || cfg.sync == SyncPolicy::Full;
         if (need_sync)
            ::fdatasync(log_fd);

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
         const auto          frame     = encode_commit_frame(++log_seq, top_pid, local_pid, nodes);

         const int cfd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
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

         const int nfd = ::open(log_path.c_str(), O_RDWR, 0644);
         if (nfd < 0)
            throw std::runtime_error("Failed to reopen compacted veritrie.log");

         if (log_fd >= 0)
            ::close(log_fd);
         log_fd     = nfd;
         log_offset = kLogFileMagic.size() + frame.size();
         ::lseek(log_fd, static_cast<off_t>(log_offset), SEEK_SET);
         runtime_to_persist = std::move(staged);
      }

      std::filesystem::path                          requested_dir;
      StoreConfig                                    cfg;
      OpenMode                                       open_mode;
      bool                                           is_temp      = false;
      bool                                           is_read_only = false;
      std::filesystem::path                          work_dir;
      std::filesystem::path                          log_path;
      SegmentAllocator                               sal;
      CowArt                                         art;
      int                                            log_fd = -1;
      std::size_t                                    log_offset = 0;
      std::uint64_t                                  log_seq    = 0;
      std::uint64_t                                  next_persist_id = 1;
      ArtRoot                                        top_root;
      ArtRoot                                        local_root;
      std::unordered_map<std::uint64_t, std::uint64_t> runtime_to_persist;
      mutable std::mutex                             state_mtx;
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
      if (auto it = delta._entries.find(k); it != delta._entries.end())
      {
         if (it->second.tombstone)
            return false;
         if (roots)
            roots->clear();
         if (val)
            *val = it->second.value;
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
         const auto ck = std::string_view(reinterpret_cast<const char*>(cur->key.data()), cur->key.size());
         if (!starts_with_chars(ck, prefix))
            break;
         if (!delta._entries.contains(ck))
         {
            base_cand = std::move(cur);
            break;
         }
         search = key_successor(cur->key);
      }

      // Delta candidate
      std::optional<std::pair<std::string_view, const Delta::Entry*>> delta_cand;
      for (auto it = delta._entries.lower_bound(std::string_view{key.data(), key.size()});
           it != delta._entries.end();
           ++it)
      {
         if (!starts_with_chars(it->first, prefix))
            break;
         if (!it->second.tombstone)
         {
            delta_cand.emplace(std::string_view{it->first}, &it->second);
            break;
         }
      }

      if (!base_cand && !delta_cand)
         return false;

      bool choose_delta = !base_cand.has_value();
      if (base_cand && delta_cand)
      {
         const std::span<const std::byte> bk = base_cand->key;
         const std::span<const std::byte> dk{
             reinterpret_cast<const std::byte*>(delta_cand->first.data()),
             delta_cand->first.size()};
         choose_delta = delta_key_lt(dk, bk);
      }

      if (choose_delta)
      {
         if (key_out)
            key_out->assign(delta_cand->first.begin(), delta_cand->first.end());
         if (roots_out)
            roots_out->clear();
         if (val_out)
            *val_out = delta_cand->second->value;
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
         const auto ck = std::string_view(reinterpret_cast<const char*>(cur->key.data()), cur->key.size());
         if (!starts_with_chars(ck, prefix))
            break;
         if (!delta._entries.contains(ck))
         {
            base_cand = std::move(cur);
            break;
         }
         search = std::move(cur->key);
      }

      // Delta candidate
      std::optional<std::pair<std::string_view, const Delta::Entry*>> delta_cand;
      auto it = delta._entries.lower_bound(std::string_view{key.data(), key.size()});
      while (it != delta._entries.begin())
      {
         --it;
         if (!starts_with_chars(it->first, prefix))
            break;
         if (!it->second.tombstone)
         {
            delta_cand.emplace(std::string_view{it->first}, &it->second);
            break;
         }
      }

      if (!base_cand && !delta_cand)
         return false;

      bool choose_delta = !base_cand.has_value();
      if (base_cand && delta_cand)
      {
         const std::span<const std::byte> bk = base_cand->key;
         const std::span<const std::byte> dk{
             reinterpret_cast<const std::byte*>(delta_cand->first.data()),
             delta_cand->first.size()};
         choose_delta = delta_key_lt(bk, dk);
      }

      if (choose_delta)
      {
         if (key_out)
            key_out->assign(delta_cand->first.begin(), delta_cand->first.end());
         if (roots_out)
            roots_out->clear();
         if (val_out)
            *val_out = delta_cand->second->value;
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
            if (!delta._entries.contains(ck))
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

      std::optional<std::pair<std::string_view, const Delta::Entry*>> delta_cand;
      auto upper = prefix_successor(to_bytes(prefix));
      auto it    = !upper.empty()
                       ? delta._entries.lower_bound(
                             std::string_view{reinterpret_cast<const char*>(upper.data()), upper.size()})
                       : delta._entries.end();
      while (it != delta._entries.begin())
      {
         --it;
         if (!starts_with_chars(it->first, pfx_v))
            break;
         if (!it->second.tombstone)
         {
            delta_cand.emplace(std::string_view{it->first}, &it->second);
            break;
         }
      }

      if (!base_cand && !delta_cand)
         return false;

      bool choose_delta = !base_cand.has_value();
      if (base_cand && delta_cand)
      {
         const std::span<const std::byte> bk = base_cand->key;
         const std::span<const std::byte> dk{
             reinterpret_cast<const std::byte*>(delta_cand->first.data()),
             delta_cand->first.size()};
         choose_delta = delta_key_lt(bk, dk);
      }

      if (choose_delta)
      {
         if (key_out)
            key_out->assign(delta_cand->first.begin(), delta_cand->first.end());
         if (roots_out)
            roots_out->clear();
         if (val_out)
            *val_out = delta_cand->second->value;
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
      auto&           impl = as_store_impl(_impl);
      std::lock_guard lk{impl.state_mtx};
      ArtRoot         cur_local = impl.local_root;
      impl.persist_roots_locked(std::move(root), std::move(cur_local), urgent);
   }

   ArtRoot WriteSession::get_local_root() const
   {
      auto&           impl = as_store_impl(_impl);
      std::lock_guard lk{impl.state_mtx};
      return impl.local_root;
   }

   void WriteSession::set_local_root(ArtRoot root)
   {
      auto&           impl = as_store_impl(_impl);
      std::lock_guard lk{impl.state_mtx};
      ArtRoot         cur_top = impl.top_root;
      impl.persist_roots_locked(std::move(cur_top), std::move(root), false);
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
      for (const auto& [k, entry] : delta._entries)
      {
         const auto kb = to_bytes(std::span<const char>(k.data(), k.size()));
         if (entry.tombstone)
            root = art.remove(root, kb).first;
         else
            root = art.upsert(root, kb, to_bytes(entry.value), ValueTag::Bytes);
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

   void Store::compact()
   {
      std::lock_guard lk{_impl->state_mtx};
      _impl->compact_locked();
   }
}  // namespace veritrie
