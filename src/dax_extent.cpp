#include <veritrie/dax_extent.hpp>

#include "detail/bytes.hpp"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace veritrie
{
   namespace
   {
      struct BlockIndexEntry
      {
         std::uint64_t data_off      = 0;
         std::uint32_t data_len      = 0;
         std::uint32_t entry_count   = 0;
         std::uint32_t first_key_off = 0;
         std::uint32_t first_key_len = 0;
      };
      static_assert(sizeof(BlockIndexEntry) == 24);

      const std::array<std::uint32_t, 256>& make_crc32_table() noexcept
      {
         static const std::array<std::uint32_t, 256> table = []()
         {
            std::array<std::uint32_t, 256> t{};
            for (std::uint32_t i = 0; i < 256; ++i)
            {
               std::uint32_t c = i;
               for (int b = 0; b < 8; ++b)
                  c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
               t[i] = c;
            }
            return t;
         }();
         return table;
      }

      std::uint32_t crc32_ieee(const void* data, std::size_t len, std::uint32_t seed = 0) noexcept
      {
         const auto&       t   = make_crc32_table();
         const auto*       p   = static_cast<const std::uint8_t*>(data);
         std::uint32_t     crc = seed ^ 0xFFFFFFFFu;
         for (std::size_t i = 0; i < len; ++i)
            crc = t[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
         return crc ^ 0xFFFFFFFFu;
      }

      void write_all_fd(int fd, const void* buf, std::size_t n)
      {
         const auto* p = static_cast<const std::byte*>(buf);
         std::size_t off = 0;
         while (off < n)
         {
            const ssize_t w = ::write(fd, p + off, n - off);
            if (w < 0)
            {
               if (errno == EINTR)
                  continue;
               throw std::runtime_error("DAX extent write failed: " +
                                        std::string(std::strerror(errno)));
            }
            off += static_cast<std::size_t>(w);
         }
      }

      std::uint32_t compute_superblock_crc(const DaxExtentSuperblock& sb_in) noexcept
      {
         DaxExtentSuperblock sb = sb_in;
         sb.header_crc32        = 0;
         return crc32_ieee(&sb, sizeof(sb));
      }

      std::pair<std::uint64_t, std::uint64_t> bloom_hashes(
          std::span<const std::byte> key) noexcept
      {
         std::uint64_t h1 = 14695981039346656037ULL;
         std::uint64_t h2 = 0x9E3779B97F4A7C15ULL;
         for (std::byte b : key)
         {
            const auto u = static_cast<std::uint64_t>(b);
            h1 ^= u;
            h1 *= 1099511628211ULL;
            h2 = (h2 << 7) | (h2 >> 57);
            h2 ^= u * 0xBF58476D1CE4E5B9ULL;
         }
         h1 ^= h1 >> 30;
         h1 *= 0xBF58476D1CE4E5B9ULL;
         h2 ^= h2 >> 27;
         h2 *= 0x94D049BB133111EBULL;
         return {h1, h2 | 1ULL};
      }

      std::size_t align_up(std::size_t n, std::size_t align) noexcept
      {
         return ((n + align - 1) / align) * align;
      }

      std::size_t find_start_block(const BlockIndexEntry*     idx_arr,
                                   std::size_t                block_count,
                                   const std::byte*           kblob,
                                   std::span<const std::byte> key) noexcept
      {
         std::size_t lo = 0;
         std::size_t hi = block_count;
         while (lo + 1 < hi)
         {
            const std::size_t          mid = lo + (hi - lo) / 2;
            const auto&                e   = idx_arr[mid];
            std::span<const std::byte> fk{kblob + e.first_key_off, e.first_key_len};
            if (detail::lex_compare(fk, key) <= 0)
               lo = mid;
            else
               hi = mid;
         }
         return lo;
      }
   }  // namespace

   DaxExtentView::~DaxExtentView()
   {
      reset();
   }

   DaxExtentView::DaxExtentView(DaxExtentView&& other) noexcept
       : _fd(other._fd), _base(other._base), _size(other._size), _sb(other._sb)
   {
      other._fd   = -1;
      other._base = nullptr;
      other._size = 0;
      other._sb   = {};
   }

   DaxExtentView& DaxExtentView::operator=(DaxExtentView&& other) noexcept
   {
      if (this != &other)
      {
         reset();
         _fd         = other._fd;
         _base       = other._base;
         _size       = other._size;
         _sb         = other._sb;
         other._fd   = -1;
         other._base = nullptr;
         other._size = 0;
         other._sb   = {};
      }
      return *this;
   }

   void DaxExtentView::reset() noexcept
   {
      if (_base && _size > 0)
         ::munmap(const_cast<std::byte*>(_base), _size);
      if (_fd >= 0)
         ::close(_fd);
      _fd   = -1;
      _base = nullptr;
      _size = 0;
      _sb   = {};
   }

   void DaxExtentView::compact_from_art(const std::filesystem::path& path,
                                        CowArt&                      art,
                                        const ArtRoot&               root,
                                        std::uint64_t                epoch_min,
                                        std::uint64_t                epoch_max,
                                        std::uint64_t                current_head_epoch,
                                        const DaxExtentConfig&       cfg)
   {
      if (epoch_min > epoch_max)
         throw std::invalid_argument("DAX compaction requires epoch_min <= epoch_max");
      if (current_head_epoch < epoch_max ||
          (current_head_epoch - epoch_max) < cfg.min_finalized_epochs)
      {
         throw std::invalid_argument(
             "DAX compaction rejected: epoch range is not yet finalized beyond "
             "min_finalized_epochs");
      }

      std::vector<KvEntry> entries;
      {
         std::vector<std::byte> probe;
         while (true)
         {
            auto next = art.lower_bound(root, probe);
            if (!next)
               break;
            probe = detail::key_successor(next->key);
            entries.push_back(std::move(*next));
         }
      }

      Merkleizer        merkle{art};
      const Checksum256 state_root = merkle.compute_root(root);

      const std::size_t blk_target = std::max<std::size_t>(512, cfg.block_target_bytes);

      struct TempBlock
      {
         std::size_t page_offset = 0;
         std::size_t byte_len    = 0;
         std::size_t first_idx   = 0;
         std::size_t count       = 0;
      };

      std::vector<TempBlock> blocks;
      std::size_t            cur_data_bytes = 0;
      std::size_t            i              = 0;
      while (i < entries.size())
      {
         const std::size_t blk_start_off = cur_data_bytes;
         const std::size_t first_idx     = i;
         std::size_t       blk_used      = 0;
         std::size_t       blk_cnt       = 0;
         while (i < entries.size())
         {
            const auto&       e   = entries[i];
            const std::size_t rec = 8u + e.key.size() + e.value.size();
            if (blk_cnt > 0 && blk_used + rec > blk_target)
               break;
            blk_used += rec;
            ++blk_cnt;
            ++i;
            if (blk_used >= blk_target)
               break;
         }
         const std::size_t padded_blk = align_up(blk_used, kDaxPageBytes);
         blocks.push_back(TempBlock{
             .page_offset = blk_start_off,
             .byte_len    = blk_used,
             .first_idx   = first_idx,
             .count       = blk_cnt,
         });
         cur_data_bytes += padded_blk;
      }

      const std::size_t data_offset  = kDaxPageBytes;
      const std::size_t index_offset = data_offset + cur_data_bytes;
      const std::size_t index_bytes  = blocks.size() * sizeof(BlockIndexEntry);

      std::vector<std::byte>       first_keys_blob;
      std::vector<BlockIndexEntry> index_entries;
      index_entries.reserve(blocks.size());
      for (const auto& b : blocks)
      {
         const auto& fk = entries[b.first_idx].key;
         index_entries.push_back(BlockIndexEntry{
             .data_off      = static_cast<std::uint64_t>(data_offset + b.page_offset),
             .data_len      = static_cast<std::uint32_t>(b.byte_len),
             .entry_count   = static_cast<std::uint32_t>(b.count),
             .first_key_off = static_cast<std::uint32_t>(first_keys_blob.size()),
             .first_key_len = static_cast<std::uint32_t>(fk.size()),
         });
         first_keys_blob.insert(first_keys_blob.end(), fk.begin(), fk.end());
      }

      const std::size_t keys_offset  = align_up(index_offset + index_bytes, 64);
      const std::size_t bloom_offset = align_up(keys_offset + first_keys_blob.size(), 64);
      const std::size_t bloom_bits =
          std::max<std::size_t>(4096, align_up(std::max<std::size_t>(entries.size(), 1) * 10, 64));
      const std::size_t bloom_bytes = bloom_bits / 8;
      const std::size_t file_bytes  = align_up(bloom_offset + bloom_bytes, kDaxPageBytes);

      std::vector<std::byte> image(file_bytes, std::byte{0});

      for (const auto& b : blocks)
      {
         std::byte* p = image.data() + data_offset + b.page_offset;
         for (std::size_t j = 0; j < b.count; ++j)
         {
            const auto&         e    = entries[b.first_idx + j];
            const auto          klen = static_cast<std::uint32_t>(e.key.size());
            const auto          vlen = static_cast<std::uint32_t>(e.value.size());
            std::memcpy(p + 0, &klen, sizeof(klen));
            std::memcpy(p + 4, &vlen, sizeof(vlen));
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
      }

      if (!index_entries.empty())
         std::memcpy(image.data() + index_offset, index_entries.data(), index_bytes);
      if (!first_keys_blob.empty())
         std::memcpy(image.data() + keys_offset, first_keys_blob.data(), first_keys_blob.size());

      auto* bloom_ptr = reinterpret_cast<std::uint8_t*>(image.data() + bloom_offset);
      for (const auto& e : entries)
      {
         const auto [h1, h2] = bloom_hashes(e.key);
         for (int probe = 0; probe < 4; ++probe)
         {
            const std::size_t bit =
                (h1 + static_cast<std::uint64_t>(probe) * h2) % bloom_bits;
            bloom_ptr[bit >> 3] |= static_cast<std::uint8_t>(1u << (bit & 7));
         }
      }

      DaxExtentSuperblock sb{};
      sb.magic              = kDaxExtentMagic;
      sb.version            = 2;
      sb.epoch_min          = epoch_min;
      sb.epoch_max          = epoch_max;
      sb.head_epoch_at_seal = current_head_epoch;
      sb.entry_count        = entries.size();
      sb.block_count        = blocks.size();
      sb.data_offset        = data_offset;
      sb.index_offset       = index_offset;
      sb.keys_offset        = keys_offset;
      sb.bloom_offset       = bloom_offset;
      sb.bloom_bits         = bloom_bits;
      sb.file_bytes         = file_bytes;
      sb.payload_crc32      = crc32_ieee(image.data() + data_offset, file_bytes - data_offset);
      sb.merkle_root        = state_root;
      sb.header_crc32       = compute_superblock_crc(sb);
      std::memcpy(image.data(), &sb, sizeof(sb));

      if (path.has_parent_path())
         std::filesystem::create_directories(path.parent_path());

      std::ostringstream tmp_name;
      tmp_name << path.string() << ".tmp." << ::getpid() << "."
               << std::hash<std::thread::id>{}(std::this_thread::get_id());
      const std::filesystem::path tmp_path{tmp_name.str()};

      const int fd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
      if (fd < 0)
         throw std::runtime_error("Failed creating DAX extent file: " + path.string());
      try
      {
         (void)::posix_fallocate(fd, 0, static_cast<off_t>(file_bytes));
         write_all_fd(fd, image.data(), image.size());
         if (cfg.sync_on_create && ::fdatasync(fd) != 0)
            throw std::runtime_error("Failed syncing DAX extent file");
      }
      catch (...)
      {
         ::close(fd);
         std::error_code ec;
         std::filesystem::remove(tmp_path, ec);
         throw;
      }
      ::close(fd);
      std::filesystem::rename(tmp_path, path);
   }

   DaxExtentView DaxExtentView::open_readonly(const std::filesystem::path& path,
                                              bool                         verify_payload_crc)
   {
      const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
      if (fd < 0)
         throw std::runtime_error("Failed opening DAX extent read-only: " + path.string());

      struct stat st{};
      if (::fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(kDaxPageBytes))
      {
         ::close(fd);
         throw std::runtime_error("Invalid DAX extent file size");
      }
      const auto file_sz = static_cast<std::size_t>(st.st_size);

      void* mapped = MAP_FAILED;
#if defined(MAP_SHARED_VALIDATE) && defined(MAP_SYNC)
      mapped = ::mmap(nullptr, file_sz, PROT_READ, MAP_SHARED_VALIDATE | MAP_SYNC, fd, 0);
      if (mapped == MAP_FAILED)
#endif
      {
         mapped = ::mmap(nullptr, file_sz, PROT_READ, MAP_SHARED, fd, 0);
      }
      if (mapped == MAP_FAILED)
      {
         ::close(fd);
         throw std::runtime_error("mmap failed on DAX extent: " + path.string());
      }
      ::madvise(mapped, file_sz, MADV_NORMAL);

      DaxExtentView view;
      view._fd   = fd;
      view._base = static_cast<const std::byte*>(mapped);
      view._size = file_sz;
      std::memcpy(&view._sb, view._base, sizeof(view._sb));

      if (view._sb.magic != kDaxExtentMagic || view._sb.version != 2)
         throw std::runtime_error("Invalid DAX extent superblock magic/version");
      if (view._sb.file_bytes != file_sz || view._sb.data_offset != kDaxPageBytes ||
          view._sb.index_offset < view._sb.data_offset ||
          view._sb.keys_offset < view._sb.index_offset ||
          view._sb.bloom_offset < view._sb.keys_offset ||
          view._sb.bloom_offset + (view._sb.bloom_bits / 8) > file_sz ||
          view._sb.bloom_bits == 0)
      {
         throw std::runtime_error("Corrupt DAX extent offset bounds");
      }
      if (view._sb.header_crc32 != compute_superblock_crc(view._sb))
         throw std::runtime_error("DAX extent header CRC mismatch");
      if (verify_payload_crc)
      {
         const std::uint32_t actual =
             crc32_ieee(view._base + view._sb.data_offset, file_sz - view._sb.data_offset);
         if (actual != view._sb.payload_crc32)
            throw std::runtime_error("DAX extent payload CRC mismatch");
      }

      return view;
   }

   bool DaxExtentView::might_contain(std::span<const std::byte> key) const noexcept
   {
      if (!_base || _sb.bloom_bits == 0)
         return false;
      const auto* bloom    = reinterpret_cast<const std::uint8_t*>(_base + _sb.bloom_offset);
      const auto [h1, h2]  = bloom_hashes(key);
      for (int probe = 0; probe < 4; ++probe)
      {
         const std::size_t bit =
             (h1 + static_cast<std::uint64_t>(probe) * h2) % _sb.bloom_bits;
         if ((bloom[bit >> 3] & static_cast<std::uint8_t>(1u << (bit & 7))) == 0)
            return false;
      }
      return true;
   }

   std::optional<std::span<const std::byte>> DaxExtentView::get_view(
       std::span<const std::byte> key) const noexcept
   {
      if (!_base || _sb.block_count == 0 || !might_contain(key))
         return std::nullopt;

      const auto*      idx_arr = reinterpret_cast<const BlockIndexEntry*>(_base + _sb.index_offset);
      const std::byte* kblob   = _base + _sb.keys_offset;

      const std::size_t lo =
          find_start_block(idx_arr, static_cast<std::size_t>(_sb.block_count), kblob, key);
      const auto&                blk = idx_arr[lo];
      std::span<const std::byte> first_k{kblob + blk.first_key_off, blk.first_key_len};
      if (detail::lex_compare(key, first_k) < 0)
         return std::nullopt;

      const std::byte* p = _base + blk.data_off;
      for (std::uint32_t j = 0; j < blk.entry_count; ++j)
      {
         std::uint32_t klen = 0;
         std::uint32_t vlen = 0;
         std::memcpy(&klen, p + 0, sizeof(klen));
         std::memcpy(&vlen, p + 4, sizeof(vlen));
         p += 8;
         std::span<const std::byte> ek{p, klen};
         const int                  cmp = detail::lex_compare(ek, key);
         if (cmp == 0)
            return std::span<const std::byte>{p + klen, vlen};
         if (cmp > 0)
            return std::nullopt;
         p += klen + vlen;
      }
      return std::nullopt;
   }

   std::optional<std::vector<std::byte>> DaxExtentView::get(std::span<const std::byte> key) const
   {
      auto v = get_view(key);
      if (!v)
         return std::nullopt;
      return std::vector<std::byte>(v->begin(), v->end());
   }

   std::size_t DaxExtentView::scan_range(
       std::span<const std::byte>                                       lower_key,
       std::span<const std::byte>                                       upper_key,
       std::size_t                                                      limit,
       const std::function<bool(std::span<const std::byte>,
                                std::span<const std::byte>)>& visitor) const
   {
      if (!_base || _sb.block_count == 0)
         return 0;

      const auto*      idx_arr = reinterpret_cast<const BlockIndexEntry*>(_base + _sb.index_offset);
      const std::byte* kblob   = _base + _sb.keys_offset;

      const std::size_t start_blk =
          find_start_block(idx_arr, static_cast<std::size_t>(_sb.block_count), kblob, lower_key);

      std::size_t emitted = 0;
      for (std::size_t b = start_blk; b < static_cast<std::size_t>(_sb.block_count); ++b)
      {
         const auto&      blk = idx_arr[b];
         const std::byte* p   = _base + blk.data_off;
         for (std::uint32_t j = 0; j < blk.entry_count; ++j)
         {
            std::uint32_t klen = 0;
            std::uint32_t vlen = 0;
            std::memcpy(&klen, p + 0, sizeof(klen));
            std::memcpy(&vlen, p + 4, sizeof(vlen));
            p += 8;
            std::span<const std::byte> ek{p, klen};
            std::span<const std::byte> ev{p + klen, vlen};
            p += klen + vlen;

            if (detail::lex_compare(ek, lower_key) < 0)
               continue;
            if (!upper_key.empty() && detail::lex_compare(ek, upper_key) >= 0)
               return emitted;
            if (!visitor(ek, ev))
               return emitted;
            ++emitted;
            if (limit > 0 && emitted >= limit)
               return emitted;
         }
      }
      return emitted;
   }
}  // namespace veritrie
