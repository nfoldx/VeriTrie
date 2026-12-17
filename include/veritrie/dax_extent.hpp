#pragma once

#include <veritrie/cow_art.hpp>
#include <veritrie/proof.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace veritrie
{
   inline constexpr std::size_t   kDaxPageBytes   = 4096;
   inline constexpr std::uint64_t kDaxExtentMagic = 0x4D55414441583032ULL;  // "MUADAX02"

   struct DaxExtentConfig
   {
      std::uint64_t min_finalized_epochs = 100;
      std::size_t   block_target_bytes   = kDaxPageBytes;
      bool          sync_on_create       = true;
   };

   struct alignas(64) DaxExtentSuperblock
   {
      std::uint64_t magic              = kDaxExtentMagic;
      std::uint32_t version            = 2;
      std::uint32_t flags              = 0;
      std::uint64_t epoch_min          = 0;
      std::uint64_t epoch_max          = 0;
      std::uint64_t head_epoch_at_seal = 0;
      std::uint64_t entry_count        = 0;
      std::uint64_t block_count        = 0;
      std::uint64_t data_offset        = kDaxPageBytes;
      std::uint64_t index_offset       = 0;
      std::uint64_t keys_offset        = 0;
      std::uint64_t bloom_offset       = 0;
      std::uint64_t bloom_bits         = 0;
      std::uint64_t file_bytes         = 0;
      std::uint32_t payload_crc32      = 0;
      std::uint32_t header_crc32       = 0;
      Checksum256   merkle_root{};
   };
   static_assert(sizeof(DaxExtentSuperblock) <= kDaxPageBytes);

   // Read-only mmap-backed page-aligned extent snapshot for finalized historical epochs.
   // Preserves canonical CowArt byte ordering, binds an anchored Merkleizer state root, and
   // provides zero-copy slice lookups and bounded linear range scans directly out of mapped pages.
   class DaxExtentView
   {
     public:
      DaxExtentView() = default;
      ~DaxExtentView();

      DaxExtentView(DaxExtentView&& other) noexcept;
      DaxExtentView& operator=(DaxExtentView&& other) noexcept;

      DaxExtentView(const DaxExtentView&)            = delete;
      DaxExtentView& operator=(const DaxExtentView&) = delete;

      // Compacts a finalized snapshot root into an immutable 4 KiB-aligned extent file.
      // Throws std::invalid_argument if epoch_min > epoch_max or current_head_epoch has not
      // advanced at least cfg.min_finalized_epochs (default 100) beyond epoch_max.
      static void compact_from_art(const std::filesystem::path& path,
                                   CowArt&                      art,
                                   const ArtRoot&               root,
                                   std::uint64_t                epoch_min,
                                   std::uint64_t                epoch_max,
                                   std::uint64_t                current_head_epoch,
                                   const DaxExtentConfig&       cfg = {});

      static DaxExtentView open_readonly(const std::filesystem::path& path,
                                         bool                         verify_payload_crc = false);

      // Zero-copy value slice pointing directly into the read-only memory mapping.
      std::optional<std::span<const std::byte>> get_view(
          std::span<const std::byte> key) const noexcept;

      std::optional<std::vector<std::byte>> get(std::span<const std::byte> key) const;

      // Linear ordered scan over [lower_key, upper_key). Empty upper_key denotes +infinity,
      // and limit == 0 denotes unbounded scan until upper_key or visitor returns false.
      std::size_t scan_range(
          std::span<const std::byte>                                       lower_key,
          std::span<const std::byte>                                       upper_key,
          std::size_t                                                      limit,
          const std::function<bool(std::span<const std::byte>,
                                   std::span<const std::byte>)>& visitor) const;

      const DaxExtentSuperblock& superblock() const noexcept { return _sb; }
      const Checksum256&         merkle_root() const noexcept { return _sb.merkle_root; }
      std::size_t                mapped_bytes() const noexcept { return _size; }
      bool                       is_open() const noexcept { return _base != nullptr; }

     private:
      void reset() noexcept;
      bool might_contain(std::span<const std::byte> key) const noexcept;

      int                 _fd   = -1;
      const std::byte*    _base = nullptr;
      std::size_t         _size = 0;
      DaxExtentSuperblock _sb{};
   };

}  // namespace veritrie
