#pragma once

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace veritrie::detail
{
   // Standard IEEE 802.3 CRC-32 lookup table (polynomial 0xEDB88320).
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

   inline std::uint32_t crc32_ieee(const void*   data,
                                   std::size_t   len,
                                   std::uint32_t seed = 0) noexcept
   {
      const auto*   p   = static_cast<const std::uint8_t*>(data);
      std::uint32_t crc = seed ^ 0xFFFFFFFFu;
      for (std::size_t i = 0; i < len; ++i)
         crc = (crc >> 8) ^ kCrc32Table[(crc ^ p[i]) & 0xFFu];
      return crc ^ 0xFFFFFFFFu;
   }

   inline std::uint32_t crc32_ieee(std::span<const std::byte> data,
                                   std::uint32_t              seed = 0) noexcept
   {
      return crc32_ieee(data.data(), data.size(), seed);
   }

   inline void write_all_fd(int         fd,
                            const void* buf,
                            std::size_t len,
                            const char* context = "FD write failed")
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
            throw std::runtime_error(std::string(context) + ": " + std::strerror(errno));
         }
         p += static_cast<std::size_t>(w);
         rem -= static_cast<std::size_t>(w);
      }
   }
}  // namespace veritrie::detail
