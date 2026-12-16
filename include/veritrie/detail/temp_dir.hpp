#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <unistd.h>

namespace veritrie::detail
{
   /// Thread-safe RAII temporary directory that cleans itself up on scope exit.
   struct ScopedTempDir
   {
      std::filesystem::path path;

      explicit ScopedTempDir(std::string_view tag)
      {
         static std::atomic<std::uint64_t> seq{0};
         path = std::filesystem::temp_directory_path() /
                (std::string(tag) + "_" + std::to_string(::getpid()) + "_" +
                 std::to_string(seq.fetch_add(1, std::memory_order_relaxed) + 1));
         std::filesystem::remove_all(path);
         std::filesystem::create_directories(path);
      }

      ScopedTempDir(const ScopedTempDir&)            = delete;
      ScopedTempDir& operator=(const ScopedTempDir&) = delete;

      ~ScopedTempDir()
      {
         std::error_code ec;
         std::filesystem::remove_all(path, ec);
      }
   };

   inline std::span<const std::byte> bspan(std::string_view sv)
   {
      return {reinterpret_cast<const std::byte*>(sv.data()), sv.size()};
   }

   inline std::string sview(std::span<const std::byte> sp)
   {
      return {reinterpret_cast<const char*>(sp.data()), sp.size()};
   }
}  // namespace veritrie::detail
