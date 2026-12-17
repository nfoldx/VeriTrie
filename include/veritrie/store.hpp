#pragma once

#include <veritrie/cow_art.hpp>
#include <veritrie/sal.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace veritrie
{
   enum class OpenMode
   {
      Create,
      CreateNew,
      ReadWrite,
      ReadOnly,
      Temporary,
      Trunc,
      Resize,
   };

   enum class SyncPolicy
   {
      None,
      Flush,
      Full,
   };

   struct StoreConfig
   {
      std::size_t segment_bytes             = 32ull * 1024 * 1024;
      SyncPolicy  sync                      = SyncPolicy::None;
      std::size_t default_delta_quota_bytes = 0;  // 0 = unbounded
      std::size_t hot_cache_budget_bytes    = 0;  // 0 = unbounded; >0 spills sealed segments to cold file
      std::size_t auto_compact_bytes        = 0;  // 0 = manual only; >0 checkpoints at threshold, compacts at 4x
   };

   struct DeltaQuotaExceeded : public std::runtime_error
   {
      using std::runtime_error::runtime_error;
   };

   class ReadSession;
   class WriteSession;
   class Store;

   class Delta
   {
     public:
      struct Mark
      {
         std::size_t log_pos   = 0;
         std::size_t arena_pos = 0;
      };

      Delta() = default;
      explicit Delta(std::size_t quota_bytes) noexcept : _quota_bytes(quota_bytes) {}

      void        set_quota_bytes(std::size_t quota_bytes);
      std::size_t quota_bytes() const noexcept { return _quota_bytes; }

      void put(std::span<const char> key, std::span<const char> val);
      void erase(std::span<const char> key);

      bool          empty() const noexcept { return _entries.empty(); }
      std::uint64_t bytes() const noexcept { return _bytes; }

      Mark save();
      void restore(const Mark& mark);
      void commit_all_marks() noexcept;
      void clear() noexcept;

     private:
      struct EntrySlot
      {
         std::uint32_t key_off   = 0;
         std::uint32_t key_len   = 0;
         std::uint32_t val_off   = 0;
         std::uint32_t val_len   = 0;
         bool          tombstone = false;
      };

      struct UndoRecord
      {
         std::uint32_t key_off        = 0;
         std::uint32_t key_len        = 0;
         std::uint32_t prev_val_off   = 0;
         std::uint32_t prev_val_len   = 0;
         bool          had_previous   = false;
         bool          prev_tombstone = false;
         std::uint64_t prev_bytes     = 0;
      };

      std::string_view key_view(const EntrySlot& s) const noexcept
      {
         return {s.key_len > 0 ? (_arena.data() + s.key_off) : "", s.key_len};
      }

      std::string_view val_view(const EntrySlot& s) const noexcept
      {
         return {(!s.tombstone && s.val_len > 0) ? (_arena.data() + s.val_off) : "",
                 s.tombstone ? 0u : s.val_len};
      }

      std::size_t lower_bound_index(std::string_view key) const noexcept;
      bool        contains_key(std::string_view key) const noexcept;
      void        compact_arena_if_needed();

      std::vector<char>       _arena;
      std::vector<EntrySlot>  _entries;
      std::vector<UndoRecord> _undo;
      bool                    _marking     = false;
      std::size_t             _quota_bytes = 0;
      std::uint64_t           _bytes       = 0;

      friend class ReadSession;
      friend class WriteSession;
   };

   class ReadSession
   {
     public:
      virtual ~ReadSession() = default;

      bool get(const ArtRoot&        root,
               std::span<const char> key,
               std::vector<char>*    val,
               std::vector<ArtRoot>* roots = nullptr) const;

      std::optional<std::vector<char>> get(const ArtRoot& root, std::span<const char> key) const;

      bool get(const ArtRoot&        root,
               const Delta&          delta,
               std::span<const char> key,
               std::vector<char>*    val,
               std::vector<ArtRoot>* roots = nullptr) const;

      std::optional<std::vector<char>> get(const ArtRoot&        root,
                                           const Delta&          delta,
                                           std::span<const char> key) const;

      bool get_greater_equal(const ArtRoot&        root,
                             std::span<const char> key,
                             std::size_t           prefix_len,
                             std::vector<char>*    key_out,
                             std::vector<char>*    val_out,
                             std::vector<ArtRoot>* roots_out = nullptr) const;

      bool get_greater_equal(const ArtRoot&        root,
                             const Delta&          delta,
                             std::span<const char> key,
                             std::size_t           prefix_len,
                             std::vector<char>*    key_out,
                             std::vector<char>*    val_out,
                             std::vector<ArtRoot>* roots_out = nullptr) const;

      bool get_less_than(const ArtRoot&        root,
                         std::span<const char> key,
                         std::size_t           prefix_len,
                         std::vector<char>*    key_out,
                         std::vector<char>*    val_out,
                         std::vector<ArtRoot>* roots_out = nullptr) const;

      bool get_less_than(const ArtRoot&        root,
                         const Delta&          delta,
                         std::span<const char> key,
                         std::size_t           prefix_len,
                         std::vector<char>*    key_out,
                         std::vector<char>*    val_out,
                         std::vector<ArtRoot>* roots_out = nullptr) const;

      bool get_max(const ArtRoot&        root,
                   std::span<const char> prefix,
                   std::vector<char>*    key_out,
                   std::vector<char>*    val_out,
                   std::vector<ArtRoot>* roots_out = nullptr) const;

      bool get_max(const ArtRoot&        root,
                   const Delta&          delta,
                   std::span<const char> prefix,
                   std::vector<char>*    key_out,
                   std::vector<char>*    val_out,
                   std::vector<ArtRoot>* roots_out = nullptr) const;

      bool is_empty(const ArtRoot&        root,
                    std::span<const char> lower,
                    std::span<const char> upper) const;

      bool is_equal_weak(const ArtRoot&        a,
                         const ArtRoot&        b,
                         std::span<const char> lower,
                         std::span<const char> upper) const;

      CowArt& art() const noexcept;
      bool    is_slow() const noexcept;
      bool    read_only() const noexcept;

     protected:
      explicit ReadSession(std::shared_ptr<void> impl) noexcept : _impl(std::move(impl)) {}

      std::shared_ptr<void> _impl;
      friend class Store;
   };

   class WriteSession final : public ReadSession
   {
     public:
      ArtRoot get_top_root() const;
      void    set_top_root(ArtRoot root, bool urgent = false);

      ArtRoot get_local_root() const;
      void    set_local_root(ArtRoot root);

      void upsert(ArtRoot& root, std::span<const char> key, std::span<const char> val);
      void upsert_roots(ArtRoot& root, std::span<const char> key, std::span<const ArtRoot> roots);
      void remove(ArtRoot& root, std::span<const char> key);
      void apply(ArtRoot& root, const Delta& delta);

      void splice(ArtRoot&              dst,
                  const ArtRoot&        src,
                  std::span<const char> lower,
                  std::span<const char> upper);

      void require_writable() const;

     private:
      explicit WriteSession(std::shared_ptr<void> impl) noexcept : ReadSession(std::move(impl)) {}
      friend class Store;
   };

   class Store
   {
     public:
      struct Impl;

      explicit Store(const std::filesystem::path& dir,
                     StoreConfig                  cfg  = {},
                     OpenMode                     mode = OpenMode::Create);
      ~Store();

      Store(const Store&)            = delete;
      Store& operator=(const Store&) = delete;
      Store(Store&&) noexcept;
      Store& operator=(Store&&) noexcept;

      std::shared_ptr<Store>        clone() const;
      std::shared_ptr<WriteSession> start_write_session();
      std::shared_ptr<ReadSession>  start_read_session();

      CowArt&                 art() noexcept;
      const CowArt&           art() const noexcept;
      SegmentAllocator&       allocator() noexcept;
      const SegmentAllocator& allocator() const noexcept;

      bool                         is_slow() const noexcept;
      bool                         read_only() const noexcept;
      const std::filesystem::path& directory() const noexcept;
      const StoreConfig&           config() const noexcept;

      std::vector<std::span<const char>> memory_spans() const;
      void                               checkpoint();
      void                               compact();
      std::size_t                        last_recovery_offset() const noexcept;

     private:
      explicit Store(std::shared_ptr<Impl> impl) noexcept : _impl(std::move(impl)) {}
      std::shared_ptr<Impl> _impl;
   };
}  // namespace veritrie
