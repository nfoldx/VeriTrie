#include <veritrie/dwal.hpp>

#include "detail/bytes.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <thread>
#include <unistd.h>

namespace veritrie
{
   namespace
   {
      using detail::ByteLess;
      using detail::key_successor;
      using detail::lex_compare;
      using detail::prefix_successor;
      using detail::starts_with;

      // Standard IEEE 802.3 CRC32 lookup table for fast WAL frame integrity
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
            const auto idx = static_cast<std::uint8_t>((crc ^ std::to_integer<std::uint8_t>(b)) & 0xFFu);
            crc            = (crc >> 8) ^ kCrc32Table[idx];
         }
         return ~crc;
      }

      enum class WalOp : std::uint8_t
      {
         Upsert          = 1,
         Remove          = 2,
         FlushCheckpoint = 3,
      };

      constexpr std::uint32_t kWalFrameMagic = 0x4C41574Du;  // "MWAL"

      void write_all_fd(int fd, const void* buf, std::size_t len)
      {
         const auto* p   = static_cast<const std::uint8_t*>(buf);
         std::size_t rem = len;
         while (rem > 0)
         {
            ssize_t w = ::write(fd, p, rem);
            if (w < 0)
            {
               if (errno == EINTR)
                  continue;
               throw std::runtime_error("DWAL write failed");
            }
            p += static_cast<std::size_t>(w);
            rem -= static_cast<std::size_t>(w);
         }
      }

      struct OverlayValue
      {
         bool                   tombstone = false;
         ValueTag               tag       = ValueTag::Bytes;
         std::vector<std::byte> value     = {};
      };

      using OverlayMap = std::map<std::vector<std::byte>, OverlayValue, ByteLess>;

      struct RootSlot
      {
         mutable std::shared_mutex mtx;
         ArtRoot                   base;
         OverlayMap                rw;
         OverlayMap                ro;
         std::uint64_t             rw_epoch       = 1;
         std::uint64_t             ro_epoch       = 0;
         std::uint64_t             flushed_epochs = 0;
         std::uint64_t             wal_replayed   = 0;
      };
   }  // namespace

   // =========================================================================
   // DwalEngine
   // =========================================================================

   struct DwalEngine::Impl
   {
      std::filesystem::path                 wal_dir;
      std::filesystem::path                 wal_path;
      CowArt&                               art;
      DwalConfig                            cfg;
      int                                   wal_fd = -1;
      mutable std::mutex                    wal_write_mtx;
      std::atomic<std::uint64_t>            written_seq{0};
      mutable std::mutex                    sync_mtx;
      mutable std::condition_variable       sync_cv;
      std::uint64_t                         synced_seq      = 0;
      bool                                  sync_in_flight  = false;
      std::size_t                           waiting_syncers = 0;
      std::array<RootSlot, kMaxRoots>       roots;

      Impl(const std::filesystem::path& dir, CowArt& a, DwalConfig c)
          : wal_dir(dir), wal_path(dir / "dwal.log"), art(a), cfg(c)
      {
         std::filesystem::create_directories(wal_dir);
         wal_fd = ::open(wal_path.c_str(), O_CREAT | O_RDWR, 0644);
         if (wal_fd < 0)
            throw std::runtime_error("Failed to open dwal.log");
         replay_wal();
      }

      ~Impl()
      {
         if (wal_fd >= 0)
            ::close(wal_fd);
      }

      void check_root(std::uint16_t root_id) const
      {
         if (root_id >= kMaxRoots)
            throw std::out_of_range("DWAL root_id exceeds kMaxRoots");
      }

      static void encode_wal_frame_into(std::vector<std::byte>&    out,
                                        WalOp                      op,
                                        ValueTag                   tag,
                                        std::uint16_t              root_id,
                                        std::uint64_t              epoch,
                                        std::span<const std::byte> key,
                                        std::span<const std::byte> val)
      {
         const auto        klen     = static_cast<std::uint32_t>(key.size());
         const auto        vlen     = static_cast<std::uint32_t>(val.size());
         const std::size_t body_len = 20u + klen + vlen;
         const std::size_t base     = out.size();
         out.resize(base + 12u + body_len);

         std::byte* frame = out.data() + base;
         std::byte* body  = frame + 12;

         body[0] = static_cast<std::byte>(op);
         body[1] = static_cast<std::byte>(tag);
         std::memcpy(body + 2, &root_id, 2);
         std::memcpy(body + 4, &epoch, 8);
         std::memcpy(body + 12, &klen, 4);
         std::memcpy(body + 16, &vlen, 4);
         if (klen > 0)
            std::memcpy(body + 20, key.data(), klen);
         if (vlen > 0)
            std::memcpy(body + 20 + klen, val.data(), vlen);

         const std::uint32_t magic = kWalFrameMagic;
         const auto          blen  = static_cast<std::uint32_t>(body_len);
         const std::uint32_t crc   = crc32_ieee({body, body_len});

         std::memcpy(frame + 0, &magic, 4);
         std::memcpy(frame + 4, &blen, 4);
         std::memcpy(frame + 8, &crc, 4);
      }

      std::uint64_t append_wal_frame(WalOp                      op,
                                     ValueTag                   tag,
                                     std::uint16_t              root_id,
                                     std::uint64_t              epoch,
                                     std::span<const std::byte> key,
                                     std::span<const std::byte> val)
      {
         std::vector<std::byte> frame;
         encode_wal_frame_into(frame, op, tag, root_id, epoch, key, val);

         std::lock_guard lk{wal_write_mtx};
         write_all_fd(wal_fd, frame.data(), frame.size());
         const std::uint64_t seq = written_seq.load(std::memory_order_relaxed) + 1;
         written_seq.store(seq, std::memory_order_release);
         return seq;
      }

      std::uint64_t append_wal_batch(std::uint16_t                 root_id,
                                     std::uint64_t                 epoch,
                                     std::span<const DwalMutation> mutations)
      {
         std::size_t total_bytes = 0;
         for (const auto& m : mutations)
            total_bytes += 32u + m.key.size() + (m.is_remove ? 0u : m.value.size());

         std::vector<std::byte> buf;
         buf.reserve(total_bytes);
         for (const auto& m : mutations)
         {
            encode_wal_frame_into(buf, m.is_remove ? WalOp::Remove : WalOp::Upsert,
                                  m.is_remove ? ValueTag::Bytes : m.tag, root_id, epoch, m.key,
                                  m.is_remove ? std::span<const std::byte>{} : m.value);
         }

         std::lock_guard lk{wal_write_mtx};
         write_all_fd(wal_fd, buf.data(), buf.size());
         const std::uint64_t seq = written_seq.load(std::memory_order_relaxed) + 1;
         written_seq.store(seq, std::memory_order_release);
         return seq;
      }

      // Leader-follower group-commit barrier running ::fdatasync outside wal_write_mtx
      // and all RootSlot locks so concurrent writers can continue appending frames.
      void sync_to_seq(std::uint64_t target_seq, bool urgent)
      {
         if (target_seq == 0 || wal_fd < 0)
            return;

         std::unique_lock lk{sync_mtx};
         if (synced_seq >= target_seq)
            return;

         ++waiting_syncers;
         while (sync_in_flight && synced_seq < target_seq)
            sync_cv.wait(lk);

         if (synced_seq >= target_seq)
         {
            --waiting_syncers;
            return;
         }

         sync_in_flight = true;
         const std::size_t q = waiting_syncers;
         if (cfg.adaptive_group_commit && !urgent && cfg.max_coalesce_window_us > 0 &&
             q > cfg.coalesce_queue_threshold)
         {
            const auto dwell_us = std::min<std::uint32_t>(cfg.max_coalesce_window_us, 100u);
            lk.unlock();
            std::this_thread::sleep_for(std::chrono::microseconds(dwell_us));
            lk.lock();
         }

         const std::uint64_t flush_upto =
             std::max(target_seq, written_seq.load(std::memory_order_acquire));
         const int fd = wal_fd;
         lk.unlock();

         int sync_err = 0;
         while (::fdatasync(fd) != 0)
         {
            if (errno == EINTR)
               continue;
            sync_err = errno;
            break;
         }

         lk.lock();
         --waiting_syncers;
         sync_in_flight = false;
         if (sync_err == 0)
            synced_seq = std::max(synced_seq, flush_upto);
         sync_cv.notify_all();
         if (sync_err != 0)
            throw std::runtime_error("DWAL fdatasync failed");
      }

      void replay_wal()
      {
         const off_t end_off = ::lseek(wal_fd, 0, SEEK_END);
         if (end_off <= 0)
            return;

         std::vector<std::byte> file_buf(static_cast<std::size_t>(end_off));
         if (::pread(wal_fd, file_buf.data(), file_buf.size(), 0) != end_off)
            throw std::runtime_error("Failed reading dwal.log for recovery");

         struct ParsedRecord
         {
            WalOp                  op{};
            ValueTag               tag{};
            std::uint16_t          root_id = 0;
            std::uint64_t          epoch   = 0;
            std::vector<std::byte> key;
            std::vector<std::byte> val;
         };

         std::vector<ParsedRecord>           records;
         std::array<std::uint64_t, kMaxRoots> max_flushed{};
         std::array<std::uint64_t, kMaxRoots> max_seen{};

         std::size_t valid_off = 0;
         while (valid_off + 12 <= file_buf.size())
         {
            std::uint32_t magic    = 0;
            std::uint32_t body_len = 0;
            std::uint32_t crc      = 0;
            std::memcpy(&magic, file_buf.data() + valid_off, 4);
            std::memcpy(&body_len, file_buf.data() + valid_off + 4, 4);
            std::memcpy(&crc, file_buf.data() + valid_off + 8, 4);

            if (magic != kWalFrameMagic || body_len < 20 ||
                valid_off + 12u + body_len > file_buf.size())
            {
               break;  // Torn or corrupt tail frame
            }

            std::span<const std::byte> body{file_buf.data() + valid_off + 12, body_len};
            if (crc32_ieee(body) != crc)
            {
               break;  // Torn payload checksum mismatch
            }

            const auto    op      = static_cast<WalOp>(std::to_integer<std::uint8_t>(body[0]));
            const auto    tag     = static_cast<ValueTag>(std::to_integer<std::uint8_t>(body[1]));
            std::uint16_t root_id = 0;
            std::uint64_t epoch   = 0;
            std::uint32_t klen    = 0;
            std::uint32_t vlen    = 0;
            std::memcpy(&root_id, body.data() + 2, 2);
            std::memcpy(&epoch, body.data() + 4, 8);
            std::memcpy(&klen, body.data() + 12, 4);
            std::memcpy(&vlen, body.data() + 16, 4);

            if (root_id >= kMaxRoots ||
                std::uint64_t{20} + static_cast<std::uint64_t>(klen) +
                        static_cast<std::uint64_t>(vlen) !=
                    body_len)
               break;

            max_seen[root_id] = std::max(max_seen[root_id], epoch);
            if (op == WalOp::FlushCheckpoint)
            {
               max_flushed[root_id] = std::max(max_flushed[root_id], epoch);
            }
            else
            {
               ParsedRecord rec;
               rec.op      = op;
               rec.tag     = tag;
               rec.root_id = root_id;
               rec.epoch   = epoch;
               rec.key.assign(body.begin() + 20,
                              body.begin() + static_cast<std::ptrdiff_t>(20u + klen));
               rec.val.assign(body.begin() + static_cast<std::ptrdiff_t>(20u + klen),
                              body.begin() + static_cast<std::ptrdiff_t>(20u + klen + vlen));
               records.push_back(std::move(rec));
            }
            valid_off += 12u + body_len;
         }

         if (valid_off < file_buf.size())
         {
            // Repair torn tail frame so future appends start cleanly on frame boundary
            if (::ftruncate(wal_fd, static_cast<off_t>(valid_off)) != 0)
               throw std::runtime_error("Failed truncating torn DWAL tail");
         }
         ::lseek(wal_fd, static_cast<off_t>(valid_off), SEEK_SET);

         for (std::uint16_t r = 0; r < kMaxRoots; ++r)
         {
            roots[r].flushed_epochs = max_flushed[r];
            roots[r].rw_epoch       = std::max(max_flushed[r], max_seen[r]) + 1;
         }

         for (auto& rec : records)
         {
            if (rec.epoch <= max_flushed[rec.root_id])
               continue;

            auto& slot = roots[rec.root_id];
            ++slot.wal_replayed;
            if (rec.op == WalOp::Upsert)
            {
               slot.rw[std::move(rec.key)] = OverlayValue{
                   .tombstone = false,
                   .tag       = rec.tag,
                   .value     = std::move(rec.val),
               };
            }
            else if (rec.op == WalOp::Remove)
            {
               slot.rw[std::move(rec.key)] = OverlayValue{.tombstone = true};
            }
         }
      }

      ArtRoot drain_ro_locked(std::uint16_t root_id, RootSlot& slot, std::uint64_t* out_wal_seq = nullptr)
      {
         if (slot.ro.empty())
            return slot.base;

         ArtRoot cur = slot.base;
         for (const auto& [k, ov] : slot.ro)
         {
            if (ov.tombstone)
            {
               cur = art.remove(cur, k).first;
            }
            else
            {
               cur = art.upsert(cur, k, ov.value, ov.tag);
            }
         }
         slot.base = cur;
         slot.ro.clear();
         if (slot.ro_epoch > slot.flushed_epochs)
         {
            slot.flushed_epochs = slot.ro_epoch;
            const std::uint64_t seq = append_wal_frame(WalOp::FlushCheckpoint, ValueTag::Bytes,
                                                       root_id, slot.flushed_epochs, {}, {});
            if (out_wal_seq)
               *out_wal_seq = std::max(*out_wal_seq, seq);
         }
         slot.ro_epoch = 0;
         return slot.base;
      }
   };

   DwalEngine::DwalEngine(const std::filesystem::path& wal_dir, CowArt& art, DwalConfig cfg)
       : _impl(std::make_unique<Impl>(wal_dir, art, cfg))
   {
   }

   DwalEngine::~DwalEngine() = default;

   void DwalEngine::set_base_root(std::uint16_t root_id, ArtRoot base)
   {
      _impl->check_root(root_id);
      auto&           slot = _impl->roots[root_id];
      std::unique_lock lk{slot.mtx};
      slot.base = std::move(base);
   }

   ArtRoot DwalEngine::base_root(std::uint16_t root_id) const
   {
      _impl->check_root(root_id);
      const auto&     slot = _impl->roots[root_id];
      std::shared_lock lk{slot.mtx};
      return slot.base;
   }

   void DwalEngine::upsert(std::uint16_t              root_id,
                           std::span<const std::byte> key,
                           std::span<const std::byte> value,
                           ValueTag                   tag)
   {
      _impl->check_root(root_id);
      std::uint64_t seq = 0;
      {
         auto&            slot = _impl->roots[root_id];
         std::unique_lock lk{slot.mtx};

         seq = _impl->append_wal_frame(WalOp::Upsert, tag, root_id, slot.rw_epoch, key, value);
         std::vector<std::byte> kvec(key.begin(), key.end());
         slot.rw[std::move(kvec)] = OverlayValue{
             .tombstone = false,
             .tag       = tag,
             .value     = {value.begin(), value.end()},
         };

         if (slot.rw.size() >= _impl->cfg.swap_threshold_ops && slot.ro.empty())
         {
            slot.ro       = std::move(slot.rw);
            slot.rw.clear();
            slot.ro_epoch = slot.rw_epoch++;
         }
      }
      if (_impl->cfg.sync_wal_on_write)
         _impl->sync_to_seq(seq, false);
   }

   void DwalEngine::remove(std::uint16_t root_id, std::span<const std::byte> key)
   {
      _impl->check_root(root_id);
      std::uint64_t seq = 0;
      {
         auto&            slot = _impl->roots[root_id];
         std::unique_lock lk{slot.mtx};

         seq = _impl->append_wal_frame(WalOp::Remove, ValueTag::Bytes, root_id, slot.rw_epoch, key, {});
         std::vector<std::byte> kvec(key.begin(), key.end());
         slot.rw[std::move(kvec)] = OverlayValue{.tombstone = true};

         if (slot.rw.size() >= _impl->cfg.swap_threshold_ops && slot.ro.empty())
         {
            slot.ro       = std::move(slot.rw);
            slot.rw.clear();
            slot.ro_epoch = slot.rw_epoch++;
         }
      }
      if (_impl->cfg.sync_wal_on_write)
         _impl->sync_to_seq(seq, false);
   }

   void DwalEngine::apply_batch(std::uint16_t                 root_id,
                                std::span<const DwalMutation> mutations,
                                bool                          sync,
                                bool                          urgent)
   {
      _impl->check_root(root_id);
      const bool must_sync = sync || urgent || _impl->cfg.sync_wal_on_write;
      if (mutations.empty())
      {
         if (must_sync)
            sync_wal();
         return;
      }

      std::uint64_t seq = 0;
      {
         auto&            slot = _impl->roots[root_id];
         std::unique_lock lk{slot.mtx};

         seq = _impl->append_wal_batch(root_id, slot.rw_epoch, mutations);
         for (const auto& m : mutations)
         {
            std::vector<std::byte> kvec(m.key.begin(), m.key.end());
            if (m.is_remove)
            {
               slot.rw[std::move(kvec)] = OverlayValue{.tombstone = true};
            }
            else
            {
               slot.rw[std::move(kvec)] = OverlayValue{
                   .tombstone = false,
                   .tag       = m.tag,
                   .value     = {m.value.begin(), m.value.end()},
               };
            }
         }

         if (slot.rw.size() >= _impl->cfg.swap_threshold_ops && slot.ro.empty())
         {
            slot.ro       = std::move(slot.rw);
            slot.rw.clear();
            slot.ro_epoch = slot.rw_epoch++;
         }
      }
      if (must_sync)
         _impl->sync_to_seq(seq, urgent);
   }

   void DwalEngine::sync_wal()
   {
      _impl->sync_to_seq(_impl->written_seq.load(std::memory_order_acquire), true);
   }

   bool DwalEngine::swap_rw_to_ro(std::uint16_t root_id)
   {
      _impl->check_root(root_id);
      std::uint64_t wal_seq = 0;
      bool          swapped = false;
      {
         auto&            slot = _impl->roots[root_id];
         std::unique_lock lk{slot.mtx};
         if (slot.rw.empty())
            return false;
         if (!slot.ro.empty())
         {
            _impl->drain_ro_locked(root_id, slot, &wal_seq);
         }
         slot.ro       = std::move(slot.rw);
         slot.rw.clear();
         slot.ro_epoch = slot.rw_epoch++;
         swapped       = true;
      }
      if (wal_seq > 0 && _impl->cfg.sync_wal_on_write)
         _impl->sync_to_seq(wal_seq, false);
      return swapped;
   }

   ArtRoot DwalEngine::flush(std::uint16_t root_id, bool freeze_rw)
   {
      _impl->check_root(root_id);
      std::uint64_t wal_seq = 0;
      ArtRoot       result;
      {
         auto&            slot = _impl->roots[root_id];
         std::unique_lock lk{slot.mtx};

         if (!slot.ro.empty())
            _impl->drain_ro_locked(root_id, slot, &wal_seq);

         if (freeze_rw && !slot.rw.empty())
         {
            slot.ro       = std::move(slot.rw);
            slot.rw.clear();
            slot.ro_epoch = slot.rw_epoch++;
            _impl->drain_ro_locked(root_id, slot, &wal_seq);
         }
         result = slot.base;
      }
      if (wal_seq > 0 && _impl->cfg.sync_wal_on_write)
         _impl->sync_to_seq(wal_seq, false);
      return result;
   }

   void DwalEngine::flush_all()
   {
      for (std::uint16_t r = 0; r < kMaxRoots; ++r)
      {
         flush(r, true);
      }
   }

   std::optional<std::vector<std::byte>> DwalEngine::get(std::uint16_t              root_id,
                                                         std::span<const std::byte> key,
                                                         ValueTag*                  out_tag) const
   {
      _impl->check_root(root_id);
      const auto&      slot = _impl->roots[root_id];
      std::shared_lock lk{slot.mtx};

      if (auto it = slot.rw.find(key); it != slot.rw.end())
      {
         if (it->second.tombstone)
            return std::nullopt;
         if (out_tag)
            *out_tag = it->second.tag;
         return it->second.value;
      }
      if (auto it = slot.ro.find(key); it != slot.ro.end())
      {
         if (it->second.tombstone)
            return std::nullopt;
         if (out_tag)
            *out_tag = it->second.tag;
         return it->second.value;
      }
      return _impl->art.get(slot.base, key, out_tag);
   }

   std::optional<KvEntry> DwalEngine::lower_bound(std::uint16_t              root_id,
                                                  std::span<const std::byte> key,
                                                  std::size_t                prefix_len) const
   {
      _impl->check_root(root_id);
      const auto&      slot = _impl->roots[root_id];
      std::shared_lock lk{slot.mtx};

      const std::size_t          clamped = std::min(prefix_len, key.size());
      std::span<const std::byte> pfx     = prefix_len > 0 ? key.subspan(0, clamped) : std::span<const std::byte>{};

      auto in_pfx = [&](std::span<const std::byte> cand_k) -> bool
      { return prefix_len == 0 || starts_with(cand_k, pfx); };

      std::optional<KvEntry> best;
      auto                   consider = [&](KvEntry&& cand)
      {
         if (!best.has_value() || lex_compare(cand.key, best->key) < 0)
            best = std::move(cand);
      };

      // 1. Active RW overlay
      for (auto it = slot.rw.lower_bound(key); it != slot.rw.end(); ++it)
      {
         if (!in_pfx(it->first))
            break;
         if (!it->second.tombstone)
         {
            consider(KvEntry{.key = it->first, .value = it->second.value, .tag = it->second.tag});
            break;
         }
      }

      // 2. Frozen RO overlay (ignoring keys shadowed in RW)
      for (auto it = slot.ro.lower_bound(key); it != slot.ro.end(); ++it)
      {
         if (!in_pfx(it->first))
            break;
         if (slot.rw.find(it->first) != slot.rw.end())
            continue;
         if (!it->second.tombstone)
         {
            consider(KvEntry{.key = it->first, .value = it->second.value, .tag = it->second.tag});
            break;
         }
      }

      // 3. Persistent CowArt base (advancing past keys shadowed in RW or RO)
      std::vector<std::byte> probe(key.begin(), key.end());
      while (true)
      {
         auto cand = _impl->art.lower_bound(slot.base, probe, prefix_len);
         if (!cand.has_value())
            break;
         if (slot.rw.find(cand->key) == slot.rw.end() && slot.ro.find(cand->key) == slot.ro.end())
         {
            consider(std::move(*cand));
            break;
         }
         probe = key_successor(cand->key);
      }

      return best;
   }

   std::optional<KvEntry> DwalEngine::less_than(std::uint16_t              root_id,
                                                std::span<const std::byte> key,
                                                std::size_t                prefix_len) const
   {
      _impl->check_root(root_id);
      const auto&      slot = _impl->roots[root_id];
      std::shared_lock lk{slot.mtx};

      const std::size_t          clamped = std::min(prefix_len, key.size());
      std::span<const std::byte> pfx     = prefix_len > 0 ? key.subspan(0, clamped) : std::span<const std::byte>{};

      auto in_pfx = [&](std::span<const std::byte> cand_k) -> bool
      { return prefix_len == 0 || starts_with(cand_k, pfx); };

      std::optional<KvEntry> best;
      auto                   consider = [&](KvEntry&& cand)
      {
         if (!best.has_value() || lex_compare(cand.key, best->key) > 0)
            best = std::move(cand);
      };

      // 1. Active RW overlay
      {
         auto it = slot.rw.lower_bound(key);
         while (it != slot.rw.begin())
         {
            --it;
            if (!in_pfx(it->first))
               break;
            if (!it->second.tombstone)
            {
               consider(KvEntry{.key = it->first, .value = it->second.value, .tag = it->second.tag});
               break;
            }
         }
      }

      // 2. Frozen RO overlay
      {
         auto it = slot.ro.lower_bound(key);
         while (it != slot.ro.begin())
         {
            --it;
            if (!in_pfx(it->first))
               break;
            if (slot.rw.find(it->first) != slot.rw.end())
               continue;
            if (!it->second.tombstone)
            {
               consider(KvEntry{.key = it->first, .value = it->second.value, .tag = it->second.tag});
               break;
            }
         }
      }

      // 3. Persistent CowArt base
      std::vector<std::byte> probe(key.begin(), key.end());
      while (true)
      {
         auto cand = _impl->art.less_than(slot.base, probe, prefix_len);
         if (!cand.has_value())
            break;
         if (slot.rw.find(cand->key) == slot.rw.end() && slot.ro.find(cand->key) == slot.ro.end())
         {
            consider(std::move(*cand));
            break;
         }
         probe = std::move(cand->key);
      }

      return best;
   }

   std::optional<KvEntry> DwalEngine::max_with_prefix(std::uint16_t              root_id,
                                                      std::span<const std::byte> prefix) const
   {
      _impl->check_root(root_id);
      const auto&      slot = _impl->roots[root_id];
      std::shared_lock lk{slot.mtx};

      std::vector<std::byte> upper = prefix_successor(prefix);

      std::optional<KvEntry> best;
      auto                   consider = [&](KvEntry&& cand)
      {
         if (!best.has_value() || lex_compare(cand.key, best->key) > 0)
            best = std::move(cand);
      };

      // 1. Active RW overlay
      {
         auto it = upper.empty() ? slot.rw.end() : slot.rw.lower_bound(upper);
         while (it != slot.rw.begin())
         {
            --it;
            if (!starts_with(it->first, prefix))
               break;
            if (!it->second.tombstone)
            {
               consider(KvEntry{.key = it->first, .value = it->second.value, .tag = it->second.tag});
               break;
            }
         }
      }

      // 2. Frozen RO overlay
      {
         auto it = upper.empty() ? slot.ro.end() : slot.ro.lower_bound(upper);
         while (it != slot.ro.begin())
         {
            --it;
            if (!starts_with(it->first, prefix))
               break;
            if (slot.rw.find(it->first) != slot.rw.end())
               continue;
            if (!it->second.tombstone)
            {
               consider(KvEntry{.key = it->first, .value = it->second.value, .tag = it->second.tag});
               break;
            }
         }
      }

      // 3. Persistent CowArt base
      auto cand = _impl->art.max_with_prefix(slot.base, prefix);
      while (cand.has_value())
      {
         if (slot.rw.find(cand->key) == slot.rw.end() && slot.ro.find(cand->key) == slot.ro.end())
         {
            consider(std::move(*cand));
            break;
         }
         std::vector<std::byte> prev_probe = std::move(cand->key);
         cand                              = _impl->art.less_than(slot.base, prev_probe, 0);
         if (cand.has_value() && !starts_with(cand->key, prefix))
            break;
      }

      return best;
   }

   DwalRootStats DwalEngine::root_stats(std::uint16_t root_id) const
   {
      _impl->check_root(root_id);
      const auto&      slot = _impl->roots[root_id];
      std::shared_lock lk{slot.mtx};
      return DwalRootStats{
          .rw_entries     = slot.rw.size(),
          .ro_entries     = slot.ro.size(),
          .flushed_epochs = slot.flushed_epochs,
          .wal_replayed   = slot.wal_replayed,
      };
   }

   std::filesystem::path DwalEngine::wal_file_path() const
   {
      return _impl->wal_path;
   }
}  // namespace veritrie
