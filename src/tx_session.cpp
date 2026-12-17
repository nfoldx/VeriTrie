#include <veritrie/tx_session.hpp>

#include "detail/bytes.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>

namespace veritrie
{
   namespace
   {
      using detail::ByteLess;
      using detail::key_successor;
      using detail::lex_compare;
      using detail::prefix_successor;
      using detail::starts_with;

      class WaveWorkerPool
      {
        public:
         struct Job
         {
            std::atomic<std::size_t>         next{0};
            std::size_t                      total{0};
            std::size_t                      max_participants{1};
            std::atomic<std::size_t>         active_participants{0};
            const std::function<void(std::size_t)>* fn{nullptr};
            std::mutex                       done_mtx{};
            std::condition_variable          done_cv{};
         };

         static WaveWorkerPool& instance()
         {
            static WaveWorkerPool pool;
            return pool;
         }

         void parallel_for(std::size_t                             total,
                           std::size_t                             max_workers,
                           const std::function<void(std::size_t)>& fn)
         {
            if (total == 0)
               return;
            if (max_workers <= 1 || total == 1)
            {
               for (std::size_t i = 0; i < total; ++i)
                  fn(i);
               return;
            }

            Job job;
            job.total            = total;
            job.max_participants = max_workers;
            job.fn               = &fn;
            job.active_participants.store(1, std::memory_order_release);

            {
               std::lock_guard lk{_mtx};
               _jobs.push_back(&job);
            }
            _cv.notify_all();

            while (true)
            {
               const std::size_t k = job.next.fetch_add(1, std::memory_order_relaxed);
               if (k >= total)
                  break;
               fn(k);
            }

            {
               std::lock_guard lk{_mtx};
               auto            it = std::find(_jobs.begin(), _jobs.end(), &job);
               if (it != _jobs.end())
                  _jobs.erase(it);
            }

            {
               std::unique_lock dlk{job.done_mtx};
               job.active_participants.fetch_sub(1, std::memory_order_acq_rel);
               job.done_cv.wait(dlk, [&]() {
                  return job.active_participants.load(std::memory_order_acquire) == 0;
               });
            }
         }

         ~WaveWorkerPool()
         {
            {
               std::lock_guard lk{_mtx};
               _stop = true;
            }
            _cv.notify_all();
            for (auto& w : _workers)
            {
               if (w.joinable())
                  w.join();
            }
         }

        private:
         WaveWorkerPool()
         {
            const std::size_t hw =
                std::min<std::size_t>(16, std::max<std::size_t>(1, std::thread::hardware_concurrency()));
            const std::size_t count = hw > 1 ? (hw - 1) : 1;
            _workers.reserve(count);
            for (std::size_t i = 0; i < count; ++i)
               _workers.emplace_back([this]() { worker_loop(); });
         }

         void worker_loop()
         {
            while (true)
            {
               Job* job = nullptr;
               {
                  std::unique_lock lk{_mtx};
                  _cv.wait(lk, [&]() {
                     if (_stop)
                        return true;
                     for (Job* candidate : _jobs)
                     {
                        if (candidate->next.load(std::memory_order_relaxed) < candidate->total &&
                            candidate->active_participants.load(std::memory_order_relaxed) <
                                candidate->max_participants)
                        {
                           return true;
                        }
                     }
                     return false;
                  });
                  if (_stop)
                     return;
                  for (Job* candidate : _jobs)
                  {
                     if (candidate->next.load(std::memory_order_relaxed) < candidate->total &&
                         candidate->active_participants.load(std::memory_order_relaxed) <
                             candidate->max_participants)
                     {
                        candidate->active_participants.fetch_add(1, std::memory_order_acq_rel);
                        job = candidate;
                        break;
                     }
                  }
               }

               if (!job)
                  continue;

               while (true)
               {
                  const std::size_t k = job->next.fetch_add(1, std::memory_order_relaxed);
                  if (k >= job->total)
                     break;
                  (*job->fn)(k);
               }

               std::lock_guard dlk{job->done_mtx};
               if (job->active_participants.fetch_sub(1, std::memory_order_acq_rel) == 1)
                  job->done_cv.notify_all();
            }
         }

         std::mutex               _mtx;
         std::condition_variable  _cv;
         std::deque<Job*>         _jobs;
         std::vector<std::thread> _workers;
         bool                     _stop = false;
      };

      std::vector<std::byte> key_exact(std::span<const std::byte> k)
      {
         return {k.begin(), k.end()};
      }

      // Compare two upper bounds where empty denotes +infinity
      int upper_compare(std::span<const std::byte> u1, std::span<const std::byte> u2) noexcept
      {
         if (u1.empty() && u2.empty())
            return 0;
         if (u1.empty())
            return 1;
         if (u2.empty())
            return -1;
         return lex_compare(u1, u2);
      }

      // Check whether key `lower` <= upper bound `u` (empty `u` = +infinity)
      bool lower_le_upper(std::span<const std::byte> lower, std::span<const std::byte> u) noexcept
      {
         if (u.empty())
            return true;
         return lex_compare(lower, u) <= 0;
      }

      // Check whether key `lower` < upper bound `u` (empty `u` = +infinity)
      bool lower_lt_upper(std::span<const std::byte> lower, std::span<const std::byte> u) noexcept
      {
         if (u.empty())
            return true;
         return lex_compare(lower, u) < 0;
      }

      // Domain-scoped key encodings for ChangeSet interval tracking:
      //   Top-level keys:  0x00 || key                  (namespace prefix = [0x00], len 1)
      //   Subtree keys:    0x01 || u16_be(|S|) || S || inner_key
      //                    (namespace prefix = [0x01 || u16_be(|S|) || S], len 3 + |S|)
      std::vector<std::byte> encode_top_key(std::span<const std::byte> k)
      {
         std::vector<std::byte> out;
         out.reserve(1 + k.size());
         out.push_back(std::byte{0x00});
         out.insert(out.end(), k.begin(), k.end());
         return out;
      }

      std::vector<std::byte> encode_subtree_ns(std::span<const std::byte> sub_key)
      {
         if (sub_key.size() > 0xFFFFu)
            throw std::invalid_argument("Subtree key exceeds 65535 bytes");
         const auto             slen = static_cast<std::uint16_t>(sub_key.size());
         std::vector<std::byte> out;
         out.reserve(3 + sub_key.size());
         out.push_back(std::byte{0x01});
         out.push_back(static_cast<std::byte>((slen >> 8) & 0xFFu));
         out.push_back(static_cast<std::byte>(slen & 0xFFu));
         out.insert(out.end(), sub_key.begin(), sub_key.end());
         return out;
      }

      std::vector<std::byte> encode_subtree_key(std::span<const std::byte> sub_key,
                                                std::span<const std::byte> inner_key)
      {
         auto out = encode_subtree_ns(sub_key);
         out.insert(out.end(), inner_key.begin(), inner_key.end());
         return out;
      }

      bool in_raw_range(std::span<const std::byte> key,
                        std::span<const std::byte> lower,
                        std::span<const std::byte> upper) noexcept
      {
         if (lex_compare(key, lower) < 0)
            return false;
         if (!upper.empty() && lex_compare(key, upper) >= 0)
            return false;
         return true;
      }

      // Splice [raw_lower, raw_upper) from `src_root` onto `dst_root` (Bytes entries only when
      // `bytes_only == true` so top-level KV splices never clobber Subtree entries).
      ArtRoot splice_raw_range(CowArt&                    art,
                               ArtRoot                    dst_root,
                               const ArtRoot&             src_root,
                               std::span<const std::byte> raw_lower,
                               std::span<const std::byte> raw_upper,
                               bool                       bytes_only)
      {
         if (!bytes_only)
         {
            dst_root = art.remove_range(dst_root, raw_lower, raw_upper);
         }
         else
         {
            std::vector<std::byte> probe(raw_lower.begin(), raw_lower.end());
            while (true)
            {
               auto cand = art.lower_bound(dst_root, probe);
               if (!cand.has_value() || !in_raw_range(cand->key, raw_lower, raw_upper))
                  break;
               auto next_probe = key_successor(cand->key);
               if (cand->tag == ValueTag::Bytes)
                  dst_root = art.remove(dst_root, cand->key).first;
               probe = std::move(next_probe);
            }
         }

         std::vector<std::byte> probe(raw_lower.begin(), raw_lower.end());
         while (true)
         {
            auto cand = art.lower_bound(src_root, probe);
            if (!cand.has_value() || !in_raw_range(cand->key, raw_lower, raw_upper))
               break;
            auto next_probe = key_successor(cand->key);
            if (!bytes_only || cand->tag == ValueTag::Bytes)
               dst_root = art.upsert(dst_root, cand->key, cand->value, cand->tag);
            probe = std::move(next_probe);
         }
         return dst_root;
      }

      // Apply all non-conflicting write intervals recorded in `src_changes` from `src_root` onto `dst_root`.
      ArtRoot splice_tx_writes(CowArt&          art,
                               ArtRoot          dst_root,
                               const ArtRoot&   src_root,
                               const ChangeSet& src_changes)
      {
         for (const auto& rb : src_changes.ranges())
         {
            if (!rb.is_write || rb.lower.empty())
               continue;

            const auto domain = std::to_integer<std::uint8_t>(rb.lower[0]);
            if (domain == 0x00u)
            {
               std::span<const std::byte> raw_lower{rb.lower.data() + 1, rb.lower.size() - 1};
               std::span<const std::byte> raw_upper{};
               if (!rb.upper.empty() && std::to_integer<std::uint8_t>(rb.upper[0]) == 0x00u)
               {
                  raw_upper = std::span<const std::byte>{rb.upper.data() + 1, rb.upper.size() - 1};
               }
               dst_root = splice_raw_range(art, std::move(dst_root), src_root, raw_lower, raw_upper,
                                           /*bytes_only=*/true);
            }
            else if (domain == 0x01u && rb.lower.size() >= 3)
            {
               const std::uint16_t slen =
                   (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(rb.lower[1])) << 8) |
                   static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(rb.lower[2]));
               const std::size_t hdr_len = 3u + slen;
               if (rb.lower.size() < hdr_len)
                  continue;

               std::span<const std::byte> sub_key{rb.lower.data() + 3, slen};
               std::span<const std::byte> ns_prefix{rb.lower.data(), hdr_len};
               std::span<const std::byte> inner_lower{rb.lower.data() + hdr_len,
                                                      rb.lower.size() - hdr_len};
               std::span<const std::byte> inner_upper{};
               if (!rb.upper.empty() && starts_with(rb.upper, ns_prefix))
               {
                  inner_upper = std::span<const std::byte>{rb.upper.data() + hdr_len,
                                                           rb.upper.size() - hdr_len};
               }

               ArtRoot dst_sub = art.get_subtree(dst_root, sub_key).value_or(ArtRoot{});
               ArtRoot src_sub = art.get_subtree(src_root, sub_key).value_or(ArtRoot{});
               dst_sub = splice_raw_range(art, std::move(dst_sub), src_sub, inner_lower,
                                          inner_upper, /*bytes_only=*/false);
               dst_root = art.upsert_subtree(dst_root, sub_key, dst_sub);
            }
         }
         return dst_root;
      }

      // Checks whether any committed write interval in `prior_writes` overlaps any read or write
      // interval in `tx_access`, preserving sequential return values and conditional aborts.
      bool has_conflict_with_writes(std::span<const AccessRange> prior_writes,
                                    const ChangeSet&             tx_access) noexcept
      {
         for (const auto& ra : prior_writes)
         {
            if (!ra.is_write)
               continue;
            for (const auto& rb : tx_access.ranges())
            {
               const auto& max_lower =
                   (lex_compare(ra.lower, rb.lower) >= 0) ? ra.lower : rb.lower;
               const auto& min_upper =
                   (upper_compare(ra.upper, rb.upper) <= 0) ? ra.upper : rb.upper;
               if (lower_lt_upper(max_lower, min_upper))
                  return true;
            }
         }
         return false;
      }
   }  // namespace

   // =========================================================================
   // ChangeSet
   // =========================================================================

   void ChangeSet::on_read(std::span<const std::byte> key)
   {
      _ranges.push_back(AccessRange{
          .lower    = key_exact(key),
          .upper    = key_successor(key),
          .is_write = false,
      });
   }

   void ChangeSet::on_write(std::span<const std::byte> key)
   {
      _ranges.push_back(AccessRange{
          .lower    = key_exact(key),
          .upper    = key_successor(key),
          .is_write = true,
      });
   }

   void ChangeSet::on_greater_equal(std::span<const std::byte> key,
                                    std::size_t                prefix_len,
                                    bool                       found,
                                    std::span<const std::byte> result_key)
   {
      const std::size_t clamped = std::min(prefix_len, key.size());
      _ranges.push_back(AccessRange{
          .lower    = key_exact(key),
          .upper    = found ? key_successor(result_key) : prefix_successor(key.subspan(0, clamped)),
          .is_write = false,
      });
   }

   void ChangeSet::on_less_than(std::span<const std::byte> key,
                                std::size_t                prefix_len,
                                bool                       found,
                                std::span<const std::byte> result_key)
   {
      const std::size_t clamped = std::min(prefix_len, key.size());
      _ranges.push_back(AccessRange{
          .lower    = found ? key_exact(result_key) : key_exact(key.subspan(0, clamped)),
          .upper    = key_exact(key),
          .is_write = false,
      });
   }

   void ChangeSet::on_max(std::span<const std::byte> prefix,
                          bool                       found,
                          std::span<const std::byte> result_key)
   {
      _ranges.push_back(AccessRange{
          .lower    = found ? key_exact(result_key) : key_exact(prefix),
          .upper    = prefix_successor(prefix),
          .is_write = false,
      });
   }

   void ChangeSet::normalize()
   {
      if (_ranges.empty())
         return;

      // Partition by `is_write` (reads first, writes second) and coalesce only ranges sharing
      // the same `is_write` mode. Promoting an adjacent read scan into a write interval would
      // cause 3-way state splicing to overwrite/delete unread keys inside the read scan.
      std::sort(_ranges.begin(), _ranges.end(),
                [](const AccessRange& a, const AccessRange& b)
                {
                   if (a.is_write != b.is_write)
                      return !a.is_write && b.is_write;  // reads first, writes second
                   int c = lex_compare(a.lower, b.lower);
                   if (c != 0)
                      return c < 0;
                   return upper_compare(a.upper, b.upper) < 0;
                });

      std::vector<AccessRange> compacted;
      compacted.reserve(_ranges.size());
      for (auto& r : _ranges)
      {
         // Drop empty intervals [x, x)
         if (!r.upper.empty() && lex_compare(r.lower, r.upper) >= 0)
            continue;

         if (!compacted.empty() && compacted.back().is_write == r.is_write &&
             lower_le_upper(r.lower, compacted.back().upper))
         {
            if (upper_compare(compacted.back().upper, r.upper) < 0)
               compacted.back().upper = std::move(r.upper);
         }
         else
         {
            compacted.push_back(std::move(r));
         }
      }
      _ranges = std::move(compacted);
   }

   void ChangeSet::truncate(std::size_t count)
   {
      if (count < _ranges.size())
         _ranges.resize(count);
   }

   void ChangeSet::append_all(const ChangeSet& other)
   {
      _ranges.insert(_ranges.end(), other._ranges.begin(), other._ranges.end());
   }

   // =========================================================================
   // TxSession + SubtreeHandle
   // =========================================================================

   struct TxSession::Impl
   {
      struct Frame
      {
         ArtRoot                                             top_root;
         std::map<std::vector<std::byte>, ArtRoot, ByteLess> open_subtrees       = {};
         std::set<std::vector<std::byte>, ByteLess>          dirty_subtrees      = {};
         std::size_t                                         changeset_watermark = 0;
         bool                                                frame_dirty         = false;
      };

      CowArt&            art;
      ArtRoot            initial_base;
      std::vector<Frame> frames;
      ChangeSet          changes;
      bool               dirty     = false;
      bool               committed = false;

      Impl(CowArt& a, ArtRoot base) : art(a), initial_base(base)
      {
         frames.push_back(Frame{.top_root = std::move(base), .changeset_watermark = 0});
      }

      Frame&       cur() { return frames.back(); }
      const Frame& cur() const { return frames.back(); }

      ArtRoot& ensure_subtree(std::span<const std::byte> sub_key)
      {
         auto& f = cur();
         if (auto it = f.open_subtrees.find(sub_key); it != f.open_subtrees.end())
            return it->second;

         ArtRoot loaded = art.get_subtree(f.top_root, sub_key).value_or(ArtRoot{});
         auto [ins, _]  = f.open_subtrees.emplace(key_exact(sub_key), std::move(loaded));
         return ins->second;
      }

      const ArtRoot* peek_or_load_subtree(std::span<const std::byte> sub_key,
                                          std::optional<ArtRoot>&    scratch) const
      {
         const auto& f = cur();
         if (auto it = f.open_subtrees.find(sub_key); it != f.open_subtrees.end())
            return &it->second;
         scratch = art.get_subtree(f.top_root, sub_key).value_or(ArtRoot{});
         return &(*scratch);
      }
   };

   SubtreeHandle::SubtreeHandle(TxSession& session, std::vector<std::byte> subtree_key)
       : _session(&session), _subtree_key(std::move(subtree_key))
   {
   }

   std::optional<std::vector<std::byte>> SubtreeHandle::get(std::span<const std::byte> key)
   {
      auto& sub = _session->_impl->ensure_subtree(_subtree_key);
      _session->_impl->changes.on_read(encode_subtree_key(_subtree_key, key));
      return _session->_impl->art.get(sub, key);
   }

   void SubtreeHandle::upsert(std::span<const std::byte> key, std::span<const std::byte> value)
   {
      auto& f   = _session->_impl->cur();
      auto& sub = _session->_impl->ensure_subtree(_subtree_key);
      sub       = _session->_impl->art.upsert(sub, key, value);
      f.dirty_subtrees.insert(_subtree_key);
      f.frame_dirty         = true;
      _session->_impl->dirty = true;
      _session->_impl->changes.on_write(encode_subtree_key(_subtree_key, key));
   }

   bool SubtreeHandle::remove(std::span<const std::byte> key)
   {
      auto& f                = _session->_impl->cur();
      auto& sub              = _session->_impl->ensure_subtree(_subtree_key);
      auto [next_sub, erased] = _session->_impl->art.remove(sub, key);
      sub                     = std::move(next_sub);
      f.dirty_subtrees.insert(_subtree_key);
      f.frame_dirty           = true;
      _session->_impl->dirty   = true;
      _session->_impl->changes.on_write(encode_subtree_key(_subtree_key, key));
      return erased;
   }

   std::optional<KvEntry> SubtreeHandle::lower_bound(std::span<const std::byte> key,
                                                     std::size_t                prefix_len)
   {
      auto& sub         = _session->_impl->ensure_subtree(_subtree_key);
      auto  res         = _session->_impl->art.lower_bound(sub, key, prefix_len);
      auto  scoped_k    = encode_subtree_key(_subtree_key, key);
      auto  ns_len      = 3u + _subtree_key.size();
      auto  scoped_plen = ns_len + std::min(prefix_len, key.size());
      auto  scoped_res  = res.has_value() ? encode_subtree_key(_subtree_key, res->key)
                                          : std::vector<std::byte>{};
      _session->_impl->changes.on_greater_equal(scoped_k, scoped_plen, res.has_value(), scoped_res);
      return res;
   }

   std::optional<KvEntry> SubtreeHandle::less_than(std::span<const std::byte> key,
                                                   std::size_t                prefix_len)
   {
      auto& sub         = _session->_impl->ensure_subtree(_subtree_key);
      auto  res         = _session->_impl->art.less_than(sub, key, prefix_len);
      auto  scoped_k    = encode_subtree_key(_subtree_key, key);
      auto  ns_len      = 3u + _subtree_key.size();
      auto  scoped_plen = ns_len + std::min(prefix_len, key.size());
      auto  scoped_res  = res.has_value() ? encode_subtree_key(_subtree_key, res->key)
                                          : std::vector<std::byte>{};
      _session->_impl->changes.on_less_than(scoped_k, scoped_plen, res.has_value(), scoped_res);
      return res;
   }

   std::optional<KvEntry> SubtreeHandle::max_with_prefix(std::span<const std::byte> prefix)
   {
      auto& sub        = _session->_impl->ensure_subtree(_subtree_key);
      auto  res        = _session->_impl->art.max_with_prefix(sub, prefix);
      auto  scoped_pfx = encode_subtree_key(_subtree_key, prefix);
      auto  scoped_res = res.has_value() ? encode_subtree_key(_subtree_key, res->key)
                                         : std::vector<std::byte>{};
      _session->_impl->changes.on_max(scoped_pfx, res.has_value(), scoped_res);
      return res;
   }

   std::uint64_t SubtreeHandle::count() const
   {
      std::optional<ArtRoot> scratch;
      const ArtRoot*         sub = _session->_impl->peek_or_load_subtree(_subtree_key, scratch);
      _session->_impl->changes.on_max(encode_subtree_ns(_subtree_key), false, {});
      return _session->_impl->art.count(*sub);
   }

   TxSession::TxSession(CowArt& art, ArtRoot base_root)
       : _impl(std::make_unique<Impl>(art, std::move(base_root)))
   {
   }

   TxSession::~TxSession()
   {
      if (!_impl)
         return;
      CowArt*    art          = &_impl->art;
      const bool should_drain = _impl->dirty && !_impl->committed;
      _impl.reset();
      if (should_drain)
         art->drain_garbage(4096);
   }

   std::optional<std::vector<std::byte>> TxSession::get(std::span<const std::byte> key)
   {
      _impl->changes.on_read(encode_top_key(key));
      ValueTag tag = ValueTag::Bytes;
      auto     res = _impl->art.get(_impl->cur().top_root, key, &tag);
      if (!res || tag != ValueTag::Bytes)
         return std::nullopt;
      return res;
   }

   void TxSession::upsert(std::span<const std::byte> key, std::span<const std::byte> value)
   {
      auto& f    = _impl->cur();
      f.top_root = _impl->art.upsert(f.top_root, key, value, ValueTag::Bytes);
      f.frame_dirty = true;
      _impl->dirty  = true;
      _impl->changes.on_write(encode_top_key(key));
   }

   bool TxSession::remove(std::span<const std::byte> key)
   {
      auto& f                   = _impl->cur();
      auto [next_root, removed] = _impl->art.remove(f.top_root, key);
      f.top_root                = std::move(next_root);
      f.frame_dirty             = true;
      _impl->dirty              = true;
      _impl->changes.on_write(encode_top_key(key));
      return removed;
   }

   std::optional<KvEntry> TxSession::lower_bound(std::span<const std::byte> key,
                                                 std::size_t                prefix_len)
   {
      std::vector<std::byte> probe(key.begin(), key.end());
      std::optional<KvEntry> res;
      while (true)
      {
         auto cand = _impl->art.lower_bound(_impl->cur().top_root, probe, prefix_len);
         if (!cand.has_value() || cand->tag == ValueTag::Bytes)
         {
            res = std::move(cand);
            break;
         }
         probe = key_successor(cand->key);
      }
      auto scoped_k    = encode_top_key(key);
      auto scoped_plen = 1u + std::min(prefix_len, key.size());
      auto scoped_res  = res.has_value() ? encode_top_key(res->key) : std::vector<std::byte>{};
      _impl->changes.on_greater_equal(scoped_k, scoped_plen, res.has_value(), scoped_res);
      return res;
   }

   std::optional<KvEntry> TxSession::less_than(std::span<const std::byte> key,
                                               std::size_t                prefix_len)
   {
      std::vector<std::byte> probe(key.begin(), key.end());
      std::optional<KvEntry> res;
      while (true)
      {
         auto cand = _impl->art.less_than(_impl->cur().top_root, probe, prefix_len);
         if (!cand.has_value() || cand->tag == ValueTag::Bytes)
         {
            res = std::move(cand);
            break;
         }
         probe = std::move(cand->key);
      }
      auto scoped_k    = encode_top_key(key);
      auto scoped_plen = 1u + std::min(prefix_len, key.size());
      auto scoped_res  = res.has_value() ? encode_top_key(res->key) : std::vector<std::byte>{};
      _impl->changes.on_less_than(scoped_k, scoped_plen, res.has_value(), scoped_res);
      return res;
   }

   std::optional<KvEntry> TxSession::max_with_prefix(std::span<const std::byte> prefix)
   {
      auto cand = _impl->art.max_with_prefix(_impl->cur().top_root, prefix);
      while (cand.has_value() && cand->tag != ValueTag::Bytes)
      {
         auto prev_probe = std::move(cand->key);
         cand            = _impl->art.less_than(_impl->cur().top_root, prev_probe, 0);
         if (cand.has_value() && !starts_with(cand->key, prefix))
         {
            cand.reset();
            break;
         }
      }
      auto scoped_pfx = encode_top_key(prefix);
      auto scoped_res = cand.has_value() ? encode_top_key(cand->key) : std::vector<std::byte>{};
      _impl->changes.on_max(scoped_pfx, cand.has_value(), scoped_res);
      return cand;
   }

   SubtreeHandle TxSession::open_subtree(std::span<const std::byte> subtree_key)
   {
      _impl->ensure_subtree(subtree_key);
      return SubtreeHandle{*this, key_exact(subtree_key)};
   }

   std::size_t TxSession::frame_depth() const noexcept
   {
      return _impl->frames.size() - 1;
   }

   void TxSession::push_frame()
   {
      Impl::Frame copy         = _impl->cur();
      copy.dirty_subtrees.clear();
      copy.changeset_watermark = _impl->changes.size();
      copy.frame_dirty         = false;
      _impl->frames.push_back(std::move(copy));
   }

   void TxSession::commit_frame()
   {
      if (_impl->frames.size() <= 1)
         throw std::logic_error("Cannot commit_frame() at root transaction depth");

      Impl::Frame child = std::move(_impl->frames.back());
      _impl->frames.pop_back();

      auto& parent         = _impl->cur();
      parent.top_root      = std::move(child.top_root);
      parent.open_subtrees = std::move(child.open_subtrees);
      parent.dirty_subtrees.insert(child.dirty_subtrees.begin(), child.dirty_subtrees.end());
      if (child.frame_dirty)
         parent.frame_dirty = true;
   }

   void TxSession::abort_frame()
   {
      if (_impl->frames.size() <= 1)
         throw std::logic_error("Cannot abort_frame() at root transaction depth");

      const bool        was_dirty = _impl->frames.back().frame_dirty;
      const std::size_t watermark = _impl->frames.back().changeset_watermark;
      _impl->frames.pop_back();
      _impl->changes.truncate(watermark);
      if (was_dirty)
         _impl->art.drain_garbage(256);
   }

   CommittedTx TxSession::commit()
   {
      while (_impl->frames.size() > 1)
         commit_frame();

      auto& root_frame = _impl->frames.front();
      for (const auto& sub_key : root_frame.dirty_subtrees)
      {
         auto it = root_frame.open_subtrees.find(sub_key);
         if (it != root_frame.open_subtrees.end())
         {
            root_frame.top_root =
                _impl->art.upsert_subtree(root_frame.top_root, sub_key, it->second);
         }
      }
      root_frame.dirty_subtrees.clear();
      _impl->changes.normalize();
      _impl->committed = true;

      return CommittedTx{
          .base_root = _impl->initial_base,
          .post_root = root_frame.top_root,
          .changes   = _impl->changes,
      };
   }

   const ChangeSet& TxSession::changes() const noexcept
   {
      return _impl->changes;
   }

   // =========================================================================
   // Commutative 3-Way Merge (merge_transactions)
   // =========================================================================

   MergeResult merge_transactions(CowArt&            art,
                                  const ArtRoot&     base_root,
                                  const CommittedTx& tx_a,
                                  const CommittedTx& tx_b,
                                  Merkleizer*        merkle)
   {
      ChangeSet cs_a = tx_a.changes;
      ChangeSet cs_b = tx_b.changes;
      cs_a.normalize();
      cs_b.normalize();

      // 1. Symmetric conflict detection (Tahrir Mahall al-Niza')
      std::optional<ConflictInfo> earliest_conflict;
      auto                        consider_conflict = [&](ConflictInfo&& cand)
      {
         if (!earliest_conflict.has_value())
         {
            earliest_conflict = std::move(cand);
            return;
         }
         int lc = lex_compare(cand.locus_lower, earliest_conflict->locus_lower);
         if (lc < 0 ||
             (lc == 0 && upper_compare(cand.locus_upper, earliest_conflict->locus_upper) < 0) ||
             (lc == 0 && upper_compare(cand.locus_upper, earliest_conflict->locus_upper) == 0 &&
              static_cast<std::uint8_t>(cand.kind) >
                  static_cast<std::uint8_t>(earliest_conflict->kind)))
         {
            earliest_conflict = std::move(cand);
         }
      };

      for (const auto& ra : cs_a.ranges())
      {
         for (const auto& rb : cs_b.ranges())
         {
            if (!ra.is_write && !rb.is_write)
               continue;

            const auto& max_lower =
                (lex_compare(ra.lower, rb.lower) >= 0) ? ra.lower : rb.lower;
            const auto& min_upper =
                (upper_compare(ra.upper, rb.upper) <= 0) ? ra.upper : rb.upper;

            if (lower_lt_upper(max_lower, min_upper))
            {
               consider_conflict(ConflictInfo{
                   .kind = (ra.is_write && rb.is_write) ? ConflictKind::WriteWrite
                                                        : ConflictKind::ReadWrite,
                   .locus_lower = max_lower,
                   .locus_upper = min_upper,
               });
            }
         }
      }

      if (earliest_conflict.has_value())
      {
         return MergeResult{
             .ok       = false,
             .merged   = {},
             .conflict = std::move(earliest_conflict),
         };
      }

      // 2. Conflict-free 3-way state splice: apply tx_b's write intervals onto tx_a.post_root
      ArtRoot merged = splice_tx_writes(art, tx_a.post_root, tx_b.post_root, cs_b);

      ChangeSet merged_changes = cs_a;
      merged_changes.append_all(cs_b);
      merged_changes.normalize();

      Checksum256 mroot = merkle ? merkle->compute_root(merged) : Checksum256{};
      return MergeResult{
          .ok          = true,
          .merged      = CommittedTx{.base_root = base_root,
                                     .post_root = std::move(merged),
                                     .changes   = std::move(merged_changes)},
          .merkle_root = mroot,
          .conflict    = std::nullopt,
      };
   }

   ParallelBatchResult execute_parallel_batch(CowArt&                       art,
                                              const ArtRoot&                base_root,
                                              std::span<const ParallelTxFn> txs,
                                              ParallelBatchConfig           cfg,
                                              Merkleizer*                   merkle)
   {
      if (txs.empty())
      {
         return ParallelBatchResult{
             .post_root        = base_root,
             .combined_changes = {},
             .merkle_root      = merkle ? merkle->compute_root(base_root) : Checksum256{},
             .stats            = {.total_txs = 0},
         };
      }

      const std::size_t hw = std::thread::hardware_concurrency();
      const std::size_t threads =
          cfg.worker_threads == 0 ? std::clamp<std::size_t>(hw == 0 ? 1 : hw, 1, 8)
                                  : cfg.worker_threads;
      const std::size_t min_win = std::max<std::size_t>(1, threads);
      const std::size_t max_win = std::max<std::size_t>(min_win, threads * 8);
      std::size_t       window =
          std::min<std::size_t>(txs.size(), std::max<std::size_t>(min_win, threads * 4));

      ArtRoot            current_root = base_root;
      ChangeSet          combined_changes;
      ParallelBatchStats stats{.total_txs = txs.size()};

      struct WaveOutcome
      {
         bool               want_commit = false;
         CommittedTx        committed{};
         ChangeSet          aborted_changes{};
         std::exception_ptr err{};
      };

      std::size_t cursor = 0;
      while (cursor < txs.size())
      {
         ++stats.parallel_waves;
         const std::size_t wave_end = std::min(txs.size(), cursor + window);
         const std::size_t wave_len = wave_end - cursor;

         std::vector<WaveOutcome> outcomes(wave_len);

         auto run_one = [&](std::size_t k)
         {
            auto& out = outcomes[k];
            try
            {
               TxSession session{art, current_root};
               try
               {
                  if (txs[cursor + k](session))
                  {
                     out.committed   = session.commit();
                     out.want_commit = true;
                  }
                  else
                  {
                     out.aborted_changes = session.changes();
                     out.aborted_changes.normalize();
                  }
               }
               catch (...)
               {
                  out.err             = std::current_exception();
                  out.aborted_changes = session.changes();
                  out.aborted_changes.normalize();
               }
            }
            catch (...)
            {
               out.err = std::current_exception();
            }
         };

         const std::size_t num_workers = std::min(threads, wave_len);
         WaveWorkerPool::instance().parallel_for(wave_len, num_workers, run_one);

         std::vector<AccessRange> wave_writes;
         std::size_t              retired      = 0;
         bool                     hit_conflict = false;
         bool                     wave_aborted = false;

         for (std::size_t k = 0; k < wave_len; ++k)
         {
            auto& out = outcomes[k];
            if (!wave_writes.empty())
            {
               const ChangeSet& accessed =
                   (out.want_commit && !out.err) ? out.committed.changes : out.aborted_changes;
               if (has_conflict_with_writes(wave_writes, accessed))
               {
                  stats.conflict_reruns += (wave_len - k);
                  if (k <= 1)
                     window = std::max(min_win, window / 2);
                  hit_conflict = true;
                  break;
               }
            }

            ++retired;
            if (out.err)
               std::rethrow_exception(out.err);

            if (!out.want_commit)
            {
               wave_aborted = true;
               ++stats.aborted_txs;
               continue;
            }

            ++stats.committed_txs;
            if (wave_writes.empty())
            {
               current_root = std::move(out.committed.post_root);
            }
            else
            {
               current_root = splice_tx_writes(
                   art, std::move(current_root), out.committed.post_root, out.committed.changes);
            }

            for (const auto& r : out.committed.changes.ranges())
            {
               if (r.is_write)
                  wave_writes.push_back(r);
            }
            combined_changes.append_all(out.committed.changes);
         }

         const bool need_drain = hit_conflict || wave_aborted;
         outcomes.clear();
         if (need_drain)
            art.drain_garbage(1024);

         cursor += retired;
         if (!hit_conflict)
            window = std::min(max_win, window * 2);
      }

      combined_changes.normalize();
      Checksum256 mroot = merkle ? merkle->compute_root(current_root) : Checksum256{};
      return ParallelBatchResult{
          .post_root        = std::move(current_root),
          .combined_changes = std::move(combined_changes),
          .merkle_root      = mroot,
          .stats            = stats,
      };
   }
}  // namespace veritrie
