#include <veritrie/realtime_bus.hpp>
#include <veritrie/live_sql.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <deque>
#include <mutex>
#include <unordered_map>

namespace veritrie
{
   namespace
   {
      bool is_valid_slug_char(char c, bool allow_underscore) noexcept
      {
         const auto uc = static_cast<unsigned char>(c);
         if (std::isalnum(uc) || c == '-')
            return true;
         return allow_underscore && c == '_';
      }

      bool is_valid_service_slug(std::string_view s) noexcept
      {
         if (s.empty() || s.size() > 64)
            return false;
         if (!std::isalnum(static_cast<unsigned char>(s.front())))
            return false;
         for (char c : s)
         {
            if (!is_valid_slug_char(c, false))
               return false;
         }
         return true;
      }

      bool is_valid_method_name(std::string_view s) noexcept
      {
         if (s.empty() || s.size() > 128)
            return false;
         if (!std::isalpha(static_cast<unsigned char>(s.front())) && s.front() != '_')
            return false;
         for (char c : s)
         {
            if (!is_valid_slug_char(c, true) && c != '\'')
               return false;
         }
         return true;
      }

      bool is_valid_table_ident(std::string_view s) noexcept
      {
         if (s.empty() || s.size() > 128)
            return false;
         const auto first = static_cast<unsigned char>(s.front());
         if (!std::isalpha(first) && s.front() != '_')
            return false;
         for (char c : s)
         {
            const auto uc = static_cast<unsigned char>(c);
            if (!std::isalnum(uc) && c != '_')
               return false;
         }
         return true;
      }

      std::string url_decode(std::string_view input)
      {
         std::string out;
         out.reserve(input.size());
         auto hex_val = [](char c) -> int
         {
            if (c >= '0' && c <= '9')
               return c - '0';
            if (c >= 'a' && c <= 'f')
               return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F')
               return 10 + (c - 'A');
            return -1;
         };
         for (std::size_t i = 0; i < input.size(); ++i)
         {
            if (input[i] == '%' && i + 2 < input.size())
            {
               int hi = hex_val(input[i + 1]);
               int lo = hex_val(input[i + 2]);
               if (hi >= 0 && lo >= 0)
               {
                  out.push_back(static_cast<char>((hi << 4) | lo));
                  i += 2;
                  continue;
               }
            }
            else if (input[i] == '+')
            {
               out.push_back(' ');
               continue;
            }
            out.push_back(input[i]);
         }
         return out;
      }

      std::string json_escape(std::string_view s)
      {
         std::string out;
         out.reserve(s.size() + 8);
         for (char c : s)
         {
            switch (c)
            {
               case '"':
                  out += "\\\"";
                  break;
               case '\\':
                  out += "\\\\";
                  break;
               case '\n':
                  out += "\\n";
                  break;
               case '\r':
                  out += "\\r";
                  break;
               case '\t':
                  out += "\\t";
                  break;
               default:
                  if (static_cast<unsigned char>(c) < 0x20)
                  {
                     static constexpr char kHex[] = "0123456789abcdef";
                     out += "\\u00";
                     out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0x0f]);
                     out.push_back(kHex[static_cast<unsigned char>(c) & 0x0f]);
                  }
                  else
                  {
                     out.push_back(c);
                  }
                  break;
            }
         }
         return out;
      }

      int compare_bytes(std::span<const std::byte> a, std::span<const std::byte> b) noexcept
      {
         const std::size_t n = std::min(a.size(), b.size());
         for (std::size_t i = 0; i < n; ++i)
         {
            const auto ba = static_cast<unsigned char>(a[i]);
            const auto bb = static_cast<unsigned char>(b[i]);
            if (ba != bb)
               return ba < bb ? -1 : 1;
         }
         if (a.size() == b.size())
            return 0;
         return a.size() < b.size() ? -1 : 1;
      }

      // Computes exclusive upper bound for a byte prefix (empty vector denotes +infinity).
      std::vector<std::byte> prefix_upper_bound(std::span<const std::byte> prefix)
      {
         std::vector<std::byte> upper(prefix.begin(), prefix.end());
         while (!upper.empty())
         {
            auto v = static_cast<unsigned char>(upper.back());
            if (v < 0xff)
            {
               upper.back() = static_cast<std::byte>(v + 1);
               return upper;
            }
            upper.pop_back();
         }
         return {};  // +infinity
      }

      bool changeset_matches_prefix(const ChangeSet&           changes,
                                    std::span<const std::byte> prefix) noexcept
      {
         for (const auto& range : changes.ranges())
         {
            if (range.is_write && range_overlaps_prefix(range, prefix))
               return true;
         }
         return false;
      }

      bool filter_matches_commit(const SubscriptionFilter& filter,
                                 std::string_view          service,
                                 std::string_view          table,
                                 const ChangeSet&          writes) noexcept
      {
         if (filter.service != service)
            return false;
         if (filter.table == table)
            return changeset_matches_prefix(writes, filter.key_prefix);
         for (const auto& extra : filter.additional_tables)
         {
            if (extra == table)
               return true;
         }
         return false;
      }

      std::optional<std::uint64_t> parse_u64(std::string_view s) noexcept
      {
         if (s.empty())
            return std::nullopt;
         std::uint64_t value = 0;
         auto [ptr, ec]      = std::from_chars(s.data(), s.data() + s.size(), value);
         if (ec != std::errc{} || ptr != s.data() + s.size())
            return std::nullopt;
         return value;
      }
   }  // namespace

   bool range_overlaps_prefix(const AccessRange&         range,
                              std::span<const std::byte> prefix) noexcept
   {
      if (!range.is_write)
         return false;
      if (prefix.empty())
         return true;

      // Range is [range.lower, range.upper) (empty upper = +inf).
      // Prefix interval is [prefix, prefix_upper) (empty prefix_upper = +inf).
      if (!range.upper.empty() && compare_bytes(range.upper, prefix) <= 0)
         return false;

      auto p_upper = prefix_upper_bound(prefix);
      if (!p_upper.empty() && compare_bytes(range.lower, p_upper) >= 0)
         return false;

      return true;
   }

   std::optional<ActionGatewayRoute> parse_action_gateway_path(std::string_view target)
   {
      // Strip optional query string
      if (auto q = target.find('?'); q != std::string_view::npos)
         target = target.substr(0, q);

      constexpr std::string_view kPrefix = "/api/";
      if (!target.starts_with(kPrefix))
         return std::nullopt;

      auto rest        = target.substr(kPrefix.size());
      auto slash_after = rest.find('/');
      if (slash_after == std::string_view::npos)
         return std::nullopt;

      auto service = rest.substr(0, slash_after);
      rest         = rest.substr(slash_after);

      constexpr std::string_view kActionSegment = "/action/";
      if (!rest.starts_with(kActionSegment))
         return std::nullopt;

      auto method = rest.substr(kActionSegment.size());
      if (method.find('/') != std::string_view::npos)
         return std::nullopt;

      if (!is_valid_service_slug(service) || !is_valid_method_name(method))
         return std::nullopt;

      return ActionGatewayRoute{std::string(service), std::string(method)};
   }

   std::optional<SubscriptionFilter> parse_realtime_query(
       std::string_view             target,
       std::optional<std::uint64_t> header_last_event_id)
   {
      auto path  = target;
      auto query = std::string_view{};
      if (auto q = target.find('?'); q != std::string_view::npos)
      {
         path  = target.substr(0, q);
         query = target.substr(q + 1);
      }

      if (path != "/events/sse" && path != "/events")
         return std::nullopt;

      SubscriptionFilter filter;
      filter.last_event_id = header_last_event_id;
      std::vector<std::string> requested_tables;

      std::size_t pos = 0;
      while (pos < query.size())
      {
         auto amp  = query.find('&', pos);
         auto pair = query.substr(pos, amp == std::string_view::npos ? query.size() - pos : amp - pos);
         pos       = (amp == std::string_view::npos) ? query.size() : amp + 1;
         if (pair.empty())
            continue;

         auto eq  = pair.find('=');
         auto key = url_decode(eq == std::string_view::npos ? pair : pair.substr(0, eq));
         auto val = url_decode(eq == std::string_view::npos ? std::string_view{} : pair.substr(eq + 1));

         if (key == "service")
         {
            filter.service = std::move(val);
         }
         else if (key == "table")
         {
            filter.table = std::move(val);
         }
         else if (key == "sql")
         {
            filter.sql = std::move(val);
         }
         else if (key == "tables")
         {
            std::size_t tpos = 0;
            while (tpos < val.size())
            {
               auto comma = val.find(',', tpos);
               auto item  = std::string_view(val).substr(
                   tpos, comma == std::string_view::npos ? val.size() - tpos : comma - tpos);
               tpos = (comma == std::string_view::npos) ? val.size() : comma + 1;
               if (item.empty())
                  continue;
               if (!is_valid_table_ident(item))
                  return std::nullopt;
               requested_tables.emplace_back(item);
            }
         }
         else if (key == "prefix")
         {
            filter.key_prefix.resize(val.size());
            for (std::size_t i = 0; i < val.size(); ++i)
               filter.key_prefix[i] = static_cast<std::byte>(val[i]);
         }
         else if (key == "lastEventId")
         {
            if (auto parsed = parse_u64(val))
               filter.last_event_id = *parsed;
            else
               return std::nullopt;
         }
         else if (key == "includeProof")
         {
            filter.include_proof = (val == "1" || val == "true");
         }
      }

      if (!filter.sql.empty())
      {
         auto parsed_sql = parse_live_sql(filter.sql);
         if (!parsed_sql.query.has_value())
            return std::nullopt;
         const auto& q = *parsed_sql.query;
         if (filter.table.empty())
            filter.table = q.source_name;
         else if (filter.table != q.source_name)
            return std::nullopt;

         for (const auto& j : q.joins)
         {
            if (j.table != filter.table &&
                std::find(filter.additional_tables.begin(), filter.additional_tables.end(),
                          j.table) == filter.additional_tables.end())
            {
               filter.additional_tables.push_back(j.table);
            }
         }
      }

      for (const auto& t : requested_tables)
      {
         if (filter.table.empty())
         {
            filter.table = t;
         }
         else if (t != filter.table &&
                  std::find(filter.additional_tables.begin(), filter.additional_tables.end(), t) ==
                      filter.additional_tables.end())
         {
            filter.additional_tables.push_back(t);
         }
      }

      if (!is_valid_service_slug(filter.service) || filter.table.empty())
         return std::nullopt;

      return filter;
   }

   std::string format_ws_frame(const TableChangeEvent& event, bool include_proof)
   {
      std::string out;
      out.reserve(192 + (include_proof ? event.proof_json.size() : 0));
      out += "{\"event\":\"tableUpdate\",\"seqId\":";
      out += std::to_string(event.seq_id);
      out += ",\"blockNum\":";
      out += std::to_string(event.block_num);
      out += ",\"service\":\"";
      out += json_escape(event.service);
      out += "\",\"table\":\"";
      out += json_escape(event.table);
      out += "\",\"writtenRanges\":";
      out += std::to_string(event.written_ranges);
      if (!event.state_root_hex.empty())
      {
         out += ",\"stateRootHex\":\"";
         out += json_escape(event.state_root_hex);
         out += "\"";
      }
      if (include_proof && !event.proof_json.empty())
      {
         out += ",\"merkleProof\":";
         out += event.proof_json;
      }
      out += "}";
      return out;
   }

   std::string format_sse_frame(const TableChangeEvent& event, bool include_proof)
   {
      std::string payload = format_ws_frame(event, include_proof);
      std::string out;
      out.reserve(payload.size() + 48);
      out += "id: ";
      out += std::to_string(event.seq_id);
      out += "\nevent: tableUpdate\ndata: ";
      out += payload;
      out += "\n\n";
      return out;
   }

   std::string format_action_revert_json(std::string_view service,
                                         std::string_view method,
                                         std::string_view reason)
   {
      std::string out;
      out.reserve(128 + service.size() + method.size() + reason.size());
      out += "{\"ok\":false,\"status\":422,\"code\":\"ACTION_REVERTED\",\"service\":\"";
      out += json_escape(service);
      out += "\",\"method\":\"";
      out += json_escape(method);
      out += "\",\"error\":\"";
      out += json_escape(reason);
      out += "\"}";
      return out;
   }

   SubscriptionHandle::SubscriptionHandle(std::weak_ptr<RealtimeEventBus> bus,
                                          std::uint64_t                   id) noexcept
       : _bus(std::move(bus)), _id(id)
   {
   }

   SubscriptionHandle::~SubscriptionHandle()
   {
      cancel();
   }

   SubscriptionHandle::SubscriptionHandle(SubscriptionHandle&& other) noexcept
       : _bus(std::move(other._bus)), _id(other._id)
   {
      other._id = 0;
   }

   SubscriptionHandle& SubscriptionHandle::operator=(SubscriptionHandle&& other) noexcept
   {
      if (this != &other)
      {
         cancel();
         _bus      = std::move(other._bus);
         _id       = other._id;
         other._id = 0;
      }
      return *this;
   }

   void SubscriptionHandle::cancel()
   {
      if (_id != 0)
      {
         if (auto locked = _bus.lock())
            locked->unsubscribe(_id);
         _id = 0;
      }
   }

   struct RealtimeEventBus::Impl
   {
      struct Subscriber
      {
         std::uint64_t      id = 0;
         SubscriptionFilter filter;
         Callback           callback;
      };

      struct HistoryEntry
      {
         TableChangeEvent event;
         ChangeSet        writes;
      };

      explicit Impl(std::size_t cap) : max_history(std::max<std::size_t>(1, cap)) {}

      mutable std::mutex                      mutex;
      std::size_t                             max_history    = 1024;
      std::uint64_t                           next_sub_id    = 1;
      std::uint64_t                           next_seq_id    = 1;
      std::unordered_map<std::uint64_t, Subscriber> subscribers;
      std::deque<HistoryEntry>                history;
   };

   RealtimeEventBus::RealtimeEventBus(std::size_t max_history)
       : _impl(std::make_unique<Impl>(max_history))
   {
   }

   RealtimeEventBus::~RealtimeEventBus() = default;

   SubscriptionHandle RealtimeEventBus::subscribe(SubscriptionFilter filter, Callback callback)
   {
      std::vector<TableChangeEvent> replay;
      std::uint64_t                 sub_id = 0;
      {
         std::lock_guard lock(_impl->mutex);
         sub_id = _impl->next_sub_id++;
         if (filter.last_event_id.has_value())
         {
            const std::uint64_t since = *filter.last_event_id;
            for (const auto& entry : _impl->history)
            {
               if (entry.event.seq_id <= since)
                  continue;
               if (!filter_matches_commit(filter, entry.event.service, entry.event.table,
                                          entry.writes))
                  continue;
               replay.push_back(entry.event);
            }
         }
         _impl->subscribers.emplace(
             sub_id, Impl::Subscriber{sub_id, std::move(filter), callback});
      }

      for (const auto& ev : replay)
      {
         if (callback)
            callback(ev);
      }

      return SubscriptionHandle(weak_from_this(), sub_id);
   }

   void RealtimeEventBus::unsubscribe(std::uint64_t subscriber_id)
   {
      std::lock_guard lock(_impl->mutex);
      _impl->subscribers.erase(subscriber_id);
   }

   std::optional<std::uint64_t> RealtimeEventBus::publish_commit(std::uint64_t    block_num,
                                                                 std::string      service,
                                                                 std::string      table,
                                                                 const ChangeSet& changes,
                                                                 std::string      state_root_hex,
                                                                 std::string      proof_json)
   {
      ChangeSet   write_only;
      std::size_t write_count = 0;
      for (const auto& r : changes.ranges())
      {
         if (r.is_write)
         {
            ++write_count;
            if (r.upper.empty() || r.lower == r.upper)
               write_only.on_write(r.lower);
            else
               write_only.on_write(r.lower);
         }
      }
      if (write_count == 0)
         return std::nullopt;

      TableChangeEvent      event;
      std::vector<Callback> targets;
      {
         std::lock_guard lock(_impl->mutex);
         event.seq_id         = _impl->next_seq_id++;
         event.block_num      = block_num;
         event.service        = std::move(service);
         event.table          = std::move(table);
         event.written_ranges = write_count;
         event.state_root_hex = std::move(state_root_hex);
         event.proof_json     = std::move(proof_json);

         targets.reserve(_impl->subscribers.size());
         for (const auto& [_, sub] : _impl->subscribers)
         {
            if (!filter_matches_commit(sub.filter, event.service, event.table, changes))
               continue;
            if (sub.callback)
               targets.push_back(sub.callback);
         }

         if (_impl->history.size() >= _impl->max_history)
            _impl->history.pop_front();
         _impl->history.push_back(Impl::HistoryEntry{event, changes});
      }

      for (const auto& cb : targets)
         cb(event);

      return event.seq_id;
   }

   std::optional<std::uint64_t> RealtimeEventBus::publish_diff_commit(
       std::uint64_t     block_num,
       std::string       service,
       std::string       table,
       const ChangeSet&  changes,
       Merkleizer&       merkle,
       const ArtRoot&    pre_root,
       const ArtRoot&    post_root,
       BlockHeaderAnchor anchor,
       bool              redact_values)
   {
      bool has_write = false;
      for (const auto& r : changes.ranges())
      {
         if (r.is_write)
         {
            has_write = true;
            break;
         }
      }
      if (!has_write)
         return std::nullopt;

      if (anchor.block_num == 0 && block_num > 0)
         anchor.block_num = static_cast<std::uint32_t>(block_num);

      AnchoredDiffProof diff =
          merkle.prove_diff_roots(pre_root, post_root, std::move(anchor), redact_values);
      std::string root_hex   = checksum_to_hex(diff.anchor.state_root);
      std::string proof_json = anchored_diff_proof_to_json(diff);
      return publish_commit(block_num, std::move(service), std::move(table), changes,
                            std::move(root_hex), std::move(proof_json));
   }

   std::vector<TableChangeEvent> RealtimeEventBus::poll_since(const SubscriptionFilter& filter) const
   {
      std::vector<TableChangeEvent> out;
      std::lock_guard               lock(_impl->mutex);
      const std::uint64_t           since = filter.last_event_id.value_or(0);
      for (const auto& entry : _impl->history)
      {
         if (entry.event.seq_id <= since)
            continue;
         if (!filter_matches_commit(filter, entry.event.service, entry.event.table, entry.writes))
            continue;
         out.push_back(entry.event);
      }
      return out;
   }

   std::size_t RealtimeEventBus::subscriber_count() const
   {
      std::lock_guard lock(_impl->mutex);
      return _impl->subscribers.size();
   }

   std::uint64_t RealtimeEventBus::latest_seq_id() const
   {
      std::lock_guard lock(_impl->mutex);
      return _impl->next_seq_id - 1;
   }

}  // namespace veritrie
