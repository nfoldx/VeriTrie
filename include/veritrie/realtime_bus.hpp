#pragma once

#include <veritrie/tx_session.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace veritrie
{
   struct SubscriptionFilter
   {
      std::string                   service;
      std::string                   table;
      std::vector<std::byte>        key_prefix        = {};
      std::optional<std::uint64_t>  last_event_id     = std::nullopt;
      bool                          include_proof     = false;
      std::vector<std::string>      additional_tables = {};
      std::string                   sql               = {};
   };

   struct TableChangeEvent
   {
      std::uint64_t seq_id         = 0;
      std::uint64_t block_num      = 0;
      std::string   service        = {};
      std::string   table          = {};
      std::size_t   written_ranges = 0;
      std::string   state_root_hex = {};
      std::string   proof_json     = {};
   };

   struct ActionGatewayRoute
   {
      std::string service;
      std::string method;
   };

   // Parses `/api/<service>/action/<method>` and rejects invalid slugs or traversal.
   std::optional<ActionGatewayRoute> parse_action_gateway_path(std::string_view target);

   // Parses `/events/sse?...` or `/events?...` query parameters into a SubscriptionFilter.
   std::optional<SubscriptionFilter> parse_realtime_query(
       std::string_view             target,
       std::optional<std::uint64_t> header_last_event_id = std::nullopt);

   // Formats a TableChangeEvent as an RFC 8895 Server-Sent Event frame.
   std::string format_sse_frame(const TableChangeEvent& event, bool include_proof = false);

   // Formats a TableChangeEvent as a compact JSON frame for WebSocket push.
   std::string format_ws_frame(const TableChangeEvent& event, bool include_proof = false);

   // Formats a structured 422 JSON error payload for reverted action gateway calls.
   std::string format_action_revert_json(std::string_view service,
                                         std::string_view method,
                                         std::string_view reason);

   // Checks whether a write AccessRange overlaps a subscriber's key prefix.
   bool range_overlaps_prefix(const AccessRange&         range,
                              std::span<const std::byte> prefix) noexcept;

   class RealtimeEventBus;

   // RAII subscription guard that unsubscribes automatically on destruction.
   class SubscriptionHandle
   {
     public:
      SubscriptionHandle() = default;
      SubscriptionHandle(std::weak_ptr<RealtimeEventBus> bus, std::uint64_t id) noexcept;
      ~SubscriptionHandle();

      SubscriptionHandle(SubscriptionHandle&& other) noexcept;
      SubscriptionHandle& operator=(SubscriptionHandle&& other) noexcept;

      SubscriptionHandle(const SubscriptionHandle&)            = delete;
      SubscriptionHandle& operator=(const SubscriptionHandle&) = delete;

      void          cancel();
      std::uint64_t id() const noexcept { return _id; }
      bool          active() const noexcept { return _id != 0; }

     private:
      std::weak_ptr<RealtimeEventBus> _bus;
      std::uint64_t                   _id = 0;
   };

   // Thread-safe ChangeSet-driven event broker for native SSE/WS table subscriptions.
   // Filters commits on AccessRange::is_write and maintains a bounded ring buffer for
   // Last-Event-ID catch-up replay.
   class RealtimeEventBus : public std::enable_shared_from_this<RealtimeEventBus>
   {
     public:
      using Callback = std::function<void(const TableChangeEvent&)>;

      explicit RealtimeEventBus(std::size_t max_history = 1024);
      ~RealtimeEventBus();

      RealtimeEventBus(const RealtimeEventBus&)            = delete;
      RealtimeEventBus& operator=(const RealtimeEventBus&) = delete;

      SubscriptionHandle subscribe(SubscriptionFilter filter, Callback callback);
      void               unsubscribe(std::uint64_t subscriber_id);

      // Publishes a committed ChangeSet to all matching subscribers.
      // Returns the assigned monotonic sequence ID, or std::nullopt if no write ranges exist.
      std::optional<std::uint64_t> publish_commit(std::uint64_t    block_num,
                                                  std::string      service,
                                                  std::string      table,
                                                  const ChangeSet& changes,
                                                  std::string      state_root_hex = {},
                                                  std::string      proof_json     = {});

      // Builds an offline-verifiable `veritrie.diff_proof.v1` transition bundle between pre_root
      // and post_root (if writes exist) and publishes it to subscribers.
      std::optional<std::uint64_t> publish_diff_commit(std::uint64_t     block_num,
                                                       std::string       service,
                                                       std::string       table,
                                                       const ChangeSet&  changes,
                                                       Merkleizer&       merkle,
                                                       const ArtRoot&    pre_root,
                                                       const ArtRoot&    post_root,
                                                       BlockHeaderAnchor anchor        = {},
                                                       bool              redact_values = false);

      // Returns buffered matching events with seq_id > filter.last_event_id (or all buffered if unset).
      std::vector<TableChangeEvent> poll_since(const SubscriptionFilter& filter) const;

      std::size_t   subscriber_count() const;
      std::uint64_t latest_seq_id() const;

     private:
      struct Impl;
      std::unique_ptr<Impl> _impl;
   };

}  // namespace veritrie
