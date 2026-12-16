#include "bdd_lite.hpp"

#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/realtime_bus.hpp>

#include <memory>
#include <string>
#include <vector>

using namespace veritrie;
using veritrie::detail::bspan;

SCENARIO("RealtimeEventBus filters ChangeSet commits by service, table, write flag, and key prefix")
{
   GIVEN("a RealtimeEventBus with subscribers on flavors (prefix 'drop/42/') and orders")
   {
      auto bus = std::make_shared<RealtimeEventBus>(64);

      std::vector<TableChangeEvent> flavor_events;
      std::vector<TableChangeEvent> order_events;

      auto h1 = bus->subscribe(
          SubscriptionFilter{
              .service       = "tokens",
              .table         = "AssetPoolTable",
              .key_prefix    = {std::byte{'d'}, std::byte{'r'}, std::byte{'o'}, std::byte{'p'},
                                std::byte{'/'}, std::byte{'4'}, std::byte{'2'}, std::byte{'/'}},
              .include_proof = true,
          },
          [&](const TableChangeEvent& ev) { flavor_events.push_back(ev); });

      auto h2 = bus->subscribe(
          SubscriptionFilter{.service = "lease", .table = "LeaseTable"},
          [&](const TableChangeEvent& ev) { order_events.push_back(ev); });

      REQUIRE(bus->subscriber_count() == 2);

      WHEN("a read-only ChangeSet, an unrelated prefix write, and a matching write commit")
      {
         ChangeSet read_only;
         read_only.on_read(bspan("drop/42/bastani"));
         auto seq_ro = bus->publish_commit(10, "tokens", "AssetPoolTable", read_only);

         ChangeSet other_prefix;
         other_prefix.on_write(bspan("drop/99/matcha"));
         auto seq_other = bus->publish_commit(11, "tokens", "AssetPoolTable", other_prefix);

         ChangeSet matching_write;
         matching_write.on_write(bspan("drop/42/bastani"));
         auto seq_match = bus->publish_commit(
             12, "tokens", "AssetPoolTable", matching_write, "abcd1234", "{\"version\":1}");

         THEN("only the matching write triggers flavor subscriber with monotonic seqId and SSE/WS frames")
         {
            REQUIRE(!seq_ro.has_value());
            REQUIRE(seq_other.has_value() && *seq_other == 1);
            REQUIRE(seq_match.has_value() && *seq_match == 2);

            REQUIRE(flavor_events.size() == 1);
            REQUIRE(order_events.empty());
            REQUIRE(flavor_events[0].seq_id == 2);
            REQUIRE(flavor_events[0].block_num == 12);

            const std::string sse = format_sse_frame(flavor_events[0], true);
            REQUIRE(sse.find("id: 2\n") == 0);
            REQUIRE(sse.find("event: tableUpdate\n") != std::string::npos);
            REQUIRE(sse.find("\"merkleProof\":{\"version\":1}") != std::string::npos);

            const std::string ws = format_ws_frame(flavor_events[0], false);
            REQUIRE(ws.find("\"seqId\":2") != std::string::npos);
            REQUIRE(ws.find("merkleProof") == std::string::npos);
         }
      }

      WHEN("a subscription handle drops out of scope")
      {
         h1.cancel();
         THEN("the subscriber count decrements immediately")
         {
            REQUIRE(bus->subscriber_count() == 1);
         }
      }
   }
}

SCENARIO("Reconnecting SSE client catches up cleanly via Last-Event-ID without duplicates")
{
   GIVEN("three committed writes on lease::LeaseTable")
   {
      auto bus = std::make_shared<RealtimeEventBus>(16);

      for (std::uint64_t b = 1; b <= 3; ++b)
      {
         ChangeSet cs;
         cs.on_write(bspan("lease/" + std::to_string(b)));
         REQUIRE(bus->publish_commit(b, "lease", "LeaseTable", cs).has_value());
      }

      WHEN("a client reconnects with last_event_id = 1")
      {
         std::vector<std::uint64_t> seen;
         auto handle = bus->subscribe(
             SubscriptionFilter{
                 .service       = "lease",
                 .table         = "LeaseTable",
                 .last_event_id = 1,
             },
             [&](const TableChangeEvent& ev) { seen.push_back(ev.seq_id); });

         ChangeSet cs4;
         cs4.on_write(bspan("lease/4"));
         bus->publish_commit(4, "lease", "LeaseTable", cs4);

         THEN("it replays seqId 2 and 3 in order and receives live seqId 4")
         {
            REQUIRE(seen.size() == 3);
            REQUIRE(seen[0] == 2);
            REQUIRE(seen[1] == 3);
            REQUIRE(seen[2] == 4);
         }
      }
   }
}

SCENARIO("Action gateway and realtime query parsers enforce strict route validation")
{
   GIVEN("valid and malformed HTTP request targets")
   {
      WHEN("parsing /api/<service>/action/<method> and /events/sse query strings")
      {
         auto ok_action   = parse_action_gateway_path("/api/payrails/action/generateSplitIntent");
         auto ok_apost    = parse_action_gateway_path("/api/evals/action/createJu'alahBounty?dry=1");
         auto bad_trav    = parse_action_gateway_path("/api/../admin/action/boot");
         auto bad_extra   = parse_action_gateway_path("/api/tokens/action/credit/extra");
         auto ok_sse      = parse_realtime_query(
             "/events/sse?service=staged-tx&table=RemittanceAttestationTable&includeProof=true", 5);
         auto bad_sse     = parse_realtime_query("/events/sse?service=tokens");

         THEN("valid routes parse accurately and malformed routes are rejected")
         {
            REQUIRE(ok_action.has_value());
            REQUIRE(ok_action->service == "payrails");
            REQUIRE(ok_action->method == "generateSplitIntent");
            REQUIRE(ok_apost.has_value());
            REQUIRE(ok_apost->method == "createJu'alahBounty");
            REQUIRE(!bad_trav.has_value());
            REQUIRE(!bad_extra.has_value());

            REQUIRE(ok_sse.has_value());
            REQUIRE(ok_sse->service == "staged-tx");
            REQUIRE(ok_sse->table == "RemittanceAttestationTable");
            REQUIRE(ok_sse->include_proof == true);
            REQUIRE(ok_sse->last_event_id.has_value() && *ok_sse->last_event_id == 5);
            REQUIRE(!bad_sse.has_value());

            const auto revert_json = format_action_revert_json("tokens", "credit", "Tamlik Violation");
            REQUIRE(revert_json.find("\"status\":422") != std::string::npos);
            REQUIRE(revert_json.find("Tamlik Violation") != std::string::npos);
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie RealtimeEventBus & Action Gateway BDD Suite");
}
