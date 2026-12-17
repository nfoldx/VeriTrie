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

SCENARIO("RealtimeEventBus::publish_diff_commit emits offline-verifiable veritrie.diff_proof.v1 SSE frames")
{
   GIVEN("an initialized CowArt store and a RealtimeEventBus subscriber with include_proof=true")
   {
      veritrie::detail::ScopedTempDir dir{"realtime_diff_bus"};
      SegmentAllocator                sal{dir.path, SalConfig{.segment_bytes = 64 * 1024}};
      CowArt                          art{sal};
      Merkleizer                      merkle{art};

      ArtRoot pre_root = art.upsert(ArtRoot{}, bspan("drop/42/pistachio"), bspan("v1"));
      pre_root         = art.upsert(pre_root, bspan("drop/42/saffron"), bspan("v1"));

      ArtRoot post_root = art.upsert(pre_root, bspan("drop/42/bastani"), bspan("v2"));
      post_root         = art.remove(post_root, bspan("drop/42/pistachio")).first;

      auto                          bus = std::make_shared<RealtimeEventBus>(16);
      std::vector<TableChangeEvent> received;
      auto                          sub = bus->subscribe(
          SubscriptionFilter{
              .service       = "tokens",
              .table         = "AssetPoolTable",
              .key_prefix    = {std::byte{'d'}, std::byte{'r'}, std::byte{'o'}, std::byte{'p'},
                                std::byte{'/'}, std::byte{'4'}, std::byte{'2'}, std::byte{'/'}},
              .include_proof = true,
          },
          [&](const TableChangeEvent& ev) { received.push_back(ev); });

      WHEN("a read-only ChangeSet and a write ChangeSet are passed to publish_diff_commit")
      {
         ChangeSet ro;
         ro.on_read(bspan("drop/42/pistachio"));
         auto seq_ro = bus->publish_diff_commit(54, "tokens", "AssetPoolTable", ro, merkle,
                                                pre_root, pre_root, BlockHeaderAnchor{}, false);

         ChangeSet writes;
         writes.on_write(bspan("drop/42/bastani"));
         writes.on_write(bspan("drop/42/pistachio"));
         auto seq_wr = bus->publish_diff_commit(
             55, "tokens", "AssetPoolTable", writes, merkle, pre_root, post_root,
             BlockHeaderAnchor{.block_id = std::string(64, 'c'), .producer = "dal"},
             /*redact_values=*/true);

         THEN("read-only commit is skipped and write commit emits verifiable redacted diff_proof.v1")
         {
            REQUIRE(!seq_ro.has_value());
            REQUIRE(seq_wr.has_value() && *seq_wr == 1);
            REQUIRE(received.size() == 1);
            REQUIRE(!received[0].proof_json.empty());

            const auto parsed = anchored_diff_proof_from_json(received[0].proof_json);
            REQUIRE(parsed.has_value());
            REQUIRE(parsed->version == kAnchoredDiffProofVersion);
            REQUIRE(parsed->anchor.block_num == 55);
            REQUIRE(verify_anchored_diff_proof(*parsed));

            const std::string sse = format_sse_frame(received[0], true);
            REQUIRE(sse.find("\"merkleProof\":") != std::string::npos);
            REQUIRE(sse.find("veritrie.diff_proof.v1") != std::string::npos);
         }
      }
   }
}

SCENARIO("RealtimeEventBus supports live SQL subscriptions across joined tables and rejects unsafe SQL")
{
   GIVEN("an SSE target carrying a bounded INNER JOIN SQL query and an invalid DDL query")
   {
      auto bus = std::make_shared<RealtimeEventBus>(32);

      auto joined = parse_realtime_query(
          "/events/sse?service=lease&sql=SELECT%20l.id%2C%20p.title%20FROM%20LeaseTable%20l%20"
          "INNER%20JOIN%20AssetPoolTable%20p%20ON%20l.token_id%20%3D%20p.token_id%20"
          "WHERE%20l.status%20%3D%20%27ACTIVE%27&includeProof=true");
      auto bad_ddl = parse_realtime_query(
          "/events/sse?service=lease&sql=DROP%20TABLE%20LeaseTable");
      auto bad_float = parse_realtime_query(
          "/events/sse?service=lease&sql=SELECT%20*%20FROM%20LeaseTable%20WHERE%20rent%20%3D%2012.5");

      REQUIRE(joined.has_value());
      REQUIRE(joined->table == "LeaseTable");
      REQUIRE(joined->additional_tables.size() == 1);
      REQUIRE(joined->additional_tables[0] == "AssetPoolTable");
      REQUIRE(!bad_ddl.has_value());
      REQUIRE(!bad_float.has_value());

      WHEN("writes commit to either LeaseTable or joined AssetPoolTable")
      {
         std::vector<TableChangeEvent> received;
         auto handle = bus->subscribe(*joined, [&](const TableChangeEvent& ev) {
            received.push_back(ev);
         });

         ChangeSet cs1;
         cs1.on_write(bspan("lease/1"));
         bus->publish_commit(20, "lease", "LeaseTable", cs1);

         ChangeSet cs2;
         cs2.on_write(bspan("pool/1042"));
         bus->publish_commit(21, "lease", "AssetPoolTable", cs2);

         ChangeSet cs_other;
         cs_other.on_write(bspan("unrelated/1"));
         bus->publish_commit(22, "lease", "RiskPoolTable", cs_other);

         THEN("both joined tables notify the subscriber while unrelated tables do not")
         {
            REQUIRE(received.size() == 2);
            REQUIRE(received[0].table == "LeaseTable");
            REQUIRE(received[0].block_num == 20);
            REQUIRE(received[1].table == "AssetPoolTable");
            REQUIRE(received[1].block_num == 21);
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie RealtimeEventBus & Action Gateway BDD Suite");
}
