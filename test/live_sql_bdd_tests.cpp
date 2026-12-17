#include "bdd_lite.hpp"

#include <veritrie/live_sql.hpp>

#include <cstddef>
#include <string>
#include <vector>

using namespace veritrie;

namespace
{
   std::string bytes_to_str(const std::vector<std::byte>& bytes)
   {
      std::string s;
      s.reserve(bytes.size());
      for (std::byte b : bytes)
         s.push_back(static_cast<char>(b));
      return s;
   }
}  // namespace

SCENARIO("live_sql parses SELECT queries, INNER JOINs, views, and complex WHERE predicates")
{
   GIVEN("canonical muabase.live_sql.v1 queries")
   {
      WHEN("parsing a multi-clause SELECT with INNER JOIN, WHERE, ORDER BY, LIMIT, and OFFSET")
      {
         auto res = parse_live_sql(
             "SELECT l.id AS lease_id, l.amount_cents, p.title "
             "FROM LeaseTable l "
             "INNER JOIN AssetPoolTable p ON l.token_id = p.token_id "
             "WHERE (l.status = 'ACTIVE' OR l.status = 'PENDING') "
             "AND NOT l.archived = true "
             "AND l.amount_cents BETWEEN 1000 AND 50000 "
             "AND l.token_id IN (1042, 1088) "
             "AND l.slug LIKE 'drop/42/%' "
             "AND l.settled_at IS NULL "
             "ORDER BY l.amount_cents DESC LIMIT 25 OFFSET 5;");

         THEN("AST fields, referenced tables, and key prefix extract accurately")
         {
            REQUIRE(res.error.empty());
            REQUIRE(res.query.has_value());
            const auto& q = *res.query;
            REQUIRE(!q.select_all);
            REQUIRE(q.projections.size() == 3);
            REQUIRE(q.projections[0].table_or_alias == "l");
            REQUIRE(q.projections[0].column == "id");
            REQUIRE(q.projections[0].output_alias == "lease_id");
            REQUIRE(q.source_kind == LiveSqlSourceKind::Table);
            REQUIRE(q.source_name == "LeaseTable");
            REQUIRE(q.source_alias == "l");
            REQUIRE(q.joins.size() == 1);
            REQUIRE(q.joins[0].table == "AssetPoolTable");
            REQUIRE(q.joins[0].alias == "p");
            REQUIRE(q.joins[0].left.column == "token_id");
            REQUIRE(q.joins[0].right.column == "token_id");
            REQUIRE(q.order_by.size() == 1);
            REQUIRE(q.order_by[0].descending == true);
            REQUIRE(q.limit.has_value() && *q.limit == 25);
            REQUIRE(q.offset.has_value() && *q.offset == 5);

            auto tables = referenced_tables(q);
            REQUIRE(tables.size() == 2);
            REQUIRE(tables[0] == "LeaseTable");
            REQUIRE(tables[1] == "AssetPoolTable");

            auto prefix = extract_key_prefix(q, "slug");
            REQUIRE(bytes_to_str(prefix) == "drop/42/");
         }
      }

      WHEN("parsing a caller-scoped #[view] call with positional literals")
      {
         auto res = parse_live_sql(
             "SELECT * FROM myOrders('TR', 10000, true) WHERE status != 'CANCELLED' LIMIT 10");
         THEN("source_kind is View with typed literal args and zero referenced public tables")
         {
            REQUIRE(res.query.has_value());
            const auto& q = *res.query;
            REQUIRE(q.select_all);
            REQUIRE(q.source_kind == LiveSqlSourceKind::View);
            REQUIRE(q.source_name == "myOrders");
            REQUIRE(q.view_args.size() == 3);
            REQUIRE(q.view_args[0].kind == SqlLiteral::Kind::String);
            REQUIRE(q.view_args[0].str_val == "TR");
            REQUIRE(q.view_args[1].kind == SqlLiteral::Kind::Int64);
            REQUIRE(q.view_args[1].i64_val == 10000);
            REQUIRE(q.view_args[2].kind == SqlLiteral::Kind::Bool);
            REQUIRE(q.view_args[2].bool_val == true);
            REQUIRE(referenced_tables(q).empty());
         }
      }
   }
}

SCENARIO("live_sql rejects DML, DDL, SQL RLS policies, multi-statements, floats, and unbounded joins")
{
   GIVEN("disallowed SQL payloads")
   {
      WHEN("parsing unsafe or non-integer queries")
      {
         const std::vector<std::string> bad_queries = {
             "",
             "DELETE FROM LeaseTable WHERE id = 1",
             "INSERT INTO LeaseTable (id) VALUES (1)",
             "UPDATE LeaseTable SET amount_cents = 0",
             "DROP TABLE LeaseTable",
             "CREATE POLICY tenant_rls ON LeaseTable USING (true)",
             "SELECT * FROM LeaseTable; DROP TABLE LeaseTable;",
             "SELECT * FROM LeaseTable WHERE amount = 12.50",
             "SELECT * FROM LeaseTable WHERE fee = 1e3",
             "SELECT * FROM LeaseTable CROSS JOIN AssetPoolTable",
             "SELECT * FROM LeaseTable LEFT JOIN AssetPoolTable ON LeaseTable.id = AssetPoolTable.id",
             "SELECT * FROM LeaseTable JOIN AssetPoolTable",
             "SELECT * FROM myOrders() JOIN AssetPoolTable ON myOrders.id = AssetPoolTable.id",
             "SELECT * FROM A JOIN B ON A.id = B.a_id JOIN C ON B.id = C.b_id JOIN D ON C.id = D.c_id",
         };

         THEN("every invalid query returns a descriptive error and no AST")
         {
            for (const auto& sql : bad_queries)
            {
               auto res = parse_live_sql(sql);
               REQUIRE(!res.query.has_value());
               REQUIRE(!res.error.empty());
            }
         }
      }
   }
}

SCENARIO("matches_json_row evaluates WHERE predicates accurately against flat JSON rows")
{
   GIVEN("a live SQL subscription filter")
   {
      auto res = parse_live_sql(
          "SELECT id, lessee, status, rent_cents FROM LeaseTable "
          "WHERE lessee = 'alice' AND rent_cents >= 15000 "
          "AND status IN ('ACTIVE', 'GRACE') AND slug LIKE 'rental/%' "
          "AND dispute_hash IS NULL");
      REQUIRE(res.query.has_value());
      const auto& q = *res.query;

      WHEN("matching positive and negative flat JSON rows")
      {
         const std::string match_row =
             R"({"id":1,"lessee":"alice","status":"ACTIVE","rent_cents":18000,"slug":"rental/42","dispute_hash":null})";
         const std::string wrong_user =
             R"({"id":2,"lessee":"bob","status":"ACTIVE","rent_cents":18000,"slug":"rental/42","dispute_hash":null})";
         const std::string low_rent =
             R"({"id":3,"lessee":"alice","status":"ACTIVE","rent_cents":9000,"slug":"rental/42","dispute_hash":null})";
         const std::string bad_like =
             R"({"id":4,"lessee":"alice","status":"GRACE","rent_cents":20000,"slug":"other/42","dispute_hash":null})";
         const std::string has_dispute =
             R"({"id":5,"lessee":"alice","status":"ACTIVE","rent_cents":20000,"slug":"rental/42","dispute_hash":"0xaa"})";

         THEN("only rows satisfying every predicate match")
         {
            REQUIRE(matches_json_row(q, match_row));
            REQUIRE(!matches_json_row(q, wrong_user));
            REQUIRE(!matches_json_row(q, low_rent));
            REQUIRE(!matches_json_row(q, bad_like));
            REQUIRE(!matches_json_row(q, has_dispute));
         }
      }
   }
}

int main()
{
   return bdd_lite::run_all("VeriTrie Live SQL Parser & Predicate BDD Suite");
}
