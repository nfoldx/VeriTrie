#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace veritrie
{
   inline constexpr std::string_view kLiveSqlVersion  = "muabase.live_sql.v1";
   inline constexpr std::size_t      kMaxLiveSqlJoins = 2;

   struct SqlLiteral
   {
      enum class Kind : std::uint8_t
      {
         Null,
         Bool,
         Int64,
         Uint64,
         String,
         Hex,
         Param,
      };

      Kind          kind     = Kind::Null;
      bool          bool_val = false;
      std::int64_t  i64_val  = 0;
      std::uint64_t u64_val  = 0;
      std::string   str_val  = {};
      std::uint32_t param_id = 0;

      static SqlLiteral make_null() { return SqlLiteral{}; }

      static SqlLiteral make_bool(bool v)
      {
         SqlLiteral lit;
         lit.kind     = Kind::Bool;
         lit.bool_val = v;
         return lit;
      }

      static SqlLiteral make_i64(std::int64_t v)
      {
         SqlLiteral lit;
         lit.kind    = Kind::Int64;
         lit.i64_val = v;
         return lit;
      }

      static SqlLiteral make_u64(std::uint64_t v)
      {
         SqlLiteral lit;
         lit.kind    = Kind::Uint64;
         lit.u64_val = v;
         return lit;
      }

      static SqlLiteral make_string(std::string v)
      {
         SqlLiteral lit;
         lit.kind    = Kind::String;
         lit.str_val = std::move(v);
         return lit;
      }

      static SqlLiteral make_hex(std::string v)
      {
         SqlLiteral lit;
         lit.kind    = Kind::Hex;
         lit.str_val = std::move(v);
         return lit;
      }

      static SqlLiteral make_param(std::uint32_t index)
      {
         SqlLiteral lit;
         lit.kind     = Kind::Param;
         lit.param_id = index;
         return lit;
      }
   };

   enum class SqlCompareOp : std::uint8_t
   {
      Eq,
      Neq,
      Lt,
      Lte,
      Gt,
      Gte,
   };

   struct SqlColumnRef
   {
      std::string table_or_alias = {};
      std::string column         = {};
      std::string output_alias   = {};
   };

   struct SqlJoinClause
   {
      std::string  table = {};
      std::string  alias = {};
      SqlColumnRef left  = {};
      SqlColumnRef right = {};
   };

   struct SqlOrderBy
   {
      SqlColumnRef column     = {};
      bool         descending = false;
   };

   struct SqlExpr
   {
      enum class Kind : std::uint8_t
      {
         Comparison,
         Between,
         InList,
         IsNull,
         Like,
         And,
         Or,
         Not,
      };

      Kind                   kind    = Kind::Comparison;
      SqlColumnRef           column  = {};
      SqlCompareOp           op      = SqlCompareOp::Eq;
      SqlLiteral             rhs     = {};
      SqlLiteral             low     = {};
      SqlLiteral             high    = {};
      std::vector<SqlLiteral> list   = {};
      bool                   negated = false;
      std::shared_ptr<SqlExpr> left  = {};
      std::shared_ptr<SqlExpr> right = {};
   };

   enum class LiveSqlSourceKind : std::uint8_t
   {
      Table,
      View,
   };

   struct LiveSqlQuery
   {
      bool                        select_all        = false;
      std::string                 select_table_star = {};
      std::vector<SqlColumnRef>   projections       = {};
      LiveSqlSourceKind           source_kind       = LiveSqlSourceKind::Table;
      std::string                 source_name       = {};
      std::string                 source_alias      = {};
      std::vector<SqlLiteral>     view_args         = {};
      std::vector<SqlJoinClause>  joins             = {};
      std::shared_ptr<SqlExpr>    where_expr        = {};
      std::vector<SqlOrderBy>     order_by          = {};
      std::optional<std::uint64_t> limit            = std::nullopt;
      std::optional<std::uint64_t> offset           = std::nullopt;
   };

   struct LiveSqlParseResult
   {
      std::optional<LiveSqlQuery> query = std::nullopt;
      std::string                 error = {};
   };

   // Parses a bounded read-only SELECT statement conforming to muabase.live_sql.v1.
   // Rejects DML/DDL/RLS keywords, multi-statement SQL, floating-point literals, and Cartesian joins.
   LiveSqlParseResult parse_live_sql(std::string_view sql);

   // Returns the primary table plus joined tables when querying tables, or empty for view() calls.
   std::vector<std::string> referenced_tables(const LiveSqlQuery& query);

   // Extracts an exact key or LIKE prefix byte span when the WHERE clause constrains primary_key_column.
   std::vector<std::byte> extract_key_prefix(const LiveSqlQuery& query,
                                             std::string_view    primary_key_column);

   // Evaluates a parsed query's WHERE predicate against a flat top-level JSON object row.
   bool matches_json_row(const LiveSqlQuery& query, std::string_view flat_json_object);

}  // namespace veritrie
