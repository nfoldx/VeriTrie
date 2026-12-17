#include <veritrie/live_sql.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <limits>
#include <unordered_map>

namespace veritrie
{
   namespace
   {
      enum class TokKind : std::uint8_t
      {
         End,
         Ident,
         String,
         Int,
         Hex,
         Param,
         Star,
         Comma,
         Dot,
         LParen,
         RParen,
         Semicolon,
         Eq,
         Neq,
         Lt,
         Lte,
         Gt,
         Gte,
         Minus,
      };

      struct Token
      {
         TokKind     kind = TokKind::End;
         std::string text = {};
         std::string upper = {};
         std::size_t pos  = 0;
      };

      std::string to_upper_ascii(std::string_view s)
      {
         std::string out(s);
         for (char& c : out)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
         return out;
      }

      std::string to_lower_ascii(std::string_view s)
      {
         std::string out(s);
         for (char& c : out)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
         return out;
      }

      bool is_ident_start(char c) noexcept
      {
         const auto uc = static_cast<unsigned char>(c);
         return std::isalpha(uc) || c == '_';
      }

      bool is_ident_char(char c) noexcept
      {
         const auto uc = static_cast<unsigned char>(c);
         return std::isalnum(uc) || c == '_';
      }

      bool is_hex_digit(char c) noexcept
      {
         const auto uc = static_cast<unsigned char>(c);
         return std::isxdigit(uc) != 0;
      }

      bool is_forbidden_keyword(std::string_view upper) noexcept
      {
         static constexpr std::array<std::string_view, 17> kForbidden = {
             "INSERT", "UPDATE", "DELETE", "DROP",     "ALTER",  "CREATE",
             "TRUNCATE", "POLICY", "GRANT",  "REVOKE",   "PRAGMA", "ATTACH",
             "SECURITY", "EXECUTE", "BEGIN",  "COMMIT",   "ROLLBACK",
         };
         for (const auto kw : kForbidden)
         {
            if (upper == kw)
               return true;
         }
         return false;
      }

      bool is_clause_boundary_keyword(std::string_view upper) noexcept
      {
         static constexpr std::array<std::string_view, 16> kBoundaries = {
             "INNER", "JOIN",   "LEFT",  "RIGHT",  "FULL",  "CROSS",
             "OUTER", "NATURAL", "WHERE", "ORDER",  "LIMIT", "OFFSET",
             "GROUP", "HAVING", "UNION", "ON",
         };
         for (const auto kw : kBoundaries)
         {
            if (upper == kw)
               return true;
         }
         return false;
      }

      struct TokenizeResult
      {
         std::vector<Token> tokens = {};
         std::string        error  = {};
      };

      TokenizeResult tokenize(std::string_view sql)
      {
         TokenizeResult res;
         std::size_t    i = 0;
         const auto     n = sql.size();

         while (i < n)
         {
            const char c = sql[i];
            if (std::isspace(static_cast<unsigned char>(c)))
            {
               ++i;
               continue;
            }

            // Skip SQL line comments (`-- ...`) if present
            if (c == '-' && i + 1 < n && sql[i + 1] == '-')
            {
               i += 2;
               while (i < n && sql[i] != '\n')
                  ++i;
               continue;
            }

            if (c == '\'')
            {
               const std::size_t start = i++;
               std::string       val;
               bool              closed = false;
               while (i < n)
               {
                  if (sql[i] == '\'')
                  {
                     if (i + 1 < n && sql[i + 1] == '\'')
                     {
                        val.push_back('\'');
                        i += 2;
                        continue;
                     }
                     closed = true;
                     ++i;
                     break;
                  }
                  val.push_back(sql[i]);
                  ++i;
               }
               if (!closed)
               {
                  res.error = "Unterminated string literal at offset " + std::to_string(start);
                  return res;
               }
               res.tokens.push_back(Token{TokKind::String, std::move(val), {}, start});
               continue;
            }

            // Hex literal `0x...`
            if (c == '0' && i + 1 < n && (sql[i + 1] == 'x' || sql[i + 1] == 'X'))
            {
               const std::size_t start = i;
               i += 2;
               std::string hex = "0x";
               while (i < n && is_hex_digit(sql[i]))
               {
                  hex.push_back(static_cast<char>(
                      std::tolower(static_cast<unsigned char>(sql[i]))));
                  ++i;
               }
               if (hex.size() == 2 || (i < n && is_ident_char(sql[i])))
               {
                  res.error = "Invalid hexadecimal literal at offset " + std::to_string(start);
                  return res;
               }
               res.tokens.push_back(Token{TokKind::Hex, std::move(hex), {}, start});
               continue;
            }

            // SQL hex literal `X'...'`
            if ((c == 'x' || c == 'X') && i + 1 < n && sql[i + 1] == '\'')
            {
               const std::size_t start = i;
               i += 2;
               std::string hex = "0x";
               bool        closed = false;
               while (i < n)
               {
                  if (sql[i] == '\'')
                  {
                     closed = true;
                     ++i;
                     break;
                  }
                  if (!is_hex_digit(sql[i]))
                  {
                     res.error = "Invalid character in X'...' hex literal at offset " +
                                 std::to_string(i);
                     return res;
                  }
                  hex.push_back(static_cast<char>(
                      std::tolower(static_cast<unsigned char>(sql[i]))));
                  ++i;
               }
               if (!closed || hex.size() == 2)
               {
                  res.error = "Invalid X'...' hex literal at offset " + std::to_string(start);
                  return res;
               }
               res.tokens.push_back(Token{TokKind::Hex, std::move(hex), {}, start});
               continue;
            }

            // Parameter placeholder `$1`, `$2`, ...
            if (c == '$')
            {
               const std::size_t start = i++;
               std::size_t       dstart = i;
               while (i < n && std::isdigit(static_cast<unsigned char>(sql[i])))
                  ++i;
               if (i == dstart)
               {
                  res.error = "Expected parameter index after '$' at offset " + std::to_string(start);
                  return res;
               }
               res.tokens.push_back(
                   Token{TokKind::Param, std::string(sql.substr(dstart, i - dstart)), {}, start});
               continue;
            }

            // Numbers (reject floats)
            if (std::isdigit(static_cast<unsigned char>(c)))
            {
               const std::size_t start = i;
               while (i < n && std::isdigit(static_cast<unsigned char>(sql[i])))
                  ++i;
               if (i < n && (sql[i] == '.' || sql[i] == 'e' || sql[i] == 'E'))
               {
                  res.error = "Floating-point literals are prohibited in muabase.live_sql.v1; "
                              "use exact integer minor units or basis points";
                  return res;
               }
               if (i < n && is_ident_start(sql[i]))
               {
                  res.error = "Invalid numeric token at offset " + std::to_string(start);
                  return res;
               }
               res.tokens.push_back(
                   Token{TokKind::Int, std::string(sql.substr(start, i - start)), {}, start});
               continue;
            }

            if (is_ident_start(c))
            {
               const std::size_t start = i++;
               while (i < n && is_ident_char(sql[i]))
                  ++i;
               std::string text(sql.substr(start, i - start));
               std::string upper = to_upper_ascii(text);
               if (is_forbidden_keyword(upper))
               {
                  res.error = "Forbidden SQL keyword '" + upper +
                              "' in read-only live SQL query (zero DML/DDL/RLS)";
                  return res;
               }
               res.tokens.push_back(Token{TokKind::Ident, std::move(text), std::move(upper), start});
               continue;
            }

            // Multi-char operators
            if (c == '!' && i + 1 < n && sql[i + 1] == '=')
            {
               res.tokens.push_back(Token{TokKind::Neq, "!=", {}, i});
               i += 2;
               continue;
            }
            if (c == '<' && i + 1 < n && sql[i + 1] == '>')
            {
               res.tokens.push_back(Token{TokKind::Neq, "<>", {}, i});
               i += 2;
               continue;
            }
            if (c == '<' && i + 1 < n && sql[i + 1] == '=')
            {
               res.tokens.push_back(Token{TokKind::Lte, "<=", {}, i});
               i += 2;
               continue;
            }
            if (c == '>' && i + 1 < n && sql[i + 1] == '=')
            {
               res.tokens.push_back(Token{TokKind::Gte, ">=", {}, i});
               i += 2;
               continue;
            }

            switch (c)
            {
               case '*':
                  res.tokens.push_back(Token{TokKind::Star, "*", {}, i++});
                  break;
               case ',':
                  res.tokens.push_back(Token{TokKind::Comma, ",", {}, i++});
                  break;
               case '.':
                  res.tokens.push_back(Token{TokKind::Dot, ".", {}, i++});
                  break;
               case '(':
                  res.tokens.push_back(Token{TokKind::LParen, "(", {}, i++});
                  break;
               case ')':
                  res.tokens.push_back(Token{TokKind::RParen, ")", {}, i++});
                  break;
               case ';':
                  res.tokens.push_back(Token{TokKind::Semicolon, ";", {}, i++});
                  break;
               case '=':
                  res.tokens.push_back(Token{TokKind::Eq, "=", {}, i++});
                  break;
               case '<':
                  res.tokens.push_back(Token{TokKind::Lt, "<", {}, i++});
                  break;
               case '>':
                  res.tokens.push_back(Token{TokKind::Gt, ">", {}, i++});
                  break;
               case '-':
                  res.tokens.push_back(Token{TokKind::Minus, "-", {}, i++});
                  break;
               default:
                  res.error = std::string("Unexpected character '") + c + "' at offset " +
                              std::to_string(i);
                  return res;
            }
         }

         res.tokens.push_back(Token{TokKind::End, {}, {}, n});
         return res;
      }

      class Parser
      {
        public:
         explicit Parser(std::vector<Token> tokens) : _tokens(std::move(tokens)) {}

         LiveSqlParseResult parse()
         {
            LiveSqlParseResult out;
            if (peek().kind == TokKind::End)
            {
               out.error = "Live SQL query cannot be empty";
               return out;
            }

            if (!consume_kw("SELECT"))
            {
               out.error = "Live SQL queries must begin with SELECT";
               return out;
            }

            LiveSqlQuery q;
            if (!parse_projections(q, out.error))
               return out;

            if (!consume_kw("FROM"))
            {
               out.error = "Expected FROM clause";
               return out;
            }

            if (!parse_source(q, out.error))
               return out;

            if (!parse_joins(q, out.error))
               return out;

            if (consume_kw("WHERE"))
            {
               q.where_expr = parse_or(out.error);
               if (!out.error.empty())
                  return out;
            }

            if (consume_kw("ORDER"))
            {
               if (!consume_kw("BY"))
               {
                  out.error = "Expected BY after ORDER";
                  return out;
               }
               if (!parse_order_by(q, out.error))
                  return out;
            }

            if (consume_kw("LIMIT"))
            {
               auto lim = parse_u64_token(out.error, "LIMIT");
               if (!out.error.empty())
                  return out;
               q.limit = lim;

               if (consume_kw("OFFSET"))
               {
                  auto off = parse_u64_token(out.error, "OFFSET");
                  if (!out.error.empty())
                     return out;
                  q.offset = off;
               }
            }
            else if (match_kw("OFFSET"))
            {
               out.error = "OFFSET requires a preceding LIMIT clause";
               return out;
            }

            if (peek().kind == TokKind::Semicolon)
            {
               advance();
               if (peek().kind != TokKind::End)
               {
                  out.error = "Multi-statement SQL is prohibited in muabase.live_sql.v1";
                  return out;
               }
            }
            else if (peek().kind != TokKind::End)
            {
               out.error = "Unexpected token '" + peek().text + "' at offset " +
                           std::to_string(peek().pos);
               return out;
            }

            out.query = std::move(q);
            return out;
         }

        private:
         const Token& peek(std::size_t offset = 0) const noexcept
         {
            const std::size_t idx = std::min(_pos + offset, _tokens.size() - 1);
            return _tokens[idx];
         }

         const Token& advance() noexcept
         {
            const auto& cur = peek();
            if (_pos + 1 < _tokens.size())
               ++_pos;
            return cur;
         }

         bool match_kw(std::string_view upper_kw) const noexcept
         {
            const auto& t = peek();
            return t.kind == TokKind::Ident && t.upper == upper_kw;
         }

         bool consume_kw(std::string_view upper_kw) noexcept
         {
            if (match_kw(upper_kw))
            {
               advance();
               return true;
            }
            return false;
         }

         std::optional<std::uint64_t> parse_u64_token(std::string& err, std::string_view clause)
         {
            if (peek().kind != TokKind::Int)
            {
               err = std::string(clause) + " requires a non-negative integer literal";
               return std::nullopt;
            }
            const auto& s = advance().text;
            std::uint64_t val = 0;
            auto [ptr, ec]    = std::from_chars(s.data(), s.data() + s.size(), val);
            if (ec != std::errc{} || ptr != s.data() + s.size())
            {
               err = std::string(clause) + " integer overflow";
               return std::nullopt;
            }
            return val;
         }

         bool parse_column_ref(SqlColumnRef& out, std::string& err)
         {
            if (peek().kind != TokKind::Ident)
            {
               err = "Expected column identifier at offset " + std::to_string(peek().pos);
               return false;
            }
            std::string first = advance().text;
            if (peek().kind == TokKind::Dot)
            {
               advance();
               if (peek().kind != TokKind::Ident)
               {
                  err = "Expected column name after '.'";
                  return false;
               }
               out.table_or_alias = std::move(first);
               out.column         = advance().text;
            }
            else
            {
               out.column = std::move(first);
            }
            return true;
         }

         bool parse_projections(LiveSqlQuery& q, std::string& err)
         {
            if (peek().kind == TokKind::Star)
            {
               advance();
               q.select_all = true;
               return true;
            }

            if (peek().kind == TokKind::Ident && peek(1).kind == TokKind::Dot &&
                peek(2).kind == TokKind::Star)
            {
               q.select_table_star = advance().text;
               advance();  // .
               advance();  // *
               return true;
            }

            while (true)
            {
               SqlColumnRef col;
               if (!parse_column_ref(col, err))
                  return false;
               if (consume_kw("AS"))
               {
                  if (peek().kind != TokKind::Ident)
                  {
                     err = "Expected alias after AS";
                     return false;
                  }
                  col.output_alias = advance().text;
               }
               q.projections.push_back(std::move(col));
               if (peek().kind == TokKind::Comma)
               {
                  advance();
                  continue;
               }
               break;
            }
            return true;
         }

         bool parse_literal(SqlLiteral& out, std::string& err)
         {
            const auto& t = peek();
            if (t.kind == TokKind::String)
            {
               out = SqlLiteral::make_string(advance().text);
               return true;
            }
            if (t.kind == TokKind::Hex)
            {
               out = SqlLiteral::make_hex(advance().text);
               return true;
            }
            if (t.kind == TokKind::Param)
            {
               const auto&   s   = advance().text;
               std::uint32_t idx = 0;
               auto [ptr, ec]    = std::from_chars(s.data(), s.data() + s.size(), idx);
               if (ec != std::errc{} || ptr != s.data() + s.size() || idx == 0)
               {
                  err = "Parameter placeholders must be 1-based positive integers ($1, $2, ...)";
                  return false;
               }
               out = SqlLiteral::make_param(idx);
               return true;
            }
            if (t.kind == TokKind::Minus)
            {
               advance();
               if (peek().kind != TokKind::Int)
               {
                  err = "Expected integer digits after unary '-'";
                  return false;
               }
               std::string neg = "-" + advance().text;
               std::int64_t val = 0;
               auto [ptr, ec]   = std::from_chars(neg.data(), neg.data() + neg.size(), val);
               if (ec != std::errc{} || ptr != neg.data() + neg.size())
               {
                  err = "Signed 64-bit integer overflow in literal '" + neg + "'";
                  return false;
               }
               out = SqlLiteral::make_i64(val);
               return true;
            }
            if (t.kind == TokKind::Int)
            {
               const auto&   s   = advance().text;
               std::uint64_t uval = 0;
               auto [ptr, ec]    = std::from_chars(s.data(), s.data() + s.size(), uval);
               if (ec != std::errc{} || ptr != s.data() + s.size())
               {
                  err = "64-bit integer overflow in literal '" + s + "'";
                  return false;
               }
               if (uval <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
                  out = SqlLiteral::make_i64(static_cast<std::int64_t>(uval));
               else
                  out = SqlLiteral::make_u64(uval);
               return true;
            }
            if (t.kind == TokKind::Ident)
            {
               if (t.upper == "TRUE")
               {
                  advance();
                  out = SqlLiteral::make_bool(true);
                  return true;
               }
               if (t.upper == "FALSE")
               {
                  advance();
                  out = SqlLiteral::make_bool(false);
                  return true;
               }
               if (t.upper == "NULL")
               {
                  advance();
                  out = SqlLiteral::make_null();
                  return true;
               }
            }
            err = "Expected literal value at offset " + std::to_string(t.pos);
            return false;
         }

         bool parse_optional_alias(std::string& alias, std::string& err)
         {
            if (consume_kw("AS"))
            {
               if (peek().kind != TokKind::Ident || is_clause_boundary_keyword(peek().upper))
               {
                  err = "Expected valid alias after AS";
                  return false;
               }
               alias = advance().text;
               return true;
            }
            if (peek().kind == TokKind::Ident && !is_clause_boundary_keyword(peek().upper))
            {
               alias = advance().text;
            }
            return true;
         }

         bool parse_source(LiveSqlQuery& q, std::string& err)
         {
            if (peek().kind != TokKind::Ident)
            {
               err = "Expected table or view name after FROM";
               return false;
            }
            q.source_name = advance().text;

            if (peek().kind == TokKind::LParen)
            {
               q.source_kind = LiveSqlSourceKind::View;
               advance();  // (
               if (peek().kind != TokKind::RParen)
               {
                  while (true)
                  {
                     SqlLiteral arg;
                     if (!parse_literal(arg, err))
                        return false;
                     q.view_args.push_back(std::move(arg));
                     if (peek().kind == TokKind::Comma)
                     {
                        advance();
                        continue;
                     }
                     break;
                  }
               }
               if (peek().kind != TokKind::RParen)
               {
                  err = "Expected ')' closing view argument list";
                  return false;
               }
               advance();
            }

            return parse_optional_alias(q.source_alias, err);
         }

         bool parse_joins(LiveSqlQuery& q, std::string& err)
         {
            while (true)
            {
               if (match_kw("CROSS") || match_kw("LEFT") || match_kw("RIGHT") ||
                   match_kw("FULL") || match_kw("OUTER") || match_kw("NATURAL"))
               {
                  err = "Unbounded or outer joins (" + peek().upper +
                        ") are prohibited in muabase.live_sql.v1; use bounded INNER JOIN";
                  return false;
               }
               if (!match_kw("INNER") && !match_kw("JOIN"))
                  break;

               if (q.source_kind == LiveSqlSourceKind::View)
               {
                  err = "JOIN cannot be combined with a FROM view(...) call";
                  return false;
               }
               if (q.joins.size() >= kMaxLiveSqlJoins)
               {
                  err = "Exceeded maximum of " + std::to_string(kMaxLiveSqlJoins) +
                        " INNER JOIN clauses";
                  return false;
               }

               if (consume_kw("INNER"))
               {
                  if (!consume_kw("JOIN"))
                  {
                     err = "Expected JOIN after INNER";
                     return false;
                  }
               }
               else
               {
                  consume_kw("JOIN");
               }

               if (peek().kind != TokKind::Ident || is_clause_boundary_keyword(peek().upper))
               {
                  err = "Expected joined table name";
                  return false;
               }
               SqlJoinClause join;
               join.table = advance().text;

               if (!parse_optional_alias(join.alias, err))
                  return false;

               if (!consume_kw("ON"))
               {
                  err = "JOIN requires an explicit equi-join ON <left_col> = <right_col> clause";
                  return false;
               }

               if (!parse_column_ref(join.left, err))
                  return false;
               if (peek().kind != TokKind::Eq)
               {
                  err = "JOIN ON clause must use '=' equi-join operator";
                  return false;
               }
               advance();
               if (!parse_column_ref(join.right, err))
                  return false;

               q.joins.push_back(std::move(join));
            }
            return true;
         }

         std::shared_ptr<SqlExpr> parse_or(std::string& err)
         {
            auto left = parse_and(err);
            if (!err.empty())
               return nullptr;
            while (consume_kw("OR"))
            {
               auto right = parse_and(err);
               if (!err.empty())
                  return nullptr;
               auto node   = std::make_shared<SqlExpr>();
               node->kind  = SqlExpr::Kind::Or;
               node->left  = std::move(left);
               node->right = std::move(right);
               left        = std::move(node);
            }
            return left;
         }

         std::shared_ptr<SqlExpr> parse_and(std::string& err)
         {
            auto left = parse_not(err);
            if (!err.empty())
               return nullptr;
            while (consume_kw("AND"))
            {
               auto right = parse_not(err);
               if (!err.empty())
                  return nullptr;
               auto node   = std::make_shared<SqlExpr>();
               node->kind  = SqlExpr::Kind::And;
               node->left  = std::move(left);
               node->right = std::move(right);
               left        = std::move(node);
            }
            return left;
         }

         std::shared_ptr<SqlExpr> parse_not(std::string& err)
         {
            if (consume_kw("NOT"))
            {
               auto child = parse_not(err);
               if (!err.empty())
                  return nullptr;
               auto node  = std::make_shared<SqlExpr>();
               node->kind = SqlExpr::Kind::Not;
               node->left = std::move(child);
               return node;
            }
            return parse_primary(err);
         }

         std::shared_ptr<SqlExpr> parse_primary(std::string& err)
         {
            if (peek().kind == TokKind::LParen)
            {
               advance();
               auto inner = parse_or(err);
               if (!err.empty())
                  return nullptr;
               if (peek().kind != TokKind::RParen)
               {
                  err = "Expected ')' closing grouped predicate";
                  return nullptr;
               }
               advance();
               return inner;
            }

            SqlColumnRef col;
            if (!parse_column_ref(col, err))
               return nullptr;

            // IS [NOT] NULL
            if (consume_kw("IS"))
            {
               bool neg = consume_kw("NOT");
               if (!consume_kw("NULL"))
               {
                  err = "Expected NULL after IS";
                  return nullptr;
               }
               auto node     = std::make_shared<SqlExpr>();
               node->kind    = SqlExpr::Kind::IsNull;
               node->column  = std::move(col);
               node->negated = neg;
               return node;
            }

            bool trailing_not = consume_kw("NOT");

            // [NOT] IN (lit, ...)
            if (consume_kw("IN"))
            {
               if (peek().kind != TokKind::LParen)
               {
                  err = "Expected '(' after IN";
                  return nullptr;
               }
               advance();
               if (match_kw("SELECT"))
               {
                  err = "Subqueries in IN (...) are unsupported in muabase.live_sql.v1";
                  return nullptr;
               }
               std::vector<SqlLiteral> items;
               while (true)
               {
                  SqlLiteral lit;
                  if (!parse_literal(lit, err))
                     return nullptr;
                  items.push_back(std::move(lit));
                  if (peek().kind == TokKind::Comma)
                  {
                     advance();
                     continue;
                  }
                  break;
               }
               if (peek().kind != TokKind::RParen)
               {
                  err = "Expected ')' closing IN list";
                  return nullptr;
               }
               advance();
               auto node     = std::make_shared<SqlExpr>();
               node->kind    = SqlExpr::Kind::InList;
               node->column  = std::move(col);
               node->list    = std::move(items);
               node->negated = trailing_not;
               return node;
            }

            // [NOT] BETWEEN low AND high
            if (consume_kw("BETWEEN"))
            {
               SqlLiteral low, high;
               if (!parse_literal(low, err))
                  return nullptr;
               if (!consume_kw("AND"))
               {
                  err = "Expected AND in BETWEEN predicate";
                  return nullptr;
               }
               if (!parse_literal(high, err))
                  return nullptr;
               auto node     = std::make_shared<SqlExpr>();
               node->kind    = SqlExpr::Kind::Between;
               node->column  = std::move(col);
               node->low     = std::move(low);
               node->high    = std::move(high);
               node->negated = trailing_not;
               return node;
            }

            // [NOT] LIKE 'pattern'
            if (consume_kw("LIKE"))
            {
               SqlLiteral pat;
               if (!parse_literal(pat, err))
                  return nullptr;
               if (pat.kind != SqlLiteral::Kind::String && pat.kind != SqlLiteral::Kind::Param)
               {
                  err = "LIKE pattern must be a string literal or parameter";
                  return nullptr;
               }
               auto node     = std::make_shared<SqlExpr>();
               node->kind    = SqlExpr::Kind::Like;
               node->column  = std::move(col);
               node->rhs     = std::move(pat);
               node->negated = trailing_not;
               return node;
            }

            if (trailing_not)
            {
               err = "Expected IN, BETWEEN, or LIKE after NOT";
               return nullptr;
            }

            SqlCompareOp op;
            switch (peek().kind)
            {
               case TokKind::Eq:
                  op = SqlCompareOp::Eq;
                  break;
               case TokKind::Neq:
                  op = SqlCompareOp::Neq;
                  break;
               case TokKind::Lt:
                  op = SqlCompareOp::Lt;
                  break;
               case TokKind::Lte:
                  op = SqlCompareOp::Lte;
                  break;
               case TokKind::Gt:
                  op = SqlCompareOp::Gt;
                  break;
               case TokKind::Gte:
                  op = SqlCompareOp::Gte;
                  break;
               default:
                  err = "Expected comparison operator in WHERE predicate at offset " +
                        std::to_string(peek().pos);
                  return nullptr;
            }
            advance();

            SqlLiteral rhs;
            if (!parse_literal(rhs, err))
               return nullptr;

            auto node    = std::make_shared<SqlExpr>();
            node->kind   = SqlExpr::Kind::Comparison;
            node->column = std::move(col);
            node->op     = op;
            node->rhs    = std::move(rhs);
            return node;
         }

         bool parse_order_by(LiveSqlQuery& q, std::string& err)
         {
            while (true)
            {
               SqlColumnRef col;
               if (!parse_column_ref(col, err))
                  return false;
               bool desc = false;
               if (consume_kw("DESC"))
                  desc = true;
               else
                  consume_kw("ASC");

               q.order_by.push_back(SqlOrderBy{std::move(col), desc});
               if (peek().kind == TokKind::Comma)
               {
                  advance();
                  continue;
               }
               break;
            }
            return true;
         }

         std::vector<Token> _tokens;
         std::size_t        _pos = 0;
      };

      bool match_like(std::string_view text, std::string_view pattern) noexcept
      {
         std::size_t ti     = 0;
         std::size_t pi     = 0;
         std::size_t star_p = std::string_view::npos;
         std::size_t star_t = 0;

         while (ti < text.size())
         {
            if (pi < pattern.size() && (pattern[pi] == '_' || pattern[pi] == text[ti]))
            {
               ++ti;
               ++pi;
            }
            else if (pi < pattern.size() && pattern[pi] == '%')
            {
               star_p = pi++;
               star_t = ti;
            }
            else if (star_p != std::string_view::npos)
            {
               pi = star_p + 1;
               ti = ++star_t;
            }
            else
            {
               return false;
            }
         }
         while (pi < pattern.size() && pattern[pi] == '%')
            ++pi;
         return pi == pattern.size();
      }

      std::string normalize_hex(std::string_view s)
      {
         if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
            return to_lower_ascii(s);
         return "0x" + to_lower_ascii(s);
      }

      bool is_integer_lit(const SqlLiteral& l) noexcept
      {
         return l.kind == SqlLiteral::Kind::Int64 || l.kind == SqlLiteral::Kind::Uint64;
      }

      int compare_integers(const SqlLiteral& a, const SqlLiteral& b) noexcept
      {
         if (a.kind == SqlLiteral::Kind::Int64 && b.kind == SqlLiteral::Kind::Int64)
            return a.i64_val < b.i64_val ? -1 : (a.i64_val > b.i64_val ? 1 : 0);
         if (a.kind == SqlLiteral::Kind::Uint64 && b.kind == SqlLiteral::Kind::Uint64)
            return a.u64_val < b.u64_val ? -1 : (a.u64_val > b.u64_val ? 1 : 0);
         if (a.kind == SqlLiteral::Kind::Int64 && b.kind == SqlLiteral::Kind::Uint64)
         {
            if (a.i64_val < 0)
               return -1;
            const auto au = static_cast<std::uint64_t>(a.i64_val);
            return au < b.u64_val ? -1 : (au > b.u64_val ? 1 : 0);
         }
         // a is Uint64, b is Int64
         if (b.i64_val < 0)
            return 1;
         const auto bu = static_cast<std::uint64_t>(b.i64_val);
         return a.u64_val < bu ? -1 : (a.u64_val > bu ? 1 : 0);
      }

      std::optional<int> compare_literals(const SqlLiteral& lhs, const SqlLiteral& rhs)
      {
         if (lhs.kind == SqlLiteral::Kind::Null || rhs.kind == SqlLiteral::Kind::Null ||
             lhs.kind == SqlLiteral::Kind::Param || rhs.kind == SqlLiteral::Kind::Param)
         {
            return std::nullopt;
         }
         if (is_integer_lit(lhs) && is_integer_lit(rhs))
            return compare_integers(lhs, rhs);

         if (lhs.kind == SqlLiteral::Kind::Bool && rhs.kind == SqlLiteral::Kind::Bool)
         {
            if (lhs.bool_val == rhs.bool_val)
               return 0;
            return lhs.bool_val ? 1 : -1;
         }
         if ((lhs.kind == SqlLiteral::Kind::Hex && rhs.kind == SqlLiteral::Kind::Hex) ||
             (lhs.kind == SqlLiteral::Kind::Hex && rhs.kind == SqlLiteral::Kind::String) ||
             (lhs.kind == SqlLiteral::Kind::String && rhs.kind == SqlLiteral::Kind::Hex))
         {
            const auto a = normalize_hex(lhs.str_val);
            const auto b = normalize_hex(rhs.str_val);
            return a < b ? -1 : (a > b ? 1 : 0);
         }
         if (lhs.kind == SqlLiteral::Kind::String && rhs.kind == SqlLiteral::Kind::String)
            return lhs.str_val < rhs.str_val ? -1 : (lhs.str_val > rhs.str_val ? 1 : 0);

         return std::nullopt;
      }

      bool eval_comparison(const SqlLiteral& lhs, SqlCompareOp op, const SqlLiteral& rhs)
      {
         auto cmp = compare_literals(lhs, rhs);
         if (!cmp.has_value())
            return false;
         switch (op)
         {
            case SqlCompareOp::Eq:
               return *cmp == 0;
            case SqlCompareOp::Neq:
               return *cmp != 0;
            case SqlCompareOp::Lt:
               return *cmp < 0;
            case SqlCompareOp::Lte:
               return *cmp <= 0;
            case SqlCompareOp::Gt:
               return *cmp > 0;
            case SqlCompareOp::Gte:
               return *cmp >= 0;
         }
         return false;
      }

      using FlatJsonMap = std::unordered_map<std::string, SqlLiteral>;

      void skip_ws(std::string_view s, std::size_t& i) noexcept
      {
         while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])))
            ++i;
      }

      bool parse_json_string(std::string_view s, std::size_t& i, std::string& out)
      {
         if (i >= s.size() || s[i] != '"')
            return false;
         ++i;
         out.clear();
         while (i < s.size())
         {
            const char c = s[i++];
            if (c == '"')
               return true;
            if (c == '\\')
            {
               if (i >= s.size())
                  return false;
               const char esc = s[i++];
               switch (esc)
               {
                  case '"':
                     out.push_back('"');
                     break;
                  case '\\':
                     out.push_back('\\');
                     break;
                  case '/':
                     out.push_back('/');
                     break;
                  case 'b':
                     out.push_back('\b');
                     break;
                  case 'f':
                     out.push_back('\f');
                     break;
                  case 'n':
                     out.push_back('\n');
                     break;
                  case 'r':
                     out.push_back('\r');
                     break;
                  case 't':
                     out.push_back('\t');
                     break;
                  case 'u':
                     if (i + 4 > s.size())
                        return false;
                     i += 4;
                     break;
                  default:
                     out.push_back(esc);
                     break;
               }
            }
            else
            {
               out.push_back(c);
            }
         }
         return false;
      }

      bool skip_json_composite(std::string_view s, std::size_t& i)
      {
         if (i >= s.size() || (s[i] != '{' && s[i] != '['))
            return false;
         int  depth     = 0;
         bool in_string = false;
         while (i < s.size())
         {
            const char c = s[i++];
            if (in_string)
            {
               if (c == '\\' && i < s.size())
                  ++i;
               else if (c == '"')
                  in_string = false;
               continue;
            }
            if (c == '"')
               in_string = true;
            else if (c == '{' || c == '[')
               ++depth;
            else if (c == '}' || c == ']')
            {
               --depth;
               if (depth == 0)
                  return true;
            }
         }
         return false;
      }

      bool parse_flat_json_object(std::string_view json, FlatJsonMap& fields)
      {
         std::size_t i = 0;
         skip_ws(json, i);
         if (i >= json.size() || json[i] != '{')
            return false;
         ++i;
         skip_ws(json, i);
         if (i < json.size() && json[i] == '}')
            return true;

         while (i < json.size())
         {
            skip_ws(json, i);
            std::string key;
            if (!parse_json_string(json, i, key))
               return false;
            skip_ws(json, i);
            if (i >= json.size() || json[i] != ':')
               return false;
            ++i;
            skip_ws(json, i);
            if (i >= json.size())
               return false;

            const char c = json[i];
            if (c == '"')
            {
               std::string val;
               if (!parse_json_string(json, i, val))
                  return false;
               fields.emplace(std::move(key), SqlLiteral::make_string(std::move(val)));
            }
            else if (c == '{' || c == '[')
            {
               if (!skip_json_composite(json, i))
                  return false;
            }
            else if (json.substr(i).starts_with("true"))
            {
               i += 4;
               fields.emplace(std::move(key), SqlLiteral::make_bool(true));
            }
            else if (json.substr(i).starts_with("false"))
            {
               i += 5;
               fields.emplace(std::move(key), SqlLiteral::make_bool(false));
            }
            else if (json.substr(i).starts_with("null"))
            {
               i += 4;
               fields.emplace(std::move(key), SqlLiteral::make_null());
            }
            else if (c == '-' || std::isdigit(static_cast<unsigned char>(c)))
            {
               const std::size_t start = i;
               if (c == '-')
                  ++i;
               while (i < json.size() && std::isdigit(static_cast<unsigned char>(json[i])))
                  ++i;
               if (i < json.size() &&
                   (json[i] == '.' || json[i] == 'e' || json[i] == 'E'))
               {
                  // Skip non-integer JSON field rather than treating as integer
                  while (i < json.size() && json[i] != ',' && json[i] != '}' &&
                         !std::isspace(static_cast<unsigned char>(json[i])))
                     ++i;
               }
               else
               {
                  const auto tok = json.substr(start, i - start);
                  if (tok.front() == '-')
                  {
                     std::int64_t val = 0;
                     auto [ptr, ec] =
                         std::from_chars(tok.data(), tok.data() + tok.size(), val);
                     if (ec == std::errc{} && ptr == tok.data() + tok.size())
                        fields.emplace(std::move(key), SqlLiteral::make_i64(val));
                  }
                  else
                  {
                     std::uint64_t uval = 0;
                     auto [ptr, ec] =
                         std::from_chars(tok.data(), tok.data() + tok.size(), uval);
                     if (ec == std::errc{} && ptr == tok.data() + tok.size())
                     {
                        if (uval <=
                            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
                           fields.emplace(std::move(key),
                                          SqlLiteral::make_i64(static_cast<std::int64_t>(uval)));
                        else
                           fields.emplace(std::move(key), SqlLiteral::make_u64(uval));
                     }
                  }
               }
            }
            else
            {
               return false;
            }

            skip_ws(json, i);
            if (i < json.size() && json[i] == ',')
            {
               ++i;
               continue;
            }
            if (i < json.size() && json[i] == '}')
               return true;
            return false;
         }
         return false;
      }

      const SqlLiteral* lookup_field(const FlatJsonMap& fields, const SqlColumnRef& ref)
      {
         if (!ref.table_or_alias.empty())
         {
            const std::string qualified = ref.table_or_alias + "." + ref.column;
            if (auto it = fields.find(qualified); it != fields.end())
               return &it->second;
         }
         if (auto it = fields.find(ref.column); it != fields.end())
            return &it->second;
         return nullptr;
      }

      bool eval_expr(const SqlExpr& expr, const FlatJsonMap& fields)
      {
         switch (expr.kind)
         {
            case SqlExpr::Kind::And:
               return expr.left && expr.right && eval_expr(*expr.left, fields) &&
                      eval_expr(*expr.right, fields);
            case SqlExpr::Kind::Or:
               return (expr.left && eval_expr(*expr.left, fields)) ||
                      (expr.right && eval_expr(*expr.right, fields));
            case SqlExpr::Kind::Not:
               return expr.left && !eval_expr(*expr.left, fields);
            case SqlExpr::Kind::IsNull:
            {
               const auto* val     = lookup_field(fields, expr.column);
               const bool  is_null = (val == nullptr || val->kind == SqlLiteral::Kind::Null);
               return expr.negated ? !is_null : is_null;
            }
            case SqlExpr::Kind::Comparison:
            {
               const auto* val = lookup_field(fields, expr.column);
               if (!val)
                  return false;
               return eval_comparison(*val, expr.op, expr.rhs);
            }
            case SqlExpr::Kind::Between:
            {
               const auto* val = lookup_field(fields, expr.column);
               if (!val)
                  return false;
               const bool matched = eval_comparison(*val, SqlCompareOp::Gte, expr.low) &&
                                    eval_comparison(*val, SqlCompareOp::Lte, expr.high);
               return expr.negated ? !matched : matched;
            }
            case SqlExpr::Kind::InList:
            {
               const auto* val = lookup_field(fields, expr.column);
               if (!val)
                  return false;
               bool found = false;
               for (const auto& item : expr.list)
               {
                  if (eval_comparison(*val, SqlCompareOp::Eq, item))
                  {
                     found = true;
                     break;
                  }
               }
               return expr.negated ? !found : found;
            }
            case SqlExpr::Kind::Like:
            {
               const auto* val = lookup_field(fields, expr.column);
               if (!val || val->kind != SqlLiteral::Kind::String ||
                   expr.rhs.kind != SqlLiteral::Kind::String)
                  return false;
               const bool matched = match_like(val->str_val, expr.rhs.str_val);
               return expr.negated ? !matched : matched;
            }
         }
         return false;
      }

      bool column_matches_primary(const SqlColumnRef& col,
                                  std::string_view    pk,
                                  std::string_view    source_name,
                                  std::string_view    source_alias) noexcept
      {
         if (col.column != pk)
            return false;
         if (col.table_or_alias.empty())
            return true;
         return col.table_or_alias == source_name ||
                (!source_alias.empty() && col.table_or_alias == source_alias);
      }

      void collect_key_prefix(const SqlExpr&         expr,
                              std::string_view       pk,
                              std::string_view       source_name,
                              std::string_view       source_alias,
                              std::vector<std::byte>& best)
      {
         if (expr.kind == SqlExpr::Kind::And)
         {
            if (expr.left)
               collect_key_prefix(*expr.left, pk, source_name, source_alias, best);
            if (expr.right)
               collect_key_prefix(*expr.right, pk, source_name, source_alias, best);
            return;
         }
         if (expr.kind == SqlExpr::Kind::Or || expr.kind == SqlExpr::Kind::Not)
            return;

         if (!column_matches_primary(expr.column, pk, source_name, source_alias))
            return;

         std::string_view candidate;
         if (expr.kind == SqlExpr::Kind::Comparison && expr.op == SqlCompareOp::Eq &&
             (expr.rhs.kind == SqlLiteral::Kind::String || expr.rhs.kind == SqlLiteral::Kind::Hex))
         {
            candidate = expr.rhs.str_val;
         }
         else if (expr.kind == SqlExpr::Kind::Like && !expr.negated &&
                  expr.rhs.kind == SqlLiteral::Kind::String)
         {
            const auto pos = expr.rhs.str_val.find_first_of("%_");
            candidate      = (pos == std::string::npos) ? std::string_view(expr.rhs.str_val)
                                                        : std::string_view(expr.rhs.str_val).substr(0, pos);
         }

         if (candidate.size() > best.size())
         {
            best.resize(candidate.size());
            for (std::size_t i = 0; i < candidate.size(); ++i)
               best[i] = static_cast<std::byte>(candidate[i]);
         }
      }

   }  // namespace

   LiveSqlParseResult parse_live_sql(std::string_view sql)
   {
      auto tok = tokenize(sql);
      if (!tok.error.empty())
         return LiveSqlParseResult{std::nullopt, std::move(tok.error)};
      Parser parser(std::move(tok.tokens));
      return parser.parse();
   }

   std::vector<std::string> referenced_tables(const LiveSqlQuery& query)
   {
      if (query.source_kind != LiveSqlSourceKind::Table)
         return {};
      std::vector<std::string> out;
      out.push_back(query.source_name);
      for (const auto& j : query.joins)
      {
         if (std::find(out.begin(), out.end(), j.table) == out.end())
            out.push_back(j.table);
      }
      return out;
   }

   std::vector<std::byte> extract_key_prefix(const LiveSqlQuery& query,
                                             std::string_view    primary_key_column)
   {
      std::vector<std::byte> best;
      if (!query.where_expr || query.source_kind != LiveSqlSourceKind::Table ||
          primary_key_column.empty())
         return best;
      collect_key_prefix(*query.where_expr, primary_key_column, query.source_name,
                         query.source_alias, best);
      return best;
   }

   bool matches_json_row(const LiveSqlQuery& query, std::string_view flat_json_object)
   {
      if (!query.where_expr)
         return true;
      FlatJsonMap fields;
      if (!parse_flat_json_object(flat_json_object, fields))
         return false;
      return eval_expr(*query.where_expr, fields);
   }

}  // namespace veritrie
