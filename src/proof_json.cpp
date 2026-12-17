#include <veritrie/detail/temp_dir.hpp>
#include <veritrie/proof.hpp>

#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace veritrie
{
   namespace
   {
      constexpr char kHex[] = "0123456789abcdef";
   }

   std::string bytes_to_hex(std::span<const std::byte> data)
   {
      std::string out;
      out.reserve(data.size() * 2);
      for (std::byte b : data)
      {
         auto v = std::to_integer<std::uint8_t>(b);
         out.push_back(kHex[v >> 4]);
         out.push_back(kHex[v & 0x0Fu]);
      }
      return out;
   }

   std::string checksum_to_hex(const Checksum256& digest)
   {
      return bytes_to_hex({reinterpret_cast<const std::byte*>(digest.data()), digest.size()});
   }

   std::optional<std::vector<std::byte>> hex_to_bytes(std::string_view hex)
   {
      if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
         hex.remove_prefix(2);
      if (hex.size() % 2 != 0)
         return std::nullopt;
      auto nibble = [](char c) -> int
      {
         if (c >= '0' && c <= '9')
            return c - '0';
         if (c >= 'a' && c <= 'f')
            return 10 + (c - 'a');
         if (c >= 'A' && c <= 'F')
            return 10 + (c - 'A');
         return -1;
      };
      std::vector<std::byte> out;
      out.reserve(hex.size() / 2);
      for (std::size_t i = 0; i < hex.size(); i += 2)
      {
         int hi = nibble(hex[i]);
         int lo = nibble(hex[i + 1]);
         if (hi < 0 || lo < 0)
            return std::nullopt;
         out.push_back(static_cast<std::byte>((hi << 4) | lo));
      }
      return out;
   }

   std::optional<Checksum256> hex_to_checksum(std::string_view hex)
   {
      auto bytes = hex_to_bytes(hex);
      if (!bytes || bytes->size() != 32)
         return std::nullopt;
      Checksum256 out{};
      std::memcpy(out.data(), bytes->data(), 32);
      return out;
   }

   namespace
   {
      void append_json_string(std::string& out, std::string_view s)
      {
         out.push_back('"');
         for (unsigned char c : s)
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
                  if (c < 0x20)
                  {
                     out += "\\u00";
                     out.push_back(kHex[c >> 4]);
                     out.push_back(kHex[c & 0x0Fu]);
                  }
                  else
                  {
                     out.push_back(static_cast<char>(c));
                  }
                  break;
            }
         }
         out.push_back('"');
      }

      class MiniJsonParser
      {
        public:
         explicit MiniJsonParser(std::string_view src) : _s(src) {}

         void skip_ws()
         {
            while (_pos < _s.size() && std::isspace(static_cast<unsigned char>(_s[_pos])))
               ++_pos;
         }

         bool consume(char c)
         {
            skip_ws();
            if (_pos < _s.size() && _s[_pos] == c)
            {
               ++_pos;
               return true;
            }
            return false;
         }

         bool eof()
         {
            skip_ws();
            return _pos == _s.size();
         }

         std::optional<std::string> parse_string()
         {
            if (!consume('"'))
               return std::nullopt;
            std::string out;
            while (_pos < _s.size())
            {
               unsigned char uc = static_cast<unsigned char>(_s[_pos++]);
               if (uc == '"')
                  return out;
               if (uc < 0x20)
                  return std::nullopt;
               if (uc == '\\')
               {
                  if (_pos >= _s.size())
                     return std::nullopt;
                  char esc = _s[_pos++];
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
                     {
                        if (_pos + 4 > _s.size())
                           return std::nullopt;
                        unsigned code = 0;
                        for (int i = 0; i < 4; ++i)
                        {
                           char h = _s[_pos++];
                           code <<= 4;
                           if (h >= '0' && h <= '9')
                              code |= static_cast<unsigned>(h - '0');
                           else if (h >= 'a' && h <= 'f')
                              code |= static_cast<unsigned>(10 + h - 'a');
                           else if (h >= 'A' && h <= 'F')
                              code |= static_cast<unsigned>(10 + h - 'A');
                           else
                              return std::nullopt;
                        }
                        if (code > 0x7Fu)
                           return std::nullopt;
                        out.push_back(static_cast<char>(code));
                        break;
                     }
                     default:
                        return std::nullopt;
                  }
               }
               else
               {
                  out.push_back(static_cast<char>(uc));
               }
            }
            return std::nullopt;
         }

         bool consume_null()
         {
            skip_ws();
            if (_s.substr(_pos, 4) == "null")
            {
               _pos += 4;
               return true;
            }
            return false;
         }

         std::optional<bool> parse_bool()
         {
            skip_ws();
            if (_s.substr(_pos, 4) == "true")
            {
               _pos += 4;
               return true;
            }
            if (_s.substr(_pos, 5) == "false")
            {
               _pos += 5;
               return false;
            }
            return std::nullopt;
         }

         std::optional<std::uint64_t> parse_u64()
         {
            skip_ws();
            if (_pos >= _s.size() || !std::isdigit(static_cast<unsigned char>(_s[_pos])))
               return std::nullopt;
            if (_s[_pos] == '0' && _pos + 1 < _s.size() &&
                std::isdigit(static_cast<unsigned char>(_s[_pos + 1])))
            {
               return std::nullopt;
            }
            std::uint64_t val = 0;
            while (_pos < _s.size() && std::isdigit(static_cast<unsigned char>(_s[_pos])))
            {
               std::uint64_t digit = static_cast<std::uint64_t>(_s[_pos++] - '0');
               if (val > (UINT64_MAX - digit) / 10)
                  return std::nullopt;
               val = val * 10 + digit;
            }
            return val;
         }

         template <typename Fn>
         bool parse_object(Fn&& on_field)
         {
            if (!consume('{'))
               return false;
            if (consume('}'))
               return true;
            while (true)
            {
               auto key = parse_string();
               if (!key || !consume(':'))
                  return false;
               if (!on_field(*key))
                  return false;
               if (consume('}'))
                  return true;
               if (!consume(','))
                  return false;
            }
         }

         template <typename Fn>
         bool parse_array(Fn&& on_elem)
         {
            if (!consume('['))
               return false;
            if (consume(']'))
               return true;
            while (true)
            {
               if (!on_elem())
                  return false;
               if (consume(']'))
                  return true;
               if (!consume(','))
                  return false;
            }
         }

        private:
         std::string_view _s;
         std::size_t      _pos = 0;
      };

      void append_anchor_json(std::string& out, const BlockHeaderAnchor& anchor)
      {
         out += "{\"blockNum\":";
         out += std::to_string(anchor.block_num);
         out += ",\"blockId\":";
         append_json_string(out, anchor.block_id);
         out += ",\"producer\":";
         append_json_string(out, anchor.producer);
         out += ",\"stateRoot\":";
         append_json_string(out, checksum_to_hex(anchor.state_root));
         out += ",\"headerSignature\":";
         append_json_string(out, anchor.header_signature);
         out.push_back('}');
      }

      void append_sibling_json(std::string& out, const MerkleSibling& sib)
      {
         out += "{\"branchByte\":";
         out += std::to_string(static_cast<std::uint32_t>(sib.branch_byte));
         out += ",\"isLeaf\":";
         out += sib.is_leaf ? "true" : "false";
         out += ",\"edgePrefixHex\":";
         append_json_string(out, bytes_to_hex(sib.edge_prefix));
         out += ",\"coreHash\":";
         append_json_string(out, checksum_to_hex(sib.core_hash));
         out.push_back('}');
      }

      bool parse_hex_vec(MiniJsonParser& p, std::vector<std::byte>& dst)
      {
         auto s = p.parse_string();
         if (!s)
            return false;
         auto b = hex_to_bytes(*s);
         if (!b)
            return false;
         dst = std::move(*b);
         return true;
      }

      bool parse_checksum_field(MiniJsonParser& p, Checksum256& dst)
      {
         auto s = p.parse_string();
         if (!s)
            return false;
         auto c = hex_to_checksum(*s);
         if (!c)
            return false;
         dst = *c;
         return true;
      }

      bool parse_anchor_obj(MiniJsonParser& p, BlockHeaderAnchor& anchor, bool& has_state_root)
      {
         return p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "blockNum")
                {
                   auto n = p.parse_u64();
                   if (!n || *n > UINT32_MAX)
                      return false;
                   anchor.block_num = static_cast<std::uint32_t>(*n);
                   return true;
                }
                if (k == "blockId")
                {
                   auto s = p.parse_string();
                   if (!s)
                      return false;
                   anchor.block_id = std::move(*s);
                   return true;
                }
                if (k == "producer")
                {
                   auto s = p.parse_string();
                   if (!s)
                      return false;
                   anchor.producer = std::move(*s);
                   return true;
                }
                if (k == "stateRoot")
                {
                   has_state_root = parse_checksum_field(p, anchor.state_root);
                   return has_state_root;
                }
                if (k == "headerSignature")
                {
                   auto s = p.parse_string();
                   if (!s)
                      return false;
                   anchor.header_signature = std::move(*s);
                   return true;
                }
                return false;
             });
      }

      std::optional<MerkleSibling> parse_sibling_obj(MiniJsonParser& p)
      {
         MerkleSibling sib;
         bool          ok = p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "branchByte")
                {
                   auto n = p.parse_u64();
                   if (!n || *n > 255)
                      return false;
                   sib.branch_byte = static_cast<std::uint8_t>(*n);
                   return true;
                }
                if (k == "isLeaf")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   sib.is_leaf = *b;
                   return true;
                }
                if (k == "edgePrefixHex")
                   return parse_hex_vec(p, sib.edge_prefix);
                if (k == "coreHash")
                   return parse_checksum_field(p, sib.core_hash);
                return false;
             });
         if (!ok)
            return std::nullopt;
         return sib;
      }

      void append_range_node_json(std::string& out, const RangeProofNode& node)
      {
         out += "{\"edgePrefixHex\":";
         append_json_string(out, bytes_to_hex(node.edge_prefix));
         out += ",\"hasPrunedTerminal\":";
         out += node.has_pruned_terminal ? "true" : "false";
         out += ",\"prunedTerminalHash\":";
         append_json_string(out, checksum_to_hex(node.pruned_terminal_hash));
         out += ",\"prunedSiblings\":[";
         for (std::size_t i = 0; i < node.pruned_siblings.size(); ++i)
         {
            if (i > 0)
               out.push_back(',');
            append_sibling_json(out, node.pruned_siblings[i]);
         }
         out += "],\"expandedChildren\":[";
         for (std::size_t i = 0; i < node.expanded_children.size(); ++i)
         {
            if (i > 0)
               out.push_back(',');
            const auto& ch = node.expanded_children[i];
            out += "{\"branchByte\":";
            out += std::to_string(static_cast<std::uint32_t>(ch.branch_byte));
            out += ",\"node\":";
            append_range_node_json(out, *ch.node);
            out.push_back('}');
         }
         out += "]}";
      }

      std::optional<RangeProofNode> parse_range_node_obj(MiniJsonParser& p, std::size_t depth)
      {
         if (depth > 512)
            return std::nullopt;
         RangeProofNode node;
         bool           ok = p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "edgePrefixHex")
                   return parse_hex_vec(p, node.edge_prefix);
                if (k == "hasPrunedTerminal")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   node.has_pruned_terminal = *b;
                   return true;
                }
                if (k == "prunedTerminalHash")
                   return parse_checksum_field(p, node.pruned_terminal_hash);
                if (k == "prunedSiblings")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          auto sib = parse_sibling_obj(p);
                          if (!sib)
                             return false;
                          node.pruned_siblings.push_back(std::move(*sib));
                          return true;
                       });
                }
                if (k == "expandedChildren")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          std::uint8_t                  b = 0;
                          bool                          has_b = false;
                          std::optional<RangeProofNode> cnode;
                          bool                          cok = p.parse_object(
                              [&](const std::string& ck) -> bool
                              {
                                 if (ck == "branchByte")
                                 {
                                    auto n = p.parse_u64();
                                    if (!n || *n > 255)
                                       return false;
                                    b     = static_cast<std::uint8_t>(*n);
                                    has_b = true;
                                    return true;
                                 }
                                 if (ck == "node")
                                 {
                                    cnode = parse_range_node_obj(p, depth + 1);
                                    return cnode.has_value();
                                 }
                                 return false;
                              });
                          if (!cok || !has_b || !cnode)
                             return false;
                          node.expanded_children.emplace_back(b, std::move(*cnode));
                          return true;
                       });
                }
                return false;
             });
         if (!ok)
            return std::nullopt;
         return node;
      }

      void append_diff_node_json(std::string& out, const DiffProofNode& node)
      {
         out += "{\"kind\":";
         switch (node.kind)
         {
            case DiffProofNode::Kind::Empty:
               append_json_string(out, "empty");
               break;
            case DiffProofNode::Kind::Leaf:
               append_json_string(out, "leaf");
               break;
            case DiffProofNode::Kind::Opaque:
               append_json_string(out, "opaque");
               break;
            case DiffProofNode::Kind::Split:
               append_json_string(out, "split");
               break;
         }
         out += ",\"edgePrefixHex\":";
         append_json_string(out, bytes_to_hex(node.edge_prefix));
         out += ",\"coreHash\":";
         append_json_string(out, checksum_to_hex(node.core_hash));
         out += ",\"hasTerminal\":";
         out += node.has_terminal ? "true" : "false";
         out += ",\"terminalHash\":";
         append_json_string(out, checksum_to_hex(node.terminal_hash));
         out += ",\"children\":[";
         for (std::size_t i = 0; i < node.children.size(); ++i)
         {
            if (i > 0)
               out.push_back(',');
            const auto& ch = node.children[i];
            out += "{\"branchByte\":";
            out += std::to_string(static_cast<std::uint32_t>(ch.branch_byte));
            out += ",\"node\":";
            append_diff_node_json(out, *ch.node);
            out.push_back('}');
         }
         out += "]}";
      }

      std::optional<DiffProofNode> parse_diff_node_obj(MiniJsonParser& p, std::size_t depth)
      {
         if (depth > 512)
            return std::nullopt;
         DiffProofNode node;
         bool          has_kind = false;
         bool          ok       = p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "kind")
                {
                   auto s = p.parse_string();
                   if (!s)
                      return false;
                   if (*s == "empty")
                      node.kind = DiffProofNode::Kind::Empty;
                   else if (*s == "leaf")
                      node.kind = DiffProofNode::Kind::Leaf;
                   else if (*s == "opaque")
                      node.kind = DiffProofNode::Kind::Opaque;
                   else if (*s == "split")
                      node.kind = DiffProofNode::Kind::Split;
                   else
                      return false;
                   has_kind = true;
                   return true;
                }
                if (k == "edgePrefixHex")
                   return parse_hex_vec(p, node.edge_prefix);
                if (k == "coreHash")
                   return parse_checksum_field(p, node.core_hash);
                if (k == "hasTerminal")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   node.has_terminal = *b;
                   return true;
                }
                if (k == "terminalHash")
                   return parse_checksum_field(p, node.terminal_hash);
                if (k == "children")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          std::uint8_t                 b     = 0;
                          bool                         has_b = false;
                          std::optional<DiffProofNode> cnode;
                          bool                         cok = p.parse_object(
                              [&](const std::string& ck) -> bool
                              {
                                 if (ck == "branchByte")
                                 {
                                    auto n = p.parse_u64();
                                    if (!n || *n > 255)
                                       return false;
                                    b     = static_cast<std::uint8_t>(*n);
                                    has_b = true;
                                    return true;
                                 }
                                 if (ck == "node")
                                 {
                                    cnode = parse_diff_node_obj(p, depth + 1);
                                    return cnode.has_value();
                                 }
                                 return false;
                              });
                          if (!cok || !has_b || !cnode)
                             return false;
                          node.children.emplace_back(b, std::move(*cnode));
                          return true;
                       });
                }
                return false;
             });
         if (!ok || !has_kind)
            return std::nullopt;
         return node;
      }
   }  // namespace

   std::string anchored_proof_to_json(const AnchoredMerkleProof& bundle)
   {
      std::string out;
      out.reserve(512);
      out += "{\"version\":";
      append_json_string(out, bundle.version);
      out += ",\"anchor\":";
      append_anchor_json(out, bundle.anchor);
      out += ",\"valueTag\":";
      out += std::to_string(static_cast<std::uint32_t>(bundle.value_tag));
      out += ",\"valueHex\":";
      append_json_string(out, bundle.value_redacted ? std::string_view{} : bytes_to_hex(bundle.value));
      if (bundle.value_redacted)
      {
         out += ",\"valueRedacted\":true,\"entryHash\":";
         append_json_string(out, checksum_to_hex(bundle.entry_hash));
      }
      out += ",\"proof\":{\"isInclusion\":";
      out += bundle.proof.is_inclusion ? "true" : "false";
      out += ",\"emptyTree\":";
      out += bundle.proof.empty_tree ? "true" : "false";
      out += ",\"singleEntry\":";
      out += bundle.proof.single_entry ? "true" : "false";
      out += ",\"targetKeyHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.target_key));
      out += ",\"rootPrefixHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.root_prefix));
      out += ",\"witnessKeyHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.witness_key));
      out += ",\"witnessCoreHash\":";
      append_json_string(out, checksum_to_hex(bundle.proof.witness_core_hash));
      out += ",\"steps\":[";
      for (std::size_t i = 0; i < bundle.proof.steps.size(); ++i)
      {
         if (i > 0)
            out.push_back(',');
         const auto& step = bundle.proof.steps[i];
         out += "{\"edgePrefixHex\":";
         append_json_string(out, bytes_to_hex(step.edge_prefix));
         out += ",\"hasTerminal\":";
         out += step.has_terminal ? "true" : "false";
         out += ",\"terminalHash\":";
         append_json_string(out, checksum_to_hex(step.terminal_hash));
         out += ",\"siblings\":[";
         for (std::size_t j = 0; j < step.siblings.size(); ++j)
         {
            if (j > 0)
               out.push_back(',');
            append_sibling_json(out, step.siblings[j]);
         }
         out += "]}";
      }
      out += "]}}";
      return out;
   }

   std::optional<AnchoredMerkleProof> anchored_proof_from_json(std::string_view json)
   {
      MiniJsonParser      p{json};
      AnchoredMerkleProof bundle;

      bool has_version    = false;
      bool has_anchor     = false;
      bool has_proof      = false;
      bool has_state_root = false;
      bool has_is_inc     = false;

      auto parse_step = [&]() -> std::optional<MerkleProofStep>
      {
         MerkleProofStep step;
         bool            ok = p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "edgePrefixHex")
                   return parse_hex_vec(p, step.edge_prefix);
                if (k == "hasTerminal")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   step.has_terminal = *b;
                   return true;
                }
                if (k == "terminalHash")
                   return parse_checksum_field(p, step.terminal_hash);
                if (k == "siblings")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          auto sib = parse_sibling_obj(p);
                          if (!sib)
                             return false;
                          step.siblings.push_back(std::move(*sib));
                          return true;
                       });
                }
                return false;
             });
         if (!ok)
            return std::nullopt;
         return step;
      };

      auto parse_proof = [&]() -> bool
      {
         return p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "isInclusion")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.is_inclusion = *b;
                   has_is_inc                = true;
                   return true;
                }
                if (k == "emptyTree")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.empty_tree = *b;
                   return true;
                }
                if (k == "singleEntry")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.single_entry = *b;
                   return true;
                }
                if (k == "targetKeyHex")
                   return parse_hex_vec(p, bundle.proof.target_key);
                if (k == "rootPrefixHex")
                   return parse_hex_vec(p, bundle.proof.root_prefix);
                if (k == "witnessKeyHex")
                   return parse_hex_vec(p, bundle.proof.witness_key);
                if (k == "witnessCoreHash")
                   return parse_checksum_field(p, bundle.proof.witness_core_hash);
                if (k == "steps")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          auto step = parse_step();
                          if (!step)
                             return false;
                          bundle.proof.steps.push_back(std::move(*step));
                          return true;
                       });
                }
                return false;
             });
      };

      bool ok = p.parse_object(
          [&](const std::string& k) -> bool
          {
             if (k == "version")
             {
                auto s = p.parse_string();
                if (!s)
                   return false;
                bundle.version = std::move(*s);
                has_version    = true;
                return true;
             }
             if (k == "anchor")
             {
                has_anchor = parse_anchor_obj(p, bundle.anchor, has_state_root);
                return has_anchor;
             }
             if (k == "valueTag")
             {
                auto n = p.parse_u64();
                if (!n || *n > 1)
                   return false;
                bundle.value_tag = static_cast<ValueTag>(*n);
                return true;
             }
             if (k == "valueHex")
                return parse_hex_vec(p, bundle.value);
             if (k == "valueRedacted")
             {
                auto b = p.parse_bool();
                if (!b)
                   return false;
                bundle.value_redacted = *b;
                return true;
             }
             if (k == "entryHash")
                return parse_checksum_field(p, bundle.entry_hash);
             if (k == "proof")
             {
                has_proof = parse_proof();
                return has_proof;
             }
             return false;
          });

      if (!ok || !p.eof() || !has_version || !has_anchor || !has_proof || !has_state_root ||
          !has_is_inc || bundle.version != kAnchoredProofVersion)
      {
         return std::nullopt;
      }
      return bundle;
   }

   bool verify_anchored_proof(const AnchoredMerkleProof& bundle)
   {
      if (bundle.version != kAnchoredProofVersion)
         return false;
      if (bundle.value_redacted)
      {
         if (!bundle.proof.is_inclusion || !bundle.value.empty() ||
             bundle.entry_hash == Checksum256{})
         {
            return false;
         }
         return Merkleizer::verify_inclusion_digest(
             bundle.anchor.state_root, bundle.proof.target_key, bundle.entry_hash, bundle.proof);
      }
      if (bundle.proof.is_inclusion)
      {
         return Merkleizer::verify_inclusion(bundle.anchor.state_root, bundle.proof.target_key,
                                             bundle.value, bundle.proof, bundle.value_tag);
      }
      return Merkleizer::verify_non_inclusion(bundle.anchor.state_root, bundle.proof.target_key,
                                              bundle.proof);
   }

   std::string anchored_range_proof_to_json(const AnchoredRangeProof& bundle)
   {
      std::string out;
      out.reserve(1024);
      out += "{\"version\":";
      append_json_string(out, bundle.version);
      out += ",\"anchor\":";
      append_anchor_json(out, bundle.anchor);
      out += ",\"proof\":{\"lowerKeyHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.lower_key));
      out += ",\"upperKeyHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.upper_key));
      out += ",\"limit\":";
      out += std::to_string(bundle.proof.limit);
      out += ",\"emptyTree\":";
      out += bundle.proof.empty_tree ? "true" : "false";
      out += ",\"singleEntry\":";
      out += bundle.proof.single_entry ? "true" : "false";
      out += ",\"prunedRoot\":";
      out += bundle.proof.pruned_root ? "true" : "false";
      out += ",\"hasMore\":";
      out += bundle.proof.has_more ? "true" : "false";
      out += ",\"nextKeyHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.next_key));
      out += ",\"nextEntryHash\":";
      append_json_string(out, checksum_to_hex(bundle.proof.next_entry_hash));
      out += ",\"rootPrefixHex\":";
      append_json_string(out, bytes_to_hex(bundle.proof.root_prefix));
      out += ",\"rootCoreHash\":";
      append_json_string(out, checksum_to_hex(bundle.proof.root_core_hash));
      out += ",\"rootNode\":";
      if (bundle.proof.root_node.has_value())
         append_range_node_json(out, *bundle.proof.root_node);
      else
         out += "null";
      out += ",\"entries\":[";
      for (std::size_t i = 0; i < bundle.proof.entries.size(); ++i)
      {
         if (i > 0)
            out.push_back(',');
         const auto& e = bundle.proof.entries[i];
         out += "{\"keyHex\":";
         append_json_string(out, bytes_to_hex(e.key));
         out += ",\"valueTag\":";
         out += std::to_string(static_cast<std::uint32_t>(e.value_tag));
         out += ",\"valueHex\":";
         append_json_string(out, e.value_redacted ? std::string_view{} : bytes_to_hex(e.value));
         out += ",\"valueRedacted\":";
         out += e.value_redacted ? "true" : "false";
         out += ",\"entryHash\":";
         append_json_string(out, checksum_to_hex(e.entry_hash));
         out.push_back('}');
      }
      out += "]}}";
      return out;
   }

   std::optional<AnchoredRangeProof> anchored_range_proof_from_json(std::string_view json)
   {
      MiniJsonParser     p{json};
      AnchoredRangeProof bundle;
      bool               has_version    = false;
      bool               has_anchor     = false;
      bool               has_proof      = false;
      bool               has_state_root = false;

      auto parse_entry = [&]() -> std::optional<RangeProofEntry>
      {
         RangeProofEntry e;
         bool            ok = p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "keyHex")
                   return parse_hex_vec(p, e.key);
                if (k == "valueTag")
                {
                   auto n = p.parse_u64();
                   if (!n || *n > 1)
                      return false;
                   e.value_tag = static_cast<ValueTag>(*n);
                   return true;
                }
                if (k == "valueHex")
                   return parse_hex_vec(p, e.value);
                if (k == "valueRedacted")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   e.value_redacted = *b;
                   return true;
                }
                if (k == "entryHash")
                   return parse_checksum_field(p, e.entry_hash);
                return false;
             });
         if (!ok)
            return std::nullopt;
         return e;
      };

      auto parse_proof = [&]() -> bool
      {
         return p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "lowerKeyHex")
                   return parse_hex_vec(p, bundle.proof.lower_key);
                if (k == "upperKeyHex")
                   return parse_hex_vec(p, bundle.proof.upper_key);
                if (k == "limit")
                {
                   auto n = p.parse_u64();
                   if (!n)
                      return false;
                   bundle.proof.limit = static_cast<std::size_t>(*n);
                   return true;
                }
                if (k == "emptyTree")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.empty_tree = *b;
                   return true;
                }
                if (k == "singleEntry")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.single_entry = *b;
                   return true;
                }
                if (k == "prunedRoot")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.pruned_root = *b;
                   return true;
                }
                if (k == "hasMore")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   bundle.proof.has_more = *b;
                   return true;
                }
                if (k == "nextKeyHex")
                   return parse_hex_vec(p, bundle.proof.next_key);
                if (k == "nextEntryHash")
                   return parse_checksum_field(p, bundle.proof.next_entry_hash);
                if (k == "rootPrefixHex")
                   return parse_hex_vec(p, bundle.proof.root_prefix);
                if (k == "rootCoreHash")
                   return parse_checksum_field(p, bundle.proof.root_core_hash);
                if (k == "rootNode")
                {
                   if (p.consume_null())
                   {
                      bundle.proof.root_node = std::nullopt;
                      return true;
                   }
                   bundle.proof.root_node = parse_range_node_obj(p, 0);
                   return bundle.proof.root_node.has_value();
                }
                if (k == "entries")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          auto e = parse_entry();
                          if (!e)
                             return false;
                          bundle.proof.entries.push_back(std::move(*e));
                          return true;
                       });
                }
                return false;
             });
      };

      bool ok = p.parse_object(
          [&](const std::string& k) -> bool
          {
             if (k == "version")
             {
                auto s = p.parse_string();
                if (!s)
                   return false;
                bundle.version = std::move(*s);
                has_version    = true;
                return true;
             }
             if (k == "anchor")
             {
                has_anchor = parse_anchor_obj(p, bundle.anchor, has_state_root);
                return has_anchor;
             }
             if (k == "proof")
             {
                has_proof = parse_proof();
                return has_proof;
             }
             return false;
          });

      if (!ok || !p.eof() || !has_version || !has_anchor || !has_proof || !has_state_root ||
          bundle.version != kAnchoredRangeProofVersion)
      {
         return std::nullopt;
      }
      return bundle;
   }

   bool verify_anchored_range_proof(const AnchoredRangeProof& bundle)
   {
      if (bundle.version != kAnchoredRangeProofVersion)
         return false;
      return Merkleizer::verify_range(bundle.anchor.state_root, bundle.proof);
   }

   std::string anchored_diff_proof_to_json(const AnchoredDiffProof& bundle)
   {
      std::string out;
      out.reserve(1024);
      out += "{\"version\":";
      append_json_string(out, bundle.version);
      out += ",\"anchor\":";
      append_anchor_json(out, bundle.anchor);
      out += ",\"proof\":{\"preStateRoot\":";
      append_json_string(out, checksum_to_hex(bundle.proof.pre_state_root));
      out += ",\"preSkeleton\":";
      append_diff_node_json(out, bundle.proof.pre_skeleton);
      out += ",\"mutations\":[";
      for (std::size_t i = 0; i < bundle.proof.mutations.size(); ++i)
      {
         if (i > 0)
            out.push_back(',');
         const auto& m = bundle.proof.mutations[i];
         out += "{\"op\":";
         append_json_string(out, m.op == DiffOp::Upsert ? "upsert" : "remove");
         out += ",\"keyHex\":";
         append_json_string(out, bytes_to_hex(m.key));
         out += ",\"valueTag\":";
         out += std::to_string(static_cast<std::uint32_t>(m.value_tag));
         out += ",\"valueHex\":";
         append_json_string(out, m.value_redacted ? std::string_view{} : bytes_to_hex(m.value));
         out += ",\"valueRedacted\":";
         out += m.value_redacted ? "true" : "false";
         out += ",\"entryHash\":";
         append_json_string(out, checksum_to_hex(m.entry_hash));
         out.push_back('}');
      }
      out += "]}}";
      return out;
   }

   std::optional<AnchoredDiffProof> anchored_diff_proof_from_json(std::string_view json)
   {
      MiniJsonParser    p{json};
      AnchoredDiffProof bundle;
      bool              has_version    = false;
      bool              has_anchor     = false;
      bool              has_proof      = false;
      bool              has_state_root = false;
      bool              has_pre_root   = false;
      bool              has_skel       = false;

      auto parse_mut = [&]() -> std::optional<DiffMutation>
      {
         DiffMutation m;
         bool         has_op = false;
         bool         ok     = p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "op")
                {
                   auto s = p.parse_string();
                   if (!s)
                      return false;
                   if (*s == "upsert")
                      m.op = DiffOp::Upsert;
                   else if (*s == "remove")
                      m.op = DiffOp::Remove;
                   else
                      return false;
                   has_op = true;
                   return true;
                }
                if (k == "keyHex")
                   return parse_hex_vec(p, m.key);
                if (k == "valueTag")
                {
                   auto n = p.parse_u64();
                   if (!n || *n > 1)
                      return false;
                   m.value_tag = static_cast<ValueTag>(*n);
                   return true;
                }
                if (k == "valueHex")
                   return parse_hex_vec(p, m.value);
                if (k == "valueRedacted")
                {
                   auto b = p.parse_bool();
                   if (!b)
                      return false;
                   m.value_redacted = *b;
                   return true;
                }
                if (k == "entryHash")
                   return parse_checksum_field(p, m.entry_hash);
                return false;
             });
         if (!ok || !has_op)
            return std::nullopt;
         return m;
      };

      auto parse_proof = [&]() -> bool
      {
         return p.parse_object(
             [&](const std::string& k) -> bool
             {
                if (k == "preStateRoot")
                {
                   has_pre_root = parse_checksum_field(p, bundle.proof.pre_state_root);
                   return has_pre_root;
                }
                if (k == "preSkeleton")
                {
                   auto sk = parse_diff_node_obj(p, 0);
                   if (!sk)
                      return false;
                   bundle.proof.pre_skeleton = std::move(*sk);
                   has_skel                  = true;
                   return true;
                }
                if (k == "mutations")
                {
                   return p.parse_array(
                       [&]() -> bool
                       {
                          auto m = parse_mut();
                          if (!m)
                             return false;
                          bundle.proof.mutations.push_back(std::move(*m));
                          return true;
                       });
                }
                return false;
             });
      };

      bool ok = p.parse_object(
          [&](const std::string& k) -> bool
          {
             if (k == "version")
             {
                auto s = p.parse_string();
                if (!s)
                   return false;
                bundle.version = std::move(*s);
                has_version    = true;
                return true;
             }
             if (k == "anchor")
             {
                has_anchor = parse_anchor_obj(p, bundle.anchor, has_state_root);
                return has_anchor;
             }
             if (k == "proof")
             {
                has_proof = parse_proof();
                return has_proof;
             }
             return false;
          });

      if (!ok || !p.eof() || !has_version || !has_anchor || !has_proof || !has_state_root ||
          !has_pre_root || !has_skel || bundle.version != kAnchoredDiffProofVersion)
      {
         return std::nullopt;
      }
      return bundle;
   }

   bool verify_anchored_diff_proof(const AnchoredDiffProof& bundle)
   {
      if (bundle.version != kAnchoredDiffProofVersion)
         return false;
      return Merkleizer::verify_diff(bundle.proof.pre_state_root, bundle.anchor.state_root,
                                     bundle.proof);
   }

   // =========================================================================
   // EphemeralProofBuilder (non-leaky snapshot proof builder)
   // =========================================================================

   struct EphemeralProofBuilder::Impl
   {
      detail::ScopedTempDir tmp;
      SegmentAllocator      sal;
      CowArt                art;
      ArtRoot               root;
      Merkleizer            merkle;

      explicit Impl(std::size_t segment_bytes)
          : tmp("muabase_proof"),
            sal(tmp.path, SalConfig{.segment_bytes = segment_bytes}),
            art(sal),
            root(),
            merkle(art)
      {
      }
   };

   EphemeralProofBuilder::EphemeralProofBuilder(std::size_t segment_bytes)
       : _impl(std::make_unique<Impl>(segment_bytes))
   {
   }

   EphemeralProofBuilder::~EphemeralProofBuilder() = default;

   void EphemeralProofBuilder::upsert(std::span<const std::byte> key,
                                      std::span<const std::byte> value,
                                      ValueTag                   tag)
   {
      _impl->root = _impl->art.upsert(_impl->root, key, value, tag);
   }

   Checksum256 EphemeralProofBuilder::state_root()
   {
      return _impl->merkle.compute_root(_impl->root);
   }

   AnchoredMerkleProof EphemeralProofBuilder::prove(std::span<const std::byte> target_key,
                                                    BlockHeaderAnchor          anchor)
   {
      AnchoredMerkleProof bundle;
      anchor.state_root = _impl->merkle.compute_root(_impl->root);
      bundle.anchor     = std::move(anchor);

      ValueTag found_tag = ValueTag::Bytes;
      if (auto found = _impl->art.get(_impl->root, target_key, &found_tag))
      {
         bundle.value_tag = found_tag;
         bundle.value     = std::move(*found);
         bundle.proof     = _impl->merkle.prove_inclusion(_impl->root, target_key);
      }
      else
      {
         bundle.proof = _impl->merkle.prove_non_inclusion(_impl->root, target_key);
      }
      return bundle;
   }
}  // namespace veritrie
