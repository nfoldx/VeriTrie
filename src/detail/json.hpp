#pragma once

#include <string>
#include <string_view>

namespace veritrie::detail
{
   inline constexpr char kHex[] = "0123456789abcdef";

   inline void append_json_escaped(std::string& out, std::string_view s)
   {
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
   }

   inline void append_json_string(std::string& out, std::string_view s)
   {
      out.push_back('"');
      append_json_escaped(out, s);
      out.push_back('"');
   }

   inline std::string json_escape(std::string_view s)
   {
      std::string out;
      out.reserve(s.size() + 8);
      append_json_escaped(out, s);
      return out;
   }
}  // namespace veritrie::detail
