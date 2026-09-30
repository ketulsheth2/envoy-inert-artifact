#include "inertness.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace Envoy {
namespace Inert {
namespace {

// The witness JSON the driver passes is machine-generated and shallow: a flat object with
// string values plus a "headers" array of two-element arrays. A full JSON parser would drag
// dependencies into every test target for no benefit, so this reads exactly that shape and
// rejects anything else by returning false.
class ShallowJsonReader {
public:
  explicit ShallowJsonReader(const std::string& text) : text_(text) {}

  bool stringField(const std::string& key, std::string& out) const {
    const size_t k = text_.find("\"" + key + "\"");
    if (k == std::string::npos) {
      return false;
    }
    const size_t colon = text_.find(':', k);
    if (colon == std::string::npos) {
      return false;
    }
    const size_t open = text_.find('"', colon);
    if (open == std::string::npos) {
      return false;
    }
    return readQuoted(open, out) != std::string::npos;
  }

  // Reads "headers": [["name","value"], ...] into pairs.
  bool headerPairs(std::vector<std::pair<std::string, std::string>>& out) const {
    const size_t k = text_.find("\"headers\"");
    if (k == std::string::npos) {
      return false;
    }
    size_t i = text_.find('[', k);
    if (i == std::string::npos) {
      return false;
    }
    const size_t end = matchBracket(i);
    if (end == std::string::npos) {
      return false;
    }
    ++i;
    while (i < end) {
      const size_t inner = text_.find('[', i);
      if (inner == std::string::npos || inner > end) {
        break;
      }
      size_t p = text_.find('"', inner);
      std::string name;
      p = readQuoted(p, name);
      if (p == std::string::npos) {
        return false;
      }
      p = text_.find('"', p);
      std::string value;
      p = readQuoted(p, value);
      if (p == std::string::npos) {
        return false;
      }
      out.emplace_back(std::move(name), std::move(value));
      i = p;
    }
    return true;
  }

private:
  // Reads a quoted string starting at the opening quote `open`. Returns the index just past the
  // closing quote, or npos.
  size_t readQuoted(size_t open, std::string& out) const {
    if (open == std::string::npos || open >= text_.size() || text_[open] != '"') {
      return std::string::npos;
    }
    out.clear();
    for (size_t i = open + 1; i < text_.size(); ++i) {
      const char c = text_[i];
      if (c == '\\' && i + 1 < text_.size()) {
        const char n = text_[++i];
        switch (n) {
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          // Witnesses use \u00XX to carry the non-UTF-8 style bytes that several of the known
          // error-injection vectors depend on, so this escape must survive the round trip.
          if (i + 4 < text_.size()) {
            const std::string hex = text_.substr(i + 1, 4);
            i += 4;
            out.push_back(static_cast<char>(std::strtol(hex.c_str(), nullptr, 16) & 0xff));
          }
          break;
        }
        default: out.push_back(n); break;
        }
        continue;
      }
      if (c == '"') {
        return i + 1;
      }
      out.push_back(c);
    }
    return std::string::npos;
  }

  size_t matchBracket(size_t open) const {
    int depth = 0;
    bool in_string = false;
    for (size_t i = open; i < text_.size(); ++i) {
      const char c = text_[i];
      if (in_string) {
        if (c == '\\') {
          ++i;
        } else if (c == '"') {
          in_string = false;
        }
        continue;
      }
      if (c == '"') {
        in_string = true;
      } else if (c == '[') {
        ++depth;
      } else if (c == ']' && --depth == 0) {
        return i;
      }
    }
    return std::string::npos;
  }

  const std::string& text_;
};

} // namespace

std::string jsonEscape(const std::string& in) {
  std::ostringstream out;
  for (const unsigned char c : in) {
    switch (c) {
    case '"': out << "\\\""; break;
    case '\\': out << "\\\\"; break;
    case '\n': out << "\\n"; break;
    case '\r': out << "\\r"; break;
    case '\t': out << "\\t"; break;
    default:
      // Escape control bytes and anything non-ASCII. Witness payloads intentionally contain
      // invalid UTF-8, so emitting raw bytes here would produce output that JSON parsers
      // reject and would silently drop the very inputs we care about.
      if (c < 0x20 || c > 0x7e) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "\\u%04x", c);
        out << buf;
      } else {
        out << static_cast<char>(c);
      }
    }
  }
  return out.str();
}

std::string toJson(const Outcome& o) {
  std::ostringstream j;
  j << "{";
  j << "\"field\":\"" << jsonEscape(o.field) << "\",";
  j << "\"witness\":\"" << jsonEscape(o.witness) << "\",";
  j << "\"error_vector\":\"" << jsonEscape(o.error_vector) << "\",";
  j << "\"params\":\"" << jsonEscape(o.params) << "\",";
  j << "\"variant\":\"" << variantName(o.variant) << "\",";
  j << "\"delivery\":\"" << deliveryName(o.delivery) << "\",";
  j << "\"reached_upstream\":" << (o.reached_upstream ? "true" : "false") << ",";
  j << "\"downstream_status\":\"" << jsonEscape(o.downstream_status) << "\",";
  j << "\"upstream_rq_total_delta\":" << o.upstream_rq_total_delta << ",";
  j << "\"admitted_after_push\":" << o.admitted_after_push << ",";
  j << "\"probes_after_push\":" << o.probes_after_push << ",";
  j << "\"repeat\":" << o.repeat << ",";
  j << "\"admitted_of_repeat\":" << o.admitted_of_repeat << ",";
  j << "\"note\":\"" << jsonEscape(o.note) << "\",";
  j << "\"counter_deltas\":{";
  bool first = true;
  for (const auto& [name, delta] : o.counter_deltas) {
    if (!first) {
      j << ",";
    }
    first = false;
    j << "\"" << jsonEscape(name) << "\":" << delta;
  }
  j << "}}";
  return j.str();
}

Variant variantFromEnv() {
  const char* v = std::getenv("INERT_VARIANT");
  if (v == nullptr) {
    return Variant::Strict;
  }
  const std::string name(v);
  if (name == "lax") {
    return Variant::Lax;
  }
  if (name == "absent") {
    return Variant::Absent;
  }
  return Variant::Strict;
}

Delivery deliveryFromEnv() {
  const char* d = std::getenv("INERT_DELIVERY");
  if (d != nullptr && std::string(d) == "runtime") {
    return Delivery::Runtime;
  }
  return Delivery::Bootstrap;
}

uint64_t repeatFromEnv() {
  const char* r = std::getenv("INERT_REPEAT");
  if (r == nullptr) {
    return 1;
  }
  const long parsed = std::strtol(r, nullptr, 10);
  return parsed > 0 ? static_cast<uint64_t>(parsed) : 1;
}

bool witnessFromEnv(Witness& out) {
  const char* raw = std::getenv("INERT_WITNESS");
  if (raw == nullptr || *raw == '\0') {
    return false;
  }
  const std::string text(raw);
  ShallowJsonReader reader(text);
  if (!reader.stringField("name", out.name)) {
    return false;
  }
  reader.stringField("error_vector", out.error_vector);
  reader.stringField("body", out.body);
  reader.headerPairs(out.headers);
  return true;
}

void emitOutcome(const Outcome& outcome) {
  const char* path = std::getenv("INERT_OUTCOME_PATH");
  if (path == nullptr || *path == '\0') {
    return;
  }
  std::ofstream out(path, std::ios::app);
  if (!out) {
    return;
  }
  out << toJson(outcome) << "\n";
}

} // namespace Inert
} // namespace Envoy
