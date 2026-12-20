#include "usage_tokens.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

namespace glove::net::detail {

namespace {

constexpr std::size_t max_depth = 32;
constexpr std::size_t max_documents = 4096;
constexpr std::uint64_t max_token_count = 1'000'000'000'000'000ULL; // 1e15
constexpr std::array<std::string_view, 3> input_fields{
    "prompt_tokens", "input_tokens", "promptTokenCount"
};
constexpr std::array<std::string_view, 3> output_fields{
    "completion_tokens", "output_tokens", "candidatesTokenCount"
};

enum class count_target : std::uint8_t {
    none,
    input,
    output,
};

[[nodiscard]] auto classify_usage_field(std::string_view key) noexcept -> count_target {
    if (std::ranges::find(input_fields, key) != input_fields.end()) {
        return count_target::input;
    }
    if (std::ranges::find(output_fields, key) != output_fields.end()) {
        return count_target::output;
    }
    return count_target::none;
}

[[nodiscard]] auto is_hex_digit(char ch) noexcept -> bool {
    const auto byte = static_cast<unsigned char>(ch);
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f') ||
           (byte >= 'A' && byte <= 'F');
}

[[nodiscard]] auto is_digit(char ch) noexcept -> bool {
    return ch >= '0' && ch <= '9';
}

// Bounded, zero-allocation RFC 8259 JSON scanner that extracts input/output
// token counts from any `usage` or `usageMetadata` object within `max_depth`.
class usage_json_scanner {
public:
    explicit usage_json_scanner(std::string_view input) noexcept : input_{input} {}

    [[nodiscard]] auto parse(usage_tokens& out) noexcept -> bool {
        skip_ws();
        if (pos_ >= input_.size() || (input_[pos_] != '{' && input_[pos_] != '[')) {
            return false;
        }
        usage_tokens doc{};
        if (!parse_value(doc, false, count_target::none, 0)) {
            return false;
        }
        skip_ws();
        if (pos_ != input_.size()) {
            return false;
        }
        if (doc.reported) {
            out.input = std::max(out.input, doc.input);
            out.output = std::max(out.output, doc.output);
            out.reported = true;
        }
        return true;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < input_.size()) {
            const char ch = input_[pos_];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    // Parses a JSON string. When unescaped, returns a zero-copy view of its
    // contents in `out_view`; when escaped, returns an empty view (none of the
    // usage field names require escape decoding unless a producer hex-escapes
    // ASCII, which we handle cleanly up to 32 bytes in a stack buffer when
    // `decode_key` is requested).
    [[nodiscard]] auto parse_string(
        std::string_view& out_view, char* stack_buf = nullptr, std::size_t stack_cap = 0
    ) noexcept -> bool {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            return false;
        }
        ++pos_;
        const std::size_t content_start = pos_;
        bool has_escape = false;
        std::size_t decoded_len = 0;

        while (pos_ < input_.size()) {
            const unsigned char ch = static_cast<unsigned char>(input_[pos_]);
            if (ch == '"') {
                if (!has_escape) {
                    out_view = input_.substr(content_start, pos_ - content_start);
                } else if (stack_buf != nullptr && decoded_len <= stack_cap) {
                    out_view = std::string_view{stack_buf, decoded_len};
                } else {
                    out_view = {};
                }
                ++pos_;
                return true;
            }
            if (ch < 0x20U) {
                return false;
            }
            if (ch == '\\') {
                if (!has_escape && stack_buf != nullptr) {
                    const std::size_t prefix = pos_ - content_start;
                    if (prefix <= stack_cap) {
                        std::copy_n(input_.data() + content_start, prefix, stack_buf);
                        decoded_len = prefix;
                    } else {
                        decoded_len = stack_cap + 1;
                    }
                }
                has_escape = true;
                ++pos_;
                if (pos_ >= input_.size()) {
                    return false;
                }
                const char esc = input_[pos_++];
                char decoded = 0;
                switch (esc) {
                case '"':
                case '\\':
                case '/':
                    decoded = esc;
                    break;
                case 'b':
                    decoded = '\b';
                    break;
                case 'f':
                    decoded = '\f';
                    break;
                case 'n':
                    decoded = '\n';
                    break;
                case 'r':
                    decoded = '\r';
                    break;
                case 't':
                    decoded = '\t';
                    break;
                case 'u': {
                    if (input_.size() - pos_ < 4U) {
                        return false;
                    }
                    std::uint32_t code = 0;
                    for (std::size_t i = 0; i < 4U; ++i) {
                        const char h = input_[pos_++];
                        if (!is_hex_digit(h)) {
                            return false;
                        }
                        code <<= 4U;
                        if (h >= '0' && h <= '9') {
                            code |= static_cast<std::uint32_t>(h - '0');
                        } else if (h >= 'a' && h <= 'f') {
                            code |= static_cast<std::uint32_t>(h - 'a' + 10);
                        } else {
                            code |= static_cast<std::uint32_t>(h - 'A' + 10);
                        }
                    }
                    if (code <= 0x7FU) {
                        decoded = static_cast<char>(code);
                    } else {
                        decoded_len = stack_cap + 1;
                        continue;
                    }
                    break;
                }
                default:
                    return false;
                }
                if (stack_buf != nullptr && decoded_len < stack_cap) {
                    stack_buf[decoded_len++] = decoded;
                } else {
                    decoded_len = stack_cap + 1;
                }
            } else {
                if (has_escape) {
                    if (stack_buf != nullptr && decoded_len < stack_cap) {
                        stack_buf[decoded_len++] = static_cast<char>(ch);
                    } else {
                        decoded_len = stack_cap + 1;
                    }
                }
                ++pos_;
            }
        }
        return false;
    }

    [[nodiscard]] auto parse_number(usage_tokens& out, count_target target) noexcept -> bool {
        const std::size_t start = pos_;
        bool negative = false;
        bool has_fraction_or_exp = false;
        if (pos_ < input_.size() && input_[pos_] == '-') {
            negative = true;
            ++pos_;
        }
        if (pos_ >= input_.size()) {
            return false;
        }
        if (input_[pos_] == '0') {
            ++pos_;
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            ++pos_;
            while (pos_ < input_.size() && is_digit(input_[pos_])) {
                ++pos_;
            }
        } else {
            return false;
        }
        if (pos_ < input_.size() && input_[pos_] == '.') {
            has_fraction_or_exp = true;
            ++pos_;
            if (pos_ >= input_.size() || !is_digit(input_[pos_])) {
                return false;
            }
            while (pos_ < input_.size() && is_digit(input_[pos_])) {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            has_fraction_or_exp = true;
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() || !is_digit(input_[pos_])) {
                return false;
            }
            while (pos_ < input_.size() && is_digit(input_[pos_])) {
                ++pos_;
            }
        }

        if (target == count_target::none) {
            return true;
        }

        std::uint64_t count = 0;
        const std::string_view token = input_.substr(start, pos_ - start);
        if (!negative && !has_fraction_or_exp) {
            std::uint64_t parsed = 0;
            const auto res = std::from_chars(token.data(), token.data() + token.size(), parsed);
            if (res.ec == std::errc{} && res.ptr == token.data() + token.size() &&
                parsed <= max_token_count) {
                count = parsed;
            }
        } else if (!negative && token.size() < 64U) {
            char buf[64]{};
            std::copy_n(token.data(), token.size(), buf);
            char* end_ptr = nullptr;
            const double value = std::strtod(buf, &end_ptr);
            if (end_ptr == buf + token.size() && std::isfinite(value) && value >= 0.0 &&
                value <= 1e15) {
                count = static_cast<std::uint64_t>(value);
            }
        }

        if (target == count_target::input) {
            out.input = std::max(out.input, count);
        } else {
            out.output = std::max(out.output, count);
        }
        out.reported = true;
        return true;
    }

    [[nodiscard]] auto parse_literal(std::string_view expected) noexcept -> bool {
        if (input_.substr(pos_, expected.size()) != expected) {
            return false;
        }
        pos_ += expected.size();
        return true;
    }

    [[nodiscard]] auto
    parse_object(usage_tokens& out, bool is_usage_obj, std::size_t depth) noexcept -> bool {
        if (depth > max_depth) {
            return false;
        }
        ++pos_; // '{'
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            char key_buf[32]{};
            std::string_view key;
            if (!parse_string(key, key_buf, sizeof(key_buf))) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                return false;
            }
            ++pos_;
            skip_ws();
            const bool child_is_usage = (key == "usage" || key == "usageMetadata");
            const count_target field_target =
                is_usage_obj ? classify_usage_field(key) : count_target::none;
            if (!parse_value(out, child_is_usage, field_target, depth + 1U)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size()) {
                return false;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (input_[pos_] != ',') {
                return false;
            }
            ++pos_;
        }
    }

    [[nodiscard]] auto parse_array(usage_tokens& out, std::size_t depth) noexcept -> bool {
        if (depth > max_depth) {
            return false;
        }
        ++pos_; // '['
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            if (!parse_value(out, false, count_target::none, depth + 1U)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size()) {
                return false;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (input_[pos_] != ',') {
                return false;
            }
            ++pos_;
        }
    }

    [[nodiscard]] auto parse_value(
        usage_tokens& out, bool is_usage_obj, count_target target, std::size_t depth
    ) noexcept -> bool {
        if (pos_ >= input_.size()) {
            return false;
        }
        const char ch = input_[pos_];
        if (ch == '{') {
            return parse_object(out, is_usage_obj, depth);
        }
        if (ch == '[') {
            return parse_array(out, depth);
        }
        if (ch == '"') {
            std::string_view unused;
            return parse_string(unused);
        }
        if (ch == 't') {
            return parse_literal("true");
        }
        if (ch == 'f') {
            return parse_literal("false");
        }
        if (ch == 'n') {
            return parse_literal("null");
        }
        if (ch == '-' || is_digit(ch)) {
            return parse_number(out, target);
        }
        return false;
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

void read_document(std::string_view text, usage_tokens& out) noexcept {
    if (text.empty() || (text.front() != '{' && text.front() != '[')) {
        return;
    }
    usage_json_scanner scanner{text};
    (void)scanner.parse(out);
}

auto trim(std::string_view text) noexcept -> std::string_view {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == '\r' || text.back() == ' ' || text.back() == '\t')) {
        text.remove_suffix(1);
    }
    return text;
}

} // namespace

auto read_usage_tokens(std::string_view body) noexcept -> usage_tokens {
    usage_tokens out;
    const auto whole = trim(body);
    if (!whole.empty() && whole.front() == '{') {
        read_document(whole, out);
        return out;
    }
    std::size_t documents = 0;
    while (!body.empty() && documents < max_documents) {
        const auto end = body.find('\n');
        const auto line = trim(body.substr(0, end));
        body = end == std::string_view::npos ? std::string_view{} : body.substr(end + 1);
        if (line.starts_with("data:")) {
            ++documents;
            read_document(trim(line.substr(5)), out);
        }
    }
    return out;
}

} // namespace glove::net::detail
